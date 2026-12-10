//! The one Java constant evaluator (#10905, #13763).
//!
//! A condition or switch selector built from literals, effectively final
//! constant locals and the fixed `String` allowlist below is decided at
//! lowering time: only the feasible edge is built, so the missing edge is the
//! whole representation (no value or unreachable marker is stored). Evaluating
//! such an expression has no side effects and cannot throw, so dropping the
//! arm it never selects is exact.

use tree_sitter::Node;

use brokk_bifrost_analysis::analyzer::semantic::ValueFlowKind;
use brokk_bifrost_jvm::java::{decoded_char_literal_value, decoded_string_literal_value};

use crate::analyzer::java::semantic::numeric::{JavaNumericLiteral, java_numeric_literal};
use crate::analyzer::java::semantic::syntax::{first_named_child, named_children};
use crate::analyzer::java::semantic::*;
use brokk_bifrost_semantic::analyzer::semantic::constant_eval::{
    self, Binary, ConstantLanguage, Expression, Unary, Value,
};

/// A compile-time value. `Str` holds UTF-16 code units, so `charAt` and
/// `length` follow Java exactly, surrogate pairs included.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::analyzer::java::semantic) enum JavaConstant {
    Int(i32),
    Long(i64),
    Char(u16),
    Str(Vec<u16>),
    Bool(bool),
}

impl JavaConstant {
    /// The value after unary or binary numeric promotion (JLS 5.6): `char`
    /// is an `int`. `String` and `boolean` are not numeric.
    fn promoted(&self) -> Option<JavaNumericLiteral> {
        match self {
            Self::Int(value) => Some(JavaNumericLiteral::Int(*value)),
            Self::Long(value) => Some(JavaNumericLiteral::Long(*value)),
            Self::Char(unit) => Some(JavaNumericLiteral::Int(i32::from(*unit))),
            Self::Str(_) | Self::Bool(_) => None,
        }
    }

    fn from_numeric(literal: JavaNumericLiteral) -> Option<Self> {
        match literal {
            JavaNumericLiteral::Int(value) => Some(Self::Int(value)),
            JavaNumericLiteral::Long(value) => Some(Self::Long(value)),
            JavaNumericLiteral::Float(_) | JavaNumericLiteral::Double(_) => None,
        }
    }

    /// Whether a switch label equal to `label` selects this value. `char`
    /// and integral labels compare by promoted value, `String` labels by
    /// `equals`. A label of another kind never type-checks, so it has no answer.
    pub(in crate::analyzer::java::semantic) fn selected_by(&self, label: &Self) -> Option<bool> {
        match (self, label) {
            (Self::Str(selector), Self::Str(label)) => Some(selector == label),
            (Self::Bool(_), _) | (_, Self::Bool(_)) | (Self::Str(_), _) | (_, Self::Str(_)) => None,
            _ => Some(self.promoted()?.integer()? == label.promoted()?.integer()?),
        }
    }
}

/// A library method that folds on a `String` constant receiver. This table is
/// the only place a library method folds. The receiver being a `Str` constant
/// proves its runtime class is the final `java.lang.String`, so the selected
/// method is String's own and no pack is consulted. Each further method needs
/// a coordinator ruling and goes here.
struct StringIntrinsic {
    name: &'static str,
    arity: usize,
    fold: fn(receiver: &[u16], arguments: &[JavaConstant]) -> Option<JavaConstant>,
}

const STRING_INTRINSICS: &[StringIntrinsic] = &[
    // An index outside 0..len throws, so it does not fold and the call keeps
    // its throw edge.
    StringIntrinsic {
        name: "charAt",
        arity: 1,
        fold: |receiver, arguments| {
            let index = arguments[0].promoted()?.integer()?;
            let index = usize::try_from(index).ok()?;
            receiver.get(index).map(|unit| JavaConstant::Char(*unit))
        },
    },
    StringIntrinsic {
        name: "length",
        arity: 0,
        fold: |receiver, _| Some(JavaConstant::Int(i32::try_from(receiver.len()).ok()?)),
    },
    // Folds only when the argument is also a constant `String`; any other
    // argument may be null or of another type.
    StringIntrinsic {
        name: "equals",
        arity: 1,
        fold: |receiver, arguments| match &arguments[0] {
            JavaConstant::Str(other) => Some(JavaConstant::Bool(receiver == other.as_slice())),
            _ => None,
        },
    },
];

/// The constant an initializer gives a local of the declared type, converted
/// by assignment (JLS 5.2). `byte`, `short`, `boolean`, floating and every
/// other declared type have no constant here; `var` takes the initializer's
/// own type.
fn local_initializer_value(
    source: &str,
    declared: Option<Node<'_>>,
    value: JavaConstant,
) -> Option<JavaConstant> {
    let declared = declared?;
    match (declared.kind(), &value) {
        ("integral_type", _) => match (declared.child(0)?.kind(), &value) {
            ("int", JavaConstant::Int(_)) | ("long", JavaConstant::Long(_)) => Some(value),
            ("char", JavaConstant::Char(_)) => Some(value),
            ("int", JavaConstant::Char(unit)) => Some(JavaConstant::Int(i32::from(*unit))),
            ("long", JavaConstant::Int(_) | JavaConstant::Char(_)) => Some(JavaConstant::Long(
                value.promoted()?.integer().expect("integral value"),
            )),
            // An int constant narrows to char when it fits (JLS 5.2).
            ("char", JavaConstant::Int(int)) => u16::try_from(*int).ok().map(JavaConstant::Char),
            _ => None,
        },
        ("type_identifier", _) => match (source.get(declared.byte_range())?, &value) {
            ("String", JavaConstant::Str(_)) => Some(value),
            ("var", JavaConstant::Bool(_)) => None,
            ("var", _) => Some(value),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Domain {
    Int,
    Long,
    Char,
}

struct JavaEvaluator<'a, 'tree, 'ctx> {
    context: &'a LoweringContext<'tree, 'ctx>,
    calls: &'a std::collections::HashMap<usize, JavaConstant>,
}

impl<'tree> ConstantLanguage for JavaEvaluator<'_, 'tree, '_> {
    type Node = Node<'tree>;
    type Domain = Domain;

    fn expression(&mut self, node: Self::Node) -> Option<Expression<Self::Node, Domain>> {
        let source = self.context.prepared.source();
        let value = if let Some(literal) = java_numeric_literal(source, node) {
            Some(JavaConstant::from_numeric(literal)?)
        } else {
            match node.kind() {
                "character_literal" => Some(JavaConstant::Char(decoded_char_literal_value(
                    node, source,
                )?)),
                "identifier" => {
                    let (binding, kind) = self.context.lexical_reference_binding(node)?;
                    if kind != ValueFlowKind::Local {
                        return None;
                    }
                    Some(self.context.constant_locals.get(&binding)?.clone())
                }
                "method_invocation" => Some(self.calls.get(&node.id())?.clone()),
                "parenthesized_expression" => {
                    return Some(Expression::Inner(first_named_child(node)?));
                }
                "unary_expression" => {
                    let op = match node.child_by_field_name("operator")?.kind() {
                        "+" => Unary::Plus,
                        "-" => Unary::Minus,
                        "!" => Unary::Not,
                        _ => return None,
                    };
                    return Some(Expression::Unary(op, node.child_by_field_name("operand")?));
                }
                "binary_expression" => {
                    let op = match node.child_by_field_name("operator")?.kind() {
                        "+" => Binary::Add,
                        "-" => Binary::Subtract,
                        "*" => Binary::Multiply,
                        "/" => Binary::Divide,
                        "%" => Binary::Remainder,
                        "==" => Binary::Equal,
                        "!=" => Binary::NotEqual,
                        "<" => Binary::Less,
                        "<=" => Binary::LessEqual,
                        ">" => Binary::Greater,
                        ">=" => Binary::GreaterEqual,
                        _ => return None,
                    };
                    return Some(Expression::Binary(
                        op,
                        node.child_by_field_name("left")?,
                        node.child_by_field_name("right")?,
                    ));
                }
                _ => return None,
            }
        }?;
        Some(Expression::Value(match value {
            JavaConstant::Int(v) => Value::Integer(v.into(), Domain::Int),
            JavaConstant::Long(v) => Value::Integer(v.into(), Domain::Long),
            JavaConstant::Char(v) => Value::Integer(v.into(), Domain::Char),
            JavaConstant::Bool(v) => Value::Boolean(v),
            JavaConstant::Str(_) => return None,
        }))
    }
    fn binding_domain(&self, _: Domain, target: Domain) -> Option<Domain> {
        Some(target)
    }
    fn default_domain(&self, source: Domain, _: Domain) -> Domain {
        source
    }
    fn binary_domain(&self, left: Domain, right: Domain) -> Option<Domain> {
        Some(
            if matches!(left, Domain::Long) || matches!(right, Domain::Long) {
                Domain::Long
            } else {
                Domain::Int
            },
        )
    }
    fn unary_domain(&self, _: Unary, domain: Domain) -> Option<Domain> {
        Some(if matches!(domain, Domain::Char) {
            Domain::Int
        } else {
            domain
        })
    }
    fn fits(&self, domain: Domain, value: i128) -> bool {
        match domain {
            Domain::Int => i32::try_from(value).is_ok(),
            Domain::Long => i64::try_from(value).is_ok(),
            Domain::Char => u16::try_from(value).is_ok(),
        }
    }
    fn represent(&self, domain: Domain, value: i128) -> Option<i128> {
        Some(match domain {
            Domain::Int => (value as i32).into(),
            Domain::Long => (value as i64).into(),
            Domain::Char => (value as u16).into(),
        })
    }
    fn divide(&self, _: Domain, left: i128, right: i128) -> Option<i128> {
        left.checked_div(right)
    }
    fn remainder(&self, _: Domain, left: i128, right: i128) -> Option<i128> {
        left.checked_rem(right)
    }
    fn complement(&self, _: Domain, _: i128) -> Option<i128> {
        None
    }
    fn shift(&self, _: Binary, _: Domain, _: i128, _: Domain, _: i128, _: bool) -> Option<i128> {
        None
    }
}

fn numeric_constant<'tree>(
    context: &LoweringContext<'tree, '_>,
    calls: &std::collections::HashMap<usize, JavaConstant>,
    root: Node<'tree>,
) -> Option<JavaConstant> {
    match constant_eval::evaluate(&mut JavaEvaluator { context, calls }, root)? {
        Value::Integer(v, Domain::Int) => Some(JavaConstant::Int(i32::try_from(v).ok()?)),
        Value::Integer(v, Domain::Long) => Some(JavaConstant::Long(i64::try_from(v).ok()?)),
        Value::Integer(v, Domain::Char) => Some(JavaConstant::Char(u16::try_from(v).ok()?)),
        Value::Boolean(v) => Some(JavaConstant::Bool(v)),
    }
}

fn string_constant<'tree>(
    context: &LoweringContext<'tree, '_>,
    mut node: Node<'tree>,
) -> Option<JavaConstant> {
    loop {
        match node.kind() {
            "parenthesized_expression" => node = first_named_child(node)?,
            "string_literal" => {
                return Some(JavaConstant::Str(
                    decoded_string_literal_value(node, context.prepared.source())?
                        .encode_utf16()
                        .collect(),
                ));
            }
            "identifier" => {
                let (binding, kind) = context.lexical_reference_binding(node)?;
                if kind != ValueFlowKind::Local {
                    return None;
                }
                return match context.constant_locals.get(&binding)? {
                    JavaConstant::Str(value) => Some(JavaConstant::Str(value.clone())),
                    _ => None,
                };
            }
            _ => return None,
        }
    }
}

impl<'tree> LoweringContext<'tree, '_> {
    /// Evaluate every candidate constant local in declaration order. A
    /// legal initializer reads only locals declared before it, so one pass in
    /// source order needs neither recursion nor a memo and cannot meet a cycle.
    /// A local written anywhere (assignment, compound assignment, `++`, `--`)
    /// is not effectively final (JLS 4.12.4) and has no constant; a reader of
    /// it finds nothing in `constant_locals` and does not fold.
    pub(in crate::analyzer::java::semantic) fn evaluate_constant_locals(&mut self) {
        let candidates = std::mem::take(&mut self.constant_local_candidates);
        debug_assert!(
            candidates
                .windows(2)
                .all(|pair| pair[0].1.start_byte() < pair[1].1.start_byte()),
            "candidates arrive in declaration order"
        );
        for (binding, declarator, declared) in candidates {
            if self.written_bindings.contains(&binding) {
                continue;
            }
            let Some(initializer) = declarator.child_by_field_name("value") else {
                continue;
            };
            debug_assert!(
                !self.constant_locals.contains_key(&binding),
                "a local is declared once"
            );
            if let Some(value) = self
                .java_constant(initializer)
                .and_then(|value| local_initializer_value(self.prepared.source(), declared, value))
            {
                self.constant_locals.insert(binding, value);
            }
        }
    }

    /// Whether a switch label selects a constant selector: `Some(true)` when
    /// one of its values equals the selector, `Some(false)` when every value
    /// is a constant and none does, and `None` when some value is not a
    /// constant of the selector's kind (so both edges stay).
    pub(in crate::analyzer::java::semantic) fn switch_label_verdict(
        &self,
        selector: &JavaConstant,
        label: Node<'tree>,
    ) -> Option<bool> {
        let mut undecided = false;
        for value in named_children(label)
            .into_iter()
            .filter(|child| child.kind() != "guard")
        {
            match self
                .java_constant(value)
                .and_then(|constant| selector.selected_by(&constant))
            {
                Some(true) => return Some(true),
                Some(false) => {}
                None => undecided = true,
            }
        }
        (!undecided).then_some(false)
    }

    /// The truth of a condition that is a constant `boolean`, such as a
    /// comparison of constants or `"ABC".equals("ABC")`.
    pub(in crate::analyzer::java::semantic) fn constant_truth(
        &self,
        node: Node<'tree>,
    ) -> Option<bool> {
        match self.java_constant(node)? {
            JavaConstant::Bool(value) => Some(value),
            _ => None,
        }
    }

    /// The value of an expression built from literals, effectively final
    /// constant locals, parentheses, unary `+ - !`, binary `+ - * / %`,
    /// numeric comparisons and the `STRING_INTRINSICS` calls. Anything else,
    /// including a division by zero, has no value. The walk is iterative
    /// because generated conditions can nest deeply.
    pub(in crate::analyzer::java::semantic) fn java_constant(
        &self,
        root: Node<'tree>,
    ) -> Option<JavaConstant> {
        // Fold intrinsic calls bottom-up before the shared evaluator reads
        // them. Descend only through the expression kinds the evaluator
        // admits, so an unsupported root (a lambda, say) costs nothing, and
        // stop at the shared evaluator's work bound.
        let mut calls = std::collections::HashMap::new();
        let mut work = vec![(root, false)];
        let mut budget = 4096_usize;
        while let Some((node, visited)) = work.pop() {
            if !visited {
                budget = budget.checked_sub(1)?;
                work.push((node, true));
                let descend = match node.kind() {
                    "parenthesized_expression" | "unary_expression" | "binary_expression" => true,
                    // Only an allowlisted intrinsic call has operands worth
                    // folding; checking the name first keeps a wide argument
                    // list such as `List.of(...)` from being scheduled.
                    "method_invocation" => self.string_intrinsic(node).is_some(),
                    "argument_list" => true,
                    _ => false,
                };
                if descend {
                    let mut cursor = node.walk();
                    work.extend(node.named_children(&mut cursor).map(|child| (child, false)));
                }
            } else if node.kind() == "method_invocation" {
                let Some((intrinsic, args)) = self.string_intrinsic(node) else {
                    continue;
                };
                let Some(JavaConstant::Str(receiver)) = node
                    .child_by_field_name("object")
                    .and_then(|n| string_constant(self, n))
                else {
                    continue;
                };
                let arguments: Option<Vec<_>> = args
                    .into_iter()
                    .map(|n| string_constant(self, n).or_else(|| numeric_constant(self, &calls, n)))
                    .collect();
                if let Some(value) = arguments.and_then(|args| (intrinsic.fold)(&receiver, &args)) {
                    calls.insert(node.id(), value);
                }
            }
        }
        string_constant(self, root).or_else(|| numeric_constant(self, &calls, root))
    }

    /// The allowlisted intrinsic a call names, with its arguments. The name
    /// is checked before the argument list is collected.
    fn string_intrinsic(
        &self,
        node: Node<'tree>,
    ) -> Option<(&'static StringIntrinsic, Vec<Node<'tree>>)> {
        let name = node_text(self.prepared.source(), node.child_by_field_name("name")?)?;
        if !STRING_INTRINSICS.iter().any(|m| m.name == name) {
            return None;
        }
        let args = named_children(node.child_by_field_name("arguments")?);
        let intrinsic = STRING_INTRINSICS
            .iter()
            .find(|m| m.name == name && m.arity == args.len())?;
        Some((intrinsic, args))
    }
}
