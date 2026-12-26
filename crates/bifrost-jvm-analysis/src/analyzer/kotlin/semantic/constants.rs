use crate::analyzer::kotlin::semantic::syntax::*;
use crate::analyzer::kotlin::semantic::*;
use brokk_bifrost_semantic::analyzer::semantic::constant_eval::{
    Binary, ConstantLanguage, Expression, Unary, Value, evaluate,
};
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq)]
enum KotlinIntegerDomain {
    Byte,
    Short,
    Int,
    Long,
    /// An unqualified built-in type name can be shadowed by a same-package
    /// typealias in a sibling file. This domain folds only results that agree
    /// for all signed JVM widths.
    AnySigned,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KotlinEqualityType {
    Boolean,
    Integer(KotlinIntegerDomain),
}

impl KotlinIntegerDomain {
    fn from_scalar(scalar: KotlinScalarType) -> Option<Self> {
        Some(match scalar {
            KotlinScalarType::Byte => Self::Byte,
            KotlinScalarType::Short => Self::Short,
            KotlinScalarType::Int => Self::Int,
            KotlinScalarType::Long => Self::Long,
            KotlinScalarType::Boolean => return None,
        })
    }
}

struct KotlinConstants<'context, 'tree, 'targets> {
    context: &'context LoweringContext<'tree, 'targets>,
}

impl<'tree> ConstantLanguage for KotlinConstants<'_, 'tree, '_> {
    type Node = Node<'tree>;
    type Domain = KotlinIntegerDomain;

    fn expression(&mut self, node: Self::Node) -> Option<Expression<Self::Node, Self::Domain>> {
        let source = self.context.prepared.source();
        if let Some((integer, _)) = kotlin_integer_literal_value(node, source) {
            return Some(Expression::Value(Value::Integer(
                integer,
                KotlinIntegerDomain::from_scalar(kotlin_literal_scalar_type(node, source)?)?,
            )));
        }
        Some(match node.kind() {
            "boolean_literal" => Expression::Value(Value::Boolean(
                brokk_bifrost_core::analyzer::structural::adapter_helpers::boolean_literal_value(
                    node_text(source, node)?,
                )?,
            )),
            "parenthesized_expression" => Expression::Inner(first_named_child(node)?),
            "simple_identifier" => self.binding_expression(node)?,
            "prefix_expression" => {
                let operator = match first_token(node)? {
                    "+" => Unary::Plus,
                    "-" => Unary::Minus,
                    "!" => Unary::Not,
                    _ => return None,
                };
                Expression::Unary(operator, unary_operand(node)?)
            }
            "additive_expression"
            | "multiplicative_expression"
            | "comparison_expression"
            | "equality_expression"
            | "conjunction_expression"
            | "disjunction_expression" => {
                let operands = binary_operands(node);
                let (Some(left), Some(right)) =
                    (operands.first().copied(), operands.get(1).copied())
                else {
                    return None;
                };
                let operator = match first_token(node)? {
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
                    "&&" => Binary::And,
                    "||" => Binary::Or,
                    _ => return None,
                };
                if matches!(operator, Binary::Equal | Binary::NotEqual)
                    && !self.equality_operands_have_same_exact_type(left, right, source)
                {
                    return None;
                }
                Expression::Binary(operator, left, right)
            }
            _ => return None,
        })
    }

    fn binding_domain(&self, source: Self::Domain, target: Self::Domain) -> Option<Self::Domain> {
        (source == target).then_some(target)
    }

    fn default_domain(&self, source: Self::Domain, _default: Self::Domain) -> Self::Domain {
        source
    }

    fn binary_domain(&self, left: Self::Domain, right: Self::Domain) -> Option<Self::Domain> {
        Some(match (left, right) {
            (KotlinIntegerDomain::Long, _) | (_, KotlinIntegerDomain::Long) => {
                KotlinIntegerDomain::Long
            }
            (KotlinIntegerDomain::AnySigned, _) | (_, KotlinIntegerDomain::AnySigned) => {
                KotlinIntegerDomain::AnySigned
            }
            _ => KotlinIntegerDomain::Int,
        })
    }

    fn fits(&self, domain: Self::Domain, value: i128) -> bool {
        match domain {
            KotlinIntegerDomain::Byte => i8::try_from(value).is_ok(),
            KotlinIntegerDomain::Short => i16::try_from(value).is_ok(),
            KotlinIntegerDomain::Int => i32::try_from(value).is_ok(),
            KotlinIntegerDomain::Long => i64::try_from(value).is_ok(),
            KotlinIntegerDomain::AnySigned => i64::try_from(value).is_ok(),
        }
    }

    fn represent(&self, domain: Self::Domain, value: i128) -> Option<i128> {
        Some(match domain {
            KotlinIntegerDomain::Byte => value as i8 as i128,
            KotlinIntegerDomain::Short => value as i16 as i128,
            KotlinIntegerDomain::Int => value as i32 as i128,
            KotlinIntegerDomain::Long => value as i64 as i128,
            KotlinIntegerDomain::AnySigned => i32::try_from(value).ok()?.into(),
        })
    }

    fn unary_domain(&self, op: Unary, domain: Self::Domain) -> Option<Self::Domain> {
        match (op, domain) {
            (
                Unary::Plus | Unary::Minus,
                KotlinIntegerDomain::Byte | KotlinIntegerDomain::Short,
            ) => Some(KotlinIntegerDomain::Int),
            (
                Unary::Plus | Unary::Minus,
                domain @ (KotlinIntegerDomain::Int | KotlinIntegerDomain::Long),
            ) => Some(domain),
            (Unary::Plus | Unary::Minus, KotlinIntegerDomain::AnySigned) => {
                Some(KotlinIntegerDomain::AnySigned)
            }
            _ => None,
        }
    }

    fn divide(&self, domain: Self::Domain, left: i128, right: i128) -> Option<i128> {
        match domain {
            KotlinIntegerDomain::Int if left == i32::MIN as i128 && right == -1 => {
                Some(i32::MIN as i128)
            }
            KotlinIntegerDomain::Long if left == i64::MIN as i128 && right == -1 => {
                Some(i64::MIN as i128)
            }
            _ => left.checked_div(right),
        }
    }

    fn remainder(&self, _domain: Self::Domain, left: i128, right: i128) -> Option<i128> {
        left.checked_rem(right)
    }

    fn complement(&self, _domain: Self::Domain, _value: i128) -> Option<i128> {
        None
    }

    fn shift(
        &self,
        _op: Binary,
        _left_domain: Self::Domain,
        _left: i128,
        _right_domain: Self::Domain,
        _right: i128,
        _right_is_constant: bool,
    ) -> Option<i128> {
        None
    }
}

impl<'tree> KotlinConstants<'_, 'tree, '_> {
    fn equality_operands_have_same_exact_type(
        &self,
        left: Node<'tree>,
        right: Node<'tree>,
        source: &str,
    ) -> bool {
        fn operand_type(mut node: Node<'_>, source: &str) -> Option<KotlinEqualityType> {
            while node.kind() == "parenthesized_expression" {
                node = first_named_child(node)?;
            }
            if node.kind() == "boolean_literal" {
                return Some(KotlinEqualityType::Boolean);
            }
            let scalar = kotlin_literal_scalar_type(node, source)?;
            Some(KotlinEqualityType::Integer(
                KotlinIntegerDomain::from_scalar(scalar)?,
            ))
        }

        let (Some(left_type), Some(right_type)) =
            (operand_type(left, source), operand_type(right, source))
        else {
            return false;
        };
        match (left_type, right_type) {
            (KotlinEqualityType::Boolean, KotlinEqualityType::Boolean) => true,
            (KotlinEqualityType::Integer(left), KotlinEqualityType::Integer(right)) => {
                left == right && left != KotlinIntegerDomain::AnySigned
            }
            _ => false,
        }
    }

    fn declared_scalar_type(
        &self,
        type_node: Node<'tree>,
        source: &str,
    ) -> Option<KotlinIntegerDomain> {
        let scalar = kotlin_declared_scalar_type(type_node, source)?;
        let domain = KotlinIntegerDomain::from_scalar(scalar)?;
        let components =
            brokk_bifrost_jvm::kotlin::syntax::kotlin_type_name_components(type_node, source)?;
        match components.as_slice() {
            [name]
                if !self
                    .context
                    .properties
                    .builtin_type_name_may_be_shadowed(name) =>
            {
                Some(KotlinIntegerDomain::AnySigned)
            }
            [qualifier, _]
                if qualifier == "kotlin"
                    && !self
                        .context
                        .properties
                        .builtin_type_name_may_be_shadowed(qualifier) =>
            {
                Some(domain)
            }
            _ => None,
        }
    }

    fn integer_binding(
        &self,
        initializer: Node<'tree>,
        domain: KotlinIntegerDomain,
        is_constant: bool,
        source: &str,
    ) -> Option<Expression<Node<'tree>, KotlinIntegerDomain>> {
        if domain == KotlinIntegerDomain::AnySigned {
            // An unqualified local type can be a non-primitive same-package
            // alias from another file, which can give its operators user code.
            // `const val` cannot have such an expanded type, so only its
            // literal initializer can use width-independent evaluation.
            if !is_constant {
                return None;
            }
            let (value, suffix) = kotlin_integer_literal_value(initializer, source)?;
            if suffix.is_unsigned() {
                return None;
            }
            let domain = if suffix == KotlinIntegerSuffix::Long || i32::try_from(value).is_err() {
                KotlinIntegerDomain::Long
            } else {
                KotlinIntegerDomain::AnySigned
            };
            if !self.fits(domain, value) {
                return None;
            }
            return Some(Expression::Value(Value::Integer(value, domain)));
        }
        if let Some((value, suffix)) = kotlin_integer_literal_value(initializer, source)
            && !suffix.is_unsigned()
            && self.fits(domain, value)
            && (kotlin_literal_scalar_type(initializer, source)
                .and_then(KotlinIntegerDomain::from_scalar)
                == Some(domain)
                || (suffix == KotlinIntegerSuffix::None
                    && matches!(
                        domain,
                        KotlinIntegerDomain::Byte
                            | KotlinIntegerDomain::Short
                            | KotlinIntegerDomain::Long
                    )))
        {
            let value = Value::Integer(value, domain);
            return Some(if is_constant {
                Expression::Value(value)
            } else {
                Expression::VariableValue(value)
            });
        }
        Some(Expression::IntegerBinding(initializer, domain, is_constant))
    }

    fn binding_expression(
        &self,
        node: Node<'tree>,
    ) -> Option<Expression<Node<'tree>, KotlinIntegerDomain>> {
        let source = self.context.prepared.source();
        let raw_name = node_text(source, node)?;
        let name = brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes(raw_name);

        if let Some(value) = self.context.local_at(name, node.start_byte()) {
            if self.context.mutable_locals.contains(&value)
                || self.context.delegated_locals.contains(&value)
            {
                return None;
            }
            let binding = self
                .context
                .locals
                .get(name)?
                .iter()
                .find(|binding| binding.value == value)?;
            let declaration_name = self
                .context
                .prepared
                .tree()
                .root_node()
                .named_descendant_for_byte_range(
                    binding.declaration_start,
                    binding.declaration_start.checked_add(1)?,
                )?;
            if declaration_name.kind() != "simple_identifier"
                || declaration_name.start_byte() != binding.declaration_start
            {
                return None;
            }
            let declaration_binding = declaration_name
                .parent()
                .filter(|parent| parent.kind() == "variable_declaration")?;
            let declaration = declaration_binding
                .parent()
                .filter(|parent| parent.kind() == "property_declaration")?;
            let names = binding_names(declaration_binding);
            if names.len() != 1
                || names
                    .first()
                    .is_none_or(|name| name.id() != declaration_name.id())
                || child_of_kind(declaration, "binding_pattern_kind")
                    .and_then(|kind| node_text(source, kind))
                    != Some("val")
                || property_delegate_expression(declaration).is_some()
            {
                return None;
            }
            let initializer = property_initializer(declaration)?;
            if initializer.end_byte() > node.start_byte() {
                return None;
            }
            return Some(match kotlin_binding_type_node(declaration_binding) {
                Some(written) => self.integer_binding(
                    initializer,
                    self.declared_scalar_type(written, source)?,
                    false,
                    source,
                )?,
                None => Expression::DefaultBinding(initializer, KotlinIntegerDomain::Int),
            });
        }

        if !self.context.allow_top_level_constant_fallback
            || self.context.parameters.contains_key(name)
            || self.context.captured_bindings.contains_key(name)
            || self.context.local_callables.contains_key(raw_name)
            || self.context.receiver.is_some()
            || self.context.captured_receiver.is_some()
            || self.context.properties.declares_name(name)
            || self.context.properties.import_may_bind_name(name)
        {
            return None;
        }
        let declaration = self.context.properties.top_level_value(name)?;
        if declaration.end_byte() > node.start_byte()
            || !has_modifier(declaration, "const")
            || child_of_kind(declaration, "binding_pattern_kind")
                .and_then(|kind| node_text(source, kind))
                != Some("val")
        {
            return None;
        }
        let binding = binding_node(declaration).filter(|binding| {
            binding.kind() == "variable_declaration" && binding_names(*binding).len() == 1
        })?;
        let initializer = property_initializer(declaration)?;
        Some(match kotlin_binding_type_node(binding) {
            Some(written) => self.integer_binding(
                initializer,
                self.declared_scalar_type(written, source)?,
                true,
                source,
            )?,
            None => Expression::ConstantBinding(initializer),
        })
    }
}

/// Evaluate one Kotlin condition only when its syntax and bindings prove a
/// side-effect-free Boolean result. A malformed file stays open because its
/// parse tree may omit a competing declaration or write.
pub(super) fn folded_boolean<'tree, 'targets>(
    context: &LoweringContext<'tree, 'targets>,
    condition: Node<'tree>,
) -> Option<bool> {
    if context.prepared.tree().root_node().has_error() {
        return None;
    }
    match evaluate(&mut KotlinConstants { context }, condition)? {
        Value::Boolean(value) => Some(value),
        Value::Integer(_, _) => None,
    }
}
