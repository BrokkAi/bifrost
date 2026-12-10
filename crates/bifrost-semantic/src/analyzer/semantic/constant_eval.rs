//! Checked, language-independent evaluation of integer and Boolean expressions.
//!
//! The adapter supplies expression shapes, binding values and numeric rules.
//! Unsupported syntax and any arithmetic that cannot be proved return `None`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<D> {
    Integer(i128, D),
    Boolean(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unary {
    Plus,
    Minus,
    Not,
    Complement,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary {
    Add,
    Subtract,
    Multiply,
    Divide,
    Remainder,
    BitAnd,
    BitOr,
    BitXor,
    BitClear,
    ShiftLeft,
    ShiftRight,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    And,
    Or,
}

/// A structural expression supplied by the language adapter. Names should be
/// resolved by binding identity before returning a value or initializer node.
/// `Value` is a language constant; `VariableValue` is a proven runtime value.
/// The boolean on typed bindings identifies constant declarations, not merely
/// stable variables. `DefaultBinding` represents an inferred variable type.
pub enum Expression<N, D> {
    Value(Value<D>),
    VariableValue(Value<D>),
    Inner(N),
    ConstantBinding(N),
    IntegerBinding(N, D, bool),
    BooleanBinding(N, bool),
    DefaultBinding(N, D),
    Unary(Unary, N),
    Binary(Binary, N, N),
}

/// Numeric rules are language facts, including operand compatibility,
/// representability, division rounding and the width of complement.
pub trait ConstantLanguage {
    type Node: Copy;
    type Domain: Copy;

    fn expression(&mut self, node: Self::Node) -> Option<Expression<Self::Node, Self::Domain>>;
    fn binding_domain(&self, source: Self::Domain, target: Self::Domain) -> Option<Self::Domain>;
    fn default_domain(&self, source: Self::Domain, default: Self::Domain) -> Self::Domain;
    fn binary_domain(&self, left: Self::Domain, right: Self::Domain) -> Option<Self::Domain>;
    fn fits(&self, domain: Self::Domain, value: i128) -> bool;
    /// Represent an arithmetic result in its domain, or decline it.
    fn represent(&self, domain: Self::Domain, value: i128) -> Option<i128> {
        self.fits(domain, value).then_some(value)
    }
    /// Apply language-specific unary numeric promotion.
    fn unary_domain(&self, _op: Unary, domain: Self::Domain) -> Option<Self::Domain> {
        Some(domain)
    }
    fn divide(&self, domain: Self::Domain, left: i128, right: i128) -> Option<i128>;
    fn remainder(&self, domain: Self::Domain, left: i128, right: i128) -> Option<i128>;
    fn complement(&self, domain: Self::Domain, value: i128) -> Option<i128>;
    fn shift(
        &self,
        op: Binary,
        left_domain: Self::Domain,
        left: i128,
        right_domain: Self::Domain,
        right: i128,
        right_is_constant: bool,
    ) -> Option<i128>;
}

/// Evaluate without recursion. A finite work limit also declines cyclic name
/// definitions and expressions too large to justify a compile-time proof.
pub fn evaluate<L: ConstantLanguage>(language: &mut L, root: L::Node) -> Option<Value<L::Domain>> {
    struct Evaluated<D> {
        value: Value<D>,
        is_constant: bool,
    }
    enum Work<N, D> {
        Visit(N),
        Unary(Unary),
        ConstantBinding,
        IntegerBinding(D, bool),
        BooleanBinding(bool),
        DefaultBinding(D),
        Binary(Binary),
    }
    let mut work = vec![Work::Visit(root)];
    let mut values = Vec::new();
    let mut remaining = 4096usize;
    while let Some(item) = work.pop() {
        remaining = remaining.checked_sub(1)?;
        match item {
            Work::Visit(node) => {
                let expression = language.expression(node)?;
                let is_constant = matches!(expression, Expression::Value(_));
                match expression {
                    Expression::Value(value) | Expression::VariableValue(value) => {
                        if let Value::Integer(integer, domain) = value
                            && !language.fits(domain, integer)
                        {
                            return None;
                        }
                        values.push(Evaluated { value, is_constant });
                    }
                    Expression::Inner(inner) => work.push(Work::Visit(inner)),
                    Expression::ConstantBinding(inner) => {
                        work.push(Work::ConstantBinding);
                        work.push(Work::Visit(inner));
                    }
                    Expression::IntegerBinding(inner, domain, is_constant) => {
                        work.push(Work::IntegerBinding(domain, is_constant));
                        work.push(Work::Visit(inner));
                    }
                    Expression::DefaultBinding(inner, domain) => {
                        work.push(Work::DefaultBinding(domain));
                        work.push(Work::Visit(inner));
                    }
                    Expression::BooleanBinding(inner, is_constant) => {
                        work.push(Work::BooleanBinding(is_constant));
                        work.push(Work::Visit(inner));
                    }
                    Expression::Unary(op, inner) => {
                        work.push(Work::Unary(op));
                        work.push(Work::Visit(inner));
                    }
                    Expression::Binary(op, left, right) => {
                        work.push(Work::Binary(op));
                        work.push(Work::Visit(right));
                        work.push(Work::Visit(left));
                    }
                }
            }
            Work::ConstantBinding => {
                if !values.last()?.is_constant {
                    return None;
                }
            }
            Work::IntegerBinding(domain, is_constant) => {
                let evaluated = values.pop()?;
                if is_constant && !evaluated.is_constant {
                    return None;
                }
                let Value::Integer(value, source) = evaluated.value else {
                    return None;
                };
                let domain = language.binding_domain(source, domain)?;
                if !language.fits(domain, value) {
                    return None;
                }
                values.push(Evaluated {
                    value: Value::Integer(value, domain),
                    is_constant,
                });
            }
            Work::DefaultBinding(domain) => match values.pop()?.value {
                Value::Boolean(value) => values.push(Evaluated {
                    value: Value::Boolean(value),
                    is_constant: false,
                }),
                Value::Integer(value, source) => {
                    let domain = language.default_domain(source, domain);
                    if !language.fits(domain, value) {
                        return None;
                    }
                    values.push(Evaluated {
                        value: Value::Integer(value, domain),
                        is_constant: false,
                    })
                }
            },
            Work::BooleanBinding(is_constant) => {
                let value = values.last_mut()?;
                if !matches!(value.value, Value::Boolean(_)) || (is_constant && !value.is_constant)
                {
                    return None;
                }
                value.is_constant = is_constant;
            }
            Work::Unary(op) => {
                let value = values.pop()?;
                let is_constant = value.is_constant;
                let result = match (op, value.value) {
                    (Unary::Not, Value::Boolean(value)) => Value::Boolean(!value),
                    (op, Value::Integer(value, domain)) => {
                        let domain = language.unary_domain(op, domain)?;
                        let value = match op {
                            Unary::Plus => value,
                            Unary::Minus => value.checked_neg()?,
                            Unary::Complement => language.complement(domain, value)?,
                            Unary::Not => return None,
                        };
                        let value = language.represent(domain, value)?;
                        Value::Integer(value, domain)
                    }
                    _ => return None,
                };
                values.push(Evaluated {
                    value: result,
                    is_constant,
                });
            }
            Work::Binary(op) => {
                let right = values.pop()?;
                let left = values.pop()?;
                let is_constant = left.is_constant && right.is_constant;
                let result = match (left.value, right.value) {
                    (Value::Boolean(a), Value::Boolean(b)) => Value::Boolean(match op {
                        Binary::And => a && b,
                        Binary::Or => a || b,
                        Binary::Equal => a == b,
                        Binary::NotEqual => a != b,
                        _ => return None,
                    }),
                    (Value::Integer(a, da), Value::Integer(b, db))
                        if matches!(op, Binary::ShiftLeft | Binary::ShiftRight) =>
                    {
                        if !language.fits(da, a) || !language.fits(db, b) {
                            return None;
                        }
                        let value = language.shift(op, da, a, db, b, right.is_constant)?;
                        if !language.fits(da, value) {
                            return None;
                        }
                        Value::Integer(value, da)
                    }
                    (Value::Integer(a, da), Value::Integer(b, db)) => {
                        let domain = language.binary_domain(da, db)?;
                        if !language.fits(domain, a) || !language.fits(domain, b) {
                            return None;
                        }
                        let comparison = match op {
                            Binary::Equal => Some(a == b),
                            Binary::NotEqual => Some(a != b),
                            Binary::Less => Some(a < b),
                            Binary::LessEqual => Some(a <= b),
                            Binary::Greater => Some(a > b),
                            Binary::GreaterEqual => Some(a >= b),
                            _ => None,
                        };
                        if let Some(value) = comparison {
                            Value::Boolean(value)
                        } else {
                            let value = match op {
                                Binary::Add => a.checked_add(b)?,
                                Binary::Subtract => a.checked_sub(b)?,
                                Binary::Multiply => a.checked_mul(b)?,
                                Binary::Divide if b != 0 => language.divide(domain, a, b)?,
                                Binary::Remainder if b != 0 => language.remainder(domain, a, b)?,
                                Binary::BitAnd => a & b,
                                Binary::BitOr => a | b,
                                Binary::BitXor => a ^ b,
                                Binary::BitClear => a & !b,
                                _ => return None,
                            };
                            let value = language.represent(domain, value)?;
                            Value::Integer(value, domain)
                        }
                    }
                    _ => return None,
                };
                values.push(Evaluated {
                    value: result,
                    is_constant,
                });
            }
        }
    }
    if values.len() == 1 {
        values.pop().map(|evaluated| evaluated.value)
    } else {
        None
    }
}
