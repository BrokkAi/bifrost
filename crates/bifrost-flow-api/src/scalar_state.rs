//! Finite scalar lattice values for procedure-local scalar refinement.
//!
//! These are the data and join/widening contracts the scalar derivation in
//! `brokk-bifrost-flow` exchanges with its consumers. The derivation itself
//! stays in `brokk-bifrost-flow`.

use brokk_bifrost_analysis::analyzer::semantic::{
    GuardPredicate, IntegerComparison, ProcedureSemantics, SemanticValueKind, ValueId,
};
use brokk_bifrost_core::hash::HashMap;
use std::cmp::Ordering;

/// A signed integer that can represent `-u128::MAX` through `u128::MAX`
/// without host-language casts or overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScalarIntegerValue {
    negative: bool,
    magnitude: u128,
}

impl ScalarIntegerValue {
    pub const fn new(negative: bool, magnitude: u128) -> Self {
        Self {
            negative: brokk_bifrost_analysis::analyzer::semantic::ir::SignedIntegerMagnitude::new(
                negative, magnitude,
            )
            .negative(),
            magnitude,
        }
    }

    pub const fn unsigned(value: u128) -> Self {
        Self::new(false, value)
    }

    pub const fn negative(self) -> bool {
        self.negative
    }

    pub const fn magnitude(self) -> u128 {
        self.magnitude
    }

    pub fn checked_add(self, other: Self) -> Option<Self> {
        if self.negative == other.negative {
            return self
                .magnitude
                .checked_add(other.magnitude)
                .map(|magnitude| Self::new(self.negative, magnitude));
        }
        Some(match self.magnitude.cmp(&other.magnitude) {
            Ordering::Greater => Self::new(self.negative, self.magnitude - other.magnitude),
            Ordering::Less => Self::new(other.negative, other.magnitude - self.magnitude),
            Ordering::Equal => Self::unsigned(0),
        })
    }

    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.checked_add(Self::new(!other.negative, other.magnitude))
    }
}

impl PartialOrd for ScalarIntegerValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScalarIntegerValue {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.negative, other.negative) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.magnitude.cmp(&other.magnitude),
            (true, true) => other.magnitude.cmp(&self.magnitude),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScalarIntegerDomain {
    Mathematical,
    Signed { bits: u16 },
    Unsigned { bits: u16 },
}

impl ScalarIntegerDomain {
    pub fn signed(bits: u16) -> Self {
        assert!((1..=128).contains(&bits), "signed integer width is 1..=128");
        Self::Signed { bits }
    }

    pub fn unsigned(bits: u16) -> Self {
        assert!(
            (1..=128).contains(&bits),
            "unsigned integer width is 1..=128"
        );
        Self::Unsigned { bits }
    }

    pub fn contains(self, value: ScalarIntegerValue) -> bool {
        match self {
            Self::Mathematical => true,
            Self::Unsigned { bits } => {
                assert_integer_width(bits);
                !value.negative && value.magnitude <= unsigned_max(bits)
            }
            Self::Signed { bits } if value.negative => {
                assert_integer_width(bits);
                value.magnitude <= signed_min_magnitude(bits)
            }
            Self::Signed { bits } => {
                assert_integer_width(bits);
                value.magnitude <= signed_max(bits)
            }
        }
    }

    pub fn finite_bounds(self) -> Option<(ScalarIntegerValue, ScalarIntegerValue)> {
        match self {
            Self::Mathematical => None,
            Self::Signed { bits } => {
                assert_integer_width(bits);
                Some((
                    ScalarIntegerValue::new(true, signed_min_magnitude(bits)),
                    ScalarIntegerValue::unsigned(signed_max(bits)),
                ))
            }
            Self::Unsigned { bits } => {
                assert_integer_width(bits);
                Some((
                    ScalarIntegerValue::unsigned(0),
                    ScalarIntegerValue::unsigned(unsigned_max(bits)),
                ))
            }
        }
    }
}

fn assert_integer_width(bits: u16) {
    assert!((1..=128).contains(&bits), "integer width is 1..=128");
}

const fn unsigned_max(bits: u16) -> u128 {
    if bits == 128 {
        u128::MAX
    } else {
        (1_u128 << bits) - 1
    }
}

const fn signed_min_magnitude(bits: u16) -> u128 {
    1_u128 << (bits - 1)
}

const fn signed_max(bits: u16) -> u128 {
    signed_min_magnitude(bits) - 1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScalarIntegerInterval {
    lower: ScalarIntegerValue,
    upper: ScalarIntegerValue,
    domain: ScalarIntegerDomain,
}

impl ScalarIntegerInterval {
    pub fn new(
        lower: ScalarIntegerValue,
        upper: ScalarIntegerValue,
        domain: ScalarIntegerDomain,
    ) -> Self {
        assert!(lower <= upper, "integer interval bounds are ordered");
        assert!(
            domain.contains(lower) && domain.contains(upper),
            "integer interval bounds belong to their domain"
        );
        Self {
            lower,
            upper,
            domain,
        }
    }

    pub fn exact(value: ScalarIntegerValue, domain: ScalarIntegerDomain) -> Self {
        Self::new(value, value, domain)
    }

    pub const fn lower(self) -> ScalarIntegerValue {
        self.lower
    }

    pub const fn upper(self) -> ScalarIntegerValue {
        self.upper
    }

    pub const fn domain(self) -> ScalarIntegerDomain {
        self.domain
    }

    pub fn exact_value(self) -> Option<ScalarIntegerValue> {
        if self.lower == self.upper {
            Some(self.lower)
        } else {
            None
        }
    }

    /// The same values in `domain`, when every one of them belongs to it.
    pub fn in_domain(self, domain: ScalarIntegerDomain) -> Option<Self> {
        (domain.contains(self.lower) && domain.contains(self.upper))
            .then(|| Self::new(self.lower, self.upper, domain))
    }

    pub fn hull(self, other: Self) -> Option<Self> {
        (self.domain == other.domain).then(|| {
            Self::new(
                self.lower.min(other.lower),
                self.upper.max(other.upper),
                self.domain,
            )
        })
    }

    pub fn add_interval(self, other: Self) -> ScalarIntegerArithmetic {
        if matches!(self.domain, ScalarIntegerDomain::Unsigned { .. }) {
            return self.unsigned_add_interval(other);
        }
        self.binary_operation(other, ScalarIntegerValue::checked_add)
    }

    pub fn subtract_interval(self, other: Self) -> ScalarIntegerArithmetic {
        if self.domain != other.domain {
            return ScalarIntegerArithmetic::UnknownDomain;
        }
        if matches!(self.domain, ScalarIntegerDomain::Unsigned { .. }) {
            return self.unsigned_subtract_interval(other);
        }
        let Some(lower) = self.lower.checked_sub(other.upper) else {
            return ScalarIntegerArithmetic::MagnitudeExceeded;
        };
        let Some(upper) = self.upper.checked_sub(other.lower) else {
            return ScalarIntegerArithmetic::MagnitudeExceeded;
        };
        if !self.domain.contains(lower) || !self.domain.contains(upper) {
            return ScalarIntegerArithmetic::Overflow;
        }
        ScalarIntegerArithmetic::Interval(Self::new(lower, upper, self.domain))
    }

    pub fn widen(self, next: Self) -> ScalarIntegerWidening {
        if self.domain != next.domain {
            return ScalarIntegerWidening::UnknownDomain;
        }
        let expands_lower = next.lower < self.lower;
        let expands_upper = next.upper > self.upper;
        if !expands_lower && !expands_upper {
            return ScalarIntegerWidening::Interval(self);
        }
        let Some((domain_lower, domain_upper)) = self.domain.finite_bounds() else {
            return ScalarIntegerWidening::Unbounded;
        };
        ScalarIntegerWidening::Interval(Self::new(
            if expands_lower {
                domain_lower
            } else {
                self.lower
            },
            if expands_upper {
                domain_upper
            } else {
                self.upper
            },
            self.domain,
        ))
    }

    fn binary_operation(
        self,
        other: Self,
        operation: fn(ScalarIntegerValue, ScalarIntegerValue) -> Option<ScalarIntegerValue>,
    ) -> ScalarIntegerArithmetic {
        if self.domain != other.domain {
            return ScalarIntegerArithmetic::UnknownDomain;
        }
        let Some(lower) = operation(self.lower, other.lower) else {
            return ScalarIntegerArithmetic::MagnitudeExceeded;
        };
        let Some(upper) = operation(self.upper, other.upper) else {
            return ScalarIntegerArithmetic::MagnitudeExceeded;
        };
        if !self.domain.contains(lower) || !self.domain.contains(upper) {
            return ScalarIntegerArithmetic::Overflow;
        }
        ScalarIntegerArithmetic::Interval(Self::new(lower, upper, self.domain))
    }

    fn unsigned_add_interval(self, other: Self) -> ScalarIntegerArithmetic {
        if self.domain != other.domain {
            return ScalarIntegerArithmetic::UnknownDomain;
        }
        let ScalarIntegerDomain::Unsigned { bits } = self.domain else {
            unreachable!("unsigned interval helper requires an unsigned domain");
        };
        let exact = self.lower == self.upper && other.lower == other.upper;
        let lower = self.lower.checked_add(other.lower);
        let upper = self.upper.checked_add(other.upper);
        if let (Some(lower), Some(upper)) = (lower, upper)
            && self.domain.contains(lower)
            && self.domain.contains(upper)
        {
            return ScalarIntegerArithmetic::Interval(Self::new(lower, upper, self.domain));
        }
        if exact {
            let value = unsigned_wrapped_add(self.lower.magnitude(), other.lower.magnitude(), bits);
            return ScalarIntegerArithmetic::Interval(Self::exact(
                ScalarIntegerValue::unsigned(value),
                self.domain,
            ));
        }
        ScalarIntegerArithmetic::Interval(Self::new(
            ScalarIntegerValue::unsigned(0),
            ScalarIntegerValue::unsigned(unsigned_max(bits)),
            self.domain,
        ))
    }

    fn unsigned_subtract_interval(self, other: Self) -> ScalarIntegerArithmetic {
        let ScalarIntegerDomain::Unsigned { bits } = self.domain else {
            unreachable!("unsigned interval helper requires an unsigned domain");
        };
        let exact = self.lower == self.upper && other.lower == other.upper;
        let lower = self.lower.checked_sub(other.upper);
        let upper = self.upper.checked_sub(other.lower);
        if let (Some(lower), Some(upper)) = (lower, upper)
            && self.domain.contains(lower)
            && self.domain.contains(upper)
        {
            return ScalarIntegerArithmetic::Interval(Self::new(lower, upper, self.domain));
        }
        if exact {
            let value = unsigned_wrapped_sub(self.lower.magnitude(), other.lower.magnitude(), bits);
            return ScalarIntegerArithmetic::Interval(Self::exact(
                ScalarIntegerValue::unsigned(value),
                self.domain,
            ));
        }
        ScalarIntegerArithmetic::Interval(Self::new(
            ScalarIntegerValue::unsigned(0),
            ScalarIntegerValue::unsigned(unsigned_max(bits)),
            self.domain,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarIntegerArithmetic {
    Interval(ScalarIntegerInterval),
    Overflow,
    MagnitudeExceeded,
    UnknownDomain,
}

pub fn unsigned_wrapped_add(left: u128, right: u128, bits: u16) -> u128 {
    let value = left.wrapping_add(right);
    if bits == 128 {
        value
    } else {
        value & unsigned_max(bits)
    }
}

fn unsigned_wrapped_sub(left: u128, right: u128, bits: u16) -> u128 {
    let value = left.wrapping_sub(right);
    if bits == 128 {
        value
    } else {
        value & unsigned_max(bits)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarIntegerWidening {
    Interval(ScalarIntegerInterval),
    Unbounded,
    UnknownDomain,
}

/// One bound of a floating range. The value is never NaN; infinities are
/// ordinary bounds. Negative zero is stored as positive zero, because IEEE
/// comparison does not distinguish them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScalarFloatBound {
    bits: u64,
    inclusive: bool,
}

impl ScalarFloatBound {
    pub fn new(value: f64, inclusive: bool) -> Self {
        assert!(!value.is_nan(), "a floating bound is never NaN");
        let value = if value == 0.0 { 0.0 } else { value };
        Self {
            bits: value.to_bits(),
            inclusive,
        }
    }

    pub fn value(self) -> f64 {
        f64::from_bits(self.bits)
    }

    pub const fn inclusive(self) -> bool {
        self.inclusive
    }

    /// The stricter of two lower bounds: the larger value, and at one value
    /// the exclusive bound.
    fn tighter_lower(self, other: Self) -> Self {
        match self.value().total_cmp(&other.value()) {
            Ordering::Greater => self,
            Ordering::Less => other,
            Ordering::Equal if self.inclusive => other,
            Ordering::Equal => self,
        }
    }

    fn tighter_upper(self, other: Self) -> Self {
        match self.value().total_cmp(&other.value()) {
            Ordering::Less => self,
            Ordering::Greater => other,
            Ordering::Equal if self.inclusive => other,
            Ordering::Equal => self,
        }
    }

    fn looser_lower(self, other: Self) -> Self {
        if self.tighter_lower(other) == self {
            other
        } else {
            self
        }
    }

    fn looser_upper(self, other: Self) -> Self {
        if self.tighter_upper(other) == self {
            other
        } else {
            self
        }
    }
}

/// The values one floating scalar can hold: a possibly empty ordered range of
/// non-NaN values, and whether NaN is also possible. At least one part is
/// nonempty. An exclusive bound is exact: the range holds every real number
/// strictly beyond it, so no rounding to a neighboring float is involved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScalarFloatRange {
    ordered: Option<(ScalarFloatBound, ScalarFloatBound)>,
    nan: bool,
}

impl ScalarFloatRange {
    /// `None` when both parts are empty.
    pub fn new(ordered: Option<(ScalarFloatBound, ScalarFloatBound)>, nan: bool) -> Option<Self> {
        let ordered =
            ordered.filter(
                |(lower, upper)| match lower.value().total_cmp(&upper.value()) {
                    Ordering::Less => true,
                    Ordering::Equal => lower.inclusive && upper.inclusive,
                    Ordering::Greater => false,
                },
            );
        (ordered.is_some() || nan).then_some(Self { ordered, nan })
    }

    pub fn exact(value: f64) -> Self {
        let bound = ScalarFloatBound::new(value, true);
        Self {
            ordered: Some((bound, bound)),
            nan: false,
        }
    }

    /// Every value of an IEEE binary floating type, including NaN.
    pub fn any() -> Self {
        Self {
            ordered: Some((
                ScalarFloatBound::new(f64::NEG_INFINITY, true),
                ScalarFloatBound::new(f64::INFINITY, true),
            )),
            nan: true,
        }
    }

    pub const fn ordered(self) -> Option<(ScalarFloatBound, ScalarFloatBound)> {
        self.ordered
    }

    pub const fn may_be_nan(self) -> bool {
        self.nan
    }

    pub fn exact_value(self) -> Option<f64> {
        match self.ordered {
            Some((lower, upper)) if !self.nan && lower == upper => Some(lower.value()),
            _ => None,
        }
    }

    pub fn hull(self, other: Self) -> Self {
        let ordered = match (self.ordered, other.ordered) {
            (Some((a_lower, a_upper)), Some((b_lower, b_upper))) => {
                Some((a_lower.looser_lower(b_lower), a_upper.looser_upper(b_upper)))
            }
            (Some(range), None) | (None, Some(range)) => Some(range),
            (None, None) => None,
        };
        Self {
            ordered,
            nan: self.nan || other.nan,
        }
    }

    /// The ordered part intersected with `[lower, upper]`, when nonempty.
    fn intersect(
        self,
        lower: ScalarFloatBound,
        upper: ScalarFloatBound,
    ) -> Option<(ScalarFloatBound, ScalarFloatBound)> {
        let (current_lower, current_upper) = self.ordered?;
        let range = (
            current_lower.tighter_lower(lower),
            current_upper.tighter_upper(upper),
        );
        Self::new(Some(range), false).and_then(|range| range.ordered)
    }

    /// Refine by `self relation constant` holding (`truth`) or failing. An
    /// ordered comparison with NaN is false, so the true arm excludes NaN and
    /// the false arm keeps it beside the negated relation's ordered values.
    pub fn refine_order(
        self,
        relation: IntegerComparison,
        constant: f64,
        truth: bool,
    ) -> Option<Self> {
        let relation = if truth { relation } else { relation.negate() };
        let infinity = ScalarFloatBound::new(f64::INFINITY, true);
        let negative_infinity = ScalarFloatBound::new(f64::NEG_INFINITY, true);
        let (lower, upper) = match relation {
            IntegerComparison::LessThan => {
                (negative_infinity, ScalarFloatBound::new(constant, false))
            }
            IntegerComparison::LessThanOrEqual => {
                (negative_infinity, ScalarFloatBound::new(constant, true))
            }
            IntegerComparison::GreaterThan => (ScalarFloatBound::new(constant, false), infinity),
            IntegerComparison::GreaterThanOrEqual => {
                (ScalarFloatBound::new(constant, true), infinity)
            }
        };
        Self::new(self.intersect(lower, upper), self.nan && !truth)
    }

    /// Refine by `self == constant` holding (`equal`) or failing. NaN equals
    /// nothing. An excluded constant is removed only at an inclusive bound,
    /// because a range cannot represent an interior hole.
    pub fn refine_equality(self, constant: f64, equal: bool) -> Option<Self> {
        let bound = ScalarFloatBound::new(constant, true);
        if equal {
            return Self::new(self.intersect(bound, bound), false);
        }
        let excluded = ScalarFloatBound::new(constant, false);
        let ordered = self.ordered.map(|(lower, upper)| {
            (
                if lower == bound { excluded } else { lower },
                if upper == bound { excluded } else { upper },
            )
        });
        Self::new(ordered, self.nan)
    }

    /// Refine by the value being NaN (`nan`) or not.
    pub fn refine_nan(self, nan: bool) -> Option<Self> {
        if nan {
            Self::new(None, self.nan)
        } else {
            Self::new(self.ordered, false)
        }
    }
}

/// `2^bits` as an exact binary64 value.
pub fn power_of_two(bits: u32) -> f64 {
    assert!(bits < 64, "exact float thresholds are below 2^64");
    (1_u64 << bits) as f64
}

/// The exact floating range of an integer interval whose bounds lie within
/// `2^exact_bits`, where every integer converts to a float without rounding.
pub fn integer_as_float(
    interval: ScalarIntegerInterval,
    exact_bits: u32,
) -> Option<ScalarFloatRange> {
    let bound = |value: ScalarIntegerValue| {
        (value.magnitude() <= 1_u128 << exact_bits).then(|| {
            let magnitude = value.magnitude() as f64;
            ScalarFloatBound::new(
                if value.negative() {
                    -magnitude
                } else {
                    magnitude
                },
                true,
            )
        })
    };
    ScalarFloatRange::new(
        Some((bound(interval.lower())?, bound(interval.upper())?)),
        false,
    )
}

/// The binary64 value of an integer constant that is also exactly a binary32
/// value. Comparing a floating operand with such a constant is exact in every
/// language: whichever format the constant converts to, it does not round.
pub fn binary32_exact_integer(value: ScalarIntegerValue) -> Option<f64> {
    let magnitude = value.magnitude();
    let significant_bits = if magnitude == 0 {
        0
    } else {
        128 - magnitude.leading_zeros() - magnitude.trailing_zeros()
    };
    (significant_bits <= 24).then(|| {
        let magnitude = magnitude as f64;
        if value.negative() {
            -magnitude
        } else {
            magnitude
        }
    })
}

/// Whether comparing any integer operand with the floating `constant` has
/// the mathematical outcome. The integer converts to the constant's format.
/// A format with a `p`-bit significand converts every integer within `2^p`
/// exactly and rounds larger ones monotonically to values of magnitude at
/// least `2^p`, so their order against a constant below `2^p` is unchanged.
/// A constant that is exactly binary32 may be a binary32 literal (as in
/// Java), so it must lie below `2^24`; any other constant is binary64.
pub fn float_constant_compares_integers_exactly(constant: f64) -> bool {
    let magnitude = constant.abs();
    magnitude < power_of_two(24)
        || (f64::from(constant as f32) != constant && magnitude < power_of_two(53))
}

/// The integer a float constant equals, when it is an integer within 2^53.
pub fn float_as_integer(value: f64) -> Option<ScalarIntegerValue> {
    (value.fract() == 0.0 && value.abs() <= power_of_two(53))
        .then(|| ScalarIntegerValue::new(value < 0.0, value.abs() as u128))
}

/// How one binding stores a number. Semantic values carry binding identity
/// independently of type, so a language consumer supplies this from the same
/// source snapshot, the way it supplies entry facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScalarBindingType {
    /// A fixed-width integer binding. An integer write takes this domain, and
    /// a value outside it is not representable here and becomes unknown.
    MachineInteger(ScalarIntegerDomain),
    /// A built-in integer binding whose width and signedness the language
    /// infers from later uses, as Rust does for an unsuffixed literal. Only
    /// an exact value that every integer type can represent is kept: 0
    /// through 127. Any other value, range, or arithmetic fact can change
    /// with the inferred width or an overflowing-literal wrap, so it becomes
    /// unknown. There is no static domain: a guard cannot assume a width.
    InferredInteger,
    /// An IEEE binary64 binding. An integer write within 2^53 converts
    /// exactly to a floating range; a larger one may round and is unknown.
    Binary64,
    /// An IEEE binary32 binding, whose exact integers span 2^24.
    Binary32,
    /// A dynamically typed binding whose numbers are binary64, as in
    /// JavaScript. Integer facts stay exact only within 2^53; every other
    /// fact is stored unchanged.
    DynamicBinary64,
    /// A statically typed Boolean binding, which holds no number.
    Boolean,
    /// A binding whose numeric representation the producer did not
    /// establish. A number stored in it is unknown, because its width and
    /// conversion decide what arithmetic on it yields; nil and Boolean facts
    /// are kept.
    UnknownNumeric,
}

/// Numeric typing for one procedure's bindings: explicit per-value types and
/// an optional type for every other local or parameter.
#[derive(Debug, Clone, Default)]
pub struct ScalarTyping {
    bindings: HashMap<ValueId, ScalarBindingType>,
    default_binding: Option<ScalarBindingType>,
}

impl ScalarTyping {
    pub fn with_bindings(bindings: impl IntoIterator<Item = (ValueId, ScalarBindingType)>) -> Self {
        Self {
            bindings: bindings.into_iter().collect(),
            default_binding: None,
        }
    }

    /// Every local and parameter is a JavaScript-style binary64 number
    /// whenever it holds a number.
    /// Give every local and parameter without an explicit type `binding_type`.
    pub fn with_default(self, binding_type: ScalarBindingType) -> Self {
        Self {
            default_binding: Some(binding_type),
            ..self
        }
    }

    /// The explicitly typed bindings, excluding the default binding type.
    pub fn explicit_bindings(&self) -> &HashMap<ValueId, ScalarBindingType> {
        &self.bindings
    }

    pub fn dynamic_binary64() -> Self {
        Self {
            bindings: HashMap::default(),
            default_binding: Some(ScalarBindingType::DynamicBinary64),
        }
    }

    pub fn binding_type(
        &self,
        semantics: &ProcedureSemantics,
        target: ValueId,
    ) -> Option<ScalarBindingType> {
        self.bindings.get(&target).copied().or_else(|| {
            self.default_binding.filter(|_| {
                semantics.value(target).is_some_and(|value| {
                    matches!(
                        value.kind,
                        SemanticValueKind::Local | SemanticValueKind::Parameter { .. }
                    )
                })
            })
        })
    }

    /// The fact `target` holds after storing a value described by `fact`.
    pub fn store(
        &self,
        semantics: &ProcedureSemantics,
        target: ValueId,
        fact: ScalarFact,
    ) -> ScalarFact {
        self.binding_type(semantics, target)
            .map_or(fact, |binding_type| binding_type.store(fact))
    }
}

impl ScalarBindingType {
    /// Every value a binding of this statically typed representation can
    /// hold. A dynamically typed binding can hold anything, so it has none.
    pub fn static_domain(self) -> Option<ScalarFact> {
        match self {
            ScalarBindingType::MachineInteger(domain) => {
                let (lower, upper) = domain
                    .finite_bounds()
                    .expect("machine integer domains are finite");
                Some(ScalarFact::Integer(ScalarIntegerInterval::new(
                    lower, upper, domain,
                )))
            }
            ScalarBindingType::Binary64 | ScalarBindingType::Binary32 => {
                Some(ScalarFact::Float(ScalarFloatRange::any()))
            }
            ScalarBindingType::Boolean => Some(ScalarFact::EitherBoolean),
            ScalarBindingType::DynamicBinary64
            | ScalarBindingType::InferredInteger
            | ScalarBindingType::UnknownNumeric => None,
        }
    }

    /// Whether `predicate` tests a value of this type as that type, so a
    /// decided guard has an operand within [`Self::static_domain`].
    pub fn tested_by(self, semantics: &ProcedureSemantics, predicate: GuardPredicate) -> bool {
        match self {
            ScalarBindingType::Boolean => matches!(predicate, GuardPredicate::Truthy { .. }),
            _ => numeric_predicate(semantics, predicate),
        }
    }

    /// The fact a binding of this type holds after storing a value described
    /// by `fact`.
    pub fn store(self, fact: ScalarFact) -> ScalarFact {
        match (self, fact) {
            (ScalarBindingType::MachineInteger(domain), ScalarFact::Integer(interval)) => interval
                .in_domain(domain)
                .map_or(ScalarFact::Unknown, ScalarFact::Integer),
            (
                ScalarBindingType::MachineInteger(_),
                ScalarFact::Float(_) | ScalarFact::NonExactInteger,
            ) => ScalarFact::Unknown,
            (ScalarBindingType::Binary64, ScalarFact::Integer(interval)) => {
                integer_as_float(interval, 53).map_or(ScalarFact::Unknown, ScalarFact::Float)
            }
            (ScalarBindingType::Binary32, ScalarFact::Integer(interval)) => {
                integer_as_float(interval, 24).map_or(ScalarFact::Unknown, ScalarFact::Float)
            }
            (
                ScalarBindingType::Binary64 | ScalarBindingType::Binary32,
                ScalarFact::NonExactInteger,
            ) => ScalarFact::Unknown,
            (ScalarBindingType::DynamicBinary64, ScalarFact::Integer(interval)) => interval
                .in_domain(ScalarIntegerDomain::signed(54))
                .map_or(ScalarFact::Unknown, ScalarFact::Integer),
            (ScalarBindingType::DynamicBinary64, ScalarFact::NonExactInteger) => {
                ScalarFact::Unknown
            }
            (ScalarBindingType::InferredInteger, ScalarFact::Integer(interval)) => interval
                .exact_value()
                .filter(|value| !value.negative() && value.magnitude() <= 127)
                .map_or(ScalarFact::Unknown, |_| ScalarFact::Integer(interval)),
            (
                ScalarBindingType::InferredInteger,
                ScalarFact::NonExactInteger | ScalarFact::Float(_),
            ) => ScalarFact::Unknown,
            (
                ScalarBindingType::UnknownNumeric,
                ScalarFact::Integer(_) | ScalarFact::NonExactInteger | ScalarFact::Float(_),
            ) => ScalarFact::Unknown,
            (
                ScalarBindingType::Boolean,
                ScalarFact::Integer(_) | ScalarFact::NonExactInteger | ScalarFact::Float(_),
            ) => ScalarFact::Unknown,
            (_, ScalarFact::Unconstrained) => ScalarFact::Unconstrained,
            _ => fact,
        }
    }
}

/// One finite scalar statement at a program point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScalarFact {
    /// The point or value has no executable incoming path.
    Unreachable,
    Nil,
    NonNil,
    /// A complete join contains both nil and non-nil paths.
    MaybeNil,
    True,
    False,
    EitherBoolean,
    Integer(ScalarIntegerInterval),
    NonExactInteger,
    /// A number whose values are exactly the members of this range, compared
    /// by IEEE order.
    Float(ScalarFloatRange),
    /// A value whose language truth test is true. The solver produces it only
    /// where that test runs no user code, so testing the same value again
    /// cannot answer differently.
    Truthy,
    /// A value whose language truth test is false, under the same condition
    /// as [`Self::Truthy`].
    Falsy,
    /// Every value in the binding's static domain is possible, with no
    /// transfer or guard having constrained or lost information. A guard
    /// arm therefore never leaves a value unconstrained.
    Unconstrained,
    /// A transfer lost required structured information or an operation is
    /// outside the bounded scalar vocabulary.
    Unknown,
}

impl ScalarFact {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Nil => "nil",
            Self::NonNil => "non_nil",
            Self::MaybeNil => "maybe_nil",
            Self::True => "true",
            Self::False => "false",
            Self::EitherBoolean => "either_boolean",
            Self::Integer(interval) if interval.exact_value().is_some() => "exact_integer",
            Self::Integer(_) => "integer_interval",
            Self::NonExactInteger => "non_exact_integer",
            Self::Float(range) if range.exact_value().is_some() => "exact_float",
            Self::Float(_) => "float_range",
            Self::Truthy => "truthy",
            Self::Falsy => "falsy",
            Self::Unconstrained => "unconstrained",
            Self::Unknown => "unknown",
        }
    }

    pub fn join(self, other: Self) -> Self {
        use ScalarFact::{
            EitherBoolean, False, Float, Integer, MaybeNil, Nil, NonExactInteger, NonNil, True,
            Unconstrained, Unknown, Unreachable,
        };
        match (self, other) {
            (Unreachable, value) | (value, Unreachable) => value,
            (left, right) if left == right => left,
            (Unconstrained, Unknown) | (Unknown, Unconstrained) => Unknown,
            (Unconstrained, _) | (_, Unconstrained) => Unconstrained,
            (Nil, NonNil | MaybeNil) | (NonNil, Nil | MaybeNil) | (MaybeNil, Nil | NonNil) => {
                MaybeNil
            }
            (True, False | EitherBoolean)
            | (False, True | EitherBoolean)
            | (EitherBoolean, True | False) => EitherBoolean,
            (Integer(left), Integer(right)) => left.hull(right).map_or(NonExactInteger, Integer),
            (Integer(_), NonExactInteger) | (NonExactInteger, Integer(_)) => NonExactInteger,
            (Float(left), Float(right)) => Float(left.hull(right)),
            // An integer joins a floating value as the same real numbers
            // only while each of them is exactly a binary64 value.
            (Integer(integer), Float(float)) | (Float(float), Integer(integer)) => {
                integer_as_float(integer, 53).map_or(Unknown, |integer| Float(integer.hull(float)))
            }
            // Complementary truth arms are not the whole domain again: either
            // arm may carry a constraint the lattice could not state.
            _ => Unknown,
        }
    }

    /// Join `other` into `self` and give up an integer bound that still moves.
    ///
    /// Every other part of this lattice has finite height, so widening them
    /// is the ordinary join. A floating range has finite height too: without
    /// floating arithmetic its bounds come only from procedure constants,
    /// infinities, and bounds of integer facts, which widen themselves. Only
    /// an integer interval can grow one value per loop iteration, so a bound
    /// that the join expanded jumps to its machine
    /// domain's bound, and a value whose domain has no finite bound becomes a
    /// non-exact integer. Both outcomes are reached only through this
    /// operation, which is what makes the derivation finite.
    pub fn widen(self, other: Self) -> Self {
        let joined = self.join(other);
        let (Self::Integer(current), Self::Integer(joined)) = (self, joined) else {
            return joined;
        };
        match current.widen(joined) {
            ScalarIntegerWidening::Interval(widened) => Self::Integer(widened),
            ScalarIntegerWidening::Unbounded | ScalarIntegerWidening::UnknownDomain => {
                Self::NonExactInteger
            }
        }
    }
}

/// Whether a predicate compares its operand as a number.
pub fn numeric_predicate(semantics: &ProcedureSemantics, predicate: GuardPredicate) -> bool {
    match predicate {
        GuardPredicate::OrderedIntegerComparison { .. }
        | GuardPredicate::OrderedFloatComparison { .. }
        | GuardPredicate::NanComparison { .. } => true,
        GuardPredicate::ConstantEquality { constant, .. } => matches!(
            intrinsic_fact(semantics, constant),
            ScalarFact::Integer(_) | ScalarFact::Float(_)
        ),
        _ => false,
    }
}

pub fn intrinsic_fact(semantics: &ProcedureSemantics, value: ValueId) -> ScalarFact {
    let value = semantics
        .value(value)
        .expect("validated scalar value resolves in its procedure");
    match value.kind {
        SemanticValueKind::Null => ScalarFact::Nil,
        SemanticValueKind::Boolean(true) => ScalarFact::True,
        SemanticValueKind::Boolean(false) => ScalarFact::False,
        SemanticValueKind::UnsignedInteger(value) => {
            ScalarFact::Integer(ScalarIntegerInterval::exact(
                ScalarIntegerValue::unsigned(value),
                ScalarIntegerDomain::Mathematical,
            ))
        }
        SemanticValueKind::SignedInteger(value) => {
            ScalarFact::Integer(ScalarIntegerInterval::exact(
                ScalarIntegerValue::new(value < 0, value.unsigned_abs()),
                ScalarIntegerDomain::Mathematical,
            ))
        }
        SemanticValueKind::FloatingPoint { bits } => {
            ScalarFact::Float(ScalarFloatRange::exact(f64::from_bits(bits)))
        }
        SemanticValueKind::Address => ScalarFact::NonNil,
        _ if semantics
            .allocations()
            .iter()
            .any(|allocation| allocation.result == value.id) =>
        {
            ScalarFact::NonNil
        }
        _ => ScalarFact::Unreachable,
    }
}
