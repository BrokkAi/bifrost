//! The structural fact values a language spec produces.
//!
//! The language-owned fact rows live here with the vocabulary and spec trait;
//! the snapshot codec and `FileFacts` container stay in
//! `brokk-bifrost-analysis` with the extraction engine.

use crate::analyzer::source_facts::SourceOccurrenceId;
use crate::analyzer::structural::callable::CallSiteFacts;
use crate::analyzer::structural::kinds::{NormalizedKind, Role};
use crate::analyzer::structural::occurrences::OccurrenceRole;
use crate::compact_graph::CompactRows;
use serde::{Deserialize, Serialize};

/// A byte span into the file's source text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start_byte: usize,
    pub end_byte: usize,
}

/// The semantic operator name, preserving source text for ordinary operators.
pub fn operator_name<'a>(canonical: Option<&'a str>, text: &'a str) -> &'a str {
    canonical.unwrap_or(text)
}

/// Exact Python-style integer-literal information. `decimal` is retained when
/// its canonical spelling fits the query value limit; `low_bits` always
/// preserves the lowest 32 bits for mask predicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegerLiteralValue {
    pub decimal: Option<String>,
    pub low_bits: u32,
    /// Whether the decoded magnitude is negative. The magnitude stays in
    /// `decimal` so the existing bounded decimal contract remains stable.
    #[serde(default)]
    pub negative: bool,
}

impl IntegerLiteralValue {
    /// Apply a grammar-backed unary minus to this decoded magnitude.
    /// Negative zero has the same canonical identity as zero.
    pub fn negated(mut self) -> Self {
        if self.decimal.as_deref() == Some("0") {
            return self;
        }
        self.negative = true;
        self.low_bits = 0u32.wrapping_sub(self.low_bits);
        self
    }

    /// The canonical signed decimal identity, when the magnitude was small
    /// enough for the query-value bound.
    pub fn signed_decimal(&self) -> Option<String> {
        self.decimal.as_ref().map(|decimal| {
            if self.negative {
                format!("-{decimal}")
            } else {
                decimal.clone()
            }
        })
    }
}

// Keep in sync with RQL's MAX_STRING_PREDICATE_LENGTH.
const MAX_QUERYABLE_INTEGER_DECIMAL_LENGTH: usize = 4096;

/// Maximum decimal scratch length for a source spelling of `source_bytes`.
/// A base-36 digit adds at most two decimal digits; one extra slot holds zero.
pub fn integer_literal_decimal_capacity(source_bytes: usize) -> Option<usize> {
    source_bytes
        .checked_mul(2)?
        .checked_add(1)
        .map(|bytes| bytes.min(MAX_QUERYABLE_INTEGER_DECIMAL_LENGTH + 2))
}

/// Decode the digit sequence of a non-negative integer literal.
///
/// Language adapters own the grammar-specific work of selecting the radix,
/// removing a language's suffix, and deciding whether the token is an integer.
/// Once those choices are made, the decimal spelling and low-bit projection
/// are the same for every language. Keeping the conversion here prevents
/// adapters from drifting on large values or digit separators.
pub fn decode_integer_literal_digits(radix: u32, digits: &[u8]) -> Option<IntegerLiteralValue> {
    assert!((2..=36).contains(&radix));

    // Larger canonical values remain useful for low-bit predicates but cannot
    // be named by an exact-value query.
    let capacity = integer_literal_decimal_capacity(digits.len())?;
    let mut decimal_digits = Vec::with_capacity(capacity);
    decimal_digits.push(0u8);
    let mut digit_count = 0usize;
    let mut low_bits = 0u32;
    let mut retain_decimal = true;
    for &byte in digits {
        if byte == b'_' {
            continue;
        }
        let digit = char::from(byte).to_digit(radix)?;
        digit_count += 1;

        let next =
            (u64::from(low_bits) * u64::from(radix) + u64::from(digit)) & u64::from(u32::MAX);
        low_bits = u32::try_from(next).expect("masked integer literal bits fit in u32");

        if retain_decimal {
            let mut carry = digit;
            for decimal_digit in &mut decimal_digits {
                let expanded = u32::from(*decimal_digit) * radix + carry;
                *decimal_digit =
                    u8::try_from(expanded % 10).expect("decimal digit remains below ten");
                carry = expanded / 10;
            }
            while carry != 0 {
                decimal_digits.push(u8::try_from(carry % 10).expect("decimal digit fits"));
                carry /= 10;
            }
            if decimal_digits.len() > MAX_QUERYABLE_INTEGER_DECIMAL_LENGTH {
                decimal_digits.clear();
                retain_decimal = false;
            }
        }
    }
    if digit_count == 0 {
        return None;
    }

    let decimal = retain_decimal.then(|| {
        let mut decimal = String::with_capacity(decimal_digits.len());
        decimal.extend(
            decimal_digits
                .iter()
                .rev()
                .map(|digit| char::from(b'0' + *digit)),
        );
        decimal
    });
    Some(IntegerLiteralValue {
        decimal,
        low_bits,
        negative: false,
    })
}

#[cfg(test)]
mod integer_literal_tests {
    use super::decode_integer_literal_digits;

    #[test]
    fn decimal_digit_cap_preserves_low_bits_for_large_base36() {
        let digits = vec![b'z'; 2700];
        let value = decode_integer_literal_digits(36, &digits).expect("valid base-36 digits");
        let expected = digits
            .iter()
            .fold(0u32, |bits, _| bits.wrapping_mul(36).wrapping_add(35));
        assert_eq!(value.decimal, None);
        assert_eq!(value.low_bits, expected);
    }

    #[test]
    fn retained_estimate_includes_nested_structural_fact_allocations() {
        use super::*;
        use crate::analyzer::structural::callable::{
            CalleeProvenance, CalleeProvenanceFact, CalleeTypeShape,
        };
        use crate::compact_graph::CompactRowsBuilder;
        let node = NormalizedNode {
            kind: NormalizedKind::Call,
            secondary_kind: None,
            boolean_value: None,
            parenthesized: None,
            assignment_shape: None,
            integer_literal_value: None,
            duplicate_key: None,
            is_async: None,
            unsafe_context: None,
            declaration_attributes: None,
            string_value: None,
            construct: None,
            occurrence: SourceOccurrenceId::new(0),
            parent: None,
            name: None,
            extra_names: Vec::new(),
            subtree_end: 1,
            call_site: None,
        };
        let mut roles = CompactRowsBuilder::with_capacity(1, 0);
        roles.finish_row();
        let mut occurrences = CompactRowsBuilder::with_capacity(1, 0);
        occurrences.finish_row();
        let mut rows =
            StructuralFactRows::new(vec![node], roles.finish(), occurrences.finish(), Vec::new());
        let before = rows.estimated_bytes();
        let mut modifier = String::with_capacity(32);
        modifier.push_str("async");
        let mut kind = String::with_capacity(48);
        kind.push_str("class");
        let mut modifiers = Vec::with_capacity(4);
        modifiers.push(modifier);
        let mut path = String::with_capacity(64);
        path.push_str("Trait");
        let mut bounds = Vec::with_capacity(3);
        bounds.push(path);
        let expected = (modifiers.capacity() * std::mem::size_of::<String>()
            + modifiers[0].capacity()
            + kind.capacity()
            + bounds.capacity() * std::mem::size_of::<String>()
            + bounds[0].capacity()) as u64;
        rows.nodes[0].declaration_attributes = Some(DeclarationAttributes {
            modifiers,
            type_kind: Some(kind),
        });
        let mut call = CallSiteFacts::unrefined();
        call.callee_provenance = Some(CalleeProvenanceFact {
            provenance: CalleeProvenance::Declared,
            supplier: None,
            shape: CalleeTypeShape::Nominal,
            bounds,
        });
        rows.nodes[0].call_site = Some(call);
        assert_eq!(rows.estimated_bytes() - before, expected);
    }
}

impl Span {
    pub fn text<'a>(&self, source: &'a str) -> &'a str {
        source.get(self.start_byte..self.end_byte).unwrap_or("")
    }
}

/// How an argument supplies its value to a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ArgumentMode {
    Plain = 0,
    Spread = 1,
    Ref = 2,
    Out = 3,
    In = 4,
}

impl ArgumentMode {
    pub const fn is_spread(self) -> bool {
        matches!(self, Self::Spread)
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Plain),
            1 => Some(Self::Spread),
            2 => Some(Self::Ref),
            3 => Some(Self::Out),
            4 => Some(Self::In),
            _ => None,
        }
    }
}

/// One role edge from a fact to a sub-node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleTarget {
    pub canonical_operator: Option<&'static str>,
    pub role: Role,
    pub mode: ArgumentMode,
    /// For [`Role::Kwarg`]: the span of the keyword name (`shell` in
    /// `run(cmd, shell=True)`). `None` for every other role.
    pub keyword: Option<SourceOccurrenceId>,
    /// The target's fact id when the target node is itself normalized
    /// (an identifier, literal, field access, lambda, ...). `None` when the
    /// target expression has no normalized kind; kind-constrained sub-patterns
    /// then fail while name/text/capture still work off `span`.
    pub node: Option<u32>,
    /// Full span of the target node.
    pub occurrence: SourceOccurrenceId,
    /// The derived name span, when the language spec can identify one from
    /// AST fields (rightmost component for qualified callees, the identifier
    /// itself for simple ones).
    pub name: Option<SourceOccurrenceId>,
}

/// Source-written declaration attributes, captured while the parser tree is live.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarationAttributes {
    pub modifiers: Vec<String>,
    pub type_kind: Option<String>,
}

/// One normalized node occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedNode {
    pub kind: NormalizedKind,
    /// Optional orthogonal normalized kind this fact also satisfies alongside
    /// `kind` (for example, an initialized Rust `const_item` or `static_item`
    /// whose primary kind is `Assignment` and which is also a `Declaration`).
    pub secondary_kind: Option<NormalizedKind>,
    /// Exact language-neutral value for a boolean-literal fact. `None` for
    /// every other kind and for adapters that do not support this axis.
    pub boolean_value: Option<bool>,
    /// Whether a string-literal expression is enclosed by one or more
    /// parenthesized-expression nodes, when its adapter publishes this fact.
    pub parenthesized: Option<bool>,
    /// Direct tuple/list assignment shape when both sides are supported
    /// sequence forms.
    pub assignment_shape: Option<AssignmentShape>,
    /// Exact value and low permission bits for an integer literal.
    pub integer_literal_value: Option<IntegerLiteralValue>,
    /// Whether this Python dictionary entry's key repeats an earlier key by
    /// decoded literal value. `None` means the adapter could not answer.
    pub duplicate_key: Option<bool>,
    /// AST-backed async modifier for a callable fact. `None` means this
    /// adapter cannot answer the property for this node.
    pub is_async: Option<bool>,
    /// Rust call-site unsafe context; absent on other kinds and languages.
    pub unsafe_context: Option<bool>,
    pub declaration_attributes: Option<DeclarationAttributes>,
    /// Decoded value of a string-literal expression, when the adapter can
    /// classify its complete source spelling. `None` for other kinds or when
    /// the adapter does not support this axis.
    pub string_value: Option<String>,
    /// Grammar-backed source construct used by semantic generator rules.
    pub construct: Option<String>,
    pub occurrence: SourceOccurrenceId,
    /// Nearest enclosing normalized node, forming the containment chain used
    /// by `inside` / `not_inside` / `has`.
    pub parent: Option<u32>,
    /// The fact's own name span (declared identifier for declarations, the
    /// callee name for calls, field name for field accesses, ...).
    pub name: Option<SourceOccurrenceId>,
    /// Additional bound name spans on a multi-name binding fact (for example,
    /// `second` in Go `var first, second int`, Scala `val a, b = 1`, Kotlin
    /// `val (a, b) = pair`, JS/TS destructuring, or Rust `let (a, b) = pair`).
    /// Empty for single-name facts.
    pub extra_names: Vec<SourceOccurrenceId>,
    /// One-past-the-end fact id for this fact's normalized subtree. Facts are
    /// stored in pre-order, so descendants are exactly
    /// `(self_id + 1)..subtree_end`.
    pub subtree_end: u32,
    /// What the language spec's grammar says about this call site (#1478):
    /// refined call kind, argument-shape coverage, and whether the site
    /// continues its callee's argument-list sequence. Always `None` for a
    /// node that does not satisfy [`NormalizedKind::Call`], and `None` for a
    /// call whose adapter does not refine call sites — the derivation layer then
    /// keeps the receiver-derived baseline rather than guessing.
    pub call_site: Option<CallSiteFacts>,
}

impl NormalizedNode {
    /// Every normalized kind this fact directly carries: its primary kind
    /// followed by its optional secondary kind.
    pub fn kinds(&self) -> impl Iterator<Item = NormalizedKind> {
        std::iter::once(self.kind).chain(self.secondary_kind)
    }

    /// Single owner for deciding whether this fact satisfies `query_kind`.
    pub fn satisfies_kind(&self, query_kind: NormalizedKind) -> bool {
        self.kinds().any(|kind| kind.satisfies(query_kind))
    }

    /// Single owner for every name occurrence bound by this fact, in source
    /// order: primary `name` followed by `extra_names`.
    pub fn name_occurrences(&self) -> impl Iterator<Item = SourceOccurrenceId> + '_ {
        self.name
            .into_iter()
            .chain(self.extra_names.iter().copied())
    }
}

/// Sequence syntax directly paired by one multiple assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentSequenceKind {
    List,
    Tuple,
}

impl AssignmentSequenceKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Tuple => "tuple",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "list" => Some(Self::List),
            "tuple" => Some(Self::Tuple),
            _ => None,
        }
    }
}

/// Paired direct sequence sides of a multiple assignment. Counts exclude
/// starred elements; the star flags preserve the unpacking distinction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentShape {
    pub target_kind: AssignmentSequenceKind,
    pub value_kind: AssignmentSequenceKind,
    pub target_unstarred_count: u32,
    pub value_unstarred_count: u32,
    pub target_starred: bool,
    pub value_starred: bool,
}

/// The language-owned structural rows for one file.
///
/// Rows are grouped by normalized node. Construction asserts the row
/// boundaries and the node-level boolean-value invariant so consumers can use
/// typed accessors without carrying a partial-state error path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuralFactRows {
    nodes: Vec<NormalizedNode>,
    roles: CompactRows<RoleTarget>,
    occurrence_roles: CompactRows<OccurrenceRole>,
    coverage: Vec<(u32, Role, super::kinds::RoleCoverage)>,
    /// The regions tree-sitter error recovery produced, in source order: each
    /// outermost `ERROR` node and each `MISSING` token, which is zero-width
    /// (#3777). A node of any kind inside an `ERROR` region may have produced
    /// no fact, so a selection that finds nothing is complete only when no
    /// region could hold a node it selects.
    recovered_regions: Vec<Span>,
    /// The distinct, sorted words of every parser leaf, kept only for a file
    /// that is malformed or not proven complete (#21856); empty otherwise.
    recovered_words: Vec<Box<str>>,
}

pub type StructuralFactRowsParts = (
    Vec<NormalizedNode>,
    CompactRows<RoleTarget>,
    CompactRows<OccurrenceRole>,
    Vec<(u32, Role, super::kinds::RoleCoverage)>,
    Vec<Span>,
);

impl StructuralFactRows {
    pub fn new(
        nodes: Vec<NormalizedNode>,
        roles: CompactRows<RoleTarget>,
        occurrence_roles: CompactRows<OccurrenceRole>,
        recovered_regions: Vec<Span>,
    ) -> Self {
        assert_eq!(roles.rows(), nodes.len());
        assert_eq!(occurrence_roles.rows(), nodes.len());
        assert!(
            nodes
                .iter()
                .all(|node| node.boolean_value.is_none()
                    || node.kind == NormalizedKind::BooleanLiteral),
            "only normalized boolean-literal facts may carry boolean values"
        );
        assert!(
            nodes.iter().all(
                |node| node.is_async.is_none() || node.kind.satisfies(NormalizedKind::Callable)
            ),
            "only normalized callable facts may carry async properties"
        );
        assert!(
            nodes
                .iter()
                .all(|node| node.parenthesized.is_none()
                    || node.kind == NormalizedKind::StringLiteral),
            "only normalized string-literal facts may carry parenthesized state"
        );
        assert!(
            nodes
                .iter()
                .all(|node| node.assignment_shape.is_none()
                    || node.kind == NormalizedKind::Assignment),
            "only normalized assignments may carry assignment-shape facts"
        );
        assert!(
            nodes.iter().all(|node| node.integer_literal_value.is_none()
                || node.kind == NormalizedKind::NumericLiteral),
            "only normalized numeric literals may carry integer values"
        );
        assert!(
            nodes
                .iter()
                .all(|node| node.duplicate_key.is_none()
                    || node.kind == NormalizedKind::ObjectProperty),
            "only normalized object properties may carry duplicate-key facts"
        );
        assert!(
            nodes
                .iter()
                .all(|node| node.string_value.is_none()
                    || node.kind == NormalizedKind::StringLiteral),
            "only normalized string literals may carry decoded string values"
        );
        // Pre-order: a node's subtree ends inside the file's facts, and a
        // child comes after its parent and inside the parent's subtree.
        for (index, node) in nodes.iter().enumerate() {
            assert!(
                index < node.subtree_end as usize && node.subtree_end as usize <= nodes.len(),
                "structural node {index} has subtree end {} for {} nodes: {node:?}",
                node.subtree_end,
                nodes.len()
            );
            if let Some(parent) = node.parent {
                assert!(
                    (parent as usize) < index
                        && index < nodes[parent as usize].subtree_end as usize,
                    "structural node {index} lies outside the subtree of parent {parent}: node {node:?}, parent {:?}",
                    nodes.get(parent as usize)
                );
            }
        }
        // Outermost recovered regions are disjoint tree nodes in preorder.
        for pair in recovered_regions.windows(2) {
            assert!(
                pair[0].start_byte <= pair[0].end_byte && pair[0].end_byte <= pair[1].start_byte,
                "recovered regions must be ordered and disjoint: {recovered_regions:?}"
            );
        }
        Self {
            nodes,
            roles,
            occurrence_roles,
            coverage: Vec::new(),
            recovered_regions,
            recovered_words: Vec::new(),
        }
    }

    /// Attach the leaf words of a malformed or not-proven-complete file.
    pub fn with_recovered_words(mut self, words: Vec<Box<str>>) -> Self {
        assert!(
            words.iter().all(|word| !word.is_empty()) && words.windows(2).all(|w| w[0] < w[1]),
            "recovered words must be non-empty, distinct and sorted: {words:?}"
        );
        self.recovered_words = words;
        self
    }

    pub fn with_coverage(mut self, coverage: Vec<(u32, Role, super::kinds::RoleCoverage)>) -> Self {
        debug_assert!(
            coverage
                .windows(2)
                .all(|pair| (pair[0].0, pair[0].1) < (pair[1].0, pair[1].1))
        );
        self.coverage = coverage;
        self
    }

    pub fn coverage(&self) -> &[(u32, Role, super::kinds::RoleCoverage)] {
        &self.coverage
    }

    pub fn nodes(&self) -> &[NormalizedNode] {
        &self.nodes
    }

    pub fn node(&self, id: u32) -> &NormalizedNode {
        &self.nodes[id as usize]
    }

    pub fn roles(&self, id: u32) -> &[RoleTarget] {
        self.roles.row(id as usize)
    }

    pub fn occurrence_roles(&self, id: u32) -> &[OccurrenceRole] {
        self.occurrence_roles.row(id as usize)
    }

    pub fn occurrence_role_count(&self) -> usize {
        self.occurrence_roles.len()
    }

    pub fn recovered_regions(&self) -> &[Span] {
        &self.recovered_regions
    }

    pub fn recovered_words(&self) -> &[Box<str>] {
        &self.recovered_words
    }

    pub fn role_count(&self) -> usize {
        self.roles.len()
    }

    pub fn work_item_count(&self) -> usize {
        self.nodes.len().saturating_add(self.roles.len())
    }

    /// Rough retained heap footprint of the rows, including vector capacity.
    pub fn estimated_bytes(&self) -> u64 {
        (self.nodes.capacity() as u64)
            .saturating_mul(std::mem::size_of::<NormalizedNode>() as u64)
            .saturating_add(
                self.nodes
                    .iter()
                    .map(|node| {
                        let mut bytes = node.construct.as_ref().map_or(0, String::capacity) as u64
                            + node.string_value.as_ref().map_or(0, String::capacity) as u64
                            + node.extra_names.capacity() as u64
                                * std::mem::size_of::<SourceOccurrenceId>() as u64
                            + node
                                .integer_literal_value
                                .as_ref()
                                .and_then(|value| value.decimal.as_ref())
                                .map_or(0, String::capacity) as u64;
                        if let Some(attributes) = &node.declaration_attributes {
                            bytes = bytes.saturating_add(
                                attributes.modifiers.capacity() as u64
                                    * std::mem::size_of::<String>() as u64,
                            );
                            bytes = bytes.saturating_add(
                                attributes
                                    .modifiers
                                    .iter()
                                    .map(|value| value.capacity() as u64)
                                    .sum::<u64>(),
                            );
                            bytes = bytes.saturating_add(
                                attributes.type_kind.as_ref().map_or(0, String::capacity) as u64,
                            );
                        }
                        if let Some(provenance) = node
                            .call_site
                            .as_ref()
                            .and_then(|site| site.callee_provenance.as_ref())
                        {
                            bytes = bytes.saturating_add(
                                provenance.bounds.capacity() as u64
                                    * std::mem::size_of::<String>() as u64,
                            );
                            bytes = bytes.saturating_add(
                                provenance
                                    .bounds
                                    .iter()
                                    .map(|value| value.capacity() as u64)
                                    .sum::<u64>(),
                            );
                        }
                        bytes
                    })
                    .sum::<u64>(),
            )
            .saturating_add(self.roles.estimated_bytes())
            .saturating_add(self.occurrence_roles.estimated_bytes())
            .saturating_add(
                self.coverage.capacity() as u64
                    * std::mem::size_of::<(u32, Role, super::kinds::RoleCoverage)>() as u64,
            )
            .saturating_add(
                (self.recovered_regions.capacity() as u64)
                    .saturating_mul(std::mem::size_of::<Span>() as u64),
            )
            .saturating_add(
                (self.recovered_words.capacity() as u64)
                    .saturating_mul(std::mem::size_of::<Box<str>>() as u64)
                    .saturating_add(
                        self.recovered_words
                            .iter()
                            .map(|word| word.len() as u64)
                            .sum(),
                    ),
            )
    }

    pub fn into_parts(self) -> StructuralFactRowsParts {
        (
            self.nodes,
            self.roles,
            self.occurrence_roles,
            self.coverage,
            self.recovered_regions,
        )
    }
}
