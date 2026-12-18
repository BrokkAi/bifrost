//! Normalized structural facts for one file: the arena the matcher runs over.
//!
//! Facts are extracted from a tree-sitter parse (see `extract.rs`) and are the
//! only view of a file the matcher ever sees — grammar-specific node types
//! stop at the language spec boundary. Nodes live in a flat `Vec` addressed by
//! `u32` ids with parent links for containment; role edges (`callee`, `args`,
//! `left`, ...) point at either another fact or, when the target expression is
//! not itself normalized, at a raw source span.

pub use crate::analyzer::store::structural_vocabulary::STRUCTURAL_FACTS_VERSION;
pub use brokk_bifrost_store_api::structural_vocabulary::{
    PersistedCallSite, PersistedOccurrenceRole, PersistedRecoveredRegion, PersistedSpan,
    PersistedStructuralFacts, PersistedStructuralNode, PersistedStructuralRole,
};

pub use brokk_bifrost_core::analyzer::structural::facts::{
    AssignmentSequenceKind, AssignmentShape, IntegerLiteralValue, Span,
};

use brokk_bifrost_core::analyzer::source_facts::SourceFactRows;
use brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows;

use super::kinds::{NormalizedKind, Role};
use super::occurrences::OccurrenceRole;
use super::provider::LiveRegistration;
use crate::analyzer::canonical_hash::CanonicalHasher;
use crate::analyzer::semantic::ContentIdentity;
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::{Language, Range};
use crate::compact_graph::{CompactRows, CompactRowsBuilder};
use crate::text_utils::compute_line_starts;
use brokk_bifrost_core::analyzer::structural::callable::{
    CallKind, CallShapeCoverage, CallSiteFacts, CalleeSpelling,
};

use brokk_bifrost_core::analyzer::structural::code::VocabularyCode;
use std::fmt;

#[derive(Clone)]
pub struct RoleTarget {
    pub canonical_operator: Option<std::borrow::Cow<'static, str>>,
    pub role: Role,
    pub mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode,
    pub keyword: Option<Span>,
    pub node: Option<u32>,
    pub span: Span,
    pub name: Option<Span>,
}

// Selection digests hash this representation: keep legacy roles byte-identical.
impl fmt::Debug for RoleTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("RoleTarget");
        debug
            .field("role", &self.role)
            .field("mode", &self.mode)
            .field("keyword", &self.keyword)
            .field("node", &self.node)
            .field("span", &self.span)
            .field("name", &self.name);
        if let Some(canonical) = &self.canonical_operator {
            debug.field("canonical_operator", canonical);
        }
        debug.finish()
    }
}

#[derive(Debug, Clone)]
pub struct NormalizedNode {
    pub kind: NormalizedKind,
    /// Optional orthogonal normalized kind this fact also satisfies alongside
    /// `kind` (for example, an initialized Rust `const_item` or `static_item`).
    pub secondary_kind: Option<NormalizedKind>,
    pub boolean_value: Option<bool>,
    pub parenthesized: Option<bool>,
    pub assignment_shape: Option<AssignmentShape>,
    pub integer_literal_value: Option<IntegerLiteralValue>,
    pub duplicate_key: Option<bool>,
    pub is_async: Option<bool>,
    /// Rust call-site unsafe context; absent on other kinds and languages.
    pub unsafe_context: Option<bool>,
    pub declaration_attributes:
        Option<brokk_bifrost_core::analyzer::structural::facts::DeclarationAttributes>,
    pub string_value: Option<String>,
    pub construct: Option<String>,
    pub range: Range,
    pub parent: Option<u32>,
    pub name: Option<Span>,
    /// Additional bound name spans on a multi-name binding fact in source order
    /// (#15197). Empty for single-name facts.
    pub extra_names: Vec<Span>,
    pub subtree_end: u32,
    pub call_site: Option<CallSiteFacts>,
}

impl NormalizedNode {
    pub fn span(&self) -> Span {
        Span {
            start_byte: self.range.start_byte,
            end_byte: self.range.end_byte,
        }
    }

    /// Every normalized kind this fact directly carries: its primary kind
    /// followed by its optional secondary kind.
    pub fn kinds(&self) -> impl Iterator<Item = NormalizedKind> {
        std::iter::once(self.kind).chain(self.secondary_kind)
    }

    /// Single owner for deciding whether this fact satisfies `query_kind`.
    pub fn satisfies_kind(&self, query_kind: NormalizedKind) -> bool {
        self.kinds().any(|kind| kind.satisfies(query_kind))
    }

    /// Single owner for every name span bound by this fact, in source order:
    /// primary `name` followed by `extra_names`.
    pub fn name_spans(&self) -> impl Iterator<Item = Span> + '_ {
        self.name
            .into_iter()
            .chain(self.extra_names.iter().copied())
    }

    /// Whether this fact binds more than one name (and therefore projects
    /// per-name sites on name-filtered queries).
    pub fn has_multiple_names(&self) -> bool {
        !self.extra_names.is_empty()
    }
}

/// One region tree-sitter error recovery produced: an outermost `ERROR` node,
/// or a zero-width `MISSING` token (#3777). A node of any kind inside an
/// `ERROR` region may have produced no fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredRegion {
    pub range: Range,
    /// Whether a callable fact's range contains the region: its body, its
    /// signature or a default value. The store answers this in SQL from the
    /// persisted rows when it hydrates them. `None` when these facts were
    /// built from a parse the store has not answered for.
    pub inside_callable: Option<bool>,
}

impl RecoveredRegion {
    /// Whether this region could hold a node of one of `kinds` that recovery
    /// left without a fact, so a selection of those kinds that finds nothing
    /// in the file is not a complete answer for it.
    ///
    /// The rule follows [`NormalizedKind::is_statement_level`]. A selection
    /// whose every kind is statement-level is hidden only by a region inside
    /// a callable. A selection with any other kind, or with no kind
    /// constraint, is hidden by every region. A region whose containment the
    /// store has not answered may be inside a callable. PHP allows executable
    /// statements at file scope and normalizes ternary expressions as `If`,
    /// so outside-callable recovery cannot exclude any selected PHP kind.
    pub fn may_hide(&self, kinds: &[NormalizedKind], language: Language) -> bool {
        if !kinds.is_empty()
            && kinds
                .iter()
                .all(|kind| *kind == NormalizedKind::SyntaxError)
        {
            return false;
        }
        if language == Language::Php {
            return true;
        }
        let statement_level =
            !kinds.is_empty() && kinds.iter().all(|kind| kind.is_statement_level());
        !statement_level || self.inside_callable != Some(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct StructuralFactsPersistenceError(String);

impl StructuralFactsPersistenceError {
    fn invalid(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for StructuralFactsPersistenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for StructuralFactsPersistenceError {}

#[cfg(any(test, feature = "test-support"))]
fn persist_span(span: Span) -> Result<PersistedSpan, StructuralFactsPersistenceError> {
    Ok(PersistedSpan {
        start: u32::try_from(span.start_byte).map_err(|_| {
            StructuralFactsPersistenceError::invalid("structural span start exceeds u32")
        })?,
        end: u32::try_from(span.end_byte).map_err(|_| {
            StructuralFactsPersistenceError::invalid("structural span end exceeds u32")
        })?,
    })
}

fn hydrate_span(
    span: PersistedSpan,
    source: &str,
) -> Result<Span, StructuralFactsPersistenceError> {
    let start_byte = span.start as usize;
    let end_byte = span.end as usize;
    if start_byte > end_byte || end_byte > source.len() {
        return Err(StructuralFactsPersistenceError::invalid(format!(
            "structural span {start_byte}..{end_byte} is outside source length {}",
            source.len()
        )));
    }
    if !source.is_char_boundary(start_byte) || !source.is_char_boundary(end_byte) {
        return Err(StructuralFactsPersistenceError::invalid(format!(
            "structural span {start_byte}..{end_byte} is not on UTF-8 boundaries"
        )));
    }
    Ok(Span {
        start_byte,
        end_byte,
    })
}

fn line_of_byte(line_starts: &[usize], byte: usize) -> usize {
    line_starts.partition_point(|&start| start <= byte)
}

fn is_canonical_integer_decimal(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && ((bytes[0] == b'0' && bytes.len() == 1)
            || (matches!(bytes[0], b'1'..=b'9')
                && bytes[1..].iter().all(|byte| byte.is_ascii_digit())))
}

fn is_valid_integer_literal_value(value: &IntegerLiteralValue) -> bool {
    value.decimal.as_deref().is_none_or(|decimal| {
        is_canonical_integer_decimal(decimal)
            && if value.negative {
                0u32.wrapping_sub(decimal_low_bits(decimal)) == value.low_bits
            } else {
                decimal_low_bits(decimal) == value.low_bits
            }
    })
}

fn decimal_low_bits(value: &str) -> u32 {
    value.bytes().fold(0u32, |low_bits, digit| {
        debug_assert!(digit.is_ascii_digit());
        let next = u64::from(low_bits) * 10 + u64::from(digit - b'0');
        u32::try_from(next & u64::from(u32::MAX)).expect("masked integer literal bits fit in u32")
    })
}

fn materialize_rows(
    source_facts: &SourceFactRows,
    rows: &StructuralFactRows,
) -> (Vec<NormalizedNode>, CompactRows<RoleTarget>) {
    let nodes = rows
        .nodes()
        .iter()
        .map(|node| NormalizedNode {
            kind: node.kind,
            secondary_kind: node.secondary_kind,
            boolean_value: node.boolean_value,
            parenthesized: node.parenthesized,
            assignment_shape: node.assignment_shape,
            integer_literal_value: node.integer_literal_value.clone(),
            duplicate_key: node.duplicate_key,
            is_async: node.is_async,
            unsafe_context: node.unsafe_context,
            declaration_attributes: node.declaration_attributes.clone(),
            string_value: node.string_value.clone(),
            construct: node.construct.clone(),
            range: source_facts.occurrence(node.occurrence).range,
            parent: node.parent,
            name: node
                .name
                .map(|name| source_facts.occurrence(name).range)
                .map(|range| Span {
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                }),
            extra_names: node
                .extra_names
                .iter()
                .map(|&name| {
                    let range = source_facts.occurrence(name).range;
                    Span {
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                    }
                })
                .collect(),
            subtree_end: node.subtree_end,
            call_site: node.call_site.clone(),
        })
        .collect::<Vec<_>>();
    let mut roles = CompactRowsBuilder::with_capacity(nodes.len(), rows.role_count());
    for node_id in 0..nodes.len() as u32 {
        roles.push_row(rows.roles(node_id).iter().map(|role| {
            let range = source_facts.occurrence(role.occurrence).range;
            RoleTarget {
                canonical_operator: role.canonical_operator.map(std::borrow::Cow::Borrowed),
                role: role.role,
                mode: role.mode,
                keyword: role.keyword.map(|keyword| {
                    let range = source_facts.occurrence(keyword).range;
                    Span {
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                    }
                }),
                node: role.node,
                span: Span {
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                },
                name: role.name.map(|name| {
                    let range = source_facts.occurrence(name).range;
                    Span {
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                    }
                }),
            }
        }));
    }
    (nodes, roles.finish())
}

fn append_empty_rows<T: Clone>(rows: CompactRows<T>, count: usize) -> CompactRows<T> {
    let mut builder =
        CompactRowsBuilder::with_capacity(rows.rows().saturating_add(count), rows.len());
    for row in 0..rows.rows() {
        builder.push_row(rows.row(row).iter().cloned());
    }
    for _ in 0..count {
        builder.finish_row();
    }
    builder.finish()
}

fn append_syntax_error_facts(
    mut nodes: Vec<NormalizedNode>,
    roles: CompactRows<RoleTarget>,
    occurrence_roles: CompactRows<OccurrenceRole>,
    recovered_regions: &[RecoveredRegion],
) -> (
    Vec<NormalizedNode>,
    CompactRows<RoleTarget>,
    CompactRows<OccurrenceRole>,
) {
    if recovered_regions.is_empty() {
        return (nodes, roles, occurrence_roles);
    }

    let error_count = recovered_regions.len();
    let roles = append_empty_rows(roles, error_count);
    let occurrence_roles = append_empty_rows(occurrence_roles, error_count);
    for region in recovered_regions {
        let node_id = u32::try_from(nodes.len())
            .expect("structural fact ids must fit in u32 before allocation");
        let subtree_end = node_id
            .checked_add(1)
            .expect("synthetic syntax-error fact id must leave room for its subtree end");
        nodes.push(NormalizedNode {
            kind: NormalizedKind::SyntaxError,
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
            range: region.range,
            parent: None,
            name: None,
            extra_names: Vec::new(),
            subtree_end,
            call_site: None,
        });
    }
    (nodes, roles, occurrence_roles)
}

/// All normalized facts for one file. `source` is a private copy so spans stay
/// valid however the analyzer's own file state evolves; `line_starts` maps
/// byte offsets to 1-based lines for capture reporting.
#[derive(Debug)]
pub struct FileFacts {
    pub(super) live_registration: std::sync::OnceLock<LiveRegistration>,
    pub(super) charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    source: String,
    source_identity: ContentIdentity,
    line_starts: Vec<usize>,
    nodes: Vec<NormalizedNode>,
    roles: CompactRows<RoleTarget>,
    occurrence_roles: CompactRows<OccurrenceRole>,
    role_coverage: Vec<(
        u32,
        Role,
        brokk_bifrost_core::analyzer::structural::kinds::RoleCoverage,
    )>,
    recovered_regions: Vec<RecoveredRegion>,
}

impl brokk_bifrost_core::retention_budget::SelfCharged for FileFacts {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        &self.charge
    }
}

impl FileFacts {
    /// Stable selected structural content, independent of store row IDs and
    /// analyzer generations. The posting index and its replay both consume
    /// this same completed FileFacts snapshot.
    pub fn selection_digest(&self) -> StableDigest {
        let mut hasher = CanonicalHasher::new(b"bifrost-structural-file-selection:v2");
        hasher.field("source", self.source.as_bytes());
        for (ordinal, node) in self.nodes.iter().enumerate() {
            hasher.field("node_ordinal", &(ordinal as u64).to_be_bytes());
            hasher.field("node", format!("{node:?}").as_bytes());
            for role in self.roles(ordinal as u32) {
                hasher.field("role", format!("{role:?}").as_bytes());
            }
            for role in self.occurrence_roles(ordinal as u32) {
                hasher.field("occurrence_role", format!("{role:?}").as_bytes());
            }
        }
        for region in &self.recovered_regions {
            hasher.field("recovery", format!("{region:?}").as_bytes());
        }
        for outcome in &self.role_coverage {
            hasher.field("role_coverage", format!("{outcome:?}").as_bytes());
        }
        StableDigest::from_array(hasher.finish())
    }

    pub(crate) fn new(
        source: String,
        line_starts: Vec<usize>,
        nodes: Vec<NormalizedNode>,
        roles: CompactRows<RoleTarget>,
        occurrence_roles: CompactRows<OccurrenceRole>,
        recovered_regions: Vec<RecoveredRegion>,
    ) -> Self {
        assert_eq!(roles.rows(), nodes.len());
        assert_eq!(occurrence_roles.rows(), nodes.len());
        assert!(nodes.iter().all(|node| {
            node.secondary_kind
                .is_none_or(|extra| !node.kind.satisfies(extra) && !extra.satisfies(node.kind))
        }));
        assert!(nodes.iter().all(
            |node| node.boolean_value.is_none() || node.kind == NormalizedKind::BooleanLiteral
        ));
        assert!(nodes.iter().all(|node| {
            node.parenthesized.is_none() || node.kind == NormalizedKind::StringLiteral
        }));
        assert!(nodes.iter().all(|node| {
            node.assignment_shape.is_none() || node.kind == NormalizedKind::Assignment
        }));
        assert!(nodes.iter().all(|node| {
            node.integer_literal_value.as_ref().is_none_or(|value| {
                node.kind == NormalizedKind::NumericLiteral && is_valid_integer_literal_value(value)
            })
        }));
        assert!(nodes.iter().all(|node| {
            node.duplicate_key.is_none() || node.kind == NormalizedKind::ObjectProperty
        }));
        assert!(nodes.iter().all(|node| {
            node.string_value.is_none() || node.kind == NormalizedKind::StringLiteral
        }));
        assert!(
            nodes
                .iter()
                .all(|node| node.string_value.is_none()
                    || node.kind == NormalizedKind::StringLiteral),
            "string values must be attached only to string literals: {nodes:?}"
        );
        assert!(
            recovered_regions
                .iter()
                .all(|region| region.range.end_byte <= source.len()),
            "recovered regions must lie inside the {}-byte source: {recovered_regions:?}",
            source.len()
        );
        // Matchers binary-search the regions, as hydration already requires.
        assert!(
            recovered_regions
                .windows(2)
                .all(|pair| pair[0].range.end_byte <= pair[1].range.start_byte),
            "recovered regions must be in source order without overlaps: {recovered_regions:?}"
        );
        let source_identity = ContentIdentity::hash_bytes(source.as_bytes());
        Self {
            live_registration: std::sync::OnceLock::new(),
            charge: Default::default(),
            source,
            source_identity,
            line_starts,
            nodes,
            roles,
            occurrence_roles,
            role_coverage: Vec::new(),
            recovered_regions,
        }
    }

    /// Facts built from a parse rather than read from the store, so no
    /// recovered region has a containment answer.
    #[doc(hidden)]
    pub fn from_source_and_rows(
        source: String,
        source_facts: SourceFactRows,
        rows: StructuralFactRows,
    ) -> Self {
        let line_starts = compute_line_starts(&source);
        let (nodes, roles) = materialize_rows(&source_facts, &rows);
        let (_, _, occurrence_roles, role_coverage, recovered_regions) = rows.into_parts();
        let recovered_regions = recovered_regions
            .into_iter()
            .map(|span| RecoveredRegion {
                range: Range {
                    start_byte: span.start_byte,
                    end_byte: span.end_byte,
                    start_line: line_of_byte(&line_starts, span.start_byte),
                    end_line: line_of_byte(&line_starts, span.end_byte),
                },
                inside_callable: None,
            })
            .collect::<Vec<_>>();
        let (nodes, roles, occurrence_roles) =
            append_syntax_error_facts(nodes, roles, occurrence_roles, &recovered_regions);
        let mut facts = Self::new(
            source,
            line_starts,
            nodes,
            roles,
            occurrence_roles,
            recovered_regions,
        );
        facts.role_coverage = role_coverage;
        facts
    }

    /// Bind source-local rows to the exact selected parse before publication.
    pub fn with_parse_identity(
        mut self,
        language: crate::analyzer::Language,
        variant: brokk_bifrost_core::gitblob::ParseVariant,
    ) -> Self {
        self.source_identity =
            ContentIdentity::from_source_bytes(self.source.as_bytes(), language, variant);
        self
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub const fn source_identity(&self) -> ContentIdentity {
        self.source_identity
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn persisted_rows(
        &self,
    ) -> Result<PersistedStructuralFacts, StructuralFactsPersistenceError> {
        let source_bytes = u32::try_from(self.source.len()).map_err(|_| {
            StructuralFactsPersistenceError::invalid("structural source length exceeds u32")
        })?;
        let persisted_node_count = self
            .nodes
            .iter()
            .position(|node| node.kind == NormalizedKind::SyntaxError)
            .unwrap_or(self.nodes.len());
        assert!(
            self.nodes[persisted_node_count..]
                .iter()
                .all(|node| node.kind == NormalizedKind::SyntaxError)
        );
        let nodes = self
            .nodes
            .iter()
            .take(persisted_node_count)
            .enumerate()
            .map(|(node_id, node)| {
                Ok(PersistedStructuralNode {
                    node_id: u32::try_from(node_id).map_err(|_| {
                        StructuralFactsPersistenceError::invalid(
                            "structural node count exceeds u32",
                        )
                    })?,
                    kind: node.kind.code(),
                    secondary_kind: node.secondary_kind.map(NormalizedKind::code),
                    boolean_value: node.boolean_value,
                    parenthesized: node.parenthesized,
                    assignment_shape: node.assignment_shape,
                    integer_literal_value: node.integer_literal_value.clone(),
                    duplicate_key: node.duplicate_key,
                    is_async: node.is_async,
                    unsafe_context: node.unsafe_context,
                    declaration_attributes: node.declaration_attributes.clone(),
                    string_value: node.string_value.clone(),
                    construct: node.construct.clone(),
                    span: persist_span(node.span())?,
                    parent: node.parent,
                    name: node.name.map(persist_span).transpose()?,
                    extra_names: node
                        .extra_names
                        .iter()
                        .copied()
                        .map(persist_span)
                        .collect::<Result<Vec<_>, _>>()?,
                    subtree_end: node.subtree_end,
                    call_site: node.call_site.as_ref().map(|facts| PersistedCallSite {
                        callee_name_fixed_by_method_syntax: facts
                            .callee_name_fixed_by_method_syntax,
                        call_kind: facts.call_kind.map(|kind| kind.code()),
                        coverage: facts.coverage.code(),
                        continues_callee_groups: facts.continues_callee_groups,
                        callee_provenance: facts.callee_provenance.clone(),
                        callee_spelling: facts.callee_spelling.code(),
                    }),
                })
            })
            .collect::<Result<Vec<_>, StructuralFactsPersistenceError>>()?;
        let mut roles = Vec::with_capacity(self.roles.len());
        for source_node_id in 0..persisted_node_count {
            let source_node_id = u32::try_from(source_node_id).map_err(|_| {
                StructuralFactsPersistenceError::invalid("structural node count exceeds u32")
            })?;
            for (ordinal, target) in self.roles(source_node_id).iter().enumerate() {
                roles.push(PersistedStructuralRole {
                    source_node_id,
                    ordinal: u32::try_from(ordinal).map_err(|_| {
                        StructuralFactsPersistenceError::invalid("structural role row exceeds u32")
                    })?,
                    canonical_operator: target.canonical_operator.as_deref().map(str::to_owned),
                    role: target.role.code(),
                    mode: target.mode,
                    keyword: target.keyword.map(persist_span).transpose()?,
                    node: target.node,
                    span: persist_span(target.span)?,
                    name: target.name.map(persist_span).transpose()?,
                });
            }
        }
        let mut occurrence_roles = Vec::with_capacity(self.occurrence_role_count());
        for node_id in 0..persisted_node_count {
            let node_id = u32::try_from(node_id).map_err(|_| {
                StructuralFactsPersistenceError::invalid("structural node count exceeds u32")
            })?;
            for (ordinal, role) in self.occurrence_roles(node_id).iter().enumerate() {
                occurrence_roles.push(PersistedOccurrenceRole {
                    node_id,
                    ordinal: u32::try_from(ordinal).map_err(|_| {
                        StructuralFactsPersistenceError::invalid(
                            "structural occurrence-role row exceeds u32",
                        )
                    })?,
                    role: role.code(),
                });
            }
        }
        let recovered_regions = self
            .recovered_regions
            .iter()
            .map(|region| {
                Ok(PersistedRecoveredRegion {
                    span: persist_span(Span {
                        start_byte: region.range.start_byte,
                        end_byte: region.range.end_byte,
                    })?,
                    inside_callable: region.inside_callable.ok_or_else(|| {
                        StructuralFactsPersistenceError::invalid(
                            "only store-answered recovered regions have persisted rows",
                        )
                    })?,
                })
            })
            .collect::<Result<Vec<_>, StructuralFactsPersistenceError>>()?;
        Ok(PersistedStructuralFacts {
            source_bytes,
            nodes,
            roles,
            occurrence_roles,
            role_coverage: self
                .role_coverage
                .iter()
                .map(|&(owner, role, coverage)| {
                    use super::kinds::RoleCoverage;
                    match coverage {
                        RoleCoverage::Complete => (owner, role.code(), 0, None),
                        RoleCoverage::Incomplete(gaps) => (
                            owner,
                            role.code(),
                            1,
                            Some(gaps.iter().map(|gap| gap.code()).collect()),
                        ),
                    }
                })
                .collect(),
            recovered_regions,
        })
    }

    #[doc(hidden)]
    pub fn from_persisted_rows(
        source: String,
        persisted: PersistedStructuralFacts,
    ) -> Result<Self, StructuralFactsPersistenceError> {
        let source_bytes = u32::try_from(source.len()).map_err(|_| {
            StructuralFactsPersistenceError::invalid("structural source length exceeds u32")
        })?;
        if persisted.source_bytes != source_bytes {
            return Err(StructuralFactsPersistenceError::invalid(format!(
                "persisted structural source length {} does not match source length {source_bytes}",
                persisted.source_bytes
            )));
        }
        let node_count = u32::try_from(persisted.nodes.len()).map_err(|_| {
            StructuralFactsPersistenceError::invalid("structural facts node count exceeds u32")
        })?;
        use super::kinds::{RoleCoverage, RoleCoverageGap, RoleCoverageGaps};
        let mut coverage = Vec::with_capacity(persisted.role_coverage.len());
        let span_only_edges = persisted
            .roles
            .iter()
            .filter(|edge| edge.node.is_none())
            .map(|edge| (edge.source_node_id, edge.role))
            .collect::<crate::hash::HashSet<_>>();
        let mut previous = None;
        for &(owner, role_code, state, ref reasons) in &persisted.role_coverage {
            let role = Role::from_code(role_code)
                .ok_or_else(|| StructuralFactsPersistenceError::invalid("unknown coverage role"))?;
            let pair = (owner, role);
            if previous.is_some_and(|prior| prior >= pair) {
                return Err(StructuralFactsPersistenceError::invalid(
                    "coverage pairs are duplicate or unordered",
                ));
            }
            previous = Some(pair);
            let (owner_kind, secondary_kind) = persisted
                .nodes
                .get(owner as usize)
                .and_then(PersistedStructuralNode::decoded_kinds)
                .ok_or_else(|| {
                    StructuralFactsPersistenceError::invalid("coverage owner node is invalid")
                })?;
            if !role.has_coverage() || !role.valid_for_fact_kinds(owner_kind, secondary_kind) {
                return Err(StructuralFactsPersistenceError::invalid(
                    "coverage role is invalid for owner kind",
                ));
            }
            let outcome = match (state, reasons) {
                (0, None) => RoleCoverage::Complete,
                (1, Some(codes)) if !codes.is_empty() => {
                    let mut previous_code = None;
                    let mut gaps: Option<RoleCoverageGaps> = None;
                    for &code in codes {
                        if previous_code.is_some_and(|prior| prior >= code) {
                            return Err(StructuralFactsPersistenceError::invalid(
                                "coverage reasons are unordered",
                            ));
                        }
                        previous_code = Some(code);
                        let gap = RoleCoverageGap::from_code(code).ok_or_else(|| {
                            StructuralFactsPersistenceError::invalid("unknown coverage reason")
                        })?;
                        match &mut gaps {
                            Some(set) => set.insert(gap),
                            None => gaps = Some(RoleCoverageGaps::new(gap)),
                        }
                    }
                    RoleCoverage::Incomplete(gaps.expect("nonempty reasons"))
                }
                _ => {
                    return Err(StructuralFactsPersistenceError::invalid(
                        "invalid coverage state or reasons",
                    ));
                }
            };
            if outcome == RoleCoverage::Complete && span_only_edges.contains(&(owner, role_code)) {
                return Err(StructuralFactsPersistenceError::invalid(
                    "complete coverage has span-only role edge",
                ));
            }
            coverage.push((owner, role, outcome));
        }
        let line_starts = compute_line_starts(&source);
        let mut nodes: Vec<NormalizedNode> = Vec::with_capacity(persisted.nodes.len());
        for (id, node) in persisted.nodes.into_iter().enumerate() {
            let id = id as u32;
            if node.node_id != id {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "persisted structural node id {} is out of order at {id}",
                    node.node_id
                )));
            }
            if node.parent.is_some_and(|parent| parent >= id) {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} has invalid parent {:?}",
                    node.parent
                )));
            }
            if node.subtree_end <= id || node.subtree_end > node_count {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} has invalid subtree end {} for {node_count} nodes",
                    node.subtree_end
                )));
            }
            let span = hydrate_span(node.span, &source)?;
            let name = node
                .name
                .map(|name| hydrate_span(name, &source))
                .transpose()?;
            if let Some(name) = name
                && (name.start_byte < span.start_byte || name.end_byte > span.end_byte)
            {
                // A constructor can use its enclosing class's written name.
                // Follow the recorded ancestry; unrelated source text is not a name.
                let mut ancestor = node.parent;
                let mut inherited_name = false;
                while let Some(parent) = ancestor {
                    let parent = &nodes[parent as usize];
                    if parent.name == Some(name) {
                        inherited_name = true;
                        break;
                    }
                    ancestor = parent.parent;
                }
                if !inherited_name {
                    return Err(StructuralFactsPersistenceError::invalid(format!(
                        "structural node {id} name is outside its node span and is not an ancestor name"
                    )));
                }
            }
            if name.is_none() && !node.extra_names.is_empty() {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} carries extra names without a primary name"
                )));
            }
            let extra_names = node
                .extra_names
                .into_iter()
                .map(|extra| {
                    let extra = hydrate_span(extra, &source)?;
                    if extra.start_byte < span.start_byte || extra.end_byte > span.end_byte {
                        return Err(StructuralFactsPersistenceError::invalid(format!(
                            "structural node {id} extra name is outside its node span"
                        )));
                    }
                    Ok(extra)
                })
                .collect::<Result<Vec<_>, StructuralFactsPersistenceError>>()?;
            let call_site = node
                .call_site
                .map(|facts| {
                    Ok::<_, StructuralFactsPersistenceError>(CallSiteFacts {
                        callee_name_fixed_by_method_syntax: facts
                            .callee_name_fixed_by_method_syntax,
                        call_kind: facts
                            .call_kind
                            .map(|kind| {
                                CallKind::from_code(kind).ok_or_else(|| {
                                    StructuralFactsPersistenceError::invalid(format!(
                                        "unknown structural call kind {kind}"
                                    ))
                                })
                            })
                            .transpose()?,
                        coverage: CallShapeCoverage::from_code(facts.coverage).ok_or_else(
                            || {
                                StructuralFactsPersistenceError::invalid(format!(
                                    "unknown structural call coverage {}",
                                    facts.coverage
                                ))
                            },
                        )?,
                        continues_callee_groups: facts.continues_callee_groups,
                        callee_provenance: facts.callee_provenance.clone(),
                        callee_spelling: CalleeSpelling::from_code(facts.callee_spelling)
                            .ok_or_else(|| {
                                StructuralFactsPersistenceError::invalid(format!(
                                    "unknown structural callee spelling {}",
                                    facts.callee_spelling
                                ))
                            })?,
                    })
                })
                .transpose()?;
            let kind = NormalizedKind::from_code(node.kind).ok_or_else(|| {
                StructuralFactsPersistenceError::invalid(format!(
                    "unknown structural kind code {}",
                    node.kind
                ))
            })?;
            let secondary_kind = node
                .secondary_kind
                .map(|code| {
                    let extra = NormalizedKind::from_code(code).ok_or_else(|| {
                        StructuralFactsPersistenceError::invalid(format!(
                            "unknown structural secondary kind code {code}"
                        ))
                    })?;
                    if kind.satisfies(extra) || extra.satisfies(kind) {
                        return Err(StructuralFactsPersistenceError::invalid(format!(
                            "structural node {id} secondary kind {} overlaps primary kind {}",
                            extra.label(),
                            kind.label()
                        )));
                    }
                    Ok(extra)
                })
                .transpose()?;
            if node.boolean_value.is_some() && kind != NormalizedKind::BooleanLiteral {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} carries a boolean value for non-boolean kind {}",
                    kind.label()
                )));
            }
            if node.parenthesized.is_some() && kind != NormalizedKind::StringLiteral {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} carries parenthesized state for non-string kind {}",
                    kind.label()
                )));
            }
            if node.assignment_shape.is_some() && kind != NormalizedKind::Assignment {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} carries assignment shape for non-assignment kind {}",
                    kind.label()
                )));
            }
            if node.integer_literal_value.as_ref().is_some_and(|value| {
                kind != NormalizedKind::NumericLiteral || !is_valid_integer_literal_value(value)
            }) {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} carries an invalid integer value for kind {}",
                    kind.label()
                )));
            }
            if node.duplicate_key.is_some() && kind != NormalizedKind::ObjectProperty {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} carries duplicate-key state for non-object-property kind {}",
                    kind.label()
                )));
            }
            if node.string_value.is_some() && kind != NormalizedKind::StringLiteral {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} carries a decoded string value for non-string kind {}",
                    kind.label()
                )));
            }
            nodes.push(NormalizedNode {
                kind,
                secondary_kind,
                boolean_value: node.boolean_value,
                parenthesized: node.parenthesized,
                assignment_shape: node.assignment_shape,
                integer_literal_value: node.integer_literal_value,
                duplicate_key: node.duplicate_key,
                is_async: node.is_async,
                unsafe_context: node.unsafe_context,
                declaration_attributes: node.declaration_attributes,
                string_value: node.string_value,
                construct: node.construct,
                call_site,
                range: Range {
                    start_byte: span.start_byte,
                    end_byte: span.end_byte,
                    start_line: line_of_byte(&line_starts, span.start_byte),
                    end_line: line_of_byte(&line_starts, span.end_byte),
                },
                parent: node.parent,
                name,
                extra_names,
                subtree_end: node.subtree_end,
            });
        }
        // Preorder intervals must encode exactly the parent chain, including
        // disjoint siblings and roots. Only the active ancestry is needed.
        let mut ancestors: Vec<u32> = Vec::new();
        for (id, node) in nodes.iter().enumerate() {
            let id = id as u32;
            while ancestors
                .last()
                .is_some_and(|parent| id >= nodes[*parent as usize].subtree_end)
            {
                ancestors.pop();
            }
            let interval_parent = ancestors.last().copied();
            if node.parent != interval_parent {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id} has parent {:?} but its interval parent is {interval_parent:?}",
                    node.parent
                )));
            }
            if let Some(parent) = interval_parent
                && node.subtree_end > nodes[parent as usize].subtree_end
            {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "structural node {id}'s interval extends outside parent {parent}'s subtree"
                )));
            }
            ancestors.push(id);
        }

        let mut role_offsets = Vec::with_capacity(nodes.len().saturating_add(1));
        let mut roles = Vec::with_capacity(persisted.roles.len());
        let mut persisted_roles = persisted.roles.into_iter().peekable();
        role_offsets.push(0);
        for source_node_id in 0..node_count {
            let mut ordinal = 0u32;
            while persisted_roles
                .peek()
                .is_some_and(|row| row.source_node_id == source_node_id)
            {
                let target = persisted_roles.next().expect("peeked structural role");
                if target.ordinal != ordinal {
                    return Err(StructuralFactsPersistenceError::invalid(format!(
                        "structural role ordinal {} is out of order for node {source_node_id}",
                        target.ordinal
                    )));
                }
                ordinal += 1;
                if target.node.is_some_and(|node| node >= node_count) {
                    return Err(StructuralFactsPersistenceError::invalid(format!(
                        "structural role target node {:?} is outside {node_count} nodes",
                        target.node
                    )));
                }
                if target.canonical_operator.is_some()
                    && Role::from_code(target.role) != Some(Role::Operator)
                {
                    return Err(StructuralFactsPersistenceError::invalid(
                        "canonical operator on non-operator role",
                    ));
                }
                roles.push(RoleTarget {
                    canonical_operator: target.canonical_operator.map(std::borrow::Cow::Owned),
                    role: Role::from_code(target.role).ok_or_else(|| {
                        StructuralFactsPersistenceError::invalid(format!(
                            "unknown structural role code {}",
                            target.role
                        ))
                    })?,
                    mode: target.mode,
                    keyword: target
                        .keyword
                        .map(|span| hydrate_span(span, &source))
                        .transpose()?,
                    node: target.node,
                    span: hydrate_span(target.span, &source)?,
                    name: target
                        .name
                        .map(|span| hydrate_span(span, &source))
                        .transpose()?,
                });
            }
            role_offsets.push(u32::try_from(roles.len()).map_err(|_| {
                StructuralFactsPersistenceError::invalid("structural role count exceeds u32")
            })?);
        }
        if let Some(role) = persisted_roles.next() {
            return Err(StructuralFactsPersistenceError::invalid(format!(
                "structural role references out-of-order source node {}",
                role.source_node_id
            )));
        }
        let roles = CompactRows::try_from_parts(role_offsets, roles)
            .map_err(StructuralFactsPersistenceError::invalid)?;

        let mut occurrence_role_offsets = Vec::with_capacity(nodes.len().saturating_add(1));
        let mut occurrence_roles = Vec::with_capacity(persisted.occurrence_roles.len());
        let mut persisted_occurrence_roles = persisted.occurrence_roles.into_iter().peekable();
        occurrence_role_offsets.push(0);
        for node_id in 0..node_count {
            let mut ordinal = 0u32;
            while persisted_occurrence_roles
                .peek()
                .is_some_and(|row| row.node_id == node_id)
            {
                let row = persisted_occurrence_roles
                    .next()
                    .expect("peeked structural occurrence role");
                if row.ordinal != ordinal {
                    return Err(StructuralFactsPersistenceError::invalid(format!(
                        "structural occurrence-role ordinal {} is out of order for node {node_id}",
                        row.ordinal
                    )));
                }
                ordinal += 1;
                occurrence_roles.push(OccurrenceRole::from_code(row.role).ok_or_else(|| {
                    StructuralFactsPersistenceError::invalid(format!(
                        "unknown structural occurrence role code {}",
                        row.role
                    ))
                })?);
            }
            occurrence_role_offsets.push(u32::try_from(occurrence_roles.len()).map_err(|_| {
                StructuralFactsPersistenceError::invalid(
                    "structural occurrence-role count exceeds u32",
                )
            })?);
        }
        if let Some(row) = persisted_occurrence_roles.next() {
            return Err(StructuralFactsPersistenceError::invalid(format!(
                "structural occurrence role references out-of-order node {}",
                row.node_id
            )));
        }
        let occurrence_roles =
            CompactRows::try_from_parts(occurrence_role_offsets, occurrence_roles)
                .map_err(StructuralFactsPersistenceError::invalid)?;

        let mut recovered_regions = Vec::with_capacity(persisted.recovered_regions.len());
        for region in persisted.recovered_regions {
            let span = hydrate_span(region.span, &source)?;
            if recovered_regions
                .last()
                .is_some_and(|previous: &RecoveredRegion| previous.range.end_byte > span.start_byte)
            {
                return Err(StructuralFactsPersistenceError::invalid(format!(
                    "recovered region {}..{} is out of order or overlaps its predecessor",
                    span.start_byte, span.end_byte
                )));
            }
            recovered_regions.push(RecoveredRegion {
                range: Range {
                    start_byte: span.start_byte,
                    end_byte: span.end_byte,
                    start_line: line_of_byte(&line_starts, span.start_byte),
                    end_line: line_of_byte(&line_starts, span.end_byte),
                },
                inside_callable: Some(region.inside_callable),
            });
        }

        let (nodes, roles, occurrence_roles) =
            append_syntax_error_facts(nodes, roles, occurrence_roles, &recovered_regions);
        let mut facts = Self::new(
            source,
            line_starts,
            nodes,
            roles,
            occurrence_roles,
            recovered_regions,
        );
        facts.role_coverage = coverage;
        Ok(facts)
    }

    pub fn nodes(&self) -> &[NormalizedNode] {
        &self.nodes
    }

    pub fn node(&self, id: u32) -> &NormalizedNode {
        &self.nodes[id as usize]
    }

    /// The callee name call `id` derives from its recorded name token, when
    /// its spelling is not the written token itself: `attr=` for a Ruby
    /// attribute writer, `[]` or `[]=` for an element access. `None` for a
    /// written callee and for every non-call fact.
    pub fn spelled_callee_name(&self, id: u32) -> Option<String> {
        let node = self.node(id);
        let spelling = node.call_site.as_ref()?.callee_spelling;
        if spelling == CalleeSpelling::Written {
            return None;
        }
        Some(spelling.callee_name(node.name?.text(self.source())))
    }

    /// The primary name fact `id` answers to: its recorded name token, or a
    /// spelled call's derived callee name ([`Self::spelled_callee_name`]).
    pub fn node_name_text(&self, id: u32) -> Option<std::borrow::Cow<'_, str>> {
        match self.spelled_callee_name(id) {
            Some(name) => Some(std::borrow::Cow::Owned(name)),
            None => self
                .node(id)
                .name
                .map(|span| std::borrow::Cow::Borrowed(span.text(self.source()))),
        }
    }

    /// Single owner for every name text fact `id` answers to, in source order.
    /// A spelled call yields its derived callee name; every other node yields
    /// the text of each span in [`NormalizedNode::name_spans`].
    pub fn node_name_texts(&self, id: u32) -> impl Iterator<Item = std::borrow::Cow<'_, str>> + '_ {
        let spelled = self.spelled_callee_name(id);
        let spans = spelled
            .is_none()
            .then(|| self.node(id).name_spans())
            .into_iter()
            .flatten()
            .map(|span| std::borrow::Cow::Borrowed(span.text(self.source())));
        spelled
            .into_iter()
            .map(std::borrow::Cow::Owned)
            .chain(spans)
    }

    /// Convert any valid byte span in this file into a 1-based line `Range`.
    pub fn range_of_span(&self, span: Span) -> Range {
        Range {
            start_byte: span.start_byte,
            end_byte: span.end_byte,
            start_line: self.line_of_byte(span.start_byte),
            end_line: self.line_of_byte(span.end_byte),
        }
    }

    /// Semantic role edges for `id`, in their original source order.
    pub fn roles(&self, id: u32) -> &[RoleTarget] {
        self.roles.row(id as usize)
    }

    pub fn role_targets(&self, id: u32, role: Role) -> impl Iterator<Item = &RoleTarget> {
        self.roles(id)
            .iter()
            .filter(move |target| target.role == role)
    }

    /// Occurrence-role classifications carried by `id`, in emission order.
    /// Empty for every node the adapter did not classify.
    pub fn occurrence_roles(&self, id: u32) -> &[OccurrenceRole] {
        self.occurrence_roles.row(id as usize)
    }

    pub fn role_coverage(
        &self,
        owner: u32,
        role: Role,
    ) -> Option<brokk_bifrost_core::analyzer::structural::kinds::RoleCoverage> {
        self.role_coverage
            .binary_search_by_key(&(owner, role), |&(owner, role, _)| (owner, role))
            .ok()
            .map(|index| self.role_coverage[index].2)
    }

    pub fn role_coverage_rows(
        &self,
    ) -> &[(
        u32,
        Role,
        brokk_bifrost_core::analyzer::structural::kinds::RoleCoverage,
    )] {
        &self.role_coverage
    }

    /// Total occurrence-role classifications retained across this file.
    pub fn occurrence_role_count(&self) -> usize {
        self.occurrence_roles.len()
    }

    /// The regions tree-sitter error recovery produced, in source order.
    pub fn recovered_regions(&self) -> &[RecoveredRegion] {
        &self.recovered_regions
    }

    /// Total semantic role edges retained across every fact in this file.
    ///
    /// This is representation-neutral bookkeeping for diagnostics and
    /// memory benchmarks; callers that need the edges themselves should use
    /// the fact-level role accessors.
    pub fn role_count(&self) -> usize {
        self.roles.len()
    }

    /// Total bounded extraction work retained by this snapshot.
    ///
    /// Normalized nodes and their semantic role edges share the CodeQuery
    /// fact budget: either collection can grow independently for valid syntax.
    pub fn work_item_count(&self) -> usize {
        self.nodes.len().saturating_add(self.roles.len())
    }

    pub fn subtree_end(&self, id: u32) -> u32 {
        self.node(id).subtree_end
    }

    /// 1-based line containing `byte`, matching the `Range` convention used
    /// across the analyzer.
    pub fn line_of_byte(&self, byte: usize) -> usize {
        line_of_byte(&self.line_starts, byte)
    }

    /// Line-start offsets of `source()`, as `compute_line_starts` builds them.
    /// Readers that render many ranges in this source borrow this table rather
    /// than rescanning the source per range.
    #[doc(hidden)]
    pub fn line_starts(&self) -> &[usize] {
        &self.line_starts
    }

    pub fn line_column_of_byte(&self, byte: usize) -> (usize, usize) {
        crate::text_utils::line_column_for_offset(&self.source, &self.line_starts, byte)
    }

    /// Rough heap footprint for the facts-cache weigher; exactness doesn't
    /// matter, monotonicity with actual size does. Each owned buffer is
    /// rounded to what the allocator hands out.
    pub fn estimated_bytes(&self) -> u64 {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::allocated_vec_slot_bytes;
        let text = |value: &String| allocation_size(value.capacity()) as u64;
        (allocation_size(self.source.capacity()) as u64)
            .saturating_add(allocated_vec_slot_bytes(&self.line_starts) as u64)
            .saturating_add(allocated_vec_slot_bytes(&self.nodes) as u64)
            .saturating_add(
                self.nodes
                    .iter()
                    .map(|node| allocated_vec_slot_bytes(&node.extra_names) as u64)
                    .sum::<u64>(),
            )
            .saturating_add(
                self.nodes
                    .iter()
                    .filter_map(|node| node.declaration_attributes.as_ref())
                    .map(|attributes| {
                        allocated_vec_slot_bytes(&attributes.modifiers) as u64
                            + attributes.modifiers.iter().map(text).sum::<u64>()
                            + attributes.type_kind.as_ref().map_or(0, text)
                    })
                    .sum::<u64>(),
            )
            .saturating_add(self.roles.allocated_estimated_bytes())
            .saturating_add(
                self.roles
                    .values()
                    .iter()
                    .filter_map(|role| match &role.canonical_operator {
                        Some(std::borrow::Cow::Owned(value)) => {
                            Some(allocation_size(value.capacity()) as u64)
                        }
                        _ => None,
                    })
                    .sum::<u64>(),
            )
            .saturating_add(self.occurrence_roles.allocated_estimated_bytes())
            .saturating_add(allocated_vec_slot_bytes(&self.recovered_regions) as u64)
            .saturating_add(allocated_vec_slot_bytes(&self.role_coverage) as u64)
            .saturating_add(
                self.nodes
                    .iter()
                    .filter_map(|n| n.integer_literal_value.as_ref())
                    .filter_map(|i| i.decimal.as_ref())
                    .map(text)
                    .sum::<u64>(),
            )
            .saturating_add(
                self.nodes
                    .iter()
                    .filter_map(|n| n.call_site.as_ref())
                    .filter_map(|call| call.callee_provenance.as_ref())
                    .map(|p| {
                        allocated_vec_slot_bytes(&p.bounds) as u64
                            + p.bounds.iter().map(text).sum::<u64>()
                    })
                    .sum::<u64>(),
            )
            .saturating_add(
                self.nodes
                    .iter()
                    .filter_map(|node| node.construct.as_ref())
                    .map(text)
                    .sum::<u64>(),
            )
            .saturating_add(
                self.nodes
                    .iter()
                    .filter_map(|node| node.string_value.as_ref())
                    .map(text)
                    .sum::<u64>(),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AssignmentSequenceKind, AssignmentShape, FileFacts, IntegerLiteralValue, NormalizedNode,
        PersistedSpan, RoleTarget, Span,
    };

    use crate::analyzer::structural::kinds::{NormalizedKind, Role};
    use crate::analyzer::structural::occurrences::OccurrenceRole;
    use crate::analyzer::{Language, Range};
    use crate::compact_graph::{CompactRows, CompactRowsBuilder};
    use brokk_bifrost_core::analyzer::structural::callable::{
        CallKind, CallShapeCoverage, CallSiteFacts, CalleeSpelling,
    };

    use brokk_bifrost_core::analyzer::structural::code::VocabularyCode;
    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;

    fn role_target(role: Role, start_byte: usize) -> RoleTarget {
        RoleTarget {
            canonical_operator: None,
            role,
            mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Plain,
            keyword: None,
            node: None,
            span: Span {
                start_byte,
                end_byte: start_byte + 1,
            },
            name: None,
        }
    }

    fn empty_occurrence_rows(rows: usize) -> CompactRows<OccurrenceRole> {
        CompactRows::from_parts(vec![0; rows + 1], Vec::new())
    }

    fn node() -> NormalizedNode {
        NormalizedNode {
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
            range: Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
            parent: None,
            name: None,
            extra_names: Vec::new(),
            subtree_end: 1,
            call_site: None,
        }
    }

    fn relational_fixture() -> FileFacts {
        let source = "f(é)\n".to_owned();
        let nodes = vec![
            NormalizedNode {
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
                construct: Some("fixture_call".to_owned()),
                range: Range {
                    start_byte: 0,
                    end_byte: 5,
                    start_line: 1,
                    end_line: 1,
                },
                parent: None,
                name: Some(Span {
                    start_byte: 0,
                    end_byte: 1,
                }),
                extra_names: Vec::new(),
                subtree_end: 2,
                call_site: Some(CallSiteFacts {
                    callee_name_fixed_by_method_syntax: true,
                    callee_provenance: None,
                    call_kind: Some(CallKind::Method),
                    coverage: CallShapeCoverage::Partial,
                    continues_callee_groups: true,
                    callee_spelling: CalleeSpelling::AttributeWriter,
                }),
            },
            NormalizedNode {
                kind: NormalizedKind::BooleanLiteral,
                secondary_kind: None,
                boolean_value: Some(true),
                parenthesized: None,
                assignment_shape: None,
                integer_literal_value: None,
                duplicate_key: None,
                is_async: None,
                unsafe_context: None,
                declaration_attributes: None,
                string_value: None,
                construct: None,
                range: Range {
                    start_byte: 2,
                    end_byte: 4,
                    start_line: 1,
                    end_line: 1,
                },
                parent: Some(0),
                name: Some(Span {
                    start_byte: 2,
                    end_byte: 4,
                }),
                extra_names: Vec::new(),
                subtree_end: 2,
                call_site: None,
            },
        ];
        let mut roles = CompactRowsBuilder::with_capacity(2, 2);
        roles.push_row([
            RoleTarget {
                canonical_operator: None,
                role: Role::Callee,
                mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Plain,
                keyword: None,
                node: None,
                span: Span {
                    start_byte: 0,
                    end_byte: 1,
                },
                name: Some(Span {
                    start_byte: 0,
                    end_byte: 1,
                }),
            },
            RoleTarget {
                canonical_operator: None,
                role: Role::Kwarg,
                mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Spread,
                keyword: Some(Span {
                    start_byte: 0,
                    end_byte: 1,
                }),
                node: Some(1),
                span: Span {
                    start_byte: 2,
                    end_byte: 4,
                },
                name: Some(Span {
                    start_byte: 2,
                    end_byte: 4,
                }),
            },
        ]);
        roles.push_row([]);
        let mut occurrence_roles = CompactRowsBuilder::with_capacity(2, 1);
        occurrence_roles.push_row([]);
        occurrence_roles.push_row([OccurrenceRole::ValueReference]);
        FileFacts::new(
            source,
            vec![0, 6],
            nodes,
            roles.finish(),
            occurrence_roles.finish(),
            Vec::new(),
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19880: element coverage could not be decoded and persisted"
    )]
    fn persisted_element_coverage_and_old_rows_round_trip() {
        let fixture = relational_fixture();
        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[0].kind = NormalizedKind::CollectionLiteral.code();
        let old = FileFacts::from_persisted_rows(fixture.source().into(), rows.clone()).unwrap();
        assert_eq!(old.role_coverage(0, Role::Element), None);
        rows.role_coverage
            .push((0, Role::Element.code(), 1, Some(vec![0, 1])));
        let hydrated = FileFacts::from_persisted_rows(fixture.source().into(), rows).unwrap();
        let persisted = hydrated.persisted_rows().unwrap();
        assert_eq!(
            persisted.role_coverage,
            vec![(0, Role::Element.code(), 1, Some(vec![0, 1]))]
        );
    }

    #[test]
    fn role_debug_preserves_legacy_selection_digest_input() {
        assert_eq!(
            format!("{:?}", role_target(Role::Callee, 0)),
            "RoleTarget { role: Callee, mode: Plain, keyword: None, node: None, span: Span { start_byte: 0, end_byte: 1 }, name: None }"
        );
    }

    #[test]
    fn canonical_operator_hydrates_and_rejects_other_roles() {
        let fixture = relational_fixture();
        let mut rows = fixture.persisted_rows().unwrap();
        rows.roles[0].canonical_operator = Some("is not".to_owned());
        assert!(FileFacts::from_persisted_rows(fixture.source().into(), rows.clone()).is_err());
        rows.roles[0].role = Role::Operator.code();
        let hydrated = FileFacts::from_persisted_rows(fixture.source().into(), rows).unwrap();
        assert_eq!(
            hydrated.roles(0)[0].canonical_operator.as_deref(),
            Some("is not")
        );
        assert_eq!(
            hydrated.persisted_rows().unwrap().roles[0]
                .canonical_operator
                .as_deref(),
            Some("is not")
        );
    }

    #[test]
    #[hardwon(
        "#21741: secondary-kind role coverage must hydrate and malformed kinds must fail closed"
    )]
    fn persisted_secondary_kind_role_coverage() {
        let fixture = relational_fixture();
        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[0].kind = NormalizedKind::Assignment.code();
        rows.nodes[0].secondary_kind = Some(NormalizedKind::Declaration.code());
        rows.role_coverage.push((0, Role::Members.code(), 0, None));
        let hydrated =
            FileFacts::from_persisted_rows(fixture.source().into(), rows.clone()).unwrap();
        assert_eq!(
            hydrated.role_coverage(0, Role::Members),
            Some(crate::analyzer::structural::kinds::RoleCoverage::Complete)
        );
        let mut invalid_role = rows.clone();
        invalid_role.role_coverage[0].1 = Role::Element.code();
        assert!(FileFacts::from_persisted_rows(fixture.source().into(), invalid_role).is_err());
        rows.nodes[0].secondary_kind = Some(u8::MAX);
        assert!(FileFacts::from_persisted_rows(fixture.source().into(), rows).is_err());
    }

    #[test]
    fn persisted_role_coverage_rejects_invalid_rows() {
        let fixture = relational_fixture();
        // Coverage needs an owner whose kind takes a coverage role, so the
        // fixture's call is persisted as a method for this test.
        let method_rows = || {
            let mut rows = fixture.persisted_rows().unwrap();
            rows.nodes[0].kind = NormalizedKind::Method.code();
            rows
        };
        let parameters = Role::Parameters.code();
        let valid = (0, parameters, 0, None);
        let mut rows = method_rows();
        rows.role_coverage.push(valid.clone());
        let hydrated = FileFacts::from_persisted_rows(fixture.source().into(), rows).unwrap();
        assert_eq!(
            hydrated.role_coverage(0, Role::Parameters),
            Some(crate::analyzer::structural::kinds::RoleCoverage::Complete)
        );

        let bad = [
            vec![(2, parameters, 0, None)],
            vec![(0, Role::Members.code(), 0, None)],
            vec![(0, Role::Callee.code(), 0, None)],
            // A list role valid for the owner but without a coverage producer.
            vec![(0, Role::Arg.code(), 0, None)],
            vec![valid.clone(), valid.clone()],
            vec![(1, parameters, 0, None), valid.clone()],
            vec![(0, parameters, 0, Some(vec![0]))],
            vec![(0, parameters, 1, None)],
            vec![(0, parameters, 1, Some(vec![]))],
            vec![(0, parameters, 1, Some(vec![1, 0]))],
            vec![(0, parameters, 1, Some(vec![0, 0]))],
            vec![(0, parameters, 1, Some(vec![7]))],
            vec![(0, parameters, 2, None)],
        ];
        for coverage in bad {
            let mut rows = method_rows();
            rows.role_coverage = coverage.clone();
            assert!(
                FileFacts::from_persisted_rows(fixture.source().into(), rows).is_err(),
                "{coverage:?}"
            );
        }
        let mut rows = method_rows();
        rows.roles[0].role = parameters;
        rows.role_coverage.push(valid);
        assert!(FileFacts::from_persisted_rows(fixture.source().into(), rows).is_err());
    }

    #[test]
    fn relational_hydration_rejects_nonpreceding_parents_before_name_inheritance() {
        let fixture = relational_fixture();
        // The persisted preorder protocol requires parent < node_id, even
        // when an otherwise valid source name would need ancestor lookup.
        for parent in [1, 2, u32::MAX] {
            for inherited in [false, true] {
                let mut rows = fixture.persisted_rows().unwrap();
                rows.nodes[1].parent = Some(parent);
                if inherited {
                    rows.nodes[1].name = rows.nodes[0].name;
                }
                let result: Result<_, super::StructuralFactsPersistenceError> =
                    FileFacts::from_persisted_rows(fixture.source().into(), rows);
                assert!(result.is_err(), "parent={parent}, inherited={inherited}");
            }
        }
        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[0].parent = Some(1);
        rows.nodes[1].parent = Some(0);
        assert!(FileFacts::from_persisted_rows(fixture.source().into(), rows).is_err());
    }

    #[test]
    #[hardwon(
        "dce884c96143: quicksilver round 12 on brokk-bifrost-analysis: sibling subtree intervals overlap despite parent ancestry"
    )]
    fn relational_intervals_agree_with_parent_chains() {
        let fixture = relational_fixture();
        // Exhaust all parent links and interval endpoints for four preorder rows.
        // The oracle follows parent links, independently of interval arithmetic.
        for parent_code in 0..24usize {
            let mut code = parent_code;
            let mut parents = [None; 4];
            for (id, parent) in parents.iter_mut().enumerate().skip(1) {
                let choice = code % (id + 1);
                code /= id + 1;
                *parent = (choice < id).then_some(choice as u32);
            }
            for end_code in 0..120usize {
                let mut code = end_code;
                let mut rows = fixture.persisted_rows().unwrap();
                let template = rows.nodes[0].clone();
                rows.nodes = (0..4)
                    .map(|id| {
                        let mut row = template.clone();
                        row.node_id = id;
                        row.parent = parents[id as usize];
                        row.subtree_end = id + (code % (5 - id as usize)) as u32;
                        code /= 5 - id as usize;
                        row
                    })
                    .collect();
                rows.roles.clear();
                rows.occurrence_roles.clear();
                let valid = rows.nodes.iter().enumerate().all(|(ancestor, row)| {
                    row.subtree_end > ancestor as u32
                        && (0..4u32).all(|descendant| {
                            let mut current = parents[descendant as usize];
                            let mut in_chain = false;
                            while let Some(parent) = current {
                                in_chain |= parent == ancestor as u32;
                                current = parents[parent as usize];
                            }
                            in_chain
                                == ((ancestor as u32) < descendant && descendant < row.subtree_end)
                        })
                });
                let description = format!("parents={parents:?}, nodes={:?}", rows.nodes);
                assert_eq!(
                    FileFacts::from_persisted_rows(fixture.source().into(), rows).is_ok(),
                    valid,
                    "{description}"
                );
            }
        }
    }

    #[test]
    fn integer_rows_preserve_bounded_decimal_and_signed_low_bits() {
        let fixture = relational_fixture();
        for negative in [false, true] {
            for decimal in [
                Some("0"),
                Some("1"),
                Some("4294967297"),
                Some("18446744073709551615"),
                Some("340282366920938463463374607431768211455"),
                None,
            ] {
                let magnitude = decimal.map_or(17, |value| {
                    (value.parse::<u128>().unwrap() % (1u128 << 32)) as u32
                });
                let value = IntegerLiteralValue {
                    decimal: decimal.map(str::to_owned),
                    negative,
                    low_bits: if negative {
                        0u32.wrapping_sub(magnitude)
                    } else {
                        magnitude
                    },
                };
                let mut rows = fixture.persisted_rows().unwrap();
                rows.nodes[0].kind = NormalizedKind::NumericLiteral.code();
                rows.nodes[0].call_site = None;
                rows.nodes[0].integer_literal_value = Some(value.clone());
                let hydrated =
                    FileFacts::from_persisted_rows(fixture.source().into(), rows).unwrap();
                assert_eq!(hydrated.node(0).integer_literal_value, Some(value));
            }
        }
        for decimal in ["00", "01", "", "+1", "-1", " 1", "1a"] {
            let mut rows = fixture.persisted_rows().unwrap();
            rows.nodes[0].kind = NormalizedKind::NumericLiteral.code();
            rows.nodes[0].call_site = None;
            rows.nodes[0].integer_literal_value = Some(IntegerLiteralValue {
                decimal: Some(decimal.into()),
                low_bits: if decimal == "00" { 0 } else { 1 },
                negative: false,
            });
            assert!(
                FileFacts::from_persisted_rows(fixture.source().into(), rows).is_err(),
                "{decimal:?}"
            );
        }
    }

    #[test]
    fn parsed_recovery_keeps_containment_unknown_until_hydration() {
        use brokk_bifrost_core::analyzer::source_facts::SourceFactRows;
        use brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows;
        for span in [
            Span {
                start_byte: 0,
                end_byte: 2,
            },
            Span {
                start_byte: 3,
                end_byte: 4,
            },
        ] {
            let parsed = FileFacts::from_source_and_rows(
                "\u{e9} ?".into(),
                SourceFactRows::new(Vec::new(), Vec::new()),
                StructuralFactRows::new(
                    Vec::new(),
                    CompactRows::from_parts(vec![0], Vec::new()),
                    CompactRows::from_parts(vec![0], Vec::new()),
                    vec![span],
                ),
            );
            let unknown = parsed.recovered_regions()[0];
            assert_eq!(unknown.inside_callable, None);
            assert_eq!(unknown.range.start_byte, span.start_byte);
            assert!(unknown.may_hide(&[NormalizedKind::Return], Language::Kotlin));
            assert!(!unknown.may_hide(&[NormalizedKind::SyntaxError], Language::Kotlin));
            for contained in [false, true] {
                let rows = super::PersistedStructuralFacts {
                    source_bytes: parsed.source().len() as u32,
                    nodes: Vec::new(),
                    roles: Vec::new(),
                    occurrence_roles: Vec::new(),
                    role_coverage: Vec::new(),
                    recovered_regions: vec![super::PersistedRecoveredRegion {
                        span: PersistedSpan {
                            start: span.start_byte as u32,
                            end: span.end_byte as u32,
                        },
                        inside_callable: contained,
                    }],
                };
                let hydrated =
                    FileFacts::from_persisted_rows(parsed.source().into(), rows).unwrap();
                assert_eq!(
                    hydrated.recovered_regions()[0]
                        .may_hide(&[NormalizedKind::Return], Language::Kotlin),
                    contained
                );
            }
        }
    }

    #[test]
    fn php_outside_callable_recovery_can_hide_statements_and_ternaries() {
        let region = super::RecoveredRegion {
            range: Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
            inside_callable: Some(false),
        };
        for kind in [
            NormalizedKind::If,
            NormalizedKind::Return,
            NormalizedKind::WhileLoop,
        ] {
            assert!(region.may_hide(&[kind], Language::Php));
            assert!(!region.may_hide(&[kind], Language::Kotlin));
        }
        assert!(!region.may_hide(&[NormalizedKind::SyntaxError], Language::Php));
        assert!(region.may_hide(&[], Language::Php));
    }

    #[cfg(test)]
    #[test]
    fn relational_round_trip_reconstructs_identical_hot_facts() {
        let original = relational_fixture();
        let rows = original.persisted_rows().unwrap();
        assert_eq!(rows.source_bytes, original.source().len() as u32);
        assert_eq!(rows.nodes[0].kind, NormalizedKind::Call.code());
        assert_eq!(rows.roles[1].role, Role::Kwarg.code());
        assert_eq!(
            rows.occurrence_roles[0].role,
            OccurrenceRole::ValueReference.code()
        );

        let decoded = FileFacts::from_persisted_rows(original.source().to_owned(), rows).unwrap();

        assert_eq!(decoded.source(), original.source());
        assert_eq!(decoded.nodes().len(), original.nodes().len());
        for (actual, expected) in decoded.nodes().iter().zip(original.nodes()) {
            assert_eq!(actual.kind, expected.kind);
            assert_eq!(actual.boolean_value, expected.boolean_value);
            assert_eq!(actual.parenthesized, expected.parenthesized);
            assert_eq!(actual.assignment_shape, expected.assignment_shape);
            assert_eq!(actual.integer_literal_value, expected.integer_literal_value);
            assert_eq!(actual.duplicate_key, expected.duplicate_key);
            assert_eq!(actual.construct, expected.construct);
            assert_eq!(
                actual.declaration_attributes,
                expected.declaration_attributes
            );
            assert_eq!(actual.range, expected.range);
            assert_eq!(actual.parent, expected.parent);
            assert_eq!(actual.name, expected.name);
            assert_eq!(actual.subtree_end, expected.subtree_end);
            assert_eq!(actual.call_site, expected.call_site);
        }
        assert_eq!(decoded.role_count(), original.role_count());
        for node in 0..original.nodes().len() as u32 {
            for (actual, expected) in decoded.roles(node).iter().zip(original.roles(node)) {
                assert_eq!(actual.role, expected.role);
                assert_eq!(actual.mode, expected.mode);
                assert_eq!(actual.keyword, expected.keyword);
                assert_eq!(actual.node, expected.node);
                assert_eq!(actual.span, expected.span);
                assert_eq!(actual.name, expected.name);
            }
            assert_eq!(
                decoded.occurrence_roles(node),
                original.occurrence_roles(node)
            );
        }
        assert_eq!(decoded.line_of_byte(0), 1);
        assert_eq!(decoded.line_of_byte(6), 2);
    }

    #[cfg(test)]
    #[test]
    fn assignment_shape_survives_relational_hydration() {
        let fixture = relational_fixture();
        let expected = AssignmentShape {
            target_kind: AssignmentSequenceKind::Tuple,
            value_kind: AssignmentSequenceKind::List,
            target_unstarred_count: 2,
            value_unstarred_count: 3,
            target_starred: false,
            value_starred: false,
        };
        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[0].kind = NormalizedKind::Assignment.code();
        rows.nodes[0].call_site = None;
        rows.nodes[0].assignment_shape = Some(expected);

        let hydrated = FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
            .expect("assignment shape persists as typed fields");

        assert_eq!(hydrated.nodes()[0].assignment_shape, Some(expected));
    }

    #[cfg(test)]
    #[test]
    fn duplicate_key_fact_survives_relational_hydration() {
        let fixture = relational_fixture();
        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[0].kind = NormalizedKind::ObjectProperty.code();
        rows.nodes[0].call_site = None;
        rows.nodes[0].duplicate_key = Some(true);

        let hydrated = FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
            .expect("duplicate-key fact persists as a typed scalar");

        assert_eq!(hydrated.nodes()[0].duplicate_key, Some(true));
    }

    #[cfg(test)]
    #[test]
    fn secondary_kind_survives_relational_hydration_and_rejects_overlap() {
        let fixture = relational_fixture();
        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[0].kind = NormalizedKind::Assignment.code();
        rows.nodes[0].secondary_kind = Some(NormalizedKind::Declaration.code());
        rows.nodes[0].call_site = None;

        let hydrated = FileFacts::from_persisted_rows(fixture.source().to_owned(), rows.clone())
            .expect("orthogonal secondary kind persists and hydrates");
        assert_eq!(
            hydrated.nodes()[0].secondary_kind,
            Some(NormalizedKind::Declaration)
        );
        assert!(hydrated.nodes()[0].satisfies_kind(NormalizedKind::Assignment));
        assert!(hydrated.nodes()[0].satisfies_kind(NormalizedKind::Declaration));
        assert!(!hydrated.nodes()[0].satisfies_kind(NormalizedKind::Class));

        let mut overlapping = rows;
        overlapping.nodes[0].secondary_kind = Some(NormalizedKind::Assignment.code());
        assert!(FileFacts::from_persisted_rows(fixture.source().to_owned(), overlapping).is_err());
    }

    #[cfg(test)]
    #[test]
    fn relational_hydration_rejects_inconsistent_rows() {
        let fixture = relational_fixture();

        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[1].name = Some(PersistedSpan { start: 0, end: 1 });
        let decoded = FileFacts::from_persisted_rows(fixture.source().to_owned(), rows).unwrap();
        assert_eq!(
            decoded.nodes()[1].name,
            Some(Span {
                start_byte: 0,
                end_byte: 1
            })
        );

        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[1].name = Some(PersistedSpan {
            start: 0,
            end: fixture.source().len() as u32 + 1,
        });
        assert!(
            FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
                .unwrap_err()
                .to_string()
                .contains("outside source length")
        );

        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[1].name = Some(PersistedSpan { start: 4, end: 2 });
        assert!(
            FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
                .unwrap_err()
                .to_string()
                .contains("outside source length")
        );

        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[1].name = Some(PersistedSpan { start: 2, end: 3 });
        assert!(
            FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
                .unwrap_err()
                .to_string()
                .contains("UTF-8 boundaries")
        );

        let mut rows = fixture.persisted_rows().unwrap();
        rows.source_bytes -= 1;
        assert!(
            FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
                .unwrap_err()
                .to_string()
                .contains("source length")
        );

        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[0].kind = u8::MAX;
        assert!(
            FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
                .unwrap_err()
                .to_string()
                .contains("unknown structural kind code")
        );

        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[1].node_id = 7;
        assert!(
            FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
                .unwrap_err()
                .to_string()
                .contains("out of order")
        );

        let mut rows = fixture.persisted_rows().unwrap();
        rows.roles[1].ordinal = 9;
        assert!(
            FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
                .unwrap_err()
                .to_string()
                .contains("role ordinal")
        );

        let mut rows = fixture.persisted_rows().unwrap();
        rows.nodes[0].boolean_value = Some(true);
        assert!(
            FileFacts::from_persisted_rows(fixture.source().to_owned(), rows)
                .unwrap_err()
                .to_string()
                .contains("non-boolean kind call")
        );
    }

    #[cfg(test)]
    #[hardwon("#783: structural fact memory accounting ignored retained allocation capacity")]
    #[test]
    fn estimated_bytes_counts_retained_allocation_capacity() {
        let mut source = String::with_capacity(128);
        source.push('x');
        let mut line_starts = Vec::with_capacity(32);
        line_starts.push(0);
        let mut nodes = Vec::with_capacity(8);
        nodes.push(node());
        let mut roles = CompactRowsBuilder::with_capacity(1, 1);
        let mut target = role_target(Role::Operator, 0);
        let mut spelling = String::with_capacity(128);
        spelling.push_str("is not");
        target.canonical_operator = Some(std::borrow::Cow::Owned(spelling));
        roles.push_row([target]);
        let roles = roles.finish();
        let occurrence_roles = empty_occurrence_rows(1);
        let facts = FileFacts::new(
            source,
            line_starts,
            nodes,
            roles,
            occurrence_roles,
            Vec::new(),
        );

        let source_length_based = facts.source.len() as u64
            + (facts.line_starts.len() * std::mem::size_of::<usize>()) as u64
            + (facts.nodes.len() * std::mem::size_of::<NormalizedNode>()) as u64
            + facts.roles.estimated_bytes()
            + facts.occurrence_roles.estimated_bytes()
            + facts
                .nodes
                .iter()
                .filter_map(|node| node.construct.as_ref())
                .map(|construct| construct.capacity() as u64)
                .sum::<u64>();
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::allocated_vec_slot_bytes;
        let capacity_based = allocation_size(facts.source.capacity()) as u64
            + allocated_vec_slot_bytes(&facts.line_starts) as u64
            + allocated_vec_slot_bytes(&facts.nodes) as u64
            + facts.roles.allocated_estimated_bytes()
            + allocation_size(128) as u64
            + facts.occurrence_roles.allocated_estimated_bytes()
            + facts
                .nodes
                .iter()
                .filter_map(|node| node.construct.as_ref())
                .map(|construct| allocation_size(construct.capacity()) as u64)
                .sum::<u64>();

        assert!(capacity_based > source_length_based);
        assert_eq!(facts.estimated_bytes(), capacity_based);
        assert_eq!(facts.role_count(), 1);
        assert_eq!(facts.roles(0).len(), 1);
        assert_eq!(facts.role_targets(0, Role::Operator).count(), 1);
        assert_eq!(facts.occurrence_role_count(), 0);
        assert!(facts.occurrence_roles(0).is_empty());
    }
}
