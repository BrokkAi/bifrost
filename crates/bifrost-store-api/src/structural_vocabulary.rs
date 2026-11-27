use brokk_bifrost_core::analyzer::structural::facts::AssignmentShape;
use brokk_bifrost_core::analyzer::structural::facts::IntegerLiteralValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistedSpan {
    #[doc(hidden)]
    pub start: u32,
    #[doc(hidden)]
    pub end: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedStructuralNode {
    pub node_id: u32,
    /// `NormalizedKind::code()`, decoded in `from_persisted_rows`.
    pub kind: u8,
    /// Optional orthogonal `NormalizedKind::code()`, decoded in `from_persisted_rows`.
    pub secondary_kind: Option<u8>,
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
    pub span: PersistedSpan,
    pub parent: Option<u32>,
    pub name: Option<PersistedSpan>,
    pub extra_names: Vec<PersistedSpan>,
    pub subtree_end: u32,
    pub call_site: Option<PersistedCallSite>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedCallSite {
    pub callee_provenance:
        Option<brokk_bifrost_core::analyzer::structural::callable::CalleeProvenanceFact>,
    pub call_kind: Option<u8>,
    pub coverage: u8,
    pub continues_callee_groups: bool,
    /// `CalleeSpelling::code()`, decoded in `from_persisted_rows`.
    pub callee_spelling: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedStructuralRole {
    pub source_node_id: u32,
    pub ordinal: u32,
    /// `Role::code()`, decoded in `from_persisted_rows`.
    pub role: u8,
    pub mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode,
    pub keyword: Option<PersistedSpan>,
    pub node: Option<u32>,
    pub span: PersistedSpan,
    pub name: Option<PersistedSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedOccurrenceRole {
    pub node_id: u32,
    pub ordinal: u32,
    /// `OccurrenceRole::code()`, decoded in `from_persisted_rows`.
    pub role: u8,
}

/// One `source_structural_recovered_regions` row with the store's answer to
/// whether a callable fact contains it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistedRecoveredRegion {
    #[doc(hidden)]
    pub span: PersistedSpan,
    pub inside_callable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistedStructuralFacts {
    pub source_bytes: u32,
    pub nodes: Vec<PersistedStructuralNode>,
    pub roles: Vec<PersistedStructuralRole>,
    pub occurrence_roles: Vec<PersistedOccurrenceRole>,
    pub role_coverage: Vec<(u32, u8, u8, Option<Vec<u8>>)>,
    #[doc(hidden)]
    pub recovered_regions: Vec<PersistedRecoveredRegion>,
}

#[derive(Debug)]
#[doc(hidden)]
pub enum StructuralFactRowsRead {
    Ready(PersistedStructuralFacts),
    Exceeded { minimum_work_items: usize },
    Unavailable,
    Cancelled,
}
