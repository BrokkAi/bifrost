//! Pure declaration rows prepared before publication.

#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct PreparedUnitRow {
    #[doc(hidden)]
    pub key: i64,
    #[doc(hidden)]
    pub kind: i64,
    #[doc(hidden)]
    pub short_name: String,
    #[doc(hidden)]
    pub identifier: String,
    #[doc(hidden)]
    pub content_qualifier: String,
    #[doc(hidden)]
    pub exact_fqn: Option<String>,
    #[doc(hidden)]
    pub normalized_fqn: Option<String>,
    #[doc(hidden)]
    pub simple_type_name: Option<String>,
    #[doc(hidden)]
    pub signature: Option<String>,
    #[doc(hidden)]
    pub synthetic: i64,
    #[doc(hidden)]
    pub is_type_alias: i64,
    #[doc(hidden)]
    pub top_level_ordinal: Option<i64>,
    #[doc(hidden)]
    pub in_declarations: i64,
    #[doc(hidden)]
    pub in_definition_lookup: i64,
    #[doc(hidden)]
    pub in_test_region: i64,
    #[doc(hidden)]
    pub fq_segment_count: i64,
    #[doc(hidden)]
    pub fq_segment_bytes: i64,
    #[doc(hidden)]
    pub fq_anchor_kind: Option<&'static str>,
    #[doc(hidden)]
    pub fq_anchor_pop: Option<i64>,
    #[doc(hidden)]
    pub fq_package_tail_segments: Option<i64>,
    #[doc(hidden)]
    pub exact_fqn_tail: Option<String>,
    #[doc(hidden)]
    pub normalized_fqn_tail: Option<String>,
    #[doc(hidden)]
    pub exact_parent_fqn_tail: Option<String>,
    #[doc(hidden)]
    pub normalized_parent_fqn_tail: Option<String>,
    #[doc(hidden)]
    pub package_fqn_tail: Option<String>,
    /// `(ordinal, kind, text)` rows for `code_unit_fq_segments`.
    #[doc(hidden)]
    pub relational_fq_segments: Vec<(i64, &'static str, String)>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct PreparedUnitFq {
    #[doc(hidden)]
    pub anchor_kind: Option<&'static str>,
    #[doc(hidden)]
    pub anchor_pop: Option<i64>,
    #[doc(hidden)]
    pub package_tail_segments: i64,
    #[doc(hidden)]
    pub exact_tail: String,
    #[doc(hidden)]
    pub normalized_tail: Option<String>,
    #[doc(hidden)]
    pub exact_parent_tail: String,
    #[doc(hidden)]
    pub normalized_parent_tail: Option<String>,
    #[doc(hidden)]
    pub package_tail: String,
    #[doc(hidden)]
    pub segments: Vec<(i64, &'static str, String)>,
}
