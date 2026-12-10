use super::CodeQueryCallResult;
use super::CodeQueryCandidateRef;
use super::CodeQueryCapture;
use super::CodeQueryDeclaration;
use super::CodeQueryRange;
use super::CodeQueryRelatedSource;
use super::CodeQuerySourceSite;
use super::CodeQueryStateEventRef;
use super::is_false;
use schemars::JsonSchema;
use serde::Deserialize;
use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct CodeQueryReferenceFacets {
    pub known: Vec<&'static str>,
    pub undecided: Vec<&'static str>,
}

impl From<brokk_bifrost_core::analyzer::usages::model::ReferenceFacets>
    for CodeQueryReferenceFacets
{
    fn from(facets: brokk_bifrost_core::analyzer::usages::model::ReferenceFacets) -> Self {
        Self {
            known: facets
                .known()
                .iter()
                .map(crate::query::schema::reference_kind_label)
                .collect(),
            undecided: facets
                .undecided()
                .iter()
                .map(crate::query::schema::reference_kind_label)
                .collect(),
        }
    }
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryReferenceSite {
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub target: CodeQueryDeclaration,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_declaration: Option<CodeQueryDeclaration>,
    pub usage_kind: &'static str,
    pub proof: &'static str,
    pub reference_facets: CodeQueryReferenceFacets,
}

/// One classified identifier position.
///
/// `ast_id` is the content-scoped identity of the underlying facts-arena node
/// and is minted with the same recipe a structural capture uses, so string
/// equality of two `ast_id`s *is* the correlation join between a capture and
/// the occurrence at that node. `id` additionally distinguishes the role, so a
/// node classified twice yields two addressable rows.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryOccurrence {
    pub id: String,
    pub ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub class: &'static str,
    pub role: &'static str,
    pub namespace: &'static str,
    pub range: CodeQueryRange,
    pub start_byte: usize,
    pub end_byte: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
    pub raw_spelling: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_spelling: Option<String>,
    pub target: CodeQueryOccurrenceTarget,
}

/// What a reference-class occurrence resolves to. A non-reference row is
/// always `none`, and a reference row never is: `unresolved` carries the exact
/// resolver status so an empty target is never mistaken for "not attempted".
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(tag = "target_kind", rename_all = "snake_case")]
pub enum CodeQueryOccurrenceTarget {
    #[cfg_attr(feature = "query-result-fixtures", default)]
    None,
    Resolved {
        units: Vec<CodeQueryDeclaration>,
    },
    ModeledExternal {
        id: String,
        fq_name: String,
        kind: brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind,
        semantic_model:
            Box<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelProvenance>,
    },
    Lexical {
        name: String,
        kind: &'static str,
        range: CodeQueryRange,
    },
    Unresolved {
        status: &'static str,
    },
    /// The consumer did not ask for this row's target, so none was attempted.
    /// Distinct from `unresolved`, which is a resolution outcome.
    NotDerived,
}

/// The innermost closure a call site is written in, when the call sits in a
/// closure nested in the enclosing declaration rather than in its own body.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryEnclosingClosure {
    pub range: CodeQueryRange,
    /// The closure is written as an argument of a call, which may invoke it.
    /// The relation does not prove that the call invokes it.
    pub callback: bool,
}

/// Demand-computed self-recursion bound verdict, held only in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfRecursionBoundVerdict {
    NotSelfCall,
    Proven,
    NotProven,
    Unknown,
}

impl SelfRecursionBoundVerdict {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotSelfCall => "not-a-self-call",
            Self::Proven => "proven",
            Self::NotProven => "not-proven",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallSite {
    #[serde(skip)]
    #[schemars(skip)]
    pub self_recursion_bound: Option<SelfRecursionBoundVerdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_point_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub callee_range: CodeQueryRange,
    pub caller: CodeQueryDeclaration,
    /// Present when the call is written in a closure nested in `caller`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_closure: Option<CodeQueryEnclosingClosure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee: Option<CodeQueryDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_fq_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_reason: Option<String>,
    pub completeness: &'static str,
    pub coverage: &'static str,
    pub call_kind: &'static str,
    pub proof: &'static str,
    /// Structured receiver syntax for the call. `this` is kept distinct from
    /// an arbitrary explicit receiver so policies can express receiver identity
    /// without inspecting source text.
    pub receiver_kind: &'static str,
    /// Resolver identity of the first written actual, when it is a lexical
    /// binding. This is paired with `caller_parameter_identity` for identity
    /// joins such as recursive self-calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument_identity: Option<String>,
    /// Stable identity of the caller's first formal parameter aligned with the
    /// first written actual, when the enclosing declaration exposes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_parameter_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver: Option<CodeQueryRange>,
    /// The receiver expression as a site: its source, role and constant value.
    /// Present exactly when `receiver` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_site: Option<brokk_bifrost_analysis::site_context::SiteContextView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub arguments: Vec<CodeQueryCallArgument>,
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallArgument {
    pub range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formal_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formal_name: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    #[schemars(default)]
    pub variadic: bool,
    #[serde(skip_serializing_if = "is_false")]
    #[schemars(default)]
    pub spread: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_parameter_identity: Option<String>,
    /// The written actual as a site: its source, role and constant value.
    pub site: brokk_bifrost_analysis::site_context::SiteContextView,
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryExpressionSite {
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub text: brokk_bifrost_core::admitted_text::AdmittedText,
    /// The expression as a site: its source, role (`receiver` or the written
    /// `argument`) and constant value.
    pub site: brokk_bifrost_analysis::site_context::SiteContextView,
    pub input_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_name: Option<String>,
    pub caller_fq_name: String,
    pub callee_fq_name: String,
    pub call_range: CodeQueryRange,
}

/// One exact operand projected from a JSX attribute.
///
/// The row's `range` and `ast_id` belong to the normalized operand itself,
/// not to the enclosing attribute. This is the terminal contract consumed by
/// `matched-value` policies.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryJsxAttributeValue {
    pub id: String,
    pub ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub text: String,
    pub element_identity: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_name: Option<String>,
    pub attribute_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub property_name: Option<String>,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<CodeQueryDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_target: Option<CodeQueryDeclaration>,
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryReceiverAnalysis {
    pub site_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_ast_id: Option<String>,
    pub analysis_kind: &'static str,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub text: String,
    pub input_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<String>,
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub values: Vec<CodeQueryReceiverValue>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub member_targets: Vec<CodeQueryDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<&'static str>,
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryMemberTarget {
    pub id: String,
    pub member_form: Option<&'static str>,
    pub trivial_property: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_range: Option<CodeQueryRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_fq_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_declaration: Option<CodeQueryDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_semantic_model:
        Option<Box<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelProvenance>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_proof: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_binding_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_binding_range: Option<CodeQueryRange>,
    pub name: String,
    pub fq_name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration: Option<CodeQueryDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_model:
        Option<Box<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelProvenance>>,
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryMemberTargetAnalysis {
    pub site_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_ast_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    #[serde(rename = "range")]
    pub receiver_range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_range: Option<CodeQueryRange>,
    #[serde(rename = "text")]
    pub receiver_text: String,
    pub input_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<String>,
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub member_targets: Vec<CodeQueryMemberTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<&'static str>,
    pub coverage: &'static str,
}

/// Exact value written by one proven static-member assignment. The primary
/// range and text belong to the RHS expression; the other ranges retain the
/// write relation without changing policy `matched-value` semantics.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryFieldWriteValue {
    pub id: String,
    pub write_site_id: String,
    pub assignment_ast_id: String,
    pub left_ast_id: String,
    pub receiver_ast_id: String,
    pub member_ast_id: String,
    pub rhs_ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub text: String,
    pub assignment_range: CodeQueryRange,
    pub receiver_range: CodeQueryRange,
    pub member_range: CodeQueryRange,
    pub receiver_identity_id: String,
    pub member_target_id: String,
    pub member_target: CodeQueryMemberTarget,
    pub proof: &'static str,
    pub completeness: &'static str,
    pub coverage: &'static str,
}

/// One modeled write to a field declaration: a store event of the production
/// semantic IR whose member is the seed field.
///
/// `site` is the whole write (`m.count = 1`, the initializer `count: 1`);
/// its value is the stored value when that is a literal. `value_site` is the
/// stored expression itself, with role `value`. It is present for `f: expr`,
/// the shorthand `Foo { f }` (the `f` identifier) and `m.f = expr`. It is
/// absent for a compound assignment (`m.count += 1`) and for a struct
/// functional update (`..base`), where the stored value is not one source
/// node.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryFieldWrite {
    pub id: String,
    pub path: String,
    pub language: &'static str,
    /// The write site's source range, copied flat so policies can filter on it.
    pub range: CodeQueryRange,
    /// Stable declaration id of the seed field.
    pub field_id: String,
    pub member_fq_name: String,
    /// Fully qualified name of the enclosing callable.
    pub enclosing: String,
    pub procedure_id: String,
    pub program_point_id: String,
    pub site: brokk_bifrost_analysis::site_context::SiteContextView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_site: Option<brokk_bifrost_analysis::site_context::SiteContextView>,
    pub proof: &'static str,
    pub completeness: &'static str,
    pub strong_update: bool,
}

/// One modeled read of a field declaration: a load event of the production
/// semantic IR whose member is the seed field.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryFieldRead {
    pub id: String,
    pub path: String,
    pub language: &'static str,
    /// The read site's source range, copied flat so policies can filter on it.
    pub range: CodeQueryRange,
    /// Stable declaration id of the seed field.
    pub field_id: String,
    pub member_fq_name: String,
    /// Fully qualified name of the enclosing callable.
    pub enclosing: String,
    pub procedure_id: String,
    pub program_point_id: String,
    pub site: brokk_bifrost_analysis::site_context::SiteContextView,
    pub proof: &'static str,
    pub completeness: &'static str,
}

/// One exact activation-aware runtime keyed read. Endpoint rows carry the
/// oracle's proof and completeness independently; a terminal row retains
/// typed exclusion or incompleteness when no endpoint can be published.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryRuntimeKeyedReadValue {
    pub id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub text: String,
    pub runtime: String,
    pub global: String,
    pub container: String,
    pub key_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub property: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<u64>,
    pub source_origin: &'static str,
    pub outcome: &'static str,
    pub proof: &'static str,
    pub completeness: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_model_set_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refinement_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposure_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub limitations: Vec<&'static str>,
    pub conclusive_exclusion: bool,
    pub terminal: bool,
}

/// The mandatory terminal row for one receiver/value analysis site. Evidence
/// rows may be empty, but this row always states why and whether that absence
/// is exhaustive.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryReceiverOutcome {
    pub id: String,
    pub site_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_ast_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub analysis_kind: &'static str,
    pub outcome: &'static str,
    pub coverage: &'static str,
    pub candidate_count: usize,
    pub candidates_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_unsupported: Option<&'static str>,
    pub setup_nodes: usize,
    pub summary_expansions: usize,
    pub scope_nodes: usize,
}

/// The mandatory member-selection summary row for one reference occurrence,
/// projected from the production resolver's own candidate trace. The row
/// exists even when the file records no trace for the occurrence, so an empty
/// candidate relation can never masquerade as a proven-empty selection.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryMemberSelection {
    pub id: String,
    /// The occurrence's content-scoped AST identity; joins selection rows to
    /// occurrence and receiver rows without text or range comparison.
    pub site_ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    /// The decoded member spelling at the occurrence.
    pub member: String,
    pub role: &'static str,
    /// `selected`, `unresolved`, or `untraced`.
    pub outcome: &'static str,
    pub selected_count: usize,
    pub candidate_count: usize,
    /// `full`, `selection_only`, or `absent`.
    pub trace_completeness: &'static str,
    /// `exhaustive` for a full trace, `open` for a selection-only trace, and
    /// `unsupported` when the language records no trace at all.
    pub coverage: &'static str,
}

/// The mandatory overload-selection summary for one reference occurrence
/// (#1478 M3).
///
/// Exactly one row exists per occurrence, always. `resolution` states the
/// site's outcome, and it is computed from the verdict counts alone: no
/// permutation of the resolver's candidate order can change it, zero applicable
/// candidates stay `unresolved`, and several equally applicable winners stay
/// `ambiguous` with every candidate row retained. Any candidate whose
/// applicability nobody could decide, a language that does not report the
/// callable axis, and an occurrence with no trace at all all reach
/// `unknown_shape`, so a policy completeness gate turns an exact-cardinality
/// assertion over such a site unreliable instead of clean.
///
/// The site's argument-shape coverage is deliberately not repeated here: it is
/// the `call_shape` row's field, joined on the same `site_ast_id`.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryOverloadSelection {
    pub id: String,
    /// The occurrence's content-scoped AST identity, shared with the
    /// `call_shape`, `callable_applicability`, and occurrence rows.
    pub site_ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    /// `resolved_unique`, `ambiguous`, `unresolved`, or `unknown_shape`.
    pub resolution: &'static str,
    /// Whether the language's resolver reports the callable-applicability axis
    /// at all. `false` forces `resolution` to `unknown_shape`.
    pub supported: bool,
    /// Every considered candidate. The candidates that the three verdict
    /// counts below do not count are `less_specific`.
    pub considered_count: usize,
    /// Applicable candidates that no other applicable candidate is more
    /// specific than.
    pub applicable_count: usize,
    pub inapplicable_count: usize,
    /// Candidates whose applicability nobody could decide.
    pub unknown_count: usize,
}

/// One considered candidate's applicability to one call site (#1478 M3).
///
/// One row is one candidate the production resolver actually considered, with
/// the verdict the resolver's own applicability check produced. A refused
/// overload keeps its row and its typed `reason`, which is what makes a losing
/// overload evidence rather than an absence.
///
/// `selected` and `verdict` are independent on purpose, and a policy must read
/// both. No language seam binds a candidate its own check refused, so the
/// wrong-overload signal is the *absence* of a selected applicable candidate at
/// a site that considered some: zero winners means the resolver bound nothing
/// and the site's `overload_selection` summary says `unresolved`. A row that is
/// `selected` with an `unknown` verdict is a third state again -- the seam bound
/// something no applicability check measured.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallableApplicability {
    pub id: String,
    /// The exact `site_ast_id` of the occurrence, and of the
    /// `overload_selection` summary this row was counted in.
    pub site_ast_id: String,
    pub path: String,
    pub language: &'static str,
    /// The reference occurrence's range: an applicability row explains part of
    /// the resolution of that position.
    pub range: CodeQueryRange,
    /// Position in the resolver's own consideration order, so two otherwise
    /// identical rows stay separately addressable. Never a precedence signal.
    pub ordinal: usize,
    /// `applicable`, `less_specific`, `inapplicable`, or `unknown`. A
    /// `less_specific` candidate accepts the call, but another applicable
    /// candidate is strictly more specific than it.
    pub verdict: &'static str,
    /// The typed callable reason, present only when `verdict` is
    /// `inapplicable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// The invocation phase whose test decided `verdict` (`strict`, `loose`,
    /// or `variable_arity`), present only when the language's resolver phases
    /// its overload resolution and recorded the phase.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<&'static str>,
    /// The zero-based ordinal of the first argument that keeps an
    /// `inapplicable` candidate from its deciding phase, when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failing_argument: Option<u32>,
    /// The conversion `failing_argument` would need to reach its formal,
    /// present exactly when `failing_argument` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failing_conversion: Option<&'static str>,
    /// The precedence tier the resolver considered the candidate at. Absent is
    /// unattributed, never weakest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<&'static str>,
    pub selected: bool,
    /// What the resolver considered. A lexical binder or an external route is
    /// something the resolver weighed but is not a callable declaration.
    pub candidate: CodeQueryCandidateRef,
}

/// The mandatory terminal row for one bounded-dispatch site (#1477 M4).
///
/// Exactly one row exists per input site. Target rows may be empty, but this
/// row always states the semantic outcome that produced that emptiness and
/// whether the retained target set is exhaustive. `coverage` is `exhaustive`
/// only when the workspace oracle itself reported exhaustive coverage across
/// every located call site and every target set; an unknown, unsupported,
/// over-budget, or cancelled dispatch is never exhaustive, so a policy
/// completeness gate turns an exact-set assertion over such a site unreliable
/// instead of clean.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryDispatchOutcome {
    pub id: String,
    pub site_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_ast_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    /// The `SemanticOutcome` variant the dispatch seam published:
    /// `resolved`, `ambiguous`, `unproven`, `unknown`, `unsupported`,
    /// `exceeded_budget`, or `cancelled`.
    pub outcome: &'static str,
    /// The oracle's own `CandidateCoverage`: `exhaustive`, `open`, or
    /// `truncated`.
    pub coverage: &'static str,
    /// Exact semantic call sites located inside the input range. Zero means
    /// the position holds no call the semantic artifact retained, which is
    /// why the outcome is `unknown` rather than a proven-empty target set.
    pub call_site_count: usize,
    /// Retained target rows for this site, counting boundary arms that name a
    /// target as well as materialized candidates.
    pub target_count: usize,
    pub targets_truncated: bool,
    /// The unsupported semantic capability, when the outcome is `unsupported`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_unsupported: Option<&'static str>,
    /// The exceeded semantic budget dimension, when the outcome is
    /// `exceeded_budget`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exceeded_limit: Option<&'static str>,
}

/// One bounded dispatch arm of one call site (#1477 M4).
///
/// A row is either a materialized candidate (`boundary_kind` absent) or a
/// boundary arm the oracle named a target for (`boundary_kind` present, and
/// the workspace holds no body to render). `proof` and `completeness` are the
/// oracle's own per-arm quality; `coverage` is the site's candidate coverage.
/// `dispatch` is the honest conjunction of those three axes and never
/// upgrades: it is `proven_dispatch` only for a proven, complete arm inside an
/// exhaustive set, and `may_dispatch` otherwise. The three fields are kept
/// separate so an assertion can read either the conjunction or the exact axis
/// that made an arm open.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryDispatchTarget {
    pub id: String,
    pub site_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_ast_id: Option<String>,
    pub path: String,
    /// Source range of the call that selected this target arm.
    pub range: CodeQueryRange,
    /// Stable identity of the structural root that reached this call.
    pub root_id: String,
    /// Zero-based position of this arm among the site's retained arms.
    pub ordinal: usize,
    /// Number of target arms in this exact answer, only when candidate
    /// coverage is exhaustive. Absent for open or truncated sets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_count: Option<usize>,
    /// The arm's semantic identity: a domain-separated digest over the
    /// target's artifact fingerprint and semantic locator. Never an arena id.
    pub target_id: String,
    /// The workspace-relative path the target locator names.
    pub target_path: String,
    /// The resolver-owned canonical owner/member identity, when this arm
    /// names an external callable. This remains available when the workspace
    /// has no declaration row for the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_fq_name: Option<String>,
    /// The target rendered as a workspace declaration, when the workspace can
    /// still locate one for the exact procedure. Absent for an external or
    /// unmaterialized arm, and for a materialized procedure whose declaration
    /// the workspace no longer indexes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_declaration: Option<CodeQueryDeclaration>,
    /// `proven` or `unproven`, exactly as the dispatch oracle stated it.
    pub proof: &'static str,
    /// `complete` or `partial`, exactly as the dispatch oracle stated it.
    pub completeness: &'static str,
    /// The owning site's candidate coverage, repeated on the arm so a target
    /// row alone is enough to reject an exact-set claim.
    pub coverage: &'static str,
    /// `proven_dispatch` or `may_dispatch`.
    pub dispatch: &'static str,
    /// The typed boundary kind, when this arm is a boundary rather than a
    /// materialized candidate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary_kind: Option<&'static str>,
    /// Stable label of the oracle's typed partial boundary cause, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary_reason: Option<&'static str>,
}

/// The mandatory terminal row for one member's canonical method family
/// (#1477 M4).
///
/// Exactly one row exists per member input. Edge rows may be empty, and this
/// row is what says why: a `proven` family with no edge overrides and
/// implements nothing, a `no_family` member is one the language excludes
/// outright (a constructor, a static method, a private method, or a
/// declaration that is not a method), while `incomplete` and `unsupported`
/// are honest failures that carry no family id. `coverage` is `exhaustive`
/// only for the two complete answers, so an exact-set assertion over an
/// unproven member turns unreliable rather than clean.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryMemberFamily {
    pub id: String,
    /// The member's structured canonical identity digest -- the same recipe
    /// candidate rows use for `canonical_member_id`, never a rendered FQN.
    pub member_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<CodeQueryDeclaration>,
    /// `proven`, `no_family`, `incomplete`, or `unsupported`.
    pub outcome: &'static str,
    /// Why the outcome is not `proven`. A proven family states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// The unread supertype names responsible for the ancestor gap.
    pub unread_ancestors: Vec<String>,
    pub ancestor_coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ancestor_reason: Option<&'static str>,
    pub descendant_coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descendant_reason: Option<&'static str>,
    /// The measured strength of the analyzer's member-identity evidence for
    /// this member's language.
    pub capability: &'static str,
    /// `exhaustive` or `open`.
    pub coverage: &'static str,
    /// The canonical family id: a domain-separated digest over the
    /// deterministically ordered exact family roots *of this member* plus
    /// language identity. Two members carry the same id exactly when their
    /// proven root closures coincide, so a member that redeclares several roots
    /// (a class implementing two interfaces that each declare the member) has a
    /// different id from any one of those roots. Read it as "answers to the
    /// same contracts", not as a connected-component id. Absent whenever the
    /// family is not proven.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_id: Option<String>,
    pub overrides_count: usize,
    pub implements_count: usize,
    pub overridden_by_count: usize,
    pub implemented_by_count: usize,
    pub edge_count: usize,
    /// How many roots the walk established; an incomplete family has no id.
    pub root_count: usize,
}

/// One typed edge of one member's method family (#1477 M4).
///
/// Forward rows (`overrides`, `implements`) are the analyzer's direct proof.
/// Inverse rows (`overridden_by`, `implemented_by`) are the bounded inversion
/// of those same forward edges, never an independent resolution, so the *edge*
/// round-trips: the same two declarations appear from either end, with the
/// relation reversed.
///
/// `family_id` is the id of the row's own member, not of the edge. It matches
/// from both ends whenever both members prove the same root closure -- an
/// override chain, for example. It differs when they do not, as when the
/// overriding member also implements a second interface that declares the same
/// contract.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryMemberFamilyEdge {
    pub id: String,
    /// The source member's canonical identity digest.
    pub member_id: String,
    pub path: String,
    pub range: CodeQueryRange,
    /// Zero-based position among this member's retained edges: forward edges
    /// first, then inverse edges, each ordered by target identity.
    pub ordinal: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<CodeQueryDeclaration>,
    /// The target member's canonical identity digest.
    pub target_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<CodeQueryDeclaration>,
    /// `overrides`, `implements`, `overridden_by`, or `implemented_by`.
    pub relation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_id: Option<String>,
    /// Hierarchy hops between the two owners on the route that found the edge.
    pub hierarchy_depth: usize,
    /// `proven` when the ancestor held exactly one member of that name and
    /// recorded arity, so structure alone singled the target out. `unproven`
    /// when only the recorded parameter-type spellings separated an overload
    /// set: a spelling is not a resolved or erased type.
    pub proof: &'static str,
    /// `complete`: this edge is established even when the family's coverage
    /// is open. Completeness of the edge does not close the family's edge set.
    pub completeness: &'static str,
    /// Coverage of this edge's direction: ancestors for overrides/implements,
    /// descendants for overridden_by/implemented_by.
    pub coverage: &'static str,
}

/// An honest class/member endpoint; an external class has no source location.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CodeQueryPythonHierarchyEndpoint {
    Source {
        canonical_declaration_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        declaration: Option<CodeQueryDeclaration>,
    },
    ExternalClass {
        canonical_symbol_id: String,
        qualified_name: String,
    },
}

impl CodeQueryPythonHierarchyEndpoint {
    pub fn display_name(&self) -> &str {
        match self {
            Self::Source {
                canonical_declaration_id,
                declaration,
            } => declaration
                .as_ref()
                .map_or(canonical_declaration_id, |declaration| &declaration.fq_name),
            Self::ExternalClass { qualified_name, .. } => qualified_name,
        }
    }
}

/// One typed fact from Python's class hierarchy, C3 MRO, effective member or
/// override selection, or a selected override paired with its signature rows.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryPythonHierarchyFact {
    pub id: String,
    pub root_id: String,
    pub ancestry_basis:
        brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<CodeQueryDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_declaration_id: Option<String>,
    pub fact_kind: &'static str,
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_spelling: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_resolution: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration: Option<CodeQueryPythonHierarchyEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<CodeQueryPythonHierarchyEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<CodeQueryPythonHierarchyEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_owner: Option<CodeQueryPythonHierarchyEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_owner_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mro_rank: Option<usize>,
    /// Whether a resolved lifecycle target has a substantive body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_non_trivial: Option<bool>,
    /// Whether a subclass override reads its instance receiver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_reads_self: Option<bool>,
    /// Number of distinct declarations visible through the class's direct-base branches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_branch_definition_count: Option<usize>,
    /// Whether the effective MRO has a strict comparison method.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_strict_ordering: Option<bool>,
    /// Whether the effective MRO has a non-strict comparison method.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_non_strict_ordering: Option<bool>,
    /// Whether the class decorator resolves to functools.total_ordering.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_ordering_decorator: Option<bool>,
    /// Whether an inherited __ne__ remains effective without a direct override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherited_ne_present: Option<bool>,
    /// Whether the effective inherited __ne__ delegates to __eq__.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherited_ne_delegates: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_signature_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_signature_ordinal: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_signature_coverage: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_required_arity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_total_arity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_repeated_arity: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_signature_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_signature_ordinal: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_signature_coverage: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_required_arity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_total_arity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_repeated_arity: Option<bool>,
}

/// One typed receiver value retained for a site. Nested factory returns are
/// flattened into a parent-linked chain instead of nested presentation data.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryReceiverEvidence {
    pub id: String,
    pub site_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_ast_id: Option<String>,
    pub path: String,
    pub range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_evidence_id: Option<String>,
    pub ordinal: usize,
    pub chain_hop: usize,
    pub evidence_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration_fq_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub factory_id: Option<String>,
    pub proof: &'static str,
    pub completeness: &'static str,
}

/// One semantic points-to object candidate, kept separate from merged
/// receiver/type evidence so identity remains aligned with the oracle row.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryPointsToCandidate {
    pub id: String,
    pub site_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_point_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub candidate_index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_cardinality: Option<&'static str>,
    pub proof: &'static str,
    pub completeness: &'static str,
    pub coverage: &'static str,
}

/// The mandatory structured call-shape outcome row for one exact call site.
/// Group and argument rows may be empty, but this row always states the
/// call kind and how much of the shape the analyzer could see.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallShape {
    pub id: String,
    pub site_id: String,
    pub site_ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_range: Option<CodeQueryRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_name: Option<String>,
    /// Exact Python external callee identity supplied by the opt-in
    /// `exact_external_callee` query step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_external_callee: Option<String>,
    /// Rust syntax provenance; unsupported for adapters without this fact.
    pub callee_provenance: &'static str,
    pub callee_supplier: Option<String>,
    pub callee_type_shape: &'static str,
    pub callee_bounds: Vec<String>,
    pub call_kind: &'static str,
    pub coverage: &'static str,
    pub group_count: usize,
    pub argument_count: usize,
}

/// One ordered argument-list group of a call shape.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallArgumentGroup {
    pub id: String,
    pub site_id: String,
    pub path: String,
    pub range: CodeQueryRange,
    pub group_index: usize,
    pub kind: &'static str,
    pub argument_count: usize,
}

/// One ordered argument inside one argument-list group.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallShapeArgument {
    pub id: String,
    pub group_id: String,
    pub site_id: String,
    pub path: String,
    pub range: CodeQueryRange,
    pub argument_index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Decoded value when this positional argument is a string literal.
    /// Dynamic and non-string arguments remain `None`.
    #[serde(skip)]
    pub literal_value: Option<brokk_bifrost_core::admitted_text::AdmittedText>,
    pub spread: bool,
    /// The written argument as a site: its source, role and constant value.
    pub site: brokk_bifrost_analysis::site_context::SiteContextView,
}

/// One normalized actual-to-formal binding of one exact call site (#2438).
///
/// The row bridges the two halves of Bifrost's call evidence: `site_id`,
/// `group_id` and `argument_id` are the facts-arena call-shape identities, and
/// `formal_index`/`formal_name` are what the shared formal-slot matcher bound
/// the actual to. A policy therefore reaches "the actual passed to formal
/// `timeout` of this exact callable" by joining ids, never by comparing ranges
/// or callee text.
///
/// At least one row exists per call shape. `terminal` marks the row that states
/// the call's status when no pair could be produced -- an unreadable shape, an
/// unresolved or ambiguous callee, unrecorded formals, or a call that passes
/// nothing at all. Zero rows is therefore never a claim that a call binds no
/// argument.
///
/// `mapping` is this row's own certainty and `coverage` is the whole call's
/// partition coverage, repeated on every row so one row alone is enough to
/// reject an exact-set claim over the call's arguments.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallBinding {
    pub id: String,
    /// The owning `call_shape` row's site identity.
    pub site_id: String,
    /// The facts-arena AST identity of the call node, so a binding row joins an
    /// occurrence or dispatch row without comparing positions.
    pub site_ast_id: String,
    /// Exact semantic program point of the call site, when the source call
    /// maps uniquely into the semantic artifact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_point_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    /// The actual's own span, or the whole call's span on a terminal row.
    pub range: CodeQueryRange,
    /// The `call_argument_group` row of the actual.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// The `call_argument` row of the actual. Absent on a terminal row and on
    /// a defaulted formal, neither of which has a source actual.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument_id: Option<String>,
    /// Lexical binding identity of the actual argument, when the existing
    /// occurrence/environment facts establish one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<String>,
    /// Decoded string value of a direct literal actual, when the structural
    /// facts adapter publishes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub literal_value: Option<brokk_bifrost_core::admitted_text::AdmittedText>,
    /// The written expression this row binds, as a site: its source, role and
    /// constant value. Absent exactly when the row has no written expression
    /// at the call site: a terminal row, a defaulted formal, a missing
    /// required formal, or an implicit receiver. Never absent to mean an
    /// unknown value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<brokk_bifrost_analysis::site_context::SiteContextView>,
    /// Correlation identity for a lexical binding or direct decoded literal.
    /// The value carries a disjoint domain prefix and is only published when
    /// the corresponding structural identity is complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_identity: Option<String>,
    /// The exact callee declaration the production resolver named, when the
    /// workspace still indexes a range for it. This remains the source
    /// declaration identity used by source joins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<CodeQueryDeclaration>,
    /// Stable workspace declaration identity selected by the resolver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_target_id: Option<String>,
    /// The canonical #2438 semantic target identity when the sole dispatch
    /// arm is proven to be the same materialized source declaration named by
    /// the binding resolver, or the same unique complete model symbol selected
    /// from an unmaterialized external arm. Open and ambiguous answers remain
    /// unset rather than inventing or comparing names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_target_id: Option<String>,
    /// Whether the declared target came from an indexed source declaration or
    /// an activated semantic-model overlay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_origin: Option<&'static str>,
    /// The dispatch oracle's outcome for this call range.
    pub dispatch_outcome: &'static str,
    /// The dispatch oracle's candidate-set coverage.
    pub dispatch_coverage: &'static str,
    /// The sole arm's proof and completeness, when one compatible arm exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_proof: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_completeness: Option<&'static str>,
    /// Retained dispatch arms and whether the oracle hit its target bound.
    pub dispatch_target_count: usize,
    pub dispatch_targets_truncated: bool,
    /// Exact endpoint-selection proof, deliberately separate from the runtime
    /// dispatch fields above. `resolver_declaration` proves declaration selection
    /// without complete body effects. Authored-summary exactness preserves its summary
    /// record and active-pack provenance on the fields below.
    pub selector_exact: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_proof: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_active_set_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_pack_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_pack_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_record_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_origin: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_model_proof: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_completeness: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_producer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_summary_producer_version: Option<String>,
    /// The `callable_signature` row this binding selects: the target's only
    /// published entry, or the entry of a multi-entry set whose declared arity
    /// accepts this call. Absent when entries with different parameter lists
    /// both accept it, which is a selection nobody made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_id: Option<String>,
    /// Exact semantic-model callable family, independent of overload-record
    /// selection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_callable_id: Option<String>,
    /// Exact formal layout for this application, independent of overload-
    /// record selection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formal_layout_id: Option<String>,
    /// Stable identity of the model symbol that supplied an external target,
    /// when this row is model-backed rather than source-materialized.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    /// Stable identity of the type that owns an established receiver. An
    /// exact model owner takes precedence; otherwise this is the source
    /// declaration identity. This is absent for static, unestablished, and
    /// terminal rows; it is never a qualified or display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_type_id: Option<String>,
    /// Activated semantic-pack provenance for a model-backed target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    /// Scalar provenance copied from the activated semantic-model record. The
    /// fields stay separate so policies can inspect evidence without parsing
    /// an opaque JSON object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_active_set_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_pack_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_pack_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_record_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_activation_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_activation_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_activation_source_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_activation_source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_origin: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_proof: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_completeness: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_ambiguous: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_producer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_producer_version: Option<String>,
    /// The actual's position inside its own argument-list group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_index: Option<usize>,
    /// The parameter name written at the call site, when one was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_name: Option<String>,
    /// Zero-based position of the bound formal in the callable's ordinary
    /// (non-receiver) parameter list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formal_index: Option<usize>,
    /// The bound formal's canonical declared name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formal_name: Option<String>,
    /// `positional`, `named`, `defaulted`, `variadic`, `spread`, `receiver`, or
    /// `implicit`. Absent on a terminal row, which binds nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_kind: Option<&'static str>,
    /// The conversion or coercion the language applies to this actual before it
    /// reaches the formal, in the publishing language's own vocabulary.
    /// Missing proof is distinguished from inapplicability by conversion_status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversion: Option<String>,
    /// Whether conversion typing is proven, unknown, or not applicable to a
    /// row with no ordinary source actual (such as a receiver or default).
    pub conversion_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversion_reason:
        Option<brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown>,
    /// `exact`, `ambiguous`, `incomplete`, or `unsupported`.
    pub mapping: &'static str,
    /// The typed reason this row is not `exact`. An exact row states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// The whole call's partition coverage: `exhaustive`, `partial`,
    /// `unknown`, or `unsupported`.
    pub coverage: &'static str,
    /// Actual argument rows the call shape enumerated.
    pub actual_count: usize,
    /// Actuals bound to a formal with an exact mapping.
    pub bound_count: usize,
    pub terminal: bool,
}

/// One source-derived direct effect of one exact call site (#2437).
///
/// The row states that an activated semantic-model pack declares `effect_id`
/// for the callee this call's dispatch answer named. Nothing about the effect
/// is inferred from source text: `proof` and `coverage` are the dispatch
/// oracle's own words; `timing`, `certainty`, and pack provenance are the
/// reviewed declaration's, while `execution_timing` composes that schedule
/// with the exact semantic call site.
///
/// At least one row exists per call site. `terminal` marks the row that states
/// the site's status when no declaration applies — a call whose callee nobody
/// models, whose dispatch is open, or whose target identity could not be
/// built. Zero rows is therefore never a claim that a call has no effect.
///
/// `coverage` is repeated on every row of the site, so one row alone is enough
/// to reject an "this call performs no such effect" claim.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallEffect {
    pub id: String,
    /// The owning `call_shape` row's site identity.
    pub site_id: String,
    /// The facts-arena AST identity of the call node, so an effect row joins an
    /// occurrence or dispatch row without comparing positions.
    pub site_ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    /// Equal to `dispatch_target.target_id` for the arm this row came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    /// The callee rendered as a workspace declaration, when the workspace
    /// indexes one for the arm's target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee: Option<CodeQueryDeclaration>,
    /// The canonical modeled identity the declaration lookup used, spelled
    /// `owner.member/arity[+recv]`. Absent when no identity could be built.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_symbol: Option<String>,
    /// The namespaced effect the pack declares. Absent on a terminal row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_id: Option<String>,
    /// Always `direct` on this domain; transitive attribution lives on
    /// `procedure_effect`.
    pub classification: &'static str,
    /// The semantic pack's authored schedule: `immediate`, `deferred`, or
    /// `unknown`. Preserved for schema-v1 consumers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timing: Option<&'static str>,
    /// Canonical execution timing after composing the exact source call with
    /// the modeled schedule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_timing: Option<&'static str>,
    /// `definite` or `possible`: the meet of the declaration's own certainty
    /// and the dispatch arm's proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certainty: Option<&'static str>,
    /// `proven` or `unproven`, copied from the dispatch arm.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<&'static str>,
    /// `declared`, `none`, `incomplete`, or `unsupported`.
    pub derivation: &'static str,
    /// The typed reason the derivation is not exhaustive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// The site's effect coverage: `exhaustive`, `open`, `truncated`, or
    /// `unsupported`.
    pub coverage: &'static str,
    /// The activated pack that published the declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    /// The pack's own model identity for the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    /// The compiled procedure summary the declaration rides on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_id: Option<String>,
    /// Dispatch arms the site published.
    pub arm_count: usize,
    /// Arms a unique activated summary modeled.
    pub modeled_arm_count: usize,
    pub terminal: bool,
    /// Captures from the structural call-shape seed. This is an internal
    /// assertion-policy join surface, not a public call-effect field.
    #[serde(skip)]
    #[schemars(skip)]
    #[doc(hidden)]
    pub captures: Vec<CodeQueryCapture>,
}

/// One reviewed condition that must be established before a normal call result
/// is valid to consume. A condition may be carried by another result or stated
/// directly by `result_success_predicate`. At least one row exists per call
/// shape; terminal rows carry no ordinals or predicates and state why no
/// contract was established.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallResultContract {
    pub id: String,
    pub site_id: String,
    pub site_ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee: Option<CodeQueryDeclaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callee_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition_result_ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predicate: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_success_predicate: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<&'static str>,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_id: Option<String>,
    pub arm_count: usize,
    pub modeled_arm_count: usize,
    pub terminal: bool,
    /// Exact when `use_validation_coverage` is `exhaustive`; under `open`
    /// coverage this is a lower bound over structured observations retained in
    /// the snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_use_count: Option<usize>,
    /// Exact when `use_validation_coverage` is `exhaustive`; under `open`
    /// coverage this is a lower bound over observed uses proved unguarded in
    /// the retained control-flow graph.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unguarded_result_use_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_validation: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_validation_coverage: Option<&'static str>,
    /// Exact normalized guard edges that establish the reviewed result
    /// predicate. This excludes model-backed normal-return refinements, whose
    /// activation is a call boundary rather than an intraprocedural edge.
    pub success_guard_count: usize,
    /// Whether every modeled dispatch arm declares a fresh allocation at the
    /// validated result ordinal.
    pub fresh_allocation: bool,
    /// Reviewed members carried by this result. Public JSON reports the count;
    /// the typed records remain snapshot-local policy composition evidence.
    pub member_contract_count: usize,
    #[serde(skip)]
    pub member_contracts:
        Vec<brokk_bifrost_analysis::analyzer::semantic_model::CompiledResultMemberContract>,
    /// Coverage of the exact success-guard relation. This is typed,
    /// snapshot-local policy evidence rather than public query vocabulary.
    #[serde(skip)]
    pub success_guard_coverage:
        Option<brokk_bifrost_analysis::analyzer::usages::effects::EffectCoverage>,
    /// Non-retaining, lifetime-independent semantic locators for policy
    /// composition. They are bound to exact frozen artifact contents, so an
    /// independently allocated equivalent artifact can resolve them.
    /// Public query JSON exposes only `success_guard_count`; policy consumers
    /// resolve these locators against the matching immutable workspace
    /// snapshot before using the dense edge IDs.
    #[serde(skip)]
    pub success_guard_edges: Vec<brokk_bifrost_analysis::analyzer::semantic::ControlEdgeLocator>,
    /// Positioned partial-positive guard evidence. Exact edges remain in
    /// `success_guard_edges` because result-use validation depends on that
    /// exact relation; policy composition may consult these locators when the
    /// guard relation's coverage is open.
    #[serde(skip)]
    pub possible_success_guard_edges:
        Vec<brokk_bifrost_analysis::analyzer::semantic::ControlEdgeLocator>,
}

/// One exact call result-use obligation, or an explicit terminal row stating
/// why the relation cannot close for this call.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallResultObligation {
    pub id: String,
    pub site_id: String,
    pub site_ast_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obligation_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_predicate: Option<&'static str>,
    /// Serialized separately from the query item's traversal provenance.
    /// The typed row projection field remains `provenance`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "obligation_provenance")]
    pub provenance: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obligation_basis: Option<&'static str>,
    pub result_use: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_use_detail: Option<&'static str>,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_id: Option<String>,
    /// Arms counted; zero when the row was decided without consulting dispatch.
    pub arm_count: usize,
    /// Modeled arms counted; zero when the row was decided without consulting dispatch.
    pub modeled_arm_count: usize,
    pub terminal: bool,
}

/// The bounded outcome of one normal-result-to-receiver subject projection.
///
/// Outcomes preserve why a receiver was not linked to an exact result
/// occurrence instead of reducing every open case to a free-form reason.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeQueryResultSubjectOutcome {
    #[cfg_attr(feature = "query-result-fixtures", default)]
    Proven,
    RepeatableOrigin,
    Unsupported,
    Ambiguous,
    UncertainReceiver,
    MissingOrigin,
    Cancelled,
    BudgetExhausted,
    Incomplete,
}

impl CodeQueryResultSubjectOutcome {
    pub const LABELS: &'static [&'static str] =
        crate::structural::labels::CODE_QUERY_RESULT_SUBJECT_OUTCOME_LABELS;

    pub const fn label(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::RepeatableOrigin => "repeatable_origin",
            Self::Unsupported => "unsupported",
            Self::Ambiguous => "ambiguous",
            Self::UncertainReceiver => "uncertain_receiver",
            Self::MissingOrigin => "missing_origin",
            Self::Cancelled => "cancelled",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Incomplete => "incomplete",
        }
    }
}

/// One receiver observation linked to a normal call-result reference subject,
/// or a typed open row explaining why that link could not be established.
///
/// `subject_id` identifies a non-repeatable normal-result occurrence and its
/// proven copies. It is not a runtime object identity: the result may be null,
/// and different subjects may still refer to the same object.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryResultSubjectUse {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<CodeQueryCallResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub procedure_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_site_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_site_ast_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_point_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_range: Option<CodeQueryRange>,
    pub proof: &'static str,
    pub completeness: &'static str,
    pub outcome: CodeQueryResultSubjectOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub witness_event_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub conversion_witnesses: Vec<CodeQueryResultSubjectAssignment>,
}

/// Public projection of one exact typed Java assignment-conversion witness.
/// The IDs identify resolver-proven source and target reference types; the
/// assignment itself remains scoped to the source digest.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryResultSubjectAssignment {
    pub source_digest: String,
    pub assignment: CodeQueryRange,
    pub target_binding: CodeQueryRange,
    pub source_type_id: String,
    pub target_type_id: String,
    pub conversion: &'static str,
}

/// One exact operation on a protected result, anchored at the operation rather
/// than at the call that acquired the result.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryResultContractUse {
    pub id: String,
    pub acquisition_id: String,
    pub acquisition_site_id: String,
    pub acquisition_site_ast_id: String,
    pub operation_point_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_site_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_site_ast_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ast_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub result_ordinal: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition_result_ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acquisition_predicate: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_success_predicate: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_predicate: Option<&'static str>,
    pub use_kind: &'static str,
    pub timing: &'static str,
    pub applicability: &'static str,
    pub guard: &'static str,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_ordinal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_id: Option<String>,
}

/// One source-backed pointer operation with its local scalar nilness fact.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryNilnessOperation {
    pub id: String,
    pub procedure_id: String,
    pub operation_point_id: String,
    pub subject_value_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ast_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub use_kind: &'static str,
    pub fact: &'static str,
    pub origin: &'static str,
    pub proof: &'static str,
    pub certainty: &'static str,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// One structured switch with the coverage conclusion justified by its
/// adapter-published selector and case facts.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQuerySwitchCoverage {
    pub id: String,
    pub procedure_id: String,
    pub switch_fact_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ast_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_value_id: Option<u64>,
    pub selector_domain: &'static str,
    pub case_count: usize,
    pub has_true_case: bool,
    pub has_false_case: bool,
    pub default_present: bool,
    pub verdict: &'static str,
    pub proof: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// One source-backed assignment relation and its proof/coverage conclusion.
/// Complete typed reasons retained by the binding dead-write proof.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum CodeQueryWriteLivenessOpenReason {
    AxisUnsupported {
        axis: &'static str,
    },
    NoSemanticProvider,
    SemanticProviderFailed {
        detail: String,
    },
    SemanticAnalysisPartial {
        detail: String,
    },
    Cancelled,
    SourceGenerationChanged,
    BindingScopeLivenessUnavailable {
        detail: String,
    },
    ControlProjectionRejected {
        detail: String,
    },
    ModeledControlProjectionIncomplete {
        detail: String,
    },
    NoStructuralFacts,
    LoweringGap {
        capability: &'static str,
        kind: &'static str,
        detail: String,
        gap_ids: Vec<u32>,
        sources: Vec<CodeQueryRelatedSource>,
    },
    BudgetExhausted {
        axis: &'static str,
        detail: String,
    },
    BindingStateNotClosed {
        binding_value_id: u64,
    },
}

impl CodeQueryWriteLivenessOpenReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::AxisUnsupported { .. } => "axis_unsupported",
            Self::NoSemanticProvider => "no_semantic_provider",
            Self::SemanticProviderFailed { .. } => "semantic_provider_failed",
            Self::SemanticAnalysisPartial { .. } => "semantic_analysis_partial",
            Self::Cancelled => "cancelled",
            Self::SourceGenerationChanged => "source_generation_changed",
            Self::BindingScopeLivenessUnavailable { .. } => "binding_scope_liveness_unavailable",
            Self::ControlProjectionRejected { .. } => "control_projection_rejected",
            Self::ModeledControlProjectionIncomplete { .. } => {
                "modeled_control_projection_incomplete"
            }
            Self::NoStructuralFacts => "no_structural_facts",
            Self::LoweringGap { .. } => "lowering_gap",
            Self::BudgetExhausted { .. } => "budget_exhausted",
            Self::BindingStateNotClosed { .. } => "binding_state_not_closed",
        }
    }
}

/// Why the written local's name could not be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BindingNameUnknownReason {
    TargetUnresolved,
    TargetUnnamed,
    SourceMappingInexact,
    BinderMissing,
    BinderAmbiguous,
    SyntaxUnavailable,
}

impl BindingNameUnknownReason {
    pub const fn label(self) -> &'static str {
        match self {
            Self::TargetUnresolved => "target_unresolved",
            Self::TargetUnnamed => "target_unnamed",
            Self::SourceMappingInexact => "source_mapping_inexact",
            Self::BinderMissing => "binder_missing",
            Self::BinderAmbiguous => "binder_ambiguous",
            Self::SyntaxUnavailable => "syntax_unavailable",
        }
    }
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryAssignmentRelation {
    pub id: String,
    pub procedure_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignment_point_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_value_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rhs_value_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ast_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_reason: Option<BindingNameUnknownReason>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub relation_kind: &'static str,
    pub storage_kind: &'static str,
    pub verdict: &'static str,
    pub proof: &'static str,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// One code per structured Open reason, in the same stable order.
    /// RQL reads and compares this whole list; per-code membership filtering
    /// is not supported yet. Inspect `open_reasons` for typed per-code data.
    pub reason_codes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub open_reasons: Vec<CodeQueryWriteLivenessOpenReason>,
    /// Every first replacement established on a modeled continuation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub replacement_events: Vec<CodeQueryStateEventRef>,
    /// First reachable explicit source read when write liveness is Live.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_event: Option<CodeQueryStateEventRef>,
}

/// One value transferred from a detached task's call site into its body.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryDetachedTaskTransfer {
    pub id: String,
    pub procedure_id: String,
    pub call_id: String,
    pub call_point_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ast_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    pub value_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_cardinality: Option<&'static str>,
    pub timing: &'static str,
    pub proof: &'static str,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// One structured value consumed inside an exact reviewed failure arm.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryResultContractFailureUse {
    pub id: String,
    pub acquisition_id: String,
    pub acquisition_site_id: String,
    pub acquisition_site_ast_id: String,
    pub procedure_id: String,
    pub condition_result_ordinal: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition_value_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_edge_id: Option<String>,
    pub consumer_point_id: String,
    /// Semantic, procedure-specialized identity of the retained call. This is
    /// deliberately distinct from the structural call-shape site identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumer_call_id: Option<String>,
    /// Exact structural call occurrence; joins `call_shape.site_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumer_site_id: Option<String>,
    /// Content-scoped structural occurrence identity; joins call-shape,
    /// occurrence, and dispatch rows that retain the same AST node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumer_site_ast_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ast_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub operand_value_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_value_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub establishment_point_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub establishment_value_id: Option<u64>,
    /// Failure-origin classification. The `failure_` prefix avoids colliding
    /// with `CodeQueryResultItem::provenance`, which carries query trace paths
    /// in the flattened JSON row. The query filter remains `:provenance`.
    pub failure_provenance: &'static str,
    pub consumer: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument_ordinal: Option<u32>,
    pub proof: &'static str,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_id: Option<String>,
}

/// One effect attributed to one procedure, direct or transitive (#2437).
///
/// Computed by a bounded deterministic fixpoint over the procedure's reachable
/// call graph, using the same dispatch answers `call_effect` publishes. The
/// witness columns are the source-backed chain from this procedure to the exact
/// call that carries the declared effect: `witness_site_id` is the first hop and
/// `witness_effect_site_id` is the declaring call, and both are `call_shape`
/// site identities, so a reader joins them to `call_effect` by id.
///
/// At least one row exists per procedure, so zero rows is never a claim that a
/// procedure is effect-free. `coverage` states whether an absence of rows for a
/// given effect is a proof or only a silence.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryProcedureEffect {
    pub id: String,
    /// The exact input procedure identity; for declaration inputs this is the
    /// declaration identity, and for procedure inputs it is the procedure row
    /// identity (including anonymous closures).
    pub procedure_id: String,
    /// The enclosing declaration id plus the exact procedure input span.
    pub site_id: String,
    pub procedure_name: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    /// The namespaced effect. Absent on a terminal row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_id: Option<String>,
    /// `direct` when the declaring procedure is this one or a callee written in
    /// its own body, `transitive` otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification: Option<&'static str>,
    /// `definite` or `possible`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certainty: Option<&'static str>,
    /// The semantic pack's authored schedule propagated unchanged across call
    /// edges. Independent origins with different schedules join to `unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timing: Option<&'static str>,
    /// Canonical execution timing composed across every retained call edge.
    /// Conflicting or unsupported compositions become `unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_timing: Option<&'static str>,
    /// Call hops from this procedure to the declaring one. `0` means the pack
    /// declares the effect on this procedure itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub depth: Option<usize>,
    /// `declared`, `none`, `incomplete`, or `unsupported`.
    pub derivation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// `exhaustive`, `open`, `truncated`, or `unsupported`, for the whole
    /// reachable call graph of this procedure.
    pub coverage: &'static str,
    /// Whether a witness chain is retained for this row.
    pub witness_available: bool,
    /// Retained hops in the witness chain.
    pub witness_steps: usize,
    /// The `call_shape` site identity of the first hop out of this procedure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness_site_id: Option<String>,
    /// The `call_shape` site identity of the call that carries the declared
    /// effect, which joins `call_effect.site_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness_effect_site_id: Option<String>,
    /// The bounded rendered chain, `caller -> ... -> declaring procedure`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness_chain: Option<String>,
    /// Whether the chain hit the retained-step bound.
    pub witness_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_id: Option<String>,
    pub terminal: bool,
}

/// The mandatory row for one persisted signature entry of one declaration
/// (#1478 M2).
///
/// Projected from the analyzer's own `SignatureMetadata`, with a Python
/// special-method contract derived from that declaration's prepared syntax.
/// Exactly one row exists per persisted entry, and a declaration whose
/// language publishes no metadata at all still gets one row whose `coverage`
/// is `unrecorded` -- zero parameter rows can therefore never be read as a
/// proven-empty parameter list. An overload set that shares one fully
/// qualified name separates into one row per overload, distinguished by
/// `ordinal`.
///
/// A fact the adapter did not record is absent, never defaulted. The arity
/// fields are absent when the language records no arity, and
/// `receiver_contract` is absent when the adapter never inspected modifiers,
/// because "not static" and "nobody looked" are different answers.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallableSignature {
    pub id: String,
    /// The declaration id plus this row's exact byte span.
    pub site_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub declaration: CodeQueryDeclaration,
    /// Zero-based position among the declaration's persisted signature
    /// entries.
    pub ordinal: usize,
    /// `exact`, `arity_unrecorded`, or `unrecorded`.
    pub coverage: &'static str,
    /// `function`, `method`, `constructor`, `field`, `class`, `module`,
    /// `macro`, or `file_scope`.
    pub role: &'static str,
    /// Name of the first declared formal parameter, when one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_parameter: Option<String>,
    /// The rendered signature header the adapter published. Evidence for a
    /// human reading a finding; never parsed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// How many arguments a call must supply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_arity: Option<usize>,
    /// How many arguments the declaration accepts, ignoring repetition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_arity: Option<usize>,
    /// Whether the trailing parameter repeats, so a call may exceed
    /// `total_arity`.
    pub repeated: bool,
    /// Declared type parameters.
    pub generic_arity: usize,
    /// `none`, `instance`, `static_or_companion`, or `extension`, when the
    /// persisted facts decide it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_contract: Option<&'static str>,
    /// Python method kind derived from structured declaration syntax:
    /// `instance`, `static`, `class`, or `unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_method_kind: Option<&'static str>,
    /// Whether the owning class derives from the exact builtin `type` class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_owner_is_metaclass: Option<bool>,
    /// Whether the owning class derives from the exact Zope interface base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_owner_is_zope_interface: Option<bool>,
    /// Whether a call or decorator expression in the class body uses this
    /// function's exact declaration identity, which CodeQL excludes from the
    /// ordinary-self check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_used_in_class_body: Option<bool>,
    /// Whether the function has no formals and at least one decorator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_no_args_with_decorator: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    /// Whether this entry is a declaration without a body.
    pub declaration_only: bool,
    pub parameter_count: usize,
    /// The Python special-method signature verdict, when this declaration is
    /// a recognized special method. Other declarations omit these fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub special_method_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub special_method_expected_minimum: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub special_method_expected_maximum: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub special_method_reason: Option<&'static str>,
}

/// One scalar literal occurrence, with its nearest source-backed scope and
/// optional structured call-argument context. Identity is absent when the
/// language adapter could not decode the selected literal completely.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryLiteralOccurrence {
    pub id: String,
    pub scope_id: String,
    pub scope_kind: &'static str,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    pub coverage: &'static str,
    pub trivial: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argument_index: Option<usize>,
}
/// Query-local structured metrics for one source-backed callable site.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryCallableMetrics {
    pub id: String,
    pub callable_id: Option<String>,
    pub site_id: String,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub declaration: CodeQueryDeclaration,
    /// `exact`, `incomplete`, or `unrecorded`.
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_nesting: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cognitive_complexity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owned_body_span_lines: Option<usize>,
}

/// One ordered declared parameter of one callable signature (#1478 M2).
///
/// `range` is the *declaration's* range, because the persisted contract
/// anchors a parameter only inside the rendered signature label; that anchor is
/// published as `label_start_byte`/`label_end_byte` under its own name so it is
/// never mistaken for a file offset.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQuerySignatureParameter {
    pub id: String,
    pub signature_id: String,
    pub path: String,
    pub range: CodeQueryRange,
    pub parameter_index: usize,
    /// The parameter label the adapter recorded.
    pub label: String,
    /// The declared type spelling, when the adapter records per-parameter
    /// types. A spelling discriminates inside an already bounded candidate
    /// set; it is not a resolved type identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_type: Option<String>,
    /// Whether a call may omit this parameter. Absent when the signature
    /// records no arity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
    /// Whether this is the repeating trailing parameter. Absent when the
    /// signature records no arity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repeated: Option<bool>,
    pub label_start_byte: usize,
    pub label_end_byte: usize,
}

/// One decorator application attached to one exact source parameter. The
/// optional identities are intentional: an adapter can publish the
/// application and its source anchor while still being unable to prove a
/// lexical import or semantic port. The status fields make that boundary
/// explicit rather than turning the row into a false negative.
#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryDecoratedParameter {
    pub id: String,
    pub parameter_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decorator_id: Option<String>,
    pub path: String,
    pub language: &'static str,
    pub range: CodeQueryRange,
    pub decorator_range: CodeQueryRange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub procedure_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_ordinal: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_id: Option<String>,
    pub decorator_name: String,
    /// Exact Java annotation or C# attribute class declaration, independently
    /// proved from its type namespace and lexical position. Missing evidence
    /// never admits a source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation_type: Option<Box<CodeQueryDeclaration>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation_status:
        Option<brokk_bifrost_analysis::analyzer::i_analyzer::JavaAnnotationTypeStatus>,
    /// Qualified name of the resolved Java annotation type or C# attribute
    /// class. Java publishes it for a source declaration and for a type an
    /// import or qualified name spells without an indexed declaration; C#
    /// publishes it for a workspace class or one external declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation_fq_name: Option<String>,
    /// The type-name tier that decided `annotation_fq_name`. C# has no import
    /// tier: it reports `source_declaration` for a workspace class and leaves
    /// the route absent for an external declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation_route:
        Option<brokk_bifrost_analysis::analyzer::i_analyzer::JavaAnnotationTypeRoute>,
    /// The external declaration of a route-resolved annotation, when a jar or
    /// semantic pack indexes it. Its kind was checked to be an annotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation_artifact:
        Option<brokk_bifrost_analysis::analyzer::i_analyzer::JavaAnnotationArtifact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imported_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub binding_status: &'static str,
    pub boundary: &'static str,
    pub completion: &'static str,
    pub coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub terminal: bool,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(tag = "receiver_value_kind", rename_all = "snake_case")]
pub enum CodeQueryReceiverValue {
    AllocationSite {
        type_declaration: CodeQueryDeclaration,
        allocation_site: CodeQuerySourceSite,
    },
    InstanceType {
        declaration: CodeQueryDeclaration,
    },
    ClassOrStaticObject {
        declaration: CodeQueryDeclaration,
    },
    ModuleOrExportObject {
        declaration: CodeQueryDeclaration,
    },
    CurrentReceiver {
        declaration: CodeQueryDeclaration,
    },
    FactoryReturn {
        factory: CodeQueryDeclaration,
        returned_value: Box<CodeQueryReceiverValue>,
    },
}

impl CodeQueryReceiverValue {
    pub fn render_text(&self) -> String {
        match self {
            Self::AllocationSite {
                type_declaration,
                allocation_site,
            } => format!(
                "allocation {} at {}:{}:{}",
                type_declaration.fq_name,
                allocation_site.path,
                allocation_site.range.start_line,
                allocation_site.range.start_column
            ),
            Self::InstanceType { declaration } => {
                format!("instance {}", declaration.fq_name)
            }
            Self::ClassOrStaticObject { declaration } => {
                format!("class/static {}", declaration.fq_name)
            }
            Self::ModuleOrExportObject { declaration } => {
                format!("module/export {}", declaration.fq_name)
            }
            Self::CurrentReceiver { declaration } => {
                format!("current receiver {}", declaration.fq_name)
            }
            Self::FactoryReturn {
                factory,
                returned_value,
            } => format!(
                "factory {} -> {}",
                factory.fq_name,
                returned_value.render_text()
            ),
        }
    }
}

impl CodeQueryReceiverAnalysis {
    pub fn render_detail_lines(&self) -> Vec<String> {
        let mut lines = self
            .values
            .iter()
            .map(|value| format!("value -> {}", value.render_text()))
            .collect::<Vec<_>>();
        lines.extend(
            self.member_targets
                .iter()
                .map(|target| format!("member -> {}", target.fq_name)),
        );
        if let Some(reason) = self.reason {
            lines.push(format!("reason -> {reason}"));
        }
        if let Some(limit) = self.limit {
            lines.push(format!("limit -> {limit}"));
        }
        lines
    }
}
