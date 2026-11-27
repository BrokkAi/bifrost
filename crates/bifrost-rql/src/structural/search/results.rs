//! The CodeQuery result/diagnostic type contract: the public and
//! `pub(crate)` types rendered by the query engine and consumed by
//! `src/lsp/server.rs`, `src/analyzer/policy/evaluator.rs`, and
//! `structural/execution/` -- moved verbatim out of `search.rs` (#1057
//! follow-up split), together with the small self-contained impls that
//! only reference these contract types.

use super::*;
use crate::analyzer::usages::receiver_query::ReceiverQueryOperation;
use brokk_bifrost_rql::QueryValueKind;
use schemars::JsonSchema;

mod configuration;
pub(super) mod coverage;
mod cross_domain;
mod dependency;
mod diagnostics;
mod environment;
#[cfg(feature = "query-result-fixtures")]
mod fixtures;
mod provenance;
mod render;
mod rows;
mod semantic;
mod sites;
mod topology;

pub use configuration::*;
pub use coverage::*;
pub use cross_domain::*;
pub use dependency::*;
pub use diagnostics::*;
pub use environment::*;
#[cfg(feature = "query-result-fixtures")]
pub use fixtures::code_query_result_fixtures_json;
pub use provenance::*;
pub use rows::*;
pub(super) use semantic::public_semantic_evidence;
pub use semantic::*;
pub use sites::*;
pub use topology::*;

fn is_false(value: &bool) -> bool {
    !*value
}

fn format_branch_path(branch: &[usize]) -> String {
    branch
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnionExecutionStrategy {
    Auto,
    Sequential,
    Parallel,
}

// Shared execution envelope; the default public alias contains presented rows.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(rename = "CodeQueryResult")]
pub struct QueryResult<I> {
    pub results: Vec<I>,
    pub truncated: bool,
    /// Whether a bounded callers/callees closure has a new declaration one
    /// step beyond its bound. This is an observation about the query, not a
    /// row, and the status alone does not make the bounded answer incomplete.
    /// A probe that exhausts the shared execution budget is an ordinary step
    /// budget stop: both whole and partitioned execution must enumerate the
    /// same frontier under the same limits.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(default)]
    pub depth_bound_status: Option<DepthBoundStatus>,
    /// Present only when this session covers an explicitly named subset of the
    /// workspace, in which case the query ran over that many files. This is not
    /// a diagnostic: a query over the named files is exact for those files. It
    /// states the frame of reference the row set was drawn from (#2770).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_subset: Option<SubsetCoverage>,
    #[serde(skip_serializing_if = "QueryDiagnostics::is_empty")]
    #[schemars(default)]
    pub diagnostics: QueryDiagnostics,
}

pub type CodeQueryResult = QueryResult<CodeQueryResultItem>;

impl<I> Default for QueryResult<I> {
    fn default() -> Self {
        Self {
            results: Vec::new(),
            truncated: false,
            depth_bound_status: None,
            session_subset: None,
            diagnostics: QueryDiagnostics::default(),
        }
    }
}

impl<I> QueryResult<I> {
    pub fn completion(&self) -> CodeQueryCompletion {
        code_query_completion_refs(self.truncated, self.diagnostics.iter())
    }
}

/// Outcome of checking whether a bounded call closure can grow by one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DepthBoundStatus {
    Reached,
    NotReached,
    Unknown,
}

impl DepthBoundStatus {
    /// One answer-level observation, shared by agent text and the interactive REPL.
    pub const fn answer_text(self) -> &'static str {
        match self {
            Self::Reached => "depth bound: reached (results beyond the bound may exist)",
            Self::NotReached => "depth bound: not reached",
            Self::Unknown => "depth bound: unknown (the frontier could not be certified)",
        }
    }

    /// Combine observations from the same query. A witness proves reachability;
    /// absent one, any undecided frontier prevents a negative claim.
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Reached, _) | (_, Self::Reached) => Self::Reached,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::NotReached,
        }
    }
}

#[cfg(test)]
mod depth_bound_status_tests {
    use super::DepthBoundStatus::{NotReached, Reached, Unknown};

    #[test]
    fn join_is_conservative_for_all_nine_pairs() {
        for (left, right, expected) in [
            (NotReached, NotReached, NotReached),
            (NotReached, Unknown, Unknown),
            (NotReached, Reached, Reached),
            (Unknown, NotReached, Unknown),
            (Unknown, Unknown, Unknown),
            (Unknown, Reached, Reached),
            (Reached, NotReached, Reached),
            (Reached, Unknown, Reached),
            (Reached, Reached, Reached),
        ] {
            assert_eq!(left.join(right), expected);
        }
    }
}

/// The supported `query_code` response selected by the root execution mode.
///
/// The enum is deliberately untagged so the default `results` variant retains
/// the exact existing serialized `CodeQueryResult` shape. Versioned `format`
/// fields discriminate the two report variants.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum CodeQueryResponse {
    Results(CodeQueryResult),
    Explain(CodeQueryExplain),
    Profile(Box<CodeQueryProfile>),
}

impl CodeQueryResponse {
    pub const fn mode(&self) -> CodeQueryExecutionMode {
        match self {
            Self::Results(_) => CodeQueryExecutionMode::Results,
            Self::Explain(_) => CodeQueryExecutionMode::Explain,
            Self::Profile(_) => CodeQueryExecutionMode::Profile,
        }
    }

    /// Return the ordinary result when this response executed the query.
    pub fn result(&self) -> Option<&CodeQueryResult> {
        match self {
            Self::Results(result) => Some(result),
            Self::Profile(profile) => Some(&profile.result),
            Self::Explain(_) => None,
        }
    }

    /// The mutable counterpart of [`Self::result`], for hosts that attach
    /// session-state diagnostics to the envelope after execution.
    pub fn result_mut(&mut self) -> Option<&mut CodeQueryResult> {
        match self {
            Self::Results(result) => Some(result),
            Self::Profile(profile) => Some(&mut profile.result),
            Self::Explain(_) => None,
        }
    }

    /// Render the complete structured report without first erasing its typed
    /// field order through `serde_json::Value`.
    #[doc(hidden)]
    pub fn render_report_pretty(&self) -> Option<String> {
        match self {
            Self::Results(_) => None,
            Self::Explain(explain) => Some(
                serde_json::to_string_pretty(explain)
                    .expect("the public CodeQuery explain model is serializable"),
            ),
            Self::Profile(profile) => Some(
                serde_json::to_string_pretty(profile)
                    .expect("the public CodeQuery profile model is serializable"),
            ),
        }
    }

    /// Consume this response into the common pieces needed by transports.
    ///
    /// The report is serialized before a profiled result is moved out, so the
    /// structured profile keeps its complete nested `result` while callers can
    /// also expose ordinary rows through transport-specific fields.
    #[doc(hidden)]
    pub fn into_parts(
        self,
    ) -> (
        CodeQueryExecutionMode,
        Option<CodeQueryResult>,
        Option<serde_json::Value>,
    ) {
        match self {
            Self::Results(result) => (CodeQueryExecutionMode::Results, Some(result), None),
            Self::Explain(explain) => (
                CodeQueryExecutionMode::Explain,
                None,
                Some(
                    serde_json::to_value(explain)
                        .expect("the public CodeQuery explain model is serializable"),
                ),
            ),
            Self::Profile(profile) => {
                let report = serde_json::to_value(&profile)
                    .expect("the public CodeQuery profile model is serializable");
                (
                    CodeQueryExecutionMode::Profile,
                    Some(profile.result),
                    Some(report),
                )
            }
        }
    }

    /// Human/agent-readable rendering. Structured JSON remains the canonical
    /// report representation used by MCP, CLI, Python, and editor transports.
    pub fn render_text(&self) -> String {
        match self {
            Self::Results(result) => result.render_text(),
            Self::Explain(explain) => format!(
                "CodeQuery explain (planning only):\n{}\n",
                serde_json::to_string_pretty(explain)
                    .expect("the public CodeQuery explain model is serializable")
            ),
            Self::Profile(profile) => {
                let mut rendered = profile.result.render_text();
                rendered.push_str(&format!(
                    "\nCodeQuery profile: planning {} ns; execution {} ns; rendering {} ns; total {} ns; {} operator{}; peak concurrency {}.\n",
                    profile.timings_ns.planning,
                    profile.timings_ns.execution,
                    profile.timings_ns.rendering,
                    profile.timings_ns.total,
                    profile.operators.len(),
                    if profile.operators.len() == 1 { "" } else { "s" },
                    profile.scheduling.peak_concurrency,
                ));
                rendered
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CodeQueryCompletion {
    Complete,
    ProvenSubset { codes: Vec<CodeQueryDiagnosticCode> },
    Incomplete { codes: Vec<CodeQueryDiagnosticCode> },
    Cancelled,
    Invalid { codes: Vec<CodeQueryDiagnosticCode> },
}

impl CodeQueryCompletion {
    /// Every completion tag, in declaration order.
    ///
    /// A client that derives completion from the same diagnostics mirrors this
    /// vocabulary; the #2898 inventory publishes it so a missing client member
    /// fails a test instead of a user's call.
    pub const KIND_LABELS: &'static [&'static str] = &[
        "complete",
        "proven_subset",
        "incomplete",
        "cancelled",
        "invalid",
    ];

    /// The `type` tag this completion serializes under.
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::ProvenSubset { .. } => "proven_subset",
            Self::Incomplete { .. } => "incomplete",
            Self::Cancelled => "cancelled",
            Self::Invalid { .. } => "invalid",
        }
    }
}

impl<C, E, A, B> QueryResult<QueryResultItem<QueryResultValue<C, E, A, B>>> {
    /// Cap a clean per-row flow status by the run's own completion (#1952).
    ///
    /// An interrupted or budget-limited query may be missing rows, so no
    /// retained flow row may present itself as a complete clean negative. The
    /// reason states that the query envelope, rather than the flow solve,
    /// imposed the cap.
    ///
    /// Execution runs this before publishing. A host that attaches a
    /// session-state diagnostic to the envelope afterwards (for example the
    /// MCP host's pending semantic-pack acquisition marker, #3401) re-runs it
    /// here, so the cap still has exactly one derivation.
    pub fn cap_flow_status_by_run(&mut self) {
        let completion = self.completion();
        for item in &mut self.results {
            if let QueryResultValue::FlowEndpoint { value } = &mut item.value {
                cap_flow_status_for_completion(value, &completion);
            }
        }
    }
}

/// Shared execution envelope cap, applied before either scalar or wire publication.
pub(super) fn cap_flow_status_for_completion(
    value: &mut CodeQueryFlowEndpoint,
    completion: &CodeQueryCompletion,
) {
    if value.status == CodeQueryFlowStatus::Complete
        && let Some((status, reason)) = flow_completion_cap(completion)
    {
        value.status = status;
        value.reason = Some(reason.to_owned());
    }
}

pub(super) fn flow_completion_cap(
    completion: &CodeQueryCompletion,
) -> Option<(CodeQueryFlowStatus, &'static str)> {
    match completion {
        CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. } => None,
        CodeQueryCompletion::Cancelled => Some((
            CodeQueryFlowStatus::QueryCancelled,
            "query execution was cancelled",
        )),
        CodeQueryCompletion::Incomplete { .. } | CodeQueryCompletion::Invalid { .. } => Some((
            CodeQueryFlowStatus::Partial,
            "query execution was incomplete",
        )),
    }
}

/// Derive a result's completion from its bounded-output flag and the typed
/// impact of its diagnostics.
///
/// Free-standing because a merge of per-seed executions derives the same
/// completion from the same two inputs before it has a `CodeQueryResult` to
/// ask (issue: impact-sliced `--diff-base`, Milestone 2), and two derivations
/// of one contract would be two contracts.
///
/// A truncated result names its cause: every bound that stops a query pushes
/// an `Incomplete` diagnostic (or cancels it), so an incomplete completion
/// always carries at least one code. #2779 was a truncation without one,
/// which a consumer could only report as an unexplained partial discovery.
pub fn code_query_completion(
    truncated: bool,
    diagnostics: &[CodeQueryDiagnostic],
) -> CodeQueryCompletion {
    code_query_completion_refs(truncated, diagnostics.iter().map(DiagnosticRef::Semantic))
}

fn code_query_completion_refs<'a>(
    truncated: bool,
    diagnostics: impl Iterator<Item = DiagnosticRef<'a>> + Clone,
) -> CodeQueryCompletion {
    let codes_with_impact = |impact: CodeQueryDiagnosticImpact| {
        let mut codes = Vec::new();
        for diagnostic in diagnostics.clone() {
            if diagnostic.impact() == impact {
                codes.push(diagnostic.code());
            }
        }
        codes.sort_unstable();
        codes.dedup();
        codes
    };
    let invalid = codes_with_impact(CodeQueryDiagnosticImpact::Invalid);
    if !invalid.is_empty() {
        return CodeQueryCompletion::Invalid { codes: invalid };
    }
    if diagnostics
        .clone()
        .any(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::Cancelled)
    {
        return CodeQueryCompletion::Cancelled;
    }
    let incomplete = codes_with_impact(CodeQueryDiagnosticImpact::Incomplete);
    assert!(
        !truncated || !incomplete.is_empty(),
        "a truncated CodeQuery result must name its cause in an Incomplete diagnostic"
    );
    if !incomplete.is_empty() {
        return CodeQueryCompletion::Incomplete { codes: incomplete };
    }
    let declared_non_exhaustive =
        codes_with_impact(CodeQueryDiagnosticImpact::DeclaredNonExhaustive);
    if !declared_non_exhaustive.is_empty() {
        return CodeQueryCompletion::ProvenSubset {
            codes: declared_non_exhaustive,
        };
    }
    CodeQueryCompletion::Complete
}

/// Return the JSON Schema for the serializing `CodeQueryResult` contract.
#[must_use]
pub fn code_query_result_json_schema() -> serde_json::Value {
    let schema = schemars::generate::SchemaSettings::draft2020_12()
        .for_serialize()
        .into_generator()
        .into_root_schema_for::<CodeQueryResult>();
    serde_json::to_value(schema).expect("a generated JSON Schema is serializable")
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(rename = "CodeQueryResultItem")]
pub struct QueryResultItem<V> {
    #[serde(flatten)]
    pub value: V,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub provenance: Vec<CodeQueryProvenance>,
    #[serde(skip_serializing_if = "is_false")]
    #[schemars(default)]
    pub provenance_truncated: bool,
    /// Query-local projected field names used by typed row consumers. The
    /// ordinary result value retains its stable domain-specific wire shape.
    #[serde(skip)]
    #[doc(hidden)]
    pub row_projection: Vec<crate::query::QueryRowProjectionColumn>,
}

pub type CodeQueryResultItem = QueryResultItem<CodeQueryResultValue>;

impl<V> QueryResultItem<V> {
    /// Build the shared, unstyled provenance summary used by text transports.
    #[doc(hidden)]
    pub fn provenance_summary(&self) -> Option<String> {
        if self.provenance.is_empty() {
            return None;
        }

        let mut branch_labels = Vec::new();
        for trace in &self.provenance {
            let label = format_branch_path(&trace.branch);
            if !label.is_empty() && !branch_labels.contains(&label) {
                branch_labels.push(label);
            }
        }
        Some(format!(
            "provenance: {} path{}{}{}",
            self.provenance.len(),
            if self.provenance.len() == 1 { "" } else { "s" },
            if self.provenance_truncated {
                " (truncated)"
            } else {
                ""
            },
            if branch_labels.is_empty() {
                String::new()
            } else {
                format!("; branches {}", branch_labels.join(", "))
            },
        ))
    }
}

// The wire and live-selector products share one variant catalog. Only the
// four site-bearing payloads differ; semantic facts cannot contain fake sites.
macro_rules! query_result_value {
    ($call:ident, $expression:ident, $argument:ident, $binding:ident; $( $(#[$attr:meta])* $variant:ident: $payload:ty, )*) => {
        #[derive(Debug, Clone, Serialize, JsonSchema)]
        #[serde(tag = "result_type", rename_all = "snake_case")]
        #[schemars(rename = "CodeQueryResultValue")]
        pub enum QueryResultValue<$call, $expression, $argument, $binding> {
            $( $(#[$attr])* $variant { #[serde(flatten)] value: $payload }, )*
        }

        impl CodeQueryResultValue {
            pub(super) fn into_selector_value(self) -> super::scalar_projection::SelectorResultValue {
                match self {
                    $( Self::$variant { value } => selector_variant!($variant, value), )*
                }
            }
        }
    };
}
macro_rules! selector_variant {
    (CallSite, $value:ident) => {{
        drop($value);
        unreachable!("call sites project directly from native facts")
    }};
    (ExpressionSite, $value:ident) => {{
        drop($value);
        unreachable!("expression sites project directly from native facts")
    }};
    (CallArgument, $value:ident) => {{
        drop($value);
        unreachable!("arguments project directly from native facts")
    }};
    (CallBinding, $value:ident) => {{
        drop($value);
        unreachable!("bindings project directly from native facts")
    }};
    ($variant:ident, $value:ident) => {
        super::scalar_projection::SelectorResultValue::$variant { value: $value }
    };
}

pub type CodeQueryResultValue = QueryResultValue<
    Box<CodeQueryCallSite>,
    Box<CodeQueryExpressionSite>,
    Box<CodeQueryCallShapeArgument>,
    Box<CodeQueryCallBinding>,
>;

query_result_value! {
    CallSitePayload, ExpressionSitePayload, CallArgumentPayload, CallBindingPayload;
    StructuralMatch: CodeQueryMatch,
    Declaration: CodeQueryDeclaration,
    Procedure: CodeQueryProcedure,
    ProgramPoint: CodeQueryProgramPoint,
    ControlEdge: Box<CodeQueryControlEdge>,
    TypestateFinding: Box<CodeQueryTypestateFinding>,
    TypestateWitness: Box<CodeQueryTypestateWitness>,
    FlowEndpoint: Box<CodeQueryFlowEndpoint>,
    FlowWitness: Box<CodeQueryFlowWitness>,
    ClassSetRow: Box<CodeQueryClassSetRow>,
    AbsentMemberFinding: Box<CodeQueryAbsentMemberFinding>,
    AbsentMemberWitness: Box<CodeQueryAbsentMemberWitness>,
    TaintFinding: Box<CodeQueryTaintFinding>,
    File: CodeQueryFile,
    DependencyEvidence: Box<CodeQueryDependencyEvidence>,
    ConfigurationFact: Box<CodeQueryConfigurationFact>,
    ReferenceSite: Box<CodeQueryReferenceSite>,
    CallSite: CallSitePayload,
    ExpressionSite: ExpressionSitePayload,
    JsxAttributeValue: Box<CodeQueryJsxAttributeValue>,
    ReceiverAnalysis: Box<CodeQueryReceiverAnalysis>,
    MemberTargetAnalysis: Box<CodeQueryMemberTargetAnalysis>,
    ReceiverOutcome: Box<CodeQueryReceiverOutcome>,
    ReceiverEvidence: Box<CodeQueryReceiverEvidence>,
    PointsToCandidate: Box<CodeQueryPointsToCandidate>,
    FieldWriteValue: Box<CodeQueryFieldWriteValue>,
    FieldWrite: Box<CodeQueryFieldWrite>,
    FieldRead: Box<CodeQueryFieldRead>,
    #[serde(rename = "keyed_read_value")]
    RuntimeKeyedReadValue: Box<CodeQueryRuntimeKeyedReadValue>,
    CallShape: Box<CodeQueryCallShape>,
    CallResult: Box<CodeQueryCallResult>,
    CallArgumentGroup: Box<CodeQueryCallArgumentGroup>,
    CallArgument: CallArgumentPayload,
    CallBinding: CallBindingPayload,
    CallEffect: Box<CodeQueryCallEffect>,
    CallResultContract: Box<CodeQueryCallResultContract>,
    CallResultObligation: Box<CodeQueryCallResultObligation>,
    ResultSubjectUse: Box<CodeQueryResultSubjectUse>,
    ResultContractUse: Box<CodeQueryResultContractUse>,
    ResultContractFailureUse: Box<CodeQueryResultContractFailureUse>,
    NilnessOperation: Box<CodeQueryNilnessOperation>,
    SwitchCoverage: Box<CodeQuerySwitchCoverage>,
    AssignmentRelation: Box<CodeQueryAssignmentRelation>,
    DetachedTaskTransfer: Box<CodeQueryDetachedTaskTransfer>,
    ProcedureEffect: Box<CodeQueryProcedureEffect>,
    CallableSignature: Box<CodeQueryCallableSignature>,
    LiteralOccurrence: Box<CodeQueryLiteralOccurrence>,
    CallableMetrics: Box<CodeQueryCallableMetrics>,
    SignatureParameter: Box<CodeQuerySignatureParameter>,
    DecoratedParameter: Box<CodeQueryDecoratedParameter>,
    CallableApplicability: Box<CodeQueryCallableApplicability>,
    OverloadSelection: Box<CodeQueryOverloadSelection>,
    MemberSelection: Box<CodeQueryMemberSelection>,
    DispatchOutcome: Box<CodeQueryDispatchOutcome>,
    DispatchTarget: Box<CodeQueryDispatchTarget>,
    MemberFamily: Box<CodeQueryMemberFamily>,
    MemberFamilyEdge: Box<CodeQueryMemberFamilyEdge>,
    PythonHierarchyFact: Box<CodeQueryPythonHierarchyFact>,
    Occurrence: Box<CodeQueryOccurrence>,
    LexicalScope: Box<CodeQueryLexicalScope>,
    Binding: Box<CodeQueryBinding>,
    ResolutionCandidate: Box<CodeQueryResolutionCandidate>,
    CandidateHop: Box<CodeQueryCandidateHop>,
    GenerationSite: Box<CodeQueryGenerationSite>,
    Export: Box<CodeQueryExport>,
    DeclarationState: Box<CodeQueryDeclarationState>,
    ReferenceEdge: Box<CodeQueryReferenceEdge>,
    StateEvent: Box<CodeQueryStateEvent>,
    BindingInitializerCall: Box<CodeQueryBindingInitializerCall>,
    FlowRelation: Box<CodeQueryFlowRelation>,
    ControlRelation: Box<CodeQueryControlRelation>,
    BranchRelation: Box<CodeQueryBranchRelation>,
    LoopRelation: Box<CodeQueryLoopRelation>,
    CppExpression: Box<CodeQueryCppExpression>,
    FailureHandlerState: Box<CodeQueryFailureHandlerState>,
    StatementReachability: Box<CodeQueryStatementReachability>,
    PendingCleanupFlow: Box<CodeQueryPendingCleanupFlow>,
    PythonRuleFact: Box<CodeQueryPythonRuleFact>,
    RustMarkerImpl: Box<CodeQueryRustMarkerImpl>,
    RustPointerFinding: Box<CodeQueryRustPointerFinding>,
    Guard: Box<CodeQueryGuard>,
    RewritePath: Box<CodeQueryRewritePath>,
    QualifiedPath: Box<CodeQueryQualifiedPath>,
    PathSegment: Box<CodeQueryPathSegment>,
    SourceSet: Box<CodeQuerySourceSet>,
    BuildTarget: Box<CodeQueryBuildTarget>,
    TopologyEdge: Box<CodeQueryTopologyEdge>,
    BuildConfiguration: Box<CodeQueryBuildConfiguration>,
    CrossDomain: Box<CodeQueryCrossDomain>,
}

/// Generic structural relationships carried by a full-detail match row.
///
/// Kept behind one pointer so adding queryable relationships does not make the
/// result-value enum disproportionately large. These fields are internal to
/// policy row projection and are intentionally skipped by ordinary JSON
/// result serialization.
#[derive(Debug, Clone)]
pub struct CodeQueryMatchRelations {
    pub parent_ast_id: Option<String>,
    pub left_ast_id: Option<String>,
    pub right_ast_id: Option<String>,
    pub object_ast_id: Option<String>,
    pub object_name: Option<String>,
    pub callee_ast_id: Option<String>,
    pub receiver_ast_id: Option<String>,
    pub enclosing_callable_ast_id: Option<String>,
    pub name: Option<String>,
    pub string_value: Option<String>,
    pub construct: Option<String>,
    pub occurrence_role: Option<&'static str>,
    pub element_index: Option<usize>,
    pub element_count: Option<usize>,
    pub is_last_element: Option<bool>,
    pub parameter_index: Option<usize>,
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryMatch {
    pub path: String,
    pub language: &'static str,
    pub kind: &'static str,
    pub start_line: usize,
    pub end_line: usize,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Content-scoped identity of the matched facts-arena node; equal to the
    /// `ast_id` of every occurrence row at the same node.
    ///
    /// Full detail only: correlation is a full-detail concern (policy
    /// evaluation always requests it), and compact output exists to be small.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ast_id: Option<String>,
    /// Generic structural relationships projected only to relational policy
    /// rows. Ordinary JSON output intentionally omits this internal detail.
    #[serde(skip)]
    pub relations: Option<Box<CodeQueryMatchRelations>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_range: Option<CodeQueryRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decorated_range: Option<CodeQueryRange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub decorator_ranges: Vec<CodeQueryRange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub captures: Vec<CodeQueryCapture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python_import: Option<Box<CodeQueryPythonImportSite>>,
    /// Present when the language relation that selected this match is a
    /// heuristic, such as an edit-distance typo guess: why the match may not
    /// hold. A policy finding from it is only possible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heuristic: Option<&'static str>,
}

/// Parser-derived Python import facts attached by the opt-in
/// `python_import_site` query step.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryPythonImportSite {
    pub complete: bool,
    pub form: Option<&'static str>,
    pub module: Option<String>,
    pub name: Option<String>,
    pub alias: Option<String>,
    pub modules: Vec<String>,
    pub names: Vec<String>,
    pub aliases: Vec<String>,
    pub wildcard: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_scope: Option<bool>,
    pub source_order: u64,
    pub target_paths: Vec<String>,
    pub target_status: &'static str,
    pub repeated: bool,
    /// Present only when this import statement is a later simple import of
    /// the same parsed module into the same local binding in this file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate: Option<bool>,
    /// Whether this import is inside an exception handler proven to catch the
    /// builtin `ImportError`; absent when handler identity is unresolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_import_error_handler: Option<bool>,
    /// Whether this import is contained by an AST `if __name__ == "__main__"`
    /// guard; absent when its import-site context could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_main_guard: Option<bool>,
    pub mixed_form: bool,
    pub own_module: Option<bool>,
    pub polluting: Option<bool>,
    pub export_state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cycle_state: Option<&'static str>,
    pub sites: Vec<CodeQueryPythonImportLeaf>,
}

/// One canonical import leaf in a Python import statement. This retains the
/// parser's per-binding structure even when one AST statement imports several
/// names.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryPythonImportLeaf {
    pub form: &'static str,
    pub module: String,
    pub name: Option<String>,
    pub alias: Option<String>,
    pub wildcard: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_scope: Option<bool>,
    pub source_order: u64,
    pub binder_range: Option<CodeQueryRange>,
    pub target_paths: Vec<String>,
    pub target_status: &'static str,
    pub repeated: bool,
    pub mixed_form: bool,
    pub own_module: Option<bool>,
    pub polluting: Option<bool>,
    pub export_state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cycle_state: Option<&'static str>,
}

#[cfg_attr(feature = "query-result-fixtures", derive(Default))]
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryDeclaration {
    pub path: String,
    pub language: &'static str,
    pub kind: &'static str,
    pub fq_name: String,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The declaration id plus this row's exact half-open byte span.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_range: Option<CodeQueryRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_model: Option<Box<crate::analyzer::semantic_model::SemanticModelProvenance>>,
}

#[cfg(test)]
mod depth_text_tests {
    use super::*;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "93df5f3cf606: agent text omitted answer-level depth completion"
    )]
    fn depth_status_text_preserves_all_values_and_absence() {
        for (status, expected) in [
            (None, "No query results.\n"),
            (
                Some(DepthBoundStatus::Reached),
                "No query results.\ndepth bound: reached (results beyond the bound may exist)\n",
            ),
            (
                Some(DepthBoundStatus::NotReached),
                "No query results.\ndepth bound: not reached\n",
            ),
            (
                Some(DepthBoundStatus::Unknown),
                "No query results.\ndepth bound: unknown (the frontier could not be certified)\n",
            ),
        ] {
            let result = CodeQueryResult {
                depth_bound_status: status,
                ..Default::default()
            };
            assert_eq!(result.render_text(), expected);
        }
    }
}
