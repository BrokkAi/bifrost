//! The CodeQuery result/diagnostic type contract: the public and
//! `pub(crate)` types rendered by the query engine and consumed by
//! `src/lsp/server.rs`, `src/analyzer/policy/evaluator.rs`, and
//! `structural/execution/` -- moved verbatim out of `search.rs` (#1057
//! follow-up split), together with the small self-contained impls that
//! only reference these contract types.

use brokk_bifrost_analysis::analyzer::SubsetCoverage;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// Keep query/column labels aligned with the serialized enum values.
macro_rules! labeled_enum {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            pub const LABELS: &'static [&'static str] = &[$($label),+];

            pub const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label),+
                }
            }
        }
    };
}

mod call_path;
mod configuration;
mod contract_cases;
mod coverage;
mod cross_domain;
mod dependency;
mod diagnostic_presentation;
mod diagnostics;
mod environment;
mod gap_receipt;
mod guarded_path_text;
mod guarded_paths;
mod provenance;
mod render;
mod rows;
mod selector;
mod semantic;
mod sites;
mod topology;
mod value_transfers;

pub use call_path::*;
pub use configuration::*;
pub use contract_cases::*;
pub use coverage::*;
pub use cross_domain::*;
pub use dependency::*;
pub use diagnostic_presentation::*;
pub use diagnostics::*;
pub use environment::*;
pub use gap_receipt::*;
pub use guarded_path_text::{render_guarded_conditions, render_guarded_path_details};
pub use guarded_paths::*;
pub use provenance::*;
pub use rows::*;
pub use selector::*;
pub use semantic::*;
pub use sites::*;
pub use topology::*;
pub use value_transfers::*;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
pub fn cap_flow_status_for_completion(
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

pub fn flow_completion_cap(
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

/// The complete native results participating in one keyed inner join.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CodeQueryPair {
    pub left: Box<CodeQueryResultItem>,
    pub right: Box<CodeQueryResultItem>,
}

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
            /// Convert a semantic row to its live-selector form. The four
            /// site-bearing variants project directly from native facts, so
            /// they are returned unchanged for the caller to handle.
            #[doc(hidden)]
            #[allow(clippy::result_large_err)]
            pub fn try_into_selector_value(self) -> Result<SelectorResultValue, Self> {
                match self {
                    $( Self::$variant { value } => selector_variant!($variant, value), )*
                }
            }
        }
    };
}
macro_rules! selector_variant {
    (Pair, $value:ident) => {
        Err(Self::Pair { value: $value })
    };
    (CallSite, $value:ident) => {
        Err(Self::CallSite { value: $value })
    };
    (ExpressionSite, $value:ident) => {
        Err(Self::ExpressionSite { value: $value })
    };
    (CallArgument, $value:ident) => {
        Err(Self::CallArgument { value: $value })
    };
    (CallBinding, $value:ident) => {
        Err(Self::CallBinding { value: $value })
    };
    ($variant:ident, $value:ident) => {
        Ok(SelectorResultValue::$variant { value: $value })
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
    LockHeld: Box<CodeQueryLockHeld>,
    RewritePath: Box<CodeQueryRewritePath>,
    QualifiedPath: Box<CodeQueryQualifiedPath>,
    PathSegment: Box<CodeQueryPathSegment>,
    SourceSet: Box<CodeQuerySourceSet>,
    BuildTarget: Box<CodeQueryBuildTarget>,
    TopologyEdge: Box<CodeQueryTopologyEdge>,
    BuildConfiguration: Box<CodeQueryBuildConfiguration>,
    CrossDomain: Box<CodeQueryCrossDomain>,
    GuardedPath: Box<CodeQueryGuardedPath>,
    ContractCase: Box<CodeQueryContractCase>,
    ValueTransfer: Box<CodeQueryValueTransfer>,
    Pair: Box<CodeQueryPair>,
    Directive: Box<CodeQueryDirective>,
    FileTargetOwnership: Box<CodeQueryFileTargetOwnership>,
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
    pub semantic_model:
        Option<Box<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelProvenance>>,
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

#[cfg(test)]
mod selector_conversion_tests {
    use super::*;
    use brokk_bifrost_analysis::site_context::{
        SiteContextView, SiteLocationView, SiteRoleView, SiteValueView, UnknownValueCauseView,
    };
    use brokk_bifrost_core::admitted_text::AdmittedText;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15556: the public selector conversion panicked on site-bearing rows"
    )]
    fn site_rows_are_returned_and_semantic_rows_convert() {
        let site = CodeQueryResultValue::CallArgument {
            value: Box::new(CodeQueryCallShapeArgument {
                id: "argument".to_owned(),
                group_id: "group".to_owned(),
                site_id: "site".to_owned(),
                path: "a.rs".to_owned(),
                range: CodeQueryRange {
                    start_line: 1,
                    start_column: 1,
                    end_line: 1,
                    end_column: 2,
                },
                argument_index: 0,
                name: None,
                literal_value: None,
                spread: false,
                site: SiteContextView {
                    site: SiteLocationView::Source {
                        path: AdmittedText::empty(),
                        start_byte: 0,
                        end_byte: 0,
                        start_line: 1,
                        start_column: 1,
                        end_line: 1,
                        end_column: 1,
                        text: AdmittedText::empty(),
                    },
                    role: SiteRoleView::Value,
                    value: SiteValueView::Unknown {
                        cause: UnknownValueCauseView::NotConstant,
                    },
                },
            }),
        };
        match site.try_into_selector_value() {
            Err(CodeQueryResultValue::CallArgument { value }) => assert_eq!(value.id, "argument"),
            other => panic!("a site row must be returned unchanged: {other:?}"),
        }

        let file = CodeQueryResultValue::File {
            value: CodeQueryFile {
                path: "a.rs".to_owned(),
                language: "rust",
                package_fq: None,
                package_syntactic: None,
            },
        };
        assert!(matches!(
            file.try_into_selector_value(),
            Ok(SelectorResultValue::File { .. })
        ));
    }
}

// These bounds implement #17160's consumer display requirement together with
// the retained-byte accounting used by policy products.
/// Maximum number of displayed gap-site items, and retained items per group.
pub const GAP_SITE_ITEM_CAP: usize = 32;
/// Maximum encoded bytes in a sanitized gap cause.
pub const GAP_SITE_CAUSE_MAX_BYTES: usize = 256;
/// Maximum path or callable bytes retained for a gap site, aligned with policy paths.
pub const GAP_SITE_NAME_MAX_BYTES: usize = 1024;

/// Whether a callable can be carried by both query and policy gap sites.
pub fn valid_gap_site_callable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= GAP_SITE_NAME_MAX_BYTES
        && !value.chars().any(char::is_control)
}

/// A source location with optional callable and inclusive, one-based line pair.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "GapSiteLocationWire")]
pub struct GapSiteLocation {
    pub start_line: Option<u32>,
    pub end_line: Option<u32>,
    pub callable: Option<String>,
}

#[derive(Deserialize)]
struct GapSiteLocationWire {
    start_line: Option<u32>,
    end_line: Option<u32>,
    callable: Option<String>,
}

impl TryFrom<GapSiteLocationWire> for GapSiteLocation {
    type Error = &'static str;

    fn try_from(wire: GapSiteLocationWire) -> Result<Self, Self::Error> {
        if wire
            .callable
            .as_ref()
            .is_some_and(|value| !valid_gap_site_callable(value))
        {
            return Err("invalid gap callable");
        }
        let lines = match (wire.start_line, wire.end_line) {
            (Some(start), Some(end)) => Some((start, end)),
            (None, None) => None,
            _ => return Err("gap location requires both lines"),
        };
        Self::new(wire.callable, lines).ok_or("invalid or empty gap location")
    }
}

impl GapSiteLocation {
    /// Invalid line ranges are rejected. An inadmissible callable is dropped.
    pub fn new(callable: Option<String>, lines: Option<(u32, u32)>) -> Option<Self> {
        if lines.is_some_and(|(start, end)| start == 0 || start > end) {
            return None;
        }
        let callable = callable.filter(|value| valid_gap_site_callable(value));
        if callable.is_none() && lines.is_none() {
            return None;
        }
        Some(Self {
            start_line: lines.map(|value| value.0),
            end_line: lines.map(|value| value.1),
            callable,
        })
    }
}

/// The observed origin, independent of the scope of the resulting verdict.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "GapSiteWire")]
pub enum GapSite {
    /// A genuinely unplaced event.
    Run { cause: String },
    /// A placed event. The path is never truncated.
    Site {
        #[serde(with = "gap_site_path")]
        file: brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath,
        location: Option<GapSiteLocation>,
        cause: String,
    },
}

#[derive(Deserialize)]
enum GapSiteWire {
    Run {
        cause: String,
    },
    Site {
        #[serde(with = "gap_site_path")]
        file: brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath,
        location: Option<GapSiteLocation>,
        cause: String,
    },
}

impl TryFrom<GapSiteWire> for GapSite {
    type Error = &'static str;

    fn try_from(wire: GapSiteWire) -> Result<Self, Self::Error> {
        let site = match wire {
            GapSiteWire::Run { cause } => Self::Run { cause },
            GapSiteWire::Site {
                file,
                location,
                cause,
            } => Self::Site {
                file,
                location,
                cause,
            },
        };
        if site.is_valid() {
            Ok(site)
        } else {
            Err("invalid gap site")
        }
    }
}

mod gap_site_path {
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        path: &WorkspaceRelativePath,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(path.as_str())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WorkspaceRelativePath, D::Error> {
        let path = String::deserialize(deserializer)?;
        WorkspaceRelativePath::new(path).map_err(serde::de::Error::custom)
    }
}

/// Escape controls and cut at a UTF-8 character boundary.
pub fn sanitize_gap_site_cause(cause: &str) -> String {
    let mut result = String::new();
    for ch in cause.chars() {
        let escaped = if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            ch.escape_default().to_string()
        } else {
            ch.to_string()
        };
        if result.len() + escaped.len() > GAP_SITE_CAUSE_MAX_BYTES {
            break;
        }
        result.push_str(&escaped);
    }
    result
}

impl GapSite {
    pub fn run(cause: &str) -> Self {
        Self::Run {
            cause: sanitize_gap_site_cause(cause),
        }
    }

    /// Return None when the path cannot be retained; count it as omitted.
    pub fn site(
        file: brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath,
        location: Option<GapSiteLocation>,
        cause: &str,
    ) -> Option<Self> {
        let location = location.and_then(|location| {
            let lines = match (location.start_line, location.end_line) {
                (Some(start), Some(end)) => Some((start, end)),
                (None, None) => None,
                _ => return None,
            };
            GapSiteLocation::new(location.callable, lines)
        });
        (file.as_str().len() <= GAP_SITE_NAME_MAX_BYTES).then(|| Self::Site {
            file,
            location,
            cause: sanitize_gap_site_cause(cause),
        })
    }

    fn is_valid(&self) -> bool {
        let (location, cause) = match self {
            Self::Run { cause } => (None, cause),
            Self::Site {
                file,
                location,
                cause,
            } => {
                if file.as_str().len() > GAP_SITE_NAME_MAX_BYTES {
                    return false;
                }
                (location.as_ref(), cause)
            }
        };
        if cause.len() > GAP_SITE_CAUSE_MAX_BYTES
            || cause
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
        {
            return false;
        }
        location.is_none_or(|location| {
            let valid_lines = match (location.start_line, location.end_line) {
                (Some(start), Some(end)) => start > 0 && start <= end,
                (None, None) => true,
                _ => false,
            };
            valid_lines
                && (location.start_line.is_some() || location.callable.is_some())
                && location
                    .callable
                    .as_ref()
                    .is_none_or(|name| valid_gap_site_callable(name))
        })
    }

    fn retained_extra_bytes(&self) -> usize {
        match self {
            Self::Run { cause } => cause.capacity(),
            Self::Site {
                file,
                location,
                cause,
            } => file
                .as_str()
                .len()
                .saturating_add(
                    location
                        .as_ref()
                        .and_then(|l| l.callable.as_ref())
                        .map_or(0, String::capacity),
                )
                .saturating_add(cause.capacity()),
        }
    }
}

/// A grouped item and the number of producer events it represents. Run-scoped
/// conditions have one occurrence regardless of how often they were observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapSiteItem<G> {
    pub group: G,
    pub site: GapSite,
    pub occurrences: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(deserialize = "G: Deserialize<'de>"))]
struct GapSiteGroup<G> {
    group: G,
    total: u64,
    items: Vec<GapSiteItem<G>>,
    #[serde(default)]
    runs: Vec<GapSiteItem<G>>,
}

/// Bounded event sample: retain each group's 32 smallest distinct sites.
/// Placed counts represent observed producer occurrences, not hypothetical sites.
/// Run conditions are idempotent and each distinct group and cause counts once.
/// Selection's omitted count includes unshown placed observations and distinct runs.
/// A producer instrumented inside a memoized product must capture on fill and
/// coalesce the sample by that product's key when the memo is replayed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GapSiteAccumulator<G> {
    groups: Vec<GapSiteGroup<G>>,
}

impl<'de, G: Deserialize<'de> + Ord> Deserialize<'de> for GapSiteAccumulator<G> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire<G> {
            groups: Vec<GapSiteGroup<G>>,
        }
        let wire = Wire::<G>::deserialize(deserializer)?;
        if wire
            .groups
            .windows(2)
            .any(|pair| pair[0].group >= pair[1].group)
        {
            return Err(serde::de::Error::custom(
                "gap groups are not strictly ordered",
            ));
        }
        for bucket in &wire.groups {
            if bucket.runs.iter().any(|item| {
                item.group != bucket.group
                    || item.occurrences != 1
                    || !matches!(item.site, GapSite::Run { .. })
            }) || bucket
                .runs
                .windows(2)
                .any(|pair| pair[0].site >= pair[1].site)
                || bucket.items.len() > GAP_SITE_ITEM_CAP
                || bucket.items.iter().any(|item| {
                    item.group != bucket.group
                        || item.occurrences == 0
                        || matches!(item.site, GapSite::Run { .. })
                })
                || bucket
                    .items
                    .windows(2)
                    .any(|pair| pair[0].site >= pair[1].site)
            {
                return Err(serde::de::Error::custom("invalid gap group items"));
            }
            let retained = bucket
                .items
                .iter()
                .try_fold(0u64, |total, item| total.checked_add(item.occurrences));
            if retained.is_none_or(|retained| retained > bucket.total)
                || (bucket.total == 0 && bucket.runs.is_empty())
            {
                return Err(serde::de::Error::custom("invalid gap occurrence count"));
            }
        }
        Ok(Self {
            groups: wire.groups,
        })
    }
}

impl<G> GapSiteAccumulator<G> {
    /// Whether no producer observations have been recorded.
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }
}

impl<G> Default for GapSiteAccumulator<G> {
    fn default() -> Self {
        Self { groups: Vec::new() }
    }
}

impl<G: Ord + Clone> GapSiteAccumulator<G> {
    /// Record an event; None means a placed event could not be retained.
    pub fn record(&mut self, group: G, site: Option<GapSite>) {
        self.add(group, site.filter(GapSite::is_valid), 1);
    }

    fn add(&mut self, group: G, site: Option<GapSite>, count: u64) {
        let index = self
            .groups
            .binary_search_by(|entry| entry.group.cmp(&group))
            .unwrap_or_else(|index| {
                self.groups.insert(
                    index,
                    GapSiteGroup {
                        group: group.clone(),
                        total: 0,
                        items: Vec::new(),
                        runs: Vec::new(),
                    },
                );
                index
            });
        let bucket = &mut self.groups[index];
        if let Some(site @ GapSite::Run { .. }) = site {
            match bucket.runs.binary_search_by(|item| item.site.cmp(&site)) {
                Ok(_) => {}
                Err(index) => bucket.runs.insert(
                    index,
                    GapSiteItem {
                        group,
                        site,
                        occurrences: 1,
                    },
                ),
            }
            // Run causes come from fixed producer messages and authored selector
            // paths, so the set is bounded by the policy already in memory.
            return;
        }
        bucket.total = bucket.total.saturating_add(count);
        let Some(site) = site else {
            return;
        };
        match bucket.items.binary_search_by(|item| item.site.cmp(&site)) {
            Ok(index) => {
                bucket.items[index].occurrences =
                    bucket.items[index].occurrences.saturating_add(count)
            }
            Err(index) if index < GAP_SITE_ITEM_CAP => {
                bucket.items.insert(
                    index,
                    GapSiteItem {
                        group,
                        site,
                        occurrences: count,
                    },
                );
                bucket.items.truncate(GAP_SITE_ITEM_CAP);
            }
            Err(_) => {}
        }
    }

    /// Merge disjoint logical inputs, preserving the exact retained multiplicities.
    pub fn merge(&mut self, other: Self) {
        for bucket in other.groups {
            let retained = bucket
                .items
                .iter()
                .fold(0u64, |n, item| n.saturating_add(item.occurrences));
            self.add(bucket.group, None, bucket.total.saturating_sub(retained));
            for item in bucket.items.into_iter().chain(bucket.runs) {
                self.add(item.group, Some(item.site), item.occurrences);
            }
        }
    }

    /// Translate groups before the final cut, discarding groups mapped to None.
    /// Each retained occurrence is delivered once; the per-group totals carry
    /// observations that did not fit the intermediate sample.
    pub fn map_groups<H: Ord + Clone>(
        self,
        mut map: impl FnMut(&G) -> Option<H>,
    ) -> GapSiteAccumulator<H> {
        let mut result = GapSiteAccumulator::default();
        for bucket in self.groups {
            let Some(group) = map(&bucket.group) else {
                continue;
            };
            let retained = bucket
                .items
                .iter()
                .fold(0u64, |n, item| n.saturating_add(item.occurrences));
            result.add(group.clone(), None, bucket.total.saturating_sub(retained));
            for item in bucket.items.into_iter().chain(bucket.runs) {
                result.add(group.clone(), Some(item.site), item.occurrences);
            }
        }
        result
    }

    /// Observed events for one group, including unretainable and omitted sites.
    pub fn group_observations(&self, group: &G) -> u64 {
        self.groups
            .binary_search_by(|bucket| bucket.group.cmp(group))
            .ok()
            .map_or(0, |index| {
                self.groups[index]
                    .total
                    .saturating_add(self.groups[index].runs.len() as u64)
            })
    }

    /// Total observed producer events, including events omitted from the sample.
    pub fn total_observations(&self) -> u64 {
        self.groups.iter().fold(0u64, |total, group| {
            total
                .saturating_add(group.total)
                .saturating_add(group.runs.len() as u64)
        })
    }

    /// Compare canonical retained items, then per-group totals for a stable tie.
    pub fn canonical_cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.groups
            .iter()
            .flat_map(|group| {
                group
                    .runs
                    .iter()
                    .chain(group.items.iter())
                    .map(|item| (&item.group, &item.site, item.occurrences))
            })
            .cmp(other.groups.iter().flat_map(|group| {
                group
                    .runs
                    .iter()
                    .chain(group.items.iter())
                    .map(|item| (&item.group, &item.site, item.occurrences))
            }))
            .then_with(|| {
                self.groups
                    .iter()
                    .map(|group| (&group.group, group.total))
                    .cmp(other.groups.iter().map(|group| (&group.group, group.total)))
            })
    }

    /// Choose one representative per group first, then the smallest remaining keys.
    /// The returned count covers omitted occurrences, including unretainable paths.
    pub fn select(&self, cap: usize) -> (Vec<GapSiteItem<G>>, u64) {
        let mut selected = Vec::new();
        for bucket in &self.groups {
            if selected.len() == cap {
                break;
            }
            if let Some(item) = bucket.runs.first().or_else(|| bucket.items.first()) {
                selected.push(item.clone());
            }
        }
        'fill: for bucket in &self.groups {
            for item in bucket.runs.iter().chain(bucket.items.iter()).skip(1) {
                if selected.len() == cap {
                    break 'fill;
                }
                selected.push(item.clone());
            }
        }
        selected.sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.site.cmp(&b.site)));
        let total = self.total_observations();
        let shown = selected
            .iter()
            .fold(0u64, |n, item| n.saturating_add(item.occurrences));
        (selected, total.saturating_sub(shown))
    }

    /// Retained allocation estimate, including item storage and site strings.
    /// Group keys are charged inline; callers with owned group keys must add their allocations.
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(self.retained_heap_bytes())
    }

    /// Heap allocations retained by the sample, excluding its inline value.
    pub fn retained_heap_bytes(&self) -> usize {
        self.groups
            .capacity()
            .saturating_mul(std::mem::size_of::<GapSiteGroup<G>>())
            .saturating_add(
                self.groups
                    .iter()
                    .map(|bucket| {
                        bucket
                            .runs
                            .capacity()
                            .saturating_mul(std::mem::size_of::<GapSiteItem<G>>())
                            .saturating_add(
                                bucket
                                    .runs
                                    .iter()
                                    .map(|item| item.site.retained_extra_bytes())
                                    .sum::<usize>(),
                            )
                            .saturating_add(
                                bucket
                                    .items
                                    .capacity()
                                    .saturating_mul(std::mem::size_of::<GapSiteItem<G>>())
                                    .saturating_add(
                                        bucket
                                            .items
                                            .iter()
                                            .map(|item| item.site.retained_extra_bytes())
                                            .sum::<usize>(),
                                    ),
                            )
                    })
                    .sum::<usize>(),
            )
    }
}

#[cfg(test)]
mod gap_site_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;

    fn item(index: usize) -> GapSite {
        GapSite::site(
            WorkspaceRelativePath::new(format!("src/{index:03}.rs")).unwrap(),
            None,
            "missing",
        )
        .unwrap()
    }

    #[test]
    fn retained_heap_bytes_excludes_inline_and_tracks_capacity() {
        let mut sample = GapSiteAccumulator::<u8>::default();
        assert_eq!(sample.retained_heap_bytes(), 0);
        assert_eq!(sample.retained_bytes(), std::mem::size_of_val(&sample));
        sample.groups.reserve(1);
        assert!(sample.retained_heap_bytes() > 0);
        sample.record(1, Some(item(0)));
        assert_eq!(
            sample.retained_bytes(),
            std::mem::size_of_val(&sample) + sample.retained_heap_bytes()
        );
    }

    #[test]
    fn gap_sites_are_partition_and_order_independent() {
        let events: Vec<_> = (0..120).map(|n| (n % 3, item(n % 53))).collect();
        let mut all = GapSiteAccumulator::default();
        for (group, site) in &events {
            all.record(*group, Some(site.clone()));
        }
        let mut partitions = [
            GapSiteAccumulator::default(),
            GapSiteAccumulator::default(),
            GapSiteAccumulator::default(),
            GapSiteAccumulator::default(),
        ];
        for (index, (group, site)) in events.iter().enumerate().rev() {
            partitions[index % 4].record(*group, Some(site.clone()));
        }
        let mut merged = GapSiteAccumulator::default();
        for partial in partitions.into_iter().rev() {
            merged.merge(partial);
        }
        assert_eq!(all.select(32), merged.select(32));
        assert_eq!(all.select(32).0.len(), 32);
        assert!(all.select(32).1 > 0);
    }

    #[test]
    fn run_conditions_are_idempotent_across_partitions_and_caps() {
        let mut all = GapSiteAccumulator::default();
        let mut parts = [GapSiteAccumulator::default(), GapSiteAccumulator::default()];
        for index in 0..80 {
            let run = GapSite::run(&format!("condition {}", index % 40));
            all.record(1, Some(run.clone()));
            parts[index % 2].record(1, Some(run));
            all.record(1, Some(item(index % 5)));
            parts[index % 2].record(1, Some(item(index % 5)));
        }
        let mut merged = GapSiteAccumulator::default();
        for part in parts {
            merged.merge(part);
        }
        assert_eq!(all, merged);
        assert_eq!(all.total_observations(), 120);
        let (shown, omitted) = all.select(32);
        assert_eq!(shown.len(), 32);
        assert!(shown.iter().all(|item| item.occurrences == 1));
        assert_eq!(omitted, 88);
        let decoded: GapSiteAccumulator<u8> =
            serde_json::from_str(&serde_json::to_string(&all).unwrap()).unwrap();
        assert_eq!(decoded, all);
        assert_eq!(decoded.map_groups(|_| Some(0)).total_observations(), 120);
    }

    #[test]
    fn gap_site_group_translation_preserves_counts_and_round_trips() {
        let mut sample = GapSiteAccumulator::default();
        for index in 0..80 {
            sample.record(index % 2, Some(item(index % 40)));
        }
        let encoded = serde_json::to_string(&sample).unwrap();
        let decoded: GapSiteAccumulator<usize> = serde_json::from_str(&encoded).unwrap();
        assert_eq!(sample, decoded);
        let translated = decoded.map_groups(|_| Some(0));
        let (selected, omitted) = translated.select(32);
        assert_eq!(selected.len(), 32);
        assert_eq!(
            selected.iter().map(|item| item.occurrences).sum::<u64>() + omitted,
            80
        );
        assert!(
            serde_json::from_str::<GapSiteLocation>(
                r#"{"start_line":0,"end_line":1,"callable":null}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<GapSite>(r#"{"Run":{"cause":"bad\nline"}}"#).is_err());
    }

    #[test]
    fn gap_sites_bound_and_escape_values() {
        let sanitized = sanitize_gap_site_cause(&format!("a\n\t\0{}", "é".repeat(200)));
        assert!(sanitized.starts_with("a\\n\\t\\u{0}"));
        assert!(sanitized.len() <= GAP_SITE_CAUSE_MAX_BYTES);
        assert!(!sanitized.chars().any(char::is_control));
        assert_eq!(
            sanitize_gap_site_cause("a\u{2028}b\u{2029}c"),
            "a\\u{2028}b\\u{2029}c"
        );
        assert!(
            GapSiteLocation::new(Some("x".repeat(1025)), Some((1, 2)))
                .unwrap()
                .callable
                .is_none()
        );
        for name in ["", "lambda\nvalue", "lambda\tvalue"] {
            let location = GapSiteLocation::new(Some(name.to_owned()), Some((1, 2))).unwrap();
            assert!(location.callable.is_none());
            assert!(GapSiteLocation::new(Some(name.to_owned()), None).is_none());
        }
        let site = GapSite::site(
            WorkspaceRelativePath::new("src/example.py").unwrap(),
            Some(GapSiteLocation {
                callable: Some("lambda\nvalue".into()),
                start_line: Some(2),
                end_line: Some(3),
            }),
            "gap",
        )
        .unwrap();
        assert!(matches!(
            site,
            GapSite::Site {
                location: Some(GapSiteLocation {
                    callable: None,
                    start_line: Some(2),
                    end_line: Some(3)
                }),
                ..
            }
        ));
        assert!(GapSiteLocation::new(None, Some((0, 2))).is_none());
        let long = WorkspaceRelativePath::new(format!("src/{}", "x".repeat(1025))).unwrap();
        let mut sample = GapSiteAccumulator::default();
        sample.record(1, GapSite::site(long, None, "gap"));
        assert_eq!(sample.group_observations(&1), 1);
        assert_eq!(sample.group_observations(&2), 0);
        assert_eq!(sample.select(32), (Vec::new(), 1));
    }
}
