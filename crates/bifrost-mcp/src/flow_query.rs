//! `flow_query`: flow and reachability questions between selected program
//! points (#13213).
//!
//! One implementation serves the MCP host and the CLI (`--tool flow_query`).
//! A question names points by file and position. Each point is selected with
//! [`select_program_point`], which refuses anything that is not exactly one
//! program point. The answer passes the engine's own typed outcome through:
//!
//! - value flow runs the label-free composition search (`search_value_flow`)
//!   with sources and sinks bound at the selected points;
//! - a control path runs `shortest_path` inside one procedure;
//! - a call path runs RQL `call_reachability` and is labelled callable-level.
//!
//! Complete or incomplete is the engine's. `not_reached` is reported only from
//! a complete search, and an incomplete answer always carries at least one
//! engine reason. Witnesses are the engine's own evidence, rendered one
//! [`SiteContextView`] per step. A path is never reconstructed here.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, shortest_path,
};
use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::common::{
    Interruption, WorkStager,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    ArgumentDomain, AsyncResumeKind, CallArgumentExpansion, EvidenceCompleteness, IcfgProvider,
    ObservationPhase, ProcedureHandle, ProcedureId, ProcedureInterpretation, ProcedurePortHandle,
    ProcedureSemantics, ProgramPointHandle, ProgramPointId, ProofStatus, SemanticArtifact,
    SemanticArtifactKey, SemanticBudget, SemanticCallArgument, SemanticCallSite, SemanticEffect,
    SemanticEvent, SemanticExecutionBudget, SemanticGapSubject, SemanticLocator, SemanticOutcome,
    SemanticRequest, SemanticValueKind, SourceMapping, SourceMappingKind, ValueAtPoint,
    ValueFlowKind, ValueId, WorkspaceIcfgProvider, WorkspaceSemanticOracle,
};
use brokk_bifrost_core::admitted_text::AdmittedText;
use brokk_bifrost_core::analyzer::model::{ProjectFile, Range};
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::text_utils::{compute_line_starts, line_column_for_offset};
use brokk_bifrost_flow_api::dataflow::witness::WitnessTruncationCause;
use brokk_bifrost_flow_lib::composition::UnitCompositionProvider;
use brokk_bifrost_flow_lib::taint::compose::{
    BudgetLane, ComposeError, CompositionBudget, Hop, HopQuality, IncompleteCause, Incompleteness,
    OperationalCause, SearchDemand, SearchStats, SourceSinkPair, search_value_flow_with_demand,
};
use brokk_bifrost_flow_lib::value_flow::{
    DurableCallSiteKey, DurableProcedureKey, ValueFlowCache, ValueFlowCarrier, ValueFlowEventKey,
    ValueFlowEventKind, ValueFlowObservationPhase, ValueFlowPlan, ValueFlowSinkSpec,
    ValueFlowSourceSpec, WorkspaceValueFlowProvider,
};
use brokk_bifrost_rql_api::CodeQueryExecutionLimits;
use brokk_bifrost_tools::program_point_selection::{
    PointCandidates, PointSelectionRefusal, PointSelectionRefusalWithHints, SelectedProgramPoint,
    SourcePosition, select_enclosing_procedure_entry, select_program_point_with_hints,
};
use brokk_bifrost_tools::site_context::{
    NotAnalyzedCause, SiteAdmission, SiteAdmissionRefusal, SiteContext, SiteContextView,
    SiteLocation, SiteRole, SiteValue, UnknownValueCause, view,
};
use serde::{Deserialize, Serialize};

use crate::call_path_query;
use crate::flow::FlowWorkspaceState;

/// The issue that owns point-sensitive interprocedural control reachability.
const CONTROL_ACROSS_PROCEDURES_ISSUE: &str = "#13528";

/// A question about two sets of selected points.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowQueryParams {
    pub question: FlowQuestion,
    /// The origin points. One for every question except candidate sources.
    pub from: Vec<PointParams>,
    /// The destination points. One for every question except candidate sinks.
    pub to: Vec<PointParams>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowQuestion {
    /// Does the value at a point reach another point?
    ValueFlow,
    /// Is there a control path between two points of one procedure?
    ControlPath,
    /// Can the callable of one point reach a call site through static calls?
    CallPath,
}

/// One point: a file, a position and an optional role.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointParams {
    /// Workspace-relative path.
    pub path: String,
    /// 1-based line, with `column`.
    pub line: Option<usize>,
    /// 1-based column counting characters, with `line`.
    pub column: Option<usize>,
    /// Byte offset into the file. Use this or `line` with `column`.
    pub byte_offset: Option<usize>,
    /// Defaults to `value`.
    pub role: Option<PointRole>,
    /// The zero-based argument position of `role: argument`.
    pub argument_index: Option<usize>,
    /// Zero-based normal result position for multi-result calls.
    pub result_index: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointRole {
    Value,
    Call,
    Binding,
    Argument,
    Receiver,
    Return,
}

/// A request error the caller must correct. It is not an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowQueryInvalid(pub String);

/// A failure of `run_flow_query` that is not an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowQueryError {
    /// The request must be corrected.
    Invalid(String),
    /// A provider or store failed; an internal tool error, never invalid_params.
    Internal(String),
    /// Required site presentation could not be admitted by the existing owner.
    PresentationRefused(SiteAdmissionRefusal),
    /// The workspace is still preparing the persisted semantic IR the flow
    /// question reads. Nothing was answered; a retry can succeed.
    SemanticIrStillPreparing {
        completed: usize,
        total: usize,
    },
    /// This view cannot write semantic IR (a read-only or hosted resident
    /// view) and its analyzed files lack it, so the question fails closed.
    SemanticIrNotPrepared {
        missing_count: usize,
    },
    ResolutionStillPreparing {
        completed: usize,
        total: usize,
    },
    ResolutionNotPrepared {
        cause: brokk_bifrost_analysis::analyzer::ResolutionNotPreparedCause,
        missing_count: usize,
    },
    ResolutionCancelled,
    SemanticIrCancelled,
}

impl From<SiteAdmissionRefusal> for FlowQueryError {
    fn from(refusal: SiteAdmissionRefusal) -> Self {
        Self::PresentationRefused(refusal)
    }
}

impl From<FlowQueryInvalid> for FlowQueryError {
    fn from(invalid: FlowQueryInvalid) -> Self {
        Self::Invalid(invalid.0)
    }
}

impl FlowQueryParams {
    fn points(&self) -> impl Iterator<Item = &PointParams> {
        self.from.iter().chain(&self.to)
    }
}

impl PointParams {
    fn position(&self) -> Result<SourcePosition, FlowQueryInvalid> {
        match (self.line, self.column, self.byte_offset) {
            (Some(line), Some(column), None) => Ok(SourcePosition::LineColumn { line, column }),
            (None, None, Some(offset)) => Ok(SourcePosition::ByteOffset(offset)),
            _ => Err(FlowQueryInvalid(format!(
                "point `{}` needs either line with column or byte_offset",
                self.path
            ))),
        }
    }

    fn validate_for_question(&self, question: FlowQuestion) -> Result<(), FlowQueryInvalid> {
        if self.result_index.is_some() {
            if !matches!(
                self.role.unwrap_or(PointRole::Value),
                PointRole::Value | PointRole::Call
            ) {
                return Err(FlowQueryInvalid(
                    "result_index applies only to role value or call".into(),
                ));
            }
            if question != FlowQuestion::ValueFlow {
                return Err(FlowQueryInvalid(
                    "result_index applies only to question value_flow".into(),
                ));
            }
        }
        if self.result_index.is_some() {
            self.site_role()?;
        }
        Ok(())
    }

    fn site_role(&self) -> Result<SiteRole, FlowQueryInvalid> {
        Ok(
            match (self.role.unwrap_or(PointRole::Value), self.argument_index) {
                (PointRole::Argument, Some(index)) => SiteRole::Argument { index, name: None },
                (PointRole::Argument, None) => {
                    return Err(FlowQueryInvalid(
                        "role argument needs argument_index".to_owned(),
                    ));
                }
                (_, Some(_)) => {
                    return Err(FlowQueryInvalid(
                        "argument_index applies only to role argument".to_owned(),
                    ));
                }
                (PointRole::Value, None) => SiteRole::Value,
                (PointRole::Call, None) => SiteRole::Call,
                (PointRole::Binding, None) => SiteRole::Binding,
                (PointRole::Receiver, None) => SiteRole::Receiver,
                (PointRole::Return, None) => SiteRole::Return,
            },
        )
    }
}

/// The answer, identical on both hosts.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowQueryResult {
    /// The engine answered each pair of points.
    Answered {
        question: FlowQuestion,
        engine: FlowEngine,
        granularity: FlowGranularity,
        /// One entry per (from, to) pair, from-major.
        results: Vec<PairAnswer>,
    },
    /// The question or a point is outside what V1 answers. Never an empty
    /// answer.
    Unsupported {
        question: FlowQuestion,
        reason: Unsupported,
    },
}

/// Which engine entry point answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowEngine {
    /// `search_value_flow`.
    CompositionSearch,
    /// `shortest_path` over one procedure's control-flow graph.
    CfgShortestPath,
    /// RQL `call_reachability`.
    CallReachability,
}

/// What an answer says about order and position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowGranularity {
    /// The answer is about the selected points.
    Point,
    /// The answer is about the point's whole callable. It says nothing about
    /// order from the selected position (#13528).
    Callable,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairAnswer {
    pub from: SiteContextView,
    pub to: SiteContextView,
    pub answer: Answer,
    /// Present for `reached`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<Witness>,
    pub completeness: Completeness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Reached,
    /// Only from a complete search.
    NotReached,
    Incomplete,
}

/// One or more items. An empty list cannot be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmpty<T> {
    first: T,
    rest: Vec<T>,
}

impl<T> NonEmpty<T> {
    pub fn one(first: T) -> Self {
        Self {
            first,
            rest: Vec::new(),
        }
    }

    /// `None` for an empty list.
    pub fn from_vec(mut items: Vec<T>) -> Option<Self> {
        if items.is_empty() {
            return None;
        }
        let first = items.remove(0);
        Some(Self { first, rest: items })
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

impl<T: Serialize> Serialize for NonEmpty<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

/// Complete, or incomplete with typed reasons for the answer.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Incomplete { reasons: NonEmpty<EngineReason> },
}

impl Completeness {
    fn from_reasons(reasons: Vec<EngineReason>) -> Self {
        NonEmpty::from_vec(reasons).map_or(Self::Complete, |reasons| Self::Incomplete { reasons })
    }

    fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// One typed reason. Where the engine carries reason text, it is preserved.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EngineReason {
    /// A composition-search `Incompleteness`.
    Composition {
        /// The variant name, snake case.
        incompleteness: &'static str,
        /// The engine's `IncompleteCause`.
        cause: CauseView,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        procedure: Option<ProcedureIdentity>,
    },
    /// The selected witness is not both proven and complete.
    WitnessHop {
        /// Zero-based witness step, when an individual uncertain hop is retained.
        #[serde(skip_serializing_if = "Option::is_none")]
        hop: Option<usize>,
        proven: bool,
        complete: bool,
    },
    /// The composition search failed to run.
    CompositionError { error: String },
    /// A selected point's value observation was not complete.
    EndpointObservation {
        /// `from[0]`, `to[1]` and so on.
        point: String,
        cause: NotAnalyzedCauseView,
    },
    /// `CfgAlgorithmError`.
    Cfg {
        error: CfgErrorKind,
        node_visits: Option<usize>,
        edge_visits: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        limit: Option<CfgLimit>,
    },
    /// An RQL diagnostic of the call-reachability query, as it states it.
    CallReachabilityDiagnostic {
        code: String,
        incompleteness: serde_json::Value,
        message: String,
    },
    /// A call-path coverage gap, as `CallPathCoverage::Incomplete` lists it.
    CallPathGap { gap: String },
    /// The call-reachability evidence was truncated (`CallPathEvidence::truncated`).
    CallPathTruncated,
    /// The call-reachability query's own completion was not complete.
    CallReachabilityCompletion {
        /// `proven_subset`, `incomplete` or `cancelled`.
        completion: &'static str,
        /// The diagnostic codes the completion holds, as the engine labels them.
        codes: Vec<String>,
    },
    /// The query ran out of its host-wide request budget.
    DeadlineExceeded,
}

/// The engine's `IncompleteCause`, in the tool's snake-case tagged form.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CauseView {
    Content,
    Operational { operational: OperationalView },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperationalView {
    /// A composition budget lane ran out.
    Budget {
        lane: &'static str,
    },
    Cancelled,
    Provider,
}

fn cause_view(cause: IncompleteCause) -> CauseView {
    match cause {
        IncompleteCause::Content => CauseView::Content,
        IncompleteCause::Operational(operational) => CauseView::Operational {
            operational: match operational {
                OperationalCause::Budget(lane) => OperationalView::Budget {
                    lane: match lane {
                        BudgetLane::Procedures => "procedures",
                        BudgetLane::Hops => "hops",
                        BudgetLane::CallersPerProcedure => "callers_per_procedure",
                        BudgetLane::Semantic => "semantic",
                    },
                },
                OperationalCause::Cancelled => OperationalView::Cancelled,
                OperationalCause::Provider => OperationalView::Provider,
            },
        },
    }
}

pub type NotAnalyzedCauseView = brokk_bifrost_tools::site_context::NotAnalyzedCauseView;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CfgErrorKind {
    InvalidNode,
    Cancelled,
    ExceededBudget,
}

#[derive(Debug, Clone, Serialize)]
pub struct CfgLimit {
    pub kind: &'static str,
    pub limit: usize,
    pub attempted: usize,
}

/// A procedure, as the engine keys it: its file and procedure number.
#[derive(Debug, Clone, Serialize)]
pub struct ProcedureIdentity {
    pub path: String,
    pub procedure: usize,
}

/// Why V1 does not answer a question.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Unsupported {
    /// The number of points does not fit the question.
    PointCount {
        question: FlowQuestion,
        from: usize,
        to: usize,
    },
    /// A point did not select exactly one program point.
    PointRefused {
        /// `from` or `to`, with the zero-based index.
        point: String,
        refusal: RefusalView,
    },
    /// A control path between points of different procedures. Interprocedural
    /// control reachability is #13528.
    ControlPathAcrossProcedures { issue: &'static str },
    /// The point's language is not served by the composition search.
    CompositionLanguage { point: String },
    /// The point's file has no complete semantic IR rows to compose.
    CompositionNoRows { point: String },
    /// The endpoints cannot be composed; the engine's exclusion, as it names it.
    CompositionExclusion { exclusion: String },
    /// The selected point has no observable value.
    NoObservableValue { point: String },
    /// One syntax point denotes several distinct observable operands.
    AmbiguousOperands { point: String, candidates: usize },
    /// The value-flow plan refused the endpoints; the engine's message.
    PlanRefused { error: String },
    /// The call path question needs one callable owner for the origin and an
    /// exact call site for the destination, and the points did not give them.
    CallPathEndpoints { detail: &'static str },
}

#[derive(Debug, Clone, Serialize)]
pub struct CandidateHints {
    pub candidates: Vec<CandidateView>,
    pub candidates_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CandidateView {
    pub line: usize,
    pub column: usize,
    pub role: &'static str,
    pub kind: AdmittedText,
    pub text: AdmittedText,
}

fn admit_candidate_hints(
    hints: Result<Option<PointCandidates>, PointSelectionRefusal>,
    label: &'static str,
    admission: &SiteAdmission<'_>,
) -> Result<Option<CandidateHints>, SiteAdmissionRefusal> {
    let Ok(Some(hints)) = hints else {
        return Ok(None);
    };
    let admitted = (|| -> Result<CandidateHints, SiteAdmissionRefusal> {
        let mut candidates = Vec::with_capacity(hints.candidates.len());
        for candidate in hints.candidates {
            candidates.push(CandidateView {
                line: candidate.line,
                column: candidate.column,
                role: label,
                kind: admission.formatted(format_args!("{:?}", candidate.kind))?,
                text: admission.copy(&candidate.text)?,
            });
        }
        Ok(CandidateHints {
            candidates,
            candidates_truncated: hints.truncated,
        })
    })();
    match admitted {
        Ok(hints) => Ok(Some(hints)),
        Err(SiteAdmissionRefusal::RetainedBytes) => Ok(None),
        Err(error) => Err(error),
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RefusalView {
    NoNodeAtPosition {
        #[serde(flatten, skip_serializing_if = "Option::is_none")]
        hints: Option<CandidateHints>,
    },
    Ambiguous {
        candidates: usize,
    },
    UnsupportedNode {
        node_kind: AdmittedText,
        #[serde(flatten, skip_serializing_if = "Option::is_none")]
        hints: Option<CandidateHints>,
    },
    FileNotAnalyzed,
    ProcedureUnavailable {
        cause: NotAnalyzedCauseView,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Witness {
    Steps { steps: Vec<WitnessStep> },
    WitnessUnavailable { cause: WitnessUnavailableCause },
}

/// The engine's `WitnessTruncationCause`, by its stable label.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct WitnessUnavailableCause(&'static str);

impl From<WitnessTruncationCause> for WitnessUnavailableCause {
    fn from(cause: WitnessTruncationCause) -> Self {
        Self(cause.stable_label())
    }
}

/// One step of the engine's evidence: a site plus the engine's hop data.
#[derive(Debug, Clone, Serialize)]
pub struct WitnessStep {
    pub site: SiteContextView,
    /// The hop, edge or call kind, as the engine names it.
    pub step: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<StepProof>,
    /// The summary a model hop used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<SummaryIdentityView>,
    /// For a control path: the kind of the edge that enters this point.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge_in: Option<&'static str>,
    /// For a call path: the engine's static call edge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_call: Option<StaticCallStep>,
}

/// A `StaticCallPath` edge, as the engine states it.
#[derive(Debug, Clone, Serialize)]
pub struct StaticCallStep {
    pub caller: String,
    pub static_target: String,
    /// The engine's `StaticCallProof`.
    pub proof: String,
    /// The closure the call is written in, when it sits in a closure nested in
    /// `caller`. The step is then a may-reach: the engine does not establish
    /// that the closure is invoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_closure: Option<ClosureRange>,
}

/// Where a closure is, in the file of the step's call site. Coordinates only:
/// a closure body can be large, and its text adds nothing to the step.
#[derive(Debug, Clone, Serialize)]
pub struct ClosureRange {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct StepProof {
    pub proven: bool,
    pub complete: bool,
}

impl From<HopQuality> for StepProof {
    fn from(quality: HopQuality) -> Self {
        Self {
            proven: quality.proven,
            complete: quality.complete,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SummaryIdentityView {
    pub path: String,
    pub declaration: Vec<String>,
}

/// A selected point with its caller-facing index.
pub(crate) struct Selected {
    result_index: Option<usize>,
    label: String,
    selected: SelectedProgramPoint,
}

fn refusal_view(
    refusal: PointSelectionRefusal,
    hints: Result<Option<PointCandidates>, PointSelectionRefusal>,
    hint_label: &'static str,
    admission: &SiteAdmission<'_>,
) -> Result<RefusalView, SiteAdmissionRefusal> {
    if matches!(
        hints,
        Err(PointSelectionRefusal::ProcedureUnavailable(
            NotAnalyzedCause::Cancelled
        ))
    ) {
        return Ok(RefusalView::ProcedureUnavailable {
            cause: brokk_bifrost_tools::site_context::not_analyzed_view(
                &NotAnalyzedCause::Cancelled,
                admission,
            )?,
        });
    }
    Ok(match refusal {
        PointSelectionRefusal::NoNodeAtPosition => RefusalView::NoNodeAtPosition {
            hints: admit_candidate_hints(hints, hint_label, admission)?,
        },
        PointSelectionRefusal::Ambiguous(candidates) => RefusalView::Ambiguous {
            candidates: candidates.len(),
        },
        PointSelectionRefusal::UnsupportedNode(kind) => {
            let node_kind = admission.formatted(format_args!("{kind:?}"))?;
            let hints = admit_candidate_hints(hints, hint_label, admission)?;
            RefusalView::UnsupportedNode { node_kind, hints }
        }
        PointSelectionRefusal::FileNotAnalyzed => RefusalView::FileNotAnalyzed,
        PointSelectionRefusal::ProcedureUnavailable(cause) => RefusalView::ProcedureUnavailable {
            cause: brokk_bifrost_tools::site_context::not_analyzed_view(&cause, admission)?,
        },
    })
}

#[derive(Default)]
struct GoBuiltinHintState {
    budget: SemanticBudget,
    proven_by_procedure: HashMap<ProcedureId, bool>,
    artifact: Option<SemanticArtifactKey>,
    cancelled: bool,
    budget_exceeded: bool,
}

fn go_builtin_hint_is_cancelled(
    state: &RefCell<GoBuiltinHintState>,
    cancellation: &CancellationToken,
) -> bool {
    cancellation.is_cancelled() || state.borrow().cancelled
}

fn cancelled_hint_refusal(point: String) -> Unsupported {
    Unsupported::PointRefused {
        point,
        refusal: RefusalView::ProcedureUnavailable {
            cause: brokk_bifrost_tools::site_context::NotAnalyzedCauseView::Cancelled,
        },
    }
}

fn apply_go_builtin_hint_budget_stop(failure: &mut PointSelectionRefusalWithHints) {
    if let Ok(Some(hints)) = &mut failure.hints {
        if hints.candidates.is_empty() {
            failure.hints = Ok(None);
        } else {
            hints.truncated = true;
        }
    }
}

fn go_builtin_hint_authority<'a>(
    workspace: &'a WorkspaceAnalyzer,
    oracle: &OnceCell<WorkspaceSemanticOracle<'a>>,
    state: &RefCell<GoBuiltinHintState>,
    procedure: &ProcedureHandle,
    cancellation: &CancellationToken,
) -> bool {
    if cancellation.is_cancelled() {
        state.borrow_mut().cancelled = true;
        return false;
    }
    {
        let state = state.borrow();
        if state.cancelled || state.budget_exceeded {
            return false;
        }
        if let Some(proven) = state.proven_by_procedure.get(&procedure.id()) {
            return *proven;
        }
    }
    let oracle = oracle.get_or_init(|| workspace.semantic_oracle_provider());
    let mut state = state.borrow_mut();
    let artifact = procedure.artifact().key();
    debug_assert!(
        state
            .artifact
            .as_ref()
            .is_none_or(|expected| expected == artifact)
    );
    if state.artifact.is_none() {
        state.artifact = Some(artifact.clone());
    }
    match go_builtin_assumptions_proven(oracle, procedure, &mut state.budget, cancellation) {
        Ok(proven) => {
            state.proven_by_procedure.insert(procedure.id(), proven);
            proven
        }
        Err(Interruption::Cancelled) => {
            state.cancelled = true;
            false
        }
        Err(Interruption::Budget(_)) => {
            state.budget_exceeded = true;
            false
        }
    }
}

fn select_all(
    workspace: &WorkspaceAnalyzer,
    side: &str,
    question: FlowQuestion,
    points: &[PointParams],
    cancellation: &CancellationToken,
) -> Result<Result<Vec<Selected>, Unsupported>, FlowQueryError> {
    let root = workspace.analyzer().project().root().to_path_buf();
    let mut selected = Vec::new();
    for (index, params) in points.iter().enumerate() {
        let rel = std::path::Path::new(&params.path);
        if rel.is_absolute()
            || rel
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(FlowQueryInvalid(format!(
                "point path `{}` must be workspace-relative",
                params.path
            ))
            .into());
        }
        let file = ProjectFile::new(root.clone(), rel);
        let label = format!("{side}[{index}]");
        // A file the workspace does not analyze has no facts to select from.
        if !workspace.analyzer().is_analyzed(&file) {
            return Ok(Err(Unsupported::PointRefused {
                point: label,
                refusal: RefusalView::FileNotAnalyzed,
            }));
        }
        let requested = params.site_role()?;
        if side == "from"
            && matches!(question, FlowQuestion::CallPath)
            && matches!(requested, SiteRole::Value)
        {
            match select_enclosing_procedure_entry(
                workspace,
                &file,
                params.position()?,
                cancellation,
            ) {
                Ok(point) => selected.push(Selected {
                    result_index: params.result_index,
                    label,
                    selected: point,
                }),
                Err(refusal) => {
                    let admission = SiteAdmission::new(Some(workspace.retention_budget()));
                    return Ok(Err(Unsupported::PointRefused {
                        point: label,
                        refusal: refusal_view(refusal, Ok(None), "value", &admission)?,
                    }));
                }
            }
            continue;
        }
        let hint_role = if params.result_index.is_some()
            || (side == "to" && matches!(question, FlowQuestion::CallPath))
        {
            SiteRole::Call
        } else {
            requested.clone()
        };
        let hint_oracle = OnceCell::new();
        let hint_state = RefCell::new(GoBuiltinHintState::default());
        let accept_hint = |point: &ProgramPointHandle| {
            if !matches!(question, FlowQuestion::ValueFlow) {
                return true;
            }
            match value_flow_operand_hint(&hint_role, params.result_index, point, cancellation) {
                OperandHintMatch::Reject => false,
                OperandHintMatch::Accept => true,
                OperandHintMatch::NeedsGoBuiltinAuthority => go_builtin_hint_authority(
                    workspace,
                    &hint_oracle,
                    &hint_state,
                    point.procedure(),
                    cancellation,
                ),
            }
        };
        match select_program_point_with_hints(
            workspace,
            &file,
            params.position()?,
            requested,
            &hint_role,
            accept_hint,
            cancellation,
        ) {
            Ok(point) => {
                if params.result_index.is_some() && point.node_kind != NormalizedKind::Call {
                    return Ok(Err(Unsupported::NoObservableValue { point: label }));
                }
                selected.push(Selected {
                    result_index: params.result_index,
                    label,
                    selected: point,
                });
            }
            Err(mut failure) => {
                if go_builtin_hint_is_cancelled(&hint_state, cancellation) {
                    return Ok(Err(cancelled_hint_refusal(label)));
                }
                if hint_state.borrow().budget_exceeded {
                    apply_go_builtin_hint_budget_stop(&mut failure);
                }
                let hint_label = match hint_role {
                    SiteRole::Value => "value",
                    SiteRole::Call => "call",
                    SiteRole::Binding => "binding",
                    SiteRole::Argument { .. } => "argument",
                    SiteRole::Receiver => "receiver",
                    SiteRole::Return => "return",
                    _ => unreachable!("point role"),
                };
                let admission = SiteAdmission::new(Some(workspace.retention_budget()));
                return Ok(Err(Unsupported::PointRefused {
                    point: label,
                    refusal: refusal_view(failure.refusal, failure.hints, hint_label, &admission)?,
                }));
            }
        }
    }
    Ok(Ok(selected))
}

/// Run one flow question against the workspace.
pub fn run_flow_query(
    workspace: &WorkspaceAnalyzer,
    flow_state: &FlowWorkspaceState,
    params: &FlowQueryParams,
    cancellation: &CancellationToken,
) -> Result<FlowQueryResult, FlowQueryError> {
    run_flow_query_with_build_cancellation(workspace, flow_state, params, None, cancellation)
}

/// [`run_flow_query`] with the host's build-phase cancellation token, so
/// semantic IR preparation survives the request deadline and commits durably.
pub fn run_flow_query_with_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &FlowWorkspaceState,
    params: &FlowQueryParams,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: &CancellationToken,
) -> Result<FlowQueryResult, FlowQueryError> {
    run_flow_query_inner(
        workspace,
        flow_state,
        params,
        semantic_ir_build_cancellation,
        cancellation,
        &mut None,
    )
}

/// Run the product flow-query path and return composition statistics for tests.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn run_flow_query_with_stats(
    workspace: &WorkspaceAnalyzer,
    flow_state: &FlowWorkspaceState,
    params: &FlowQueryParams,
    cancellation: &CancellationToken,
) -> Result<(FlowQueryResult, Option<SearchStats>), FlowQueryError> {
    let mut stats = None;
    let result = run_flow_query_inner(
        workspace,
        flow_state,
        params,
        None,
        cancellation,
        &mut stats,
    )?;
    Ok((result, stats))
}

fn run_flow_query_inner(
    workspace: &WorkspaceAnalyzer,
    flow_state: &FlowWorkspaceState,
    params: &FlowQueryParams,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: &CancellationToken,
    stats: &mut Option<SearchStats>,
) -> Result<FlowQueryResult, FlowQueryError> {
    if params.from.is_empty() || params.to.is_empty() {
        return Err(FlowQueryError::Invalid(
            "from and to each need at least one point".to_owned(),
        ));
    }
    debug_assert!(params.points().count() >= 2);
    let question = params.question;
    for point in params.points() {
        point.validate_for_question(question)?;
    }
    let (from_count, to_count) = (params.from.len(), params.to.len());
    // Value flow takes one origin and any number of destinations, or any
    // number of origins and one destination. The other questions take one pair.
    let fits = match question {
        FlowQuestion::ValueFlow => from_count == 1 || to_count == 1,
        FlowQuestion::ControlPath | FlowQuestion::CallPath => from_count == 1 && to_count == 1,
    };
    if !fits {
        return Ok(FlowQueryResult::Unsupported {
            question,
            reason: Unsupported::PointCount {
                question,
                from: from_count,
                to: to_count,
            },
        });
    }
    // Every flow question reads composed persisted semantic IR for the
    // workspace's analyzed languages, before the first point is selected.
    let languages = workspace
        .analyzer()
        .languages()
        .into_iter()
        .collect::<Vec<brokk_bifrost_analysis::analyzer::Language>>();
    if !languages.is_empty() {
        let build_cancellation = semantic_ir_build_cancellation.cloned().unwrap_or_default();
        match workspace.ensure_resolution_for_languages(
            &languages,
            &build_cancellation,
            cancellation,
        ) {
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)) => {}
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::StillPreparing {
                completed,
                total,
            }) => return Err(FlowQueryError::ResolutionStillPreparing { completed, total }),
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared {
                cause,
                missing_count,
            }) => {
                return Err(FlowQueryError::ResolutionNotPrepared {
                    cause,
                    missing_count,
                });
            }
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Cancelled) => {
                return Err(FlowQueryError::ResolutionCancelled);
            }
            Err(error) => {
                return Err(FlowQueryError::Internal(format!(
                    "failed to prepare resolution for flow_query: {error}"
                )));
            }
        }
        match workspace.ensure_semantic_ir_for_languages(
            &languages,
            &build_cancellation,
            cancellation,
        ) {
            Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)) => {}
            Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::StillPreparing {
                completed,
                total,
            }) => {
                return Err(FlowQueryError::SemanticIrStillPreparing { completed, total });
            }
            Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::NotPrepared {
                missing_count,
            }) => {
                return Err(FlowQueryError::SemanticIrNotPrepared { missing_count });
            }
            Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Cancelled) => {
                return Err(FlowQueryError::SemanticIrCancelled);
            }
            Err(error) => {
                return Err(FlowQueryError::Internal(format!(
                    "failed to prepare semantic IR for flow_query: {error}"
                )));
            }
        }
    }
    let from = match select_all(workspace, "from", question, &params.from, cancellation)? {
        Ok(points) => points,
        Err(reason) => return Ok(FlowQueryResult::Unsupported { question, reason }),
    };
    let to = match select_all(workspace, "to", question, &params.to, cancellation)? {
        Ok(points) => points,
        Err(reason) => return Ok(FlowQueryResult::Unsupported { question, reason }),
    };
    match question {
        FlowQuestion::ValueFlow => value_flow(workspace, &from, &to, cancellation, stats),
        FlowQuestion::ControlPath => control_path(workspace, &from[0], &to[0], cancellation),
        FlowQuestion::CallPath => {
            call_path_query::call_path(workspace, flow_state, &from[0], &to[0], cancellation)
        }
    }
}

// ---------------------------------------------------------------------------
// Sites

/// A witness site has no analyzed value of its own.
fn step_value() -> SiteValue {
    SiteValue::Unknown(UnknownValueCause::NotAnalyzed(NotAnalyzedCause::Unknown))
}

fn locator_site(
    workspace: &WorkspaceAnalyzer,
    locator: &SemanticLocator,
    role: SiteRole,
) -> SiteContext {
    let span = locator.anchor().span();
    span_site(
        workspace,
        locator.path().as_path(),
        span.start_byte() as usize..span.end_byte() as usize,
        role,
    )
}

/// The site of a byte span of a workspace file.
pub(crate) fn span_site(
    workspace: &WorkspaceAnalyzer,
    rel_path: &std::path::Path,
    byte_range: std::ops::Range<usize>,
    role: SiteRole,
) -> SiteContext {
    let file = ProjectFile::new(
        workspace.analyzer().project().root().to_path_buf(),
        rel_path,
    );
    let source = workspace
        .analyzer()
        .indexed_source(&file)
        .expect("a site names a workspace file with indexed source");
    let starts = compute_line_starts(&source);
    let (start_line, start_column) = line_column_for_offset(&source, &starts, byte_range.start);
    let (end_line, end_column) = line_column_for_offset(&source, &starts, byte_range.end);
    SiteContext {
        site: SiteLocation::Source {
            path: file,
            text: source[byte_range.clone()].to_owned(),
            byte_range,
            start_line,
            start_column,
            end_line,
            end_column,
        },
        role,
        value: step_value(),
    }
}

/// Resolves the sites of durable keys through the procedures that own them.
struct StepSites<'a> {
    workspace: &'a WorkspaceAnalyzer,
    cancellation: &'a CancellationToken,
    artifacts: HashMap<SemanticArtifactKey, Arc<SemanticArtifact>>,
    procedures: HashMap<DurableProcedureKey, ProcedureHandle>,
}

fn unavailable_step(detail: impl std::fmt::Display) -> FlowQueryError {
    FlowQueryError::Internal(format!("a witness step is unavailable: {detail}"))
}

impl<'a> StepSites<'a> {
    fn new(workspace: &'a WorkspaceAnalyzer, cancellation: &'a CancellationToken) -> Self {
        Self {
            workspace,
            cancellation,
            artifacts: HashMap::new(),
            procedures: HashMap::new(),
        }
    }

    fn artifact(
        &mut self,
        key: &SemanticArtifactKey,
    ) -> Result<Arc<SemanticArtifact>, FlowQueryError> {
        if let Some(artifact) = self.artifacts.get(key) {
            return Ok(artifact.clone());
        }
        let file = ProjectFile::new(
            self.workspace.analyzer().project().root().to_path_buf(),
            key.path().as_path(),
        );
        let mut budget = SemanticBudget::default();
        let outcome = self
            .workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, self.cancellation),
            )
            .map_err(unavailable_step)?;
        let SemanticOutcome::Complete { value, .. } = outcome else {
            return Err(unavailable_step("its artifact did not materialize"));
        };
        if value.key() != key {
            return Err(unavailable_step("its artifact changed"));
        }
        self.artifacts.insert(key.clone(), value.clone());
        Ok(value)
    }

    /// The body the search read under `key`. A dense ID belongs to one
    /// interpretation, so only that body resolves the IDs of its keys.
    fn procedure(&mut self, key: &DurableProcedureKey) -> Result<ProcedureHandle, FlowQueryError> {
        if let Some(procedure) = self.procedures.get(key) {
            return Ok(procedure.clone());
        }
        let mut procedure = self
            .artifact(&key.0)?
            .procedure_handle(key.1)
            .ok_or_else(|| unavailable_step("its artifact lacks the procedure"))?;
        if key.2 != ProcedureInterpretation::Base {
            let mut budget = SemanticBudget::default();
            let outcome = self
                .workspace
                .executable_procedure_handle(
                    &procedure,
                    &mut SemanticRequest::new(&mut budget, self.cancellation),
                )
                .map_err(unavailable_step)?;
            let SemanticOutcome::Complete { value, .. } = outcome else {
                return Err(unavailable_step("its body was not selected"));
            };
            procedure = value.handle;
        }
        procedure
            .validate_durable_locator(key)
            .map_err(unavailable_step)?;
        self.procedures.insert(key.clone(), procedure.clone());
        Ok(procedure)
    }

    fn procedure_site(&mut self, key: &DurableProcedureKey) -> Result<SiteContext, FlowQueryError> {
        let procedure = self.procedure(key)?;
        Ok(locator_site(
            self.workspace,
            procedure.semantics().locator(),
            SiteRole::Value,
        ))
    }

    fn call_site(&mut self, key: &DurableCallSiteKey) -> Result<SiteContext, FlowQueryError> {
        let handle = self
            .procedure(&key.0)?
            .call_site_handle(key.1)
            .ok_or_else(|| unavailable_step("its procedure lacks the call"))?;
        let locator = handle
            .locator()
            .ok_or_else(|| unavailable_step("its call has no source mapping"))?;
        Ok(locator_site(self.workspace, locator, SiteRole::Call))
    }
}

// ---------------------------------------------------------------------------
// Value flow

struct BoundObservation {
    observation_point: ProgramPointHandle,
    phase: ValueFlowObservationPhase,
    carrier: ValueFlowCarrier,
}

struct BoundEndpoints {
    /// One entry per observation: the candidate it belongs to.
    candidate_of: Vec<usize>,
    carriers: Vec<BoundObservation>,
}

fn value_flow_phase(phase: ObservationPhase) -> ValueFlowObservationPhase {
    match phase {
        ObservationPhase::BeforeEffects => ValueFlowObservationPhase::BeforeEffects,
        ObservationPhase::AfterEffects => ValueFlowObservationPhase::AfterEffects,
    }
}

fn not_analyzed(outcome: &SemanticOutcome<Box<[ValueAtPoint]>>) -> Option<NotAnalyzedCause> {
    match outcome {
        SemanticOutcome::Complete { .. } => None,
        SemanticOutcome::Unsupported { capability, .. } => {
            Some(NotAnalyzedCause::Unsupported(*capability))
        }
        SemanticOutcome::ExceededBudget { exceeded, .. } => {
            Some(NotAnalyzedCause::ExceededBudget(*exceeded))
        }
        SemanticOutcome::Cancelled { .. } => Some(NotAnalyzedCause::Cancelled),
        SemanticOutcome::Ambiguous { .. }
        | SemanticOutcome::Unknown { .. }
        | SemanticOutcome::Unproven { .. } => Some(NotAnalyzedCause::Unknown),
    }
}

// Resolve the value produced by a normal await completion without changing the
// execution point selected for control-flow questions.
fn await_value_resume<'a>(
    label: &str,
    suspend: ProgramPointId,
    events: &[SemanticEvent],
    expected: &[ValueId],
    resume_events: impl FnOnce(ProgramPointId) -> Option<&'a [SemanticEvent]>,
) -> Result<ProgramPointId, ObservationStop> {
    let suspends = events
        .iter()
        .filter_map(|event| match event.effect {
            SemanticEffect::AsyncSuspend { normal_resume, .. } => Some(normal_resume),
            _ => None,
        })
        .collect::<Vec<_>>();
    let continuation = match suspends.as_slice() {
        [] => return Err(ObservationStop::NoValue(label.to_owned())),
        [continuation] => continuation,
        _ => return Err(ObservationStop::Ambiguous(label.to_owned(), suspends.len())),
    };
    let incomplete = || ObservationStop::Incomplete(label.to_owned(), NotAnalyzedCause::Unknown);
    let resume = continuation.target().ok_or_else(incomplete)?;
    let events = resume_events(resume).ok_or_else(incomplete)?;
    let results = events
        .iter()
        .filter_map(|event| match event.effect {
            SemanticEffect::AsyncResume {
                kind: AsyncResumeKind::Normal,
                suspend: source,
                result,
            } if source == suspend => Some(result),
            _ => None,
        })
        .collect::<Vec<_>>();
    let result = match results.as_slice() {
        [] => return Err(incomplete()),
        [Some(result)] => *result,
        [None] => return Err(ObservationStop::NoValue(label.to_owned())),
        _ => return Err(ObservationStop::Ambiguous(label.to_owned(), results.len())),
    };
    match expected {
        [] => Err(ObservationStop::NoValue(label.to_owned())),
        [value] if *value == result => Ok(resume),
        [_] => Err(incomplete()),
        _ => Err(ObservationStop::Ambiguous(label.to_owned(), expected.len())),
    }
}

enum PointInvocations<'a> {
    None,
    One(&'a SemanticCallSite),
    Multiple(usize),
}

fn point_invocations<'a>(
    semantics: &'a ProcedureSemantics,
    point_id: ProgramPointId,
    cancellation: &CancellationToken,
) -> Option<PointInvocations<'a>> {
    if cancellation.is_cancelled() {
        return None;
    }
    let point = semantics.point(point_id).expect("a selected point exists");
    let mut first = None;
    let mut count = 0usize;
    for (index, event) in point.events.iter().enumerate() {
        if index.is_multiple_of(256) && cancellation.is_cancelled() {
            return None;
        }
        if let SemanticEffect::Invoke { call_site } = event.effect {
            if first.is_none() {
                first = Some(
                    semantics
                        .call_site(call_site)
                        .expect("validated call site exists"),
                );
            }
            count += 1;
        }
    }
    Some(match (count, first) {
        (0, _) => PointInvocations::None,
        (1, Some(call)) => PointInvocations::One(call),
        _ => PointInvocations::Multiple(count),
    })
}

fn inline_call_result_values(
    semantics: &ProcedureSemantics,
    point_id: ProgramPointId,
    canonical_mapping: &SourceMapping,
    cancellation: &CancellationToken,
) -> Option<Vec<ValueId>> {
    if cancellation.is_cancelled() {
        return None;
    }
    let point = semantics.point(point_id).expect("a selected point exists");
    let mut thrown_values = HashSet::new();
    let mut backing_allocations = HashSet::new();
    let mut point_allocations = Vec::new();
    let mut raw_candidates = Vec::new();
    for (index, event) in point.events.iter().enumerate() {
        if index.is_multiple_of(256) && cancellation.is_cancelled() {
            return None;
        }
        match event.effect {
            SemanticEffect::Throw { value: Some(value) } => {
                thrown_values.insert(value);
            }
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::BackingStoreAlternative { allocation, .. },
                target,
                ..
            } => {
                backing_allocations.insert(allocation);
                raw_candidates.push(target);
            }
            SemanticEffect::ValueFlow { target, .. }
            | SemanticEffect::Assignment { target, .. } => {
                raw_candidates.push(target);
            }
            SemanticEffect::Allocation { allocation } => point_allocations.push(allocation),
            SemanticEffect::Gap { gap } => {
                if let SemanticGapSubject::Value(value) =
                    semantics.gap(gap).expect("validated gap exists").subject
                {
                    raw_candidates.push(value);
                }
            }
            _ => {}
        }
    }
    for (index, allocation) in point_allocations.into_iter().enumerate() {
        if index.is_multiple_of(256) && cancellation.is_cancelled() {
            return None;
        }
        if !backing_allocations.contains(&allocation) {
            raw_candidates.push(
                semantics
                    .allocation(allocation)
                    .expect("validated allocation exists")
                    .result,
            );
        }
    }
    raw_candidates.sort_unstable();
    raw_candidates.dedup();
    let mut values = Vec::new();
    for (index, id) in raw_candidates.into_iter().enumerate() {
        if index.is_multiple_of(256) && cancellation.is_cancelled() {
            return None;
        }
        let value = semantics.value(id).expect("candidate value exists");
        if matches!(value.kind, SemanticValueKind::Exception) || thrown_values.contains(&id) {
            continue;
        }
        let source_matches = semantics
            .source_mapping(value.source)
            .is_some_and(|mapping| {
                mapping.kind == SourceMappingKind::Exact
                    && (mapping.ast_identity == canonical_mapping.ast_identity
                        || (mapping.ast_identity.is_none()
                            && mapping.locator.mount() == canonical_mapping.locator.mount()
                            && mapping.locator.path() == canonical_mapping.locator.path()
                            && mapping.locator.anchor().span()
                                == canonical_mapping.locator.anchor().span()))
            });
        if source_matches {
            values.push(id);
        }
    }
    Some(values)
}

fn go_builtin_assumptions_proven(
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<bool, Interruption> {
    if procedure
        .semantics()
        .go_predeclared_builtin_assumptions()
        .is_empty()
    {
        return Ok(true);
    }
    let mut staged = WorkStager::new(&SemanticRequest::new(budget, cancellation));
    let result = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::value_flow::unproven_go_builtin_assumptions(
        oracle,
        procedure,
        oracle.limits().dispatch_targets(),
        &mut staged,
        cancellation,
    );
    *budget = staged.budget;
    result.map(|unproven| unproven.is_empty())
}

/// The values observed at each selected point. A point whose observation is
/// not complete is an incomplete answer with the engine's typed cause.
fn observe_endpoints(
    oracle: &brokk_bifrost_analysis::analyzer::semantic::WorkspaceSemanticOracle<'_>,
    points: &[Selected],
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<Result<BoundEndpoints, ObservationStop>, FlowQueryError> {
    let mut bound = BoundEndpoints {
        candidate_of: Vec::new(),
        carriers: Vec::new(),
    };
    for (candidate, point) in points.iter().enumerate() {
        let execution = &point.selected.point;
        let procedure = execution.procedure();
        let semantics = procedure.semantics();
        let role = &point.selected.site.role;
        let call_operand = matches!(
            role,
            SiteRole::Call | SiteRole::Argument { .. } | SiteRole::Receiver
        ) || (matches!(role, SiteRole::Value)
            && point.selected.node_kind == NormalizedKind::Call);
        if point.result_index.is_some() && !call_operand {
            return Ok(Err(ObservationStop::NoValue(point.label.clone())));
        }
        let mut observation_point = execution.clone();
        let mut phase = ValueFlowObservationPhase::AfterEffects;
        let mut expected = Vec::<ValueId>::new();
        if call_operand {
            let Some(invocation) = point_invocations(semantics, execution.id(), cancellation)
            else {
                return Ok(Err(ObservationStop::Incomplete(
                    point.label.clone(),
                    NotAnalyzedCause::Cancelled,
                )));
            };
            match invocation {
                PointInvocations::None => {
                    if procedure.artifact().key().language().language()
                        != brokk_bifrost_core::analyzer::model::Language::Go
                    {
                        return Ok(Err(ObservationStop::NoValue(point.label.clone())));
                    }
                    let mapping = semantics
                        .source_mapping(
                            semantics
                                .point(execution.id())
                                .expect("point exists")
                                .source,
                        )
                        .expect("canonical Go point source exists");
                    if mapping.kind != SourceMappingKind::Exact
                        || mapping.ast_identity != Some(point.selected.identity)
                    {
                        return Ok(Err(ObservationStop::NoValue(point.label.clone())));
                    }
                    match go_builtin_assumptions_proven(oracle, procedure, budget, cancellation) {
                        Ok(true) => {}
                        Ok(false) => {
                            return Ok(Err(ObservationStop::Incomplete(
                                point.label.clone(),
                                NotAnalyzedCause::Unknown,
                            )));
                        }
                        Err(Interruption::Cancelled) => {
                            return Ok(Err(ObservationStop::Incomplete(
                                point.label.clone(),
                                NotAnalyzedCause::Cancelled,
                            )));
                        }
                        Err(Interruption::Budget(exceeded)) => {
                            return Ok(Err(ObservationStop::Incomplete(
                                point.label.clone(),
                                NotAnalyzedCause::ExceededBudget(exceeded),
                            )));
                        }
                    }
                    if matches!(role, SiteRole::Argument { .. } | SiteRole::Receiver) {
                        return Ok(Err(ObservationStop::NoValue(point.label.clone())));
                    }
                    let Some(results) =
                        inline_call_result_values(semantics, execution.id(), mapping, cancellation)
                    else {
                        return Ok(Err(ObservationStop::Incomplete(
                            point.label.clone(),
                            NotAnalyzedCause::Cancelled,
                        )));
                    };
                    expected.extend(results);
                    if expected.len() == 1 && matches!(point.result_index, Some(index) if index > 0)
                    {
                        expected.clear();
                    }
                }
                PointInvocations::One(call) => {
                    let observation = match role {
                        SiteRole::Argument { index, .. } => {
                            let Some(ordinary) = ordinary_call_arguments(&call.arguments) else {
                                return Ok(Err(ObservationStop::Incomplete(
                                    point.label.clone(),
                                    NotAnalyzedCause::Unknown,
                                )));
                            };
                            if let Some(argument) = ordinary.get(*index) {
                                expected.push(argument.value);
                            }
                            call.input_observation()
                        }
                        SiteRole::Receiver => {
                            expected.extend(call.receiver);
                            call.input_observation()
                        }
                        _ => {
                            if let Some(index) = point.result_index {
                                expected.extend(call.normal_result(index));
                            } else {
                                expected.extend(call.normal_result_values());
                            }
                            let Some(observation) = call.result_observation() else {
                                return Ok(Err(ObservationStop::NoValue(point.label.clone())));
                            };
                            observation
                        }
                    };
                    observation_point = procedure
                        .point_handle(observation.point())
                        .expect("a validated call observation owns its point");
                    phase = value_flow_phase(observation.phase());
                }
                PointInvocations::Multiple(count) => {
                    return Ok(Err(ObservationStop::Ambiguous(point.label.clone(), count)));
                }
            }
        } else if matches!(role, SiteRole::Binding) {
            if matches!(
                point.selected.node_kind,
                NormalizedKind::Parameter | NormalizedKind::Identifier
            ) {
                expected.extend(
                    semantics
                        .values()
                        .iter()
                        .filter(|value| {
                            value.kind.is_binding()
                                && semantics
                                    .source_mapping(value.source)
                                    .is_some_and(|mapping| {
                                        mapping.ast_identity == Some(point.selected.identity)
                                    })
                                && (point.selected.node_kind == NormalizedKind::Parameter
                                    || semantics
                                        .point(execution.id())
                                        .expect("a selected point exists")
                                        .events
                                        .iter()
                                        .any(|event| {
                                            matches!(event.effect,
                                            SemanticEffect::Assignment { target, .. }
                                                | SemanticEffect::ValueFlow { target, .. }
                                                if target == value.id)
                                        }))
                        })
                        .map(|value| value.id),
                );
            } else {
                expected.extend(
                    semantics
                        .point(execution.id())
                        .expect("a selected execution point exists")
                        .events
                        .iter()
                        .filter_map(|event| {
                            let target = match event.effect {
                                SemanticEffect::Assignment { target, .. }
                                | SemanticEffect::ValueFlow { target, .. } => target,
                                _ => return None,
                            };
                            semantics
                                .value(target)
                                .filter(|value| value.kind.is_binding())
                                .map(|value| value.id)
                        }),
                );
            }
        } else if matches!(role, SiteRole::Return)
            || point.selected.node_kind == NormalizedKind::Return
        {
            let events = &semantics
                .point(execution.id())
                .expect("a selected execution point exists")
                .events;
            for returned in events.iter().filter_map(|event| match event.effect {
                SemanticEffect::ProcedureReturn { value } => value,
                _ => None,
            }) {
                // A return can name a synthetic return slot. The oracle
                // projects its Return transfer onto a procedure port rather
                // than defining that slot as a value. Observe the exact
                // transferred operand, or the direct operand when no slot
                // transfer is present.
                let operands = events
                    .iter()
                    .filter_map(|event| match event.effect {
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. },
                            source,
                            target,
                        } if target == returned => Some(source),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if operands.is_empty() {
                    expected.push(returned);
                } else {
                    expected.extend(operands);
                }
            }
        } else if point.selected.node_kind == NormalizedKind::FieldAccess {
            expected.extend(
                semantics
                    .point(execution.id())
                    .expect("a selected execution point exists")
                    .events
                    .iter()
                    .filter_map(|event| match (&event.effect, role) {
                        (
                            SemanticEffect::MemoryStore { value, .. },
                            SiteRole::FieldWrite { .. },
                        ) => Some(*value),
                        (
                            SemanticEffect::MemoryLoad { result, .. },
                            SiteRole::Value | SiteRole::FieldRead { .. },
                        ) => Some(*result),
                        _ => None,
                    }),
            );
        } else {
            expected.extend(
                semantics
                    .values()
                    .iter()
                    .filter(|value| {
                        semantics
                            .source_mapping(value.source)
                            .is_some_and(|mapping| {
                                mapping.ast_identity == Some(point.selected.identity)
                            })
                    })
                    .map(|value| value.id),
            );
        }
        expected.sort_unstable();
        expected.dedup();
        if point.selected.node_kind == NormalizedKind::Await && matches!(role, SiteRole::Value) {
            let events = &semantics
                .point(execution.id())
                .expect("a selected point exists")
                .events;
            let resume =
                match await_value_resume(&point.label, execution.id(), events, &expected, |id| {
                    let resume = semantics.point(id)?;
                    semantics.source_mapping(resume.source)?;
                    procedure.point_handle(id)?;
                    Some(&resume.events)
                }) {
                    Ok(resume) => resume,
                    Err(stop) => return Ok(Err(stop)),
                };
            let Some(handle) = procedure.point_handle(resume) else {
                return Ok(Err(ObservationStop::Incomplete(
                    point.label.clone(),
                    NotAnalyzedCause::Unknown,
                )));
            };
            observation_point = handle;
            phase = ValueFlowObservationPhase::AfterEffects;
        }
        if expected.len() > 1 {
            return Ok(Err(ObservationStop::Ambiguous(
                point.label.clone(),
                expected.len(),
            )));
        }
        let Some(value_id) = expected.first().copied() else {
            return Ok(Err(ObservationStop::NoValue(point.label.clone())));
        };
        let value = procedure
            .value_handle(value_id)
            .expect("a selected operand belongs to its procedure");
        let row = semantics.value(value_id).expect("a selected value exists");
        let span = semantics
            .source_mapping(row.source)
            .expect("a selected operand has source evidence")
            .locator
            .anchor()
            .span();
        let SiteLocation::Source { path, .. } = &point.selected.site.site else {
            unreachable!("a selected point is a source site");
        };
        // The oracle retains source selection/authority quality. Its generic
        // physical observation is not the role's call-port observation point.
        let outcome = oracle
            .value_observations_at_source(
                path,
                Range {
                    start_byte: span.start_byte() as usize,
                    end_byte: span.end_byte() as usize,
                    start_line: 0,
                    end_line: 0,
                },
                &mut SemanticRequest::new(budget, cancellation),
            )
            .map_err(|error| {
                FlowQueryError::Internal(format!("point observation failed: {error}"))
            })?;
        if let Some(cause) = not_analyzed(&outcome) {
            return Ok(Err(ObservationStop::Incomplete(point.label.clone(), cause)));
        }
        let SemanticOutcome::Complete {
            value: observations,
            ..
        } = outcome
        else {
            unreachable!("not_analyzed accepts only a complete outcome");
        };
        if !observations
            .iter()
            .any(|observation| observation.value() == &value)
        {
            return Ok(Err(ObservationStop::Incomplete(
                point.label.clone(),
                NotAnalyzedCause::Unknown,
            )));
        }
        let parameter = match &row.kind {
            SemanticValueKind::Parameter { ordinal, .. } => Some(*ordinal),
            _ => None,
        };
        let carrier = if let Some(ordinal) = parameter {
            if !call_operand {
                observation_point = procedure
                    .point_handle(semantics.entry_point())
                    .expect("a formal has an entry point");
                phase = ValueFlowObservationPhase::BeforeEffects;
            }
            ValueFlowCarrier::Port(
                ProcedurePortHandle::parameter(procedure.clone(), ordinal)
                    .expect("a formal has a procedure port"),
            )
        } else {
            ValueFlowCarrier::for_value(value)
        };
        bound.candidate_of.push(candidate);
        bound.carriers.push(BoundObservation {
            observation_point,
            phase,
            carrier,
        });
    }
    Ok(Ok(bound))
}

enum ObservationStop {
    Incomplete(String, NotAnalyzedCause),
    NoValue(String),
    Ambiguous(String, usize),
}

fn composition_reason(item: &Incompleteness) -> (EngineReason, Option<DurableProcedureKey>) {
    let identity = |procedure: &DurableProcedureKey| ProcedureIdentity {
        path: procedure.0.path().as_str().to_owned(),
        procedure: procedure.1.index(),
    };
    let (label, reason, procedure): (&'static str, Option<&str>, Option<&DurableProcedureKey>) =
        match item {
            Incompleteness::ExecutionRoots { reason, .. } => {
                ("execution_roots", Some(reason), None)
            }
            Incompleteness::Execution {
                procedure, reason, ..
            } => ("execution", Some(reason), Some(procedure)),
            Incompleteness::Dispatch { call, reason, .. } => {
                ("dispatch", Some(reason), Some(&call.0))
            }
            Incompleteness::Binding { call, .. } => ("binding", None, Some(&call.0)),
            Incompleteness::ModelOutputStorage { call, .. } => {
                ("model_output_storage", None, Some(&call.0))
            }
            Incompleteness::Callers {
                procedure, reason, ..
            } => ("callers", Some(reason), Some(procedure)),
            Incompleteness::Model { call, reason, .. } => ("model", Some(reason), Some(&call.0)),
            Incompleteness::UnknownSummaryEffects { call, .. } => {
                ("unknown_summary_effects", None, Some(&call.0))
            }
            Incompleteness::Interior {
                procedure, reason, ..
            } => ("interior", Some(reason), Some(procedure)),
            Incompleteness::PartialFlows { procedure, .. } => {
                ("partial_flows", None, Some(procedure))
            }
            Incompleteness::Open {
                procedure, reason, ..
            } => ("open", Some(reason), Some(procedure)),
            Incompleteness::MissingCaptureBinding { procedure, .. } => {
                ("missing_capture_binding", None, Some(procedure))
            }
            Incompleteness::UnplacedTransfer { procedure, .. } => {
                ("unplaced_transfer", None, Some(procedure))
            }
            Incompleteness::Endpoints {
                procedure, reason, ..
            } => ("endpoints", Some(reason), Some(procedure)),
            Incompleteness::StoreInventory {
                procedure, reason, ..
            } => ("store_inventory", Some(reason), Some(procedure)),
            Incompleteness::SourceEvidence { point, .. } => {
                ("source_evidence", None, Some(&point_key(point)))
            }
            Incompleteness::SinkEvidence { point, .. } => {
                ("sink_evidence", None, Some(&point_key(point)))
            }
            Incompleteness::Budget(_) => ("budget", None, None),
            Incompleteness::Cancelled => ("cancelled", None, None),
            Incompleteness::Object { reason, .. } => ("object", Some(reason), None),
        };
    let procedure = procedure.cloned();
    let reason = EngineReason::Composition {
        incompleteness: label,
        cause: cause_view(item.cause()),
        reason: match item {
            Incompleteness::Binding { reason, .. } => Some(format!("{reason:?}")),
            _ => reason.map(str::to_owned),
        },
        procedure: procedure.as_ref().map(identity),
    };
    (reason, procedure)
}

fn point_key(point: &ProgramPointHandle) -> DurableProcedureKey {
    point.procedure().durable_key()
}

fn value_flow(
    workspace: &WorkspaceAnalyzer,
    from: &[Selected],
    to: &[Selected],
    cancellation: &CancellationToken,
    stats: &mut Option<SearchStats>,
) -> Result<FlowQueryResult, FlowQueryError> {
    let question = FlowQuestion::ValueFlow;
    let unsupported = |reason| Ok(FlowQueryResult::Unsupported { question, reason });
    // The composition search serves the languages whose caller inventory is
    // certified, over files with complete IR rows.
    for point in from.iter().chain(to) {
        match workspace.composition_readiness(point.selected.point.procedure().artifact().key()) {
            Ok(brokk_bifrost_analysis::analyzer::workspace::CompositionReadiness::Ready) => {}
            Ok(brokk_bifrost_analysis::analyzer::workspace::CompositionReadiness::Language) => {
                return unsupported(Unsupported::CompositionLanguage {
                    point: point.label.clone(),
                });
            }
            Ok(brokk_bifrost_analysis::analyzer::workspace::CompositionReadiness::NoRows) => {
                return unsupported(Unsupported::CompositionNoRows {
                    point: point.label.clone(),
                });
            }
            Err(error) => return Err(FlowQueryError::Internal(error.to_string())),
        }
    }

    let limits = CodeQueryExecutionLimits::default();
    let icfg = WorkspaceIcfgProvider::new(workspace);
    let mut semantic_budget = SemanticBudget::default();
    let sources = match observe_endpoints(icfg.oracle(), from, &mut semantic_budget, cancellation) {
        Ok(Ok(bound)) => bound,
        Ok(Err(stop)) => {
            return observation_stop(
                &SiteAdmission::new(Some(workspace.retention_budget())),
                question,
                from,
                to,
                stop,
            );
        }
        Err(error) => return Err(error),
    };
    let sinks = match observe_endpoints(icfg.oracle(), to, &mut semantic_budget, cancellation) {
        Ok(Ok(bound)) => bound,
        Ok(Err(stop)) => {
            return observation_stop(
                &SiteAdmission::new(Some(workspace.retention_budget())),
                question,
                from,
                to,
                stop,
            );
        }
        Err(error) => return Err(error),
    };

    let mut source_specs = Vec::new();
    for (ordinal, observation) in sources.carriers.iter().enumerate() {
        let point = &observation.observation_point;
        let phase = &observation.phase;
        let carrier = &observation.carrier;
        let key = ValueFlowEventKey::at_point(point, ordinal as u32, ValueFlowEventKind::Source)
            .expect("a selected point has a source mapping");
        source_specs.push(ValueFlowSourceSpec::new(
            key,
            point.clone(),
            *phase,
            carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        ));
    }
    let mut sink_specs = Vec::new();
    for (ordinal, observation) in sinks.carriers.iter().enumerate() {
        let point = &observation.observation_point;
        let phase = &observation.phase;
        let carrier = &observation.carrier;
        let key = ValueFlowEventKey::at_point(point, ordinal as u32, ValueFlowEventKind::Sink)
            .expect("a selected point has a source mapping");
        sink_specs.push(ValueFlowSinkSpec::new(
            key,
            point.clone(),
            *phase,
            carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        ));
    }
    let root = sink_specs[0].point().procedure().clone();
    let plan = match ValueFlowPlan::try_new(
        root,
        Vec::new(),
        Vec::new(),
        source_specs.clone(),
        sink_specs.clone(),
    ) {
        Ok(plan) => plan,
        Err(error) => {
            return unsupported(Unsupported::PlanRefused {
                error: error.to_string(),
            });
        }
    };
    if let Some(exclusion) = plan.composition_exclusion() {
        return unsupported(Unsupported::CompositionExclusion {
            exclusion: format!("{exclusion:?}"),
        });
    }

    let provider = WorkspaceValueFlowProvider::with_oracle(
        icfg.oracle().clone(),
        icfg.behavior_identity(),
        ValueFlowCache::new(limits.value_flow.max_retained_bytes as u64),
    );
    let composition = UnitCompositionProvider::new(
        workspace,
        provider,
        &plan,
        SemanticExecutionBudget::new(limits.semantic.max_materialized_files),
        limits.value_flow.max_endpoints,
        limits.value_flow.max_retained_bytes,
    );
    let budget = CompositionBudget {
        max_procedures: semantic_budget.remaining().procedures,
        max_hops: limits.value_flow.max_retained_relations,
        max_callers_per_procedure: limits.value_flow.max_endpoints,
    };
    // Plan order: sinks are sorted by key, sources keep registration order.
    let sink_candidate: Vec<usize> = plan
        .sinks()
        .map(|(_, spec)| {
            let index = sink_specs
                .iter()
                .position(|candidate| candidate.key() == spec.key())
                .expect("the plan holds the sinks it was given");
            sinks.candidate_of[index]
        })
        .collect();
    let source_candidate: Vec<usize> = plan
        .sources()
        .map(|(_, spec)| {
            let index = source_specs
                .iter()
                .position(|candidate| candidate.key() == spec.key())
                .expect("the plan holds the sources it was given");
            sources.candidate_of[index]
        })
        .collect();

    let mut request = SemanticRequest::new(&mut semantic_budget, cancellation);
    let demand = SearchDemand::PairWitnesses {
        source_candidates: source_candidate.clone(),
        sink_candidates: sink_candidate.clone(),
    };
    let outcome =
        match search_value_flow_with_demand(&plan, &composition, budget, &mut request, demand) {
            Ok(outcome) => outcome,
            // A refused acquisition is a typed engine stop. Any other error is a
            // provider or store failure, which is not an answer.
            Err(error @ ComposeError::AcquisitionRefused(_)) => {
                return answered_all(
                    &SiteAdmission::new(Some(workspace.retention_budget())),
                    question,
                    from,
                    to,
                    |_, _| PairOutcome {
                        answer: Answer::Incomplete,
                        witness: None,
                        reasons: vec![EngineReason::CompositionError {
                            error: error.to_string(),
                        }],
                    },
                    FlowEngine::CompositionSearch,
                    FlowGranularity::Point,
                );
            }
            Err(error) => return Err(FlowQueryError::Internal(error.to_string())),
        };

    *stats = Some(outcome.stats);
    // The search's incompleteness is global to the search, not per pair.
    let mut reasons: Vec<EngineReason> = outcome
        .incomplete
        .iter()
        .map(|item| composition_reason(item).0)
        .collect();
    // The plan holds only the endpoints, as policy composition builds it, so
    // its own discovery flag is not read here: it would report every endpoint
    // outside the root procedure as unentered. The search discovers each
    // procedure itself and reports what it could not as `outcome.incomplete`.
    if cancellation.is_cancelled() && reasons.is_empty() {
        reasons.push(EngineReason::DeadlineExceeded);
    }

    let mut sites = StepSites::new(workspace, cancellation);
    let mut by_pair: HashMap<(usize, usize), &SourceSinkPair> = HashMap::new();
    // Match search::witness_procedures: certain over proven; ties follow plan
    // (sink, source) order and insertion order within a carrier.
    for pair in &outcome.pairs {
        // Value-flow searches have no certified execution roots.
        debug_assert!(pair.certificate.is_none());
        let key = (
            source_candidate[pair.source.index()],
            sink_candidate[pair.sink.get() as usize],
        );
        by_pair
            .entry(key)
            .and_modify(|previous| {
                if better_carrier(&pair.paths, &previous.paths) {
                    *previous = pair;
                }
            })
            .or_insert(pair);
    }
    debug_assert!(
        !outcome.demand_satisfied
            // A refused outcome discards its pairs even if the demand was met.
            || outcome.pairs.is_empty()
            || source_candidate.iter().all(|from| {
                sink_candidate.iter().all(|to| {
                    by_pair.get(&(*from, *to)).is_some_and(|pair| {
                        best_path(pair).is_some_and(|(_, quality)| quality.proven)
                    })
                })
            })
    );
    let mut witnesses = HashMap::new();
    for (key, pair) in &by_pair {
        let selected = best_path(pair);
        let mut witness_reasons = Vec::new();
        if !selected.is_some_and(|(_, quality)| quality.is_certain()) {
            let mut procedures = std::collections::HashSet::new();
            if let Some((hops, _)) = selected {
                for hop in hops {
                    procedures.extend(hop.procedures().into_iter().cloned());
                }
            }
            if let Some((_, source)) = plan.sources().nth(pair.source.index()) {
                procedures.insert(source.point().procedure().durable_key());
            }
            if let Some(sink) = plan.sink(pair.sink) {
                procedures.insert(sink.point().procedure().durable_key());
            }
            witness_reasons = outcome
                .incomplete
                .iter()
                .filter_map(|item| {
                    let (reason, procedure) = composition_reason(item);
                    procedure
                        .filter(|procedure| procedures.contains(procedure))
                        .map(|_| reason)
                })
                .collect();
            witness_reasons.push(witness_hop_reason(selected));
        }
        let witness = match hop_witness(&mut sites, pair) {
            Ok(witness) => witness,
            // The request ended while its steps were read; that is a typed
            // stop, not an engine failure.
            Err(FlowQueryError::Internal(_)) if cancellation.is_cancelled() => {
                return answered_all(
                    &SiteAdmission::new(Some(workspace.retention_budget())),
                    question,
                    from,
                    to,
                    |_, _| PairOutcome {
                        answer: Answer::Incomplete,
                        witness: None,
                        reasons: vec![EngineReason::DeadlineExceeded],
                    },
                    FlowEngine::CompositionSearch,
                    FlowGranularity::Point,
                );
            }
            Err(error) => return Err(error),
        };
        witnesses.insert(*key, (witness, witness_reasons));
    }
    let from_index: HashMap<&str, usize> = from
        .iter()
        .enumerate()
        .map(|(index, point)| (point.label.as_str(), index))
        .collect();
    let to_index: HashMap<&str, usize> = to
        .iter()
        .enumerate()
        .map(|(index, point)| (point.label.as_str(), index))
        .collect();
    answered_all(
        &SiteAdmission::new(Some(workspace.retention_budget())),
        question,
        from,
        to,
        |from_point, to_point| {
            let key = (
                from_index[from_point.label.as_str()],
                to_index[to_point.label.as_str()],
            );
            match witnesses.remove(&key) {
                Some((witness, witness_reasons)) => PairOutcome {
                    answer: Answer::Reached,
                    witness: Some(witness),
                    reasons: witness_reasons,
                },
                None if reasons.is_empty() => PairOutcome {
                    answer: Answer::NotReached,
                    witness: None,
                    reasons: Vec::new(),
                },
                None => PairOutcome {
                    answer: Answer::Incomplete,
                    witness: None,
                    reasons: reasons.clone(),
                },
            }
        },
        FlowEngine::CompositionSearch,
        FlowGranularity::Point,
    )
}

fn witness_hop_reason(selected: Option<&(Vec<Hop>, HopQuality)>) -> EngineReason {
    let (hop, quality) = selected.map_or((None, HopQuality::UNCERTAIN), |(hops, quality)| {
        debug_assert!(!quality.is_certain());
        hops.iter()
            .enumerate()
            .find(|(_, hop)| !hop.quality().is_certain())
            .map_or((None, *quality), |(index, hop)| {
                (Some(index), hop.quality())
            })
    });
    EngineReason::WitnessHop {
        hop,
        proven: quality.proven,
        // Joined alternatives can be proven and complete without one certain path.
        complete: quality.is_certain() || (!quality.proven && quality.complete),
    }
}

fn quality_rank(quality: HopQuality) -> u8 {
    if quality.is_certain() {
        3
    } else if quality.proven {
        2
    } else {
        1
    }
}

fn better_carrier(
    candidate: &[(Vec<Hop>, HopQuality)],
    previous: &[(Vec<Hop>, HopQuality)],
) -> bool {
    let rank = |paths| best_quality_path(paths).map_or(0, |(_, quality)| quality_rank(*quality));
    rank(candidate) > rank(previous)
}

fn best_path(pair: &SourceSinkPair) -> Option<&(Vec<Hop>, HopQuality)> {
    best_quality_path(&pair.paths)
}

fn best_quality_path(paths: &[(Vec<Hop>, HopQuality)]) -> Option<&(Vec<Hop>, HopQuality)> {
    paths.iter().fold(None, |best, path| match best {
        Some(previous) if quality_rank(previous.1) >= quality_rank(path.1) => Some(previous),
        _ => Some(path),
    })
}

fn hop_witness(
    sites: &mut StepSites<'_>,
    pair: &SourceSinkPair,
) -> Result<Witness, FlowQueryError> {
    let Some((hops, _quality)) = best_path(pair) else {
        return Ok(Witness::WitnessUnavailable {
            cause: WitnessTruncationCause::RetentionExhausted.into(),
        });
    };
    Ok(Witness::Steps {
        steps: hops
            .iter()
            .map(|hop| hop_step(sites, hop))
            .collect::<Result<_, _>>()?,
    })
}

fn summary_identity(
    key: &brokk_bifrost_flow_api::dataflow::summary_key::ProcedureSummaryKey,
) -> SummaryIdentityView {
    SummaryIdentityView {
        path: key.artifact().path().as_str().to_owned(),
        declaration: key
            .declaration()
            .segments()
            .iter()
            .map(|segment| segment.name().unwrap_or("<anonymous>").to_owned())
            .collect(),
    }
}

fn hop_step(sites: &mut StepSites<'_>, hop: &Hop) -> Result<WitnessStep, FlowQueryError> {
    let uncertain = |uncertain: bool| Some(HopQuality::from_uncertain(uncertain).into());
    let (step, site, proof, summary) = match hop {
        Hop::Invocation { call, quality, .. } => (
            "invocation",
            sites.call_site(call)?,
            Some((*quality).into()),
            None,
        ),
        Hop::Store {
            write_call,
            uncertain: flag,
            ..
        } => (
            "store",
            sites.call_site(write_call)?,
            uncertain(*flag),
            None,
        ),
        Hop::Interior {
            procedure, quality, ..
        } => (
            "interior",
            sites.procedure_site(procedure)?,
            Some((*quality).into()),
            None,
        ),
        Hop::Stored {
            procedure, quality, ..
        } => (
            "stored",
            sites.procedure_site(procedure)?,
            Some((*quality).into()),
            None,
        ),
        Hop::Callee {
            call,
            uncertain: flag,
            ..
        } => ("callee", sites.call_site(call)?, uncertain(*flag), None),
        Hop::Caller {
            call,
            uncertain: flag,
            ..
        } => ("caller", sites.call_site(call)?, uncertain(*flag), None),
        Hop::CallHandoff { call, quality, .. } => (
            "call_handoff",
            sites.call_site(call)?,
            Some((*quality).into()),
            None,
        ),
        Hop::Closure {
            closure,
            uncertain: flag,
            ..
        } => (
            "closure",
            sites.procedure_site(closure)?,
            uncertain(*flag),
            None,
        ),
        Hop::Model {
            call,
            summary,
            quality,
            ..
        } => (
            "model",
            sites.call_site(call)?,
            Some((*quality).into()),
            summary.as_deref().map(summary_identity),
        ),
        Hop::Unmodeled { call, .. } => ("unmodeled", sites.call_site(call)?, uncertain(true), None),
        Hop::ClosedCall { call, .. } => ("model", sites.call_site(call)?, uncertain(false), None),
        Hop::OrdinaryCallSlot { call, quality, .. } => (
            "call_handoff",
            sites.call_site(call)?,
            Some((*quality).into()),
            None,
        ),
        Hop::Sanitizer {
            call,
            proven,
            uncertain: flag,
            ..
        } => (
            "sanitizer",
            sites.call_site(call)?,
            Some(StepProof {
                proven: *proven,
                complete: !*flag,
            }),
            None,
        ),
        Hop::Transform {
            call,
            uncertain: flag,
            ..
        } => ("transform", sites.call_site(call)?, uncertain(*flag), None),
    };
    Ok(WitnessStep {
        site: view(
            &site,
            &SiteAdmission::new(Some(sites.workspace.retention_budget())),
        )?,
        step,
        proof,
        summary,
        edge_in: None,
        static_call: None,
    })
}

// ---------------------------------------------------------------------------
// Answer assembly

pub(crate) struct PairOutcome {
    pub answer: Answer,
    pub witness: Option<Witness>,
    pub reasons: Vec<EngineReason>,
}

pub(crate) fn answered_all(
    admission: &SiteAdmission<'_>,
    question: FlowQuestion,
    from: &[Selected],
    to: &[Selected],
    mut answer: impl FnMut(&Selected, &Selected) -> PairOutcome,
    engine: FlowEngine,
    granularity: FlowGranularity,
) -> Result<FlowQueryResult, FlowQueryError> {
    let mut results = Vec::new();
    for from_point in from {
        for to_point in to {
            let outcome = answer(from_point, to_point);
            results.push(pair_answer(admission, from_point, to_point, outcome)?);
        }
    }
    Ok(FlowQueryResult::Answered {
        question,
        engine,
        granularity,
        results,
    })
}

pub(crate) fn pair_answer(
    admission: &SiteAdmission<'_>,
    from: &Selected,
    to: &Selected,
    outcome: PairOutcome,
) -> Result<PairAnswer, SiteAdmissionRefusal> {
    let completeness = Completeness::from_reasons(outcome.reasons);
    match outcome.answer {
        Answer::NotReached => assert!(
            completeness.is_complete(),
            "not_reached is reported only from a complete search"
        ),
        Answer::Incomplete => assert!(
            !completeness.is_complete(),
            "an incomplete answer carries at least one engine reason"
        ),
        Answer::Reached => {}
    }
    Ok(PairAnswer {
        from: view(&from.selected.site, admission)?,
        to: view(&to.selected.site, admission)?,
        answer: outcome.answer,
        witness: outcome.witness,
        completeness,
    })
}

fn observation_stop(
    admission: &SiteAdmission<'_>,
    question: FlowQuestion,
    from: &[Selected],
    to: &[Selected],
    stop: ObservationStop,
) -> Result<FlowQueryResult, FlowQueryError> {
    match stop {
        ObservationStop::NoValue(point) => Ok(FlowQueryResult::Unsupported {
            question,
            reason: Unsupported::NoObservableValue { point },
        }),
        ObservationStop::Ambiguous(point, candidates) => Ok(FlowQueryResult::Unsupported {
            question,
            reason: Unsupported::AmbiguousOperands { point, candidates },
        }),
        ObservationStop::Incomplete(point, cause) => {
            let cause = brokk_bifrost_tools::site_context::not_analyzed_view(&cause, admission)?;
            answered_all(
                admission,
                question,
                from,
                to,
                |_, _| PairOutcome {
                    answer: Answer::Incomplete,
                    witness: None,
                    reasons: vec![EngineReason::EndpointObservation {
                        point: point.clone(),
                        cause: cause.clone(),
                    }],
                },
                FlowEngine::CompositionSearch,
                FlowGranularity::Point,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Control path

fn control_path(
    workspace: &WorkspaceAnalyzer,
    from: &Selected,
    to: &Selected,
    cancellation: &CancellationToken,
) -> Result<FlowQueryResult, FlowQueryError> {
    let question = FlowQuestion::ControlPath;
    let procedure = from.selected.point.procedure();
    if procedure != to.selected.point.procedure() {
        return Ok(FlowQueryResult::Unsupported {
            question,
            reason: Unsupported::ControlPathAcrossProcedures {
                issue: CONTROL_ACROSS_PROCEDURES_ISSUE,
            },
        });
    }
    let semantics = procedure.semantics();
    let mut budget = CfgAlgorithmBudget::default();
    let mut request = CfgAlgorithmRequest::new(&mut budget, cancellation);
    let found = shortest_path(
        semantics,
        from.selected.point.id(),
        to.selected.point.id(),
        &mut request,
    );
    let outcome = match found {
        Ok(Some(path)) => {
            let steps = path
                .nodes
                .iter()
                .enumerate()
                .map(|(index, node)| {
                    let point = procedure
                        .point_handle(*node)
                        .expect("a path node is a point of its procedure");
                    let locator = point
                        .locator()
                        .expect("a point on a selected path has a source mapping");
                    let edge_in = index.checked_sub(1).map(|edge| {
                        semantics
                            .control_edge(path.edges[edge])
                            .expect("a path edge is an edge of its procedure")
                            .kind
                            .label()
                    });
                    Ok(WitnessStep {
                        site: view(
                            &locator_site(workspace, locator, SiteRole::Statement),
                            &SiteAdmission::new(Some(workspace.retention_budget())),
                        )?,
                        step: "point",
                        proof: None,
                        summary: None,
                        edge_in,
                        static_call: None,
                    })
                })
                .collect::<Result<Vec<_>, SiteAdmissionRefusal>>()?;
            PairOutcome {
                answer: Answer::Reached,
                witness: Some(Witness::Steps { steps }),
                reasons: Vec::new(),
            }
        }
        Ok(None) => PairOutcome {
            answer: Answer::NotReached,
            witness: None,
            reasons: Vec::new(),
        },
        Err(error) => PairOutcome {
            answer: Answer::Incomplete,
            witness: None,
            reasons: vec![cfg_reason(error)],
        },
    };
    answered_all(
        &SiteAdmission::new(Some(workspace.retention_budget())),
        question,
        std::slice::from_ref(from),
        std::slice::from_ref(to),
        |_, _| PairOutcome {
            answer: outcome.answer,
            witness: outcome.witness.clone(),
            reasons: outcome.reasons.clone(),
        },
        FlowEngine::CfgShortestPath,
        FlowGranularity::Point,
    )
}

fn cfg_reason<Node>(error: CfgAlgorithmError<Node>) -> EngineReason {
    match error {
        CfgAlgorithmError::InvalidNode(_) => EngineReason::Cfg {
            error: CfgErrorKind::InvalidNode,
            node_visits: None,
            edge_visits: None,
            limit: None,
        },
        CfgAlgorithmError::Cancelled { work } => EngineReason::Cfg {
            error: CfgErrorKind::Cancelled,
            node_visits: Some(work.node_visits),
            edge_visits: Some(work.edge_visits),
            limit: None,
        },
        CfgAlgorithmError::ExceededBudget(exceeded) => EngineReason::Cfg {
            error: CfgErrorKind::ExceededBudget,
            node_visits: Some(exceeded.work.node_visits),
            edge_visits: Some(exceeded.work.edge_visits),
            limit: Some(CfgLimit {
                kind: match exceeded.limit_kind {
                    brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::CfgAlgorithmLimit::NodeVisits => "node_visits",
                    brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::CfgAlgorithmLimit::EdgeVisits => "edge_visits",
                },
                limit: exceeded.limit,
                attempted: exceeded.attempted,
            }),
        },
    }
}

/// The source span of a selected point.
pub(crate) struct SelectedSpan<'a> {
    pub path: &'a ProjectFile,
    pub rel_path: String,
    pub byte_range: std::ops::Range<usize>,
}

impl Selected {
    pub(crate) fn span(&self) -> SelectedSpan<'_> {
        let SiteLocation::Source {
            path, byte_range, ..
        } = &self.selected.site.site
        else {
            unreachable!("a selected point is a source site");
        };
        SelectedSpan {
            path,
            rel_path: brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                path.rel_path(),
            ),
            byte_range: byte_range.clone(),
        }
    }

    pub(crate) fn point(&self) -> &ProgramPointHandle {
        &self.selected.point
    }
}

// Argument indices name ordinary written operands, not an attached Ruby block.
fn ordinary_call_arguments(arguments: &[SemanticCallArgument]) -> Option<&[SemanticCallArgument]> {
    let (ordinary, _) = SemanticCallArgument::split_trailing_ruby_block(arguments);
    ordinary
        .iter()
        .all(|argument| {
            matches!(
                &argument.expansion,
                CallArgumentExpansion::LastFormal
                    | CallArgumentExpansion::Direct(
                        ArgumentDomain::Positional
                            | ArgumentDomain::Keyword
                            | ArgumentDomain::PositionalOrKeyword
                    )
            )
        })
        .then_some(ordinary)
}

enum OperandHintMatch {
    Reject,
    Accept,
    NeedsGoBuiltinAuthority,
}

fn value_flow_operand_hint(
    role: &SiteRole,
    result_index: Option<usize>,
    point: &ProgramPointHandle,
    cancellation: &CancellationToken,
) -> OperandHintMatch {
    if result_index.is_none() && !matches!(role, SiteRole::Receiver | SiteRole::Argument { .. }) {
        return OperandHintMatch::Accept;
    }
    let procedure = point.procedure();
    let Some(invocation) = point_invocations(procedure.semantics(), point.id(), cancellation)
    else {
        return OperandHintMatch::Reject;
    };
    let call = match invocation {
        PointInvocations::None => {
            if !matches!(role, SiteRole::Call)
                || result_index != Some(0)
                || procedure.artifact().key().language().language()
                    != brokk_bifrost_core::analyzer::model::Language::Go
            {
                return OperandHintMatch::Reject;
            }
            let mapping = procedure
                .semantics()
                .source_mapping(
                    procedure
                        .semantics()
                        .point(point.id())
                        .expect("point exists")
                        .source,
                )
                .expect("canonical Go point source exists");
            // Go emits canonical source_point on inline builtin boundaries and
            // never aliases another Call onto that point.
            if mapping.kind != SourceMappingKind::Exact || mapping.ast_identity.is_none() {
                return OperandHintMatch::Reject;
            }
            return if inline_call_result_values(
                procedure.semantics(),
                point.id(),
                mapping,
                cancellation,
            )
            .is_some_and(|values| values.len() == 1)
            {
                OperandHintMatch::NeedsGoBuiltinAuthority
            } else {
                OperandHintMatch::Reject
            };
        }
        PointInvocations::One(call) => call,
        PointInvocations::Multiple(_) => return OperandHintMatch::Reject,
    };
    if let Some(index) = result_index {
        return if call.normal_result(index).is_some() && call.result_observation().is_some() {
            OperandHintMatch::Accept
        } else {
            OperandHintMatch::Reject
        };
    }
    let matches = match role {
        SiteRole::Receiver => call.receiver.is_some(),
        SiteRole::Argument { index, .. } => {
            ordinary_call_arguments(&call.arguments).is_some_and(|args| args.get(*index).is_some())
        }
        _ => true,
    };
    if matches {
        OperandHintMatch::Accept
    } else {
        OperandHintMatch::Reject
    }
}

#[cfg(test)]
fn matches_value_flow_operand(
    role: &SiteRole,
    result_index: Option<usize>,
    point: &ProgramPointHandle,
    cancellation: &CancellationToken,
) -> bool {
    matches!(
        value_flow_operand_hint(role, result_index, point, cancellation),
        OperandHintMatch::Accept | OperandHintMatch::NeedsGoBuiltinAuthority
    )
}

#[cfg(test)]
mod block_argument_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22430: result indices must apply only to value-flow call results"
    )]
    fn issue_22430_result_index_validation_and_hints() {
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use brokk_bifrost_core::analyzer::model::Language;
        let make = |role, argument_index| PointParams {
            path: "main.go".into(),
            line: Some(4),
            column: Some(1),
            byte_offset: None,
            role,
            argument_index,
            result_index: Some(1),
        };
        for (role, arg) in [
            (PointRole::Argument, Some(0)),
            (PointRole::Receiver, None),
            (PointRole::Binding, None),
            (PointRole::Return, None),
        ] {
            assert_eq!(
                make(Some(role), arg)
                    .validate_for_question(FlowQuestion::ValueFlow)
                    .unwrap_err()
                    .0,
                "result_index applies only to role value or call"
            );
        }
        for question in [FlowQuestion::ControlPath, FlowQuestion::CallPath] {
            assert_eq!(
                make(Some(PointRole::Call), None)
                    .validate_for_question(question)
                    .unwrap_err()
                    .0,
                "result_index applies only to question value_flow"
            );
        }
        let source = "package main\nfunc one() int { return 0 }\nfunc two() (int, error) { return 0, nil }\nfunc run() { one(); _, _ = two() }\nfunc arithmetic(a int, b int) { x := a + b; _ = x }\n";
        let fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", source)]);
        let Err(Unsupported::PointRefused {
            refusal: RefusalView::NoNodeAtPosition { hints: Some(hints) },
            ..
        }) = select_all(
            &fixture.analyzer,
            "from",
            FlowQuestion::ValueFlow,
            &[make(Some(PointRole::Call), None)],
            &CancellationToken::default(),
        )
        .unwrap()
        else {
            panic!("expected call hints")
        };
        assert_eq!(
            hints
                .candidates
                .iter()
                .map(|h| &*h.text)
                .collect::<Vec<_>>(),
            vec!["two()"]
        );
        let result = select_all(
            &fixture.analyzer,
            "from",
            FlowQuestion::ValueFlow,
            &[PointParams {
                path: "main.go".into(),
                line: Some(5),
                column: Some(1),
                byte_offset: None,
                role: None,
                argument_index: None,
                result_index: Some(0),
            }],
            &CancellationToken::default(),
        )
        .unwrap();
        match result {
            Err(Unsupported::NoObservableValue { point }) => assert_eq!(point, "from[0]"),
            Err(Unsupported::PointRefused {
                refusal:
                    RefusalView::UnsupportedNode { hints, .. }
                    | RefusalView::NoNodeAtPosition { hints, .. },
                ..
            }) => assert!(
                hints
                    .iter()
                    .flat_map(|hints| hints.candidates.iter())
                    .all(|hint| hint.text.as_ref() != "a + b"),
                "a non-call expression must not become a result-index hint: {hints:?}"
            ),
            _ => panic!("arithmetic selection did not refuse as expected"),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20450: value-flow operand validation applies only to value_flow hints"
    )]
    fn operand_hint_filtering_matches_question_endpoint_semantics() {
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use brokk_bifrost_core::analyzer::model::Language;
        let cancel = CancellationToken::default();

        // Value flow filters missing/unobservable operands on Go calls.
        let go_source = "package main\ntype R struct{}\nfunc (r R) m(x int) {}\nfunc f() {}\nfunc g(x int) {}\nfunc run(r R, x int) { f(); g(x); r.m(x) }\n";
        let go_fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", go_source)]);
        for (role, argument_index, expected) in [
            (PointRole::Argument, Some(0), vec!["g(x)", "r.m(x)"]),
            (PointRole::Argument, Some(1), vec![]),
            (PointRole::Receiver, None, vec!["r.m(x)"]),
        ] {
            let params = PointParams {
                path: "main.go".into(),
                line: Some(6),
                column: Some(1),
                byte_offset: None,
                role: Some(role),
                argument_index,
                result_index: None,
            };
            let Err(Unsupported::PointRefused {
                refusal: RefusalView::NoNodeAtPosition { hints: Some(hints) },
                ..
            }) = select_all(
                &go_fixture.analyzer,
                "from",
                FlowQuestion::ValueFlow,
                &[params],
                &cancel,
            )
            .unwrap()
            else {
                panic!("expected value_flow hints");
            };
            assert_eq!(
                hints
                    .candidates
                    .iter()
                    .map(|hint| &*hint.text)
                    .collect::<Vec<_>>(),
                expected
            );
        }

        // Python splat call f(*args): filtered out for value_flow argument hints,
        // but kept and retryable for control_path and call_path origins.
        let py_source = "def f(*a):\n    return a\n\ndef run(args):\n    f(*args)\n";
        let py_fixture =
            AnalyzerFixture::new_for_language(Language::Python, &[("app.py", py_source)]);
        let py_params = |line, column| PointParams {
            path: "app.py".into(),
            line: Some(line),
            column: Some(column),
            byte_offset: None,
            role: Some(PointRole::Argument),
            argument_index: Some(0),
            result_index: None,
        };
        let Err(Unsupported::PointRefused {
            refusal: RefusalView::NoNodeAtPosition { hints: Some(vf) },
            ..
        }) = select_all(
            &py_fixture.analyzer,
            "from",
            FlowQuestion::ValueFlow,
            &[py_params(5, 1)],
            &cancel,
        )
        .unwrap()
        else {
            panic!("expected value_flow hints");
        };
        assert!(vf.candidates.is_empty(), "{vf:?}");
        for question in [FlowQuestion::ControlPath, FlowQuestion::CallPath] {
            let Err(Unsupported::PointRefused {
                refusal: RefusalView::NoNodeAtPosition { hints: Some(hints) },
                ..
            }) = select_all(
                &py_fixture.analyzer,
                "from",
                question,
                &[py_params(5, 1)],
                &cancel,
            )
            .unwrap()
            else {
                panic!("expected hints for {question:?}");
            };
            assert_eq!(
                hints
                    .candidates
                    .iter()
                    .map(|hint| &*hint.text)
                    .collect::<Vec<_>>(),
                vec!["f(*args)"]
            );
            let retry = select_all(
                &py_fixture.analyzer,
                "from",
                question,
                &[py_params(
                    hints.candidates[0].line,
                    hints.candidates[0].column,
                )],
                &cancel,
            )
            .unwrap();
            assert!(
                retry.is_ok(),
                "hinted splat call must select for {question:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20450: candidate preview text must be admitted by the response owner"
    )]
    fn hint_retained_text_is_admitted_and_released() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_tools::program_point_selection::PointCandidate;
        let candidate = PointCandidate {
            line: 1,
            column: 2,
            kind: NormalizedKind::Call,
            text: "example_call()".to_owned(),
        };
        let make = |n| {
            Ok(Some(PointCandidates {
                candidates: vec![candidate.clone(); n],
                truncated: false,
            }))
        };
        let owner = RetentionBudget::for_test_capacity(4096);
        let view = refusal_view(
            PointSelectionRefusal::NoNodeAtPosition,
            make(1),
            "call",
            &SiteAdmission::new(Some(&owner)),
        )
        .unwrap();
        let one = owner.accounted_bytes();
        assert!(one > 0);
        assert!(matches!(
            view,
            RefusalView::NoNodeAtPosition { hints: Some(_) }
        ));
        drop(view);
        assert_eq!(owner.accounted_bytes(), 0);
        let small = RetentionBudget::for_test_capacity(one);
        let view = refusal_view(
            PointSelectionRefusal::NoNodeAtPosition,
            make(2),
            "call",
            &SiteAdmission::new(Some(&small)),
        )
        .unwrap();
        assert!(matches!(
            view,
            RefusalView::NoNodeAtPosition { hints: None }
        ));
        assert_eq!(small.accounted_bytes(), 0);
        let kind_owner = RetentionBudget::for_test_capacity(4096);
        let kind_only = refusal_view(
            PointSelectionRefusal::UnsupportedNode(NormalizedKind::Identifier),
            Ok(None),
            "call",
            &SiteAdmission::new(Some(&kind_owner)),
        )
        .unwrap();
        let kind_bytes = kind_owner.accounted_bytes();
        assert!(kind_bytes > 0);
        drop(kind_only);
        assert_eq!(kind_owner.accounted_bytes(), 0);
        // Fits either node_kind or one hint individually, but not both together:
        // mandatory node_kind must win while optional hints degrade to None.
        let tight = RetentionBudget::for_test_capacity(kind_bytes.max(one));
        let preserved = refusal_view(
            PointSelectionRefusal::UnsupportedNode(NormalizedKind::Identifier),
            make(1),
            "call",
            &SiteAdmission::new(Some(&tight)),
        )
        .unwrap();
        assert!(matches!(
            &preserved,
            RefusalView::UnsupportedNode {
                node_kind,
                hints: None,
            } if &**node_kind == "Identifier"
        ));
        assert_eq!(tight.accounted_bytes(), kind_bytes);
        drop(preserved);
        assert_eq!(tight.accounted_bytes(), 0);
        assert!(matches!(
            refusal_view(
                PointSelectionRefusal::NoNodeAtPosition,
                make(1),
                "call",
                &SiteAdmission::new(None)
            ),
            Err(SiteAdmissionRefusal::OwnerUnavailable)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20450: call-path destination hints name whole calls for operand roles"
    )]
    fn call_path_destination_operand_hints_select_whole_calls() {
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_tools::program_point_selection::select_program_point;
        let source = "package main\nfunc f() { g(1) }\nfunc g(a int) int { return a }\n";
        let fixture = AnalyzerFixture::new_for_language(Language::Go, &[("main.go", source)]);
        let file = ProjectFile::new(fixture.project_root(), "main.go");
        let cancel = CancellationToken::default();
        for (role, argument_index) in [(PointRole::Argument, Some(0)), (PointRole::Receiver, None)]
        {
            let params = PointParams {
                path: "main.go".into(),
                line: Some(2),
                column: Some(1),
                byte_offset: None,
                role: Some(role),
                argument_index,
                result_index: None,
            };
            let result = select_all(
                &fixture.analyzer,
                "to",
                FlowQuestion::CallPath,
                &[params],
                &cancel,
            )
            .unwrap();
            let Err(Unsupported::PointRefused {
                refusal: RefusalView::NoNodeAtPosition { hints: Some(hints) },
                ..
            }) = result
            else {
                panic!("expected hints")
            };
            assert!(!hints.candidates.is_empty());
            for hint in hints.candidates {
                assert_eq!(hint.role, "call");
                let selected = select_program_point(
                    &fixture.analyzer,
                    &file,
                    SourcePosition::LineColumn {
                        line: hint.line,
                        column: hint.column,
                    },
                    SiteRole::Call,
                    &cancel,
                )
                .expect("whole-call retry");
                assert_eq!(selected.node_kind, NormalizedKind::Call);
                let SiteLocation::Source { text, .. } = &selected.site.site else {
                    panic!("source")
                };
                assert_eq!(text, "g(1)");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20450: unavailable hints preserve refusals while cancellation propagates"
    )]
    fn hint_unavailability_and_cancellation() {
        let owner = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(4096);
        let admission = SiteAdmission::new(Some(&owner));
        let refusal = PointSelectionRefusal::UnsupportedNode(NormalizedKind::Call);
        let preserved = refusal_view(refusal, Ok(None), "call", &admission).unwrap();
        assert!(matches!(
            &preserved,
            RefusalView::UnsupportedNode {
                node_kind,
                hints: None,
            } if &**node_kind == "Call"
        ));
        let preserved = refusal_view(
            PointSelectionRefusal::NoNodeAtPosition,
            Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Unknown,
            )),
            "value",
            &admission,
        )
        .unwrap();
        assert!(matches!(
            preserved,
            RefusalView::NoNodeAtPosition { hints: None }
        ));
        let cancelled = refusal_view(
            PointSelectionRefusal::NoNodeAtPosition,
            Err(PointSelectionRefusal::ProcedureUnavailable(
                NotAnalyzedCause::Cancelled,
            )),
            "value",
            &admission,
        )
        .unwrap();
        assert!(matches!(
            cancelled,
            RefusalView::ProcedureUnavailable {
                cause: NotAnalyzedCauseView::Cancelled,
            }
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22431: Go builtin hint authority stops must remain typed and non-exhaustive"
    )]
    fn go_builtin_hint_interruption_latches() {
        use brokk_bifrost_tools::program_point_selection::PointCandidate;
        let candidate = PointCandidate {
            line: 1,
            column: 1,
            kind: NormalizedKind::Call,
            text: "len(xs)".to_owned(),
        };
        let mut nonempty = PointSelectionRefusalWithHints {
            refusal: PointSelectionRefusal::NoNodeAtPosition,
            hints: Ok(Some(PointCandidates {
                candidates: vec![candidate],
                truncated: false,
            })),
        };
        apply_go_builtin_hint_budget_stop(&mut nonempty);
        assert!(nonempty.hints.as_ref().unwrap().as_ref().unwrap().truncated);
        let mut empty = PointSelectionRefusalWithHints {
            refusal: PointSelectionRefusal::NoNodeAtPosition,
            hints: Ok(Some(PointCandidates {
                candidates: Vec::new(),
                truncated: false,
            })),
        };
        apply_go_builtin_hint_budget_stop(&mut empty);
        assert!(empty.hints.unwrap().is_none());

        let state = RefCell::new(GoBuiltinHintState {
            cancelled: true,
            ..GoBuiltinHintState::default()
        });
        assert!(go_builtin_hint_is_cancelled(
            &state,
            &CancellationToken::new()
        ));
        assert!(matches!(
            cancelled_hint_refusal("from[0]".to_owned()),
            Unsupported::PointRefused {
                refusal: RefusalView::ProcedureUnavailable {
                    cause: NotAnalyzedCauseView::Cancelled,
                },
                ..
            }
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20730: await value endpoints must be bound only to a validated normal resume"
    )]
    fn flow_query_await_resume_fails_closed() {
        use brokk_bifrost_analysis::analyzer::semantic::{
            ControlContinuation, EvidenceId, SourceMappingId,
        };
        let suspend = ProgramPointId::new(1);
        let resume = ProgramPointId::new(2);
        let value = ValueId::new(3);
        let event =
            |effect| SemanticEvent::new(effect, SourceMappingId::new(0), EvidenceId::new(0));
        let suspend_event = event(SemanticEffect::AsyncSuspend {
            awaited: None,
            normal_resume: ControlContinuation::Target(resume),
            exceptional_resume: ControlContinuation::Absent,
        });
        let resume_event = |source, result| {
            event(SemanticEffect::AsyncResume {
                suspend: source,
                kind: AsyncResumeKind::Normal,
                result,
            })
        };
        let valid = [resume_event(suspend, Some(value))];
        fn run(
            events: &[SemanticEvent],
            expected: &[ValueId],
            resumed: Option<&[SemanticEvent]>,
        ) -> Result<ProgramPointId, ObservationStop> {
            await_value_resume("test", ProgramPointId::new(1), events, expected, |_| {
                resumed
            })
        }
        assert!(matches!(
            run(&[], &[value], Some(&valid)),
            Err(ObservationStop::NoValue(_))
        ));
        assert!(matches!(
            run(
                &[suspend_event.clone(), suspend_event.clone()],
                &[value],
                Some(&valid)
            ),
            Err(ObservationStop::Ambiguous(_, 2))
        ));
        assert!(matches!(
            run(std::slice::from_ref(&suspend_event), &[value], None),
            Err(ObservationStop::Incomplete(_, NotAnalyzedCause::Unknown))
        ));
        assert!(matches!(
            run(std::slice::from_ref(&suspend_event), &[value], Some(&[])),
            Err(ObservationStop::Incomplete(_, NotAnalyzedCause::Unknown))
        ));
        assert!(matches!(
            run(
                std::slice::from_ref(&suspend_event),
                &[value],
                Some(&[resume_event(ProgramPointId::new(9), Some(value))])
            ),
            Err(ObservationStop::Incomplete(_, NotAnalyzedCause::Unknown))
        ));
        assert!(matches!(
            run(
                std::slice::from_ref(&suspend_event),
                &[value],
                Some(&[valid[0].clone(), valid[0].clone()])
            ),
            Err(ObservationStop::Ambiguous(_, 2))
        ));
        assert!(matches!(
            run(
                std::slice::from_ref(&suspend_event),
                &[value],
                Some(&[resume_event(suspend, None)])
            ),
            Err(ObservationStop::NoValue(_))
        ));
        assert!(matches!(
            run(
                std::slice::from_ref(&suspend_event),
                &[ValueId::new(4)],
                Some(&valid)
            ),
            Err(ObservationStop::Incomplete(_, NotAnalyzedCause::Unknown))
        ));
        assert!(matches!(
            run(std::slice::from_ref(&suspend_event), &[], Some(&valid)),
            Err(ObservationStop::NoValue(_))
        ));
        assert!(matches!(
            run(
                std::slice::from_ref(&suspend_event),
                &[value, ValueId::new(4)],
                Some(&valid)
            ),
            Err(ObservationStop::Ambiguous(_, 2))
        ));
        assert!(matches!(run(&[suspend_event], &[value], Some(&valid)), Ok(id) if id == resume));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19920: an incomplete endpoint could have no incomplete witness hop or procedure reason"
    )]
    fn endpoint_only_witness_gap_has_a_typed_reason() {
        let path = (Vec::new(), HopQuality::new(true, false));
        assert_eq!(
            serde_json::to_value(witness_hop_reason(Some(&path))).unwrap(),
            serde_json::json!({"kind": "witness_hop", "proven": true, "complete": false})
        );
        let joined = HopQuality::new(true, false).join(HopQuality::new(false, true));
        assert!(joined.proven && joined.complete && !joined.is_certain());
        let path = (Vec::new(), joined);
        assert_eq!(
            serde_json::to_value(witness_hop_reason(Some(&path))).unwrap(),
            serde_json::json!({"kind": "witness_hop", "proven": true, "complete": false})
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19920: an earlier unproven carrier hid a proven carrier for the same user pair"
    )]
    fn carrier_selection_prefers_proven_and_preserves_ties() {
        let earlier = vec![(vec![], HopQuality::UNCERTAIN)];
        let proven = vec![(vec![], HopQuality::new(true, false))];
        let certain = vec![(vec![], HopQuality::CERTAIN)];
        assert!(better_carrier(&proven, &earlier));
        assert!(better_carrier(&certain, &proven));
        assert!(!better_carrier(&proven, &proven));
        assert!(!better_carrier(&earlier, &proven));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19920: flow_query selected an earlier unproven witness over a proven one"
    )]
    fn best_quality_path_prefers_proof_and_preserves_order_on_ties() {
        let paths = vec![
            (vec![], HopQuality::UNCERTAIN),
            (vec![], HopQuality::new(true, false)),
            (vec![], HopQuality::new(true, false)),
        ];
        assert!(std::ptr::eq(best_quality_path(&paths).unwrap(), &paths[1]));
        let certain = vec![
            (vec![], HopQuality::new(true, false)),
            (vec![], HopQuality::CERTAIN),
        ];
        assert!(std::ptr::eq(
            best_quality_path(&certain).unwrap(),
            &certain[1]
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17741: flow_query treated a Ruby literal block as an ordinary argument"
    )]
    fn ruby_block_is_not_a_flow_query_argument() {
        let positional = SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional);
        let block = SemanticCallArgument::direct(
            ValueId::new(1),
            ArgumentDomain::LanguageDefined("ruby.block".into()),
        );
        let args = [positional.clone(), block.clone()];
        assert_eq!(ordinary_call_arguments(&args), Some(&args[..1]));
        assert!(ordinary_call_arguments(&[block.clone(), positional]).is_none());
        assert!(ordinary_call_arguments(&[block.clone(), block.clone()]).is_none());
        let mut named_block = block;
        named_block.keyword = Some("block".into());
        assert!(ordinary_call_arguments(&[named_block]).is_none());
        let block_pass = SemanticCallArgument::direct(
            ValueId::new(3),
            ArgumentDomain::LanguageDefined("ruby.block_pass".into()),
        );
        assert!(ordinary_call_arguments(&[block_pass]).is_none());
        let other = SemanticCallArgument::direct(
            ValueId::new(2),
            ArgumentDomain::LanguageDefined("other".into()),
        );
        assert!(ordinary_call_arguments(&[other]).is_none());
    }
}

#[cfg(test)]
mod inline_call_result_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::{
        ActualBorrowKind, AllocationId, AllocationKind, AllocationSite, BackingStoreOffset,
        CallInvocationMode, CallSiteId, CallTargetDispatch, CallableTarget,
        CallableTargetResolution, ContentIdentity, ControlContinuation, DeclarationLocator,
        DeclarationSegment, DeclarationSegmentKind, Evidence, EvidenceId, ExecutionTiming,
        ProcedureId, ProcedureKind, ProgramPointSourceSite, SemanticCallSite, SemanticCapability,
        SemanticGap, SemanticGapDischarge, SemanticGapId, SemanticGapImpacts, SemanticGapKind,
        SemanticLanguage, SemanticRole, SemanticValue, SourceAnchor, SourceMapping,
        SourceMappingId, SourcePosition, SourceRevision, SourceSpan, StaticTypeClass,
        StructuralNodeIdentity, ValueUseKind, tree_sitter_adapter_capabilities,
    };
    use brokk_bifrost_analysis::test_support::{
        minimal_semantic_procedure, semantic_artifact_key_fixture,
    };
    use brokk_bifrost_core::analyzer::model::Language;

    #[derive(Clone, Copy)]
    enum ResultShape {
        Assignment,
        ValueFlow,
        Allocation,
        Gap,
        MultipleFlows,
        Void,
        OrdinaryCall,
        AliasFallback,
        ConflictingIdentity,
        OtherIdentity,
        SyntheticValue,
        Panic,
        GeneralAppend,
        NonGo,
        LargeEvents,
        LargeAllocations,
    }

    fn fixture(shape: ResultShape) -> (ProgramPointHandle, StructuralNodeIdentity, ValueId) {
        fixture_in_language(shape, Language::Go)
    }

    fn fixture_in_language(
        shape: ResultShape,
        language: Language,
    ) -> (ProgramPointHandle, StructuralNodeIdentity, ValueId) {
        let key = semantic_artifact_key_fixture(
            "inline-mount",
            if language == Language::Go {
                "inline.go"
            } else {
                "inline.py"
            },
            SemanticLanguage::Standard(language),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"inline-source"),
            },
            "go",
            "adapter",
            "ir",
            "configuration",
            "dependencies",
        );
        let anchor = SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(10, 0, 10)).unwrap(),
            0,
        );
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "run", anchor, 0).unwrap(),
        ])
        .unwrap();
        let locator = SemanticLocator::new(
            key.mount(),
            key.path().clone(),
            key.language(),
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        let mut parts =
            minimal_semantic_procedure(ProcedureId::new(0), locator, ProcedureKind::Function);
        let identity = StructuralNodeIdentity::new(key.revision().content(), 17);
        parts.source_mappings[0].ast_identity = Some(identity);
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let result = ValueId::new(0);
        let operand = ValueId::new(1);
        for id in [result, operand] {
            parts.values.push(SemanticValue {
                actual_borrow: ActualBorrowKind::Unknown,
                id,
                kind: if matches!(shape, ResultShape::OrdinaryCall) && id == operand {
                    SemanticValueKind::Callable
                } else {
                    SemanticValueKind::Temporary
                },
                source,
                evidence,
                static_type_class: StaticTypeClass::Unknown,
                static_type_origin: None,
            });
        }
        if matches!(
            shape,
            ResultShape::Assignment
                | ResultShape::ValueFlow
                | ResultShape::Allocation
                | ResultShape::Gap
                | ResultShape::MultipleFlows
                | ResultShape::OtherIdentity
                | ResultShape::SyntheticValue
                | ResultShape::GeneralAppend
        ) {
            parts.source_mappings.push(SourceMapping {
                id: SourceMappingId::new(1),
                locator: parts.source_mappings[0].locator.clone(),
                kind: if matches!(shape, ResultShape::SyntheticValue) {
                    SourceMappingKind::Synthetic
                } else {
                    SourceMappingKind::Exact
                },
                ast_identity: if matches!(shape, ResultShape::OtherIdentity) {
                    Some(StructuralNodeIdentity::new(key.revision().content(), 18))
                } else {
                    None
                },
            });
            for value in &mut parts.values {
                value.source = SourceMappingId::new(1);
            }
        }
        let point = ProgramPointId::new(0);
        let mut events = parts.points[0].events.to_vec();
        let mut event = |effect| {
            events.push(SemanticEvent::new(effect, source, evidence));
        };
        match shape {
            ResultShape::Assignment => event(SemanticEffect::Assignment {
                target: result,
                value: operand,
            }),
            ResultShape::ValueFlow => event(SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source: operand,
                target: result,
            }),
            ResultShape::Allocation => {
                parts.allocations.push(AllocationSite {
                    id: AllocationId::new(0),
                    point,
                    result,
                    kind: AllocationKind::Object,
                    source,
                    evidence,
                });
                event(SemanticEffect::Allocation {
                    allocation: AllocationId::new(0),
                });
            }
            ResultShape::Gap => {
                parts.gaps.push(SemanticGap {
                    id: SemanticGapId::new(0),
                    point,
                    subject: SemanticGapSubject::Value(result),
                    capability: SemanticCapability::Values,
                    impacts: SemanticGapImpacts::for_gap(
                        SemanticCapability::Values,
                        SemanticGapSubject::Value(result),
                    ),
                    kind: SemanticGapKind::Unknown,
                    budget: None,
                    discharge: SemanticGapDischarge::None,
                    dispatch: CallTargetDispatch::Unspecified,
                    detail: Arc::from("recover result is not modeled"),
                    source,
                    evidence,
                });
                event(SemanticEffect::Gap {
                    gap: SemanticGapId::new(0),
                });
            }
            ResultShape::MultipleFlows => {
                for target in [result, operand] {
                    event(SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source: result,
                        target,
                    });
                }
            }
            ResultShape::OtherIdentity | ResultShape::SyntheticValue => {
                event(SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: operand,
                    target: result,
                });
            }
            ResultShape::Panic => {
                parts.values[0].kind = SemanticValueKind::Exception;
                event(SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: operand,
                    target: result,
                });
                event(SemanticEffect::Throw {
                    value: Some(result),
                });
            }
            ResultShape::GeneralAppend => {
                let fresh = ValueId::new(2);
                parts.values.push(SemanticValue {
                    actual_borrow: ActualBorrowKind::Unknown,
                    id: fresh,
                    kind: SemanticValueKind::Temporary,
                    source,
                    evidence,
                    static_type_class: StaticTypeClass::Unknown,
                    static_type_origin: None,
                });
                parts.allocations.push(AllocationSite {
                    id: AllocationId::new(0),
                    point,
                    result: fresh,
                    kind: AllocationKind::Slice,
                    source,
                    evidence,
                });
                event(SemanticEffect::Allocation {
                    allocation: AllocationId::new(0),
                });
                event(SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::BackingStoreAlternative {
                        offset: BackingStoreOffset::Zero,
                        allocation: AllocationId::new(0),
                    },
                    source: operand,
                    target: result,
                });
            }
            ResultShape::Void => {}
            ResultShape::AliasFallback => {
                parts.source_mappings[0].kind = SourceMappingKind::Enclosing;
                parts.source_mappings[0].ast_identity = None;
                for (id, kind, ast_identity) in [
                    (1, SourceMappingKind::Exact, Some(identity)),
                    (2, SourceMappingKind::Exact, Some(identity)),
                ] {
                    parts.source_mappings.push(SourceMapping {
                        id: SourceMappingId::new(id),
                        locator: parts.source_mappings[0].locator.clone(),
                        kind,
                        ast_identity,
                    });
                    parts.evidence_rows.push(Evidence {
                        id: EvidenceId::new(id),
                        proof: ProofStatus::Proven,
                        completeness: EvidenceCompleteness::Complete,
                        sources: vec![SourceMappingId::new(id)].into_boxed_slice(),
                    });
                    parts.program_point_sources.push(ProgramPointSourceSite {
                        source: SourceMappingId::new(id),
                        evidence: EvidenceId::new(id),
                        point,
                    });
                }
                for value in &mut parts.values {
                    value.source = SourceMappingId::new(2);
                }
                event(SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: operand,
                    target: result,
                });
            }
            ResultShape::ConflictingIdentity => {
                parts.source_mappings[0].ast_identity =
                    Some(StructuralNodeIdentity::new(key.revision().content(), 18));
                parts.source_mappings.push(SourceMapping {
                    id: SourceMappingId::new(1),
                    locator: parts.source_mappings[0].locator.clone(),
                    kind: SourceMappingKind::Exact,
                    ast_identity: Some(identity),
                });
                parts.evidence_rows.push(Evidence {
                    id: EvidenceId::new(1),
                    proof: ProofStatus::Proven,
                    completeness: EvidenceCompleteness::Complete,
                    sources: vec![SourceMappingId::new(1)].into_boxed_slice(),
                });
                parts.program_point_sources.push(ProgramPointSourceSite {
                    source: SourceMappingId::new(1),
                    evidence: EvidenceId::new(1),
                    point,
                });
                event(SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: operand,
                    target: result,
                });
            }
            ResultShape::OrdinaryCall => {
                let call = CallSiteId::new(0);
                parts.call_sites.push(SemanticCallSite {
                    id: call,
                    point,
                    invocation_mode: CallInvocationMode::Ordinary,
                    execution_timing: ExecutionTiming::SameEvaluation,
                    callee: operand,
                    receiver: Some(operand),
                    member_selection: None,
                    arguments: Box::new([SemanticCallArgument::direct(
                        operand,
                        ArgumentDomain::Positional,
                    )]),
                    normal_results: Box::new([]),
                    result: Some(result),
                    thrown: None,
                    declared_targets: CallableTargetResolution::Proven(CallableTarget::Local(
                        ProcedureId::new(0),
                    )),
                    target_evidence: evidence,
                    normal_continuation: ControlContinuation::Target(ProgramPointId::new(1)),
                    exceptional_continuation: ControlContinuation::Target(ProgramPointId::new(2)),
                    source,
                    evidence,
                });
                event(SemanticEffect::Invoke { call_site: call });
                let mut normal_events = parts.points[1].events.to_vec();
                normal_events.push(SemanticEvent::new(
                        SemanticEffect::CallContinuation {
                            call_site: call,
                            kind: brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal,
                        },
                        source,
                        evidence,
                    ));
                parts.points[1].events = normal_events.into_boxed_slice();
                let mut exceptional_events = parts.points[2].events.to_vec();
                exceptional_events.push(SemanticEvent::new(
                        SemanticEffect::CallContinuation {
                            call_site: call,
                            kind: brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Exceptional,
                        },
                        source,
                        evidence,
                    ));
                parts.points[2].events = exceptional_events.into_boxed_slice();
            }
            ResultShape::NonGo => event(SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source: operand,
                target: result,
            }),
            ResultShape::LargeEvents => {
                for _ in 0..256 {
                    event(SemanticEffect::ValueUse {
                        kind: ValueUseKind::Dereference,
                        value: operand,
                    });
                }
                event(SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: operand,
                    target: result,
                });
            }
            ResultShape::LargeAllocations => {
                for ordinal in 0..257 {
                    let allocation = AllocationId::new(ordinal);
                    parts.allocations.push(AllocationSite {
                        id: allocation,
                        point,
                        result,
                        kind: AllocationKind::Object,
                        source,
                        evidence,
                    });
                    event(SemanticEffect::Allocation { allocation });
                }
            }
        }
        parts.points[0].events = events.into_boxed_slice();
        let artifact =
            SemanticArtifact::try_new(key, tree_sitter_adapter_capabilities().build(), vec![parts])
                .expect("validated inline result fixture");
        let procedure = Arc::new(artifact)
            .procedure_handle(ProcedureId::new(0))
            .expect("fixture procedure");
        let point = procedure.point_handle(point).expect("inline point");
        (point, identity, result)
    }

    fn canonical_mapping(point: &ProgramPointHandle) -> &SourceMapping {
        point
            .procedure()
            .semantics()
            .source_mapping(
                point
                    .procedure()
                    .semantics()
                    .point(point.id())
                    .expect("fixture point")
                    .source,
            )
            .expect("canonical fixture mapping")
    }

    fn endpoint_stop(
        point: ProgramPointHandle,
        selected_identity: StructuralNodeIdentity,
    ) -> ObservationStop {
        use brokk_bifrost_analysis::analyzer::{EmptyAnalyzer, TestProject};
        use brokk_bifrost_analysis::site_context::{
            SiteContext, SiteLocation, SiteValue, UnknownValueCause,
        };
        use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;

        let directory = tempfile::tempdir().expect("endpoint fixture directory");
        let workspace = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(Arc::new(TestProject::new(
            directory.path(),
            Language::Go,
        ))));
        let oracle =
            brokk_bifrost_analysis::analyzer::semantic::WorkspaceSemanticOracle::new(&workspace);
        let selected = Selected {
            result_index: None,
            label: "from[0]".to_owned(),
            selected: SelectedProgramPoint {
                identity: selected_identity,
                node_kind: NormalizedKind::Call,
                point,
                site: SiteContext {
                    site: SiteLocation::Source {
                        path: ProjectFile::new(directory.path().to_path_buf(), "inline.go"),
                        byte_range: 0..10,
                        start_line: 1,
                        start_column: 1,
                        end_line: 1,
                        end_column: 11,
                        text: "len(xs)".to_owned(),
                    },
                    role: SiteRole::Call,
                    value: SiteValue::Unknown(UnknownValueCause::NotConstant),
                },
            },
        };
        match observe_endpoints(
            &oracle,
            &[selected],
            &mut SemanticBudget::default(),
            &CancellationToken::new(),
        )
        .expect("endpoint observation")
        {
            Ok(_) => panic!("endpoint unexpectedly produced a value"),
            Err(stop) => stop,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22431: inline call results were not observable without a SemanticCallSite"
    )]
    fn inline_result_shapes_and_operand_selection_are_sound() {
        let cancel = CancellationToken::default();
        for shape in [
            ResultShape::Assignment,
            ResultShape::ValueFlow,
            ResultShape::Allocation,
            ResultShape::Gap,
        ] {
            let (point, _identity, result) = fixture(shape);
            assert_eq!(
                inline_call_result_values(
                    point.procedure().semantics(),
                    point.id(),
                    canonical_mapping(&point),
                    &cancel,
                )
                .expect("inline result observation"),
                vec![result]
            );
            assert!(matches_value_flow_operand(
                &SiteRole::Call,
                Some(0),
                &point,
                &cancel
            ));
            assert!(!matches_value_flow_operand(
                &SiteRole::Call,
                Some(1),
                &point,
                &cancel
            ));
            assert!(!matches_value_flow_operand(
                &SiteRole::Value,
                Some(0),
                &point,
                &cancel
            ));
            assert!(!matches_value_flow_operand(
                &SiteRole::Argument {
                    index: 0,
                    name: None,
                },
                None,
                &point,
                &cancel
            ));
            assert!(!matches_value_flow_operand(
                &SiteRole::Receiver,
                None,
                &point,
                &cancel
            ));
        }

        let (append, _identity, result) = fixture(ResultShape::GeneralAppend);
        assert_eq!(
            inline_call_result_values(
                append.procedure().semantics(),
                append.id(),
                canonical_mapping(&append),
                &cancel,
            )
            .expect("general append observation"),
            vec![result]
        );
        assert!(matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &append,
            &cancel
        ));

        let (panic, _identity, _) = fixture(ResultShape::Panic);
        assert!(
            inline_call_result_values(
                panic.procedure().semantics(),
                panic.id(),
                canonical_mapping(&panic),
                &cancel,
            )
            .expect("panic observation")
            .is_empty()
        );
        assert!(!matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &panic,
            &cancel
        ));

        for shape in [ResultShape::OtherIdentity, ResultShape::SyntheticValue] {
            let (point, _identity, _) = fixture(shape);
            assert!(
                inline_call_result_values(
                    point.procedure().semantics(),
                    point.id(),
                    canonical_mapping(&point),
                    &cancel,
                )
                .expect("inline result observation")
                .is_empty()
            );
            assert!(!matches_value_flow_operand(
                &SiteRole::Call,
                Some(0),
                &point,
                &cancel
            ));
        }

        let (multiple, _identity, _) = fixture(ResultShape::MultipleFlows);
        assert_eq!(
            inline_call_result_values(
                multiple.procedure().semantics(),
                multiple.id(),
                canonical_mapping(&multiple),
                &cancel,
            )
            .expect("multiple result observation")
            .len(),
            2
        );
        assert!(!matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &multiple,
            &cancel
        ));
        assert!(!matches_value_flow_operand(
            &SiteRole::Call,
            Some(1),
            &multiple,
            &cancel
        ));

        let (aliased, identity, _) = fixture(ResultShape::AliasFallback);
        assert_eq!(
            canonical_mapping(&aliased).kind,
            SourceMappingKind::Enclosing
        );
        assert!(!matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &aliased,
            &cancel
        ));
        assert!(matches!(
            endpoint_stop(aliased, identity),
            ObservationStop::NoValue(_)
        ));

        let (conflicting, selected_identity, _) = fixture(ResultShape::ConflictingIdentity);
        assert_ne!(
            canonical_mapping(&conflicting).ast_identity,
            Some(selected_identity)
        );
        assert!(matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &conflicting,
            &cancel
        ));
        assert!(matches!(
            endpoint_stop(conflicting, selected_identity),
            ObservationStop::NoValue(_)
        ));

        let (void, _identity, _) = fixture(ResultShape::Void);
        assert!(
            inline_call_result_values(
                void.procedure().semantics(),
                void.id(),
                canonical_mapping(&void),
                &cancel,
            )
            .expect("void observation")
            .is_empty()
        );
        assert!(!matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &void,
            &cancel
        ));
        assert!(matches_value_flow_operand(
            &SiteRole::Call,
            None,
            &void,
            &cancel
        ));

        let (ordinary, _, result) = fixture(ResultShape::OrdinaryCall);
        assert_eq!(
            ordinary.procedure().semantics().call_sites()[0].result,
            Some(result)
        );
        assert!(matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &ordinary,
            &cancel
        ));
        assert!(matches_value_flow_operand(
            &SiteRole::Argument {
                index: 0,
                name: None,
            },
            None,
            &ordinary,
            &cancel
        ));
        assert!(matches_value_flow_operand(
            &SiteRole::Receiver,
            None,
            &ordinary,
            &cancel
        ));

        let (python, _, _) = fixture_in_language(ResultShape::NonGo, Language::Python);
        assert!(!matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &python,
            &cancel
        ));

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let (point, _identity, _) = fixture(ResultShape::ValueFlow);
        assert!(
            inline_call_result_values(
                point.procedure().semantics(),
                point.id(),
                canonical_mapping(&point),
                &cancelled,
            )
            .is_none()
        );
        assert!(point_invocations(point.procedure().semantics(), point.id(), &cancelled).is_none());
        assert!(!matches_value_flow_operand(
            &SiteRole::Call,
            Some(0),
            &point,
            &cancelled
        ));

        let (large_events, _, _) = fixture(ResultShape::LargeEvents);
        let event_cancellation = CancellationToken::cancel_after_checks_for_test(2);
        assert!(
            inline_call_result_values(
                large_events.procedure().semantics(),
                large_events.id(),
                canonical_mapping(&large_events),
                &event_cancellation,
            )
            .is_none()
        );
        assert!(event_cancellation.cancel_after_checks_tripped_for_test());

        let (large_allocations, _, _) = fixture(ResultShape::LargeAllocations);
        let allocation_cancellation = CancellationToken::cancel_after_checks_for_test(3);
        assert!(
            inline_call_result_values(
                large_allocations.procedure().semantics(),
                large_allocations.id(),
                canonical_mapping(&large_allocations),
                &allocation_cancellation,
            )
            .is_none()
        );
        assert!(allocation_cancellation.cancel_after_checks_tripped_for_test());
    }
}
