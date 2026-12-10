use crate::{CodeQueryExecutionMode, structural::results::*};
use serde::Serialize;
/// Stable, versioned explanation of a parsed query and its selected plan.
///
/// This is a projection rather than the serialization of the executor's
/// internal arenas. Plan-local IDs are meaningful only within one report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryExplain {
    pub format: &'static str,
    pub query_schema_version: u64,
    pub parsed_query: serde_json::Value,
    pub logical_plan: CodeQueryLogicalPlan,
    pub physical_plan: CodeQueryPhysicalPlan,
    pub scheduling: CodeQueryExplainScheduling,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryLogicalPlan {
    pub root: u32,
    pub nodes: Vec<CodeQueryLogicalNode>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryLogicalNode {
    pub id: u32,
    pub operation: CodeQueryLogicalOperation,
    pub output_kind: &'static str,
    /// Ordered logical dependencies. Repeated IDs preserve authored branch
    /// occurrences that share one logical DAG node.
    pub dependencies: Vec<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CodeQueryLogicalOperation {
    Seed {
        seed: serde_json::Value,
    },
    OccurrenceSeed {
        seed: serde_json::Value,
    },
    ScopeSeed {
        seed: serde_json::Value,
    },
    BindingSeed {
        seed: serde_json::Value,
    },
    GenerationSiteSeed {
        seed: serde_json::Value,
    },
    ExportSeed {
        seed: serde_json::Value,
    },
    PathSeed {
        seed: serde_json::Value,
    },
    DependencyEvidenceSeed {
        seed: serde_json::Value,
    },
    ConfigurationFactsSeed {
        seed: serde_json::Value,
    },
    Step {
        step: serde_json::Value,
    },
    Set {
        op: &'static str,
    },
    Correlate {
        relation: serde_json::Value,
    },
    RequireBoth,
    Join {
        join_kind: &'static str,
        on: [String; 2],
    },
    CallReachability {
        sinks: serde_json::Value,
        depth: Option<usize>,
    },
    Limit {
        count: usize,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryPhysicalPlan {
    pub root: u32,
    pub nodes: Vec<CodeQueryPhysicalNode>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryPhysicalNode {
    pub id: u32,
    pub logical_node: u32,
    pub operator: CodeQueryPhysicalOperator,
    pub output_kind: &'static str,
    pub dependencies: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_request: Option<CodeQuerySemanticRequest>,
}
/// Semantic IR facets a physical query operator must access when executed.
///
/// Explain mode publishes this request without constructing a semantic
/// artifact. Every field is explicit so clients can distinguish procedure-only
/// lookup from point or control-edge traversal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQuerySemanticRequest {
    pub procedures: bool,
    pub dispatch: bool,
    pub program_points: bool,
    pub control_edges: bool,
    pub switch_facts: bool,
    pub typestate: bool,
    pub value_flow: bool,
    pub taint: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeQueryPhysicalOperator {
    SeedScan,
    OccurrenceScan,
    ScopeScan,
    BindingScan,
    GenerationSiteScan,
    ExportScan,
    PathScan,
    ConfigurationFactsScan,
    DependencyEvidenceScan,
    PipelineStep,
    SequentialUnion,
    ParallelUnion,
    SequentialIntersection,
    SequentialExcept,
    CrossDomainCorrelate,
    CrossDomainRequireBoth,
    KeyedJoin,
    CallReachability,
    Limit,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryExplainScheduling {
    pub policy: CodeQuerySchedulingPolicy,
    pub selected: CodeQuerySelectedScheduling,
    pub max_concurrency: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeQuerySchedulingPolicy {
    Auto,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeQuerySelectedScheduling {
    Sequential,
    Parallel,
}
impl CodeQueryExplain {
    pub const FORMAT: &'static str = "bifrost_code_query_explain/v1";
}
/// Stable, versioned result and observations from one profiled query execution.
///
/// The ordinary query result is nested unchanged. Every other field is an
/// explicit projection so internal profiler evolution does not silently alter
/// the supported serialized contract.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct CodeQueryProfile {
    pub format: &'static str,
    pub result: CodeQueryResult,
    pub explain: CodeQueryExplain,
    pub timings_ns: CodeQueryProfileTimings,
    /// Whole-request timings collected by an MCP transport. Core execution
    /// leaves these values at zero.
    pub request_timings_ns: CodeQueryProfileRequestTimings,
    pub work: CodeQueryProfileWork,
    pub cache_layers: Vec<CodeQueryProfileCacheLayer>,
    pub access_path: CodeQueryAccessPathProfile,
    pub scheduling: CodeQueryProfileScheduling,
    pub operators: Vec<CodeQueryOperatorObservation>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryAccessPathProfile {
    pub selected: String,
    pub representation_version: u32,
    pub estimated_provider_files: u64,
    pub scoped_files: u64,
    pub scoped_fact_nodes: u64,
    pub admitted_fact_nodes: u64,
    pub candidate_files: u64,
    pub candidate_facts: u64,
    pub selected_terms: Vec<CodeQueryAccessPathTermProfile>,
    pub source_verification_required: bool,
    pub cache_ready_lookups: u64,
    pub materialized_files: u64,
    pub materialized_fact_nodes: u64,
    pub inspected_source_bytes: u64,
    pub examined_fact_nodes: u64,
    pub index_lookups: u64,
    pub index_hits: u64,
    pub index_misses: u64,
    pub index_builds: u64,
    pub index_waits: u64,
    pub index_wait_ns: u64,
    pub index_cancelled: u64,
    pub index_unavailable: u64,
    pub index_over_budget: u64,
    pub scan_fallbacks: u64,
    /// Lookups that fell back because an optional index build for the same content was already running.
    pub index_build_in_flight_fallbacks: u64,
    pub index_build_files: u64,
    pub index_build_source_bytes: u64,
    pub index_build_fact_nodes: u64,
    pub index_build_facts_bytes: u64,
    pub index_build_ns: u64,
    pub retained_bytes: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryAccessPathTermProfile {
    pub label: String,
    pub candidate_facts: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryProfileTimings {
    pub planning: u64,
    pub execution: u64,
    pub rendering: u64,
    pub total: u64,
}
/// Whole-request timing collected by a transport around CodeQuery execution.
///
/// `workspace_ready` includes snapshot acquisition and any wait for a deferred
/// workspace build. `preparation` covers the remaining request setup before
/// input decoding. Core CodeQuery timings remain in `timings_ns`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryProfileRequestTimings {
    /// Time from MCP request acceptance until analyzer execution starts.
    pub transport_queue_wait: u64,
    /// Time from MCP request acceptance until the deferred workspace is ready.
    pub workspace_readiness_wait: u64,
    /// Time spent waiting for an analyzer execution slot after workspace readiness.
    pub analyzer_admission_wait: u64,
    pub workspace_ready: u64,
    pub preparation: u64,
    pub input_decode: u64,
    pub query_execution: u64,
    pub rendering_serialization: u64,
    pub total: u64,
}
/// Budget-accounted work. These counters can saturate at `u64::MAX`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryProfileWork {
    pub scanned_files: u64,
    pub scanned_source_bytes: u64,
    pub fact_nodes: u64,
    pub pipeline_rows: u64,
    pub examined_references: u64,
    pub provenance_steps: u64,
    pub import_files_resolved: u64,
    pub import_edges_resolved: u64,
    pub semantic: CodeQuerySemanticWork,
}
/// Deterministically ordered, semantically named cache-layer observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(tag = "layer", rename_all = "snake_case")]
pub enum CodeQueryProfileCacheLayer {
    SeedResult {
        metrics: CodeQueryProfileCacheCounters,
    },
    SeedStructuralFacts {
        metrics: CodeQueryStructuralFactsCacheCounters,
    },
    InboundReference {
        metrics: CodeQueryProfileCacheCounters,
    },
    OutboundReference {
        metrics: CodeQueryProfileCacheCounters,
    },
    IncomingCall {
        metrics: CodeQueryProfileCacheCounters,
    },
    OutgoingCall {
        metrics: CodeQueryProfileCacheCounters,
    },
    ImportForward {
        metrics: CodeQueryProfileCacheCounters,
    },
    ImportReverse {
        metrics: CodeQueryProfileCacheCounters,
    },
    DirectImportTopology {
        metrics: CodeQueryDerivedLayerCacheCounters,
    },
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryProfileCacheCounters {
    pub kind: CodeQueryCacheMetricsKind,
    pub lookups: u64,
    pub hits: u64,
    pub misses: u64,
    pub builds: u64,
    pub waits: u64,
    pub wait_ns: u64,
    pub complete_hits: u64,
    pub incomplete_hits: u64,
    pub complete_builds: u64,
    pub incomplete_builds: u64,
    pub unknown_outcomes: u64,
    pub replayed_items: u64,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryDerivedLayerCacheCounters {
    pub kind: CodeQueryCacheMetricsKind,
    pub lookups: u64,
    pub hits: u64,
    pub misses: u64,
    pub builds: u64,
    pub waits: u64,
    pub wait_ns: u64,
    pub complete_hits: u64,
    pub incomplete_hits: u64,
    pub complete_builds: u64,
    pub incomplete_builds: u64,
    pub unknown_outcomes: u64,
    pub replayed_items: u64,
    pub cancelled: u64,
    pub unavailable: u64,
    pub over_budget: u64,
    pub fallbacks: u64,
    pub build_files: u64,
    pub build_edges: u64,
    pub build_ns: u64,
    pub retained_bytes: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryStructuralFactsCacheCounters {
    pub kind: CodeQueryCacheMetricsKind,
    pub lookups: u64,
    pub memory_hits: u64,
    pub persisted_hydrations: u64,
    pub extractions: u64,
    pub unavailable: u64,
    pub unknown_outcomes: u64,
    pub replayed_files: u64,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeQueryCacheMetricsKind {
    #[default]
    CompleteValue,
    StructuralFacts,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryProfileScheduling {
    pub peak_concurrency: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounded_dispatch: Option<CodeQueryBoundedDispatchProfile>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryBoundedDispatchProfile {
    pub worker_limit: usize,
    pub workers_spawned: usize,
    pub tasks_enqueued: usize,
    pub tasks_started: usize,
    pub tasks_completed: usize,
    pub tasks_observed_cancelled_before_start: usize,
    pub queue_wait_ns: u64,
    pub budget_wait_ns: u64,
    pub coordinator_wait_ns: u64,
    pub dispatch_overhead_ns: u64,
    pub peak_concurrency: usize,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryOperatorObservation {
    pub node: u32,
    pub branch: Vec<usize>,
    pub operator: CodeQueryPhysicalOperator,
    pub disposition: CodeQueryOperatorDisposition,
    pub timings_ns: CodeQueryOperatorTimings,
    pub input_rows: usize,
    pub rows_visited: usize,
    pub relation_expansions: usize,
    pub rows_discarded: Option<usize>,
    pub output_rows: usize,
    pub temporary_capacity_bytes_lower_bound: u64,
    pub work: CodeQueryProfileWork,
    pub cache_layers: Vec<CodeQueryProfileCacheLayer>,
    pub terminations: Vec<CodeQueryOperatorTermination>,
    pub operator_truncated: bool,
    pub result_truncated: bool,
    pub result_cancelled: bool,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct CodeQueryOperatorTimings {
    pub elapsed: u64,
    pub total: u64,
    pub dependency_execution: u64,
    pub dependency_wait: u64,
    pub merge: u64,
    pub scheduling_overhead: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeQueryOperatorDisposition {
    Completed,
    Skipped,
    Cancelled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeQueryOperatorTermination {
    CancellationBeforeWork,
    CancellationDuringWork,
    DependencyCancelled,
    DependencyPipelineHalted,
    EmptyOperand,
    TerminalCap,
    ResultLimit,
    ExecutionBudget,
    PipelineBudget,
    ImportGraphBudget,
    AnalysisLimit,
    UnsupportedAnalysis,
    AnalysisIncomplete,
}
impl CodeQueryProfile {
    pub const FORMAT: &'static str = "bifrost_code_query_profile/v2";

    /// Render the profile observation that follows the query result text.
    pub fn render_footer(&self) -> String {
        format!(
            "\nCodeQuery profile: planning {} ns; execution {} ns; rendering {} ns; total {} ns; {} operator{}; peak concurrency {}.\n",
            self.timings_ns.planning,
            self.timings_ns.execution,
            self.timings_ns.rendering,
            self.timings_ns.total,
            self.operators.len(),
            if self.operators.len() == 1 { "" } else { "s" },
            self.scheduling.peak_concurrency,
        )
    }
}
/// The supported `query_code` response selected by the root execution mode.
///
/// The enum is deliberately untagged so the default `results` variant retains
/// the exact existing serialized `CodeQueryResult` shape. Versioned `format`
/// fields discriminate the two report variants.
#[derive(Debug, Serialize, schemars::JsonSchema)]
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
                rendered.push_str(&profile.render_footer());
                rendered
            }
        }
    }
}
impl Default for CodeQueryStructuralFactsCacheCounters {
    fn default() -> Self {
        Self {
            kind: CodeQueryCacheMetricsKind::StructuralFacts,
            lookups: 0,
            memory_hits: 0,
            persisted_hydrations: 0,
            extractions: 0,
            unavailable: 0,
            unknown_outcomes: 0,
            replayed_files: 0,
        }
    }
}
