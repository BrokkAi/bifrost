//! Typed operands a call-reachability continuation consumes instead of
//! re-executing: validated source products and portable sink endpoints.

use super::unit_results::UnitExecutionResult;
use crate::engine::handle::BackendBox;
use crate::query::{CodeQuery, CodeQueryExecutionMode, CodeQueryPlan, CodeQueryResultDetail};
use crate::structural::results::*;
use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The identity of an operand plan: its canonical, limit-free query JSON.
#[doc(hidden)]
pub fn operand_key(plan: &CodeQueryPlan) -> String {
    serde_json::to_string(&operand_query(plan).to_canonical_query_plan_json())
        .expect("canonical plans are JSON")
}

fn operand_query(plan: &CodeQueryPlan) -> CodeQuery {
    CodeQuery {
        schema_version: 1,
        plan: plan.clone(),
        limit: usize::MAX,
        result_detail: CodeQueryResultDetail::Full,
        execution_mode: CodeQueryExecutionMode::Results,
    }
}

/// The exact site a sink endpoint names: path, byte span, optional target id.
#[doc(hidden)]
pub type SelectedSiteKey = (String, usize, usize, Option<String>);

#[doc(hidden)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkProvenance {
    pub branches: Vec<Vec<usize>>,
    pub incomplete: bool,
}

#[doc(hidden)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkEndpoint {
    pub site: SelectedSiteKey,
    pub provenance: SinkProvenance,
}

/// Portable sink endpoints and provenance; no analyzer handles or file facts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallReachabilitySinkProduct {
    #[serde(
        serialize_with = "serialize_operand_result",
        deserialize_with = "deserialize_operand_result"
    )]
    pub result: UnitExecutionResult,
    #[doc(hidden)]
    pub endpoints: Vec<SinkEndpoint>,
}

impl CallReachabilitySinkProduct {
    /// Only endpoint membership and contributing provenance are consumed by
    /// the continuation. Rendered selector rows may carry blob-local AST ids
    /// unrelated to that membership; they are not an output dependency.
    pub fn output_binding(&self) -> serde_json::Value {
        let mut result = self.result.clone();
        result.rows.clear();
        result.work = Default::default();
        result.budgeted_work = Default::default();
        #[derive(Serialize)]
        struct Binding<'a> {
            endpoints: &'a [SinkEndpoint],
            #[serde(serialize_with = "serialize_operand_result")]
            result: &'a UnitExecutionResult,
        }
        serde_json::to_value(Binding {
            endpoints: &self.endpoints,
            result: &result,
        })
        .expect("typed endpoint output is JSON")
    }

    /// Stored endpoint order is part of the binary-search correlation contract.
    pub fn has_valid_endpoint_order(&self) -> bool {
        self.endpoints
            .windows(2)
            .all(|pair| pair[0].site <= pair[1].site)
    }
}

/// Query-local typed inputs. Cloning a scope shares this one owned set, never
/// copies workspace facts into each continuation and never forwards operand reads.
#[derive(Debug, Default)]
pub struct CallReachabilityOperands {
    #[doc(hidden)]
    sources: BTreeMap<String, PreparedReachabilitySource>,
    #[doc(hidden)]
    pub sinks: BTreeMap<String, Arc<CallReachabilitySinkProduct>>,
}

/// A validated source operand: its native rows (backend state), their typed
/// public projection, and the budget that admitted them.
#[doc(hidden)]
#[derive(Debug)]
pub struct PreparedReachabilitySource {
    /// The executor's retained plan execution, rows and reservation.
    execution: BackendBox,
    pub result: UnitExecutionResult,
    pub budget: Arc<ExecutionMemoryBudget>,
}

impl CallReachabilityOperands {
    pub fn insert_sink(&mut self, plan: &CodeQueryPlan, product: Arc<CallReachabilitySinkProduct>) {
        self.sinks.insert(operand_key(plan), product);
    }
}

// Public diagnostics deliberately discard execution provenance on decoding.
// A typed operand receipt must preserve it separately, just like the existing
// set-prefix envelope, so memo replay has the same output digest as a fresh run.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OperandDiagnosticCause {
    Content,
    ConfiguredCap,
    Cancelled,
    Budget,
    Snapshot,
    Provider,
}

#[doc(hidden)]
pub fn serialize_operand_result<S: serde::Serializer>(
    rows: &UnitExecutionResult,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Envelope<'a> {
        rows: &'a UnitExecutionResult,
        causes: Vec<OperandDiagnosticCause>,
    }
    let causes = rows
        .diagnostics
        .iter()
        .map(|diagnostic| match diagnostic.incompleteness {
            Incompleteness::Content => OperandDiagnosticCause::Content,
            Incompleteness::ConfiguredCap => OperandDiagnosticCause::ConfiguredCap,
            Incompleteness::Operational(cause) => match cause {
                DiagnosticExecutionCause::Cancelled => OperandDiagnosticCause::Cancelled,
                DiagnosticExecutionCause::Budget => OperandDiagnosticCause::Budget,
                DiagnosticExecutionCause::Snapshot => OperandDiagnosticCause::Snapshot,
                DiagnosticExecutionCause::Provider => OperandDiagnosticCause::Provider,
            },
        })
        .collect();
    Envelope { rows, causes }.serialize(serializer)
}

#[doc(hidden)]
pub fn deserialize_operand_result<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<UnitExecutionResult, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        rows: UnitExecutionResult,
        causes: Vec<OperandDiagnosticCause>,
    }
    let mut envelope = Envelope::deserialize(deserializer)?;
    if envelope.rows.diagnostics.len() != envelope.causes.len() {
        return Err(serde::de::Error::custom(
            "operand diagnostic cause count differs",
        ));
    }
    for (diagnostic, cause) in envelope.rows.diagnostics.iter_mut().zip(envelope.causes) {
        diagnostic.incompleteness = match cause {
            OperandDiagnosticCause::Content => Incompleteness::Content,
            OperandDiagnosticCause::ConfiguredCap => Incompleteness::ConfiguredCap,
            OperandDiagnosticCause::Cancelled => {
                Incompleteness::Operational(DiagnosticExecutionCause::Cancelled)
            }
            OperandDiagnosticCause::Budget => {
                Incompleteness::Operational(DiagnosticExecutionCause::Budget)
            }
            OperandDiagnosticCause::Snapshot => {
                Incompleteness::Operational(DiagnosticExecutionCause::Snapshot)
            }
            OperandDiagnosticCause::Provider => {
                Incompleteness::Operational(DiagnosticExecutionCause::Provider)
            }
        };
    }
    Ok(envelope.rows)
}

use super::intersect_prefix::{CorruptIntersectProduct, IntersectPrefixProduct};
/// One source file's native rows and their typed public projection. Native
/// values are hydrated only after the unit's ordinary read receipts validate.
#[derive(Debug)]
pub struct CallReachabilitySourceProduct {
    pub result: UnitExecutionResult,
    #[doc(hidden)]
    native: IntersectPrefixProduct,
}

impl CallReachabilitySourceProduct {
    /// Keep hydrated native rows charged until preparation and continuation finish.
    pub fn reserve_decoded_rows(
        &mut self,
        budget: Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded> {
        self.native.reserve_decoded_rows(budget)
    }

    /// Retain only this operand's validated input receipts for hydration.
    pub fn set_reads(&mut self, reads: &[brokk_bifrost_analysis::analyzer::read_ledger::ReadKey]) {
        self.native.reads = reads.to_vec();
        self.native.completion = self.result.completion.clone();
    }
}

impl CallReachabilitySourceProduct {
    pub fn encode(
        &self,
        plan: &CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        crate::engine::engine().call_reachability_source_encode(
            crate::engine::BackendAccess::new(),
            self,
            plan,
        )
    }
}

impl CallReachabilitySourceProduct {
    #[allow(clippy::too_many_arguments)]
    pub fn decode(
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<Self, CorruptIntersectProduct> {
        crate::engine::engine().call_reachability_source_decode(
            crate::engine::BackendAccess::new(),
            analyzer,
            workspace,
            limits,
            plan,
            seed,
            reads,
            encoded,
        )
    }
}

impl CallReachabilityOperands {
    pub fn insert_source(&mut self, plan: &CodeQueryPlan, product: CallReachabilitySourceProduct) {
        crate::engine::engine().call_reachability_operands_insert_source(
            crate::engine::BackendAccess::new(),
            self,
            plan,
            product,
        );
    }
}

use brokk_bifrost_analysis::analyzer::{IAnalyzer, ProjectFile, WorkspaceAnalyzer};
use brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded;

impl CallReachabilitySourceProduct {
    #[doc(hidden)]
    pub fn from_backend_parts(
        _access: crate::engine::BackendAccess,
        result: UnitExecutionResult,
        native: IntersectPrefixProduct,
    ) -> Self {
        Self { result, native }
    }
    #[doc(hidden)]
    pub fn native(&self, _access: crate::engine::BackendAccess) -> &IntersectPrefixProduct {
        &self.native
    }
    #[doc(hidden)]
    pub fn into_parts(
        self,
        _access: crate::engine::BackendAccess,
    ) -> (UnitExecutionResult, IntersectPrefixProduct) {
        (self.result, self.native)
    }
}
impl PreparedReachabilitySource {
    #[doc(hidden)]
    pub fn new(
        _access: crate::engine::BackendAccess,
        execution: BackendBox,
        result: UnitExecutionResult,
        budget: Arc<ExecutionMemoryBudget>,
    ) -> Self {
        Self {
            execution,
            result,
            budget,
        }
    }
    #[doc(hidden)]
    pub fn execution(&self) -> &BackendBox {
        &self.execution
    }
}
impl CallReachabilityOperands {
    #[doc(hidden)]
    pub fn sources(&self) -> &BTreeMap<String, PreparedReachabilitySource> {
        &self.sources
    }
    #[doc(hidden)]
    pub fn insert_prepared_source(
        &mut self,
        _access: crate::engine::BackendAccess,
        key: String,
        source: PreparedReachabilitySource,
    ) {
        self.sources.insert(key, source);
    }
}
