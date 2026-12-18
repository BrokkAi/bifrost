//! Continuation results and their public row projections.
use super::detailed_result::DetailedCodeQueryResult;
use super::unit_results::{MergedUnitRows, SelectorUnitExecution, UnitExecutionResult};
use super::unit_rows::{UnitRowEvidence, UnitRowItem};
use crate::engine::{engine, handle::BackendBox};
use crate::query::CodeQuery;
use crate::structural::results::*;
use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;
// Continuations execute the whole plan, not flattened union leaves.
fn ordinary_plan_step_output_caps(
    query: &CodeQuery,
) -> Vec<Option<super::unit_limits::StepOutputCap>> {
    engine().ordinary_plan_step_output_caps(query)
}
/// A continuation either yields a complete detailed answer or withholds it.
/// An incomplete prefix never contributes a partial intersect membership.
#[derive(Debug)]
pub struct QueryContinuationResult<T> {
    pub detailed: Option<T>,
    pub gap_sites: GapSiteAccumulator<CodeQueryDiagnosticCode>,
    pub completion: CodeQueryCompletion,
    pub depth_bound_status: Option<DepthBoundStatus>,
    pub diagnostics: QueryDiagnostics,
    pub work: CodeQueryExecutionWork,
    pub budgeted_work: CodeQueryBudgetedWork,
    /// The prefixes' and the suffix execution's joined reuse verdict.
    pub reuse: ReuseVerdict,
}

pub type CodeQueryContinuationResult = QueryContinuationResult<DetailedCodeQueryResult>;
pub type IntersectContinuationResult = QueryContinuationResult<DetailedCodeQueryResult>;
pub type SelectorContinuationResult = QueryContinuationResult<SelectorUnitExecution>;

impl SelectorContinuationResult {
    pub fn into_merged_rows(self, query: &CodeQuery) -> MergedUnitRows {
        let reuse = self.reuse;
        match self.detailed {
            Some(executed) => {
                let mut detailed = executed.detailed;
                detailed.result.results.clear();
                detailed.evidence.clear();
                let mut unit = executed.unit;
                unit.release_selector_detail_charge();
                unit.gap_sites.merge(self.gap_sites);
                let (items, evidence) = unit
                    .rows
                    .into_iter()
                    .map(|row| (row.item, row.evidence))
                    .unzip();
                MergedUnitRows {
                    gap_receipt: unit.gap_receipt,
                    gap_sites: unit.gap_sites,
                    items,
                    evidence,
                    work: detailed.work,
                    budgeted_work: detailed.budgeted_work,
                    diagnostics: detailed.result.diagnostics.into_semantic(),
                    truncated: detailed.result.truncated,
                    depth_bound_status: detailed.result.depth_bound_status,
                    fair_share_divisor: 1,
                    step_output_caps: ordinary_plan_step_output_caps(query),
                    reuse,
                    memory_reservation: unit.memory_reservation,
                    owner_reservation: None,
                }
            }
            None => MergedUnitRows {
                gap_receipt: GapReceipt::Gap(GapAttribution::Unknown),
                gap_sites: self.gap_sites,
                items: Vec::new(),
                evidence: Vec::new(),
                work: self.work,
                budgeted_work: self.budgeted_work,
                diagnostics: self.diagnostics.into_semantic(),
                truncated: true,
                depth_bound_status: self.depth_bound_status,
                fair_share_divisor: 1,
                step_output_caps: ordinary_plan_step_output_caps(query),
                reuse,
                memory_reservation: None,
                owner_reservation: None,
            },
        }
    }
}

impl IntersectContinuationResult {
    /// Project the once-executed suffix into the existing policy merge port.
    /// A withheld continuation carries no rows and remains incomplete.
    pub fn into_merged_rows(self, query: &CodeQuery) -> MergedUnitRows {
        let reuse = self.reuse;
        match self.detailed {
            Some(mut detailed) => {
                detailed.gap_sites.merge(self.gap_sites);
                MergedUnitRows {
                    gap_receipt: detailed.gap_receipt,
                    gap_sites: detailed.gap_sites,
                    items: detailed
                        .result
                        .results
                        .iter()
                        .map(UnitRowItem::project)
                        .collect(),
                    evidence: detailed
                        .evidence
                        .iter()
                        .map(UnitRowEvidence::project)
                        .collect(),
                    work: detailed.work,
                    budgeted_work: detailed.budgeted_work,
                    diagnostics: detailed.result.diagnostics.into_semantic(),
                    truncated: detailed.result.truncated,
                    depth_bound_status: detailed.result.depth_bound_status,
                    fair_share_divisor: 1,
                    step_output_caps: ordinary_plan_step_output_caps(query),
                    reuse,
                    memory_reservation: None,
                    owner_reservation: None,
                }
            }
            None => MergedUnitRows {
                gap_receipt: GapReceipt::Gap(GapAttribution::Unknown),
                gap_sites: self.gap_sites,
                items: Vec::new(),
                evidence: Vec::new(),
                work: self.work,
                budgeted_work: self.budgeted_work,
                diagnostics: self.diagnostics.into_semantic(),
                truncated: true,
                depth_bound_status: self.depth_bound_status,
                fair_share_divisor: 1,
                step_output_caps: ordinary_plan_step_output_caps(query),
                reuse,
                memory_reservation: None,
                owner_reservation: None,
            },
        }
    }
}

/// A caller-certified complete, empty operand-zero result for every seed.
/// Its rows have no set members; only physical work and diagnostics survive.
#[derive(Debug)]
pub struct CompleteEmptyFromOperandZero {
    pub probes: Vec<(
        UnitExecutionResult,
        Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
    )>,
}

use super::{MergedLimit, unit_rows::BoundedCallAnswer};
use brokk_bifrost_analysis::analyzer::{IAnalyzer, ProjectFile, WorkspaceAnalyzer};
use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryBudgetExceeded};
use std::sync::Arc;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorruptIntersectProduct;
/// Native operand rows from one seed at a root intersect cut. The rows remain
/// typed until the physical set operator and its suffix consume them.
#[derive(Debug)]
pub struct IntersectPrefixProduct {
    backend: BackendBox,
    pub work: CodeQueryExecutionWork,
    pub budgeted_work: CodeQueryBudgetedWork,
    pub completion: CodeQueryCompletion,
    pub depth_bound_status: Option<DepthBoundStatus>,
    pub depth_answers: Vec<BoundedCallAnswer>,
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    pub gap_sites: GapSiteAccumulator<CodeQueryDiagnosticCode>,
    pub reads: Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
    pub reads_closed: bool,
    /// The operand execution's reuse verdict. Not stored: a stored prefix is
    /// complete and `Content`.
    pub reuse: ReuseVerdict,
}

impl IntersectPrefixProduct {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_backend_parts(
        _access: crate::engine::BackendAccess,
        backend: BackendBox,
        work: CodeQueryExecutionWork,
        budgeted_work: CodeQueryBudgetedWork,
        completion: CodeQueryCompletion,
        depth_bound_status: Option<DepthBoundStatus>,
        depth_answers: Vec<BoundedCallAnswer>,
        diagnostics: Vec<CodeQueryDiagnostic>,
        reads: Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
        reads_closed: bool,
        reuse: ReuseVerdict,
    ) -> Self {
        Self {
            backend,
            work,
            budgeted_work,
            completion,
            depth_bound_status,
            depth_answers,
            diagnostics,
            gap_sites: Default::default(),
            reads,
            reads_closed,
            reuse,
        }
    }
    #[doc(hidden)]
    pub fn backend(&self) -> &BackendBox {
        &self.backend
    }
    #[doc(hidden)]
    pub fn backend_mut(&mut self, _access: crate::engine::BackendAccess) -> &mut BackendBox {
        &mut self.backend
    }
    pub fn reserve_decoded_rows(
        &mut self,
        budget: Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded> {
        engine().intersect_prefix_reserve_decoded_rows(
            crate::engine::BackendAccess::new(),
            self,
            budget,
        )
    }
    pub fn reached_limit(
        &self,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
    ) -> Option<MergedLimit> {
        engine().intersect_prefix_reached_limit(self, query, limits)
    }
    pub fn operand_row_counts(&self) -> impl Iterator<Item = usize> + '_ {
        engine()
            .intersect_prefix_operand_row_counts(self)
            .into_iter()
    }
    pub fn encode_product_json(
        &self,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        engine().intersect_prefix_encode_product(self, plan)
    }
    pub fn decode_product_json(
        analyzer: &dyn IAnalyzer,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<Self, CorruptIntersectProduct> {
        Self::decode_product_json_with_workspace(analyzer, None, plan, seed, reads, encoded)
    }
    pub fn decode_product_json_with_workspace(
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<Self, CorruptIntersectProduct> {
        Self::decode_product_json_with_limits(
            analyzer,
            workspace,
            CodeQueryExecutionLimits::default(),
            plan,
            seed,
            reads,
            encoded,
        )
    }
    pub fn decode_product_json_with_limits(
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<Self, CorruptIntersectProduct> {
        engine().intersect_prefix_decode_product(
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
    pub fn encode_rows_json(
        &self,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        engine().intersect_prefix_encode_rows(self, plan)
    }
    pub fn decode_rows_json(
        &mut self,
        analyzer: &dyn IAnalyzer,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct> {
        self.decode_rows_json_with_workspace(analyzer, None, plan, encoded)
    }
    pub fn decode_rows_json_with_workspace(
        &mut self,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct> {
        self.decode_rows_json_with_limits(
            analyzer,
            workspace,
            CodeQueryExecutionLimits::default(),
            plan,
            encoded,
        )
    }
    pub fn decode_rows_json_with_limits(
        &mut self,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct> {
        engine().intersect_prefix_decode_rows(
            crate::engine::BackendAccess::new(),
            self,
            analyzer,
            workspace,
            limits,
            plan,
            encoded,
        )
    }
}
