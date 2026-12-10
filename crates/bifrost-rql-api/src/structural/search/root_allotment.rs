use crate::structural::results::*;
use brokk_bifrost_analysis::analyzer::{WorkspaceAnalyzer, semantic::*};
use brokk_bifrost_flow_api::dataflow::budget::SolverWork;
/// Engine-owned limits for every product shared by class-set root solves.
/// Selector continuations carry this value unchanged from their parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeQueryRootAllotment {
    solver: SolverWork,
    semantic: SemanticWork,
}

impl CodeQueryRootAllotment {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn from_parts(solver: SolverWork, semantic: SemanticWork) -> Self {
        let _ = SemanticBudget::new(semantic).expect("root allotment has positive semantic limits");
        Self { solver, semantic }
    }
    #[doc(hidden)]
    pub fn solver(&self) -> SolverWork {
        self.solver
    }
    #[doc(hidden)]
    pub fn semantic(&self) -> SemanticWork {
        self.semantic
    }
    /// Select the same shared products used by evaluation under this allotment.
    pub fn summary_state(
        &self,
        workspace: &WorkspaceAnalyzer,
        partitions: &brokk_bifrost_flow_lib::engine::TypeFlowSummaryPartitions,
    ) -> brokk_bifrost_flow_lib::engine::TypeFlowSummaryState {
        partitions.select(workspace, self.solver, self.semantic)
    }

    pub fn semantic_budget(&self) -> SemanticBudget {
        SemanticBudget::new(self.semantic).expect("root allotment has positive semantic limits")
    }

    /// Derive root limits once from the original query, before any continuation.
    pub fn from_execution_limits(limits: &CodeQueryExecutionLimits) -> Self {
        let solver = limits.value_flow.solver_work;
        let semantic = semantic_budget_limits(limits.semantic);
        fn round(query: usize, default: usize) -> usize {
            let limit = query.max(default);
            let rounded = limit.checked_next_power_of_two().unwrap_or(limit);
            assert!(rounded >= default && rounded >= query);
            rounded
        }
        Self {
            solver: solver.zip_with(SolverWork::default_limits(), round),
            semantic: semantic.zip_with(SemanticWork::default_limits(), round),
        }
    }
}
/// This query's semantic ledger limits, one per dimension.
///
/// Row limits bound semantic work independently of retained allocation sizes.
/// Physical byte admission uses the retained-byte census, rather than dividing
/// the byte pool into speculative per-row allotments.
#[doc(hidden)]
pub fn semantic_budget_limits(limits: CodeQuerySemanticLimits) -> SemanticWork {
    use SemanticBudgetDimension as Dimension;
    let retained_text_bytes = if limits.max_retained_bytes == 0 {
        0
    } else {
        (limits.max_retained_bytes / 2).max(1)
    };
    SemanticWork {
        source_bytes: limits.max_source_bytes.min(retained_text_bytes),
        procedures: limits.rows(Dimension::Procedures),
        blocks: limits.rows(Dimension::Blocks),
        program_points: limits.rows(Dimension::ProgramPoints),
        values: limits.rows(Dimension::Values),
        allocations: limits.rows(Dimension::Allocations),
        call_sites: limits.rows(Dimension::CallSites),
        memory_locations: limits.rows(Dimension::MemoryLocations),
        captures: limits.rows(Dimension::Captures),
        source_mappings: limits.rows(Dimension::SourceMappings),
        evidence: limits.rows(Dimension::Evidence),
        gaps: limits.rows(Dimension::Gaps),
        events: limits.rows(Dimension::Events),
        control_edges: limits.rows(Dimension::ControlEdges),
        nested_entries: limits.rows(Dimension::NestedEntries),
        // Owned semantic strings can exceed source volume because stable
        // identities, evidence, and nested locators intentionally duplicate
        // selected spellings. They consume the retained-text lane, not the
        // input source-byte lane.
        owned_text_bytes: retained_text_bytes,
    }
}
