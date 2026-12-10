//! Composed taint output and the limits that stopped it.
use brokk_bifrost_flow_api::taint::output_product::{OutputEventRow, OutputLocatorRow};
use brokk_bifrost_flow_api::taint::production::TaintProjectionLimits;
use brokk_bifrost_flow_lib::taint::output_product::OutputReportRow;

/// The budget or limit that left the output of one Output anchor incomplete.
///
/// The lanes are appended in order and registered as their discriminant, so a
/// new lane goes last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaintBudgetStopLane {
    /// The semantic budget shared by the anchors of a run.
    Semantic,
    /// The composition's own cap on the procedures one search reads.
    CompositionProcedures,
    /// The composition's own cap on the hops one search expands.
    CompositionHops,
    /// The composition's own cap on the callers enumerated for one procedure.
    CompositionCallersPerProcedure,
    /// The run's allowance of findings: the anchor's row omitted findings.
    FindingLimit,
    /// The witness and attribution allowances: a finding's origins, a witness or
    /// the run's attribution were truncated.
    WitnessLimit,
    /// The barrier allowance or the semantic budget: a barrier check was
    /// omitted or left undecided.
    BarrierUndecided,
    /// A search of the unit failed for a reason that is not a budget: a provider
    /// error that left a verdict unknown. The stop carries the failure text.
    ProviderFailed,
}

impl TaintBudgetStopLane {
    /// The limit a user raises, as a query diagnostic names it.
    pub const fn limit_name(self) -> &'static str {
        match self {
            Self::Semantic => "semantic budget",
            Self::CompositionProcedures => "taint composition procedure limit",
            Self::CompositionHops => "taint composition hop limit",
            Self::CompositionCallersPerProcedure => "taint composition callers-per-procedure limit",
            Self::FindingLimit => "taint finding limit",
            Self::WitnessLimit => "taint witness and attribution limit",
            Self::BarrierUndecided => "taint barrier check limit",
            Self::ProviderFailed => "semantic provider",
        }
    }
}

/// One Output anchor whose composition a budget stopped, and which budget.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TaintBudgetStop {
    pub anchor: OutputLocatorRow,
    pub lane: TaintBudgetStopLane,
    /// What the stop says beyond its lane: the failure text of a
    /// `ProviderFailed` stop, bounded by the producer. Empty for every budget.
    pub detail: String,
}

/// Stable composed taint evidence for one compiled procedure root. Every
/// anchor is represented by a decoded Output row, including clean anchors.
#[derive(Debug, Clone)]
pub struct TaintOutputRows {
    pub root: OutputLocatorRow,
    pub projection_scope: String,
    pub projection_limits: TaintProjectionLimits,
    /// Bound endpoint inventory exposed by policy outcomes. Registrations
    /// validate and fingerprint it, then discard it before retaining rows.
    pub bound_sources: Vec<OutputEventRow>,
    pub bound_sinks: Vec<OutputEventRow>,
    pub rows: Vec<OutputReportRow>,
    /// Anchors whose composition a budget stopped, with the budget. Such an
    /// anchor's row is empty or partial, and a row alone does not say so, so a
    /// query over this result is incomplete and names the limit (#10403).
    /// Sorted and unique.
    pub budget_stops: Vec<TaintBudgetStop>,
    /// Matched frontier bindings retained by Output units, for contract tests.
    pub frontier_sources: Vec<OutputEventRow>,
}
