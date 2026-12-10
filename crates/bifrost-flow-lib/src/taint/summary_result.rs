use super::attributed::{AttributedTaintFunction, AttributedTaintValue};
use super::{TaintAnalysisPlan, TaintClassSet};
use crate::dataflow::{IdeSummaryDataflowResult, SolverWork};
use crate::value_flow::{AuthoredArmClosure, ValueFlowCarrierId, ValueFlowSinkId};
use brokk_bifrost_analysis::analyzer::semantic::SemanticWork;
use std::sync::Arc;

/// Plan-local identity for a non-finding write-back observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintWriteGapId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum TaintFactKind {
    Zero,
    Carrier {
        carrier: ValueFlowCarrierId,
        uncertain: bool,
    },
    Meeting {
        sink: ValueFlowSinkId,
        uncertain: bool,
        entry: Option<TaintMeetingEntryFact>,
    },
    WriteGap {
        gap: TaintWriteGapId,
        uncertain: bool,
        entry: Option<TaintMeetingEntryFact>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum TaintMeetingEntryFact {
    Zero,
    Carrier {
        carrier: ValueFlowCarrierId,
        uncertain: bool,
    },
}

impl TaintMeetingEntryFact {
    fn from_fact(fact: TaintFact) -> Option<Self> {
        match fact.0 {
            TaintFactKind::Zero => Some(Self::Zero),
            TaintFactKind::Carrier { carrier, uncertain } => {
                Some(Self::Carrier { carrier, uncertain })
            }
            TaintFactKind::Meeting { .. } | TaintFactKind::WriteGap { .. } => None,
        }
    }

    const fn fact(self) -> TaintFact {
        match self {
            Self::Zero => TaintFact::zero(),
            Self::Carrier { carrier, uncertain } => TaintFact::for_carrier(carrier, uncertain),
        }
    }
}

/// Source-set-neutral fact topology; concrete classes live only in IDE values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintFact(#[doc(hidden)] pub TaintFactKind);

impl TaintFact {
    const ZERO: Self = Self(TaintFactKind::Zero);

    pub const fn carrier(self) -> Option<ValueFlowCarrierId> {
        match self.0 {
            TaintFactKind::Carrier { carrier, .. } => Some(carrier),
            TaintFactKind::Zero
            | TaintFactKind::Meeting { .. }
            | TaintFactKind::WriteGap { .. } => None,
        }
    }

    pub const fn sink(self) -> Option<ValueFlowSinkId> {
        match self.0 {
            TaintFactKind::Meeting { sink, .. } => Some(sink),
            TaintFactKind::Zero
            | TaintFactKind::Carrier { .. }
            | TaintFactKind::WriteGap { .. } => None,
        }
    }

    pub const fn is_uncertain(self) -> bool {
        match self.0 {
            TaintFactKind::Carrier { uncertain, .. }
            | TaintFactKind::Meeting { uncertain, .. }
            | TaintFactKind::WriteGap { uncertain, .. } => uncertain,
            TaintFactKind::Zero => false,
        }
    }

    #[doc(hidden)]
    pub const fn is_zero(self) -> bool {
        matches!(self.0, TaintFactKind::Zero)
    }

    #[doc(hidden)]
    pub const fn zero() -> Self {
        Self::ZERO
    }

    #[doc(hidden)]
    pub const fn for_carrier(carrier: ValueFlowCarrierId, uncertain: bool) -> Self {
        Self(TaintFactKind::Carrier { carrier, uncertain })
    }

    #[doc(hidden)]
    pub const fn for_sink(sink: ValueFlowSinkId, uncertain: bool) -> Self {
        Self(TaintFactKind::Meeting {
            sink,
            uncertain,
            entry: None,
        })
    }

    #[doc(hidden)]
    pub fn for_write_gap(gap: TaintWriteGapId, uncertain: bool, entry: Option<TaintFact>) -> Self {
        Self(TaintFactKind::WriteGap {
            gap,
            uncertain,
            entry: entry.and_then(TaintMeetingEntryFact::from_fact),
        })
    }

    pub const fn write_gap(self) -> Option<TaintWriteGapId> {
        match self.0 {
            TaintFactKind::WriteGap { gap, .. } => Some(gap),
            _ => None,
        }
    }

    #[doc(hidden)]
    pub fn for_sink_with_entry(
        sink: ValueFlowSinkId,
        uncertain: bool,
        entry: TaintFact,
    ) -> Option<Self> {
        Some(Self(TaintFactKind::Meeting {
            sink,
            uncertain,
            entry: Some(TaintMeetingEntryFact::from_fact(entry)?),
        }))
    }

    #[doc(hidden)]
    pub const fn meeting_entry_fact(self) -> Option<TaintFact> {
        match self.0 {
            TaintFactKind::Meeting {
                entry: Some(entry), ..
            }
            | TaintFactKind::WriteGap {
                entry: Some(entry), ..
            } => Some(entry.fact()),
            _ => None,
        }
    }
}

type RawTaintSummaryResult =
    IdeSummaryDataflowResult<TaintFact, AttributedTaintValue, AttributedTaintFunction>;

/// One IDE result branded to the exact taint plan that defined its dense domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSummaryResult {
    result: RawTaintSummaryResult,
    owner: Arc<()>,
    discovery_complete: bool,
    proven_by_authored_summaries: bool,
    authored_arm_closures: Box<[AuthoredArmClosure]>,
    write_gaps: Box<[TaintWriteGapId]>,
}

impl TaintSummaryResult {
    #[doc(hidden)]
    pub fn from_result(plan: &TaintAnalysisPlan, result: RawTaintSummaryResult) -> Self {
        let value_flow = plan.value_flow();
        let facts = result.fact_result();
        let mut write_gaps = result
            .point_values()
            .iter()
            .filter_map(|row| {
                let fact = facts
                    .fact(row.fact())
                    .expect("a solved row has a retained fact");
                let gap = fact.write_gap()?;
                (!result
                    .value(row.value())
                    .expect("a solved row has a retained value")
                    .classes
                    .is_empty())
                .then_some(gap)
            })
            .collect::<Vec<_>>();
        write_gaps.sort_unstable();
        write_gaps.dedup();
        // The taint layer adds exactly one discovery input of its own: whether
        // every sanitizer resolved. Value-flow discovery is asked once, by
        // `execution_result_complete` over the solved result, in the #1952
        // sense that a snapshot left open only by call-target refinement is
        // closed when this result fully models its residual calls. Conjoining
        // the plan-time value-flow flag here asked it a second time and more
        // strictly, which withheld both tiers from every run a boundary model
        // exists to close (#2342).
        // Store bindings share the sanitizer contract: a persistence end whose
        // carrier resolution stayed partial may still flow (the join is the
        // sound direction) but must keep the run from a complete verdict.
        let sanitizers_resolved = plan.sanitizers_resolved() && plan.stores_resolved();
        let derived_complete = value_flow.execution_result_complete(facts);
        let discovery_complete = derived_complete && sanitizers_resolved && write_gaps.is_empty();
        // The run is proven only by authored models when every open boundary is
        // closed by an authored-complete external summary (#1916): the plan is
        // structurally complete, derived proof alone does not close the run, and
        // accepting authored-complete summaries does. Deriving the run in full
        // stays the strictly stronger `Complete`, never this tier.
        let proven_by_authored_summaries = write_gaps.is_empty()
            && sanitizers_resolved
            && !derived_complete
            && value_flow.execution_result_complete_accepting_authored_summaries(facts);
        // Record what proved a residual-arm closure only when such a closure
        // decided the run (#2342). A derived-complete run closed nothing this
        // way, and a run that stayed inconclusive concluded nothing to explain.
        let authored_arm_closures = if proven_by_authored_summaries {
            value_flow.authored_arm_closures(facts).into_boxed_slice()
        } else {
            Box::default()
        };
        Self {
            result,
            owner: Arc::clone(plan.owner()),
            discovery_complete,
            proven_by_authored_summaries,
            authored_arm_closures,
            write_gaps: write_gaps.into_boxed_slice(),
        }
    }

    /// The result of a composition, which solves no IDE problem: it holds
    /// only `facts` (the facts its witnesses name), no reached states and no
    /// coverage rows. `complete` is the composition's own verdict, derived
    /// without authored summaries. `authored` is `Some` with the closures
    /// that decided the run when the composition is otherwise complete but
    /// rests on authored external summaries (#1916); `complete` is then
    /// false.
    #[doc(hidden)]
    pub fn composed(
        plan: &TaintAnalysisPlan,
        facts: Vec<TaintFact>,
        termination: crate::dataflow::SolverTermination,
        complete: bool,
        authored: Option<Vec<AuthoredArmClosure>>,
    ) -> Self {
        use crate::dataflow::{
            SummaryCoverage, SummaryDataflowResult, SummaryMetrics, WitnessArena,
            WitnessRetentionLimits,
        };
        let fact_result = SummaryDataflowResult::from_parts(
            None,
            facts,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            SummaryCoverage::from_parts(Vec::new(), Vec::new(), Vec::new()),
            termination,
            SolverWork::default(),
            SemanticWork::default(),
            SummaryMetrics::default(),
            WitnessArena::new(WitnessRetentionLimits::disabled()).into_store(),
            false,
            brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
        );
        Self::from_composed_facts(plan, fact_result, complete, authored)
    }

    /// Retain the baseline fact namespace in a pair with no solved rows or values.
    #[doc(hidden)]
    pub fn refined_pair_result(
        &self,
        plan: &TaintAnalysisPlan,
        complete: bool,
        authored: Option<Vec<AuthoredArmClosure>>,
    ) -> Self {
        assert!(
            Arc::ptr_eq(&self.owner, plan.owner()),
            "a refined pair must belong to its baseline plan"
        );
        let mut refined = Self::from_composed_facts(
            plan,
            self.fact_result().facts_only(self.termination()),
            complete && self.write_gaps.is_empty(),
            if self.write_gaps.is_empty() {
                authored
            } else {
                None
            },
        );
        refined.write_gaps = self.write_gaps.clone();
        refined
    }

    fn from_composed_facts(
        plan: &TaintAnalysisPlan,
        fact_result: crate::dataflow::SummaryDataflowResult<TaintFact>,
        complete: bool,
        authored: Option<Vec<AuthoredArmClosure>>,
    ) -> Self {
        use crate::dataflow::IdeMetrics;

        assert!(
            !(complete && authored.is_some()),
            "a composition proven by authored summaries is not derived-complete"
        );
        let termination = fact_result.termination();
        let result = IdeSummaryDataflowResult::from_parts(
            fact_result,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            termination,
            SolverWork::default(),
            SemanticWork::default(),
            IdeMetrics::default(),
        );
        Self {
            result,
            owner: Arc::clone(plan.owner()),
            discovery_complete: complete && termination.is_fixed_point(),
            proven_by_authored_summaries: authored.is_some() && termination.is_fixed_point(),
            authored_arm_closures: authored
                .filter(|_| termination.is_fixed_point())
                .unwrap_or_default()
                .into_boxed_slice(),
            write_gaps: Box::default(),
        }
    }

    #[doc(hidden)]
    pub fn into_verdict(mut self) -> Self {
        self.result = self.result.into_verdict();
        self
    }

    #[doc(hidden)]
    pub fn without_observed_values(mut self) -> Self {
        self.result = self.result.without_values();
        self
    }

    pub const fn result(&self) -> &RawTaintSummaryResult {
        &self.result
    }

    pub const fn fact_result(&self) -> &crate::dataflow::SummaryDataflowResult<TaintFact> {
        self.result.fact_result()
    }

    pub fn point_values(&self) -> &[crate::dataflow::IdePointValue] {
        self.result.point_values()
    }

    /// Gap observations with a nonempty solved class set, in plan-ID order.
    pub fn write_gaps(&self) -> &[TaintWriteGapId] {
        &self.write_gaps
    }

    pub fn value(&self, id: crate::dataflow::IdeValueId) -> Option<&TaintClassSet> {
        self.result.value(id).map(|value| &value.classes)
    }

    pub fn model_receipt(
        &self,
        id: crate::dataflow::IdeValueId,
        classes: &TaintClassSet,
    ) -> Option<brokk_bifrost_flow_api::model_attribution::ModelReceipt> {
        self.result
            .value(id)
            .map(|value| value.receipt_for_classes(classes))
    }

    pub const fn coverage(&self) -> &crate::dataflow::SummaryCoverage {
        self.result.coverage()
    }

    pub const fn termination(&self) -> crate::dataflow::SolverTermination {
        self.result.termination()
    }

    pub const fn work(&self) -> SolverWork {
        self.result.work()
    }

    pub const fn semantic_work(&self) -> SemanticWork {
        self.result.semantic_work()
    }

    pub fn is_complete(&self) -> bool {
        self.discovery_complete
    }

    /// Whether the run terminates precisely, but its precision rests on
    /// authored-complete external procedure summaries rather than on derived
    /// proof (#1916). Mutually exclusive with `is_complete`.
    pub fn is_proven_by_authored_summaries(&self) -> bool {
        self.proven_by_authored_summaries
    }

    /// The authored external summaries that closed a residual dispatch arm in
    /// this run (#2342), so a rendered finding can state what proved the
    /// closure. Empty unless `is_proven_by_authored_summaries` holds.
    pub fn authored_arm_closures(&self) -> &[AuthoredArmClosure] {
        &self.authored_arm_closures
    }

    #[doc(hidden)]
    pub fn owner(&self) -> &Arc<()> {
        &self.owner
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.result.retained_bytes_with(
                AttributedTaintValue::retained_heap_bytes,
                AttributedTaintFunction::retained_heap_bytes,
            ))
            .saturating_add(std::mem::size_of_val(self.write_gaps.as_ref()))
            .saturating_add(std::mem::size_of_val(self.authored_arm_closures.as_ref()))
            .saturating_add(
                self.authored_arm_closures
                    .iter()
                    .map(AuthoredArmClosure::retained_heap_bytes)
                    .fold(0usize, usize::saturating_add),
            )
    }
}
