use super::ports::{HeapSelector, PartialFlowPort, PortId};
use crate::analyzer::semantic::CallSiteId;
use brokk_bifrost_core::retention_budget::RetainedBytes;

/// One flow inside a procedure: a value entering at `from` can be at `to`
/// without passing through a call. `uncertain` is set when any path that
/// carries it is not proven and complete.
///
/// `crossed` holds, for each distinct class of the flow's paths, the call
/// sites the value went past: it left the call's point for the call's own
/// continuation, each set sorted. No set is a superset of another. The value
/// does not pass through those calls, but the ICFG engine reaches a call's
/// continuation only over the call's continuation edges, whose proof and
/// completeness come from the call's dispatch; a composition derives the
/// same quality from these sets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PartialFlow {
    pub from: PortId,
    pub to: PortId,
    pub uncertain: bool,
    pub crossed: CrossedCalls,
}

/// The crossed-call sets of one flow: one sorted set of call sites per
/// distinct path class, none a superset of another, sorted. A flow whose
/// paths cross no call has one empty set.
pub type CrossedCalls = Box<[Box<[CallSiteId]>]>;

/// How a procedure's partial flows were obtained. The declaration order is the
/// head's `outcome` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PartialFlowOutcome {
    /// The candidate set was not truncated by a limit. The procedure may still
    /// be open; see the head's `open` column.
    Complete,
    /// A limit truncated the relation projection's candidate set.
    Truncated,
    /// The projection or fixpoint exhausted its budget; no flows are recorded.
    ExceededBudget,
    /// The projection failed; no flows are recorded.
    Error,
}

/// Partial flows of one procedure. `ports` is indexed by [`PortId`] and holds
/// every port that is an input seed, a call port, or an observed output.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcedurePartialFlows {
    pub outcome: PartialFlowOutcome,
    /// The head's text: the error message of an [`PartialFlowOutcome::Error`]
    /// head, or the label of a projection outcome that was not complete (for
    /// example `unknown`) whose snapshot still yields flows.
    pub detail: Option<String>,
    pub ports: Vec<PartialFlowPort>,
    pub flows: Vec<PartialFlow>,
    /// Some value-flow gap that is not discharged remains in the procedure.
    open: bool,
    /// Every present relation is proven and every live boundary member has
    /// a representable port. The ICFG engine treats a procedure with an unproven
    /// relation as an incomplete snapshot before it looks at any gap, so
    /// composition checks this fact first. `false` when projection failed.
    relations_complete: bool,
    pub discharged_gaps: Vec<crate::analyzer::semantic::GapKey>,
}

impl RetainedBytes for ProcedurePartialFlows {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        let mut bytes = std::mem::size_of::<Self>()
            + allocation_size(self.detail.as_ref().map_or(0, String::capacity))
            + allocation_size(self.ports.capacity() * std::mem::size_of::<PartialFlowPort>())
            + allocation_size(self.flows.capacity() * std::mem::size_of::<PartialFlow>())
            + allocation_size(
                self.discharged_gaps.capacity()
                    * std::mem::size_of::<crate::analyzer::semantic::GapKey>(),
            );
        for port in &self.ports {
            let mut current = port;
            while let PartialFlowPort::Heap {
                root, selectors, ..
            } = current
            {
                bytes += allocation_size(std::mem::size_of::<PartialFlowPort>())
                    + allocation_size(std::mem::size_of_val(selectors.as_ref()));
                for selector in selectors {
                    bytes += match selector {
                        HeapSelector::Property(name) | HeapSelector::ConstantIndex(name) => {
                            allocation_size(name.len())
                        }
                        HeapSelector::Field(locator) => locator.retained_heap_bytes(),
                        HeapSelector::ExactIndex(_) | HeapSelector::AnyIndex => 0,
                    };
                }
                current = root;
            }
        }
        for flow in &self.flows {
            bytes += allocation_size(std::mem::size_of_val(flow.crossed.as_ref()));
            bytes += flow
                .crossed
                .iter()
                .map(|calls| allocation_size(std::mem::size_of_val(calls.as_ref())))
                .sum::<usize>();
        }
        bytes
    }
}

impl ProcedurePartialFlows {
    #[doc(hidden)]
    pub fn mark_open(&mut self) {
        self.open = true;
    }
    /// Census of decoded rows, nested path members and owned text.
    pub fn semantic_work(&self) -> crate::analyzer::semantic::SemanticWork {
        use crate::analyzer::semantic::partial_flow::ports::HeapSelector;
        let mut work = crate::analyzer::semantic::SemanticWork {
            nested_entries: self
                .ports
                .len()
                .saturating_add(self.flows.len())
                .saturating_add(self.discharged_gaps.len()),
            owned_text_bytes: self.detail.as_ref().map_or(0, String::len),
            ..Default::default()
        };
        for port in &self.ports {
            let mut current = port;
            while let PartialFlowPort::Heap {
                root, selectors, ..
            } = current
            {
                work.nested_entries = work
                    .nested_entries
                    .saturating_add(1)
                    .saturating_add(selectors.len());
                for selector in selectors {
                    if let HeapSelector::Property(name) | HeapSelector::ConstantIndex(name) =
                        selector
                    {
                        work.owned_text_bytes = work.owned_text_bytes.saturating_add(name.len());
                    }
                }
                current = root;
            }
        }
        for flow in &self.flows {
            work.nested_entries = work.nested_entries.saturating_add(flow.crossed.len());
            for calls in &flow.crossed {
                work.nested_entries = work.nested_entries.saturating_add(calls.len());
            }
        }
        work
    }

    /// Owned payload bytes, excluding any separately charged artifact owner.
    pub fn retained_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<ProcedurePartialFlows>()
            + self.detail.as_ref().map_or(0, String::capacity)
            + self.ports.capacity() * std::mem::size_of::<PartialFlowPort>()
            + self.flows.capacity()
                * std::mem::size_of::<crate::analyzer::semantic::partial_flow::fixpoint::PartialFlow>(
                )
            + self.discharged_gaps.capacity()
                * std::mem::size_of::<crate::analyzer::semantic::GapKey>();
        for port in &self.ports {
            let mut current = port;
            while let PartialFlowPort::Heap {
                root, selectors, ..
            } = current
            {
                bytes += std::mem::size_of::<PartialFlowPort>()
                    + std::mem::size_of_val(selectors.as_ref());
                for selector in selectors.iter() {
                    use crate::analyzer::semantic::partial_flow::ports::HeapSelector;
                    if let HeapSelector::Property(name) | HeapSelector::ConstantIndex(name) =
                        selector
                    {
                        bytes += name.len();
                    }
                }
                current = root;
            }
        }
        for flow in &self.flows {
            bytes += std::mem::size_of_val(flow.crossed.as_ref());
            bytes += flow
                .crossed
                .iter()
                .map(|calls| std::mem::size_of_val(calls.as_ref()))
                .sum::<usize>();
        }
        bytes
    }

    /// A head with the given facts. `open` and `relations_complete` are
    /// private so that a reader asks [`Self::may_omit_flows`] instead of
    /// pairing the two by hand (#10466).
    pub fn new(
        outcome: PartialFlowOutcome,
        detail: Option<String>,
        ports: Vec<PartialFlowPort>,
        flows: Vec<PartialFlow>,
        open: bool,
        relations_complete: bool,
        discharged_gaps: Vec<crate::analyzer::semantic::GapKey>,
    ) -> Self {
        Self {
            outcome,
            detail,
            ports,
            flows,
            open,
            relations_complete,
            discharged_gaps,
        }
    }

    /// Whether `flows` may be a strict subset of the procedure's flows: a
    /// value-flow gap that is not discharged remains, or a relation is
    /// unproven or missing (including a return-port member relation the
    /// workspace guard dropped, #10466). Every reader that treats an absent
    /// flow as evidence of no flow asks this question, so a new reason to
    /// omit flows lands here once.
    pub fn may_omit_flows(&self) -> bool {
        self.open || !self.relations_complete
    }

    /// Some value-flow gap that is not discharged remains. This is the
    /// `open` column and answers a different question from
    /// [`Self::may_omit_flows`]: whether a gap needs refining by call
    /// dispatch.
    pub fn has_undischarged_gap(&self) -> bool {
        self.open
    }

    /// Every present relation is proven and every live boundary member has a
    /// representable port: the `relations_complete` column. It answers a
    /// different question from [`Self::may_omit_flows`]: whether the relation
    /// proofs and boundary ports hold, regardless of remaining gaps.
    pub fn relations_proven(&self) -> bool {
        self.relations_complete
    }

    /// This head after a projection of it failed with `detail`: its flows
    /// are kept, but it is open and its relations are unproven.
    pub fn with_failed_projection(mut self, detail: String) -> Self {
        self.outcome = PartialFlowOutcome::Error;
        self.detail = Some(detail);
        self.open = true;
        self.relations_complete = false;
        self
    }

    /// The head of a procedure whose relations were not projected. Its
    /// openness is unknown, so it is open.
    #[doc(hidden)]
    pub fn without_flows(outcome: PartialFlowOutcome) -> Self {
        assert!(
            outcome != PartialFlowOutcome::Complete,
            "a complete procedure has flows to record"
        );
        Self {
            outcome,
            detail: None,
            ports: Vec::new(),
            flows: Vec::new(),
            open: true,
            relations_complete: false,
            discharged_gaps: Vec::new(),
        }
    }

    /// The head of a procedure whose projection failed with `message`.
    #[doc(hidden)]
    pub fn failed(message: String) -> Self {
        Self {
            detail: Some(message),
            ..Self::without_flows(PartialFlowOutcome::Error)
        }
    }
}
