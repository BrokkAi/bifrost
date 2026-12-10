//! Shared bounded evaluation of one distributive transfer relation.

use crate::hash::HashSet;

use crate::analyzer::semantic::IcfgEdgeKind;

use super::{
    BackwardDistributiveDataflowProblem, DataflowEdge, DataflowOutput, DataflowRequest,
    DistributiveDataflowProblem, SolverBudgetExceeded, SolverTermination, SolverWork,
};

pub(crate) enum TransferEvaluation<Fact> {
    Outputs(Vec<Fact>),
    Terminated(SolverTermination),
}

pub(crate) struct TransferScratch<Fact> {
    emitted_outputs: HashSet<Fact>,
}

fn evaluate_transfer_with<Fact>(
    zero_fact: Fact,
    preserve_zero: bool,
    scratch: &mut TransferScratch<Fact>,
    request: &mut DataflowRequest<'_>,
    apply: impl FnOnce(&mut dyn DataflowOutput<Fact>),
) -> TransferEvaluation<Fact>
where
    Fact: Copy + Eq + std::hash::Hash + Ord,
{
    if let Some(termination) = request.reserve(SolverWork {
        flow_evaluations: 1,
        ..SolverWork::default()
    }) {
        return TransferEvaluation::Terminated(termination);
    }

    scratch.emitted_outputs.clear();
    let sink_exceeded = {
        let mut outputs = BoundedFactOutputs::new(
            &mut scratch.emitted_outputs,
            request.budget,
            request.cancellation,
        );
        apply(&mut outputs);
        if preserve_zero {
            let _ = outputs.emit(zero_fact);
        }
        (outputs.exceeded(), outputs.reserved())
    };
    let (sink_exceeded, reserved) = sink_exceeded;

    // Intermediate work the callback reserved counts against the request like
    // emitted rows (callback_rows), so cumulative checks and recorded work
    // include it whether the callback finished or was cut short. Zero reserved
    // rows leaves the request untouched.
    let reserved_stop = (reserved > 0)
        .then(|| {
            request.reserve(SolverWork {
                callback_rows: reserved,
                ..SolverWork::default()
            })
        })
        .flatten();

    // A callback may cancel cooperatively; do not retain its partial relation.
    if request.cancellation.is_cancelled() {
        return TransferEvaluation::Terminated(SolverTermination::Cancelled);
    }
    if let Some(exceeded) = sink_exceeded {
        return TransferEvaluation::Terminated(SolverTermination::ExceededBudget(exceeded));
    }
    if let Some(termination) = reserved_stop {
        return TransferEvaluation::Terminated(termination);
    }

    let mut outputs = scratch.emitted_outputs.iter().copied().collect::<Vec<_>>();
    outputs.sort_unstable();
    TransferEvaluation::Outputs(outputs)
}

impl<Fact> TransferScratch<Fact> {
    pub(crate) fn new() -> Self {
        Self {
            emitted_outputs: HashSet::default(),
        }
    }
}

struct BoundedFactOutputs<'request, Fact> {
    values: &'request mut HashSet<Fact>,
    budget: &'request super::SolverBudget,
    cancellation: &'request crate::analyzer::semantic::CancellationToken,
    exceeded: Option<SolverBudgetExceeded>,
    /// Intermediate work the callback charged through `reserve_rows`; it
    /// counts against the same callback-row allowance as emitted rows.
    reserved: usize,
}

impl<'request, Fact> BoundedFactOutputs<'request, Fact>
where
    Fact: Copy + Eq + std::hash::Hash,
{
    fn new(
        values: &'request mut HashSet<Fact>,
        budget: &'request super::SolverBudget,
        cancellation: &'request crate::analyzer::semantic::CancellationToken,
    ) -> Self {
        Self {
            values,
            budget,
            cancellation,
            exceeded: None,
            reserved: 0,
        }
    }

    const fn exceeded(&self) -> Option<SolverBudgetExceeded> {
        self.exceeded
    }

    const fn reserved(&self) -> usize {
        self.reserved
    }
}

impl<Fact> DataflowOutput<Fact> for BoundedFactOutputs<'_, Fact>
where
    Fact: Copy + Eq + std::hash::Hash,
{
    fn should_continue(&self) -> bool {
        super::should_continue(self.cancellation, false, self.exceeded.is_some())
    }

    fn reserve_rows(&mut self, rows: usize) -> bool {
        if !self.should_continue() {
            return false;
        }
        let reserved = self.reserved.saturating_add(rows);
        if let Err(exceeded) = self.budget.check(SolverWork {
            callback_rows: self.values.len().saturating_add(reserved),
            ..SolverWork::uniform(0)
        }) {
            self.exceeded = Some(exceeded);
            return false;
        }
        self.reserved = reserved;
        true
    }

    fn emit(&mut self, value: Fact) -> bool {
        if !self.should_continue() {
            return false;
        }
        if self.reserved > 0
            && !self.values.contains(&value)
            && let Err(exceeded) = self.budget.check(SolverWork {
                callback_rows: self
                    .values
                    .len()
                    .saturating_add(self.reserved)
                    .saturating_add(1),
                ..SolverWork::uniform(0)
            })
        {
            self.exceeded = Some(exceeded);
            return false;
        }
        if let Err(exceeded) = super::emit_bounded_callback_output(self.values, value, self.budget)
        {
            self.exceeded = Some(exceeded);
            return false;
        }
        true
    }
}

/// A withheld call edge carries nothing, the zero fact included: preserving
/// zero there would mount the callee and activate its sources anyway.
fn withheld_call_entry<Fact>(
    edge: &DataflowEdge<'_, Fact>,
    withholds: impl FnOnce(
        &crate::analyzer::semantic::CallSiteHandle,
        &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool,
) -> bool {
    edge.kind() == IcfgEdgeKind::Call
        && edge
            .origin()
            .is_some_and(|call| withholds(call, edge.target().procedure()))
}

pub(crate) fn evaluate_transfer<P>(
    problem: &P,
    edge: DataflowEdge<'_, P::Fact>,
    fact: P::Fact,
    zero_fact: P::Fact,
    preserve_zero: bool,
    scratch: &mut TransferScratch<P::Fact>,
    request: &mut DataflowRequest<'_>,
) -> TransferEvaluation<P::Fact>
where
    P: DistributiveDataflowProblem,
{
    if withheld_call_entry(&edge, |call, callee| {
        problem.withholds_call_entry(call, callee)
    }) {
        return TransferEvaluation::Outputs(Vec::new());
    }
    evaluate_transfer_with(zero_fact, preserve_zero, scratch, request, |outputs| {
        apply_transfer(problem, edge, fact, outputs)
    })
}

pub(crate) fn evaluate_backward_transfer<P>(
    problem: &P,
    edge: DataflowEdge<'_, P::Fact>,
    output_fact: P::Fact,
    zero_fact: P::Fact,
    preserve_zero: bool,
    scratch: &mut TransferScratch<P::Fact>,
    request: &mut DataflowRequest<'_>,
) -> TransferEvaluation<P::Fact>
where
    P: BackwardDistributiveDataflowProblem,
{
    if withheld_call_entry(&edge, |call, callee| {
        problem.withholds_call_entry(call, callee)
    }) {
        return TransferEvaluation::Outputs(Vec::new());
    }
    evaluate_transfer_with(zero_fact, preserve_zero, scratch, request, |outputs| {
        apply_backward_transfer(problem, edge, output_fact, outputs)
    })
}

fn apply_transfer<P>(
    problem: &P,
    edge: DataflowEdge<'_, P::Fact>,
    fact: P::Fact,
    out: &mut dyn DataflowOutput<P::Fact>,
) where
    P: DistributiveDataflowProblem,
{
    use crate::analyzer::semantic::{ControlEdgeKind, IcfgEdgeKind};

    match edge.kind() {
        IcfgEdgeKind::Intraprocedural(
            ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional,
        ) => problem.exceptional_flow(edge, fact, out),
        IcfgEdgeKind::Intraprocedural(_) => problem.normal_flow(edge, fact, out),
        IcfgEdgeKind::Call => problem.call_flow(edge, fact, out),
        IcfgEdgeKind::NormalReturn | IcfgEdgeKind::ExceptionalReturn => {
            problem.return_flow(edge, fact, out);
        }
        IcfgEdgeKind::CallToNormalContinuation | IcfgEdgeKind::CallToExceptionalContinuation => {
            problem.call_to_return_flow(edge, fact, out);
        }
    }
}

fn apply_backward_transfer<P>(
    problem: &P,
    edge: DataflowEdge<'_, P::Fact>,
    output_fact: P::Fact,
    out: &mut dyn DataflowOutput<P::Fact>,
) where
    P: BackwardDistributiveDataflowProblem,
{
    use crate::analyzer::semantic::{ControlEdgeKind, IcfgEdgeKind};

    match edge.kind() {
        IcfgEdgeKind::Intraprocedural(
            ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional,
        ) => problem.exceptional_predecessor_flow(edge, output_fact, out),
        IcfgEdgeKind::Intraprocedural(_) => problem.normal_predecessor_flow(edge, output_fact, out),
        IcfgEdgeKind::Call => problem.call_predecessor_flow(edge, output_fact, out),
        IcfgEdgeKind::NormalReturn | IcfgEdgeKind::ExceptionalReturn => {
            problem.return_predecessor_flow(edge, output_fact, out);
        }
        IcfgEdgeKind::CallToNormalContinuation | IcfgEdgeKind::CallToExceptionalContinuation => {
            problem.call_to_return_predecessor_flow(edge, output_fact, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::CancellationToken;
    use crate::dataflow::SolverBudget;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#14039: intermediate callback work was not charged against the callback-row allowance"
    )]
    fn reserved_work_counts_against_the_callback_allowance() {
        let budget = SolverBudget::new(SolverWork {
            callback_rows: 5,
            ..SolverBudget::default().limits()
        });
        let cancellation = CancellationToken::default();
        let mut values = HashSet::default();
        let mut outputs = BoundedFactOutputs::new(&mut values, &budget, &cancellation);
        assert!(outputs.reserve_rows(3));
        assert!(outputs.emit(1u32));
        assert!(outputs.emit(2u32));
        assert!(outputs.exceeded().is_none());
        // Three reserved plus two emitted fill the allowance of five.
        assert!(!outputs.emit(3u32));
        assert!(outputs.exceeded().is_some() && !outputs.should_continue());
        assert!(!outputs.reserve_rows(1));
    }

    #[hardwon("#14039: rows reserved by callbacks never reached the request's work ledger")]
    #[test]
    fn reserved_rows_are_charged_to_the_request_across_callbacks() {
        let mut budget = SolverBudget::new(SolverWork {
            callback_rows: 10,
            ..SolverBudget::default().limits()
        });
        let cancellation = CancellationToken::default();
        let mut scratch = TransferScratch::<u32>::new();
        // Each callback reserves 4 rows, which fits the request on its own.
        let mut evaluate = |budget: &mut SolverBudget| {
            evaluate_transfer_with(
                0u32,
                false,
                &mut scratch,
                &mut DataflowRequest::new(budget, &cancellation),
                |outputs| {
                    let _ = outputs.reserve_rows(4);
                },
            )
        };
        assert!(matches!(
            evaluate(&mut budget),
            TransferEvaluation::Outputs(_)
        ));
        assert_eq!(budget.used().callback_rows, 4);
        assert!(matches!(
            evaluate(&mut budget),
            TransferEvaluation::Outputs(_)
        ));
        assert_eq!(budget.used().callback_rows, 8);
        // The third callback would bring the total to 12 of 10.
        assert!(matches!(
            evaluate(&mut budget),
            TransferEvaluation::Terminated(SolverTermination::ExceededBudget(_))
        ));
        assert_eq!(budget.used().callback_rows, 8);
        // No reserved rows: the ledger moves only by the flow evaluation.
        let before = budget.used();
        let mut quiet = |budget: &mut SolverBudget| {
            evaluate_transfer_with(
                0u32,
                false,
                &mut scratch,
                &mut DataflowRequest::new(budget, &cancellation),
                |_| {},
            )
        };
        assert!(matches!(quiet(&mut budget), TransferEvaluation::Outputs(_)));
        assert_eq!(budget.used().callback_rows, before.callback_rows);
    }
}
