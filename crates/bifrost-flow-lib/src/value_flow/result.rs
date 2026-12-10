use brokk_bifrost_flow_api::value_flow::{fact::ValueFlowFact, solve_error::ValueFlowSolveError};
use std::sync::Arc;

use brokk_bifrost_core::hash::HashSet;

use crate::dataflow::{
    PathQuality, SolverTermination, SummaryBoundaryKind, SummaryDataflowResult, SummaryWitness,
    SummaryWitnessError, WitnessReconstructionLimits,
};
use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
use brokk_bifrost_analysis::analyzer::semantic::DispatchBoundaryKind;

use super::{AuthoredArmClosure, ValueFlowPlan, ValueFlowSinkId};

pub use brokk_bifrost_flow_api::value_flow::result::{
    ValueFlowDiscoveryStatus, ValueFlowMayStatus, ValueFlowMeeting, ValueFlowSinkOutcome,
    meeting_may_status,
};

fn discovery_status_for_result(
    plan: &ValueFlowPlan,
    result: &SummaryDataflowResult<ValueFlowFact>,
) -> ValueFlowDiscoveryStatus {
    use ValueFlowDiscoveryStatus as Status;
    // Completion owns semantic model discharge. Operational refusals cannot
    // be discharged by a curated model or hidden by an unsupported edge.
    let complete = plan.execution_result_complete(result);
    let mut status = match result.termination() {
        SolverTermination::Cancelled => Status::Operational(DerivationExecutionCause::Cancelled),
        SolverTermination::ExceededBudget(_) => {
            Status::Operational(DerivationExecutionCause::Budget)
        }
        SolverTermination::FixedPoint => Status::Complete,
    };
    status = status.combine(Status::from_status(plan.discovery_status()));
    for boundary in result.coverage().boundaries() {
        let cause = match boundary.kind() {
            SummaryBoundaryKind::Semantic(status) => Status::from_status(*status),
            SummaryBoundaryKind::Limit(_)
            | SummaryBoundaryKind::Dispatch(DispatchBoundaryKind::Truncated) => {
                Status::Operational(DerivationExecutionCause::Budget)
            }
            SummaryBoundaryKind::Dispatch(_) | SummaryBoundaryKind::Continuation { .. } => {
                Status::Content
            }
        };
        status = status.combine(cause);
    }
    match status {
        Status::Operational(_) => status,
        _ if complete => Status::Complete,
        _ => Status::Content,
    }
}

#[derive(Debug, Clone)]
pub struct ValueFlowSummaryResult {
    result: SummaryDataflowResult<ValueFlowFact>,
    meetings: Box<[ValueFlowMeeting]>,
    discovery_status: ValueFlowDiscoveryStatus,
    proven_by_authored_summaries: bool,
    authored_arm_closures: Box<[AuthoredArmClosure]>,
    owner: Arc<()>,
}

impl ValueFlowSummaryResult {
    #[doc(hidden)]
    pub fn from_result(
        plan: &ValueFlowPlan,
        result: SummaryDataflowResult<ValueFlowFact>,
    ) -> Result<Self, ValueFlowSolveError> {
        let mut meetings = Vec::new();
        for (reached_index, reached) in result.reached().iter().enumerate() {
            let fact = *result
                .fact(reached.fact())
                .ok_or(ValueFlowSolveError::InvalidResult)?;
            let (Some(source), Some(sink)) = (fact.source(), fact.sink()) else {
                continue;
            };
            if plan.source(source).is_none() || plan.sink(sink).is_none() {
                return Err(ValueFlowSolveError::InvalidResult);
            }
            meetings.push(ValueFlowMeeting::from_reached(
                source,
                sink,
                fact.uncertainty(),
                reached,
                reached_index,
                Arc::clone(plan.owner()),
            ));
        }
        // `execution_result_complete` embeds typed discovery closure (#1952):
        // an open snapshot keeps the run incomplete unless its residual
        // refinement calls are fully modeled by this result's boundaries, so
        // absence of a meeting never reads as a clean negative past an open
        // discovery input.
        let discovery_status = discovery_status_for_result(plan, &result);
        let discovery_complete = discovery_status == ValueFlowDiscoveryStatus::Complete;
        // Mirrors the taint layer (#1916): the run is not derived-complete, yet
        // accepting authored-complete external summaries closes it.
        let proven_by_authored_summaries = !discovery_complete
            && discovery_status.execution_cause().is_none()
            && plan.execution_result_complete_accepting_authored_summaries(&result);
        // Record what proved an authored boundary closure only when such a
        // closure decided the run (#2342). A derived-complete run closed nothing
        // this way, and a run that stayed inconclusive concluded nothing to
        // explain.
        let authored_arm_closures = if proven_by_authored_summaries {
            plan.authored_arm_closures(&result).into_boxed_slice()
        } else {
            Box::default()
        };
        Ok(Self {
            result,
            meetings: meetings.into_boxed_slice(),
            discovery_status,
            proven_by_authored_summaries,
            authored_arm_closures,
            owner: Arc::clone(plan.owner()),
        })
    }

    #[doc(hidden)]
    pub fn set_query_work(&mut self, work: crate::dataflow::SolverWork) {
        self.result.set_query_work(work);
    }

    pub const fn result(&self) -> &SummaryDataflowResult<ValueFlowFact> {
        &self.result
    }

    pub fn meetings(&self) -> &[ValueFlowMeeting] {
        &self.meetings
    }

    pub fn is_complete(&self) -> bool {
        self.discovery_status == ValueFlowDiscoveryStatus::Complete
    }

    /// Typed discovery cause retained alongside this solve's coverage.
    /// Provider errors returned by the solver remain errors, not content gaps.
    pub const fn discovery_status(&self) -> ValueFlowDiscoveryStatus {
        self.discovery_status
    }

    /// Whether the run is not derived-complete, but every open boundary is
    /// closed by an authored-complete external procedure summary (#1916).
    /// Mutually exclusive with `is_complete`.
    pub fn is_proven_by_authored_summaries(&self) -> bool {
        self.proven_by_authored_summaries
    }

    /// The authored external summaries that closed a dispatch boundary in this
    /// run (#2342), so a consumer can state what proved the closure.
    /// Empty unless `is_proven_by_authored_summaries` holds.
    pub fn authored_arm_closures(&self) -> &[AuthoredArmClosure] {
        &self.authored_arm_closures
    }

    pub fn sink_outcome(&self, sink: ValueFlowSinkId) -> ValueFlowSinkOutcome<'_> {
        match super::sink_meeting_outcome(&self.meetings, sink, self.is_complete(), |meeting| {
            meeting.sink()
        }) {
            super::SinkMeetingOutcome::Reached(meetings) => ValueFlowSinkOutcome::Reached(meetings),
            super::SinkMeetingOutcome::NotReached => ValueFlowSinkOutcome::NotReached,
            super::SinkMeetingOutcome::Inconclusive => ValueFlowSinkOutcome::Inconclusive,
        }
    }

    pub fn witness_for_meeting(
        &self,
        meeting: &ValueFlowMeeting,
        quality: PathQuality,
        limits: WitnessReconstructionLimits,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        if !self.meetings.iter().any(|candidate| {
            Arc::ptr_eq(candidate.owner(), &self.owner)
                && Arc::ptr_eq(candidate.owner(), meeting.owner())
                && candidate == meeting
        }) {
            return Err(SummaryWitnessError::TargetNotInResult);
        }
        self.result
            .witness_for_reached_index(meeting.reached_index(), quality, 0, limits)
    }

    /// A source-to-meeting path, including the caller contexts that supplied
    /// the value to a callee. The local witness API above deliberately remains
    /// available for consumers that work with procedure-relative path edges.
    /// Caller search and all reconstruction share one expansion/step budget.
    pub fn source_witness_for_meeting(
        &self,
        meeting: &ValueFlowMeeting,
        quality: PathQuality,
        limits: WitnessReconstructionLimits,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        let local = self.witness_for_meeting(meeting, quality, limits)?;
        if local.steps().is_empty() {
            return Ok(local);
        }
        let mut expansions = local.work().evidence_expansions();
        // Each node stores its next edge toward the meeting. A breadth-first
        // search selects one deterministic, cycle-free retained caller chain.
        // Entry identity includes the exact source-sensitive fact, so paths
        // from an unrelated value cannot be spliced into this witness.
        let mut nodes = vec![(meeting.entry(), None)];
        let mut seen = HashSet::default();
        seen.insert(meeting.entry());
        let mut cursor = 0;
        loop {
            let Some(&(entry, _)) = nodes.get(cursor) else {
                return Err(SummaryWitnessError::InvalidEvidence(
                    "source witness has no retained seed caller context",
                ));
            };
            if self.result.fact(entry.entry_fact()) == Some(&ValueFlowFact::zero()) {
                break;
            }
            for incoming in self.result.incoming_calls_for(entry) {
                if expansions == limits.max_expansions() {
                    return Ok(SummaryWitness::reconstruction_expansion_marker(
                        quality, expansions,
                    ));
                }
                expansions += 1;
                // A caller prefix can be weaker than the locally Proven
                // meeting (for example an open constructor boundary). Keep
                // that evidence and let path composition conjoin its quality;
                // do not mistake an unavailable strong prefix for no path.
                let call_quality = PathQuality::ALL
                    .into_iter()
                    .find(|quality| incoming.path_qualities().contains(*quality))
                    .expect("a retained incoming call has at least one path quality");
                if seen.insert(incoming.caller()) {
                    nodes.push((incoming.caller(), Some((cursor, incoming, call_quality))));
                }
            }
            cursor += 1;
        }

        let mut prefix: Option<SummaryWitness> = None;
        while let Some((next, incoming, call_quality)) = nodes[cursor].1 {
            let remaining = limits.max_expansions().saturating_sub(expansions);
            if remaining == 0 {
                return Ok(SummaryWitness::reconstruction_expansion_marker(
                    quality, expansions,
                ));
            }
            let call = self.result.witness_for_incoming_call(
                incoming,
                call_quality,
                WitnessReconstructionLimits::new(limits.max_steps(), remaining)
                    .expect("positive remaining reconstruction limits"),
            )?;
            expansions = expansions.saturating_add(call.work().evidence_expansions());
            let composed = match prefix {
                None => call,
                Some(prefix) => {
                    if call.steps().is_empty() {
                        return Ok(call.with_expansion_work(expansions));
                    }
                    prefix
                        .joined_at_call(&call, limits.max_steps())
                        .expect("nonempty caller paths join at their exact entry")
                }
            };
            if composed.truncated() {
                return Ok(composed.with_expansion_work(expansions));
            }
            prefix = Some(composed);
            cursor = next;
        }
        let witness = match prefix {
            Some(prefix) => prefix
                .joined_at_call(&local, limits.max_steps())
                .expect("complete caller and local witnesses have retained steps"),
            None => local,
        };
        Ok(witness.with_expansion_work(expansions))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use brokk_bifrost_test_macros::hardwon;

    use crate::dataflow::{
        PathQuality, SolverTermination, SolverWork, SummaryCoverage, SummaryDataflowResult,
        SummaryEntry, SummaryMetrics, SummaryReachedFact, SummaryWitnessError, WitnessArena,
        WitnessReconstructionLimits,
    };
    use crate::inline_project::InlineTestProject;
    use crate::value_flow::{ValueFlowSinkId, ValueFlowSourceId};
    use brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CancellationToken, SemanticBudget, SemanticRequest, SemanticWork,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
    use brokk_bifrost_flow_api::dataflow::{
        problem::FactId,
        quality::PathQualityFrontier,
        witness::{WitnessAlternatives, WitnessRetentionLimits},
    };
    use brokk_bifrost_flow_api::value_flow::fact::ValueFlowFact;
    use brokk_bifrost_flow_api::value_flow::fact::ValueFlowUncertainty;

    use super::*;

    #[test]
    #[hardwon("#15556: witness APIs accepted a meeting with a forged summary entry")]
    fn witness_apis_reject_meeting_with_different_entry() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("flow.go", "package fixture\nfunc run() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("run")
            })
            .expect("fixture declares run");
        let procedure = artifact
            .procedure_handle(procedure.id())
            .expect("fixture procedure remains live");
        let point = procedure
            .point_handle(procedure.semantics().entry_point())
            .expect("fixture entry point remains live");

        let source = ValueFlowSourceId::try_from_index(0).expect("source id");
        let sink = ValueFlowSinkId::try_from_index(0).expect("sink id");
        let uncertainty = ValueFlowUncertainty::empty();
        let entry = SummaryEntry::new(procedure.clone(), point.clone(), FactId::new(0));
        let reached = SummaryReachedFact::new(
            entry,
            point.clone(),
            FactId::new(1),
            PathQualityFrontier::singleton(PathQuality::PROVEN_COMPLETE),
            WitnessAlternatives::default(),
            None,
        );
        let owner = Arc::new(());
        let result = SummaryDataflowResult::from_parts(
            None,
            vec![
                ValueFlowFact::zero(),
                ValueFlowFact::meeting_fact(source, sink, uncertainty),
            ],
            vec![reached],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            SummaryCoverage::from_parts(Vec::new(), Vec::new(), Vec::new()),
            SolverTermination::FixedPoint,
            SolverWork::default(),
            SemanticWork::default(),
            SummaryMetrics::default(),
            WitnessArena::new(WitnessRetentionLimits::disabled()).into_store(),
            false,
            ReuseVerdict::Content,
        );
        let retained = ValueFlowMeeting::from_reached(
            source,
            sink,
            uncertainty,
            &result.reached()[0],
            0,
            Arc::clone(&owner),
        );
        let summary = ValueFlowSummaryResult {
            result,
            meetings: vec![retained.clone()].into_boxed_slice(),
            discovery_status: ValueFlowDiscoveryStatus::Complete,
            proven_by_authored_summaries: false,
            authored_arm_closures: Box::default(),
            owner,
        };

        let forged_reached = SummaryReachedFact::new(
            SummaryEntry::new(procedure, point.clone(), FactId::new(1)),
            point,
            FactId::new(1),
            PathQualityFrontier::singleton(PathQuality::PROVEN_COMPLETE),
            WitnessAlternatives::default(),
            None,
        );
        let forged = ValueFlowMeeting::from_reached(
            retained.source(),
            retained.sink(),
            uncertainty,
            &forged_reached,
            retained.reached_index(),
            Arc::clone(retained.owner()),
        );
        let limits = WitnessReconstructionLimits::default();

        assert_eq!(
            summary.witness_for_meeting(&forged, PathQuality::PROVEN_COMPLETE, limits),
            Err(SummaryWitnessError::TargetNotInResult)
        );
        assert_eq!(
            summary.source_witness_for_meeting(&forged, PathQuality::PROVEN_COMPLETE, limits),
            Err(SummaryWitnessError::TargetNotInResult)
        );
    }
}
