//! Coverage observed before a join operand can discard its producer rows.
use super::*;
use crate::analyzer::usages::effects::EffectCoverage;
use brokk_bifrost_core::analyzer::structural::resolution::MethodFamilyRelation;
use brokk_bifrost_rql_api::structural::results::{
    RESULT_SUBJECT_USE_CAPABILITY, SUPPRESSED_ROW_SET_CAPABILITY, flow_status_extent,
};

#[derive(Debug, Default)]
pub(super) struct ConsumedCoverage {
    // Fixed-size cause bits; callers only need to know whether any gap exists.
    causes: u8,
}

impl ConsumedCoverage {
    pub(super) fn is_complete(&self) -> bool {
        self.causes == 0
    }
    pub(super) fn mark_unknown(&mut self) {
        self.causes |= 1;
    }
    pub(super) fn merge(&mut self, other: Self) {
        self.causes |= other.causes;
    }
    pub(super) fn observe(
        &mut self,
        rows: &[PipelineRow],
        _state: &mut QueryExecutionState<'_>,
        _diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        for row in rows {
            let mut pending = vec![&row.value];
            while let Some(value) = pending.pop() {
                if let PipelineValue::Pair(pair) = value {
                    pending.push(&pair.left.value);
                    pending.push(&pair.right.value);
                } else if let Some(cause) = native_coverage(value) {
                    self.causes |= cause as u8;
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Cause {
    Partial = 2,
    Unsupported = 4,
    Cancelled = 8,
    Budget = 16,
    Truncated = 32,
}

fn incomplete(code: CodeQueryDiagnosticCode) -> Option<Cause> {
    Some(match code {
        CodeQueryDiagnosticCode::Cancelled => Cause::Cancelled,
        CodeQueryDiagnosticCode::SemanticBudgetExhausted => Cause::Budget,
        CodeQueryDiagnosticCode::TaintFindingTruncated => Cause::Truncated,
        _ => Cause::Partial,
    })
}
fn unsupported(_capability: &str) -> Option<Cause> {
    Some(Cause::Unsupported)
}
fn partial() -> Option<Cause> {
    Some(Cause::Partial)
}
fn extent(complete: bool) -> Option<Cause> {
    if complete { None } else { partial() }
}
// Match the producer's native status, not a rendered row or an additional read.
// The same statuses are mapped to the public coverage vocabulary in rql-api.
fn native_coverage(value: &PipelineValue) -> Option<Cause> {
    use SemanticPipelineValue as S;
    match value {
        PipelineValue::CallSite(site) => call_site_coverage(site),
        PipelineValue::ExpressionSite(site) => call_site_coverage(&site.call_site),
        PipelineValue::ReferenceSite(site) => extent(site.proof == UsageProof::Proven),
        PipelineValue::ReferenceEdge(edge) => extent(edge.row.proof == UsageProof::Proven),
        PipelineValue::Occurrence(value) => extent(
            !matches!(value.row.target, OccurrenceTarget::Unresolved(_))
                && value
                    .row
                    .candidates
                    .as_ref()
                    .is_none_or(|trace| trace.completeness.covers_rejections()),
        ),
        PipelineValue::ReceiverAnalysis(value)
        | PipelineValue::MemberTargetAnalysis(value)
        | PipelineValue::ReceiverOutcome(value) => receiver_coverage(value),
        PipelineValue::ReceiverEvidence(value) => receiver_coverage(&value.receiver),
        PipelineValue::FieldWriteValue(value) => receiver_coverage(&value.analysis),
        PipelineValue::DispatchOutcome(site) => extent(
            site.answer.coverage.is_exhaustive()
                && site.answer.unnamed_boundaries.is_empty()
                && site.answer.coverage_reasons.is_empty(),
        ),
        PipelineValue::DispatchTarget(target) => extent(
            target.site.answer.coverage.is_exhaustive()
                && target.site.answer.unnamed_boundaries.is_empty()
                && target.arm().proof == dispatch::DispatchProof::Proven
                && target.arm().completeness == dispatch::DispatchCompleteness::Complete
                && target.arm().boundary.is_none(),
        ),
        PipelineValue::JsxAttributeValue(value) => {
            extent(value.coverage == JsxValueCoverage::Complete && value.reason.is_none())
        }
        PipelineValue::PythonHierarchyFact(value) => {
            extent(value.coverage == "exhaustive" && value.reason.is_none())
        }
        PipelineValue::PythonRuleFact(value) => extent(value.row.completeness == "complete"),
        PipelineValue::ResolutionCandidate(value) => extent(
            value.completeness.covers_rejections()
                && value.occurrence.candidates.as_ref().is_some_and(|trace| trace.read_incompleteness.is_none())
                && !matches!(value.candidate.boundary,
                    crate::analyzer::structural::resolution::BoundaryStatus::ExternalDeclaredUnindexed
                    | crate::analyzer::structural::resolution::BoundaryStatus::ExternalUnknown),
        ),
        PipelineValue::CandidateHop(value) => extent(
            value
                .occurrence
                .candidates
                .as_ref()
                .is_none_or(|trace| trace.read_incompleteness.is_none()),
        ),
        PipelineValue::MemberSelection(value) => extent(
            value
                .completeness
                .is_some_and(|status| status.covers_rejections())
                && value.occurrence.candidates.as_ref().is_some_and(|trace| trace.read_incompleteness.is_none()),
        ),
        PipelineValue::OverloadSelection(value) => {
            extent(value.row().resolution.label() != "unknown_shape")
        }
        PipelineValue::CallableApplicability(value) => {
            extent(value.selection.selection.resolution.label() != "unknown_shape")
        }
        PipelineValue::FieldWrite(value) => extent(value.row.completeness == "complete"),
        PipelineValue::FieldRead(value) => extent(value.row.completeness == "complete"),
        PipelineValue::RuntimeKeyedReadValue(value) => extent(
            value.limitations.is_empty()
                && (value.conclusive_exclusion
                    || value.endpoint.as_ref().is_some_and(|endpoint| {
                        endpoint
                            .proof
                            .establishes_complete_evidence(&endpoint.completeness)
                    })),
        ),
        PipelineValue::CallBinding(value) => extent(
            value.site.report.coverage.label() == "exhaustive"
                && value.site.dispatch.coverage_status.is_exhaustive()
                && !value.site.dispatch.targets_truncated
                && value.site.dispatch.partial_cause.is_none()
                && value.site.dispatch.proof == Some(dispatch::DispatchProof::Proven)
                && value.site.dispatch.completeness
                    == Some(dispatch::DispatchCompleteness::Complete),
        ),
        PipelineValue::CallArgumentGroup(value) => shape_coverage(&value.shape),
        PipelineValue::CallArgument(value) => shape_coverage(&value.shape),
        PipelineValue::CallEffect(value) => {
            extent(value.report.coverage.is_exhaustive() && value.row().reason.is_none())
        }
        PipelineValue::CallResultContract(value) => {
            extent(value.coverage.is_exhaustive() && value.reason.is_none())
        }
        PipelineValue::CallResultObligation(value) => {
            extent(value.coverage.is_exhaustive() && value.reason.is_none())
        }
        PipelineValue::ResultContractUse(value) => extent(value.coverage.is_exhaustive()),
        PipelineValue::ResultContractFailureUse(value) => extent(value.coverage.is_exhaustive()),
        PipelineValue::NilnessOperation(value) => {
            nilness_coverage(value.proof, value.coverage, value.reason)
        }
        PipelineValue::AssignmentRelation(value) => {
            extent(value.coverage.is_exhaustive() && value.reason.is_none())
        }
        PipelineValue::SwitchCoverage(value) => extent(value.reason.is_none()),
        PipelineValue::DetachedTaskTransfer(value) => {
            extent(value.coverage == "exhaustive" && value.reason.is_none())
        }
        PipelineValue::ProcedureEffect(value) => {
            extent(value.subject.report.coverage.is_exhaustive())
        }
        PipelineValue::BranchRelation(value) => extent(value.row.verdict != "open"),
        PipelineValue::LoopRelation(value) => extent(value.row.verdict != "open"),
        PipelineValue::CppExpression(value) => extent(value.row.completeness == "complete"),
        PipelineValue::StatementReachability(value) => {
            extent(value.row.verdict != "open" && value.row.region_first != Some("open"))
        }
        PipelineValue::PendingCleanupFlow(value) => extent(value.row.coverage == "exhaustive"),
        PipelineValue::FailureHandlerState(value) => extent(value.row.coverage == "exhaustive"),
        PipelineValue::ControlRelation(value) => extent(value.public.completeness == "complete"),
        PipelineValue::CallableSignature(value) => {
            extent(value.report.signature.coverage.label() == "exact")
        }
        PipelineValue::SignatureParameter(value) => {
            extent(value.signature.report.signature.coverage.label() == "exact")
        }
        PipelineValue::LiteralOccurrence(value) => extent(value.row.coverage == "exact"),
        PipelineValue::DecoratedParameter(value) => {
            extent(value.row.coverage == "complete" && value.row.completion == "complete")
        }
        PipelineValue::AbsentMemberFinding(value) => extent(value.proof.is_proven()),
        PipelineValue::ConfigurationFact(value) => {
            extent(value.document.completeness().is_complete())
        }
        PipelineValue::SourceSet(value) | PipelineValue::BuildTarget(value) => extent(
            value.row().completeness.is_complete() && value.topology.completeness().is_complete(),
        ),
        PipelineValue::FileTargetOwnership(_) => extent(true),
        PipelineValue::TopologyEdge(value) => extent(value.completeness().is_complete()),
        PipelineValue::BuildConfiguration(value) => extent(value.row.file_status != "unknown"),
        PipelineValue::StateEvent(value) => extent(value.published_axes.iter().all(|axis| value.derivation().completeness.covers(axis))),
        PipelineValue::FlowRelation(value) => extent(value.published_axes.iter().all(|axis| value.completeness().covers(axis))),
        PipelineValue::RewritePath(value) => extent(
            value.file_paths.completeness.covers(value.row().domain)
                && value.row().outcome.kind().label() == "converged",
        ),
        PipelineValue::Semantic(S::CallResult(value)) => extent(value.coverage_complete()),
        PipelineValue::Semantic(S::Procedure(value)) => extent(value.coverage_complete()),
        PipelineValue::Semantic(S::ProgramPoint(value)) => extent(value.coverage_complete()),
        PipelineValue::Semantic(S::ControlEdge(value)) => extent(value.coverage_complete()),
        PipelineValue::Semantic(S::ProcedureReference(value)) => extent(
            value.public.evidence.proof == CodeQuerySemanticProof::Proven
                && value.public.evidence.completeness == CodeQuerySemanticCompleteness::Complete,
        ),
        PipelineValue::Semantic(S::ProgramPointReference(value)) => extent(
            value.public.evidence.proof == CodeQuerySemanticProof::Proven
                && value.public.evidence.completeness == CodeQuerySemanticCompleteness::Complete,
        ),
        PipelineValue::Semantic(S::ControlEdgeReference(value)) => extent(
            value.public.evidence.proof == CodeQuerySemanticProof::Proven
                && value.public.evidence.completeness == CodeQuerySemanticCompleteness::Complete,
        ),
        PipelineValue::Guard(value) => {
            let evidence = value
                .procedure
                .handle
                .semantics()
                .evidence_row(value.fact().evidence);
            extent(
                value.procedure.coverage_complete()
                    && evidence
                        .is_some_and(|e| e.proof.establishes_complete_evidence(&e.completeness)),
            )
        }
        PipelineValue::Semantic(S::TypestateWitness(value)) => extent(
            !value.public.abstained
                && !value.public.truncated
                && !value.public.alternatives_truncated
                && !value.public.retention_truncated
                && value.public.evidence.completeness == CodeQuerySemanticCompleteness::Complete,
        ),
        PipelineValue::Semantic(S::FlowWitness(value)) => extent(
            !value.public.truncated
                && !value.public.alternatives_truncated
                && !value.public.retention_truncated
                && value.public.evidence.completeness == CodeQuerySemanticCompleteness::Complete,
        ),
        PipelineValue::Semantic(S::AbsentMemberWitness(value)) => extent(
            !value.public.truncated
                && !value.public.alternatives_truncated
                && !value.public.retention_truncated
                && value.public.unavailable_reason.is_none()
                && value.public.evidence.completeness == CodeQuerySemanticCompleteness::Complete,
        ),
        PipelineValue::Semantic(S::FlowEndpoint(v)) => match flow_status_extent(v.public.status) {
            CodeQueryRowCoverageExtent::Exhaustive => None,
            CodeQueryRowCoverageExtent::Unsupported { .. } => unsupported("flow"),
            CodeQueryRowCoverageExtent::Incomplete { .. } => partial(),
        },
        PipelineValue::Semantic(S::TypestateFinding(v)) => {
            if !v.public.analysis_complete || v.public.abstained {
                incomplete(CodeQueryDiagnosticCode::TypestateAnalysisPartial)
            } else {
                None
            }
        }
        PipelineValue::Semantic(S::TaintFinding(v)) => {
            if v.public.origins_truncated || v.public.witnesses_truncated {
                Some(Cause::Truncated)
            } else if v.public.evidence.completeness == CodeQuerySemanticCompleteness::Partial {
                partial()
            } else {
                None
            }
        }
        PipelineValue::Semantic(S::RustMarkerImpl(v)) => extent(v.row.completeness == "complete"),
        PipelineValue::Semantic(S::RustPointerFinding(v)) => {
            extent(v.row.completeness != "partial")
        }
        PipelineValue::ClassSetRow(v) => extent(v.status == "known"),
        PipelineValue::ResultSubjectUse(v) => {
            use CodeQueryResultSubjectOutcome as O;
            let row = &v.row;
            match row.outcome {
                O::Unsupported => unsupported(RESULT_SUBJECT_USE_CAPABILITY),
                O::Cancelled => incomplete(CodeQueryDiagnosticCode::Cancelled),
                O::BudgetExhausted => incomplete(CodeQueryDiagnosticCode::SemanticBudgetExhausted),
                O::Proven if row.origin.is_some() && row.completeness == "complete" => None,
                _ => partial(),
            }
        }
        PipelineValue::CallShape(v) => shape_coverage(v),
        PipelineValue::PointsToCandidate(v) => extent(
            v.proof == "proven"
                && v.completeness == "complete"
                && v.coverage == "exhaustive"
                && v.object_cardinality == Some("singleton")
                && v.object_id.is_some(),
        ),
        PipelineValue::CallableMetrics(v) => match v.coverage() {
            "exact" => None,
            "incomplete" => partial(),
            _ => unsupported("callable-metrics"),
        },
        PipelineValue::MemberFamily(v) => match v.answer.outcome.label() {
            "proven" | "no_family" => None,
            "unsupported" => unsupported("member-family"),
            _ => partial(),
        },
        PipelineValue::MemberFamilyEdge(v) => {
            let outcome = match v.edge().relation {
                MethodFamilyRelation::Overrides | MethodFamilyRelation::Implements => {
                    v.family.answer.ancestors.outcome
                }
                MethodFamilyRelation::OverriddenBy | MethodFamilyRelation::ImplementedBy => {
                    v.family.answer.descendants.outcome
                }
            };
            extent(member_family::family_coverage(outcome) == "exhaustive")
        }
        PipelineValue::ContractCase(v) => extent(v.row.complete),
        PipelineValue::ValueTransfer(v) => extent(v.row.complete),
        PipelineValue::GuardedPath(v) => extent(v.row.complete),
        _ => None,
    }
}

fn call_site_coverage(site: &CallSiteValue) -> Option<Cause> {
    let complete = site.0.proof == UsageProof::Proven
        && site.6.as_ref().is_none_or(|target| {
            !target.is_unsettled() && target.boundary_kind.is_none() && target.reason.is_none()
        });
    extent(complete)
}

fn receiver_coverage(value: &ReceiverAnalysisValue) -> Option<Cause> {
    use crate::analyzer::usages::receiver_query::ReceiverQueryAnalysis;
    let resolved = match &value.report.analysis {
        ReceiverQueryAnalysis::Values(outcome) => outcome.values().is_some(),
        ReceiverQueryAnalysis::MemberTargets(outcome) => outcome.values().is_some(),
    };
    extent(
        resolved
            && !value.report.candidates_truncated
            && !value.report.possible_candidates_suppressed
            && value.report.semantic_unsupported.is_none()
            && value.report.definition_diagnostics.is_empty(),
    )
}

fn shape_coverage(value: &CallShapeValue) -> Option<Cause> {
    let outcome = &value.report.outcome;
    let ok = matches!(
        outcome.coverage.label(),
        "exact" | "exact_macro_derived" | "admitted_candidate_macro"
    );
    if ok {
        None
    } else {
        unsupported(SUPPRESSED_ROW_SET_CAPABILITY)
    }
}

// A certainty reason describes the finding, not a gap in the row set.
fn nilness_coverage(proof: &str, coverage: EffectCoverage, reason: Option<&str>) -> Option<Cause> {
    extent(
        coverage.is_exhaustive()
            && (reason.is_none()
                || (proof == "exact" && reason == Some("nil_path_condition_undecided"))),
    )
}

#[cfg(test)]
mod nilness_tests {
    use super::*;

    #[test]
    fn certainty_reason_does_not_make_exact_nilness_coverage_partial() {
        let reason = Some("nil_path_condition_undecided");
        assert!(nilness_coverage("exact", EffectCoverage::Exhaustive, reason).is_none());
        assert!(nilness_coverage("unknown", EffectCoverage::Exhaustive, reason).is_some());
        assert!(nilness_coverage("exact", EffectCoverage::Open, reason).is_some());
        assert!(
            nilness_coverage(
                "exact",
                EffectCoverage::Exhaustive,
                Some("scalar_fact_unknown")
            )
            .is_some()
        );
    }
}
