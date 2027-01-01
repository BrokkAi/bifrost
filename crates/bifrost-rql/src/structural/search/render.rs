use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelNamespace;

use super::configuration::ScalarValue;
use super::dispatch::{DispatchCompleteness, DispatchProof};
use super::presentation::PresentationRefusal;
use super::results::CodeQueryConfigurationFact;
use super::results::CodeQueryCrossDomain;
use super::results::CodeQueryMatchRelations;
use super::results::CodeQueryPair;
use super::results::CodeQueryPointsToCandidate;
use super::results::CodeQueryReferenceFacets;
use super::results::CodeQueryRuntimeKeyedReadValue;
use super::results::CodeQuerySourceSpan;
use super::*;
use brokk_bifrost_core::admitted_text::AdmittedText;
use std::sync::Arc;

use brokk_bifrost_analysis::site_context::{
    SiteAdmission, SiteAdmissionRefusal, SiteContextView, SiteLocationView, UnrenderedReason,
};

use brokk_bifrost_core::analyzer::model::CallableArity;
use brokk_bifrost_core::analyzer::structural::resolution::MethodFamilyRelation;
use brokk_bifrost_flow_api::type_flow::result::AbsentMemberProof;

use super::call_binding::{semantic_model_origin_label, semantic_model_proof_label};
use brokk_bifrost_core::analyzer::configuration::ConfigurationNodeKind;
use brokk_bifrost_core::analyzer::structural::materialization::SourceExportLocalDefinition;

pub(super) fn public_range(facts: &FileFacts, range: Range) -> CodeQueryRange {
    range_for_span(
        facts,
        Span {
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn insert_pipeline_row_budgeted(
    rows: &mut Vec<PipelineRow>,
    indexes: &mut HashMap<PipelineKey, usize>,
    value: PipelineValue,
    traces: Vec<PipelineTrace>,
    provenance_truncated: bool,
    rows_reservation: &mut MemoryReservation,
    index_reservation: &mut MemoryReservation,
    seed_cache: &mut SeedMemo,
) -> Result<(), MemoryBudgetExceeded> {
    if let PipelineValue::DispatchTarget(target) = &value
        && !traces.is_empty()
    {
        for trace in traces {
            let mut target = target.clone();
            let fact = trace.seed.facts.node(trace.seed.fact_match.node);
            let span = trace.seed.fact_match.display_span(&trace.seed.facts);
            target.root_id = match_id(&rel_path_string(&trace.seed.file), fact.kind.label(), span);
            let row_value = PipelineValue::DispatchTarget(target);
            let row_traces = vec![trace];
            let tracked_bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
                &row_value,
                &row_traces,
                &[],
                None,
            );
            merge_pipeline_row_budgeted(
                rows,
                indexes,
                PipelineRow {
                    call_path_evidence: None,
                    value: row_value,
                    traces: row_traces,
                    provenance_truncated,
                    row_projection: Vec::new(),
                    tracked_bytes,
                },
                rows_reservation,
                index_reservation,
                seed_cache,
            )?;
        }
        return Ok(());
    }
    let tracked_bytes =
        memory_accounting::compute_pipeline_row_tracked_bytes(&value, &traces, &[], None);
    merge_pipeline_row_budgeted(
        rows,
        indexes,
        PipelineRow {
            call_path_evidence: None,
            value,
            traces,
            provenance_truncated,
            row_projection: Vec::new(),
            tracked_bytes,
        },
        rows_reservation,
        index_reservation,
        seed_cache,
    )
}

pub(super) fn merge_pipeline_row_budgeted(
    rows: &mut Vec<PipelineRow>,
    indexes: &mut HashMap<PipelineKey, usize>,
    incoming: PipelineRow,
    rows_reservation: &mut MemoryReservation,
    index_reservation: &mut MemoryReservation,
    seed_cache: &mut SeedMemo,
) -> Result<(), MemoryBudgetExceeded> {
    merge_pipeline_row_with_reserved_bytes(
        rows,
        indexes,
        incoming,
        rows_reservation,
        index_reservation,
        0,
        seed_cache,
    )
}

pub(super) fn merge_pipeline_row_with_reserved_bytes(
    rows: &mut Vec<PipelineRow>,
    indexes: &mut HashMap<PipelineKey, usize>,
    mut incoming: PipelineRow,
    rows_reservation: &mut MemoryReservation,
    index_reservation: &mut MemoryReservation,
    incoming_reserved: usize,
    seed_cache: &mut SeedMemo,
) -> Result<(), MemoryBudgetExceeded> {
    let key = incoming.value.key();
    if let Some(&index) = indexes.get(&key) {
        let row = &mut rows[index];
        let old_tracked = row.tracked_bytes;
        let new_traces_bytes = if incoming
            .traces
            .first()
            .is_some_and(|trace| trace.window_order.is_some())
        {
            incoming
                .traces
                .iter()
                .fold(0_usize, |acc, t| acc.saturating_add(t.tracked_bytes))
        } else {
            let remaining = MAX_PROVENANCE_TRACES.saturating_sub(row.traces.len());
            incoming
                .traces
                .iter()
                .take(remaining)
                .fold(0_usize, |acc, t| acc.saturating_add(t.tracked_bytes))
        };
        let extra = new_traces_bytes.saturating_add(
            incoming
                .call_path_evidence
                .as_ref()
                .map_or(0, memory_accounting::call_path_evidence_bytes),
        );
        let mut reserve_extra = |value_growth| {
            let bytes = extra
                .saturating_add(value_growth)
                .saturating_sub(incoming_reserved);
            reserve_query_bytes(seed_cache, rows_reservation, bytes)?;
            Ok(bytes)
        };
        let extra_reserved = match (&mut row.value, incoming.value) {
            (
                PipelineValue::AbsentMemberFinding(existing),
                PipelineValue::AbsentMemberFinding(other),
            ) => {
                // Merge into a candidate so a refusal leaves the retained row intact.
                let old_value_bytes = memory_accounting::absent_member_finding_bytes(existing);
                let mut merged = existing.as_ref().clone();
                merged.merge_evidence(*other);
                let new_value_bytes = memory_accounting::absent_member_finding_bytes(&merged);
                let delta = new_value_bytes.saturating_sub(old_value_bytes);
                let reserved = reserve_extra(delta)?;
                **existing = merged;
                reserved
            }
            (PipelineValue::CallSite(existing), PipelineValue::CallSite(other)) => {
                // Compute exact retained growth without cloning before reserving so
                // a budget refusal leaves the retained row intact and a large row
                // never allocates an uncharged clone (#15124).
                let delta = memory_accounting::call_site_merge_growth_bytes(existing, &other);
                let reserved = reserve_extra(delta)?;
                existing.merge_evidence(*other);
                reserved
            }
            (PipelineValue::ExpressionSite(existing), PipelineValue::ExpressionSite(other)) => {
                let delta = memory_accounting::expression_site_merge_growth_bytes(existing, &other);
                let reserved = reserve_extra(delta)?;
                existing.merge_evidence(*other);
                reserved
            }
            (existing, other) => {
                let reserved = reserve_extra(0)?;
                if let Err(exceeded) = existing.merge_evidence(other, rows_reservation, seed_cache)
                {
                    rows_reservation.release(reserved);
                    return Err(exceeded);
                }
                reserved
            }
        };
        if let Some(evidence) = incoming.call_path_evidence.take() {
            match &mut row.call_path_evidence {
                Some(existing) => existing.merge(evidence),
                slot @ None => *slot = Some(evidence),
            }
        }
        merge_pipeline_provenance(row, incoming.traces, incoming.provenance_truncated);
        let actual_tracked = memory_accounting::compute_pipeline_row_tracked_bytes(
            &row.value,
            &row.traces,
            &row.row_projection,
            row.call_path_evidence.as_ref(),
        );
        let reserved_total = old_tracked
            .saturating_add(incoming_reserved)
            .saturating_add(extra_reserved);
        if actual_tracked < reserved_total {
            rows_reservation.release(reserved_total - actual_tracked);
        }
        row.tracked_bytes = actual_tracked;
        return Ok(());
    }

    if incoming.traces.len() > MAX_PROVENANCE_TRACES {
        incoming.provenance_truncated = true;
        incoming.traces.truncate(MAX_PROVENANCE_TRACES);
        incoming.tracked_bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
            &incoming.value,
            &incoming.traces,
            &incoming.row_projection,
            incoming.call_path_evidence.as_ref(),
        );
    }
    let row_bytes = incoming.tracked_bytes;
    let key_bytes = memory_accounting::pipeline_key_bytes(&key);
    let extra = row_bytes.saturating_sub(incoming_reserved);
    reserve_query_bytes(seed_cache, rows_reservation, extra)?;
    if let Err(exceeded) = reserve_query_bytes(seed_cache, index_reservation, key_bytes) {
        rows_reservation.release(extra);
        return Err(exceeded);
    }
    rows_reservation.release(incoming_reserved.saturating_sub(row_bytes));
    indexes.insert(key, rows.len());
    rows.push(incoming);
    Ok(())
}

/// Combine bounded contributing provenance without changing either row's value.
pub(super) fn merge_pipeline_provenance(
    row: &mut PipelineRow,
    traces: Vec<PipelineTrace>,
    provenance_truncated: bool,
) {
    if traces
        .first()
        .is_some_and(|trace| trace.window_order.is_some())
    {
        row.traces.extend(traces);
        row.traces.sort_by_key(|trace| {
            trace
                .window_order
                .expect("windowed provenance carries its input order")
        });
        row.provenance_truncated |=
            provenance_truncated || row.traces.len() > MAX_PROVENANCE_TRACES;
        row.traces.truncate(MAX_PROVENANCE_TRACES);
        return;
    }
    let remaining = MAX_PROVENANCE_TRACES.saturating_sub(row.traces.len());
    if traces.len() > remaining {
        row.provenance_truncated = true;
    }
    row.traces.extend(traces.into_iter().take(remaining));
    row.provenance_truncated |= provenance_truncated;
}

pub(super) fn render_pipeline_item(
    analyzer: &dyn IAnalyzer,
    row: PipelineRow,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> Result<CodeQueryResultItem, PresentationRefusal> {
    let provenance = row
        .traces
        .iter()
        .map(|trace| render_provenance(analyzer, trace, detail, cache))
        .collect();
    let value = match row.value {
        PipelineValue::Pair(pair) => CodeQueryResultValue::Pair {
            value: Box::new(CodeQueryPair {
                left: Box::new(render_pipeline_item(
                    analyzer,
                    pair.left.clone(),
                    detail,
                    cache,
                )?),
                right: Box::new(render_pipeline_item(
                    analyzer,
                    pair.right.clone(),
                    detail,
                    cache,
                )?),
            }),
        },
        PipelineValue::StructuralMatch(seed) => {
            let mut value = render_match(
                analyzer,
                seed.language,
                &seed.file,
                &seed.facts,
                &seed.fact_match,
                detail,
                cache,
            );
            value.python_import = seed.python_import.clone().map(Box::new);
            CodeQueryResultValue::StructuralMatch { value }
        }
        PipelineValue::Declaration(declaration) => CodeQueryResultValue::Declaration {
            value: render_declaration(analyzer, &declaration, detail, cache),
        },
        PipelineValue::Semantic(value) => value.public_result(),
        PipelineValue::File(file) => CodeQueryResultValue::File {
            value: render_file(analyzer, &file),
        },
        PipelineValue::ReferenceSite(site) => CodeQueryResultValue::ReferenceSite {
            value: Box::new(render_reference_site(analyzer, &site, detail, cache)),
        },
        PipelineValue::CallSite(site) => CodeQueryResultValue::CallSite {
            value: Box::new(render_call_site(analyzer, &site, detail, cache)?),
        },
        PipelineValue::ExpressionSite(site) => CodeQueryResultValue::ExpressionSite {
            value: Box::new(render_expression_site(analyzer, &site, cache)?),
        },
        PipelineValue::JsxAttributeValue(value) => CodeQueryResultValue::JsxAttributeValue {
            value: Box::new(render_jsx_attribute_value(analyzer, &value, detail, cache)),
        },
        PipelineValue::ReceiverAnalysis(value) => CodeQueryResultValue::ReceiverAnalysis {
            value: Box::new(render_receiver_analysis(analyzer, &value, detail, cache)),
        },
        PipelineValue::MemberTargetAnalysis(value) => CodeQueryResultValue::MemberTargetAnalysis {
            value: Box::new(render_member_target_analysis(
                analyzer, &value, detail, cache,
            )),
        },
        PipelineValue::ReceiverOutcome(value) => CodeQueryResultValue::ReceiverOutcome {
            value: Box::new(render_receiver_outcome(analyzer, &value, cache)),
        },
        PipelineValue::ReceiverEvidence(value) => CodeQueryResultValue::ReceiverEvidence {
            value: Box::new(render_receiver_evidence(analyzer, &value, cache)),
        },
        PipelineValue::PointsToCandidate(value) => CodeQueryResultValue::PointsToCandidate {
            value: Box::new(render_points_to_candidate(analyzer, &value, cache)),
        },
        PipelineValue::FieldWriteValue(value) => CodeQueryResultValue::FieldWriteValue {
            value: Box::new(render_field_write_value(analyzer, &value, detail, cache)),
        },
        PipelineValue::RuntimeKeyedReadValue(value) => {
            CodeQueryResultValue::RuntimeKeyedReadValue {
                value: Box::new(render_runtime_keyed_read_value(analyzer, &value, cache)),
            }
        }
        PipelineValue::CallShape(value) => CodeQueryResultValue::CallShape {
            value: Box::new(render_call_shape(analyzer, &value, cache)),
        },
        PipelineValue::CallArgumentGroup(value) => CodeQueryResultValue::CallArgumentGroup {
            value: Box::new(render_call_argument_group(analyzer, &value, cache)),
        },
        PipelineValue::CallArgument(value) => CodeQueryResultValue::CallArgument {
            value: Box::new(render_call_shape_argument(analyzer, &value, cache)?),
        },
        PipelineValue::CallBinding(value) => CodeQueryResultValue::CallBinding {
            value: Box::new(render_call_binding(analyzer, &value, detail, cache)?),
        },
        PipelineValue::CallEffect(value) => CodeQueryResultValue::CallEffect {
            value: Box::new(render_call_effect(analyzer, &value, detail, cache)),
        },
        PipelineValue::CallResultContract(value) => CodeQueryResultValue::CallResultContract {
            value: Box::new(render_call_result_contract(analyzer, &value, detail, cache)),
        },
        PipelineValue::CallResultObligation(value) => CodeQueryResultValue::CallResultObligation {
            value: Box::new(render_call_result_obligation(analyzer, &value, cache)),
        },
        PipelineValue::ResultSubjectUse(value) => {
            debug_assert!(
                value.row.proof != "proven"
                    || (!value.assignment_conversions.is_empty()
                        && value.assignment_conversions.len()
                            == value.row.conversion_witnesses.len()
                        && value
                            .assignment_conversions
                            .iter()
                            .all(|evidence| evidence.preserves_reference_identity()))
            );
            CodeQueryResultValue::ResultSubjectUse {
                value: Box::new(value.row),
            }
        }
        PipelineValue::ResultContractUse(value) => CodeQueryResultValue::ResultContractUse {
            value: Box::new(render_result_contract_use(analyzer, &value, cache)),
        },
        PipelineValue::ResultContractFailureUse(value) => {
            CodeQueryResultValue::ResultContractFailureUse {
                value: Box::new(render_result_contract_failure_use(analyzer, &value, cache)),
            }
        }
        PipelineValue::NilnessOperation(value) => CodeQueryResultValue::NilnessOperation {
            value: Box::new(render_nilness_operation(analyzer, &value, cache)),
        },
        PipelineValue::SwitchCoverage(value) => CodeQueryResultValue::SwitchCoverage {
            value: Box::new(render_switch_coverage(analyzer, &value, cache)),
        },
        PipelineValue::AssignmentRelation(value) => CodeQueryResultValue::AssignmentRelation {
            value: Box::new(render_assignment_relation(analyzer, &value, cache)),
        },
        PipelineValue::ClassSetRow(value) => CodeQueryResultValue::ClassSetRow {
            value: Box::new(render_class_set_row(analyzer, &value, cache)),
        },
        PipelineValue::AbsentMemberFinding(value) => CodeQueryResultValue::AbsentMemberFinding {
            value: Box::new(render_absent_member_finding(analyzer, &value, cache)),
        },
        PipelineValue::DetachedTaskTransfer(value) => CodeQueryResultValue::DetachedTaskTransfer {
            value: Box::new(render_detached_task_transfer(analyzer, &value, cache)),
        },
        PipelineValue::ProcedureEffect(value) => CodeQueryResultValue::ProcedureEffect {
            value: Box::new(render_procedure_effect(analyzer, &value, cache)),
        },
        PipelineValue::CallableSignature(value) => CodeQueryResultValue::CallableSignature {
            value: Box::new(render_callable_signature(analyzer, &value, detail, cache)),
        },
        PipelineValue::LiteralOccurrence(value) => CodeQueryResultValue::LiteralOccurrence {
            value: Box::new(render_literal_occurrence(&value)),
        },
        PipelineValue::CallableMetrics(value) => CodeQueryResultValue::CallableMetrics {
            value: Box::new(render_callable_metrics(analyzer, &value, detail, cache)),
        },
        PipelineValue::SignatureParameter(value) => CodeQueryResultValue::SignatureParameter {
            value: Box::new(render_signature_parameter(analyzer, &value, cache)),
        },
        PipelineValue::DecoratedParameter(value) => CodeQueryResultValue::DecoratedParameter {
            value: Box::new(render_decorated_parameter(&value)),
        },
        PipelineValue::CallableApplicability(value) => {
            CodeQueryResultValue::CallableApplicability {
                value: Box::new(render_callable_applicability(
                    analyzer, &value, detail, cache,
                )),
            }
        }
        PipelineValue::OverloadSelection(value) => CodeQueryResultValue::OverloadSelection {
            value: Box::new(render_overload_selection(analyzer, &value, cache)),
        },
        PipelineValue::MemberSelection(value) => CodeQueryResultValue::MemberSelection {
            value: Box::new(render_member_selection(analyzer, &value, cache)),
        },
        PipelineValue::Occurrence(value) => CodeQueryResultValue::Occurrence {
            value: Box::new(render_occurrence(analyzer, &value, detail, cache)),
        },
        PipelineValue::LexicalScope(value) => CodeQueryResultValue::LexicalScope {
            value: Box::new(render_scope(analyzer, &value, cache)),
        },
        PipelineValue::Binding(value) => CodeQueryResultValue::Binding {
            value: Box::new(render_binding(analyzer, &value, cache)),
        },
        PipelineValue::ResolutionCandidate(value) => CodeQueryResultValue::ResolutionCandidate {
            value: Box::new(render_resolution_candidate(analyzer, &value, detail, cache)),
        },
        PipelineValue::CandidateHop(value) => CodeQueryResultValue::CandidateHop {
            value: Box::new(render_candidate_hop(analyzer, &value, detail, cache)),
        },
        PipelineValue::DispatchOutcome(value) => CodeQueryResultValue::DispatchOutcome {
            value: Box::new(render_dispatch_outcome(analyzer, &value, cache)),
        },
        PipelineValue::DispatchTarget(value) => CodeQueryResultValue::DispatchTarget {
            value: Box::new(render_dispatch_target(analyzer, &value, detail, cache)),
        },
        PipelineValue::MemberFamily(value) => CodeQueryResultValue::MemberFamily {
            value: Box::new(render_member_family(analyzer, &value, detail, cache)),
        },
        PipelineValue::MemberFamilyEdge(value) => CodeQueryResultValue::MemberFamilyEdge {
            value: Box::new(render_member_family_edge(analyzer, &value, detail, cache)),
        },
        PipelineValue::PythonHierarchyFact(value) => CodeQueryResultValue::PythonHierarchyFact {
            value: Box::new(render_python_hierarchy_fact(
                analyzer, &value, detail, cache,
            )),
        },
        PipelineValue::GenerationSite(value) => CodeQueryResultValue::GenerationSite {
            value: Box::new(render_generation_site(analyzer, &value, cache)),
        },
        PipelineValue::Export(value) => CodeQueryResultValue::Export {
            value: Box::new(render_export(analyzer, &value, cache)),
        },
        PipelineValue::DeclarationState(value) => CodeQueryResultValue::DeclarationState {
            value: Box::new(render_declaration_state(analyzer, &value, cache)),
        },
        PipelineValue::ReferenceEdge(value) => CodeQueryResultValue::ReferenceEdge {
            value: Box::new(render_reference_edge(analyzer, &value, detail, cache)),
        },
        PipelineValue::StateEvent(value) => CodeQueryResultValue::StateEvent {
            value: Box::new(render_state_event(analyzer, &value, cache)),
        },
        PipelineValue::BindingInitializerCall(value) => {
            CodeQueryResultValue::BindingInitializerCall {
                value: Box::new(value.row.clone()),
            }
        }
        PipelineValue::FieldWrite(value) => CodeQueryResultValue::FieldWrite {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::FieldRead(value) => CodeQueryResultValue::FieldRead {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::FlowRelation(value) => CodeQueryResultValue::FlowRelation {
            value: Box::new(render_flow_relation(analyzer, &value, cache)),
        },
        PipelineValue::ControlRelation(value) => CodeQueryResultValue::ControlRelation {
            value: Box::new(control_relations::public_control_relation(&value)),
        },
        PipelineValue::FailureHandlerState(value) => CodeQueryResultValue::FailureHandlerState {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::BranchRelation(value) => CodeQueryResultValue::BranchRelation {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::ContractCase(value) => CodeQueryResultValue::ContractCase {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::ValueTransfer(value) => CodeQueryResultValue::ValueTransfer {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::GuardedPath(value) => CodeQueryResultValue::GuardedPath {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::LoopRelation(value) => CodeQueryResultValue::LoopRelation {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::Directive(value) => CodeQueryResultValue::Directive {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::CppExpression(value) => CodeQueryResultValue::CppExpression {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::StatementReachability(value) => {
            CodeQueryResultValue::StatementReachability {
                value: Box::new(value.row.clone()),
            }
        }
        PipelineValue::PendingCleanupFlow(value) => CodeQueryResultValue::PendingCleanupFlow {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::PythonRuleFact(value) => CodeQueryResultValue::PythonRuleFact {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::LockHeld(value) => CodeQueryResultValue::LockHeld {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::Guard(value) => CodeQueryResultValue::Guard {
            value: Box::new(guards::public_guard(&value)),
        },
        PipelineValue::SourceSet(value) => CodeQueryResultValue::SourceSet {
            value: Box::new(topology_rows::public_source_set(&value)),
        },
        PipelineValue::FileTargetOwnership(value) => CodeQueryResultValue::FileTargetOwnership {
            value: Box::new(value.row.clone()),
        },
        PipelineValue::BuildTarget(value) => CodeQueryResultValue::BuildTarget {
            value: Box::new(topology_rows::public_build_target(&value)),
        },
        PipelineValue::TopologyEdge(value) => CodeQueryResultValue::TopologyEdge {
            value: Box::new(topology_rows::public_topology_edge(&value)),
        },
        PipelineValue::BuildConfiguration(value) => CodeQueryResultValue::BuildConfiguration {
            value: Box::new(value.row),
        },
        PipelineValue::RewritePath(value) => CodeQueryResultValue::RewritePath {
            value: Box::new(render_rewrite_path(analyzer, &value, cache)),
        },
        PipelineValue::QualifiedPath(value) => CodeQueryResultValue::QualifiedPath {
            value: Box::new(render_qualified_path(analyzer, &value, cache)),
        },
        PipelineValue::PathSegment(value) => CodeQueryResultValue::PathSegment {
            value: Box::new(render_path_segment(analyzer, &value, cache)),
        },
        PipelineValue::DependencyEvidence(value) => CodeQueryResultValue::DependencyEvidence {
            value: Box::new(dependency_evidence::public_row(&value)),
        },
        PipelineValue::ConfigurationFact(value) => CodeQueryResultValue::ConfigurationFact {
            value: Box::new(render_configuration_fact(analyzer, &value, cache)),
        },
        PipelineValue::CrossDomain(value) => CodeQueryResultValue::CrossDomain {
            value: Box::new(render_cross_domain(analyzer, *value, detail, cache)),
        },
    };
    Ok(CodeQueryResultItem {
        value,
        provenance,
        provenance_truncated: row.provenance_truncated,
        row_projection: row.row_projection,
    })
}

pub(super) fn render_provenance(
    analyzer: &dyn IAnalyzer,
    trace: &PipelineTrace,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryProvenance {
    CodeQueryProvenance {
        branch: trace.branch.clone(),
        seed: render_seed_ref(&trace.seed, detail),
        steps: trace
            .collect_steps()
            .into_iter()
            .map(|step| CodeQueryProvenanceStep {
                op: step.op.label(),
                result: {
                    let mut result = render_trace_value_ref(analyzer, &step.value, detail, cache);
                    if let CodeQueryResultRef::Procedure { source_owner, .. } = &mut result
                        && let PipelineTraceValue::Semantic(value) = &step.value
                    {
                        *source_owner = procedure_source_owner(
                            analyzer,
                            &trace.seed,
                            value.file(),
                            value.detailed_projection().byte_span,
                            cache,
                        );
                    }
                    result
                },
                via: step.via.as_ref().map(|via| match via {
                    PipelineVia::ReferenceSite(site) => {
                        render_reference_site_ref(analyzer, site, detail, cache)
                    }
                    PipelineVia::CallSite(site) => render_call_site_ref(analyzer, site, cache),
                }),
            })
            .collect(),
    }
}

/// Render one provenance value as a compact reference to its row: the row's
/// family, exact location, and the identity fields that family carries.
pub(super) fn render_trace_value_ref(
    analyzer: &dyn IAnalyzer,
    value: &PipelineTraceValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    match value {
        PipelineTraceValue::StructuralMatch(seed) => render_seed_ref(seed, detail),
        PipelineTraceValue::Declaration(declaration) => {
            render_declaration_ref(analyzer, declaration, detail, cache)
        }
        PipelineTraceValue::Semantic(value) => value.public_ref(),
        PipelineTraceValue::PreparedSemantic(value) => value.public_ref(),
        PipelineTraceValue::File(file) => render_file_ref(file),
        PipelineTraceValue::ReferenceSite(site) => {
            render_reference_site_ref(analyzer, site, detail, cache)
        }
        PipelineTraceValue::CallSite(site) => render_call_site_ref(analyzer, site, cache),
        PipelineTraceValue::ExpressionSite(site) => {
            render_expression_site_ref(analyzer, site, cache)
        }
        PipelineTraceValue::JsxAttributeValue(value) => {
            render_jsx_attribute_value_ref(analyzer, value, cache)
        }
        PipelineTraceValue::ReceiverAnalysis(value) => {
            render_receiver_analysis_ref(analyzer, value, cache)
        }
        PipelineTraceValue::MemberTargetAnalysis(value) => {
            render_member_target_analysis_ref(analyzer, value, cache)
        }
        PipelineTraceValue::ReceiverOutcome(value) => {
            render_receiver_outcome_ref(analyzer, value, cache)
        }
        PipelineTraceValue::ReceiverEvidence(value) => {
            render_receiver_evidence_ref(analyzer, value, cache)
        }
        PipelineTraceValue::PointsToCandidate(value) => {
            render_points_to_candidate_ref(analyzer, value, cache)
        }
        PipelineTraceValue::FieldWriteValue(value) => {
            render_field_write_value_ref(analyzer, value, cache)
        }
        PipelineTraceValue::RuntimeKeyedReadValue(value) => {
            render_runtime_keyed_read_value_ref(analyzer, value, cache)
        }
        PipelineTraceValue::CallShape(value) => {
            let rendered = render_call_shape(analyzer, value, cache);
            CodeQueryResultRef::CallShape {
                id: rendered.id,
                site_id: rendered.site_id,
                path: rendered.path,
                range: rendered.range,
                call_kind: rendered.call_kind,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::CallArgumentGroup(value) => {
            let rendered = render_call_argument_group(analyzer, value, cache);
            CodeQueryResultRef::CallArgumentGroup {
                id: rendered.id,
                site_id: rendered.site_id,
                path: rendered.path,
                range: rendered.range,
                kind: rendered.kind,
            }
        }
        PipelineTraceValue::CallArgument(value) => {
            super::scalar_projection::project_call_argument_ref(analyzer, value, cache)
        }
        PipelineTraceValue::CallBinding(value) => {
            super::scalar_projection::project_call_binding_ref(analyzer, value, cache)
        }
        PipelineTraceValue::CallEffect(value) => {
            let rendered = render_call_effect(analyzer, value, detail, cache);
            CodeQueryResultRef::CallEffect {
                id: rendered.id,
                site_id: rendered.site_id,
                path: rendered.path,
                range: rendered.range,
                effect_id: rendered.effect_id,
                derivation: rendered.derivation,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::CallResultContract(value) => {
            let rendered = render_call_result_contract(analyzer, value, detail, cache);
            CodeQueryResultRef::CallResultContract {
                id: rendered.id,
                site_id: rendered.site_id,
                path: rendered.path,
                range: rendered.range,
                result_ordinal: rendered.result_ordinal,
                condition_result_ordinal: rendered.condition_result_ordinal,
                predicate: rendered.predicate,
                result_success_predicate: rendered.result_success_predicate,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::CallResultObligation(value) => {
            let rendered = render_call_result_obligation(analyzer, value, cache);
            CodeQueryResultRef::CallResultObligation {
                id: rendered.id,
                site_id: rendered.site_id,
                path: rendered.path,
                range: rendered.range,
                obligation_kind: rendered.obligation_kind,
                result_use: rendered.result_use,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::ResultSubjectUse(value) => {
            let row = &value.row;
            CodeQueryResultRef::ResultSubjectUse {
                id: row.id.clone(),
                origin_id: row.origin.as_ref().map(|origin| origin.id.clone()),
                path: row.path.clone(),
                range: row.receiver_range,
                proof: row.proof,
                completeness: row.completeness,
                outcome: row.outcome,
            }
        }
        PipelineTraceValue::ResultContractUse(value) => {
            let rendered = render_result_contract_use(analyzer, value, cache);
            CodeQueryResultRef::ResultContractUse {
                id: rendered.id,
                acquisition_id: rendered.acquisition_id,
                path: rendered.path,
                range: rendered.range,
                use_kind: rendered.use_kind,
                parameter_ordinal: rendered.parameter_ordinal,
                applicability: rendered.applicability,
                guard: rendered.guard,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::ResultContractFailureUse(value) => {
            let rendered = render_result_contract_failure_use(analyzer, value, cache);
            CodeQueryResultRef::ResultContractFailureUse {
                id: rendered.id,
                acquisition_id: rendered.acquisition_id,
                path: rendered.path,
                range: rendered.range,
                provenance: rendered.failure_provenance,
                consumer: rendered.consumer,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::NilnessOperation(value) => {
            let rendered = render_nilness_operation(analyzer, value, cache);
            CodeQueryResultRef::NilnessOperation {
                id: rendered.id,
                path: rendered.path,
                range: rendered.range,
                use_kind: rendered.use_kind,
                fact: rendered.fact,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::SwitchCoverage(value) => {
            let rendered = render_switch_coverage(analyzer, value, cache);
            CodeQueryResultRef::SwitchCoverage {
                id: rendered.id,
                path: rendered.path,
                range: rendered.range,
                verdict: rendered.verdict,
                proof: rendered.proof,
            }
        }
        PipelineTraceValue::AssignmentRelation(value) => {
            let rendered = render_assignment_relation(analyzer, value, cache);
            CodeQueryResultRef::AssignmentRelation {
                id: rendered.id,
                procedure_id: rendered.procedure_id,
                path: rendered.path,
                range: rendered.range,
                verdict: rendered.verdict,
                proof: rendered.proof,
            }
        }
        PipelineTraceValue::ClassSetRow(value) => {
            let rendered = render_class_set_row(analyzer, value, cache);
            CodeQueryResultRef::ClassSetRow {
                id: rendered.id,
                path: rendered.file,
                range: rendered.range,
                member: rendered.member,
                status: rendered.status,
            }
        }
        PipelineTraceValue::AbsentMemberFinding(value) => {
            let rendered = render_absent_member_finding(analyzer, value, cache);
            CodeQueryResultRef::AbsentMemberFinding {
                id: rendered.id,
                path: rendered.file,
                range: rendered.range,
                member: rendered.member,
                class: rendered.class,
            }
        }
        PipelineTraceValue::DetachedTaskTransfer(value) => {
            let rendered = render_detached_task_transfer(analyzer, value, cache);
            CodeQueryResultRef::DetachedTaskTransfer {
                id: rendered.id,
                path: rendered.path,
                range: rendered.range,
                role: rendered.role,
                timing: rendered.timing,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::ProcedureEffect(value) => {
            let rendered = render_procedure_effect(analyzer, value, cache);
            CodeQueryResultRef::ProcedureEffect {
                id: rendered.id,
                procedure_id: rendered.procedure_id,
                site_id: rendered.site_id,
                path: rendered.path,
                range: rendered.range,
                effect_id: rendered.effect_id,
                derivation: rendered.derivation,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::CallableSignature(value) => {
            let rendered = render_callable_signature(analyzer, value, detail, cache);
            CodeQueryResultRef::CallableSignature {
                id: rendered.id,
                declaration_id: rendered.declaration.id,
                site_id: rendered.site_id,
                path: rendered.path,
                range: rendered.range,
                role: rendered.role,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::LiteralOccurrence(value) => {
            let rendered = render_literal_occurrence(value);
            CodeQueryResultRef::LiteralOccurrence {
                id: rendered.id,
                path: rendered.path,
                range: rendered.range,
                kind: rendered.kind,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::CallableMetrics(value) => {
            let rendered = render_callable_metrics(analyzer, value, detail, cache);
            CodeQueryResultRef::CallableMetrics {
                id: rendered.id,
                callable_id: rendered.callable_id,
                site_id: rendered.site_id,
                path: rendered.path,
                range: rendered.range,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::SignatureParameter(value) => {
            let rendered = render_signature_parameter(analyzer, value, cache);
            CodeQueryResultRef::SignatureParameter {
                id: rendered.id,
                signature_id: rendered.signature_id,
                path: rendered.path,
                range: rendered.range,
                parameter_index: rendered.parameter_index,
            }
        }
        PipelineTraceValue::DecoratedParameter(value) => {
            let rendered = render_decorated_parameter(value);
            CodeQueryResultRef::DecoratedParameter {
                id: rendered.id,
                parameter_id: rendered.parameter_id,
                decorator_id: rendered.decorator_id,
                path: rendered.path,
                range: rendered.range,
                decorator_range: rendered.decorator_range,
                parameter_ordinal: rendered.parameter_ordinal,
                binding_status: rendered.binding_status,
                coverage: rendered.coverage,
            }
        }
        PipelineTraceValue::CallableApplicability(value) => {
            let rendered = render_callable_applicability(analyzer, value, detail, cache);
            CodeQueryResultRef::CallableApplicability {
                id: rendered.id,
                site_ast_id: rendered.site_ast_id,
                path: rendered.path,
                range: rendered.range,
                ordinal: rendered.ordinal,
                verdict: rendered.verdict,
                selected: rendered.selected,
            }
        }
        PipelineTraceValue::OverloadSelection(value) => {
            let rendered = render_overload_selection(analyzer, value, cache);
            CodeQueryResultRef::OverloadSelection {
                id: rendered.id,
                site_ast_id: rendered.site_ast_id,
                path: rendered.path,
                range: rendered.range,
                resolution: rendered.resolution,
            }
        }
        PipelineTraceValue::MemberSelection(value) => {
            render_member_selection_ref(analyzer, value, cache)
        }
        PipelineTraceValue::Occurrence(value) => render_occurrence_ref(analyzer, value, cache),
        PipelineTraceValue::GenerationSite(value) => {
            render_generation_site_ref(analyzer, value, cache)
        }
        PipelineTraceValue::Export(value) => render_export_ref(analyzer, value, cache),
        PipelineTraceValue::DeclarationState(value) => render_declaration_state_ref(value),
        PipelineTraceValue::LexicalScope(value) => render_scope_ref(analyzer, value, cache),
        PipelineTraceValue::Binding(value) => render_binding_ref(analyzer, value, cache),
        PipelineTraceValue::ResolutionCandidate(value) => {
            render_candidate_ref(analyzer, value, cache)
        }
        PipelineTraceValue::CandidateHop(value) => render_candidate_hop_ref(analyzer, value, cache),
        PipelineTraceValue::DispatchOutcome(value) => {
            render_dispatch_outcome_ref(analyzer, value, cache)
        }
        PipelineTraceValue::DispatchTarget(value) => {
            render_dispatch_target_ref(analyzer, value, cache)
        }
        PipelineTraceValue::MemberFamily(value) => render_member_family_ref(analyzer, value, cache),
        PipelineTraceValue::MemberFamilyEdge(value) => {
            render_member_family_edge_ref(analyzer, value, cache)
        }
        PipelineTraceValue::PythonHierarchyFact(value) => {
            render_python_hierarchy_fact_ref(analyzer, value, cache)
        }
        PipelineTraceValue::ReferenceEdge(value) => render_edge_ref(analyzer, value, cache),
        PipelineTraceValue::StateEvent(value) => render_state_event_ref(analyzer, value, cache),
        PipelineTraceValue::FieldWrite(value) => CodeQueryResultRef::FieldWrite {
            id: value.row.id.clone(),
            path: value.row.path.clone(),
            range: value.row.range,
            procedure_id: value.row.procedure_id.clone(),
            program_point_id: value.row.program_point_id.clone(),
        },
        PipelineTraceValue::FieldRead(value) => CodeQueryResultRef::FieldRead {
            id: value.row.id.clone(),
            path: value.row.path.clone(),
            range: value.row.range,
            procedure_id: value.row.procedure_id.clone(),
            program_point_id: value.row.program_point_id.clone(),
        },
        PipelineTraceValue::BindingInitializerCall(value) => {
            let row = &value.row;
            CodeQueryResultRef::BindingInitializerCall {
                id: row.id.clone(),
                establishment_event_id: row.establishment_event_id.clone(),
                site_ast_id: row.site_ast_id.clone(),
                path: row.path.clone(),
                range: row.range,
                initializer_role: row.initializer_role,
            }
        }
        PipelineTraceValue::FlowRelation(value) => render_flow_relation_ref(analyzer, value, cache),
        PipelineTraceValue::ControlRelation(value) => {
            control_relations::control_relation_ref(value)
        }
        PipelineTraceValue::BranchRelation(value) => branch_relations::result_ref(value),
        PipelineTraceValue::GuardedPath(value) => value.result_ref(),
        PipelineTraceValue::ContractCase(value) => value.result_ref(),
        PipelineTraceValue::ValueTransfer(value) => value.result_ref(),
        PipelineTraceValue::LoopRelation(value) => loop_relations::result_ref(value),
        PipelineTraceValue::Directive(value) => directives::result_ref(value),
        PipelineTraceValue::CppExpression(value) => cpp_expressions::result_ref(value),
        PipelineTraceValue::FailureHandlerState(value) => failure_handler_state::result_ref(value),
        PipelineTraceValue::StatementReachability(value) => {
            statement_reachability::result_ref(value)
        }
        PipelineTraceValue::PendingCleanupFlow(value) => pending_cleanup_flow::result_ref(value),
        PipelineTraceValue::PythonRuleFact(value) => python_rule_facts::result_ref(value),
        PipelineTraceValue::Guard(value) => guards::guard_ref(value),
        PipelineTraceValue::LockHeld(value) => locks::result_ref(value),
        PipelineTraceValue::SourceSet(value) => topology_rows::source_set_ref(value),
        PipelineTraceValue::BuildTarget(value) => topology_rows::build_target_ref(value),
        PipelineTraceValue::FileTargetOwnership(value) => value.result_ref(),
        PipelineTraceValue::TopologyEdge(value) => topology_rows::topology_edge_ref(value),
        PipelineTraceValue::BuildConfiguration(value) => CodeQueryResultRef::BuildConfiguration {
            id: value.row.id.clone(),
            path: value.row.path.clone(),
            configuration_id: value.row.configuration_id.clone(),
        },
        PipelineTraceValue::RewritePath(value) => render_rewrite_path_ref(analyzer, value, cache),
        PipelineTraceValue::QualifiedPath(value) => {
            render_qualified_path_ref(analyzer, value, cache)
        }
        PipelineTraceValue::PathSegment(value) => render_path_segment_ref(analyzer, value, cache),
        PipelineTraceValue::DependencyEvidence(value) => CodeQueryResultRef::DependencyEvidence {
            id: value.row.id(),
            path: rel_path_string(value.file()),
        },
        PipelineTraceValue::ConfigurationFact(value) => {
            render_configuration_fact_ref(analyzer, value, cache)
        }
        PipelineTraceValue::CrossDomain(value) => {
            let row = render_cross_domain(analyzer, (**value).clone(), detail, cache);
            CodeQueryResultRef::CrossDomain {
                id: row.id,
                operator: row.operator,
                domain: row.domain,
                path: row.path,
                range: row.range,
            }
        }
    }
}

pub(super) fn render_seed_ref(
    seed: &SeedMatch,
    detail: CodeQueryResultDetail,
) -> CodeQueryResultRef {
    let fact = seed.facts.node(seed.fact_match.node);
    let span = seed.fact_match.display_span(&seed.facts);
    let range = range_for_span(&seed.facts, span);
    let full = !detail.is_compact();
    let path = rel_path_string(&seed.file);
    CodeQueryResultRef::StructuralMatch {
        id: full.then(|| match_id(&path, fact.kind.label(), span)),
        path,
        kind: fact.kind.label(),
        start_line: range.start_line,
        end_line: range.end_line,
        node_range: full.then_some(range),
    }
}

pub(super) fn render_declaration_ref(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let path = rel_path_string(declaration.unit.source());
    let fq_name = declaration.unit.fq_name();
    let kind = declaration.kind_label();
    let full = !detail.is_compact();
    CodeQueryResultRef::Declaration {
        id: full.then(|| declaration.declaration_id()),
        site_id: full.then(|| declaration.site_id()),
        path,
        kind,
        fq_name,
        start_line: declaration.range.start_line,
        end_line: declaration.range.end_line,
        node_range: full
            .then(|| cache.range_for_declaration(analyzer, declaration))
            .flatten(),
    }
}

pub(super) fn render_file_ref(file: &ProjectFile) -> CodeQueryResultRef {
    CodeQueryResultRef::File {
        path: rel_path_string(file),
    }
}

struct RenderedReferenceSiteMetadata {
    path: String,
    range: CodeQueryRange,
    proof: &'static str,
    reference_facets: CodeQueryReferenceFacets,
}

fn render_reference_site_metadata(
    analyzer: &dyn IAnalyzer,
    site: &ReferenceSiteValue,
    cache: &mut PipelineRenderCache,
) -> RenderedReferenceSiteMetadata {
    RenderedReferenceSiteMetadata {
        path: rel_path_string(&site.file),
        range: render_reference_range(analyzer, site, cache),
        proof: usage_proof_label(site.proof),
        reference_facets: site.reference_facets.into(),
    }
}

pub(super) fn render_reference_site_ref(
    analyzer: &dyn IAnalyzer,
    site: &ReferenceSiteValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let metadata = render_reference_site_metadata(analyzer, site, cache);
    let target_fq_name = site.target.unit.fq_name();
    CodeQueryResultRef::ReferenceSite {
        path: metadata.path,
        range: metadata.range,
        target_id: (!detail.is_compact()).then(|| site.target.declaration_id()),
        target_fq_name,
        usage_kind: (site.usage_kind != UsageHitKind::Reference)
            .then(|| site.usage_kind.wire_label()),
        proof: metadata.proof,
        reference_facets: metadata.reference_facets,
    }
}

pub(super) fn render_call_site_ref(
    analyzer: &dyn IAnalyzer,
    site: &CallSiteValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    CodeQueryResultRef::CallSite {
        path: rel_path_string(&site.0.file),
        range: render_source_range(analyzer, &site.0.file, &site.0.range, cache),
        caller_fq_name: site.0.caller.fq_name(),
        callee_fq_name: site.callee_display_name(),
        proof: usage_proof_label(site.0.proof),
    }
}

pub(super) fn render_expression_site_ref(
    analyzer: &dyn IAnalyzer,
    site: &ExpressionSiteValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let location = render_source_location(analyzer, &site.call_site.0.file, &site.range, cache);
    let (input_kind, parameter_index, parameter_name) = expression_input_parts(&site.input);
    CodeQueryResultRef::ExpressionSite {
        path: location.path,
        range: location.range,
        input_kind,
        parameter_index,
        parameter_name,
    }
}

pub(super) fn render_receiver_analysis_ref(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverAnalysisValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let site = render_receiver_site(analyzer, value, cache);
    CodeQueryResultRef::ReceiverAnalysis {
        path: site.path,
        range: site.range,
        analysis_kind: site.analysis_kind,
        outcome: receiver_query_outcome_label(&value.report.analysis),
        capture: value.capture.clone(),
    }
}

pub(super) fn render_receiver_outcome_ref(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverAnalysisValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered = render_receiver_outcome(analyzer, value, cache);
    CodeQueryResultRef::ReceiverOutcome {
        id: rendered.id,
        site_id: rendered.site_id,
        path: rendered.path,
        range: rendered.range,
        outcome: rendered.outcome,
        coverage: rendered.coverage,
    }
}

pub(super) fn render_member_target_analysis_ref(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverAnalysisValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered =
        render_member_target_analysis(analyzer, value, CodeQueryResultDetail::Compact, cache);
    CodeQueryResultRef::MemberTargetAnalysis {
        site_id: rendered.site_id,
        path: rendered.path,
        receiver_range: rendered.receiver_range,
        outcome: rendered.outcome,
        coverage: rendered.coverage,
        capture: rendered.capture,
    }
}

pub(super) fn render_receiver_evidence_ref(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverEvidenceValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    CodeQueryResultRef::ReceiverEvidence {
        id: value.id.clone(),
        site_id: value.receiver.site_id.clone(),
        path: rel_path_string(&value.receiver.report.site.file),
        range: render_source_range(
            analyzer,
            &value.receiver.report.site.file,
            &value.receiver.report.site.range,
            cache,
        ),
        evidence_kind: receiver_evidence_kind(&value.value),
    }
}

pub(super) fn render_points_to_candidate_ref(
    analyzer: &dyn IAnalyzer,
    value: &PointsToCandidateValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered = render_points_to_candidate(analyzer, value, cache);
    CodeQueryResultRef::PointsToCandidate {
        id: rendered.id,
        site_id: rendered.site_id,
        path: rendered.path,
        range: rendered.range,
    }
}

pub(super) fn render_field_write_value_ref(
    analyzer: &dyn IAnalyzer,
    value: &FieldWriteValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered = render_field_write_value(analyzer, value, CodeQueryResultDetail::Compact, cache);
    CodeQueryResultRef::FieldWriteValue {
        id: rendered.id,
        assignment_ast_id: rendered.assignment_ast_id,
        rhs_ast_id: rendered.rhs_ast_id,
        receiver_identity_id: rendered.receiver_identity_id,
        member_target_id: rendered.member_target_id,
        path: rendered.path,
        range: rendered.range,
        proof: rendered.proof,
        completeness: rendered.completeness,
        coverage: rendered.coverage,
    }
}

pub(super) fn render_runtime_keyed_read_value_ref(
    analyzer: &dyn IAnalyzer,
    value: &RuntimeKeyedReadValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered = render_runtime_keyed_read_value(analyzer, value, cache);
    CodeQueryResultRef::RuntimeKeyedReadValue {
        id: rendered.id,
        path: rendered.path,
        range: rendered.range,
        outcome: rendered.outcome,
        proof: rendered.proof,
        completeness: rendered.completeness,
    }
}

pub(super) fn render_reference_edge(
    analyzer: &dyn IAnalyzer,
    value: &EdgeValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryReferenceEdge {
    let row = &value.row;
    let range = render_source_range(analyzer, &row.site.file, &row.site.range, cache);
    let target = render_declaration(analyzer, &value.target, detail, cache);
    let enclosing = value
        .enclosing
        .as_ref()
        .map(|declaration| render_declaration(analyzer, declaration, detail, cache));
    edges::public_edge(value, range, target, enclosing)
}

/// One state event, with its own source range resolved against the analyzed
/// content the derivation ran over.
pub(super) fn render_state_event(
    analyzer: &dyn IAnalyzer,
    value: &StateEventValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryStateEvent {
    let row = value.row();
    let range = render_source_range(analyzer, &row.site.file, &row.site.range, cache);
    flow_state::public_state_event(value, range)
}

/// One flow relation, with both endpoints rendered inline: a relation without
/// its write and its read is not readable evidence.
pub(super) fn render_flow_relation(
    analyzer: &dyn IAnalyzer,
    value: &FlowRelationValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryFlowRelation {
    let source = value.source();
    let target = value.target();
    let source_range = render_source_range(analyzer, &source.site.file, &source.site.range, cache);
    let target_range = render_source_range(analyzer, &target.site.file, &target.site.range, cache);
    flow_state::public_flow_relation(value, source_range, target_range)
}

pub(super) fn render_state_event_ref(
    analyzer: &dyn IAnalyzer,
    value: &StateEventValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered = render_state_event(analyzer, value, cache);
    CodeQueryResultRef::StateEvent {
        id: rendered.id,
        ast_id: rendered.ast_id,
        path: rendered.path,
        range: rendered.range,
        procedure_id: rendered.procedure_id,
        event_class: rendered.event_class,
    }
}

pub(super) fn render_flow_relation_ref(
    analyzer: &dyn IAnalyzer,
    value: &FlowRelationValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let target = value.target();
    CodeQueryResultRef::FlowRelation {
        id: value.id(),
        path: rel_path_string(&target.site.file),
        range: render_source_range(analyzer, &target.site.file, &target.site.range, cache),
        procedure_id: value.procedure_id.to_string(),
        relation: value.row().relation.label(),
        certainty: value.row().certainty.label(),
    }
}

/// One bounded rewrite path, with its origin range resolved against the
/// analyzed content the chase ran over.
pub(super) fn render_rewrite_path(
    analyzer: &dyn IAnalyzer,
    value: &RewritePathValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryRewritePath {
    let row = value.row();
    let range = render_source_range(analyzer, &row.origin.file, &row.origin.range, cache);
    rewrite_paths::public_rewrite_path(value, range)
}

pub(super) fn render_rewrite_path_ref(
    analyzer: &dyn IAnalyzer,
    value: &RewritePathValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = value.row();
    CodeQueryResultRef::RewritePath {
        id: value.id(),
        path: rel_path_string(&row.origin.file),
        range: render_source_range(analyzer, &row.origin.file, &row.origin.range, cache),
        domain: row.domain.label(),
        outcome: row.outcome.kind().label(),
    }
}

pub(super) fn render_edge_ref(
    analyzer: &dyn IAnalyzer,
    value: &EdgeValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = &value.row;
    CodeQueryResultRef::ReferenceEdge {
        id: value.id(),
        ast_id: row.site.ast_id.clone(),
        path: rel_path_string(&row.site.file),
        range: render_source_range(analyzer, &row.site.file, &row.site.range, cache),
        target_fq_name: value.target.unit.fq_name(),
        provenance: row.provenance.label(),
        proof: usage_proof_label(row.proof),
        reference_facets: row.reference_kind.into(),
    }
}

#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::MEMBER_SELECTION_COVERAGE_LABELS;
/// The mandatory member-selection summary for one occurrence, computed from
/// the production resolver's candidate trace. `untraced` states the language
/// The value domains the three `member_selection` summary fields publish.
/// Minted by [`render_member_selection`] below rather than by a typed
/// vocabulary (issue #2515).
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::MEMBER_SELECTION_OUTCOME_LABELS;
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::MEMBER_SELECTION_TRACE_COMPLETENESS_LABELS;

/// The value domain the `member_family_edge.completeness` row field publishes.
/// A family edge the resolver recorded is complete by construction, so the
/// domain is the single label [`render_member_family_edge`] writes.
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::MEMBER_FAMILY_EDGE_COMPLETENESS_LABELS;

/// recorded no trace; it is never rendered as a proven-empty selection.
pub(super) fn render_member_selection(
    analyzer: &dyn IAnalyzer,
    value: &MemberSelectionValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryMemberSelection {
    use crate::analyzer::usages::get_definition::trace::TraceCompleteness;
    let row = &value.occurrence;
    let resolved = if value.selected > 0 {
        "selected"
    } else {
        "unresolved"
    };
    let (outcome, trace_completeness, coverage) = match value.completeness {
        Some(TraceCompleteness::Full)
            if row
                .candidates
                .as_ref()
                .is_some_and(|trace| trace.read_incompleteness.is_some()) =>
        {
            (resolved, "full", "open")
        }
        Some(TraceCompleteness::Full) => (resolved, "full", "exhaustive"),
        Some(TraceCompleteness::SelectionOnly) => (resolved, "selection_only", "open"),
        None => ("untraced", "absent", "unsupported"),
    };
    CodeQueryMemberSelection {
        id: value.stable_id(),
        site_ast_id: row.ast_id(),
        path: rel_path_string(&row.file),
        language: crate::analyzer::common::language_for_file(&row.file).config_label(),
        range: render_source_range(analyzer, &row.file, &row.range, cache),
        member: row.effective_spelling().to_string(),
        role: row.role.label(),
        outcome,
        selected_count: value.selected,
        candidate_count: value.candidates,
        trace_completeness,
        coverage,
    }
}

/// The mandatory overload-selection summary of one occurrence (#1478 M3).
pub(super) fn render_overload_selection(
    analyzer: &dyn IAnalyzer,
    value: &OverloadSelectionValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryOverloadSelection {
    let occurrence = &value.occurrence;
    let row = value.row();
    CodeQueryOverloadSelection {
        id: row.id.clone(),
        site_ast_id: row.site_ast_id.clone(),
        path: rel_path_string(&occurrence.file),
        language: crate::analyzer::common::language_for_file(&occurrence.file).config_label(),
        range: render_source_range(analyzer, &occurrence.file, &occurrence.range, cache),
        resolution: row.resolution.label(),
        supported: row.supported,
        considered_count: row.considered,
        applicable_count: row.applicable,
        inapplicable_count: row.inapplicable,
        unknown_count: row.unknown,
    }
}

/// One considered candidate's applicability row (#1478 M3).
pub(super) fn render_callable_applicability(
    analyzer: &dyn IAnalyzer,
    value: &CallableApplicabilityValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCallableApplicability {
    let occurrence = &value.occurrence;
    let row = value.row();
    CodeQueryCallableApplicability {
        id: row.id.clone(),
        site_ast_id: row.site_ast_id.clone(),
        path: rel_path_string(&occurrence.file),
        language: crate::analyzer::common::language_for_file(&occurrence.file).config_label(),
        range: render_source_range(analyzer, &occurrence.file, &occurrence.range, cache),
        ordinal: row.ordinal,
        verdict: row.verdict.label(),
        reason: row.reason.map(|reason| reason.label()),
        phase: row.phase.map(|phase| phase.label()),
        failing_argument: row.failing_argument.map(|argument| argument.ordinal),
        failing_conversion: row
            .failing_argument
            .map(|argument| argument.conversion.label()),
        tier: row.tier.map(|tier| tier.label()),
        selected: row.selected,
        candidate: render_trace_candidate_ref(
            analyzer,
            occurrence,
            &value.candidate.candidate,
            detail,
            cache,
        ),
    }
}

pub(super) fn render_member_selection_ref(
    analyzer: &dyn IAnalyzer,
    value: &MemberSelectionValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered = render_member_selection(analyzer, value, cache);
    CodeQueryResultRef::MemberSelection {
        id: rendered.id,
        site_ast_id: rendered.site_ast_id,
        path: rendered.path,
        range: rendered.range,
        outcome: rendered.outcome,
        coverage: rendered.coverage,
    }
}

pub(super) fn render_occurrence(
    analyzer: &dyn IAnalyzer,
    value: &OccurrenceValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryOccurrence {
    let row = &value.row;
    let range = render_source_range(analyzer, &row.file, &row.range, cache);
    let target = match &row.target {
        OccurrenceTarget::None => CodeQueryOccurrenceTarget::None,
        OccurrenceTarget::Resolved(units) => CodeQueryOccurrenceTarget::Resolved {
            units: units
                .iter()
                .filter_map(|unit| {
                    let declaration = analyzer
                        .ranges_of(unit)
                        .into_iter()
                        .min_by_key(primary_range_key)
                        .map(|range| DeclarationValue::new(unit.clone(), range))?;
                    Some(render_declaration(analyzer, &declaration, detail, cache))
                })
                .collect(),
        },
        OccurrenceTarget::ModeledExternal(symbol) => CodeQueryOccurrenceTarget::ModeledExternal {
            id: symbol.id.clone(),
            fq_name: symbol.qualified_name.clone(),
            kind: symbol.kind,
            semantic_model: Box::new(symbol.provenance.clone()),
        },
        OccurrenceTarget::Lexical(lexical) => CodeQueryOccurrenceTarget::Lexical {
            name: lexical.identifier.clone(),
            kind: lexical.kind.label(),
            range: render_source_range(analyzer, &row.file, &lexical.name_range, cache),
        },
        OccurrenceTarget::Unresolved(_) => CodeQueryOccurrenceTarget::Unresolved {
            status: occurrences::target_status_label(&row.target),
        },
        OccurrenceTarget::NotDerived => CodeQueryOccurrenceTarget::NotDerived,
    };
    occurrences::public_occurrence(row, range, target)
}

pub(super) fn render_scope(
    analyzer: &dyn IAnalyzer,
    value: &ScopeValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryLexicalScope {
    let row = value.row();
    let range = render_source_range(analyzer, &row.file, &row.range, cache);
    environment::public_scope(value, range)
}

pub(super) fn render_binding(
    analyzer: &dyn IAnalyzer,
    value: &BindingValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryBinding {
    let row = value.row();
    let range = render_source_range(analyzer, &row.file, &row.range, cache);
    environment::public_binding(value, range)
}

pub(super) fn render_generation_site(
    analyzer: &dyn IAnalyzer,
    value: &materialization::GenerationSiteValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryGenerationSite {
    let row = value.row();
    let range = render_source_range(analyzer, &row.file, &row.site, cache);
    let file = row.file.clone();
    materialization::public_generation_site(value, range, |argument| {
        render_source_range(analyzer, &file, argument, cache)
    })
}

pub(super) fn render_export(
    analyzer: &dyn IAnalyzer,
    value: &materialization::ExportValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryExport {
    let row = value.row();
    let range = render_source_range(analyzer, &row.file, &row.range, cache);
    let binding_range = match &row.local_definition {
        Some(SourceExportLocalDefinition::Defined { binding }) => Some(render_source_range(
            analyzer,
            &row.file,
            &binding.range,
            cache,
        )),
        Some(SourceExportLocalDefinition::Undefined | SourceExportLocalDefinition::Unknown)
        | None => None,
    };
    materialization::public_export(value, range, binding_range)
}

pub(super) fn render_declaration_state(
    analyzer: &dyn IAnalyzer,
    value: &materialization::DeclarationStateValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryDeclarationState {
    let row = value.row();
    let range = row
        .declaration
        .map(|declaration| render_source_range(analyzer, &row.file, &declaration, cache));
    materialization::public_declaration_state(value, range)
}

/// What one trace candidate points at, rendered for a result row.
///
/// Shared by the `candidates` and `callable_applicability` domains so the two
/// never describe the same candidate differently.
pub(super) fn render_trace_candidate_ref(
    analyzer: &dyn IAnalyzer,
    occurrence: &OccurrenceRow,
    candidate: &TraceCandidateRef,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCandidateRef {
    match candidate {
        TraceCandidateRef::Unit(unit) => {
            match render_unit_declaration(analyzer, unit, detail, cache) {
                Some(declaration) => CodeQueryCandidateRef::Unit {
                    unit: Box::new(declaration),
                },
                // A candidate whose unit the workspace can no longer locate is
                // reported as an external route rather than dropped: the
                // resolver did consider something, and saying nothing would be
                // the silent gap this domain exists to remove.
                None => CodeQueryCandidateRef::ExternalRoute {
                    name: unit.fq_name(),
                },
            }
        }
        TraceCandidateRef::Intrinsic { name } => {
            CodeQueryCandidateRef::Intrinsic { name: name.clone() }
        }
        TraceCandidateRef::Modeled {
            provider,
            symbol_id,
            name,
        } => CodeQueryCandidateRef::Modeled {
            provider: provider.clone(),
            symbol_id: symbol_id.clone(),
            name: name.clone(),
        },
        TraceCandidateRef::Lexical(lexical) => CodeQueryCandidateRef::Lexical {
            name: lexical.identifier.clone(),
            kind: lexical.kind.label(),
            range: render_source_range(analyzer, &occurrence.file, &lexical.name_range, cache),
        },
        TraceCandidateRef::Binding { file, node, name } => CodeQueryCandidateRef::Binding {
            name: name.clone(),
            path: rel_path_string(file),
            ast_id: node.map(|node| {
                super::super::occurrence_rows::ast_id(occurrence.content_identity, node)
            }),
        },
        TraceCandidateRef::ImportBinder {
            file,
            node,
            name,
            target_segments,
        } => CodeQueryCandidateRef::ImportBinder {
            name: name.clone(),
            path: rel_path_string(file),
            ast_id: node.map(|node| {
                super::super::occurrence_rows::ast_id(occurrence.content_identity, node)
            }),
            target_segments: target_segments.clone(),
        },
        TraceCandidateRef::ExternalRoute { name } => {
            CodeQueryCandidateRef::ExternalRoute { name: name.clone() }
        }
    }
}

pub(super) fn render_resolution_candidate(
    analyzer: &dyn IAnalyzer,
    value: &CandidateValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResolutionCandidate {
    let occurrence = &value.occurrence;
    let range = render_source_range(analyzer, &occurrence.file, &occurrence.range, cache);
    let candidate = render_trace_candidate_ref(
        analyzer,
        occurrence,
        &value.candidate.candidate,
        detail,
        cache,
    );
    let canonical_member_id = environment::candidate_unit(&value.candidate.candidate)
        .map(|unit| canonical_member_digest(analyzer, unit));
    let owner = value
        .candidate
        .member
        .as_ref()
        .and_then(|member| render_unit_declaration(analyzer, &member.owner, detail, cache));
    environment::public_candidate(value, range, candidate, canonical_member_id, owner)
}

/// The mandatory dispatch outcome row of one site.
pub(super) fn render_dispatch_outcome(
    analyzer: &dyn IAnalyzer,
    value: &DispatchSiteValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryDispatchOutcome {
    let answer = &value.answer;
    CodeQueryDispatchOutcome {
        id: value.site_id.clone(),
        site_id: value.site_id.clone(),
        site_ast_id: value.site_ast_id.clone(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        outcome: {
            debug_assert_eq!(answer.outcome, answer.status.label());
            answer.status.label()
        },
        coverage: answer.coverage.label(),
        call_site_count: answer.call_site_count,
        target_count: answer.arms.len(),
        targets_truncated: answer.coverage.is_truncated(),
        semantic_unsupported: answer.semantic_unsupported,
        exceeded_limit: answer.exceeded_limit,
    }
}

/// One bounded dispatch arm of one site.
///
/// The target declaration is rendered through the same `render_unit_declaration`
/// the candidate and hop rows use, so a dispatch target and a member candidate
/// naming the same declaration render identically.
pub(super) fn render_dispatch_target(
    analyzer: &dyn IAnalyzer,
    value: &DispatchTargetValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryDispatchTarget {
    let site = &value.site;
    let arm = value.arm();
    CodeQueryDispatchTarget {
        id: value.id(),
        site_id: site.site_id.clone(),
        site_ast_id: site.site_ast_id.clone(),
        path: rel_path_string(&site.file),
        range: render_source_range(analyzer, &site.file, &site.range, cache),
        root_id: value.root_id.clone(),
        ordinal: value.ordinal,
        target_count: site
            .answer
            .coverage
            .is_exhaustive()
            .then_some(site.answer.arms.len()),
        target_id: arm.target_id.clone(),
        target_path: arm.target_path.clone(),
        target_fq_name: arm
            .external_callee_identity
            .as_ref()
            .map(|identity| format!("{}.{}", identity.owner_fqn(), identity.member())),
        target_declaration: arm
            .target_unit
            .as_ref()
            .and_then(|unit| render_unit_declaration(analyzer, unit, detail, cache)),
        proof: arm.proof.label(),
        completeness: arm.completeness.label(),
        coverage: site.answer.coverage.label(),
        dispatch: site.answer.dispatch_label(arm),
        boundary_kind: arm.boundary_kind.map(|kind| kind.label()),
        boundary_reason: arm.boundary_reason.map(|reason| reason.label()),
    }
}

pub(super) fn render_dispatch_outcome_ref(
    analyzer: &dyn IAnalyzer,
    value: &DispatchSiteValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered = render_dispatch_outcome(analyzer, value, cache);
    CodeQueryResultRef::DispatchOutcome {
        id: rendered.id,
        site_id: rendered.site_id,
        path: rendered.path,
        range: rendered.range,
        outcome: rendered.outcome,
        coverage: rendered.coverage,
    }
}

pub(super) fn render_dispatch_target_ref(
    analyzer: &dyn IAnalyzer,
    value: &DispatchTargetValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let site = &value.site;
    CodeQueryResultRef::DispatchTarget {
        id: value.id(),
        site_id: site.site_id.clone(),
        path: rel_path_string(&site.file),
        range: render_source_range(analyzer, &site.file, &site.range, cache),
        ordinal: value.ordinal,
        dispatch: site.answer.dispatch_label(value.arm()),
    }
}

/// The mandatory method-family outcome row of one member.
struct RenderedMemberFamilySite {
    member_id: String,
    path: String,
    range: CodeQueryRange,
}

fn render_member_family_site(
    analyzer: &dyn IAnalyzer,
    value: &MemberFamilyValue,
    cache: &mut PipelineRenderCache,
) -> RenderedMemberFamilySite {
    let file = value.file();
    RenderedMemberFamilySite {
        member_id: value.member_id.clone(),
        path: rel_path_string(file),
        range: render_source_range(analyzer, file, &value.member.range, cache),
    }
}

pub(super) fn render_member_family(
    analyzer: &dyn IAnalyzer,
    value: &MemberFamilyValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryMemberFamily {
    let answer = &value.answer;
    let site = render_member_family_site(analyzer, value, cache);
    let count = |relation: MethodFamilyRelation| {
        value
            .edges
            .iter()
            .filter(|edge| edge.relation == relation)
            .count()
    };
    let file = value.file();
    CodeQueryMemberFamily {
        id: value.id(),
        member_id: site.member_id,
        path: site.path,
        language: crate::analyzer::common::language_for_file(file).config_label(),
        range: site.range,
        member: render_unit_declaration(analyzer, &value.member.unit, detail, cache),
        outcome: answer.outcome.label(),
        reason: answer.reason.map(|reason| reason.label()),
        unread_ancestors: answer.unread_ancestors.clone(),
        ancestor_coverage: member_family::family_coverage(answer.ancestors.outcome),
        ancestor_reason: answer.ancestors.reason.map(|reason| reason.label()),
        descendant_coverage: member_family::family_coverage(answer.descendants.outcome),
        descendant_reason: answer.descendants.reason.map(|reason| reason.label()),
        capability: answer.capability.label(),
        coverage: member_family::family_coverage(answer.outcome),
        family_id: value.family_id.clone(),
        overrides_count: count(MethodFamilyRelation::Overrides),
        implements_count: count(MethodFamilyRelation::Implements),
        overridden_by_count: count(MethodFamilyRelation::OverriddenBy),
        implemented_by_count: count(MethodFamilyRelation::ImplementedBy),
        edge_count: value.edges.len(),
        root_count: answer.roots.len(),
    }
}

/// One typed method-family edge.
///
/// Source and target are rendered through the same `render_unit_declaration`
/// the candidate, hop, and dispatch-target rows use, so the same declaration
/// renders identically wherever it appears.
pub(super) fn render_member_family_edge(
    analyzer: &dyn IAnalyzer,
    value: &MemberFamilyEdgeValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryMemberFamilyEdge {
    let family = &value.family;
    let edge = value.edge();
    let site = render_member_family_site(analyzer, family, cache);
    CodeQueryMemberFamilyEdge {
        id: value.id(),
        member_id: site.member_id,
        path: site.path,
        range: site.range,
        ordinal: value.ordinal,
        source: render_unit_declaration(analyzer, &family.member.unit, detail, cache),
        target_id: edge.target_id.clone(),
        target: render_unit_declaration(analyzer, &edge.target, detail, cache),
        relation: edge.relation.label(),
        family_id: family.family_id.clone(),
        hierarchy_depth: edge.depth,
        proof: edge.proof,
        completeness: "complete",
        coverage: member_family::family_coverage(match edge.relation {
            MethodFamilyRelation::Overrides | MethodFamilyRelation::Implements => {
                family.answer.ancestors.outcome
            }
            MethodFamilyRelation::OverriddenBy | MethodFamilyRelation::ImplementedBy => {
                family.answer.descendants.outcome
            }
        }),
    }
}

pub(super) fn render_member_family_ref(
    analyzer: &dyn IAnalyzer,
    value: &MemberFamilyValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let site = render_member_family_site(analyzer, value, cache);
    CodeQueryResultRef::MemberFamily {
        id: value.id(),
        member_id: site.member_id,
        path: site.path,
        range: site.range,
        outcome: value.answer.outcome.label(),
        coverage: member_family::family_coverage(value.answer.outcome),
    }
}

pub(super) fn render_member_family_edge_ref(
    analyzer: &dyn IAnalyzer,
    value: &MemberFamilyEdgeValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let family = &value.family;
    let site = render_member_family_site(analyzer, family, cache);
    CodeQueryResultRef::MemberFamilyEdge {
        id: value.id(),
        member_id: site.member_id,
        path: site.path,
        range: site.range,
        ordinal: value.ordinal,
        relation: value.edge().relation.label(),
    }
}

pub(super) fn python_hierarchy_endpoint_id(
    analyzer: &dyn IAnalyzer,
    endpoint: &crate::analyzer::semantic::type_flow::ClassIdentity,
) -> String {
    use crate::analyzer::semantic::type_flow::ClassIdentity;
    match endpoint {
        ClassIdentity::Workspace(unit) => canonical_member_digest(analyzer, unit),
        ClassIdentity::External { symbol_id, .. } => symbol_id.to_string(),
        ClassIdentity::Intrinsic { qualified_name } => {
            format!("python.intrinsic.{qualified_name}")
        }
    }
}

fn render_python_hierarchy_endpoint(
    analyzer: &dyn IAnalyzer,
    endpoint: &crate::analyzer::semantic::type_flow::ClassIdentity,
    canonical_id: &str,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryPythonHierarchyEndpoint {
    use crate::analyzer::semantic::type_flow::ClassIdentity;
    match endpoint {
        ClassIdentity::Workspace(unit) => CodeQueryPythonHierarchyEndpoint::Source {
            canonical_declaration_id: canonical_id.to_owned(),
            declaration: render_unit_declaration(analyzer, unit, detail, cache),
        },
        ClassIdentity::External {
            qualified_name,
            symbol_id,
        } => CodeQueryPythonHierarchyEndpoint::ExternalClass {
            canonical_symbol_id: symbol_id.to_string(),
            qualified_name: qualified_name.to_string(),
        },
        ClassIdentity::Intrinsic { qualified_name } => {
            CodeQueryPythonHierarchyEndpoint::ExternalClass {
                canonical_symbol_id: format!("python.intrinsic.{qualified_name}"),
                qualified_name: qualified_name.to_string(),
            }
        }
    }
}

pub(super) fn render_python_hierarchy_fact(
    analyzer: &dyn IAnalyzer,
    value: &PythonHierarchyFactValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryPythonHierarchyFact {
    let endpoint = |identity: &Option<crate::analyzer::semantic::type_flow::ClassIdentity>,
                    slot: usize,
                    cache: &mut PipelineRenderCache| {
        identity.as_ref().map(|identity| {
            render_python_hierarchy_endpoint(
                analyzer,
                identity,
                value.endpoint_ids[slot]
                    .as_deref()
                    .expect("pipeline finalized canonical endpoint"),
                detail,
                cache,
            )
        })
    };
    let declaration = endpoint(&value.declaration, 0, cache);
    let owner = endpoint(&value.owner, 1, cache);
    let target = endpoint(&value.target, 2, cache);
    let target_owner = endpoint(&value.target_owner, 3, cache);
    let root = render_unit_declaration(analyzer, &value.root.unit, detail, cache);
    CodeQueryPythonHierarchyFact {
        id: value.id(),
        root_id: value.root_id.clone(),
        ancestry_basis: value.ancestry_basis.clone(),
        path: rel_path_string(value.file()),
        language: crate::analyzer::common::language_for_file(value.file()).config_label(),
        range: render_source_range(
            analyzer,
            value.file(),
            &value.site_range.unwrap_or(value.root.range),
            cache,
        ),
        root,
        root_declaration_id: Some(value.root_id.clone()),
        fact_kind: value.fact_kind,
        outcome: value.outcome,
        reason: value.reason,
        coverage: value.coverage,
        ordinal: value.ordinal,
        base_spelling: value.base_spelling.clone(),
        base_resolution: value.base_resolution,
        declaration_id: value.endpoint_ids[0].clone(),
        declaration,
        owner_id: value.endpoint_ids[1].clone(),
        owner,
        target_id: value.endpoint_ids[2].clone(),
        target,
        target_owner_id: value.endpoint_ids[3].clone(),
        target_owner,
        member_name: value.member_name.clone(),
        mro_rank: value.mro_rank,
        target_non_trivial: value.target_non_trivial,
        target_reads_self: value.target_reads_self,
        base_branch_definition_count: value.base_branch_definition_count,
        has_strict_ordering: value.has_strict_ordering,
        has_non_strict_ordering: value.has_non_strict_ordering,
        total_ordering_decorator: value.total_ordering_decorator,
        inherited_ne_present: value.inherited_ne_present,
        inherited_ne_delegates: value.inherited_ne_delegates,
        source_signature_id: value
            .override_signatures
            .as_ref()
            .map(|pair| pair.source.id.clone()),
        source_signature_ordinal: value
            .override_signatures
            .as_ref()
            .map(|pair| pair.source.ordinal),
        source_signature_coverage: value
            .override_signatures
            .as_ref()
            .map(|pair| pair.source.coverage),
        source_required_arity: value
            .override_signatures
            .as_ref()
            .and_then(|pair| pair.source.required_arity),
        source_total_arity: value
            .override_signatures
            .as_ref()
            .and_then(|pair| pair.source.total_arity),
        source_repeated_arity: value
            .override_signatures
            .as_ref()
            .and_then(|pair| pair.source.repeated),
        target_signature_id: value
            .override_signatures
            .as_ref()
            .and_then(|pair| pair.target.as_ref().map(|target| target.id.clone())),
        target_signature_ordinal: value
            .override_signatures
            .as_ref()
            .and_then(|pair| pair.target.as_ref().map(|target| target.ordinal)),
        target_signature_coverage: value
            .override_signatures
            .as_ref()
            .and_then(|pair| pair.target.as_ref().map(|target| target.coverage)),
        target_required_arity: value.override_signatures.as_ref().and_then(|pair| {
            pair.target
                .as_ref()
                .and_then(|target| target.required_arity)
        }),
        target_total_arity: value
            .override_signatures
            .as_ref()
            .and_then(|pair| pair.target.as_ref().and_then(|target| target.total_arity)),
        target_repeated_arity: value
            .override_signatures
            .as_ref()
            .and_then(|pair| pair.target.as_ref().and_then(|target| target.repeated)),
    }
}

pub(super) fn render_python_hierarchy_fact_ref(
    analyzer: &dyn IAnalyzer,
    value: &PythonHierarchyFactValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    CodeQueryResultRef::PythonHierarchyFact {
        id: value.id(),
        root_id: value.root_id.clone(),
        declaration_id: value.endpoint_ids[0].clone(),
        owner_id: value.endpoint_ids[1].clone(),
        target_id: value.endpoint_ids[2].clone(),
        target_owner_id: value.endpoint_ids[3].clone(),
        ancestry_basis: value.ancestry_basis.clone(),
        path: rel_path_string(value.file()),
        range: render_source_range(
            analyzer,
            value.file(),
            &value.site_range.unwrap_or(value.root.range),
            cache,
        ),
        fact_kind: value.fact_kind,
        outcome: value.outcome,
        coverage: value.coverage,
        reason: value.reason,
    }
}

/// One exact hierarchy hop of one traced member candidate.
///
/// The endpoints are rendered through the same `render_unit_declaration` the
/// candidate row's `owner` uses, so a hop's `to` at the last hop and the
/// candidate's `owner` are the same rendered declaration.
pub(super) fn render_candidate_hop(
    analyzer: &dyn IAnalyzer,
    value: &CandidateHopValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCandidateHop {
    let occurrence = &value.occurrence;
    let range = render_source_range(analyzer, &occurrence.file, &occurrence.range, cache);
    let from = render_unit_declaration(analyzer, &value.hop.from, detail, cache);
    let to = render_unit_declaration(analyzer, &value.hop.to, detail, cache);
    environment::public_candidate_hop(value, range, from, to)
}

pub(super) fn render_candidate_hop_ref(
    analyzer: &dyn IAnalyzer,
    value: &CandidateHopValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let occurrence = &value.occurrence;
    CodeQueryResultRef::CandidateHop {
        id: value.id(),
        candidate_id: value.candidate_id(),
        path: rel_path_string(&occurrence.file),
        range: render_source_range(analyzer, &occurrence.file, &occurrence.range, cache),
        hop: value.hop.hop,
        relation: value.hop.relation.label(),
    }
}

/// Render one workspace declaration for a row field, or `None` when the
/// workspace can no longer locate the unit.
fn render_unit_declaration(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> Option<CodeQueryDeclaration> {
    analyzer
        .ranges_of(unit)
        .into_iter()
        .min_by_key(primary_range_key)
        .map(|range| DeclarationValue::new(unit.clone(), range))
        .map(|declaration| render_declaration(analyzer, &declaration, detail, cache))
}

pub(super) use crate::structural::identity_routes::canonical_member_digest;

pub(super) fn render_generation_site_ref(
    analyzer: &dyn IAnalyzer,
    value: &materialization::GenerationSiteValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = value.row();
    CodeQueryResultRef::GenerationSite {
        id: value.id(),
        ast_id: row.ast_id(),
        path: rel_path_string(&row.file),
        range: render_source_range(analyzer, &row.file, &row.site, cache),
        kind: row.kind.label(),
    }
}

pub(super) fn render_export_ref(
    analyzer: &dyn IAnalyzer,
    value: &materialization::ExportValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = value.row();
    CodeQueryResultRef::Export {
        id: value.id(),
        path: rel_path_string(&row.file),
        range: render_source_range(analyzer, &row.file, &row.range, cache),
        form: row.form.label(),
        exported_name: row.exported_name.clone(),
    }
}

pub(super) fn render_declaration_state_ref(
    value: &materialization::DeclarationStateValue,
) -> CodeQueryResultRef {
    let row = value.row();
    CodeQueryResultRef::DeclarationState {
        id: value.id(),
        path: rel_path_string(&row.file),
        fq_name: row.unit.fq_name().to_string(),
        origin: row.origin.label(),
    }
}

pub(super) fn render_scope_ref(
    analyzer: &dyn IAnalyzer,
    value: &ScopeValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = value.row();
    let location = render_source_location(analyzer, &row.file, &row.range, cache);
    CodeQueryResultRef::LexicalScope {
        id: value.id(),
        ast_id: row.ast_id(),
        path: location.path,
        range: location.range,
        index: row.index,
    }
}

pub(super) fn render_qualified_path(
    analyzer: &dyn IAnalyzer,
    value: &PathValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryQualifiedPath {
    let row = value.row();
    let range = render_source_range(analyzer, &row.file, &row.range, cache);
    public_path(value, range)
}

pub(super) fn render_path_segment(
    analyzer: &dyn IAnalyzer,
    value: &SegmentValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryPathSegment {
    let row = value.row();
    let range = render_source_range(analyzer, &row.file, &row.range, cache);
    public_segment(value, range)
}

pub(super) fn render_qualified_path_ref(
    analyzer: &dyn IAnalyzer,
    value: &PathValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = value.row();
    let location = render_source_location(analyzer, &row.file, &row.range, cache);
    CodeQueryResultRef::QualifiedPath {
        id: value.id(),
        ast_id: row.ast_id(),
        path: location.path,
        range: location.range,
        segment_count: row.segment_count,
    }
}

pub(super) fn render_configuration_fact_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &ConfigurationFactValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let range = render_configuration_fact_range(analyzer, value, cache);
    CodeQueryResultRef::ConfigurationFact {
        id: value.id(),
        fact_id: value.fact_id(),
        path: rel_path_string(&value.file),
        range,
    }
}

/// Render one cross-domain row with both nested rows rendered exactly as
/// their own inputs would render them.
pub(super) fn render_cross_domain(
    analyzer: &dyn IAnalyzer,
    value: CrossDomainValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCrossDomain {
    let id = value.id();
    let code_id = value.code_id();
    let configuration_id = value.configuration_id();
    let operator = value.operator().operator_label();
    let domain = value.domain_label();
    let relation = value.relation_label();
    let path = rel_path_string(value.anchor_file());
    let mut mitigated = None;
    let mut dependency_id = None;
    let mut owner = None;
    let mut mapping_id = None;
    let mut effective_configuration = None;
    let mut configuration_contributors = Vec::new();
    let (code, configuration, key, binding) = match value {
        CrossDomainValue::DependencyConfiguration(value) => {
            mitigated = Some(value.mitigated);
            dependency_id = code_id.clone();
            owner = Some(value.owner);
            mapping_id = Some(value.mapping_id);
            effective_configuration = value
                .effective
                .as_ref()
                .map(|effective| effective.as_ref().clone());
            configuration_contributors = value
                .contributors
                .iter()
                .map(|fact| render_configuration_fact(analyzer, fact, cache))
                .collect();
            {
                let binding = value
                    .configuration
                    .as_ref()
                    .map(|_| super::cross_domain::CrossDomainBinding::Unique);
                (Some(*value.code), value.configuration, None, binding)
            }
        }
        CrossDomainValue::Correlated { pair, key, binding } => {
            let PipelineValue::ConfigurationFact(configuration) = &pair.right.value else {
                unreachable!("configuration-key pair has a configuration fact on the right");
            };
            (
                Some(pair.left.value.clone()),
                Some(configuration.clone()),
                Some(key),
                Some(binding),
            )
        }
        CrossDomainValue::ConfigurationCode {
            code,
            configuration,
            key,
            binding,
        } => (Some(*code), Some(configuration), Some(key), Some(binding)),
        CrossDomainValue::ConfigurationCodeAbsent { configuration, key } => {
            (None, Some(configuration), Some(key), None)
        }
        CrossDomainValue::CodeWitness(code) => {
            if matches!(*code, PipelineValue::DependencyEvidence(_)) {
                dependency_id = code_id.clone();
            }
            (Some(*code), None, None, None)
        }
        CrossDomainValue::ConfigurationWitness(configuration) => {
            (None, Some(configuration), None, None)
        }
    };
    let code_path = code.as_ref().map(|_| path.clone());
    // The row's anchor is the code row's exact byte span, rendered through
    // the same retained source coordinates as every other row.
    let code_range = code.as_ref().map(|code| {
        if let PipelineValue::DependencyEvidence(dependency) = code {
            return dependency.display_range();
        }
        let evidence = detailed_evidence_for_pipeline_value(
            0,
            code,
            None,
            pipeline_export_binding_range(analyzer, code, cache),
        );
        let span = evidence.byte_span?;
        cache
            .coordinates_for(analyzer, &evidence.file, || {
                analyzer.indexed_source(&evidence.file)
            })
            .map(|coordinates| {
                range_for_offsets(
                    &coordinates.source,
                    &coordinates.line_starts,
                    span.start,
                    span.end,
                )
            })
    });
    let configuration_path = configuration
        .as_ref()
        .map(|configuration| rel_path_string(configuration.file()));
    let code = code.map(|code| {
        let value = pipeline_trace_value(&code).expect("every code row has a provenance value");
        render_trace_value_ref(analyzer, &value, detail, cache)
    });
    let configuration = configuration
        .map(|configuration| Box::new(render_configuration_fact(analyzer, &configuration, cache)));
    let range = match (&code_range, &configuration) {
        (Some(range), _) => *range,
        (None, Some(configuration)) => Some(configuration.range),
        (None, None) => unreachable!("every cross-domain row carries at least one input row"),
    };
    CodeQueryCrossDomain {
        id,
        operator,
        domain,
        relation,
        binding: binding.map(super::cross_domain::CrossDomainBinding::label),
        key,
        code_id,
        code_path,
        code,
        configuration_id,
        configuration_path,
        configuration,
        mitigated,
        dependency_id,
        owner,
        mapping_id,
        effective_configuration,
        configuration_contributors,
        path,
        range,
    }
}

pub(super) fn render_configuration_fact(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &ConfigurationFactValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryConfigurationFact {
    let fact = value.fact();
    let evidence = fact.evidence();
    let range = render_configuration_fact_range(analyzer, value, cache);
    let format = value.format();
    let (role, key, occurrence) = match fact.kind() {
        ConfigurationNodeKind::Member { role, key, .. } => {
            let occurrence =
                value.fact().route().segments().last().and_then(|segment| {
                    match segment.selector() {
                    brokk_bifrost_core::analyzer::configuration::ConfigurationRouteSelector::Key {
                        occurrence,
                        ..
                    } => u32::try_from(*occurrence).ok(),
                    _ => None,
                }
                });
            (Some(*role), Some(key.text().to_string()), occurrence)
        }
        _ => (None, None, None),
    };
    let scalar_kind = match fact.kind() {
        ConfigurationNodeKind::Scalar { scalar_kind } => Some(*scalar_kind),
        ConfigurationNodeKind::Member {
            value: member_value,
            ..
        } => member_value
            .as_ref()
            .and_then(|fact_id| value.document.fact(*fact_id))
            .and_then(|value_fact| match value_fact.kind() {
                ConfigurationNodeKind::Scalar { scalar_kind } => Some(*scalar_kind),
                _ => None,
            }),
        _ => None,
    };
    let index =
        value
            .fact()
            .route()
            .segments()
            .last()
            .and_then(|segment| match segment.selector() {
                brokk_bifrost_core::analyzer::configuration::ConfigurationRouteSelector::Index(
                    index,
                ) => u32::try_from(*index).ok(),
                _ => None,
            });
    let path = rel_path_string(&value.file);
    let directory = value
        .file
        .rel_path()
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| rel_path_string(&value.file.with_rel_path(parent)))
        .unwrap_or_default();
    let file_name = rel_path_string(
        &value.file.with_rel_path(
            value
                .file
                .rel_path()
                .file_name()
                .expect("configuration fact file has a name"),
        ),
    );
    debug_assert_eq!(
        path,
        if directory.is_empty() {
            file_name
        } else {
            format!("{directory}/{file_name}")
        }
    );
    let scalar = value.scalar_value();
    let value_unknown_cause = match &scalar {
        ScalarValue::Undecodable(cause) => Some(*cause),
        _ => None,
    };
    CodeQueryConfigurationFact {
        id: value.id(),
        fact_id: value.fact_id(),
        parent_id: value.parent_id(),
        value_id: value.member_value_id(),
        path,
        directory,
        format: format.label(),
        node_kind: node_kind_label(fact.kind()),
        role: role.map(crate::query::schema::configuration_member_role_label),
        scalar_kind: scalar_kind.map(crate::query::schema::configuration_scalar_kind_label),
        value: scalar.decoded(),
        value_unknown_cause,
        provenance: "authored",
        completeness: match value.completeness() {
            crate::query::ConfigurationCompletenessFilter::Complete => "complete",
            crate::query::ConfigurationCompletenessFilter::Incomplete => "incomplete",
        },
        key,
        occurrence,
        index,
        route: value.route(),
        ordinal: u32::try_from(value.index).unwrap_or(u32::MAX),
        range,
        start_byte: evidence.start_byte(),
        end_byte: evidence.end_byte(),
    }
}

fn render_configuration_fact_range(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &ConfigurationFactValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryRange {
    let evidence = value.fact().evidence();
    match cache.coordinates_for(analyzer, &value.file, || Some(value.source.to_string())) {
        Some(coordinates) => range_for_offsets(
            &coordinates.source,
            &coordinates.line_starts,
            evidence.start_byte(),
            evidence.end_byte(),
        ),
        // A conflicting analyzer snapshot of the same path leaves no cached
        // coordinates. The fact's own source still locates it exactly.
        None => range_for_offsets(
            &value.source,
            &compute_line_starts(&value.source),
            evidence.start_byte(),
            evidence.end_byte(),
        ),
    }
}

fn node_kind_label(kind: &ConfigurationNodeKind) -> &'static str {
    match kind {
        ConfigurationNodeKind::Document { .. } => "document",
        ConfigurationNodeKind::Object { .. } => "object",
        ConfigurationNodeKind::Section { .. } => "section",
        ConfigurationNodeKind::Sequence { .. } => "sequence",
        ConfigurationNodeKind::Member { .. } => "member",
        ConfigurationNodeKind::Scalar { .. } => "scalar",
    }
}

pub(super) fn render_path_segment_ref(
    analyzer: &dyn IAnalyzer,
    value: &SegmentValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = value.row();
    let location = render_source_location(analyzer, &row.file, &row.range, cache);
    CodeQueryResultRef::PathSegment {
        id: value.id(),
        ast_id: row.ast_id(),
        path: location.path,
        range: location.range,
        ordinal: row.ordinal,
        text: row.text.clone(),
    }
}

pub(super) fn render_binding_ref(
    analyzer: &dyn IAnalyzer,
    value: &BindingValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = value.row();
    let location = render_source_location(analyzer, &row.file, &row.range, cache);
    CodeQueryResultRef::Binding {
        id: value.id(),
        ast_id: row.ast_id(),
        path: location.path,
        range: location.range,
        name: row.name.clone(),
        kind: row.kind.label(),
    }
}

pub(super) fn render_candidate_ref(
    analyzer: &dyn IAnalyzer,
    value: &CandidateValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let occurrence = &value.occurrence;
    CodeQueryResultRef::ResolutionCandidate {
        id: value.id(),
        ast_id: occurrence.ast_id(),
        path: rel_path_string(&occurrence.file),
        range: render_source_range(analyzer, &occurrence.file, &occurrence.range, cache),
        tier: value.candidate.tier.map(|tier| tier.label()),
        outcome: value.candidate.outcome.label(),
    }
}

pub(super) fn render_occurrence_ref(
    analyzer: &dyn IAnalyzer,
    value: &OccurrenceValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let row = &value.row;
    let location = render_source_location(analyzer, &row.file, &row.range, cache);
    CodeQueryResultRef::Occurrence {
        id: row.id(),
        ast_id: row.ast_id(),
        path: location.path,
        range: location.range,
        class: row.class.label(),
        role: row.role.label(),
        namespace: row.namespace.label(),
    }
}

pub(super) fn render_declaration(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryDeclaration {
    let CodeQueryResultRef::Declaration {
        id,
        site_id,
        path,
        kind,
        fq_name,
        start_line,
        end_line,
        node_range,
    } = render_declaration_ref(analyzer, declaration, detail, cache)
    else {
        unreachable!("declaration reference renderer returns its declaration variant")
    };
    let signature = declaration
        .unit
        .signature()
        .map(str::to_string)
        .or_else(|| analyzer.signatures_of(&declaration.unit).into_iter().next());
    let semantic_model = exact_semantic_model_declaration(analyzer, declaration, &path, &fq_name);
    CodeQueryDeclaration {
        id,
        site_id,
        path,
        language: crate::analyzer::common::language_for_file(declaration.unit.source())
            .config_label(),
        kind,
        fq_name,
        start_line,
        end_line,
        signature,
        node_range,
        semantic_model: semantic_model.map(|(_, provenance)| provenance),
    }
}

fn exact_semantic_model_declaration(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    path: &str,
    fq_name: &str,
) -> Option<(
    String,
    Box<crate::analyzer::semantic_model::SemanticModelProvenance>,
)> {
    analyzer
        .semantic_model_overlay_read()
        .published()
        .and_then(|overlay| {
            let matched = overlay.symbols_named_in_family(
                fq_name,
                brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                    declaration.unit.source().language(),
                )
                .semantic_pack_label(),
                SemanticModelNamespace::Unknown,
            );
            if matched.disposition
                != crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
            {
                return None;
            }
            let symbol = matched.records[0].clone();
            let exact_origin = declaration.unit.is_synthetic()
                || matches!(
                    &symbol.location,
                    crate::analyzer::semantic_model::SemanticModelLocation::Authored(anchor)
                        if anchor.path == path && anchor.symbol == fq_name
                );
            exact_origin.then(|| (symbol.id.clone(), Box::new(symbol.provenance.clone())))
        })
}

pub(super) fn augment_public_result_with_semantic_overlay(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    result: &mut CodeQueryResult,
    limits: CodeQueryExecutionLimits,
    admission: Option<&mut OutputAdmission>,
) {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    let mut unbounded = OutputAdmission {
        reservation: MemoryReservation::empty(),
        rendering_truncated: false,
    };
    let admission = match admission {
        Some(admission) => admission,
        None if limits.max_rendered_output_bytes.is_none() => &mut unbounded,
        None => return,
    };
    if admission.rendering_truncated {
        return;
    }
    let Some(seed) = query.seed() else {
        return;
    };
    if !seed.where_globs.is_empty()
        || seed.inside.is_some()
        || seed.inside_decl.is_some()
        || seed.inside_iteration.is_some()
        || seed.not_inside.is_some()
        || !model_pattern_is_supported(&seed.root)
    {
        return;
    }
    let traversal = match query.plan.steps.as_slice() {
        [QueryStep::EnclosingDecl] => None,
        [QueryStep::EnclosingDecl, step @ QueryStep::Members]
        | [QueryStep::EnclosingDecl, step @ QueryStep::Owner]
        | [QueryStep::EnclosingDecl, step @ QueryStep::Supertypes(_)]
        | [QueryStep::EnclosingDecl, step @ QueryStep::Subtypes(_)] => Some(step),
        _ => return,
    };
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return;
    };

    // Whether one of this function's own overlay reads was open. The query's
    // recorded completion is not used: it also carries reasons from reads
    // made before augmentation.
    let is_open =
        |disposition: &crate::analyzer::semantic_model::SemanticModelOverlayDisposition| {
            matches!(
                disposition,
                crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
            )
        };
    let mut open = false;

    // Search also admits aliases; recheck the root predicate on every candidate.
    // The readable records of an open lookup are only candidates (an unread
    // contributor could change their composition or make them conflict), so
    // they are withheld and the result reports the omission. A single-family
    // seed reads only that family; a mixed seed keeps the workspace read.
    let family_language = seed
        .languages
        .first()
        .map(|language| {
            brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(*language)
                .semantic_pack_label()
        })
        .filter(|first| {
            seed.languages.iter().all(|language| {
                brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(*language)
                        .semantic_pack_label(),
                ) == brokk_bifrost_core::analyzer::model::semantic_pack_realm(first)
            })
        });
    let candidates = match seed.root.name.as_ref() {
        Some(crate::query::StringPredicate::Exact(name)) => {
            let matched = match family_language {
                Some(language) => {
                    overlay.symbols_named_in_family(name, language, SemanticModelNamespace::Unknown)
                }
                None => overlay.symbols_named(name),
            };
            if is_open(&matched.disposition) {
                open = true;
                Vec::new()
            } else {
                matched.records
            }
        }
        _ => {
            let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
                vec![".*".to_owned()],
                false,
                None,
            );
            let include = |symbol: &crate::analyzer::semantic_model::SemanticModelSymbol| {
                model_pattern_matches(&seed.root, symbol)
            };
            let (records, complete) =
                overlay.augmentation_symbols(&patterns, usize::MAX, family_language, include);
            // As for an exact name: an unread row could make a returned
            // record ambiguous or compose with it, so none is emitted.
            if complete {
                records
            } else {
                open = true;
                Vec::new()
            }
        }
    };
    let mut roots = Vec::new();
    let mut ambiguous_match = false;
    for symbol in candidates {
        if brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(None) {
            break;
        }
        if symbol.externally_visible()
            && (seed.languages.is_empty()
                || seed
                    .languages
                    .iter()
                    .any(|language| language.config_label() == symbol.language))
            && model_pattern_matches(&seed.root, &symbol)
        {
            if symbol.provenance.ambiguous {
                ambiguous_match = true;
            } else {
                roots.push(symbol);
            }
        }
    }

    let mut modeled = Vec::new();
    let mut missing_names = Vec::new();
    for root in roots.iter().cloned() {
        if brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(None) {
            break;
        }
        match traversal {
            None => modeled.push(root),
            Some(QueryStep::Members) => {
                let members = overlay.members_of_in_family(&root.id, &root.language);
                if is_open(&members.disposition) {
                    open = true;
                } else {
                    modeled.extend(
                        members
                            .records
                            .into_iter()
                            .filter(|symbol| !symbol.provenance.ambiguous),
                    );
                }
            }
            Some(QueryStep::Owner) => {
                if let Some(owner) = root.owner_id.as_deref() {
                    let matched = overlay.symbols_with_id_in_family(owner, &root.language);
                    open |= is_open(&matched.disposition);
                    if matched.disposition
                        == crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
                    {
                        modeled.push(std::sync::Arc::clone(&matched.records[0]));
                    }
                }
            }
            // The hierarchy steps walk all roots together below.
            Some(QueryStep::Supertypes(_) | QueryStep::Subtypes(_)) => {}
            Some(_) => unreachable!("model overlay traversal was validated above"),
        }
    }
    if let Some(QueryStep::Supertypes(hierarchy) | QueryStep::Subtypes(hierarchy)) = traversal {
        let supertypes = matches!(traversal, Some(QueryStep::Supertypes(_)));
        let hierarchy_result = model_hierarchy_symbols(&overlay, &roots, *hierarchy, supertypes);
        modeled.extend(hierarchy_result.symbols);
        ambiguous_match |= hierarchy_result.ambiguous;
        open |= hierarchy_result.open;
        missing_names.extend(hierarchy_result.missing_names);
    }
    modeled.sort_by(|left, right| {
        left.qualified_name
            .cmp(&right.qualified_name)
            .then_with(|| left.id.cmp(&right.id))
    });
    modeled.dedup_by(|left, right| left.id == right.id);

    let mut existing = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::Declaration { value } => Some(value.fq_name.clone()),
            _ => None,
        })
        .collect::<HashSet<_>>();
    let available = query.limit.saturating_sub(result.results.len());
    let mut retained = 0usize;
    for symbol in modeled {
        if existing.contains(&symbol.qualified_name) {
            continue;
        }
        let Some(language) = model_language_label(&symbol.language) else {
            continue;
        };
        let Some(kind) = model_declaration_kind(symbol.kind) else {
            continue;
        };
        if retained == available {
            result.truncated = true;
            let diagnostics = result.diagnostics.semantic_mut();
            // A limit diagnostic already present describes the base result's own
            // truncation; only the overlay's own cap gets the overlay wording.
            if !diagnostics.iter().any(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached
                    && diagnostic.branch.is_empty()
            }) {
                push_truncation_diagnostic(
                    diagnostics,
                    &CodeQueryExecutionBudget::default(),
                    query.limit,
                );
                diagnostics
                    .last_mut()
                    .expect("limit diagnostic was just pushed")
                    .message = brokk_bifrost_core::bounded_prose!(
                    "query_code reached the query limit of {}; existing rows are kept and model declarations are appended in qualified-name order until the limit is reached",
                    query.limit
                );
            }
            break;
        }
        let range = symbol.location.range();
        let item = CodeQueryResultItem {
            value: CodeQueryResultValue::Declaration {
                value: CodeQueryDeclaration {
                    path: symbol.location.identity().to_string(),
                    language,
                    kind,
                    fq_name: symbol.qualified_name.clone(),
                    start_line: range.start_line,
                    end_line: range.end_line,
                    signature: symbol.signature.clone(),
                    // A semantic-wire declaration has no analyzer CodeUnit and
                    // therefore cannot truthfully publish a DeclarationId.
                    id: None,
                    site_id: None,
                    node_range: None,
                    semantic_model: Some(Box::new(symbol.provenance.clone())),
                },
            },
            provenance: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
        };
        let bytes = rendered_row_bytes(
            limits.max_rendered_output_bytes,
            &item,
            memory_accounting::result_item_bytes(&item),
        );
        if limits.max_rendered_output_bytes.is_some()
            && let Err(exceeded) = reserve_rendered_output_bytes(
                limits.max_rendered_output_bytes,
                &mut SeedMemo::default(),
                &mut admission.reservation,
                bytes,
            )
        {
            result.truncated = true;
            admission.rendering_truncated = true;
            push_memory_budget_diagnostic(
                result.diagnostics.semantic_mut(),
                exceeded,
                "result_rendering",
            );
            break;
        }
        existing.insert(symbol.qualified_name.clone());
        result.results.push(item);
        retained = retained.saturating_add(1);
    }
    if ambiguous_match
        && !result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::SemanticResultsOmitted
                && diagnostic
                    .message()
                    .contains("semantic-model declaration conflict")
        })
    {
        result
            .diagnostics
            .push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message:
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("semantic-model declaration conflict prevented an authoritative CodeQuery result"),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }
    missing_names.sort();
    missing_names.dedup();
    if !missing_names.is_empty() {
        result
            .diagnostics
            .push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "model hierarchy names unmodeled type {}; the walk stops there",
                        missing_names.join(", ")
                    ),
                    format_args!("model hierarchy names unmodeled types; the walk stops there"),
                    missing_names.iter(),
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
    }
    // A read stopped by the enclosing operation's cancellation reports the
    // cancellation, not an incomplete semantic-model inventory.
    if brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(None) {
        if !result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::Cancelled)
        {
            result
                .diagnostics
                .push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: Incompleteness::Operational(
                        DerivationExecutionCause::Cancelled,
                    ),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::Cancelled,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                        "semantic-model augmentation was cancelled",
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
        }
    } else if open {
        result
            .diagnostics
            .push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "semantic-model inventory is incomplete",
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
    }
    // Augmentation can add rows or an incomplete diagnostic after native
    // presentation; either invalidates an empty-result advisory.
    if !result.results.is_empty()
        || result.truncated
        || result
            .diagnostics
            .semantic()
            .iter()
            .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete)
    {
        result
            .diagnostics
            .semantic_mut()
            .retain(|d| d.code != CodeQueryDiagnosticCode::KindExcludedName);
    }
    // Augmentation never runs for a `where`-scoped seed (it returns above), so
    // a where-pattern advisory cannot describe this augmented answer. Drop any
    // carried over rather than leave advice about a scope augmentation could
    // have changed.
    result.diagnostics.semantic_mut().retain(|diagnostic| {
        diagnostic.code != CodeQueryDiagnosticCode::WherePatternMatchedNoFiles
    });
}

struct ModelHierarchyResult {
    symbols: Vec<Arc<crate::analyzer::semantic_model::SemanticModelSymbol>>,
    missing_names: Vec<String>,
    ambiguous: bool,
    /// A relation or endpoint read was open, so the walk is incomplete.
    open: bool,
}

/// The hierarchy of every root, walked one breadth-first level at a time across
/// all roots: the level's supertype relations are read together, so the walk
/// costs a few set reads per level and not a lookup per type. Each root keeps
/// its own visited set, so the answer is the union of the roots' own walks.
fn model_hierarchy_symbols(
    overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
    roots: &[Arc<crate::analyzer::semantic_model::SemanticModelSymbol>],
    traversal: HierarchyTraversal,
    supertypes: bool,
) -> ModelHierarchyResult {
    let max_depth = match traversal {
        HierarchyTraversal::Direct => 1,
        HierarchyTraversal::Depth(depth) => depth.get(),
        HierarchyTraversal::Transitive => usize::MAX,
    };
    // (root, type ID) pairs of the current level.
    let mut level = roots
        .iter()
        .enumerate()
        .map(|(root, symbol)| (root, symbol.id.clone()))
        .collect::<Vec<_>>();
    let mut visited = roots
        .iter()
        .map(|root| HashSet::from_iter([root.id.clone()]))
        .collect::<Vec<HashSet<String>>>();
    let mut symbols = Vec::new();
    let mut ambiguous = false;
    let mut open = false;
    let mut missing_names = Vec::new();
    let mut depth = 0usize;
    while !level.is_empty() && depth < max_depth {
        if brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(None) {
            break;
        }
        // The relations of each distinct (language, type) of the level.
        let mut languages = level
            .iter()
            .map(|(root, _)| roots[*root].language.as_str())
            .collect::<Vec<_>>();
        languages.sort_unstable();
        languages.dedup();
        let mut relations = HashMap::default();
        for language in languages {
            let mut ids = level
                .iter()
                .filter(|(root, _)| roots[*root].language == language)
                .map(|(_, id)| id.clone())
                .collect::<Vec<_>>();
            ids.sort_unstable();
            ids.dedup();
            let answers = if supertypes {
                overlay.relations_from_many_for(&ids, language)
            } else {
                ids.iter()
                    .map(|id| overlay.relations_to_for(id, language))
                    .collect()
            };
            relations.extend(
                ids.into_iter()
                    .zip(answers)
                    .map(|(id, answer)| ((language, id), answer)),
            );
        }
        let mut next = Vec::new();
        for (root, id) in level {
            let root_symbol = &roots[root];
            let found = &relations[&(root_symbol.language.as_str(), id)];
            // An open read's relations are candidates only, so they are withheld
            // and the walk reports itself incomplete.
            if matches!(
                found.disposition,
                crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
            ) {
                open = true;
                continue;
            }
            for relation in &found.records {
                if brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(None)
                {
                    break;
                }
                if relation.provenance.ambiguous {
                    ambiguous = true;
                    continue;
                }
                if !matches!(
                    relation.kind.as_str(),
                    "extends" | "implements" | "uses_trait"
                ) {
                    continue;
                }
                let endpoint = if supertypes {
                    &relation.to
                } else {
                    &relation.from
                };
                let is_open =
                    |matched: &crate::analyzer::semantic_model::SemanticModelOverlayMatch<
                        crate::analyzer::semantic_model::SemanticModelSymbol,
                    >| {
                        matches!(
                            matched.disposition,
                            crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(
                                _
                            )
                        )
                    };
                let mut matched =
                    overlay.symbols_with_id_in_family(endpoint, &root_symbol.language);
                if matched.records.is_empty() && !is_open(&matched) {
                    matched = overlay.symbols_named_in_family(
                        endpoint,
                        &root_symbol.language,
                        SemanticModelNamespace::Unknown,
                    );
                }
                if is_open(&matched) {
                    open = true;
                    continue;
                }
                if matched.disposition
                    != crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
                {
                    if matched.records.is_empty() {
                        missing_names.push(endpoint.clone());
                    } else {
                        ambiguous = true;
                    }
                    continue;
                }
                let symbol = matched.records[0].clone();
                if visited[root].insert(symbol.id.clone()) {
                    symbols.push(symbol.clone());
                    next.push((root, symbol.id.clone()));
                }
            }
        }
        level = next;
        depth = depth.saturating_add(1);
    }
    ModelHierarchyResult {
        symbols,
        missing_names,
        ambiguous,
        open,
    }
}

pub(super) fn model_pattern_is_supported(pattern: &Pattern) -> bool {
    // The model matcher evaluates only kind and name predicates. Reject every
    // remaining predicate, including compositions containing source filters.
    let mut remainder = pattern.clone();
    remainder.kinds.clear();
    remainder.not_kinds.clear();
    remainder.name = None;
    remainder.is_empty()
}

pub(super) fn model_pattern_matches(
    pattern: &Pattern,
    symbol: &crate::analyzer::semantic_model::SemanticModelSymbol,
) -> bool {
    let Some(kind) = model_normalized_kind(symbol.kind) else {
        return false;
    };
    (pattern.kinds.is_empty()
        || pattern
            .kinds
            .iter()
            .copied()
            .any(|query_kind| kind.satisfies(query_kind)))
        && !pattern
            .not_kinds
            .iter()
            .copied()
            .any(|query_kind| kind.satisfies(query_kind))
        && pattern
            .name
            .as_ref()
            .is_none_or(|name| name.matches(&symbol.name) || name.matches(&symbol.qualified_name))
}

pub(super) fn model_normalized_kind(
    kind: crate::analyzer::semantic_model::SemanticModelSymbolKind,
) -> Option<NormalizedKind> {
    use crate::analyzer::semantic_model::SemanticModelSymbolKind as ModelKind;
    match kind {
        ModelKind::Class
        | ModelKind::Annotation
        | ModelKind::Interface
        | ModelKind::Trait
        | ModelKind::Struct
        | ModelKind::Union
        | ModelKind::Enum
        | ModelKind::Record => Some(NormalizedKind::Class),
        ModelKind::Constructor => Some(NormalizedKind::Constructor),
        ModelKind::Method => Some(NormalizedKind::Method),
        ModelKind::Function | ModelKind::Delegate => Some(NormalizedKind::Function),
        ModelKind::Module
        | ModelKind::TypeAlias
        | ModelKind::Field
        | ModelKind::Property
        | ModelKind::Constant
        | ModelKind::Static
        | ModelKind::Macro
        | ModelKind::Event => None,
    }
}

pub(super) fn model_declaration_kind(
    kind: crate::analyzer::semantic_model::SemanticModelSymbolKind,
) -> Option<&'static str> {
    model_normalized_kind(kind).map(NormalizedKind::label)
}

pub(super) fn model_language_label(language: &str) -> Option<&'static str> {
    Language::from_config_label(language).map(Language::config_label)
}

pub(super) fn render_file(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> CodeQueryFile {
    let package = super::super::lexical_environment::package_clause_for_file(analyzer, file);
    CodeQueryFile {
        path: rel_path_string(file),
        language: crate::analyzer::common::language_for_file(file).config_label(),
        // `syntactic` only means something once a package was named, so the two
        // fields appear and disappear together rather than leaving a stray
        // "derived from the path" claim about a file with no package at all.
        package_syntactic: package.package_fq.is_some().then_some(package.syntactic),
        package_fq: package
            .package_fq
            .map(|fq| fq.display(brokk_bifrost_core::analyzer::fq_name::segment_interner())),
    }
}

pub(super) fn render_reference_site(
    analyzer: &dyn IAnalyzer,
    site: &ReferenceSiteValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryReferenceSite {
    let metadata = render_reference_site_metadata(analyzer, site, cache);
    CodeQueryReferenceSite {
        path: metadata.path,
        language: crate::analyzer::common::language_for_file(&site.file).config_label(),
        range: metadata.range,
        target: render_declaration(analyzer, &site.target, detail, cache),
        enclosing_declaration: site
            .enclosing
            .as_ref()
            .map(|declaration| render_declaration(analyzer, declaration, detail, cache)),
        usage_kind: site.usage_kind.wire_label(),
        proof: metadata.proof,
        reference_facets: metadata.reference_facets,
    }
}

pub(super) fn render_call_site(
    analyzer: &dyn IAnalyzer,
    site: &CallSiteValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> Result<CodeQueryCallSite, PresentationRefusal> {
    let caller = declaration_value_for_unit(analyzer, &site.0.caller, site.0.range);
    let callee = site
        .6
        .as_ref()
        .filter(|target| target.boundary_kind.is_some() || target.reason.is_some())
        .is_none()
        .then(|| declaration_value_for_unit(analyzer, &site.0.callee, site.0.callee_range));
    Ok(CodeQueryCallSite {
        self_recursion_bound: site.10.map(|(verdict, _)| verdict),
        site_id: site.4.clone(),
        program_point_id: site.3.clone(),
        path: rel_path_string(&site.0.file),
        language: crate::analyzer::common::language_for_file(&site.0.file).config_label(),
        range: render_source_range(analyzer, &site.0.file, &site.0.range, cache),
        callee_range: render_source_range(analyzer, &site.0.file, &site.0.callee_range, cache),
        caller: render_declaration(analyzer, &caller, detail, cache),
        enclosing_closure: site
            .7
            .map(|closure| super::results::CodeQueryEnclosingClosure {
                range: render_source_range(analyzer, &site.0.file, &closure.range, cache),
                callback: closure.callback,
            }),
        callee: callee
            .as_ref()
            .map(|callee| render_declaration(analyzer, callee, detail, cache)),
        target_id: site.6.as_ref().and_then(|target| target.target_id.clone()),
        target_fq_name: site
            .6
            .as_ref()
            .and_then(|target| target.target_fq_name.clone()),
        boundary_kind: site.6.as_ref().and_then(|target| target.boundary_kind),
        target_reason: site.6.as_ref().and_then(|target| target.reason.clone()),
        completeness: site
            .6
            .as_ref()
            .map_or("complete", |target| target.completeness),
        coverage: site
            .6
            .as_ref()
            .map_or("exhaustive", |target| target.coverage),
        call_kind: call_syntax_kind_label(site.0.kind),
        proof: usage_proof_label(site.0.proof),
        receiver_kind: site.5.receiver_kind,
        argument_identity: site.5.argument_identities.first().cloned().flatten(),
        caller_parameter_identity: site
            .5
            .caller_parameter_identities
            .first()
            .cloned()
            .flatten(),
        receiver: site
            .0
            .receiver
            .as_ref()
            .map(|range| render_source_range(analyzer, &site.0.file, range, cache)),
        receiver_site: site
            .0
            .receiver
            .as_ref()
            .map(|range| written_site_context(analyzer, cache, &site.0.file, range))
            .transpose()?,
        arguments: site
            .0
            .arguments
            .iter()
            .enumerate()
            .map(|(index, argument)| {
                Ok(CodeQueryCallArgument {
                    range: render_source_range(analyzer, &site.0.file, &argument.range, cache),
                    name: argument.name.clone(),
                    position: argument.position,
                    formal_index: argument.formal_index,
                    formal_name: argument.formal_name.clone(),
                    variadic: argument.variadic,
                    spread: argument.spread,
                    identity: site.5.argument_identities.get(index).cloned().flatten(),
                    caller_parameter_identity: site
                        .5
                        .caller_parameter_identities
                        .get(index)
                        .cloned()
                        .flatten(),
                    site: written_site_context(analyzer, cache, &site.0.file, &argument.range)?,
                })
            })
            .collect::<Result<_, PresentationRefusal>>()?,
    })
}

/// Consume one compact demanded projection and add optional admitted source.
fn written_site_context(
    analyzer: &dyn IAnalyzer,
    cache: &mut PipelineRenderCache,
    file: &ProjectFile,
    range: &Range,
) -> Result<SiteContextView, PresentationRefusal> {
    let window = cache
        .presentation
        .as_mut()
        .expect("site presentation has a demanded window");
    let projection = window.take()?;
    let owner = window.owner().cloned();
    let admission = SiteAdmission::new(owner.as_ref());
    let located = if cache.source_probe_is_sealed(file) {
        None
    } else {
        cache
            .coordinates_for(analyzer, file, || analyzer.indexed_source(file))
            .map(|coordinates| {
                let source = coordinates
                    .source
                    .get(range.start_byte..range.end_byte)
                    .expect("site range lies inside its pinned source");
                let lines = range_for_offsets(
                    &coordinates.source,
                    &coordinates.line_starts,
                    range.start_byte,
                    range.end_byte,
                );
                (admission.copy(source), lines)
            })
    };
    let site = match located {
        Some((Ok(text), lines)) => SiteLocationView::Source {
            path: projection.path,
            start_byte: range.start_byte,
            end_byte: range.end_byte,
            start_line: lines.start_line,
            start_column: lines.start_column,
            end_line: lines.end_line,
            end_column: lines.end_column,
            text,
        },
        Some((Err(SiteAdmissionRefusal::RetainedBytes), _)) => {
            cache
                .presentation
                .as_mut()
                .expect("presentation window")
                .source_refused = true;
            SiteLocationView::Unrendered {
                path: projection.path,
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                reason: UnrenderedReason::RenderBudget,
            }
        }
        Some((Err(error), _)) => return Err(error),
        None => SiteLocationView::Unrendered {
            path: projection.path,
            start_byte: range.start_byte,
            end_byte: range.end_byte,
            reason: cache.unrendered_reason(file),
        },
    };
    Ok(SiteContextView {
        site,
        role: projection.role,
        value: projection.value,
    })
}

/// Match the existing flat snippet byte-for-byte, without a staging String.
fn admitted_site_snippet(
    site: &SiteContextView,
    admission: &SiteAdmission<'_>,
) -> Result<AdmittedText, PresentationRefusal> {
    let SiteLocationView::Source { text, .. } = &site.site else {
        return Ok(AdmittedText::empty());
    };
    let first_line = text.lines().next().unwrap_or("");
    let mut end = first_line.len().min(SNIPPET_MAX_CHARS);
    while !first_line.is_char_boundary(end) {
        end -= 1;
    }
    if end < text.len() {
        admission.formatted(format_args!("{}\u{2026}", &first_line[..end]))
    } else {
        admission.copy(&first_line[..end])
    }
}

pub(super) fn render_expression_site(
    analyzer: &dyn IAnalyzer,
    site: &ExpressionSiteValue,
    cache: &mut PipelineRenderCache,
) -> Result<CodeQueryExpressionSite, PresentationRefusal> {
    let CodeQueryResultRef::ExpressionSite {
        path,
        range,
        input_kind,
        parameter_index,
        parameter_name,
    } = render_expression_site_ref(analyzer, site, cache)
    else {
        unreachable!("expression-site reference renderer returns its expression-site variant")
    };
    let file = &site.call_site.0.file;
    // The site projection (path, role, value) is required: without it the row
    // has no `site`. The flat snippet is optional display context, so an
    // unadmittable snippet renders empty and is reported through the existing
    // source_refused flag, not by refusing the row.
    let site_context = written_site_context(analyzer, cache, file, &site.range)?;
    let owner = cache
        .presentation
        .as_ref()
        .expect("presentation window")
        .owner()
        .cloned();
    let text = match admitted_site_snippet(&site_context, &SiteAdmission::new(owner.as_ref())) {
        Ok(text) => text,
        Err(_) => {
            cache
                .presentation
                .as_mut()
                .expect("presentation window")
                .source_refused = true;
            AdmittedText::empty()
        }
    };
    Ok(CodeQueryExpressionSite {
        path,
        language: crate::analyzer::common::language_for_file(file).config_label(),
        range,
        text,
        site: site_context,
        input_kind,
        parameter_index,
        parameter_name,
        caller_fq_name: site.call_site.0.caller.fq_name(),
        callee_fq_name: site.call_site.0.callee.fq_name(),
        call_range: render_source_range(analyzer, file, &site.call_site.0.range, cache),
    })
}

pub(super) fn render_jsx_attribute_value(
    analyzer: &dyn IAnalyzer,
    value: &JsxAttributeValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryJsxAttributeValue {
    let node = value.seed.facts.node(value.value_node);
    let range = Range {
        start_byte: node.range.start_byte,
        end_byte: node.range.end_byte,
        start_line: node.range.start_line,
        end_line: node.range.end_line,
    };
    let text = value
        .seed
        .facts
        .source()
        .get(range.start_byte..range.end_byte)
        .map(snippet)
        .unwrap_or_default();
    let component = value.component.as_ref().map(|unit| {
        let declaration = declaration_value_for_unit(analyzer, unit, range);
        render_declaration(analyzer, &declaration, detail, cache)
    });
    let attribute_target = value.attribute_target.as_ref().map(|unit| {
        let declaration = declaration_value_for_unit(analyzer, unit, range);
        render_declaration(analyzer, &declaration, detail, cache)
    });
    CodeQueryJsxAttributeValue {
        id: value.id(),
        ast_id: value.ast_id(),
        path: rel_path_string(&value.seed.file),
        language: value.seed.language.config_label(),
        range: render_source_range(analyzer, &value.seed.file, &range, cache),
        text,
        element_identity: value.element_identity.label(),
        element_name: value.element_name.clone(),
        attribute_kind: value.seed.facts.node(value.attribute_node).kind.label(),
        attribute_name: value.attribute_name.clone(),
        property_name: value.property_name.clone(),
        coverage: value.coverage.label(),
        reason: value.reason,
        component,
        attribute_target,
    }
}

fn render_jsx_attribute_value_ref(
    analyzer: &dyn IAnalyzer,
    value: &JsxAttributeValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultRef {
    let rendered =
        render_jsx_attribute_value(analyzer, value, CodeQueryResultDetail::Compact, cache);
    CodeQueryResultRef::JsxAttributeValue {
        id: rendered.id,
        ast_id: rendered.ast_id,
        path: rendered.path,
        range: rendered.range,
        element_identity: rendered.element_identity,
        coverage: rendered.coverage,
    }
}

pub(super) fn render_receiver_analysis(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverAnalysisValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryReceiverAnalysis {
    let site = render_receiver_site(analyzer, value, cache);
    let fallback = value.report.site.range;
    let (outcome, values, member_targets, reason, limit) = match &value.report.analysis {
        ReceiverQueryAnalysis::Values(outcome) => {
            let rendered = outcome
                .values()
                .or_else(|| outcome.possible_candidates())
                .into_iter()
                .flatten()
                .map(|value| render_receiver_value(analyzer, value, fallback, detail, cache))
                .collect();
            let (label, reason, limit) = receiver_outcome_metadata(outcome);
            (label, rendered, Vec::new(), reason, limit)
        }
        ReceiverQueryAnalysis::MemberTargets(outcome) => {
            let (label, reason, limit) = receiver_outcome_metadata(outcome);
            (label, Vec::new(), Vec::new(), reason, limit)
        }
    };
    CodeQueryReceiverAnalysis {
        site_id: site.site_id,
        site_ast_id: site.site_ast_id,
        analysis_kind: site.analysis_kind,
        path: site.path,
        language: site.language,
        range: site.range,
        text: snippet(&value.report.site.text),
        input_kind: value.report.site.syntax_kind.clone(),
        capture: value.capture.clone(),
        outcome,
        values,
        member_targets,
        reason,
        limit,
    }
}

pub(super) fn render_member_target_analysis(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverAnalysisValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryMemberTargetAnalysis {
    let site = render_receiver_site(analyzer, value, cache);
    let ReceiverQueryAnalysis::MemberTargets(outcome) = &value.report.analysis else {
        unreachable!("member-target rows carry member-target analysis");
    };
    let member_targets = outcome
        .values()
        .or_else(|| outcome.possible_candidates())
        .into_iter()
        .flatten()
        .map(|target| {
            render_member_target(
                analyzer,
                target,
                value.member_form(target),
                value.report.site.range,
                detail,
                cache,
            )
        })
        .collect::<Vec<_>>();
    let (outcome, reason, limit) = receiver_outcome_metadata(outcome);
    let coverage = receiver_coverage(value, outcome);
    CodeQueryMemberTargetAnalysis {
        site_id: site.site_id,
        site_ast_id: site.site_ast_id,
        path: site.path,
        language: site.language,
        receiver_range: site.range,
        member_range: value
            .report
            .member_range
            .map(|range| render_source_range(analyzer, &value.report.site.file, &range, cache)),
        receiver_text: snippet(&value.report.site.text),
        input_kind: value.report.site.syntax_kind.clone(),
        capture: value.capture.clone(),
        outcome,
        member_targets,
        reason,
        limit,
        coverage,
    }
}

pub(super) fn render_member_target(
    analyzer: &dyn IAnalyzer,
    target: &ReceiverMemberTarget,
    (member_form, trivial_property): MemberForm,
    fallback: Range,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryMemberTarget {
    match target {
        ReceiverMemberTarget::Workspace { receiver, member } => {
            let receiver_declaration = receiver.as_ref().map(|receiver| {
                let declaration = declaration_value_for_unit(analyzer, receiver, fallback);
                render_declaration(analyzer, &declaration, detail, cache)
            });
            let declaration = declaration_value_for_unit(analyzer, member, fallback);
            let rendered = render_declaration(analyzer, &declaration, detail, cache);
            CodeQueryMemberTarget {
                id: target.member_identity_id(),
                member_form,
                trivial_property,
                path: Some(rendered.path.clone()),
                language: Some(rendered.language),
                start_line: Some(rendered.start_line),
                end_line: Some(rendered.end_line),
                signature: rendered.signature.clone(),
                node_range: rendered.node_range,
                receiver_id: target.receiver_identity_id(),
                receiver_fq_name: receiver.as_ref().map(CodeUnit::fq_name),
                receiver_kind: receiver_declaration.as_ref().map(|value| value.kind),
                receiver_declaration,
                receiver_semantic_model: None,
                receiver_proof: None,
                receiver_binding_path: None,
                receiver_binding_range: None,
                name: member.identifier().to_string(),
                fq_name: member.fq_name(),
                kind: rendered.kind,
                declaration: Some(rendered),
                semantic_model: None,
            }
        }
        ReceiverMemberTarget::SemanticModel {
            receiver,
            member,
            receiver_proof,
        } => {
            let (receiver_proof, receiver_binding_path, receiver_binding_range) =
                match receiver_proof {
                    ReceiverIdentityProof::ExactValueAnalysis => {
                        ("exact_value_analysis", None, None)
                    }
                    ReceiverIdentityProof::ExactStaticTypeReference => {
                        ("exact_static_type_reference", None, None)
                    }
                    ReceiverIdentityProof::ImmutableBinding {
                        file,
                        declaration_range,
                    } => (
                        "immutable_binding",
                        Some(rel_path_string(file)),
                        Some(render_source_range(
                            analyzer,
                            file,
                            declaration_range,
                            cache,
                        )),
                    ),
                };
            CodeQueryMemberTarget {
                id: member.id.clone(),
                member_form: None,
                trivial_property: None,
                path: None,
                language: model_language_label(&member.language),
                start_line: None,
                end_line: None,
                signature: None,
                node_range: None,
                receiver_id: Some(receiver.id.clone()),
                receiver_fq_name: Some(receiver.qualified_name.clone()),
                receiver_kind: Some(model_symbol_kind_label(receiver.kind)),
                receiver_declaration: None,
                receiver_semantic_model: Some(Box::new(receiver.provenance.clone())),
                receiver_proof: Some(receiver_proof),
                receiver_binding_path,
                receiver_binding_range,
                name: member.name.clone(),
                fq_name: member.qualified_name.clone(),
                kind: model_symbol_kind_label(member.kind),
                declaration: None,
                semantic_model: Some(Box::new(member.provenance.clone())),
            }
        }
    }
}

pub(super) fn render_field_write_value(
    analyzer: &dyn IAnalyzer,
    value: &FieldWriteValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryFieldWriteValue {
    let facts = &value.seed.facts;
    let assignment = facts.node(value.assignment_node).range;
    let receiver = facts.node(value.receiver_node).range;
    let member = facts.node(value.member_node).range;
    let rhs = facts.node(value.rhs_node).range;
    CodeQueryFieldWriteValue {
        id: value.id(),
        write_site_id: value.assignment_ast_id(),
        assignment_ast_id: value.assignment_ast_id(),
        left_ast_id: value.ast_id(value.left_node),
        receiver_ast_id: value.ast_id(value.receiver_node),
        member_ast_id: value.ast_id(value.member_node),
        rhs_ast_id: value.rhs_ast_id(),
        path: rel_path_string(&value.seed.file),
        language: value.seed.language.config_label(),
        range: render_source_range(analyzer, &value.seed.file, &rhs, cache),
        text: snippet(
            facts
                .source()
                .get(rhs.start_byte..rhs.end_byte)
                .unwrap_or_default(),
        ),
        assignment_range: render_source_range(analyzer, &value.seed.file, &assignment, cache),
        receiver_range: render_source_range(analyzer, &value.seed.file, &receiver, cache),
        member_range: render_source_range(analyzer, &value.seed.file, &member, cache),
        receiver_identity_id: value
            .target
            .receiver_identity_id()
            .expect("field-write values retain exact receiver identity"),
        member_target_id: value.target.member_identity_id(),
        member_target: render_member_target(
            analyzer,
            &value.target,
            value.analysis.member_form(&value.target),
            value.analysis.report.site.range,
            detail,
            cache,
        ),
        proof: "precise",
        completeness: "complete",
        coverage: "exhaustive",
    }
}

pub(super) fn render_runtime_keyed_read_value(
    analyzer: &dyn IAnalyzer,
    value: &RuntimeKeyedReadValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryRuntimeKeyedReadValue {
    let endpoint = value.endpoint.as_ref();
    let range = endpoint.map_or(value.range, |endpoint| endpoint.expression);
    let text = cache
        .source_snapshot(analyzer, &value.file)
        .and_then(|source| source.get(range.start_byte..range.end_byte))
        .map(snippet)
        .unwrap_or_default();
    let (
        runtime,
        global,
        container,
        property,
        index,
        proof,
        completeness,
        active_model_set_hash,
        refinement_identity,
        exposure_id,
        behavior_id,
    ) = endpoint.map_or_else(
        || {
            (
                String::new(),
                String::new(),
                String::new(),
                None,
                None,
                "unproven",
                "partial",
                None,
                None,
                None,
                None,
            )
        },
        |endpoint| {
            let (property, index) = match &endpoint.key {
                crate::analyzer::semantic::RuntimeAccessKey::Property(property) => {
                    (Some(property.clone()), None)
                }
                crate::analyzer::semantic::RuntimeAccessKey::Index(index) => {
                    (None, u64::try_from(*index).ok())
                }
            };
            (
                endpoint.runtime.clone(),
                endpoint.global.clone(),
                endpoint.container.clone(),
                property,
                index,
                endpoint.proof.label(),
                endpoint.completeness.label(),
                Some(endpoint.active_model_set_hash.clone()),
                Some(endpoint.refinement_identity.to_string()),
                Some(endpoint.exposure_id.clone()),
                Some(endpoint.behavior_id.clone()),
            )
        },
    );
    CodeQueryRuntimeKeyedReadValue {
        id: value.id(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &range, cache),
        text,
        runtime,
        global,
        container,
        key_kind: value.key_kind(),
        property,
        index,
        source_origin: value.source_origin(),
        outcome: value.outcome(),
        proof,
        completeness,
        active_model_set_hash,
        refinement_identity,
        exposure_id,
        behavior_id,
        limitations: value
            .limitations
            .iter()
            .map(|limitation| limitation.label())
            .collect(),
        conclusive_exclusion: value.conclusive_exclusion,
        terminal: endpoint.is_none(),
    }
}

fn model_symbol_kind_label(
    kind: crate::analyzer::semantic_model::SemanticModelSymbolKind,
) -> &'static str {
    use crate::analyzer::semantic_model::SemanticModelSymbolKind as Kind;
    use crate::analyzer::semantic_model::TypeKind;
    match kind {
        Kind::Class => TypeKind::Class.stable_label(),
        Kind::Annotation => TypeKind::Annotation.stable_label(),
        Kind::Delegate => TypeKind::Delegate.stable_label(),
        Kind::Interface => TypeKind::Interface.stable_label(),
        Kind::Trait => TypeKind::Trait.stable_label(),
        Kind::Struct => TypeKind::Struct.stable_label(),
        Kind::Union => TypeKind::Union.stable_label(),
        Kind::Enum => TypeKind::Enum.stable_label(),
        Kind::Record => TypeKind::Record.stable_label(),
        Kind::Module => TypeKind::Module.stable_label(),
        Kind::TypeAlias => TypeKind::TypeAlias.stable_label(),
        Kind::Constructor => "constructor",
        Kind::Method => "method",
        Kind::Function => "function",
        Kind::Field => "field",
        Kind::Property => "property",
        Kind::Constant => "constant",
        Kind::Static => "static",
        Kind::Macro => "macro",
        Kind::Event => "event",
    }
}

/// The value domain the `receiver_outcome.coverage` row field publishes, and
/// with it the `receiver_evidence.completeness` field that copies it. Minted
/// by [`render_receiver_outcome`] below rather than by a typed vocabulary
/// (issue #2515).
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::RECEIVER_COVERAGE_LABELS;

/// The value domain the `receiver_evidence.proof` row field publishes: an
/// evidence row is `precise` exactly when its site's analysis was precise.
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::RECEIVER_EVIDENCE_PROOF_LABELS;

struct RenderedReceiverSite {
    site_id: String,
    site_ast_id: Option<String>,
    path: String,
    language: &'static str,
    range: CodeQueryRange,
    analysis_kind: &'static str,
}

fn render_receiver_site(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverAnalysisValue,
    cache: &mut PipelineRenderCache,
) -> RenderedReceiverSite {
    let site = &value.report.site;
    RenderedReceiverSite {
        site_id: value.site_id.clone(),
        site_ast_id: value.site_ast_id.clone(),
        path: rel_path_string(&site.file),
        language: site.language.config_label(),
        range: render_source_range(analyzer, &site.file, &site.range, cache),
        analysis_kind: value.report.operation.as_str(),
    }
}

pub(super) fn receiver_coverage(value: &ReceiverAnalysisValue, outcome: &str) -> &'static str {
    if outcome == "unsupported" {
        "unsupported"
    } else if matches!(outcome, "exceeded_budget" | "stopped") || value.report.candidates_truncated
    {
        "truncated"
    } else if value.report.semantic_unsupported.is_some()
        || outcome == "ambiguous"
        || outcome == "incomplete"
    {
        "open"
    } else if outcome == "unknown" {
        "unknown"
    } else {
        "exhaustive"
    }
}

pub(super) fn render_receiver_outcome(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverAnalysisValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryReceiverOutcome {
    let (outcome, reason, limit) = match &value.report.analysis {
        ReceiverQueryAnalysis::Values(outcome) => receiver_outcome_metadata(outcome),
        ReceiverQueryAnalysis::MemberTargets(outcome) => receiver_outcome_metadata(outcome),
    };
    let coverage = receiver_coverage(value, outcome);
    let site = render_receiver_site(analyzer, value, cache);
    CodeQueryReceiverOutcome {
        id: site.site_id.clone(),
        site_id: site.site_id,
        site_ast_id: site.site_ast_id,
        path: site.path,
        language: site.language,
        range: site.range,
        analysis_kind: site.analysis_kind,
        outcome,
        coverage,
        candidate_count: receiver_candidate_count(&value.report),
        candidates_truncated: value.report.candidates_truncated,
        reason,
        limit,
        semantic_unsupported: value.report.semantic_unsupported.map(|value| value.label()),
        setup_nodes: value.report.work.setup_nodes,
        summary_expansions: value.report.work.summary_expansions,
        scope_nodes: value.report.work.scope_nodes,
    }
}

pub(super) fn render_call_shape(
    analyzer: &dyn IAnalyzer,
    value: &CallShapeValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCallShape {
    let outcome = &value.report.outcome;
    CodeQueryCallShape {
        id: outcome.id.clone(),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        path: rel_path_string(&outcome.file),
        language: crate::analyzer::common::language_for_file(&outcome.file).config_label(),
        range: render_source_range(analyzer, &outcome.file, &outcome.range, cache),
        callee_range: outcome
            .callee_range
            .map(|range| render_source_range(analyzer, &outcome.file, &range, cache)),
        callee_name: outcome.callee_name.clone(),
        resolved_external_callee: value.resolved_external_callee.clone(),
        callee_provenance: outcome
            .callee_provenance
            .as_ref()
            .map_or("unsupported", |fact| fact.provenance.label()),
        callee_supplier: outcome
            .callee_provenance
            .as_ref()
            .and_then(|fact| fact.supplier.map(|supplier| supplier.to_string())),
        callee_type_shape: outcome
            .callee_provenance
            .as_ref()
            .map_or("unknown", |fact| fact.shape.label()),
        callee_bounds: outcome
            .callee_provenance
            .as_ref()
            .map_or_else(Vec::new, |fact| fact.bounds.clone()),
        call_kind: outcome.call_kind.label(),
        coverage: outcome.coverage.label(),
        group_count: value.report.groups.len(),
        argument_count: value.report.arguments.len(),
    }
}

pub(super) fn render_call_argument_group(
    analyzer: &dyn IAnalyzer,
    value: &CallArgumentGroupValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCallArgumentGroup {
    let outcome = &value.shape.report.outcome;
    let group = &value.shape.report.groups[value.group_index];
    CodeQueryCallArgumentGroup {
        id: group.id.clone(),
        site_id: group.site_id.clone(),
        path: rel_path_string(&outcome.file),
        range: render_source_range(analyzer, &outcome.file, &outcome.range, cache),
        group_index: group.group_index,
        kind: group.kind.label(),
        argument_count: group.argument_count,
    }
}

pub(super) fn render_call_shape_argument(
    analyzer: &dyn IAnalyzer,
    value: &CallArgumentValue,
    cache: &mut PipelineRenderCache,
) -> Result<CodeQueryCallShapeArgument, PresentationRefusal> {
    let outcome = &value.shape.report.outcome;
    let argument = &value.shape.report.arguments[value.argument_index];
    let site_context = written_site_context(analyzer, cache, &outcome.file, &argument.range)?;
    Ok(CodeQueryCallShapeArgument {
        id: argument.id.clone(),
        group_id: argument.group_id.clone(),
        site_id: outcome.site_id.clone(),
        path: rel_path_string(&outcome.file),
        range: render_source_range(analyzer, &outcome.file, &argument.range, cache),
        argument_index: argument.argument_index,
        name: argument.name.clone(),
        literal_value: site_context.value.known_str().cloned(),
        spread: argument.spread,
        site: site_context,
    })
}

pub(super) fn render_call_binding(
    analyzer: &dyn IAnalyzer,
    value: &CallBindingValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> Result<CodeQueryCallBinding, PresentationRefusal> {
    let report = &value.site.report;
    let row = value.row();
    let conversion_applicable = row.argument_id.is_some()
        && !matches!(
            row.binding_kind,
            Some(
                crate::analyzer::usages::call_binding::CallBindingKind::Receiver
                    | crate::analyzer::usages::call_binding::CallBindingKind::Implicit
            )
        );
    let conversion_reason = row.conversion_reason;
    assert!(
        !conversion_applicable || row.conversion.is_some() != conversion_reason.is_some(),
        "each ordinary actual has either a conversion proof or a typed unknown"
    );
    let provenance = value.site.semantic_model_provenance.as_deref();
    let summary = value.site.selector.summary_provenance.as_deref();
    let binding_id = value.site.binding_ids.get(value.index).cloned().flatten();
    let argument = row.argument_id.as_ref().map(|argument_id| {
        value
            .site
            .shape
            .report
            .arguments
            .iter()
            .find(|argument| &argument.id == argument_id)
            .expect("a binding row names an argument of its own call shape")
    });
    // Only a row that stands for a written expression at the call site has a
    // site: a written actual or a written receiver. Terminal, defaulted,
    // missing-required and implicit-receiver rows have none.
    let site_context = match (argument, row.binding_kind) {
        (Some(argument), _) => Some(written_site_context(
            analyzer,
            cache,
            &report.file,
            &argument.range,
        )?),
        (None, Some(crate::analyzer::usages::call_binding::CallBindingKind::Receiver))
            if !row.terminal =>
        {
            Some(written_site_context(
                analyzer,
                cache,
                &report.file,
                &row.range,
            )?)
        }
        (None, _) => None,
    };
    let literal_value = site_context
        .as_ref()
        .and_then(|context| context.value.known_str().cloned());
    Ok(CodeQueryCallBinding {
        id: row.id.clone(),
        site_id: row.site_id.clone(),
        site_ast_id: report.site_ast_id.clone(),
        program_point_id: value.site.program_point_id.clone(),
        path: rel_path_string(&report.file),
        language: crate::analyzer::common::language_for_file(&report.file).config_label(),
        range: render_source_range(analyzer, &report.file, &row.range, cache),
        group_id: row.group_id.clone(),
        argument_id: row.argument_id.clone(),
        binding_id,
        literal_value,
        site: site_context,
        path_identity: value
            .site
            .path_identities
            .get(value.index)
            .cloned()
            .flatten(),
        target: value
            .site
            .target
            .as_ref()
            .map(|target| render_declaration(analyzer, target, detail, cache)),
        declared_target_id: value.site.declared_target_id.clone(),
        semantic_target_id: value.site.semantic_target_id.clone(),
        target_origin: value.site.target_origin,
        dispatch_outcome: value.site.dispatch.status.label(),
        dispatch_coverage: value.site.dispatch.coverage_status.label(),
        dispatch_proof: value.site.dispatch.proof.map(DispatchProof::label),
        dispatch_completeness: value
            .site
            .dispatch
            .completeness
            .map(DispatchCompleteness::label),
        dispatch_target_count: value.site.dispatch.target_count,
        dispatch_targets_truncated: value.site.dispatch.targets_truncated,
        selector_exact: value.site.selector.exact,
        selector_proof: value.site.selector.tier,
        selector_summary_id: value.site.selector.summary_id.clone(),
        selector_summary_model_id: value.site.selector.summary_model_id.clone(),
        selector_summary_pack_id: summary.map(|value| value.pack_id.clone()),
        selector_summary_active_set_hash: summary.map(|value| value.active_model_set_hash.clone()),
        selector_summary_pack_digest: summary.map(|value| value.pack_digest.clone()),
        selector_summary_pack_version: summary.map(|value| value.pack_version.clone()),
        selector_summary_record_id: summary.map(|value| value.record_id.clone()),
        selector_summary_origin: summary.map(|value| semantic_model_origin_label(value.origin)),
        selector_summary_model_proof: summary.map(|value| semantic_model_proof_label(value.proof)),
        selector_summary_completeness: summary.map(|value| value.completeness.label()),
        selector_summary_producer: summary.map(|value| value.producer.clone()),
        selector_summary_producer_version: summary.map(|value| value.producer_version.clone()),
        signature_id: value.site.signature_id.clone(),
        model_callable_id: value.site.model_callable_id.clone(),
        formal_layout_id: value.site.formal_layout_id.clone(),
        model_id: value.site.model_id.clone(),
        receiver_type_id: value.site.receiver_type_id.clone(),
        pack_id: value.site.pack_id.clone(),
        model_active_set_hash: provenance.map(|value| value.active_model_set_hash.clone()),
        model_pack_digest: provenance.map(|value| value.pack_digest.clone()),
        model_pack_version: provenance.map(|value| value.pack_version.clone()),
        model_record_id: provenance.map(|value| value.record_id.clone()),
        model_activation_status: provenance.map(|value| value.activation.status.clone()),
        model_activation_reason: provenance.map(|value| value.activation.reason.clone()),
        model_activation_source_kind: provenance.map(|value| value.activation.source_kind.clone()),
        model_activation_source_id: provenance.map(|value| value.activation.source_id.clone()),
        model_origin: provenance.map(|value| semantic_model_origin_label(value.origin)),
        model_proof: provenance.map(|value| semantic_model_proof_label(value.proof)),
        model_completeness: provenance.map(|value| value.completeness.label()),
        model_ambiguous: provenance.map(|value| value.ambiguous),
        model_producer: provenance.map(|value| value.producer.clone()),
        model_producer_version: provenance.map(|value| value.producer_version.clone()),
        actual_index: row.actual_index,
        actual_name: row.actual_name.clone(),
        formal_index: row.formal_index,
        formal_name: row.formal_name.clone(),
        binding_kind: row.binding_kind.map(|kind| kind.label()),
        conversion: row.conversion.clone(),
        conversion_status: if !conversion_applicable {
            "not_applicable"
        } else if conversion_reason.is_some() {
            "unknown"
        } else {
            "proven"
        },
        conversion_reason,
        mapping: row.mapping.label(),
        reason: row.reason.map(|reason| reason.label()),
        coverage: report.coverage.label(),
        actual_count: report.actual_count,
        bound_count: report.bound_count,
        terminal: row.terminal,
    })
}

pub(super) fn render_call_effect(
    analyzer: &dyn IAnalyzer,
    value: &effects::CallEffectValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCallEffect {
    let report = &value.report;
    let row = value.row();
    let callee = value
        .callee_declaration()
        .cloned()
        .map(|declaration| render_declaration(analyzer, &declaration, detail, cache));
    CodeQueryCallEffect {
        id: row.id.clone(),
        site_id: row.site_id.clone(),
        site_ast_id: row.site_ast_id.clone(),
        path: rel_path_string(&report.file),
        language: crate::analyzer::common::language_for_file(&report.file).config_label(),
        range: render_source_range(analyzer, &report.file, &row.range, cache),
        target_id: row.target_id.clone(),
        callee,
        callee_symbol: row.callee_symbol.clone(),
        effect_id: row.effect_id.clone(),
        classification: row.classification.label(),
        timing: row.timing.map(|timing| timing.label()),
        execution_timing: row.execution_timing.map(|timing| timing.label()),
        certainty: row.certainty.map(|certainty| certainty.label()),
        proof: row.proof.map(|proof| proof.label()),
        derivation: row.derivation.label(),
        reason: row.reason.map(|reason| reason.label()),
        coverage: report.coverage.label(),
        pack_id: row.pack_id.clone(),
        model_id: row.model_id.clone(),
        summary_id: row.summary_id.clone(),
        arm_count: report.arm_count,
        modeled_arm_count: report.modeled_arm_count,
        terminal: row.terminal,
        captures: value
            .seed
            .as_ref()
            .map(|seed| render_captures(&seed.fact_match, detail, cache))
            .unwrap_or_default(),
    }
}

pub(super) fn render_call_result_contract(
    analyzer: &dyn IAnalyzer,
    value: &effects::CallResultContractValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCallResultContract {
    CodeQueryCallResultContract {
        id: value.id.clone(),
        site_id: value.site_id.clone(),
        site_ast_id: value.site_ast_id.clone(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        target_id: value.target_id.clone(),
        callee: value
            .callee
            .as_ref()
            .map(|callee| render_declaration(analyzer, callee, detail, cache)),
        callee_symbol: value.callee_symbol.clone(),
        result_ordinal: value.result_ordinal,
        condition_result_ordinal: value.condition_result_ordinal,
        predicate: value.predicate.map(effects::result_predicate_label),
        result_success_predicate: value
            .result_success_predicate
            .map(effects::result_predicate_label),
        proof: value.proof.map(|proof| proof.label()),
        coverage: value.coverage.label(),
        reason: value.reason.map(|reason| reason.label()),
        pack_id: value.pack_id.clone(),
        model_id: value.model_id.clone(),
        summary_id: value.summary_id.clone(),
        arm_count: value.arm_count,
        modeled_arm_count: value.modeled_arm_count,
        terminal: value.terminal,
        result_use_count: value.result_use_count,
        unguarded_result_use_count: value.unguarded_result_use_count,
        use_validation: value.use_validation,
        use_validation_coverage: value
            .use_validation_coverage
            .map(|coverage| coverage.label()),
        success_guard_count: value.success_guard_edges.len(),
        fresh_allocation: value.fresh_allocation,
        member_contract_count: value.member_contracts.len(),
        member_contracts: value.member_contracts.clone(),
        success_guard_coverage: value.success_guard_coverage,
        success_guard_edges: value.success_guard_edges.clone(),
        possible_success_guard_edges: value.possible_success_guard_edges.clone(),
    }
}

pub(super) fn render_call_result_obligation(
    analyzer: &dyn IAnalyzer,
    value: &effects::CallResultObligationValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCallResultObligation {
    CodeQueryCallResultObligation {
        id: value.id.clone(),
        site_id: value.site_id.clone(),
        site_ast_id: value.site_ast_id.clone(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        result_ordinal: value.result_ordinal,
        obligation_kind: value.obligation_kind,
        failure_predicate: value.failure_predicate,
        provenance: value.provenance,
        obligation_basis: value.obligation_basis,
        result_use: value.result_use,
        result_use_detail: value.result_use_detail,
        coverage: value.coverage.label(),
        reason: value.reason,
        pack_id: value.pack_id.clone(),
        model_id: value.model_id.clone(),
        summary_id: value.summary_id.clone(),
        arm_count: value.arm_count,
        modeled_arm_count: value.modeled_arm_count,
        terminal: value.terminal,
    }
}

pub(super) fn render_result_contract_use(
    analyzer: &dyn IAnalyzer,
    value: &effects::ResultContractUseValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultContractUse {
    CodeQueryResultContractUse {
        id: value.id.clone(),
        acquisition_id: value.acquisition_id.clone(),
        acquisition_site_id: value.acquisition_site_id.clone(),
        acquisition_site_ast_id: value.acquisition_site_ast_id.clone(),
        operation_point_id: value.operation_point_id.clone(),
        operation_site_id: value.operation_site_id.clone(),
        operation_site_ast_id: value.operation_site_ast_id.clone(),
        ast_id: value.ast_id.clone(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        result_ordinal: value.result_ordinal,
        condition_result_ordinal: value.condition_result_ordinal,
        acquisition_predicate: value
            .acquisition_predicate
            .map(effects::result_predicate_label),
        result_success_predicate: value
            .result_success_predicate
            .map(effects::result_predicate_label),
        required_predicate: value
            .required_predicate
            .map(effects::result_predicate_label),
        use_kind: value.use_kind.label(),
        timing: value.timing.label(),
        applicability: value.applicability.label(),
        guard: value.guard.label(),
        coverage: value.coverage.label(),
        member: value.member.clone(),
        parameter_count: value.parameter_count,
        parameter_ordinal: value.parameter_ordinal,
        pack_id: value.pack_id.clone(),
        model_id: value.model_id.clone(),
        summary_id: value.summary_id.clone(),
    }
}

pub(super) fn render_nilness_operation(
    analyzer: &dyn IAnalyzer,
    value: &effects::NilnessOperationValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryNilnessOperation {
    CodeQueryNilnessOperation {
        id: value.id.clone(),
        procedure_id: value.procedure_id.clone(),
        operation_point_id: value.operation_point_id.clone(),
        subject_value_id: value.subject_value_id,
        ast_id: value.ast_id.clone(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        use_kind: value.use_kind.label(),
        fact: value.fact.label(),
        origin: value.origin,
        proof: value.proof,
        certainty: value.certainty,
        coverage: value.coverage.label(),
        reason: value.reason,
    }
}

pub(super) fn render_switch_coverage(
    analyzer: &dyn IAnalyzer,
    value: &effects::SwitchCoverageValue,
    cache: &mut PipelineRenderCache,
) -> CodeQuerySwitchCoverage {
    CodeQuerySwitchCoverage {
        id: value.id.clone(),
        procedure_id: value.procedure_id.clone(),
        switch_fact_id: value.switch_fact_id,
        ast_id: value.ast_id.clone(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        kind: value.kind,
        selector_value_id: value.selector_value_id,
        selector_domain: value.selector_domain,
        case_count: value.case_count,
        has_true_case: value.has_true_case,
        has_false_case: value.has_false_case,
        default_present: value.default_present,
        verdict: value.verdict,
        proof: value.proof,
        reason: value.reason,
    }
}

pub(super) fn render_assignment_relation(
    analyzer: &dyn IAnalyzer,
    value: &effects::AssignmentRelationValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryAssignmentRelation {
    CodeQueryAssignmentRelation {
        id: value.id.clone(),
        procedure_id: value.procedure_id.clone(),
        assignment_point_id: value.assignment_point_id.clone(),
        target_value_id: value.target_value_id,
        rhs_value_id: value.rhs_value_id,
        ast_id: value.ast_id.clone(),
        name: value.name.clone(),
        name_reason: value.name_reason,
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        relation_kind: value.relation_kind,
        storage_kind: value.storage_kind,
        verdict: value.verdict,
        proof: value.proof,
        coverage: value.coverage.label(),
        reason: value.reason,
        reason_codes: value.reason_codes.clone(),
        open_reasons: value.open_reasons.clone(),
        replacement_events: value
            .replacement_events
            .iter()
            .map(|event| {
                flow_state::state_event_ref(
                    &value.procedure_id,
                    event,
                    render_source_range(analyzer, &event.site.file, &event.site.range, cache),
                )
            })
            .collect(),
        read_event: value.read_event.as_ref().map(|event| {
            flow_state::state_event_ref(
                &value.procedure_id,
                event,
                render_source_range(analyzer, &event.site.file, &event.site.range, cache),
            )
        }),
    }
}

pub(super) fn render_class_set_row(
    analyzer: &dyn IAnalyzer,
    value: &type_flow::ClassSetRowValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryClassSetRow {
    CodeQueryClassSetRow {
        id: value.id.clone(),
        file: rel_path_string(&value.file),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        member: value.member.clone(),
        class: value.class.clone(),
        origin: value.origin.clone(),
        status: value.status,
        guard_only: value.class.as_ref().map(|_| value.guard_only),
    }
}

pub(super) fn render_absent_member_finding(
    analyzer: &dyn IAnalyzer,
    value: &type_flow::AbsentMemberFindingValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryAbsentMemberFinding {
    let root = value.representative();
    let mut additional_sites = value
        .roots
        .iter()
        .filter(|candidate| candidate.origin_span == root.origin_span)
        .flat_map(|candidate| candidate.also_fails_at.iter().cloned())
        .collect::<Vec<_>>();
    additional_sites.sort_unstable();
    additional_sites.dedup();
    let mut also_fails_at = Vec::with_capacity(additional_sites.len());
    let mut also_fails_at_locations = Vec::with_capacity(additional_sites.len());
    for (site_file, site_span) in additional_sites {
        let path = rel_path_string(&site_file);
        let range = render_source_range(
            analyzer,
            &site_file,
            &super::type_flow::source_range(site_span),
            cache,
        );
        also_fails_at.push(format!(
            "{path}:{}:{}-{}:{}",
            range.start_line, range.start_column, range.end_line, range.end_column
        ));
        also_fails_at_locations.push(CodeQuerySourceSpan {
            path,
            range,
            start_byte: site_span.start_byte() as usize,
            end_byte: site_span.end_byte() as usize,
        });
    }
    let origin_file = rel_path_string(&root.origin_file);
    let origin_range = render_source_range(analyzer, &root.origin_file, &root.origin_range, cache);
    let (remainders, condition) = match &value.proof {
        AbsentMemberProof::Proven => (Vec::new(), None),
        AbsentMemberProof::Conditional {
            remainders,
            unbounded_dynamic_writes,
        } => {
            let origin = format!("{origin_file}:{}", origin_range.start_line);
            let admission = if root.origin_is_guard {
                format!("which the guard at {origin} admits")
            } else {
                format!("as the value at {origin} supplies")
            };
            let class = &value.class;
            let member = &value.member;
            let mut condition = if root.origin_kind
                == crate::analyzer::semantic::SourceSiteKind::DeclaredParameter
            {
                match absent_member_receiver_text(analyzer, value, cache) {
                    Some(receiver) => format!(
                        "if `{receiver}` has type `{}` (as annotated; no workspace subclass of `{}` exists), then `{receiver}.{member}` fails",
                        value.class_name, value.class_name
                    ),
                    None => format!(
                        "if the receiver has type `{}` (as annotated; no workspace subclass of `{}` exists), then the access to `{member}` fails",
                        value.class_name, value.class_name
                    ),
                }
            } else {
                match absent_member_receiver_text(analyzer, value, cache) {
                    Some(receiver) => format!(
                        "if `{receiver}` is a `{class}`, {admission}, then `{receiver}.{member}` fails"
                    ),
                    None => format!(
                        "if the receiver is a `{class}`, {admission}, then the access to `{member}` fails"
                    ),
                }
            };
            let mut rendered_remainders = remainders
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            if !unbounded_dynamic_writes.is_empty() {
                let sites = unbounded_dynamic_writes
                    .iter()
                    .map(|write| write.location())
                    .collect::<Vec<_>>();
                rendered_remainders.push(format!("unbounded_dynamic_write:{}", sites.join(", ")));
                condition.push_str(&format!(
                    " unless one of the dynamic writes at {} installs `{member}`",
                    sites.join(", ")
                ));
            }
            (rendered_remainders, Some(condition))
        }
    };
    CodeQueryAbsentMemberFinding {
        id: value.id.clone(),
        file: rel_path_string(&value.file),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        member: value.member.clone(),
        class: value.class.clone(),
        origin_file,
        origin_range,
        caller: root.caller.clone(),
        witness_steps: root
            .witness
            .as_ref()
            .map_or(0, |witness| witness.steps().len()),
        proof: value.proof.label(),
        remainders,
        condition,
        also_fails_at,
        also_fails_at_locations,
    }
}

/// The receiver expression's source text, for a one-line finding message. A
/// receiver that spans lines or is long is not quoted.
fn absent_member_receiver_text(
    analyzer: &dyn IAnalyzer,
    value: &type_flow::AbsentMemberFindingValue,
    cache: &mut PipelineRenderCache,
) -> Option<String> {
    const MAX_RECEIVER_TEXT_BYTES: usize = 80;
    let coordinates = cache.coordinates_for(analyzer, &value.file, || {
        analyzer.indexed_source(&value.file)
    })?;
    let text = coordinates
        .source
        .get(value.range.start_byte..value.range.end_byte)?;
    (!text.is_empty() && !text.contains('\n') && text.len() <= MAX_RECEIVER_TEXT_BYTES)
        .then(|| text.to_owned())
}

pub(super) fn render_detached_task_transfer(
    analyzer: &dyn IAnalyzer,
    value: &effects::DetachedTaskTransferValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryDetachedTaskTransfer {
    CodeQueryDetachedTaskTransfer {
        id: value.id.clone(),
        procedure_id: value.procedure_id.clone(),
        call_id: value.call_id.clone(),
        call_point_id: value.call_point_id.clone(),
        ast_id: value.ast_id.clone(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        role: value.role,
        ordinal: value.ordinal,
        value_id: value.value_id.clone(),
        object_id: value.object_id.clone(),
        object_cardinality: value.object_cardinality,
        timing: value.timing,
        proof: value.proof,
        coverage: value.coverage,
        reason: value.reason,
    }
}

pub(super) fn render_result_contract_failure_use(
    analyzer: &dyn IAnalyzer,
    value: &effects::ResultContractFailureUseValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryResultContractFailureUse {
    CodeQueryResultContractFailureUse {
        id: value.id.clone(),
        acquisition_id: value.acquisition_id.clone(),
        acquisition_site_id: value.acquisition_site_id.clone(),
        acquisition_site_ast_id: value.acquisition_site_ast_id.clone(),
        procedure_id: value.procedure_id.clone(),
        condition_result_ordinal: value.condition_result_ordinal,
        condition_value_id: value.condition_value_id,
        failure_edge_id: value.failure_edge_id.clone(),
        consumer_point_id: value.consumer_point_id.clone(),
        consumer_call_id: value.consumer_call_id.clone(),
        consumer_site_id: value.consumer_site_id.clone(),
        consumer_site_ast_id: value.consumer_site_ast_id.clone(),
        ast_id: value.ast_id.clone(),
        path: rel_path_string(&value.file),
        language: crate::analyzer::common::language_for_file(&value.file).config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        operand_value_id: value.operand_value_id,
        binding_value_id: value.binding_value_id,
        establishment_point_id: value.establishment_point_id.clone(),
        establishment_value_id: value.establishment_value_id,
        failure_provenance: value.provenance.label(),
        consumer: value.consumer.label(),
        argument_ordinal: value.argument_ordinal,
        proof: value.proof.label(),
        coverage: value.coverage.label(),
        pack_id: value.pack_id.clone(),
        model_id: value.model_id.clone(),
        summary_id: value.summary_id.clone(),
    }
}

pub(super) fn render_procedure_effect(
    analyzer: &dyn IAnalyzer,
    value: &effects::ProcedureEffectValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryProcedureEffect {
    let declaration = &value.subject.declaration;
    let row = value.row();
    CodeQueryProcedureEffect {
        id: row.id.clone(),
        procedure_id: row.procedure_declaration_id.clone(),
        site_id: value.subject.site_id.clone(),
        procedure_name: row.procedure_name.clone(),
        path: rel_path_string(declaration.unit.source()),
        language: crate::analyzer::common::language_for_file(declaration.unit.source())
            .config_label(),
        range: render_source_range(
            analyzer,
            declaration.unit.source(),
            &value.subject.range,
            cache,
        ),
        effect_id: row.effect_id.clone(),
        classification: row
            .classification
            .map(|classification| classification.label()),
        certainty: row.certainty.map(|certainty| certainty.label()),
        timing: row.timing.map(|timing| timing.label()),
        execution_timing: row.execution_timing.map(|timing| timing.label()),
        depth: row.depth,
        derivation: row.derivation.label(),
        reason: row.reason.map(|reason| reason.label()),
        coverage: row.coverage.label(),
        witness_available: !row.witness.is_empty(),
        witness_steps: row.witness.len(),
        witness_site_id: row.witness_site_id().map(str::to_owned),
        witness_effect_site_id: row.witness_effect_site_id().map(str::to_owned),
        witness_chain: row.witness_chain(),
        witness_truncated: row.witness_truncated,
        pack_id: row.pack_id.clone(),
        model_id: row.model_id.clone(),
        summary_id: row.summary_id.clone(),
        terminal: row.terminal,
    }
}

pub(super) fn render_callable_signature(
    analyzer: &dyn IAnalyzer,
    value: &CallableSignatureValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCallableSignature {
    let signature = &value.report.signature;
    let file = value.file();
    CodeQueryCallableSignature {
        id: signature.id.clone(),
        site_id: value.declaration.site_id(),
        path: rel_path_string(file),
        language: crate::analyzer::common::language_for_file(file).config_label(),
        range: render_source_range(analyzer, file, &value.declaration.range, cache),
        declaration: render_declaration(analyzer, &value.declaration, detail, cache),
        ordinal: signature.ordinal,
        coverage: signature.coverage.label(),
        role: signature.role.label(),
        first_parameter: value
            .report
            .parameters
            .first()
            .map(|parameter| parameter.label.clone()),
        label: signature.label.clone(),
        required_arity: signature.arity.map(CallableArity::required),
        total_arity: signature.arity.map(CallableArity::total),
        repeated: signature.arity.is_some_and(CallableArity::is_repeated),
        generic_arity: signature.generic_arity,
        receiver_contract: signature.receiver_contract.map(|contract| contract.label()),
        python_method_kind: value.python_receiver.kind,
        python_owner_is_metaclass: value.python_receiver.owner_is_metaclass,
        python_owner_is_zope_interface: value.python_receiver.owner_is_zope_interface,
        python_used_in_class_body: value.python_receiver.used_in_class_body,
        python_no_args_with_decorator: value.python_receiver.no_args_with_decorator,
        return_type: signature.return_type.clone(),
        declaration_only: signature.declaration_only,
        parameter_count: signature.parameter_count,
        special_method_status: value.python_special_method.map(|contract| contract.status),
        special_method_expected_minimum: value
            .python_special_method
            .and_then(|contract| contract.expected_minimum),
        special_method_expected_maximum: value
            .python_special_method
            .and_then(|contract| contract.expected_maximum),
        special_method_reason: value
            .python_special_method
            .and_then(|contract| contract.reason),
    }
}

pub(super) fn render_literal_occurrence(
    value: &LiteralOccurrenceValue,
) -> CodeQueryLiteralOccurrence {
    value.row.clone()
}
pub(super) fn render_callable_metrics(
    analyzer: &dyn IAnalyzer,
    value: &CallableMetricsValue,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryCallableMetrics {
    let file = value.file();
    let metrics = value.metrics;
    CodeQueryCallableMetrics {
        id: value.declaration.site_id(),
        callable_id: Some(value.declaration.declaration_id()),
        site_id: value.declaration.site_id(),
        path: rel_path_string(file),
        language: crate::analyzer::common::language_for_file(file).config_label(),
        range: render_source_range(analyzer, file, &value.declaration.range, cache),
        declaration: render_declaration(analyzer, &value.declaration, detail, cache),
        coverage: value.coverage(),
        max_nesting: metrics.and_then(|metrics| metrics.max_nesting.map(|metric| metric as usize)),
        cognitive_complexity: metrics
            .and_then(|metrics| metrics.cognitive_complexity.map(|metric| metric as usize)),
        owned_body_span_lines: metrics
            .and_then(|metrics| metrics.owned_body_span_lines.map(|metric| metric as usize)),
    }
}

pub(super) fn render_signature_parameter(
    analyzer: &dyn IAnalyzer,
    value: &SignatureParameterValue,
    cache: &mut PipelineRenderCache,
) -> CodeQuerySignatureParameter {
    let parameter = value.row();
    let file = value.file();
    CodeQuerySignatureParameter {
        id: parameter.id.clone(),
        signature_id: parameter.signature_id.clone(),
        path: rel_path_string(file),
        range: render_source_range(analyzer, file, &value.signature.declaration.range, cache),
        parameter_index: parameter.parameter_index,
        label: parameter.label.clone(),
        declared_type: parameter.declared_type.clone(),
        optional: parameter.optional,
        repeated: parameter.repeated,
        label_start_byte: parameter.label_start_byte,
        label_end_byte: parameter.label_end_byte,
    }
}

pub(super) fn render_decorated_parameter(
    value: &decorator_binding::DecoratedParameterValue,
) -> CodeQueryDecoratedParameter {
    value.row.clone()
}

pub(super) fn render_receiver_evidence(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverEvidenceValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryReceiverEvidence {
    let fallback = value.receiver.report.site.range;
    let declaration_unit = match &value.value {
        ReceiverValue::AllocationSite { ty, .. } => Some(ty),
        ReceiverValue::InstanceType(unit)
        | ReceiverValue::ClassOrStaticObject(unit)
        | ReceiverValue::ModuleOrExportObject(unit)
        | ReceiverValue::CurrentReceiver(unit) => Some(unit),
        ReceiverValue::FactoryReturn { .. } => None,
    };
    let declaration =
        declaration_unit.map(|unit| declaration_value_for_unit(analyzer, unit, fallback));
    let semantic_model = declaration.as_ref().and_then(|declaration| {
        exact_semantic_model_declaration(
            analyzer,
            declaration,
            &rel_path_string(declaration.unit.source()),
            &declaration.unit.fq_name(),
        )
    });
    let rendered_declaration = declaration.as_ref().map(|declaration| {
        render_declaration(analyzer, declaration, CodeQueryResultDetail::Full, cache)
    });
    let rendered_declaration_id = rendered_declaration
        .as_ref()
        .and_then(|declaration| declaration.id.clone());
    let model_id = semantic_model.as_ref().map(|(id, _)| id.clone());
    let pack_id = semantic_model
        .as_ref()
        .map(|(_, provenance)| provenance.pack_id.clone());
    let factory_id = value
        .factory
        .as_ref()
        .map(|factory| factory.declaration_id().to_string());
    let proof = match &value.receiver.report.analysis {
        ReceiverQueryAnalysis::Values(ReceiverAnalysisOutcome::Precise(_)) => "precise",
        _ => "ambiguous",
    };
    let completeness = render_receiver_outcome(analyzer, &value.receiver, cache).coverage;
    CodeQueryReceiverEvidence {
        id: value.id.clone(),
        site_id: value.receiver.site_id.clone(),
        site_ast_id: value.receiver.site_ast_id.clone(),
        path: rel_path_string(&value.receiver.report.site.file),
        range: render_source_range(
            analyzer,
            &value.receiver.report.site.file,
            &value.receiver.report.site.range,
            cache,
        ),
        parent_evidence_id: value.parent_evidence_id.clone(),
        ordinal: value.ordinal,
        chain_hop: value.chain_hop,
        evidence_kind: receiver_evidence_kind(&value.value),
        declaration_id: rendered_declaration_id,
        declaration_fq_name: declaration.as_ref().map(|value| value.unit.fq_name()),
        declaration_kind: declaration.as_ref().map(DeclarationValue::kind_label),
        model_id,
        pack_id,
        factory_id,
        proof,
        completeness,
    }
}

pub(super) fn render_points_to_candidate(
    analyzer: &dyn IAnalyzer,
    value: &PointsToCandidateValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryPointsToCandidate {
    CodeQueryPointsToCandidate {
        id: value.id.clone(),
        site_id: value.site_id.clone(),
        program_point_id: value.program_point_id.clone(),
        path: rel_path_string(&value.file),
        language: value.language.config_label(),
        range: render_source_range(analyzer, &value.file, &value.range, cache),
        candidate_index: value.candidate_index,
        object_id: value.object_id.clone(),
        object_cardinality: value.object_cardinality,
        proof: value.proof,
        completeness: value.completeness,
        coverage: value.coverage,
    }
}

pub(super) fn render_receiver_value(
    analyzer: &dyn IAnalyzer,
    value: &ReceiverValue,
    fallback: Range,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryReceiverValue {
    let declaration = |unit: &CodeUnit, cache: &mut PipelineRenderCache| {
        let value = declaration_value_for_unit(analyzer, unit, fallback);
        render_declaration(analyzer, &value, detail, cache)
    };
    match value {
        ReceiverValue::AllocationSite { ty, file, range } => {
            CodeQueryReceiverValue::AllocationSite {
                type_declaration: declaration(ty, cache),
                allocation_site: CodeQuerySourceSite {
                    path: rel_path_string(file),
                    range: render_source_range(analyzer, file, range, cache),
                },
            }
        }
        ReceiverValue::InstanceType(unit) => CodeQueryReceiverValue::InstanceType {
            declaration: declaration(unit, cache),
        },
        ReceiverValue::ClassOrStaticObject(unit) => CodeQueryReceiverValue::ClassOrStaticObject {
            declaration: declaration(unit, cache),
        },
        ReceiverValue::ModuleOrExportObject(unit) => CodeQueryReceiverValue::ModuleOrExportObject {
            declaration: declaration(unit, cache),
        },
        ReceiverValue::CurrentReceiver(unit) => CodeQueryReceiverValue::CurrentReceiver {
            declaration: declaration(unit, cache),
        },
        ReceiverValue::FactoryReturn { factory, value } => CodeQueryReceiverValue::FactoryReturn {
            factory: declaration(factory, cache),
            returned_value: Box::new(render_receiver_value(
                analyzer, value, fallback, detail, cache,
            )),
        },
    }
}

pub(super) fn receiver_query_outcome_label(analysis: &ReceiverQueryAnalysis) -> &'static str {
    match analysis {
        ReceiverQueryAnalysis::Values(outcome) => receiver_outcome_metadata(outcome).0,
        ReceiverQueryAnalysis::MemberTargets(outcome) => receiver_outcome_metadata(outcome).0,
    }
}

/// The value domain the `receiver_analysis.outcome` and
/// `receiver_outcome.outcome` row fields publish. Declared here because these
/// labels are minted by [`receiver_outcome_metadata`] rather than by a typed
/// vocabulary (issue #2515).
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::RECEIVER_OUTCOME_LABELS;

pub(super) fn receiver_outcome_metadata<T>(
    outcome: &ReceiverAnalysisOutcome<T>,
) -> (&'static str, Option<&'static str>, Option<&'static str>) {
    match outcome {
        ReceiverAnalysisOutcome::Precise(_) => ("precise", None, None),
        ReceiverAnalysisOutcome::Ambiguous(_) => ("ambiguous", None, None),
        ReceiverAnalysisOutcome::Incomplete { .. } => ("incomplete", None, None),
        ReceiverAnalysisOutcome::Unknown => ("unknown", None, None),
        ReceiverAnalysisOutcome::Unsupported { reason } => ("unsupported", Some(*reason), None),
        ReceiverAnalysisOutcome::Stopped { reason, .. } => ("stopped", Some(*reason), None),
        ReceiverAnalysisOutcome::ExceededBudget { limit } => {
            ("exceeded_budget", None, Some(*limit))
        }
    }
}

/// The value domain the `expression_site.input_kind` row field publishes,
/// minted by [`expression_input_parts`] (issue #2515).
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::EXPRESSION_INPUT_KIND_LABELS;

pub(super) fn expression_input_parts(
    input: &ExpressionInput,
) -> (&'static str, Option<usize>, Option<String>) {
    match input {
        ExpressionInput::Receiver => ("receiver", None, None),
        ExpressionInput::Parameter { index, name, .. } => ("parameter", Some(*index), name.clone()),
    }
}

pub(super) fn declaration_value_for_unit(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    fallback: Range,
) -> DeclarationValue {
    DeclarationValue::new(
        unit.clone(),
        analyzer
            .ranges_of(unit)
            .into_iter()
            .min_by_key(primary_range_key)
            .unwrap_or(fallback),
    )
}

/// The value domain the `call_site.call_kind` row field publishes. This is the
/// usage-seam call syntax vocabulary, which is deliberately not the
/// `call_shape.call_kind` one (issue #2515).
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::CALL_SYNTAX_KIND_LABELS;

pub(super) fn call_syntax_kind_label(kind: CallSyntaxKind) -> &'static str {
    match kind {
        CallSyntaxKind::Function => "function",
        CallSyntaxKind::Method => "method",
        CallSyntaxKind::Constructor => "constructor",
        CallSyntaxKind::Super => "super",
    }
}

pub(super) fn render_reference_range(
    analyzer: &dyn IAnalyzer,
    site: &ReferenceSiteValue,
    cache: &mut PipelineRenderCache,
) -> CodeQueryRange {
    render_source_range(analyzer, &site.file, &site.range, cache)
}

struct RenderedSourceLocation {
    path: String,
    range: CodeQueryRange,
}

fn render_source_location(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    range: &Range,
    cache: &mut PipelineRenderCache,
) -> RenderedSourceLocation {
    RenderedSourceLocation {
        path: rel_path_string(file),
        range: render_source_range(analyzer, file, range, cache),
    }
}

pub(super) fn render_source_range(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    range: &Range,
    cache: &mut PipelineRenderCache,
) -> CodeQueryRange {
    cache
        .coordinates_for(analyzer, file, || analyzer.indexed_source(file))
        .map(|coordinates| {
            range_for_offsets(
                &coordinates.source,
                &coordinates.line_starts,
                range.start_byte,
                range.end_byte,
            )
        })
        .unwrap_or(CodeQueryRange {
            start_line: range.start_line,
            start_column: 1,
            end_line: range.end_line,
            end_column: 1,
        })
}

pub(super) fn range_for_offsets(
    source: &str,
    line_starts: &[usize],
    start_byte: usize,
    end_byte: usize,
) -> CodeQueryRange {
    let (start_line, start_column) = line_column_for_offset(source, line_starts, start_byte);
    let (end_line, end_column) = line_column_for_offset(source, line_starts, end_byte);
    CodeQueryRange {
        start_line,
        start_column,
        end_line,
        end_column,
    }
}

#[allow(dead_code)] // Single-feature counterpart to batched admission.
pub(super) fn provider_supports_feature(
    provider: &dyn super::StructuralFactProvider,
    feature: QueryFeature,
) -> bool {
    let emitted = || provider.structural_emitted_kinds();
    let legacy_role = |role| provider.structural_supports_role(role);
    let evaluator = crate::structural::capabilities::KindRoleFeatureEvaluator::new(
        provider.structural_language(),
        provider.structural_kind_role_capabilities(),
        provider.structural_supported_kind_roles(),
        provider.structural_supported_kind_operator_values(),
        &emitted,
        &legacy_role,
    );
    provider_supports_feature_with(provider, feature, &evaluator)
}
pub(super) fn provider_unsupported_features(
    provider: &dyn super::StructuralFactProvider,
    features: &crate::structural::capabilities::QueryFeatures,
) -> crate::structural::capabilities::UnsupportedQueryFeatures {
    provider_unsupported_features_with_kwarg(provider, features, None)
}
pub(super) fn provider_unsupported_features_with_kwarg(
    provider: &dyn super::StructuralFactProvider,
    features: &crate::structural::capabilities::QueryFeatures,
    kwarg: Option<bool>,
) -> crate::structural::capabilities::UnsupportedQueryFeatures {
    let emitted = || provider.structural_emitted_kinds();
    let legacy_role = |role| {
        if role == Role::Kwarg {
            kwarg.unwrap_or_else(|| provider.structural_supports_role(role))
        } else {
            provider.structural_supports_role(role)
        }
    };
    let evaluator = crate::structural::capabilities::KindRoleFeatureEvaluator::new(
        provider.structural_language(),
        provider.structural_kind_role_capabilities(),
        provider.structural_supported_kind_roles(),
        provider.structural_supported_kind_operator_values(),
        &emitted,
        &legacy_role,
    );
    features.unsupported_by(|feature| provider_supports_feature_with(provider, feature, &evaluator))
}
fn provider_supports_feature_with(
    provider: &dyn super::StructuralFactProvider,
    feature: QueryFeature,
    evaluator: &crate::structural::capabilities::KindRoleFeatureEvaluator<'_>,
) -> bool {
    match feature {
        QueryFeature::Kind(kind) => provider.structural_supports_kind(kind),
        QueryFeature::DeclarationModifiers(requirement) => provider
            .structural_emitted_kinds()
            .into_iter()
            .filter(|kind| match requirement {
                super::super::capabilities::KindRequirement::Any => true,
                super::super::capabilities::KindRequirement::Named(named) => kind.satisfies(named),
            })
            .all(|kind| provider.structural_supports_declaration_modifiers(kind)),
        QueryFeature::DeclarationTypeKind(requirement) => provider
            .structural_emitted_kinds()
            .into_iter()
            .filter(|kind| match requirement {
                super::super::capabilities::KindRequirement::Any => true,
                super::super::capabilities::KindRequirement::Named(named) => kind.satisfies(named),
            })
            .all(|kind| provider.structural_supports_declaration_type_kind(kind)),
        feature @ (QueryFeature::Role(_)
        | QueryFeature::SelectionCallRole(_)
        | QueryFeature::KindRole(..)
        | QueryFeature::KindRoleIfEmitted(..)
        | QueryFeature::KindRoleBroadOwner(..)
        | QueryFeature::KindRoleExpanded(..)
        | QueryFeature::KindOperatorValue(..)
        | QueryFeature::KindOperatorValueIfEmitted(..)
        | QueryFeature::KindOperatorValueBroadOwner(..)
        | QueryFeature::KindOperatorValueExpanded(..)) => evaluator.supports(&feature),
        QueryFeature::BooleanLiteralValue => provider.structural_supports_boolean_literal_value(),
        QueryFeature::AsyncCallableValue => provider.structural_supports_async_callable_value(),
        QueryFeature::UnsafeContext => provider.structural_supports_unsafe_context(),
        QueryFeature::StringLiteralValue => provider.structural_supports_string_literal_value(),
        QueryFeature::AssignmentShape => provider.structural_supports_assignment_shape(),
        QueryFeature::IntegerLiteralValue => provider.structural_supports_integer_literal_value(),
        QueryFeature::DuplicateDictionaryKey => {
            provider.structural_supports_duplicate_dictionary_keys()
        }
        QueryFeature::OccurrenceRole(role) => provider.structural_supports_occurrence_role(role),
        QueryFeature::EnvironmentAxis(axis) => provider.structural_supports_environment_axis(axis),
        QueryFeature::MaterializationAxis(axis) => {
            provider.structural_supports_materialization_axis(axis)
        }
        QueryFeature::EdgeAxis(axis) => provider.structural_supports_edge_axis(axis),
        QueryFeature::IdentityAxis(axis) => provider.structural_supports_identity_axis(axis),
        QueryFeature::RouteRelation(relation) => {
            provider.structural_supports_route_relation(relation)
        }
    }
}

#[cfg(test)]
mod operator_capability_equivalence {
    use super::*;
    use crate::structural::capabilities::{QueryFeatures, spec_supports_feature};
    use brokk_bifrost_core::analyzer::structural::{
        edges::EdgeAxis,
        materialization::MaterializationAxis,
        occurrences::OccurrenceRole,
        resolution::EnvironmentAxis,
        routes::{IdentityAxis, RouteHopKind},
        spec::StructuralSpec,
    };

    struct SpecProvider(&'static dyn StructuralSpec, Language);
    impl super::super::StructuralFactProvider for SpecProvider {
        fn structural_language(&self) -> Language {
            self.1
        }
        fn structural_files(&self) -> Vec<ProjectFile> {
            unimplemented!()
        }
        fn structural_source(&self, _: &ProjectFile) -> Option<String> {
            unimplemented!()
        }
        fn structural_facts(&self, _: &ProjectFile) -> Option<Arc<FileFacts>> {
            unimplemented!()
        }
        fn structural_extraction_count(&self) -> u64 {
            unimplemented!()
        }
        fn structural_hydration_count(&self) -> u64 {
            unimplemented!()
        }
        fn structural_supports_kind(&self, kind: NormalizedKind) -> bool {
            self.0.supports_kind(kind)
        }
        fn structural_emitted_kinds(&self) -> Vec<NormalizedKind> {
            self.0.emitted_kinds()
        }
        fn structural_kind_role_capabilities(
            &self,
        ) -> Option<&'static brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable>
        {
            self.0.kind_role_capabilities()
        }
        fn structural_supports_role(&self, role: Role) -> bool {
            self.0
                .supports_role_from_capabilities(role)
                .unwrap_or_else(|| {
                    self.0.supports_role(role)
                        && (!role.support_requires_certified_kinds()
                            || !self.0.certified_role_kinds(role).is_empty())
                })
        }
        fn structural_supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
            self.0.supported_kind_roles()
        }
        fn structural_supported_kind_operator_values(
            &self,
        ) -> &'static [(NormalizedKind, &'static str)] {
            self.0.supported_kind_operator_values()
        }
        fn structural_supports_occurrence_role(&self, _: OccurrenceRole) -> bool {
            unimplemented!()
        }
        fn structural_supports_environment_axis(&self, _: EnvironmentAxis) -> bool {
            unimplemented!()
        }
        fn structural_supports_materialization_axis(&self, _: MaterializationAxis) -> bool {
            unimplemented!()
        }
        fn structural_supports_edge_axis(&self, _: EdgeAxis) -> bool {
            unimplemented!()
        }
        fn structural_supports_identity_axis(&self, _: IdentityAxis) -> bool {
            unimplemented!()
        }
        fn structural_supports_route_relation(&self, _: RouteHopKind) -> bool {
            unimplemented!()
        }
    }

    struct UniversalSpec(bool, Language);
    impl StructuralSpec for UniversalSpec {
        fn language(&self) -> Language {
            self.1
        }
        fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
            &[
                ("call", NormalizedKind::Call),
                ("field_access", NormalizedKind::FieldAccess),
                ("comparison_chain", NormalizedKind::ComparisonChain),
            ]
        }
        fn kind_role_capabilities(
            &self,
        ) -> Option<&'static brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable>
        {
            use brokk_bifrost_core::analyzer::structural::{
                kinds::KindRoleSupport, spec::KindRoleCapabilityTable,
            };
            if self.1 == Language::Scala {
                return if self.0 {
                    Some(
                        const {
                            &KindRoleCapabilityTable::new(&[
                                (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
                                (
                                    NormalizedKind::FieldAccess,
                                    Role::Field,
                                    KindRoleSupport::Total,
                                ),
                            ])
                        },
                    )
                } else {
                    Some(
                        const {
                            &KindRoleCapabilityTable::new(&[(
                                NormalizedKind::Call,
                                Role::Callee,
                                KindRoleSupport::Total,
                            )])
                        },
                    )
                };
            }
            if self.0 {
                Some(
                    const {
                        &KindRoleCapabilityTable::new(&[
                            (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
                            (
                                NormalizedKind::Comparison,
                                Role::Left,
                                KindRoleSupport::Total,
                            ),
                        ])
                    },
                )
            } else {
                Some(
                    const {
                        &KindRoleCapabilityTable::new(&[
                            (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
                            (
                                NormalizedKind::Assignment,
                                Role::Left,
                                KindRoleSupport::Total,
                            ),
                        ])
                    },
                )
            }
        }
        fn occurrence_role_support(
            &self,
        ) -> &brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRoleSupport {
            unimplemented!()
        }
        fn lexical_environment_support(
            &self,
        ) -> &brokk_bifrost_core::analyzer::structural::resolution::LexicalEnvironmentSupport
        {
            unimplemented!()
        }
        fn materialization_support(&self) -> &brokk_bifrost_core::analyzer::structural::materialization::DeclarationMaterializationSupport{
            unimplemented!()
        }
        fn reference_edge_support(
            &self,
        ) -> &brokk_bifrost_core::analyzer::structural::edges::ReferenceEdgeSupport {
            unimplemented!()
        }
        fn identity_route_support(
            &self,
        ) -> &brokk_bifrost_core::analyzer::structural::routes::IdentityRouteSupport {
            unimplemented!()
        }
        fn extract(
            &self,
            _: tree_sitter::Node<'_>,
            _: NormalizedKind,
            _: &mut brokk_bifrost_core::analyzer::structural::spec::RoleSink<'_>,
        ) {
        }
    }

    #[test]
    fn universal_static_and_runtime_capabilities_agree() {
        static SPEC: UniversalSpec = UniversalSpec(false, Language::Python);
        static SUPPORTED: UniversalSpec = UniversalSpec(true, Language::Python);
        let provider = SpecProvider(&SPEC, Language::Python);
        for query in [
            "(call :callee (name \"x\"))",
            "(call :receiver (name \"x\"))",
            "(comparison_chain :left (name \"x\"))",
            "(comparison :left (name \"x\"))",
        ] {
            let query = crate::query::CodeQuery::from_source(query).unwrap();
            let features = QueryFeatures::for_query(query.seed().unwrap());
            assert_eq!(
                features.unsupported_by(|f| spec_supports_feature(&SPEC, f)),
                features.unsupported_by(|f| provider_supports_feature(&provider, f))
            );
        }
        use crate::structural::capabilities::QueryFeature;
        assert!(provider_supports_feature(
            &provider,
            QueryFeature::KindRole(NormalizedKind::Call, Role::Callee)
        ));
        assert!(!provider_supports_feature(
            &provider,
            QueryFeature::KindRole(NormalizedKind::Call, Role::Receiver)
        ));
        assert!(!provider_supports_feature(
            &provider,
            QueryFeature::KindRoleExpanded(NormalizedKind::ComparisonChain, Role::Left)
        ));
        let supported = SpecProvider(&SUPPORTED, Language::Python);
        for (feature, expected) in [
            (
                QueryFeature::KindRoleExpanded(NormalizedKind::ComparisonChain, Role::Left),
                true,
            ),
            (
                QueryFeature::KindRole(NormalizedKind::ComparisonChain, Role::Left),
                false,
            ),
        ] {
            assert_eq!(
                provider_supports_feature(&supported, feature.clone()),
                expected
            );
            assert_eq!(spec_supports_feature(&SUPPORTED, feature), expected);
        }
        assert!(!provider_supports_feature(
            &provider,
            QueryFeature::KindRole(NormalizedKind::ComparisonChain, Role::Left)
        ));
    }

    #[test]
    fn projected_selection_static_runtime_parity() {
        static SCALA_MISSING: UniversalSpec = UniversalSpec(false, Language::Scala);
        static SCALA_SUPPORTED: UniversalSpec = UniversalSpec(true, Language::Scala);
        static RUST: UniversalSpec = UniversalSpec(false, Language::Rust);
        let feature = QueryFeature::SelectionCallRole(Role::Callee);
        for (spec, expected) in [
            (&SCALA_MISSING, false),
            (&SCALA_SUPPORTED, true),
            (&RUST, true),
        ] {
            let provider = SpecProvider(spec, spec.language());
            assert_eq!(spec_supports_feature(spec, feature.clone()), expected);
            assert_eq!(
                provider_supports_feature(&provider, feature.clone()),
                expected
            );
        }
    }

    #[test]
    fn static_and_runtime_agree_for_operator_pattern_shapes() {
        for language in [Language::Python, Language::Scala] {
            let spec = brokk_bifrost_analysis::analyzer::structural_spec_for(language).unwrap();
            let provider = SpecProvider(spec, language);
            for pattern in [
                "(assignment :operator \"=\")",
                "(assignment :operator \"+=\")",
                "(assignment :operator (name/regex \"^=$\"))",
                "(assignment :operator (not (name \"=\")))",
                "(assignment :operator (capture \"op\"))",
                "(assignment :operator (and (name \"=\") (capture \"op\")))",
                "(assignment :operator (and (and (name \"=\") (capture \"op\")) (text/regex \"=\")))",
                "(assignment :operator (and (name \"=\") (name \"+=\")))",
                "(assignment :operator (and (text/regex \"=\") (capture \"op\")))",
                "(assignment :operator (or (name \"=\") (name \"+=\")))",
                "(assignment :operator (and (name \"=\") (not (name \"+=\"))))",
                "(assignment :operator (not (and (name \"=\") (capture \"op\"))))",
                "(assignment :operator (and (name \"=\") (text/regex \"^other$\")))",
                "(assignment :operator (and (name \"+=\") (text/regex \"^other$\")))",
                "(assignment :operator (or (and (name \"=\") (text/regex \"^other$\")) (and (name \"+=\") (text/regex \"^other$\"))))",
            ] {
                let query = crate::query::CodeQuery::from_source(pattern).unwrap();
                let features = QueryFeatures::for_query(query.seed().unwrap());
                let static_unsupported =
                    features.unsupported_by(|f| spec_supports_feature(spec, f));
                assert_eq!(
                    static_unsupported,
                    features.unsupported_by(|f| provider_supports_feature(&provider, f)),
                    "{language:?} {pattern}"
                );
                let incomplete =
                    super::super::super::matcher::CallableSignatureIncomplete::default();
                incomplete.set_provider(&provider);
                let operator = query
                    .seed()
                    .unwrap()
                    .root
                    .single_role_pattern(Role::Operator)
                    .unwrap();
                assert_eq!(
                    static_unsupported.is_empty(),
                    !incomplete.kind_role_pattern_unavailable(
                        NormalizedKind::Assignment,
                        Role::Operator,
                        operator
                    ),
                    "matcher disagrees: {language:?} {pattern}"
                );
            }
        }
    }
}

/// Report the live work counters for a limit diagnostic that cannot restate
/// them.
///
/// The counters depend on worker scheduling and cache state at the moment the
/// limit tripped, so two executions of one query over an unchanged workspace
/// disagree (#2897: 5178 facts on one run, 4927 on the next). A diagnostic
/// message is snapshot, diffed, and documented, so it must carry only stable
/// facts. `CodeQueryExecutionWork` on `DetailedCodeQueryResult` remains the
/// machine-readable form of the same numbers; this note is the run-dependent
/// view a profiling session asks for.
fn note_budget_work(code: CodeQueryDiagnosticCode, budget: &CodeQueryExecutionBudget) {
    crate::profiling::note_with(|| {
        format!(
            "query_code.{} scanned_files={} scanned_source_bytes={} fact_nodes={} pipeline_rows={} examined_references={} provenance_steps={}",
            code.as_str(),
            budget.scanned_files,
            budget.scanned_source_bytes,
            budget.fact_nodes,
            budget.pipeline_rows,
            budget.examined_references,
            budget.provenance_steps
        )
    });
}

pub(super) fn push_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    consumed: Option<&CodeQueryExecutionBudget>,
    stage: &'static str,
) {
    let mut diagnostic = execution_budget_diagnostic(budget);
    for (index, (lane, attempted, limit)) in [
        (
            "query/scanned_files",
            budget
                .scanned_files
                .saturating_add(budget.call_scanned_files)
                .max(budget.import_files_resolved),
            limits.max_scanned_files,
        ),
        (
            "query/scanned_source_bytes",
            budget
                .scanned_source_bytes
                .saturating_add(budget.call_scanned_source_bytes),
            limits.max_scanned_source_bytes,
        ),
        (
            "query/fact_nodes",
            budget.fact_nodes.saturating_add(budget.examined_references),
            limits.max_fact_nodes,
        ),
        (
            "query/pipeline_rows",
            budget
                .pipeline_rows
                .max(budget.provenance_steps)
                .max(budget.import_edges_resolved),
            limits.max_pipeline_rows,
        ),
        (
            "query/retained_evidence_bytes",
            budget.retained_evidence_bytes,
            limits.semantic.max_retained_bytes.min(8 * 1024 * 1024),
        ),
        (
            "query/call_answers",
            budget
                .call_declarations
                .saturating_add(budget.call_sites)
                .saturating_add(budget.call_terminals),
            limits.max_call_answers,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (used, attempted, limit, refused) = match budget.refused_lane {
            Some((refused_lane, used, requested, cap)) => {
                (Some(used), requested, cap, index == refused_lane)
            }
            None => (
                consumed.map(|before| before.fair_lanes()[index]),
                attempted,
                limit,
                attempted > limit,
            ),
        };
        if refused {
            diagnostic.exhausted_roots.push(CodeQueryExhaustedRoot {
                path: ".".to_string(),
                procedure: None,
                lane: lane.to_string(),
                stage: Some(stage.to_string()),
                budget: used.map(|consumed| CodeQueryExhaustedBudget { consumed, limit }),
                charge: (attempted > limit)
                    .then_some(CodeQueryExhaustedCharge { attempted, limit }),
                feedback_iteration: None,
            });
        }
    }
    merge_budget_diagnostic(diagnostics, diagnostic);
}

fn execution_budget_diagnostic(budget: &CodeQueryExecutionBudget) -> CodeQueryDiagnostic {
    // The execution-state diagnostic this pushes carries the dependence into
    // the query's reuse verdict.
    brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
    note_budget_work(CodeQueryDiagnosticCode::ExecutionBudgetExhausted, budget);
    incomplete_diagnostic(
        CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        brokk_bifrost_rql::Incompleteness::Operational(
            brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
        ),
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
            brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE,
            format_args!(
                "query_code execution budget exhausted before the query finished; refine the query with where, languages, kind/name anchors, or a narrower pattern"
            ),
        ),
        Vec::new(),
    )
}

pub(super) fn push_matcher_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    budget: &CodeQueryExecutionBudget,
    incomplete: &super::super::matcher::CallableSignatureIncomplete,
) {
    let mut diagnostic = execution_budget_diagnostic(budget);
    if let Some((consumed, limit)) = incomplete.fact_budget_refusal.get() {
        diagnostic.exhausted_roots.push(CodeQueryExhaustedRoot {
            path: ".".to_string(),
            procedure: None,
            lane: "query/fact_nodes".to_string(),
            stage: Some("structural_verification".to_string()),
            budget: Some(CodeQueryExhaustedBudget {
                consumed: usize::try_from(consumed).unwrap_or(usize::MAX),
                limit: usize::try_from(limit).unwrap_or(usize::MAX),
            }),
            charge: None,
            feedback_iteration: None,
        });
    }
    if let Some((consumed, attempted, limit)) = incomplete.capture_budget_refusal.get() {
        diagnostic.exhausted_roots.push(CodeQueryExhaustedRoot {
            path: ".".to_string(),
            procedure: None,
            lane: "query/capture_bytes_per_row".to_string(),
            stage: Some("structural_capture".to_string()),
            budget: Some(CodeQueryExhaustedBudget { consumed, limit }),
            charge: Some(CodeQueryExhaustedCharge { attempted, limit }),
            feedback_iteration: None,
        });
    }
    merge_budget_diagnostic(diagnostics, diagnostic);
}

/// A shared work wall occupies one diagnostic slot, including when a unit
/// already reported a refused charge before later units could not start.
/// Keep one admission witness per fixed query lane so repeated refused files
/// cannot grow the diagnostic or its duplicate checks with workspace size.
pub(super) fn merge_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    mut diagnostic: CodeQueryDiagnostic,
) {
    let roots = std::mem::take(&mut diagnostic.exhausted_roots);
    let index = diagnostics
        .iter()
        .position(|current| current.branch.is_empty() && current.code == diagnostic.code)
        .unwrap_or_else(|| {
            diagnostics.push(diagnostic);
            diagnostics.len() - 1
        });
    extend_budget_lane_witnesses(&mut diagnostics[index].exhausted_roots, roots);
}

pub(super) fn extend_budget_lane_witnesses(
    existing: &mut Vec<CodeQueryExhaustedRoot>,
    roots: impl IntoIterator<Item = CodeQueryExhaustedRoot>,
) {
    for root in roots {
        if !existing.iter().any(|known| known.lane == root.lane) {
            existing.push(root);
        }
    }
}

/// Preserve admission refusals independently of admitted call-relation work.
pub(super) fn push_call_relation_budget_diagnostics(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    relation_start: &CodeQueryExecutionBudget,
    refusals: &[CallRelationBudgetRefusal],
) {
    if refusals.is_empty() {
        push_budget_diagnostic(diagnostics, budget, limits, Some(budget), "call_relation");
        return;
    }
    for refusal in refusals {
        let mut refused = *budget;
        let (lane, consumed, attempted, local_limit) = match *refusal {
            CallRelationBudgetRefusal::Files { consumed, limit } => (0, consumed, consumed, limit),
            CallRelationBudgetRefusal::SourceBytes {
                consumed,
                attempted,
                limit,
            } => (1, consumed, attempted, limit),
            CallRelationBudgetRefusal::Candidates { consumed, limit } => {
                (2, consumed, consumed, limit)
            }
        };
        let (prior, query_limit) = [
            (
                relation_start
                    .scanned_files
                    .saturating_add(relation_start.call_scanned_files),
                limits.max_scanned_files,
            ),
            (
                relation_start
                    .scanned_source_bytes
                    .saturating_add(relation_start.call_scanned_source_bytes),
                limits.max_scanned_source_bytes,
            ),
            (
                relation_start
                    .fact_nodes
                    .saturating_add(relation_start.examined_references),
                limits.max_fact_nodes,
            ),
        ][lane];
        // The relation receives remaining allowances. Translate its local
        // witness back to query counters, retaining a stricter provider cap
        // when one was applied. The start precedes all admitted relation work.
        refused.refused_lane = Some((
            lane,
            prior.saturating_add(consumed),
            prior.saturating_add(attempted),
            prior.saturating_add(local_limit).min(query_limit),
        ));
        push_budget_diagnostic(diagnostics, &refused, limits, Some(budget), "call_relation");
    }
}

/// A known refusal to start more work when this lane has no allowance left.
/// Unlike a rejected projected charge, this records no invented attempt.
pub(super) fn push_spent_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    lane: usize,
) {
    let used = match lane {
        0 => budget
            .scanned_files
            .saturating_add(budget.call_scanned_files),
        1 => budget
            .scanned_source_bytes
            .saturating_add(budget.call_scanned_source_bytes),
        _ => budget.fair_lanes()[lane],
    };
    let limit = [
        limits.max_scanned_files,
        limits.max_scanned_source_bytes,
        limits.max_fact_nodes,
        limits.max_pipeline_rows,
        limits.semantic.max_retained_bytes.min(8 * 1024 * 1024),
        limits.max_call_answers,
    ][lane];
    assert!(
        used >= limit,
        "only a spent allowance can refuse the next work item"
    );
    let mut refused = *budget;
    refused.refused_lane = Some((lane, used, used, limit));
    push_budget_diagnostic(
        diagnostics,
        &refused,
        limits,
        Some(budget),
        "query_admission",
    );
}

pub(super) fn push_pipeline_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    budget: &CodeQueryExecutionBudget,
) {
    // The execution-state diagnostic this pushes carries the dependence into
    // the query's reuse verdict.
    brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
    note_budget_work(CodeQueryDiagnosticCode::PipelineBudgetExhausted, budget);
    if diagnostics.iter().any(|diagnostic| {
        diagnostic.branch.is_empty()
            && diagnostic.code == CodeQueryDiagnosticCode::PipelineBudgetExhausted
            && diagnostic
                .exhausted_roots
                .iter()
                .any(|root| root.lane == "query/pipeline_rows")
    }) {
        return;
    }
    let mut diagnostic = incomplete_diagnostic(
        CodeQueryDiagnosticCode::PipelineBudgetExhausted,
        brokk_bifrost_rql::Incompleteness::Operational(
            brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
        ),
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "query_code pipeline budget exhausted while producing seed and edge rows; refine the match, where, or languages filters",
        ),
        Vec::new(),
    );
    diagnostic.exhausted_roots.push(CodeQueryExhaustedRoot {
        path: ".".to_string(),
        procedure: None,
        lane: "query/pipeline_rows".to_string(),
        stage: None,
        budget: None,
        charge: None,
        feedback_iteration: None,
    });
    diagnostics.push(diagnostic);
}

pub(super) fn push_import_graph_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    resolved_files: usize,
    resolved_edges: usize,
    refused_files: Option<(usize, usize)>,
    refused_edges: Option<(usize, usize)>,
) {
    // The execution-state diagnostic this pushes carries the dependence into
    // the query's reuse verdict.
    brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
    crate::profiling::note_with(|| {
        format!(
            "query_code.{} resolved_files={} resolved_edges={}",
            CodeQueryDiagnosticCode::ImportGraphBudgetExhausted.as_str(),
            resolved_files,
            resolved_edges
        )
    });
    let mut diagnostic = incomplete_diagnostic(
        CodeQueryDiagnosticCode::ImportGraphBudgetExhausted,
        brokk_bifrost_rql::Incompleteness::Operational(
            brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
        ),
        "workspace",
        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "query_code import graph budget exhausted while resolving files and direct edges; import traversal results are partial",
        ),
        Vec::new(),
    );
    for (lane, refused) in [
        ("query/scanned_files", refused_files),
        ("query/pipeline_rows", refused_edges),
    ] {
        if let Some((attempted, limit)) = refused {
            diagnostic.exhausted_roots.push(CodeQueryExhaustedRoot {
                path: ".".to_string(),
                procedure: None,
                lane: lane.to_string(),
                stage: Some("import_graph".to_string()),
                budget: None,
                charge: (attempted > limit)
                    .then_some(CodeQueryExhaustedCharge { attempted, limit }),
                feedback_iteration: None,
            });
        }
    }
    merge_budget_diagnostic(diagnostics, diagnostic);
}

pub(super) fn push_truncation_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    budget: &CodeQueryExecutionBudget,
    limit: usize,
) {
    note_budget_work(CodeQueryDiagnosticCode::ResultLimitReached, budget);
    diagnostics.push(incomplete_diagnostic(
        CodeQueryDiagnosticCode::ResultLimitReached,
        brokk_bifrost_rql::Incompleteness::ConfiguredCap,
        "workspace",
        brokk_bifrost_core::bounded_prose!(
            "query_code reached the query limit of {limit} and returned the first {limit} results; results are ordered by project-relative path; refine the query with where, languages, exact names, or a narrower pattern"
        ),
        Vec::new(),
    ));
}

pub(super) fn should_report_broad_query(
    plan: &QueryPlan,
    query: &CodeQuerySeed,
    budget: &CodeQueryExecutionBudget,
    truncated: bool,
) -> bool {
    !plan.has_source_anchors()
        && query.where_globs.is_empty()
        && query.languages.is_empty()
        && (truncated
            || budget
                .scanned_files
                .saturating_add(budget.call_scanned_files)
                >= BROAD_QUERY_SCANNED_FILE_HINT_THRESHOLD)
}

pub(super) fn push_broad_query_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    budget: &CodeQueryExecutionBudget,
) {
    note_budget_work(CodeQueryDiagnosticCode::BroadQuery, budget);
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::BroadQuery,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("broad unanchored query_code query scanned the workspace without a source anchor; add where, languages, exact name predicates, or a more specific pattern to reduce work and output"),
    exhausted_roots: Vec::new(),
        withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
    }));
}

/// Generic structural relationships projected alongside a match row.
///
/// These are facts about the normalized tree and role edges, not framework
/// knowledge. Keeping them on the ordinary structural row lets policy joins
/// correlate siblings and callable bodies without reparsing source text.
fn structural_match_relations(facts: &FileFacts, node_id: u32) -> CodeQueryMatchRelations {
    let fact = facts.node(node_id);
    let parent_ast_id = fact
        .parent
        .map(|parent| super::super::occurrence_rows::ast_id(facts.source_identity(), parent));
    let role_ast_id = |role| {
        facts
            .role_targets(node_id, role)
            .find_map(|target| target.node)
            .map(|target| super::super::occurrence_rows::ast_id(facts.source_identity(), target))
    };
    let left_ast_id = role_ast_id(Role::Left);
    let right_ast_id = role_ast_id(Role::Right);
    let object_ast_id = role_ast_id(Role::Object);
    let object_name = facts
        .role_targets(node_id, Role::Object)
        .find_map(|target| target.node)
        .or_else(|| {
            facts
                .role_targets(node_id, Role::Left)
                .find_map(|target| target.node)
                .and_then(|left| {
                    facts
                        .role_targets(left, Role::Object)
                        .find_map(|target| target.node)
                })
        })
        .and_then(|object| facts.node(object).name)
        .map(|name| name.text(facts.source()).to_owned());
    let callee_ast_id = role_ast_id(Role::Callee);
    let receiver_ast_id = role_ast_id(Role::Receiver);

    let enclosing_callable = if fact.kind.satisfies(NormalizedKind::Callable) {
        Some(node_id)
    } else {
        let mut current = fact.parent;
        let mut found = None;
        while let Some(parent) = current {
            if facts.node(parent).kind.satisfies(NormalizedKind::Callable) {
                found = Some(parent);
                break;
            }
            current = facts.node(parent).parent;
        }
        found
    };
    let enclosing_callable_ast_id = enclosing_callable
        .map(|callable| super::super::occurrence_rows::ast_id(facts.source_identity(), callable));

    let name = fact.name.map(|name| name.text(facts.source()).to_owned());
    let string_value = fact.string_value.clone();
    let construct = fact.construct.clone();
    let occurrence_role = facts
        .occurrence_roles(node_id)
        .first()
        .map(|role| role.label());

    let mut element_index = None;
    let mut element_count = None;
    if let Some(parent) = fact.parent
        && facts
            .node(parent)
            .kind
            .satisfies(NormalizedKind::CollectionLiteral)
    {
        let mut count = 0usize;
        for target in facts.role_targets(parent, Role::Element) {
            if target.node == Some(node_id) {
                element_index = Some(count);
            }
            count += 1;
        }
        if element_index.is_some() {
            element_count = Some(count);
        }
    }
    let is_last_element = element_index
        .zip(element_count)
        .map(|(index, count)| index + 1 == count);

    let parameter_index = if fact.kind.satisfies(NormalizedKind::Parameter) {
        enclosing_callable.and_then(|callable| {
            let end = facts.node(callable).subtree_end;
            let mut ordinal = 0usize;
            for candidate in (callable + 1)..end {
                let candidate_fact = facts.node(candidate);
                if candidate_fact.parent != Some(callable)
                    || !candidate_fact.kind.satisfies(NormalizedKind::Parameter)
                {
                    continue;
                }
                if candidate == node_id {
                    return Some(ordinal);
                }
                ordinal += 1;
            }
            None
        })
    } else {
        None
    };

    CodeQueryMatchRelations {
        parent_ast_id,
        left_ast_id,
        right_ast_id,
        object_ast_id,
        object_name,
        callee_ast_id,
        receiver_ast_id,
        enclosing_callable_ast_id,
        name,
        string_value,
        construct,
        occurrence_role,
        element_index,
        element_count,
        is_last_element,
        parameter_index,
    }
}

pub(super) fn file_matches_globs(file: &ProjectFile, query: &CodeQuerySeed) -> bool {
    if query.where_globs.is_empty() {
        return true;
    }
    let rel_path = rel_path_string(file);
    query.where_globs.matches(&rel_path)
}

pub(super) fn render_match(
    analyzer: &dyn IAnalyzer,
    language: Language,
    file: &ProjectFile,
    facts: &FileFacts,
    fact_match: &FactMatch,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> CodeQueryMatch {
    let fact = facts.node(fact_match.node);
    let relations = structural_match_relations(facts, fact_match.node);
    let span = fact_match.display_span(facts);
    let range = range_for_span(facts, span);
    let path = rel_path_string(file);
    let captures = render_captures(fact_match, detail, cache);
    let full_detail = matches!(detail, CodeQueryResultDetail::Full);
    let node_range = full_detail.then_some(range);
    let decorator_spans: Vec<_> = if full_detail {
        facts
            .role_targets(fact_match.node, Role::Decorator)
            .map(|target| target.span)
            .collect()
    } else {
        Vec::new()
    };
    let decorator_ranges = decorator_spans
        .iter()
        .map(|&span| range_for_span(facts, span))
        .collect::<Vec<_>>();
    let preferred_binding_name = (fact.has_multiple_names() && fact_match.reported_range.is_some())
        .then(|| span.text(facts.source()))
        .filter(|_| fact.name_spans().any(|candidate| candidate == span));
    let decorated_range = if full_detail && !decorator_spans.is_empty() {
        let mut decorated = fact.span();
        for span in decorator_spans {
            decorated.start_byte = decorated.start_byte.min(span.start_byte);
            decorated.end_byte = decorated.end_byte.max(span.end_byte);
        }
        Some(range_for_span(facts, decorated))
    } else {
        None
    };
    CodeQueryMatch {
        id: full_detail.then(|| match_id(&path, fact.kind.label(), span)),
        ast_id: full_detail.then(|| {
            super::super::occurrence_rows::ast_id(facts.source_identity(), fact_match.node)
        }),
        relations: full_detail.then_some(Box::new(relations)),
        path,
        language: language.config_label(),
        kind: fact.kind.label(),
        start_line: range.start_line,
        end_line: range.end_line,
        text: snippet(span.text(facts.source())),
        node_range,
        decorated_range,
        decorator_ranges,
        captures,
        enclosing_symbol: cache
            .enclosing_unit_for_name(
                analyzer,
                file,
                span.start_byte,
                span.end_byte,
                preferred_binding_name,
            )
            .map(|code_unit| code_unit.fq_name()),
        python_import: None,
        heuristic: fact_match.heuristic,
    }
}

fn render_captures(
    fact_match: &FactMatch,
    detail: CodeQueryResultDetail,
    cache: &mut PipelineRenderCache,
) -> Vec<CodeQueryCapture> {
    let full_detail = matches!(detail, CodeQueryResultDetail::Full);
    use super::super::matcher::{
        EACH_CAPTURE_BINDING_OVERHEAD_BYTES, MAX_RENDERED_CAPTURE_BYTES_PER_RESPONSE,
    };
    if !fact_match.captures.is_empty()
        && cache.rendered_capture_bytes >= MAX_RENDERED_CAPTURE_BYTES_PER_RESPONSE
    {
        cache.capture_truncated_rows += 1;
        return Vec::new();
    }
    let mut truncated = false;
    let captures = fact_match
        .captures
        .iter()
        .map_while(|capture| {
            let text = snippet(&capture.text);
            let charge = text
                .len()
                .saturating_add(EACH_CAPTURE_BINDING_OVERHEAD_BYTES);
            if cache.rendered_capture_bytes.saturating_add(charge)
                > MAX_RENDERED_CAPTURE_BYTES_PER_RESPONSE
            {
                cache.rendered_capture_bytes = MAX_RENDERED_CAPTURE_BYTES_PER_RESPONSE;
                truncated = true;
                return None;
            }
            cache.rendered_capture_bytes += charge;
            Some(CodeQueryCapture {
                name: capture.name.clone(),
                text,
                start_line: capture.start_line,
                range: full_detail.then_some(CodeQueryRange {
                    start_line: capture.start_line,
                    start_column: capture.start_column,
                    end_line: capture.end_line,
                    end_column: capture.end_column,
                }),
                kind: if full_detail {
                    capture.kind.map(|kind| kind.label())
                } else {
                    None
                },
                ast_id: full_detail.then_some(capture.node).flatten().map(|node| {
                    super::super::occurrence_rows::ast_id(capture.source_identity, node)
                }),
            })
        })
        .collect();
    if truncated {
        cache.capture_truncated_rows += 1;
    }
    captures
}

pub(super) fn match_id(path: &str, kind: &str, span: Span) -> String {
    format!("{path}:{kind}:{}-{}", span.start_byte, span.end_byte)
}

pub(super) fn range_for_span(facts: &FileFacts, span: Span) -> CodeQueryRange {
    let (start_line, start_column) = facts.line_column_of_byte(span.start_byte);
    let (end_line, end_column) = facts.line_column_of_byte(span.end_byte);
    CodeQueryRange {
        start_line,
        start_column,
        end_line,
        end_column,
    }
}

/// First line of `text`, truncated to [`SNIPPET_MAX_CHARS`] on a char
/// boundary, with an ellipsis when anything was dropped.
pub(super) fn snippet(text: &str) -> String {
    let first_line = text.lines().next().unwrap_or("");
    let mut end = first_line.len().min(SNIPPET_MAX_CHARS);
    while !first_line.is_char_boundary(end) {
        end -= 1;
    }
    let mut result = first_line[..end].to_string();
    if end < text.len() {
        result.push('…');
    }
    result
}

#[cfg(test)]
mod site_render_tests {
    use super::super::presentation::{PresentationWindow, SiteProjection};
    use super::*;
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::structural::search::tests::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::site_context::{KnownValueView, SiteRoleView, SiteValueView};
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_test_macros::hardwon;

    const SOURCE: &str = "def f(a, b):\n    pass\n\n\ndef g():\n    f(\"x\", 2)\n";

    /// Every way a file's source can be missing from the render cache renders
    /// the argument site as `unrendered` with its reason, and the value still
    /// comes from the structural node, so the flat columns stay what they were.
    #[test]
    fn a_site_without_rendered_source_is_unrendered_and_keeps_its_value() {
        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("m.py", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("m.py");
        let start = SOURCE.find("\"x\"").unwrap();
        let range = Range {
            start_byte: start,
            end_byte: start + 3,
            start_line: 6,
            end_line: 6,
        };
        let site_in = |cache: &mut PipelineRenderCache| {
            let owner = workspace.retention_budget().clone();
            let admission = SiteAdmission::new(Some(&owner));
            let projection = SiteProjection {
                path: admission.path(&file).unwrap(),
                role: SiteRoleView::Argument {
                    index: 0,
                    name: None,
                },
                value: SiteValueView::Known {
                    value: KnownValueView::Str {
                        value: admission.copy("x").unwrap(),
                    },
                },
            };
            cache.presentation = Some(PresentationWindow::from_test_projection(owner, projection));
            written_site_context(analyzer, cache, &file, &range).unwrap()
        };

        let mut sealed = PipelineRenderCache::default();
        sealed.seal_source_loads();
        let mut refused = PipelineRenderCache::default();
        refused.retain_loaded_source(&file, RetainedSource::BudgetRefused);
        let mut conflicting = PipelineRenderCache::default();
        assert!(conflicting.retain_source_snapshot(&file, SOURCE));
        assert!(!conflicting.retain_source_snapshot(&file, "def other(): pass\n"));

        for (mut cache, reason) in [
            (sealed, UnrenderedReason::RenderBudget),
            (refused, UnrenderedReason::RenderBudget),
            (conflicting, UnrenderedReason::ConflictingSources),
        ] {
            let context = site_in(&mut cache);
            assert!(
                matches!(&context.site, SiteLocationView::Unrendered { path, start_byte, end_byte, reason: actual } if path.as_ref() == "m.py" && *start_byte == start && *end_byte == start + 3 && *actual == reason)
            );
            assert_eq!(context.value.known_str().unwrap().as_ref(), "x");
            assert_eq!(
                admitted_site_snippet(
                    &context,
                    &SiteAdmission::new(Some(workspace.retention_budget()))
                )
                .unwrap()
                .as_ref(),
                ""
            );
        }
    }

    fn expression_site_value_for_snippet_test(
        file: &crate::analyzer::ProjectFile,
        range: Range,
        call_range: Range,
    ) -> ExpressionSiteValue {
        let caller = crate::analyzer::CodeUnit::new(
            file.clone(),
            crate::analyzer::CodeUnitType::Function,
            "",
            "g",
        );
        let callee = crate::analyzer::CodeUnit::new(
            file.clone(),
            crate::analyzer::CodeUnitType::Function,
            "",
            "f",
        );
        let call_site = CallSite {
            file: file.clone(),
            range: call_range,
            callee_range: call_range,
            caller,
            callee,
            kind: CallSyntaxKind::Function,
            proof: UsageProof::Unproven,
            receiver: None,
            arguments: Vec::new(),
        };
        let call_value = CallSiteValue::new(
            call_site,
            CallBindingStatus::Complete,
            None,
            CallSiteIdentityFacts::default(),
        );
        ExpressionSiteValue {
            call_site: call_value,
            range,
            input: ExpressionInput::Parameter {
                index: 0,
                name: Some("a".to_string()),
                actual_written_position: Some(0),
                actual_name: None,
            },
        }
    }

    #[test]
    #[hardwon("#14518: an unadmittable optional snippet refused the whole expression-site row")]
    fn an_unadmittable_snippet_renders_without_snippet() {
        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("m.py", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("m.py");
        let start = SOURCE.find("\"x\"").unwrap();
        let range = Range {
            start_byte: start,
            end_byte: start + 3,
            start_line: 6,
            end_line: 6,
        };
        let call_start = SOURCE.find("f(\"x\"").unwrap();
        let call_end = call_start + SOURCE[call_start..].find(")\n").unwrap() + 1;
        let call_range = Range {
            start_byte: call_start,
            end_byte: call_end,
            start_line: 6,
            end_line: 6,
        };
        let site = expression_site_value_for_snippet_test(&file, range, call_range);
        let workspace_budget = workspace.retention_budget().clone();
        // Search for a pressured window owner where the admitted source still
        // fits but its second snippet copy does not. The projection itself is
        // admitted against the large workspace budget so only the snippet is
        // under pressure.
        let mut snippet_capacity = None;
        for capacity in (2000..8000).step_by(100) {
            let owner = RetentionBudget::for_test_capacity(capacity as u64);
            let admission = SiteAdmission::new(Some(&workspace_budget));
            let projection = SiteProjection {
                path: admission.path(&file).unwrap(),
                role: SiteRoleView::Argument {
                    index: 0,
                    name: None,
                },
                value: SiteValueView::Known {
                    value: KnownValueView::Str {
                        value: admission.copy("x").unwrap(),
                    },
                },
            };
            let mut probe = PipelineRenderCache {
                presentation: Some(PresentationWindow::from_test_projection(
                    owner.clone(),
                    projection,
                )),
                ..PipelineRenderCache::default()
            };
            let Ok(context) = written_site_context(analyzer, &mut probe, &file, &range) else {
                continue;
            };
            if !matches!(context.site, SiteLocationView::Source { .. }) {
                continue;
            }
            if admitted_site_snippet(&context, &SiteAdmission::new(Some(&owner))).is_err() {
                snippet_capacity = Some(capacity as u64);
                break;
            }
        }
        let capacity = snippet_capacity
            .expect("test budget must admit the source but refuse the snippet copy");
        let owner = RetentionBudget::for_test_capacity(capacity);
        let admission = SiteAdmission::new(Some(&workspace_budget));
        let projection = SiteProjection {
            path: admission.path(&file).unwrap(),
            role: SiteRoleView::Argument {
                index: 0,
                name: None,
            },
            value: SiteValueView::Known {
                value: KnownValueView::Str {
                    value: admission.copy("x").unwrap(),
                },
            },
        };
        let mut cache = PipelineRenderCache {
            presentation: Some(PresentationWindow::from_test_projection(owner, projection)),
            ..PipelineRenderCache::default()
        };
        let rendered = render_expression_site(analyzer, &site, &mut cache)
            .expect("an unadmittable optional snippet must render without the snippet");
        assert_eq!(rendered.text.as_ref(), "");
        assert!(
            matches!(&rendered.site.site, SiteLocationView::Source { .. }),
            "the admitted source stays while only the snippet copy is refused: {:?}",
            rendered.site.site
        );
        assert_eq!(rendered.path, "m.py");
        assert_eq!(rendered.input_kind, "parameter");
        assert!(
            rendered.caller_fq_name.ends_with("g"),
            "caller carries the enclosing owner: {}",
            rendered.caller_fq_name
        );
        assert!(
            rendered.callee_fq_name.ends_with("f"),
            "callee carries the invoked owner: {}",
            rendered.callee_fq_name
        );
        assert!(
            cache
                .presentation
                .as_ref()
                .is_some_and(|window| window.source_refused),
            "the omitted snippet must be reported through the existing source_refused flag"
        );
    }

    #[test]
    #[hardwon("#14518: an unadmittable optional snippet refused the whole expression-site row")]
    fn a_missing_required_site_projection_still_refuses() {
        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("m.py", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("m.py");
        let start = SOURCE.find("\"x\"").unwrap();
        let range = Range {
            start_byte: start,
            end_byte: start + 3,
            start_line: 6,
            end_line: 6,
        };
        let call_start = SOURCE.find("f(\"x\"").unwrap();
        let call_end = call_start + SOURCE[call_start..].find(")\n").unwrap() + 1;
        let call_range = Range {
            start_byte: call_start,
            end_byte: call_end,
            start_line: 6,
            end_line: 6,
        };
        let site = expression_site_value_for_snippet_test(&file, range, call_range);
        let mut cache = PipelineRenderCache {
            presentation: Some(PresentationWindow::from_test_refusal(
                workspace.retention_budget().clone(),
                SiteAdmissionRefusal::RetainedBytes,
            )),
            ..PipelineRenderCache::default()
        };
        assert!(
            matches!(
                render_expression_site(analyzer, &site, &mut cache),
                Err(SiteAdmissionRefusal::RetainedBytes)
            ),
            "the required site projection must still refuse"
        );
    }
}
