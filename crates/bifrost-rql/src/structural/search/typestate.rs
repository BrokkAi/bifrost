use super::replay_solver_diagnostics;
use super::{DerivationExecutionCause, EXECUTION_DEPENDENT, Incompleteness};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;
use std::sync::Arc;

use super::witness_projection::{
    hash_public_locator, locator_file, locator_range, map_witness_step_kind, public_call_site,
    public_evidence, public_program_point_site, retain_prefix_by_bytes, saturating_u64,
};
use super::{
    CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQuerySemanticCompleteness,
    CodeQuerySemanticEvidence, CodeQuerySemanticProof, CodeQueryTypestateCertainty,
    CodeQueryTypestateFinding, CodeQueryTypestateFindingKind, CodeQueryTypestateLimits,
    CodeQueryTypestateSubject, CodeQueryTypestateUncertainty, CodeQueryTypestateWitness,
    CodeQueryTypestateWitnessStep, CodeQueryTypestateWitnessStepKind, CodeQueryTypestateWork,
    SemanticProcedureValue, push_deduplicated_diagnostic,
};
use crate::analyzer::semantic::{
    IcfgProvider, IcfgProviderBehaviorIdentity, LengthDelimitedDigest, ProcedureHandle,
    SemanticBudget, SemanticLocator, WorkspaceIcfgProvider,
};
use crate::analyzer::{ProjectFile, WorkspaceAnalyzer};
use crate::cancellation::CancellationToken;
use crate::hash::HashMap;
use crate::structural::analysis_context::{
    ProtocolRef, QueryAnalysisContext, QueryAnalysisContextError,
};
use brokk_bifrost_flow_api::dataflow::budget::DataflowRequest;
use brokk_bifrost_flow_api::dataflow::budget::SolverBudget;
use brokk_bifrost_flow_api::dataflow::budget::SolverTermination;
use brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus;
use brokk_bifrost_flow_api::dataflow::summary_key::SummaryReadRecorder;
use brokk_bifrost_flow_api::dataflow::witness::WitnessReconstructionLimits;
use brokk_bifrost_flow_api::typestate::binding::TypestateBindingPlan;
use brokk_bifrost_flow_api::typestate::fact::TypestateFlowProblemError;
use brokk_bifrost_flow_api::typestate::fact::TypestateUncertainty;
use brokk_bifrost_flow_api::typestate::fact::TypestateUncertaintySet;
use brokk_bifrost_flow_api::typestate::finding::TypestateFinding;
use brokk_bifrost_flow_api::typestate::finding::TypestateFindingCertainty;
use brokk_bifrost_flow_api::typestate::finding::TypestateFindingKind;
use brokk_bifrost_flow_api::typestate::finding::TypestateFindingLimits;
use brokk_bifrost_flow_api::typestate::finding::TypestateFindingReport;
use brokk_bifrost_flow_api::typestate::production::ProductionSummaryLifecycleCounters;
use brokk_bifrost_flow_api::typestate::production::ProductionTypestateExecutionContext;
use brokk_bifrost_flow_api::typestate::protocol::CompiledProtocol;
use brokk_bifrost_flow_api::typestate::protocol::ProtocolStateId;
use brokk_bifrost_rql::WitnessTraversal;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TypestateCacheKey {
    root: ProcedureHandle,
    protocol_hash: brokk_bifrost_flow_api::typestate::hash::TypestateProtocolHash,
    binding_plan_hash: brokk_bifrost_flow_api::typestate::hash::TypestateBindingPlanHash,
    /// A query cache may outlive one provider construction, so topology is an
    /// explicit key input even though every provider uses one captured Arc.
    provider_behavior: IcfgProviderBehaviorIdentity,
}

#[derive(Debug)]
struct TypestateAnalysisResult {
    protocol: Arc<CompiledProtocol>,
    bindings: Arc<TypestateBindingPlan>,
    report: TypestateFindingReport,
}

#[derive(Debug, Clone)]
struct CachedTypestateAnalysis {
    analysis: Option<Arc<TypestateAnalysisResult>>,
    diagnostics: Arc<[CodeQueryDiagnostic]>,
}

#[derive(Default)]
pub(super) struct TypestateQueryState {
    cache: HashMap<TypestateCacheKey, CachedTypestateAnalysis>,
    diagnostics: Vec<CodeQueryDiagnostic>,
    work: CodeQueryTypestateWork,
    semantic_budget_exhausted: bool,
    /// The execution dependences these findings marked.
    pub(super) reuse: ReuseVerdict,
}

#[derive(Debug, Clone)]
pub(super) struct SemanticTypestateFindingValue {
    pub(super) public: CodeQueryTypestateFinding,
    protocol: Arc<CompiledProtocol>,
    finding: Arc<TypestateFinding>,
    file: ProjectFile,
    byte_span: std::ops::Range<usize>,
}

#[derive(Debug, Clone)]
pub(super) struct SemanticTypestateWitnessValue {
    pub(super) public: CodeQueryTypestateWitness,
    file: ProjectFile,
    byte_span: std::ops::Range<usize>,
}

impl TypestateQueryState {
    pub(super) fn release_file_window(&mut self) {
        self.cache.clear();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn findings(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        workspace_generation: u64,
        analysis_context: Option<&QueryAnalysisContext>,
        procedure: &SemanticProcedureValue,
        protocol_ref: &ProtocolRef,
        semantic_budget: &mut SemanticBudget,
        limits: CodeQueryTypestateLimits,
        cancellation: &CancellationToken,
        semantic_model_input: SemanticModelInput,
    ) -> Vec<SemanticTypestateFindingValue> {
        let Some(analysis_context) = analysis_context else {
            push_deduplicated_diagnostic(
                &mut self.diagnostics,
                CodeQueryDiagnosticCode::UnresolvedProtocolReference,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_prose!(
                    "typestate protocol reference `{protocol_ref}` was not supplied by the host"
                ),
            );
            return Vec::new();
        };
        let Some(handle) = analysis_context.handle(workspace.analyzer(), protocol_ref) else {
            push_deduplicated_diagnostic(
                &mut self.diagnostics,
                CodeQueryDiagnosticCode::UnresolvedProtocolReference,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_prose!(
                    "typestate protocol reference `{protocol_ref}` is not registered"
                ),
            );
            return Vec::new();
        };
        let registration = match analysis_context.resolve(
            workspace,
            workspace_generation,
            &procedure.handle,
            handle,
        ) {
            Ok(registration) => registration,
            Err(error) => {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "policy.units unbounded origin={}:{} cause=session:typestate detail={error:?}",
                        file!(),
                        line!()
                    )
                });
                workspace.analyzer().mark_execution_dependent();
                self.reuse.join_in(EXECUTION_DEPENDENT);
                self.push_context_error(error);
                return Vec::new();
            }
        };
        // Registrations retain the immutable semantic allocation used to
        // construct their binding handles. The selected procedure may be an
        // equivalent rematerialization after cache eviction, so execute
        // against the registered root after the durable identity check above.
        let analysis_root = registration.expected_root().clone();
        let provider =
            WorkspaceIcfgProvider::with_semantic_model_input(workspace, semantic_model_input);
        let cache_key = TypestateCacheKey {
            root: analysis_root.clone(),
            protocol_hash: registration.protocol().hash(),
            binding_plan_hash: registration.bindings().hash(),
            provider_behavior: provider.behavior_identity(),
        };
        let analysis = match cache_key
            .provider_behavior
            .is_reusable()
            .then(|| self.cache.get(&cache_key).cloned())
            .flatten()
        {
            Some(cached) => {
                self.work.cache_hits = self.work.cache_hits.saturating_add(1);
                replay_solver_diagnostics(&mut self.diagnostics, &cached.diagnostics);
                let Some(analysis) = cached.analysis else {
                    return Vec::new();
                };
                analysis
            }
            None => {
                let mut solve_diagnostics = Vec::new();
                let protocol = Arc::clone(registration.protocol());
                let bindings = Arc::clone(registration.bindings());
                self.work.solves = self.work.solves.saturating_add(1);
                let mut solver_budget = SolverBudget::new(limits.solver_work);
                let mut request = DataflowRequest::new(&mut solver_budget, cancellation);
                let summaries = analysis_context.summaries();
                // The typestate step reads procedure summaries out of the
                // workspace's shared repository; naming them keeps this
                // funnel attributable under a read ledger exactly as the
                // policy path's does.
                let summary_reads = SummaryReadRecorder::new(workspace.analyzer());
                let solved = brokk_bifrost_flow_lib::engine::engine()
                    .solve_typestate_with_production_summaries(
                        summaries,
                        &summary_reads,
                        &analysis_root,
                        &[],
                        &provider,
                        &provider,
                        Some(workspace),
                        ProductionTypestateExecutionContext::Workspace,
                        &protocol,
                        &bindings,
                        semantic_budget,
                        &mut request,
                    );
                let solved = match solved {
                    Ok(solved) => solved,
                    Err(error) => {
                        self.work.failed_solves = self.work.failed_solves.saturating_add(1);
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!(
                                "policy.units unbounded origin={}:{} cause=provider:typestate_solver detail={error:?}",
                                file!(),
                                line!()
                            )
                        });
                        workspace.analyzer().mark_execution_dependent();
                        self.reuse.join_in(EXECUTION_DEPENDENT);
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::TypestateProviderFailed,
                            Incompleteness::Operational(DerivationExecutionCause::Provider),
                            brokk_bifrost_core::bounded_prose!(
                                "typestate analysis failed: {error}"
                            ),
                        );
                        replay_solver_diagnostics(&mut self.diagnostics, &solve_diagnostics);
                        if cache_key.provider_behavior.is_reusable() {
                            self.cache.insert(
                                cache_key,
                                CachedTypestateAnalysis {
                                    analysis: None,
                                    diagnostics: solve_diagnostics.into(),
                                },
                            );
                        }
                        return Vec::new();
                    }
                };
                self.record_summary_work(solved.lifecycle());
                self.work.reached_rows = self
                    .work
                    .reached_rows
                    .saturating_add(saturating_u64(solved.result().result().reached().len()));
                match solved.result().result().termination() {
                    SolverTermination::FixedPoint => {
                        self.work.fixed_point_solves =
                            self.work.fixed_point_solves.saturating_add(1);
                    }
                    SolverTermination::Cancelled => {
                        self.work.cancelled_solves = self.work.cancelled_solves.saturating_add(1);
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::Cancelled,
                            Incompleteness::Operational(DerivationExecutionCause::Provider),
                            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                                "typestate solver was cancelled",
                            ),
                        );
                    }
                    SolverTermination::ExceededBudget(exceeded) => {
                        self.work.budget_exhausted_solves =
                            self.work.budget_exhausted_solves.saturating_add(1);
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!(
                                "policy.units unbounded origin={}:{} cause=budget:solver",
                                file!(),
                                line!()
                            )
                        });
                        workspace.analyzer().mark_execution_dependent();
                        self.reuse.join_in(EXECUTION_DEPENDENT);
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::TypestateSolverBudgetExhausted,
                            Incompleteness::Operational(DerivationExecutionCause::Budget),
                            brokk_bifrost_core::bounded_prose!("{exceeded}"),
                        );
                    }
                }
                Self::record_semantic_status(
                    solved.result().result().coverage().semantic_status(),
                    &mut self.semantic_budget_exhausted,
                    &mut solve_diagnostics,
                );
                let finding_limits = TypestateFindingLimits::with_witness_limits(
                    limits.max_reached_rows,
                    limits.max_candidates,
                    WitnessReconstructionLimits::new(
                        limits.max_witness_steps,
                        limits.max_witness_expansions,
                    )
                    .expect("validated CodeQuery typestate witness limits are positive"),
                    limits.max_total_witness_expansions,
                    limits.max_witness_bytes,
                )
                .expect("validated CodeQuery typestate finding limits are bounded");
                let report = match brokk_bifrost_flow_lib::engine::engine()
                    .collect_summary_findings_with_limits(
                        &protocol,
                        &bindings,
                        solved.result(),
                        finding_limits,
                        cancellation,
                    ) {
                    Ok(report) => report,
                    Err(TypestateFlowProblemError::FindingBudgetExceeded) => {
                        self.work.finding_budget_exhausted = true;
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!(
                                "policy.units unbounded origin={}:{} cause=budget:findings",
                                file!(),
                                line!()
                            )
                        });
                        workspace.analyzer().mark_execution_dependent();
                        self.reuse.join_in(EXECUTION_DEPENDENT);
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::TypestateFindingBudgetExhausted,
                            Incompleteness::Operational(DerivationExecutionCause::Budget),
                            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                                "typestate finding or witness reconstruction budget was exhausted",
                            ),
                        );
                        replay_solver_diagnostics(&mut self.diagnostics, &solve_diagnostics);
                        if cache_key.provider_behavior.is_reusable() {
                            self.cache.insert(
                                cache_key,
                                CachedTypestateAnalysis {
                                    analysis: None,
                                    diagnostics: solve_diagnostics.into(),
                                },
                            );
                        }
                        return Vec::new();
                    }
                    Err(TypestateFlowProblemError::FindingCancelled) => {
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::Cancelled,
                            Incompleteness::Operational(DerivationExecutionCause::Provider),
                            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                                "typestate finding collection was cancelled",
                            ),
                        );
                        replay_solver_diagnostics(&mut self.diagnostics, &solve_diagnostics);
                        if cache_key.provider_behavior.is_reusable() {
                            self.cache.insert(
                                cache_key,
                                CachedTypestateAnalysis {
                                    analysis: None,
                                    diagnostics: solve_diagnostics.into(),
                                },
                            );
                        }
                        return Vec::new();
                    }
                    Err(error) => {
                        self.work.failed_solves = self.work.failed_solves.saturating_add(1);
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!(
                                "policy.units unbounded origin={}:{} cause=provider:typestate_findings detail={error:?}",
                                file!(),
                                line!()
                            )
                        });
                        workspace.analyzer().mark_execution_dependent();
                        self.reuse.join_in(EXECUTION_DEPENDENT);
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::TypestateProviderFailed,
                            Incompleteness::Operational(DerivationExecutionCause::Provider),
                            brokk_bifrost_core::bounded_prose!(
                                "typestate finding collection failed: {error}"
                            ),
                        );
                        replay_solver_diagnostics(&mut self.diagnostics, &solve_diagnostics);
                        if cache_key.provider_behavior.is_reusable() {
                            self.cache.insert(
                                cache_key,
                                CachedTypestateAnalysis {
                                    analysis: None,
                                    diagnostics: solve_diagnostics.into(),
                                },
                            );
                        }
                        return Vec::new();
                    }
                };
                self.work.findings = self
                    .work
                    .findings
                    .saturating_add(saturating_u64(report.findings().len()));
                self.work.omitted_findings = self
                    .work
                    .omitted_findings
                    .saturating_add(saturating_u64(report.omitted()));
                for finding in report.findings() {
                    self.work.witnesses = self
                        .work
                        .witnesses
                        .saturating_add(saturating_u64(finding.witnesses().len()));
                    self.work.omitted_witnesses = self
                        .work
                        .omitted_witnesses
                        .saturating_add(saturating_u64(finding.omitted_witnesses()));
                    for witness in finding.witnesses() {
                        self.work.witness_steps = self
                            .work
                            .witness_steps
                            .saturating_add(saturating_u64(witness.witness().step_count()));
                        self.work.witness_bytes = self
                            .work
                            .witness_bytes
                            .saturating_add(saturating_u64(witness.witness().retained_bytes()));
                    }
                }
                if report.omitted() > 0 {
                    brokk_bifrost_core::profiling::note_with(|| {
                        format!(
                            "policy.units unbounded origin={}:{} cause=budget:findings",
                            file!(),
                            line!()
                        )
                    });
                    workspace.analyzer().mark_execution_dependent();
                    self.reuse.join_in(EXECUTION_DEPENDENT);
                    push_deduplicated_diagnostic(
                        &mut solve_diagnostics,
                        CodeQueryDiagnosticCode::TypestateFindingBudgetExhausted,
                        Incompleteness::Operational(DerivationExecutionCause::Budget),
                        brokk_bifrost_core::bounded_prose!(
                            "typestate finding retention omitted at least {} finding(s)",
                            report.omitted()
                        ),
                    );
                }
                if !report.analysis_complete() {
                    push_deduplicated_diagnostic(
                        &mut solve_diagnostics,
                        CodeQueryDiagnosticCode::TypestateAnalysisPartial,
                        Incompleteness::Operational(DerivationExecutionCause::Provider),
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "typestate analysis retained incomplete semantic evidence",
                        ),
                    );
                }
                let analysis = Arc::new(TypestateAnalysisResult {
                    protocol,
                    bindings,
                    report,
                });
                replay_solver_diagnostics(&mut self.diagnostics, &solve_diagnostics);
                if cache_key.provider_behavior.is_reusable() {
                    self.cache.insert(
                        cache_key,
                        CachedTypestateAnalysis {
                            analysis: Some(Arc::clone(&analysis)),
                            diagnostics: solve_diagnostics.into(),
                        },
                    );
                }
                analysis
            }
        };
        self.project_findings(workspace, protocol_ref, analysis)
    }

    fn project_findings(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        protocol_ref: &ProtocolRef,
        analysis: Arc<TypestateAnalysisResult>,
    ) -> Vec<SemanticTypestateFindingValue> {
        analysis
            .report
            .findings()
            .iter()
            .map(|finding| {
                let subject = analysis
                    .bindings
                    .subject(finding.subject())
                    .expect("validated typestate finding subject resolves in its binding plan");
                let public_subject = CodeQueryTypestateSubject {
                    class: subject.key().class().as_str().to_string(),
                    identity: subject.key().public_canonical_rendering(),
                };
                let finding_kind = public_finding_kind(&analysis.protocol, finding.kind());
                let id = finding_id(
                    &analysis.protocol,
                    &analysis.bindings,
                    &public_subject,
                    finding.site(),
                    &finding_kind,
                    finding.certainty(),
                );
                let file = locator_file(workspace, finding.site());
                let range = locator_range(workspace, finding.site());
                let span = finding.site().anchor().span();
                let evidence = finding.evidence();
                let retained_witnesses = finding.witnesses().len();
                let omitted_witnesses = finding.omitted_witnesses();
                SemanticTypestateFindingValue {
                    public: CodeQueryTypestateFinding {
                        id,
                        protocol_ref: protocol_ref.to_string(),
                        protocol_hash: analysis.protocol.hash().to_string(),
                        binding_plan_hash: analysis.bindings.hash().to_string(),
                        subject: public_subject,
                        finding_kind,
                        certainty: public_certainty(finding.certainty()),
                        path: finding.site().path().as_str().to_string(),
                        language: finding.site().language().config_label(),
                        range,
                        path_proven: evidence.path_proven(),
                        path_complete: evidence.path_complete(),
                        analysis_complete: evidence.analysis_complete(),
                        uncertainty: public_uncertainty(evidence.uncertainty()),
                        abstained: evidence.abstained(),
                        retained_witnesses,
                        omitted_witnesses,
                    },
                    protocol: Arc::clone(&analysis.protocol),
                    finding: Arc::new(finding.clone()),
                    file,
                    byte_span: span.start_byte() as usize..span.end_byte() as usize,
                }
            })
            .collect()
    }

    fn push_context_error(&mut self, error: QueryAnalysisContextError) {
        if matches!(
            &error,
            QueryAnalysisContextError::ValidationBudgetExceeded { .. }
        ) {
            self.semantic_budget_exhausted = true;
        }
        let code = match error {
            QueryAnalysisContextError::UnresolvedReference { .. } => {
                CodeQueryDiagnosticCode::UnresolvedProtocolReference
            }
            QueryAnalysisContextError::AnalysisRootMismatch => {
                CodeQueryDiagnosticCode::TypestateRootMismatch
            }
            QueryAnalysisContextError::StaleHandle => CodeQueryDiagnosticCode::TypestateHandleStale,
            QueryAnalysisContextError::Cancelled => CodeQueryDiagnosticCode::Cancelled,
            QueryAnalysisContextError::ValidationBudgetExceeded { .. } => {
                CodeQueryDiagnosticCode::SemanticBudgetExhausted
            }
            QueryAnalysisContextError::ValueFlowRetentionUnavailable { .. }
            | QueryAnalysisContextError::ValueFlowRegistrationInvalid { .. } => {
                CodeQueryDiagnosticCode::ValueFlowRegistrationStale
            }
            QueryAnalysisContextError::GenerationExhausted
            | QueryAnalysisContextError::TooManyResolvedProtocols
            | QueryAnalysisContextError::TooManyResolvedValueFlowPlans
            | QueryAnalysisContextError::TooManyResolvedTaintResults
            | QueryAnalysisContextError::WorkspaceGenerationMismatch { .. }
            | QueryAnalysisContextError::StaleArtifact { .. }
            | QueryAnalysisContextError::ArtifactIdentityUnavailable { .. }
            | QueryAnalysisContextError::ArtifactValidationFailed { .. }
            | QueryAnalysisContextError::UnresolvedValueFlowPlanReference { .. }
            | QueryAnalysisContextError::ValueFlowRootMismatch
            | QueryAnalysisContextError::StaleValueFlowPlanHandle => {
                CodeQueryDiagnosticCode::TypestateRegistrationStale
            }
            QueryAnalysisContextError::UnresolvedTaintResultReference { .. }
            | QueryAnalysisContextError::TaintRegistrationInvalid { .. }
            | QueryAnalysisContextError::TaintResultRootMismatch
            | QueryAnalysisContextError::TaintPlanReportMismatch
            | QueryAnalysisContextError::StaleTaintResultHandle => {
                CodeQueryDiagnosticCode::TypestateRegistrationStale
            }
        };
        push_deduplicated_diagnostic(
            &mut self.diagnostics,
            code,
            super::context_error_incompleteness(&error),
            brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                if code == CodeQueryDiagnosticCode::SemanticBudgetExhausted {
                    brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE
                } else {
                    0
                },
                format_args!("{error}"),
            ),
        );
    }

    fn record_semantic_status(
        status: SemanticInputStatus,
        semantic_budget_exhausted: &mut bool,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        match status {
            SemanticInputStatus::Unsupported { capability } => push_deduplicated_diagnostic(
                diagnostics,
                CodeQueryDiagnosticCode::TypestateCapabilityUnsupported,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_prose!(
                    "typestate analysis requires unsupported semantic capability `{}`",
                    capability.label()
                ),
            ),
            SemanticInputStatus::ExceededBudget { exceeded } => {
                *semantic_budget_exhausted = true;
                push_deduplicated_diagnostic(
                    diagnostics,
                    CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                    Incompleteness::Operational(DerivationExecutionCause::Budget),
                    brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                        brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE,
                        format_args!("typestate semantic input exceeded its budget: {exceeded}"),
                    ),
                );
            }
            SemanticInputStatus::Cancelled => push_deduplicated_diagnostic(
                diagnostics,
                CodeQueryDiagnosticCode::Cancelled,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "typestate semantic input materialization was cancelled",
                ),
            ),
            SemanticInputStatus::Complete
            | SemanticInputStatus::Ambiguous
            | SemanticInputStatus::Unknown
            | SemanticInputStatus::Unproven => {}
        }
    }

    pub(super) fn take_diagnostics(&mut self) -> Vec<CodeQueryDiagnostic> {
        std::mem::take(&mut self.diagnostics)
    }

    pub(super) const fn work(&self) -> CodeQueryTypestateWork {
        self.work
    }

    fn record_summary_work(&mut self, work: ProductionSummaryLifecycleCounters) {
        self.work.summary_hits = self
            .work
            .summary_hits
            .saturating_add(saturating_u64(work.hits));
        self.work.summary_misses = self
            .work
            .summary_misses
            .saturating_add(saturating_u64(work.misses));
        self.work.summary_rejections = self
            .work
            .summary_rejections
            .saturating_add(saturating_u64(work.rejections));
        self.work.summary_evictions = self
            .work
            .summary_evictions
            .saturating_add(saturating_u64(work.evictions));
        self.work.summary_recomputations = self
            .work
            .summary_recomputations
            .saturating_add(saturating_u64(work.recomputations));
    }

    pub(super) const fn semantic_budget_exhausted(&self) -> bool {
        self.semantic_budget_exhausted
    }

    pub(super) fn witness_truncated(&mut self, count: usize) {
        if count > 0 {
            push_deduplicated_diagnostic(
                &mut self.diagnostics,
                CodeQueryDiagnosticCode::TypestateWitnessTruncated,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
                brokk_bifrost_core::bounded_prose!(
                    "typestate witness projection truncated {count} witness(es)"
                ),
            );
        }
    }
}

impl SemanticTypestateFindingValue {
    /// Retained witness steps own program-point and call-site artifact handles.
    pub(super) fn retains_semantic_artifact(&self) -> bool {
        self.finding
            .witnesses()
            .iter()
            .any(|witness| witness.witness().step_count() != 0)
    }

    pub(super) fn key(&self) -> &str {
        &self.public.id
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn byte_span(&self) -> std::ops::Range<usize> {
        self.byte_span.clone()
    }

    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        super::CodeQueryResultRef::TypestateFinding {
            id: self.public.id.clone(),
            path: self.public.path.clone(),
            range: self.public.range,
            protocol_ref: self.public.protocol_ref.clone(),
        }
    }

    pub(super) fn witnesses(
        &self,
        workspace: &WorkspaceAnalyzer,
        traversal: &WitnessTraversal,
        limits: CodeQueryTypestateLimits,
    ) -> (Vec<SemanticTypestateWitnessValue>, usize) {
        let max_steps = traversal
            .max_steps
            .unwrap_or(limits.max_witness_steps)
            .min(limits.max_witness_steps);
        let max_bytes = traversal
            .max_bytes
            .unwrap_or(limits.max_witness_bytes)
            .min(limits.max_witness_bytes);
        let mut truncated_count = 0;
        let values = self
            .finding
            .witnesses()
            .iter()
            .enumerate()
            .map(|(witness_index, finding_witness)| {
                let witness = finding_witness.witness();
                let (steps, retained_bytes, removed_steps) = retain_prefix_by_bytes(
                    witness
                        .steps()
                        .map(|step| public_witness_step(workspace, step)),
                    max_steps,
                    max_bytes,
                    |step| {
                        serde_json::to_vec(step)
                            .expect("public typestate witness steps are serializable")
                            .len()
                    },
                );
                let truncated = witness.truncated() || removed_steps > 0;
                if truncated {
                    truncated_count += 1;
                }
                let observed_state = finding_witness
                    .observed_state()
                    .and_then(|state| self.protocol.state_key(state))
                    .map(ToString::to_string);
                let id = witness_id(&self.public.id, witness_index, observed_state.as_deref());
                SemanticTypestateWitnessValue {
                    public: CodeQueryTypestateWitness {
                        id,
                        finding_id: self.public.id.clone(),
                        protocol_ref: self.public.protocol_ref.clone(),
                        protocol_hash: self.public.protocol_hash.clone(),
                        binding_plan_hash: self.public.binding_plan_hash.clone(),
                        subject: self.public.subject.clone(),
                        witness_index,
                        observed_state,
                        path: self.public.path.clone(),
                        language: self.public.language,
                        range: self.public.range,
                        evidence: CodeQuerySemanticEvidence::new(
                            if witness.quality().is_proven() {
                                CodeQuerySemanticProof::Proven
                            } else {
                                CodeQuerySemanticProof::Unproven
                            },
                            if witness.quality().is_complete() && removed_steps == 0 {
                                CodeQuerySemanticCompleteness::Complete
                            } else {
                                CodeQuerySemanticCompleteness::Partial
                            },
                            (removed_steps > 0).then(|| {
                                format!(
                                    "query witness limits omitted at least {removed_steps} step(s)"
                                )
                            }),
                        ),
                        uncertainty: public_uncertainty(witness.uncertainty()),
                        abstained: witness.abstained(),
                        steps,
                        retained_bytes,
                        truncated,
                        omitted_steps_lower_bound: witness
                            .omitted_steps_lower_bound()
                            .saturating_add(removed_steps),
                        alternatives_truncated: witness.alternatives_truncated(),
                        retention_truncated: witness.retention_truncated(),
                    },
                    file: self.file.clone(),
                    byte_span: self.byte_span.clone(),
                }
            })
            .collect();
        (values, truncated_count)
    }
}

impl SemanticTypestateWitnessValue {
    pub(super) fn key(&self) -> &str {
        &self.public.id
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn byte_span(&self) -> std::ops::Range<usize> {
        self.byte_span.clone()
    }

    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        super::CodeQueryResultRef::TypestateWitness {
            id: self.public.id.clone(),
            finding_id: self.public.finding_id.clone(),
            path: self.public.path.clone(),
            range: self.public.range,
        }
    }
}

fn public_finding_kind(
    protocol: &CompiledProtocol,
    kind: &TypestateFindingKind,
) -> CodeQueryTypestateFindingKind {
    match kind {
        TypestateFindingKind::ErrorTransition {
            event, from, to, ..
        } => CodeQueryTypestateFindingKind::ErrorTransition {
            event: protocol
                .event(*event)
                .expect("validated finding event resolves")
                .key()
                .to_string(),
            from_state: state_key(protocol, *from),
            to_state: state_key(protocol, *to),
        },
        TypestateFindingKind::TerminalExpectation {
            expectation,
            actual_states,
            ..
        } => CodeQueryTypestateFindingKind::TerminalExpectation {
            expectation: protocol
                .terminal_expectation(*expectation)
                .expect("validated finding expectation resolves")
                .key()
                .to_string(),
            actual_states: actual_states
                .iter()
                .map(|state| state_key(protocol, *state))
                .collect(),
        },
    }
}

fn state_key(protocol: &CompiledProtocol, state: ProtocolStateId) -> String {
    protocol
        .state_key(state)
        .expect("validated finding state resolves")
        .to_string()
}

fn public_certainty(certainty: TypestateFindingCertainty) -> CodeQueryTypestateCertainty {
    match certainty {
        TypestateFindingCertainty::May => CodeQueryTypestateCertainty::May,
        TypestateFindingCertainty::Must => CodeQueryTypestateCertainty::Must,
        TypestateFindingCertainty::Inconclusive => CodeQueryTypestateCertainty::Inconclusive,
    }
}

fn public_uncertainty(set: TypestateUncertaintySet) -> Vec<CodeQueryTypestateUncertainty> {
    [
        (
            TypestateUncertainty::AmbiguousDispatch,
            CodeQueryTypestateUncertainty::AmbiguousDispatch,
        ),
        (
            TypestateUncertainty::UnknownCall,
            CodeQueryTypestateUncertainty::UnknownCall,
        ),
        (
            TypestateUncertainty::ExternalCall,
            CodeQueryTypestateUncertainty::ExternalCall,
        ),
        (
            TypestateUncertainty::Escape,
            CodeQueryTypestateUncertainty::Escape,
        ),
        (
            TypestateUncertainty::IncompleteAnalysis,
            CodeQueryTypestateUncertainty::IncompleteAnalysis,
        ),
        (
            TypestateUncertainty::UnmatchedEvent,
            CodeQueryTypestateUncertainty::UnmatchedEvent,
        ),
    ]
    .into_iter()
    .filter_map(|(internal, public)| set.contains(internal).then_some(public))
    .collect()
}

fn public_witness_step(
    workspace: &WorkspaceAnalyzer,
    step: brokk_bifrost_flow_api::typestate::finding::TypestateWitnessStep<'_>,
) -> CodeQueryTypestateWitnessStep {
    CodeQueryTypestateWitnessStep {
        kind: map_witness_step_kind(
            step.kind(),
            CodeQueryTypestateWitnessStepKind::Seed,
            |edge_kind| CodeQueryTypestateWitnessStepKind::Edge { edge_kind },
            |return_kind| CodeQueryTypestateWitnessStepKind::EndSummaryGap { return_kind },
        ),
        source: public_program_point_site(workspace, step.source()),
        target: step
            .target()
            .map(|target| public_program_point_site(workspace, target)),
        origin: step
            .origin()
            .map(|origin| public_call_site(workspace, origin)),
        evidence: public_evidence(step.proof(), step.completeness()),
    }
}

fn finding_id(
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    subject: &CodeQueryTypestateSubject,
    site: &SemanticLocator,
    kind: &CodeQueryTypestateFindingKind,
    certainty: TypestateFindingCertainty,
) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.typestate_finding.v2");
    digest.push(protocol.hash().to_string().as_bytes());
    digest.push(subject.class.as_bytes());
    digest.push(subject.identity.as_bytes());
    hash_public_binding_inputs(&mut digest, bindings);
    hash_public_locator(&mut digest, site);
    digest.push(&serde_json::to_vec(kind).expect("public typestate finding kind is serializable"));
    digest.push(match certainty {
        TypestateFindingCertainty::May => b"may",
        TypestateFindingCertainty::Must => b"must",
        TypestateFindingCertainty::Inconclusive => b"inconclusive",
    });
    digest.finish().to_string()
}

fn hash_public_binding_inputs(digest: &mut LengthDelimitedDigest, bindings: &TypestateBindingPlan) {
    let mut fingerprints = Vec::new();
    bindings.for_each_retained_artifact_key(|key| {
        fingerprints.push(key.public_fingerprint());
    });
    fingerprints.sort_unstable();
    fingerprints.dedup();
    for fingerprint in fingerprints {
        digest.push(fingerprint.as_bytes());
    }
}

fn witness_id(finding_id: &str, witness_index: usize, observed_state: Option<&str>) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.typestate_witness.v2");
    digest.push(finding_id.as_bytes());
    digest.push(
        &u64::try_from(witness_index)
            .expect("bounded witness index fits in u64")
            .to_le_bytes(),
    );
    digest.push(observed_state.unwrap_or("").as_bytes());
    digest.finish().to_string()
}
