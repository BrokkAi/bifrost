//! Go outgoing call relations from one selected forward operation.

use brokk_bifrost_analysis::analyzer::operation::SelectedOperationExt;
use brokk_bifrost_analysis::analyzer::operation::go::GoSelectedOperation;

use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationCanonicalTarget, CallRelationCompletion, CallRelationReceiverDisposition,
};

use crate::analyzer::go::GoAnalyzer;
use brokk_bifrost_analysis::analyzer::store_bridge::go_graph::GoGraphStageExt;
use brokk_bifrost_analysis::analyzer::store_bridge::{SelectedStop, open_selected};
use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationDiagnosticPayload, CallRelationFailure, LocatedCallRelationDiagnostic,
};

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_resolution::resolution::model::ResolutionIncompleteReason;

use brokk_bifrost_analysis::analyzer::store::Result;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationProvider;
use brokk_bifrost_core::analyzer::usages::model::{UsageProof, UsageProofAuthority};

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallArgument;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnostic;

use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationDiagnosticCode, CallRelationScanLimit,
};

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationResult;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationWork;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallSite;

use brokk_bifrost_analysis::analyzer::usages::call_relations::is_call_relation_binding;

use brokk_bifrost_analysis::analyzer::usages::call_relations::is_call_relation_unit;

use brokk_bifrost_analysis::analyzer::usages::call_shape::{CallShapeReport, call_shape_for_call};

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSyntaxKind;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::resolution_facts::{ResolutionNamespace, ResolutionSiteKind};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use brokk_bifrost_core::hash::HashSet;

#[cfg(test)]
pub(crate) struct GoNativeCallRelationProvider;

#[cfg(test)]
impl CallRelationProvider for GoNativeCallRelationProvider {
    fn proof_authority(&self) -> brokk_bifrost_core::analyzer::usages::model::UsageProofAuthority {
        brokk_bifrost_core::analyzer::usages::model::UsageProofAuthority::Native
    }

    fn incoming(
        &self,
        _analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        _limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return CallRelationResult {
                cancelled: true,
                proof_authority: UsageProofAuthority::Native,
                ..CallRelationResult::default()
            };
        }
        failed(
            "native_go_incoming_unavailable",
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_go_incoming_unavailable".into(),
                },
            },
            target,
        )
    }

    fn outgoing(
        &self,
        analyzer: &dyn IAnalyzer,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        let fallback = CancellationToken::new();
        let cancellation = cancellation.unwrap_or(&fallback);
        let Some(go) = resolve_analyzer::<GoAnalyzer>(analyzer) else {
            return failed(
                "native_analyzer_unavailable",
                CallRelationDiagnosticPayload::Failure {
                    reason: CallRelationFailure::Upstream {
                        kind: "native_analyzer_unavailable".into(),
                    },
                },
                caller,
            );
        };
        outgoing(
            analyzer,
            go,
            caller,
            limits,
            ReceiverAnalysisBudget::default(),
            cancellation,
        )
    }
}

fn diagnostic(
    kind: &str,
    message: impl Into<LocatedCallRelationDiagnostic>,
    caller: &CodeUnit,
) -> CallRelationDiagnostic {
    CallRelationDiagnostic::analysis_failed(message, caller.fq_name().to_string(), kind.to_owned())
}

fn failed(
    kind: &str,
    message: impl Into<LocatedCallRelationDiagnostic>,
    caller: &CodeUnit,
) -> CallRelationResult {
    CallRelationResult {
        diagnostics: vec![diagnostic(kind, message, caller)],
        proof_authority: UsageProofAuthority::Native,
        ..CallRelationResult::default()
    }
}

/// One collected Go call shape. The full report is retained so
/// `call_wide_positions()` is computed lazily in the emission path only:
/// shapes that resolution never emits a site for pay nothing for it, and
/// no second per-shape vector is stored.
struct GoCallShape {
    report: CallShapeReport,
}

/// Resolve source-backed Go call shapes through one selected Go operation.
/// Exact external proofs classify a target as outside the workspace. The
/// current Rust provider still reports its no-source-unit diagnostic for the
/// same case; keep that completeness behavior aligned until the owner changes
/// the shared contract.
pub(crate) fn outgoing(
    analyzer: &dyn IAnalyzer,
    go: &GoAnalyzer,
    caller: &CodeUnit,
    limits: CallRelationLimits,
    budget: ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
) -> CallRelationResult {
    outgoing_after_open(analyzer, go, caller, limits, budget, cancellation, || {})
        .with_diagnostic_limits(limits)
}

fn outgoing_after_open(
    analyzer: &dyn IAnalyzer,
    go: &GoAnalyzer,
    caller: &CodeUnit,
    limits: CallRelationLimits,
    budget: ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
    after_open: impl FnOnce(),
) -> CallRelationResult {
    let _model_scope =
        match brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::pin_selected_model_snapshot(
            analyzer,
        ) {
            Ok(scope) => scope,
            Err(_) => {
                return failed(
                    "native_stale",
                    CallRelationDiagnosticPayload::Failure {
                        reason: CallRelationFailure::Upstream {
                            kind: "native_stale".into(),
                        },
                    },
                    caller,
                );
            }
        };
    // Every result of this function, including cancellation and failures,
    // comes from the native engine (#6829).
    CallRelationResult {
        proof_authority: UsageProofAuthority::Native,
        ..resolve_outgoing(
            analyzer,
            go,
            caller,
            limits,
            budget,
            cancellation,
            after_open,
        )
    }
}

fn resolve_outgoing(
    analyzer: &dyn IAnalyzer,
    go: &GoAnalyzer,
    caller: &CodeUnit,
    limits: CallRelationLimits,
    budget: ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
    after_open: impl FnOnce(),
) -> CallRelationResult {
    if cancellation.is_cancelled() {
        return CallRelationResult {
            cancelled: true,
            ..CallRelationResult::default()
        };
    }
    if !is_call_relation_unit(caller) {
        return failed(
            "native_caller_not_callable",
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_caller_not_callable".into(),
                },
            },
            caller,
        );
    }
    if limits.max_files == 0 || limits.max_source_bytes == 0 || limits.max_candidates == 0 {
        let mut result = failed(
            "native_call_budget",
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_call_budget".into(),
                },
            },
            caller,
        );
        result.truncated = true;
        result.diagnostics[0].code = if limits.max_files == 0 {
            CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files)
        } else if limits.max_source_bytes == 0 {
            CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes)
        } else {
            CallRelationDiagnosticCode::BudgetExhausted
        };
        result.diagnostics[0].reason_kind = None;
        return result;
    }
    let Some(source) = go.indexed_source(caller.source()) else {
        return failed(
            "native_source_unavailable",
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_source_unavailable".into(),
                },
            },
            caller,
        );
    };
    if source.len() > limits.max_source_bytes {
        let mut result = failed(
            "native_call_budget",
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_call_budget".into(),
                },
            },
            caller,
        );
        result.truncated = true;
        result.diagnostics[0].code =
            CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes);
        result.diagnostics[0].reason_kind = None;
        return result;
    }
    if !go
        .inner
        .source_matches_selected_native_content(caller.source(), &source)
    {
        return failed(
            "native_source_mismatch",
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_source_mismatch".into(),
                },
            },
            caller,
        );
    }
    let Some(caller_range) = go
        .ranges_of(caller)
        .into_iter()
        .min_by_key(|range| range.start_byte)
    else {
        return failed(
            "native_caller_range_unavailable",
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_caller_range_unavailable".into(),
                },
            },
            caller,
        );
    };
    let mut work = CallRelationWork {
        scanned_files: 1,
        scanned_source_bytes: source.len(),
        examined_candidates: 0,
    };
    let session = ResolutionSession::bounded(budget, Some(cancellation));
    let selected = (|| -> Result<SelectedResolutionOperationOutcome<CallRelationResult>> {
        let snapshots = go.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("go") else {
            return Ok(SelectedResolutionOperationOutcome::Unavailable(
                brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionUnavailable::MissingWorkspaceSnapshot {
                    storage_language: "go".to_owned(),
                },
            ));
        };
        let Some(profile) = go.context_profile_for_file(
            &brokk_bifrost_core::path_utils::rel_path_string(caller.source()),
        ) else {
            return Ok(SelectedResolutionOperationOutcome::Unavailable(
                brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionUnavailable::GoContextUnavailable {
                    persisted_relative_path: caller.source().rel_path().to_string_lossy().into_owned(),
                },
            ));
        };
        let Some(context) = go
            .inner
            .analyzer_store()
            .selected_go_context(snapshot, &profile)?
        else {
            return Ok(SelectedResolutionOperationOutcome::Unavailable(
                brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionUnavailable::GoContextUnavailable {
                    persisted_relative_path: caller.source().rel_path().to_string_lossy().into_owned(),
                },
            ));
        };
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let mut operation = match open_selected(
            &go.inner,
            snapshots.as_ref(),
            &languages,
            cancellation,
            |input| {
                input.with_model_authority(super::selected_go_model_overlay(analyzer).map(|overlay| overlay as std::sync::Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedModelAuthority + Send + Sync>))
            },
        )? {
            Ok(operation) => operation,
            Err(SelectedStop::Unavailable(reason)) => {
                return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
            }
            Err(SelectedStop::Stale(reason)) => {
                return Ok(SelectedResolutionOperationOutcome::Stale(reason));
            }
            Err(SelectedStop::Cancelled) => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
                ));
            }
        };
        let operation: &mut dyn GoSelectedOperation<'_> = &mut *operation;
        after_open();
        operation.initialize_go_base_profile(
            &go.native_context_base_profile()
                .expect("outgoing query selected an active Go context"),
        );
        operation.bind_go_context_publication(context.clone());
        let caller_path = brokk_bifrost_core::path_utils::rel_path_string(caller.source());
        let mut selected_imports = operation.go_selected_external_imports(
            context.context_id,
            &caller_path,
            cancellation,
        )?;
        let semantic_model_overlay = analyzer.semantic_model_overlay_read().published();
        let unresolved_imports = operation.go_selected_unresolved_imports(
            context.context_id,
            &caller_path,
            cancellation,
        )?;
        crate::analyzer::go::native_points::append_model_backed_external_imports(
            unresolved_imports,
            semantic_model_overlay.as_deref(),
            cancellation,
            &mut selected_imports,
        );
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
            ));
        }
        let Some(facts) = go
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(caller.source()))
        else {
            return Ok(SelectedResolutionOperationOutcome::Native(failed(
                "native_structural_facts_unavailable",
                CallRelationDiagnosticPayload::Failure {
                    reason: CallRelationFailure::Upstream {
                        kind: "native_structural_facts_unavailable".into(),
                    },
                },
                caller,
            )));
        };
        if facts.source() != source.as_str() {
            return Ok(SelectedResolutionOperationOutcome::Native(failed(
                "native_source_mismatch",
                CallRelationDiagnosticPayload::Failure {
                    reason: CallRelationFailure::Upstream {
                        kind: "native_source_mismatch".into(),
                    },
                },
                caller,
            )));
        }
        let Some(tree) = crate::analyzer::usages::get_definition::go::parse_go_tree(&source) else {
            return Ok(SelectedResolutionOperationOutcome::Native(failed(
                "native_parse_failed",
                CallRelationDiagnosticPayload::Failure {
                    reason: CallRelationFailure::Upstream {
                        kind: "native_parse_failed".into(),
                    },
                },
                caller,
            )));
        };
        let mut shapes = Vec::new();
        let mut seen_call_spans = HashSet::default();
        for (node_id, node) in facts.nodes().iter().enumerate() {
            if cancellation.is_cancelled() || !session.scope_step() {
                break;
            }
            if node.kind != NormalizedKind::Call
                || node.range.start_byte < caller_range.start_byte
                || node.range.end_byte > caller_range.end_byte
            {
                continue;
            }
            let call_id = u32::try_from(node_id).expect("source node ID fits u32");
            let Some(shape) = call_shape_for_call(&facts, caller.source(), call_id, None) else {
                continue;
            };
            if !seen_call_spans
                .insert((shape.outcome.range.start_byte, shape.outcome.range.end_byte))
            {
                continue;
            }
            shapes.push(GoCallShape { report: shape });
        }
        shapes.sort_by_key(|shape| {
            (
                shape.report.outcome.range.start_byte,
                shape.report.outcome.range.end_byte,
            )
        });
        let mut calls_by_callee = HashMap::<(usize, usize), Vec<usize>>::default();
        let mut result = CallRelationResult::default();
        for (index, shape) in shapes.iter().enumerate() {
            if !shape.report.outcome.coverage.is_exact() {
                result.diagnostics.push(diagnostic(
                    "native_call_shape_incomplete",
                    CallRelationDiagnosticPayload::GoShape {
                        coverage: shape.report.outcome.coverage,
                    }
                    .at(caller.source(), Some(shape.report.outcome.range)),
                    caller,
                ));
                continue;
            }
            let Some(callee_range) = shape.report.outcome.callee_range else {
                result.diagnostics.push(diagnostic(
                    "native_call_reference_unavailable",
                    CallRelationDiagnosticPayload::GoStructuredReferenceUnavailable
                        .at(caller.source(), Some(shape.report.outcome.range)),
                    caller,
                ));
                continue;
            };
            calls_by_callee
                .entry((callee_range.start_byte, callee_range.end_byte))
                .or_default()
                .push(index);
        }
        let file = caller.source().clone();
        let mut selected_call_indices = HashSet::default();
        let mut receiver_candidate_calls = Vec::new();
        let mut files = HashSet::default();
        files.insert(file.clone());
        let staged = operation.stage_go_reference_edge_batches_in_files(
            go,
            context.context_id,
            &files,
            brokk_bifrost_resolution::resolution::batch::MAX_REFERENCE_SEEDS_PER_BATCH,
            cancellation,
            &mut SelectedResolutionContextMetrics,
            &mut |_file, source_batch, edge_batch, projections| {
                if edge_batch.generation() != go.inner.project().analysis_generation() {
                    return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                        "Go call batch crossed an analyzer generation",
                    ));
                }
                for (answer_index, answer) in source_batch.answers().iter().enumerate() {
                    if cancellation.is_cancelled() || !session.scope_step() {
                        break;
                    }
                    let Some(metadata) = answer.site_metadata() else {
                        continue;
                    };
                    let Some(call_indices) = calls_by_callee
                        .get(&(metadata.start_byte(), metadata.end_byte()))
                    else {
                        continue;
                    };
                    for &call_index in call_indices {
                        if !selected_call_indices.insert(call_index) {
                            continue;
                        }
                        let Some(owner) = projections[answer_index].reference_owner.as_ref()
                        else {
                            result.diagnostics.push(diagnostic(
                                "native_call_owner_unavailable",
                                CallRelationDiagnosticPayload::GoCanonicalOwnerUnavailable.at(caller.source(), Some(shapes[call_index].report.outcome.range)),
                                caller,
                            ));
                            continue;
                        };
                        if owner != caller {
                            continue;
                        }
                        let binding = answer.answer().binding();
                        // Native diagnostics retain Debug's typed IDs. This
                        // does not establish ordering equivalence between
                        // fresh and incremental stores or across stores;
                        // #9261 owns those remaining identity cases.
                        let completion = answer.answer().call_target_completion();
                        work.examined_candidates = work
                            .examined_candidates
                            .checked_add(binding.targets().len())
                            .expect("call candidate work fits usize");
                        if metadata.site_kind() == ResolutionSiteKind::TypeReference
                            && metadata.namespace() == ResolutionNamespace::Type
                            && binding.completion() == &ResolutionCompletion::Complete
                        {
                            // A call-shaped Go conversion binds to a type, not
                            // to a workspace callable.
                            continue;
                        }
                        let projected_targets = &projections[answer_index].binding_targets;
                        let canonical = projections[answer_index].diagnostic_targets.iter()
                            .map(|(id, target)| (*id, CallRelationCanonicalTarget::from_projection(target)))
                            .collect::<brokk_bifrost_core::hash::HashMap<_, _>>();
                        let project = |id| canonical.get(&id)
                            .expect("every diagnostic semantic has a projection slot").clone();
                        let mut callees = binding
                            .targets()
                            .iter()
                            .zip(projected_targets)
                            .filter_map(|(_, target)| {
                                target
                                    .as_ref()
                                    .filter(|target| {
                                        is_call_relation_binding(
                                            Language::Go,
                                            metadata.site_kind(),
                                            metadata.namespace(),
                                            target,
                                        )
                                    })
                                    .cloned()
                            })
                            .map(|target| (target, UsageProof::Unproven))
                            .collect::<Vec<_>>();
                        callees.sort_by(|left, right| left.0.cmp(&right.0));
                        callees.dedup();
                        if callees.is_empty() {
                            if let Some(site) = workspace_unqualified_call_site(
                                analyzer,
                                caller,
                                &source,
                                &tree,
                                &shapes[call_index],
                                &session,
                                budget,
                                cancellation,
                            ) {
                                result.sites.push(site);
                                continue;
                            }
                            let model_selection = answer.answer().model_member_selection().and_then(|selection| brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::project_native_model_member_selection(selection, cancellation));
                            let exact_external = exact_external_call(
                                analyzer, go,
                                caller,
                                &source,
                                &tree,
                                &shapes[call_index],
                                model_selection.as_deref(),
                                &selected_imports,
                                &session,
                                budget,
                                cancellation,
                            );
                            if exact_external.is_none() {
                                if completion != ResolutionCompletion::Complete {
                                    result.diagnostics.push(diagnostic(
                                        "native_call_resolution_incomplete",
                                        CallRelationDiagnosticPayload::GoIncomplete { completion: CallRelationCompletion::from_resolution(&completion, project), receivers: CallRelationReceiverDisposition::from_resolution(answer.callable_receiver_dispositions(), project) }.at(caller.source(), Some(shapes[call_index].report.outcome.range)),
                                        caller,
                                    ));
                                }
                                receiver_candidate_calls.push((call_index, model_selection.is_none() && binding.targets().is_empty(), diagnostic(
                                    "native_call_target_unavailable",
                                    CallRelationDiagnosticPayload::GoNoWorkspaceTarget { site_kind: metadata.site_kind(), namespace: metadata.namespace(), targets: { let mut targets = binding.targets().iter().copied().map(project).collect::<Vec<_>>(); targets.sort(); targets }, completion: CallRelationCompletion::from_resolution(binding.completion(), project) }.at(caller.source(), Some(shapes[call_index].report.outcome.range)),
                                    caller,
                                )));
                            }
                            // An exact external proof is a complete, known
                            // non-workspace callee; omit it without an error.
                            continue;
                        }
                        if projected_targets.iter().any(Option::is_none)
                            || callees.len() < binding.targets().len()
                        {
                            result.diagnostics.push(diagnostic(
                                "native_call_target_unavailable",
                                CallRelationDiagnosticPayload::GoTargetUnavailable.at(caller.source(), Some(shapes[call_index].report.outcome.range)),
                                caller,
                            ));
                        }
                        if completion != ResolutionCompletion::Complete {
                            result.diagnostics.push(diagnostic(
                                "native_call_resolution_incomplete",
                                CallRelationDiagnosticPayload::GoIncomplete { completion: CallRelationCompletion::from_resolution(&completion, project), receivers: CallRelationReceiverDisposition::from_resolution(answer.callable_receiver_dispositions(), project) }.at(caller.source(), Some(shapes[call_index].report.outcome.range)),
                                caller,
                            ));
                        }
                        if binding.targets().len() > 1 {
                            result.diagnostics.push(CallRelationDiagnostic::new(CallRelationDiagnosticCode::TargetsAmbiguous, CallRelationDiagnosticPayload::GoAmbiguous { targets: { let mut targets = callees.iter().map(|(unit, _)| unit.into()).collect::<Vec<CallRelationCanonicalTarget>>(); targets.sort(); targets } }.at(caller.source(), Some(shapes[call_index].report.outcome.range)), caller.fq_name().to_string()).with_count(binding.targets().len()));
                        }
                        let proof = if binding.targets().len() == 1
                            && completion == ResolutionCompletion::Complete
                            && projected_targets.len() == binding.targets().len()
                            && projected_targets.iter().all(Option::is_some)
                            && callees.len() == binding.targets().len()
                        {
                            UsageProof::Proven
                        } else {
                            UsageProof::Unproven
                        };
                        if callees.len() > limits.max_candidates {
                            result.truncated = true;
                            result.diagnostics.push(CallRelationDiagnostic::new(CallRelationDiagnosticCode::CandidateLimit, CallRelationDiagnosticPayload::GoCandidateBound { limit: limits.max_candidates }.at(caller.source(), Some(shapes[call_index].report.outcome.range)), caller.fq_name().to_string()).with_count(callees.len().saturating_sub(limits.max_candidates)).with_limit(limits.max_candidates));
                        }
                        let shape = &shapes[call_index];
                        let callee_range = shape
                            .report
                            .outcome
                            .callee_range
                            .expect("call candidates have a callee range");
                        let call_wide_positions = shape.report.call_wide_positions();
                        let arguments = shape
                            .report
                            .arguments
                            .iter()
                            .zip(&call_wide_positions)
                            .map(|(argument, &(position, written_position))| CallArgument {
                                range: argument.range,
                                name: argument.name.clone(),
                                position,
                                written_position,
                                formal_index: None,
                                formal_name: None,
                                variadic: false,
                                spread: argument.spread,
                            })
                            .collect::<Vec<_>>();
                        let site_start = result.sites.len();
                        for (callee, _) in callees.into_iter().take(limits.max_candidates) {
                            if !session.scope_step() || cancellation.is_cancelled() {
                                break;
                            }
                            let (kind, receiver) = if callee.declaration_segment_count() > 1 {
                                (CallSyntaxKind::Method, shape.report.outcome.receiver_range)
                            } else {
                                (CallSyntaxKind::Function, None)
                            };
                            result.sites.push(CallSite {
                                file: file.clone(),
                                range: shape.report.outcome.range,
                                callee_range,
                                caller: caller.clone(),
                                callee,
                                kind,
                                proof,
                                receiver,
                                arguments: arguments.clone(),
                            });
                        }
                        // A stop inside this call's candidates leaves it
                        // partly recorded; only finished sites are kept.
                        if session.is_stopped() {
                            result.sites.truncate(site_start);
                        }
                    }
                }
                Ok(())
            },
        )?;
        let summary = match staged {
            SelectedResolutionOperationOutcome::Native(summary) => summary,
            SelectedResolutionOperationOutcome::Cancelled(completion) => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(completion));
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Stale(reason));
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
            }
        };
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
            ));
        }
        // The later phases would report unresolved calls that only a stop
        // left unvisited, so a stopped session skips them. It still ends in
        // `finish_native`, which revalidates the selection: kept sites must
        // not come from a stale selection.
        if !session.is_stopped() && !receiver_candidate_calls.is_empty() {
            let prepared =
                operation.go_file_import_context(context.context_id, &caller_path, cancellation)?;
            for (call_index, unmodeled, unavailable) in receiver_candidate_calls {
                let shape = &shapes[call_index];
                let range = shape
                    .report
                    .outcome
                    .callee_range
                    .expect("selected call has a callee range");
                let site = ResolvedReferenceSite {
                    path: caller_path.clone(),
                    text: source[range.start_byte..range.end_byte].to_owned(),
                    range,
                    focus_start_byte: range.start_byte,
                    focus_end_byte: range.end_byte,
                };
                let proof = if unmodeled {
                    if let brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoPreparedImportContextOutcome::Ready(prepared) = &prepared {
                        let answer = super::native_points::declared_external_receiver_call(
                            operation, (**prepared).clone(), BoundedReceiverQuery {
                                analyzer, file: caller.source(), source: &source, tree: Some(&tree),
                                site: &site, budget: session.remaining_budget().expect("bounded outgoing session"), cancellation: Some(cancellation),
                            },
                        )?;
                        // Each queued call consumes the outgoing request's remaining
                        // allowance; do not reset the budget for the next call.
                        let hook_work = answer.work();
                        session.charge_work(&hook_work);
                        match answer {
                            BoundedResolution::Complete { value, .. } => value,
                            BoundedResolution::Exceeded { limit, .. } => {
                                // Completed nested work can fit exactly. The
                                // refused step still stops the outgoing session.
                                session.mark_exceeded(limit);
                                break;
                            }
                            BoundedResolution::Unavailable { .. } => {
                                result.truncated = true;
                                None
                            }
                            BoundedResolution::Cancelled { .. } => {
                                result.cancelled = true;
                                break;
                            }
                        }
                    } else { None }
                } else {
                    None
                };
                if let Some(proof) = proof {
                    result.diagnostics.push(diagnostic(
                        "native_call_resolution_incomplete",
                        CallRelationDiagnosticPayload::GoExternalReceiver {
                            target: proof.canonical_callee().to_string(),
                        },
                        caller,
                    ));
                } else {
                    result.diagnostics.push(unavailable);
                }
            }
        }
        let stopped = session.is_stopped() || result.cancelled;
        for (index, shape) in shapes.iter().enumerate() {
            if !stopped
                && shape.report.outcome.coverage.is_exact()
                && shape.report.outcome.callee_range.is_some()
                && !selected_call_indices.contains(&index)
            {
                if exact_external_call(
                    analyzer,
                    go,
                    caller,
                    &source,
                    &tree,
                    shape,
                    None,
                    &selected_imports,
                    &session,
                    budget,
                    cancellation,
                )
                .is_some()
                {
                    continue;
                }
                if let Some(site) = workspace_unqualified_call_site(
                    analyzer,
                    caller,
                    &source,
                    &tree,
                    shape,
                    &session,
                    budget,
                    cancellation,
                ) {
                    result.sites.push(site);
                    continue;
                }
                result.diagnostics.push(diagnostic(
                    "native_call_reference_unavailable",
                    CallRelationDiagnosticPayload::GoSelectedReferenceUnavailable
                        .at(caller.source(), shape.report.outcome.callee_range),
                    caller,
                ));
            }
        }
        let completion = summary
            .completion()
            .combine(summary.reference_enumeration_completion());
        match operation.finish_native(summary, &completion, cancellation)? {
            SelectedResolutionOperationOutcome::Native(_) => {}
            SelectedResolutionOperationOutcome::Cancelled(_) => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
                ));
            }
            SelectedResolutionOperationOutcome::Stale(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Stale(reason));
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
            }
        }
        result
            .sites
            .sort_by(|a, b| (a.range.start_byte, &a.callee).cmp(&(b.range.start_byte, &b.callee)));
        result.sites.dedup();
        result.diagnostics.sort();
        result.diagnostics.dedup();
        Ok(SelectedResolutionOperationOutcome::Native(result))
    })();
    let (status, selected) = session.finish_keeping(selected);
    let mut result = match status {
        BoundedResolution::Cancelled { .. } => CallRelationResult {
            cancelled: true,
            ..CallRelationResult::default()
        },
        BoundedResolution::Exceeded { limit, work } => {
            let mut failure = failed(
                "native_call_budget",
                CallRelationDiagnosticPayload::GoBudget { limit, work },
                caller,
            );
            failure.diagnostics[0].code = CallRelationDiagnosticCode::BudgetExhausted;
            failure.diagnostics[0].reason_kind = None;
            CallRelationResult::budget_stopped(selected, failure)
        }
        BoundedResolution::Unavailable { .. } => {
            let mut result = failed(
                "native_input_unavailable",
                CallRelationDiagnosticPayload::Failure {
                    reason: CallRelationFailure::InputUnavailable,
                },
                caller,
            );
            result.truncated = true;
            result
        }
        BoundedResolution::Complete { .. } => match selected {
            Err(_error) => failed(
                "native_store_error",
                CallRelationDiagnosticPayload::Failure {
                    reason: CallRelationFailure::StoreError,
                },
                caller,
            ),
            Ok(outcome) => match outcome {
                SelectedResolutionOperationOutcome::Native(result) => result,
                SelectedResolutionOperationOutcome::Unavailable(reason) => failed(
                    "native_unavailable",
                    CallRelationDiagnosticPayload::NativeUnavailable {
                        reason: (&reason).into(),
                    },
                    caller,
                ),
                SelectedResolutionOperationOutcome::Stale(reason) => failed(
                    "native_stale",
                    CallRelationDiagnosticPayload::NativeStale {
                        reason: (&reason).into(),
                    },
                    caller,
                ),
                SelectedResolutionOperationOutcome::Cancelled(_) => CallRelationResult {
                    cancelled: true,
                    ..CallRelationResult::default()
                },
            },
        },
    };
    result.work = work;
    if cancellation.is_cancelled() {
        result.sites.clear();
        result.cancelled = true;
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn exact_external_call(
    analyzer: &dyn IAnalyzer,
    go: &GoAnalyzer,
    caller: &CodeUnit,
    source: &str,
    tree: &tree_sitter::Tree,
    shape: &GoCallShape,
    model_selection: Option<&brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::ProjectedNativeModelMemberSelection>,
    selected_imports: &[brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedExternalImport],
    session: &ResolutionSession,
    budget: ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
) -> Option<ExactExternalCallProof> {
    let range = shape.report.outcome.callee_range?;
    if range.end_byte > source.len() || range.start_byte > range.end_byte {
        return None;
    }
    let site = ResolvedReferenceSite {
        path: brokk_bifrost_core::path_utils::rel_path_string(caller.source()),
        text: source[range.start_byte..range.end_byte].to_owned(),
        range,
        focus_start_byte: range.start_byte,
        focus_end_byte: range.end_byte,
    };
    let query = BoundedReceiverQuery {
        analyzer,
        file: caller.source(),
        source,
        tree: Some(tree),
        site: &site,
        budget,
        cancellation: Some(cancellation),
    };
    let selector = brokk_bifrost_go::references::go_selector_descriptor(tree.root_node(), &site);
    if let Some(selector) = selector.as_ref()
        && matches!(selector.base.kind(), "identifier" | "package_identifier")
        && selector.focus_segment == 1
    {
        for selected in selected_imports {
            if let Some((_, Some(proof), _, _)) = crate::analyzer::usages::get_definition::go::go_native_external_package_member_resolution(
                    query,
                    go,
                    session,
                    analyzer.semantic_model_overlay_read().published(),
                    selected,
                )
            {
                return Some(proof);
            }
        }
    }
    let selection = model_selection?;
    let descriptor = super::model_receiver::transient_selection(query, selection)?;
    let super::model_receiver::GoModelReceiverSelection::Handled(selected) =
        super::model_receiver::go_selected_model_receiver_call(
            query,
            Some(selection),
            &descriptor,
            session,
        )
    else {
        return None;
    };
    // Only a proved, fully prepared external route can suppress native
    // incompleteness diagnostics. Promoted model storage remains open.
    selected
        .proof
        .filter(|proof| selected.reasons.is_empty() && proof.dispatch_extensibility().is_some())
}

#[allow(clippy::too_many_arguments)]
fn workspace_unqualified_call_site(
    analyzer: &dyn IAnalyzer,
    caller: &CodeUnit,
    source: &str,
    tree: &tree_sitter::Tree,
    shape: &GoCallShape,
    session: &ResolutionSession,
    budget: ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
) -> Option<CallSite> {
    let callee_range = shape.report.outcome.callee_range?;
    let text = source.get(callee_range.start_byte..callee_range.end_byte)?;
    let site = ResolvedReferenceSite {
        path: brokk_bifrost_core::path_utils::rel_path_string(caller.source()),
        text: text.to_owned(),
        range: callee_range,
        focus_start_byte: callee_range.start_byte,
        focus_end_byte: callee_range.end_byte,
    };
    let resolution =
        crate::analyzer::usages::get_definition::go::go_native_workspace_unqualified_call_resolution(
            BoundedReceiverQuery {
                analyzer,
                file: caller.source(),
                source,
                tree: Some(tree),
                site: &site,
                budget,
                cancellation: Some(cancellation),
            },
            session,
        )?;
    if resolution.status != DefinitionLookupStatus::Resolved {
        return None;
    }
    let [callee] = resolution.definitions.as_slice() else {
        return None;
    };
    if !callee.is_function() {
        return None;
    }
    let callee = callee.clone();
    let call_wide_positions = shape.report.call_wide_positions();
    let arguments = shape
        .report
        .arguments
        .iter()
        .zip(&call_wide_positions)
        .map(|(argument, &(position, written_position))| CallArgument {
            range: argument.range,
            name: argument.name.clone(),
            position,
            written_position,
            formal_index: None,
            formal_name: None,
            variadic: false,
            spread: argument.spread,
        })
        .collect();
    Some(CallSite {
        file: caller.source().clone(),
        range: shape.report.outcome.range,
        callee_range,
        caller: caller.clone(),
        callee,
        kind: CallSyntaxKind::Function,
        proof: UsageProof::Proven,
        receiver: None,
        arguments,
    })
}

#[cfg(test)]
mod tests {

    use crate::analyzer::go::native_outgoing::*;

    use brokk_bifrost_analysis::analyzer::usages::call_shape::CallShapeOutcome;
    use brokk_bifrost_core::analyzer::model::Range;
    use brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage;

    use crate::inline_project::InlineTestProject;

    fn fixture() -> (
        crate::inline_project::BuiltInlineTestProject,
        GoAnalyzer,
        CodeUnit,
    ) {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file(
                "model/model.go",
                "package model\ntype Widget struct{}\nfunc Target() {}\nfunc (Widget) Method() {}\n",
            )
            .file(
                "client/use.go",
                "package client\nimport (\"example.test/calls/model\"; \"os\")\nfunc Caller(w model.Widget, f *os.File) { model.Target(); w.Method(); model.Widget.Method(w); model.Widget(w); len([]int{}); f.Close(); }\n",
            )
            .build();
        let go = GoAnalyzer::new(fixture.project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        let caller = go
            .declarations(&fixture.file("client/use.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Caller")
            .expect("caller declaration");
        (fixture, go, caller)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9163: Go outgoing republish after selected open mixed the operation and projection models"
    )]
    fn outgoing_answer_keeps_model_snapshot_after_republish() {
        use brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem;
        use std::sync::Arc;
        let source = "package client\nimport (\"sync\"; \"os\")\ntype Local struct { once sync.Once }\nfunc (l *Local) Method() {}\nfunc Caller(l *Local) { l.Method(); l.once.Do(func() {}); os.Open(\"x\") }\n";
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file("client/use.go", source)
            .build();
        let workspace = fixture
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let go = resolve_analyzer::<GoAnalyzer>(analyzer).expect("Go delegate");
        crate::analyzer::go::persist_live_go_sources_for_test(go);
        let _catalog =
            crate::analyzer::go::native_points::activate_receiver_models_for_test(analyzer);
        let selected = analyzer
            .active_semantic_model_snapshot()
            .expect("activated models");
        let overlay = analyzer
            .semantic_model_overlay_read()
            .published()
            .expect("activated overlay");
        let expected_key = brokk_bifrost_analysis::analyzer::ReadKey::Models(
            brokk_bifrost_analysis::analyzer::semantic::StableDigest::sha256(
                selected.active_models().active_model_set_hash(),
            ),
        );
        let caller = go
            .declarations(&fixture.file("client/use.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Caller")
            .unwrap();
        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 1,
            max_source_bytes: 32_768,
            max_candidates: 16,
        };
        let cancellation = CancellationToken::new();
        let baseline = outgoing(
            analyzer,
            go,
            &caller,
            limits,
            ReceiverAnalysisBudget::default(),
            &cancellation,
        );
        assert!(
            baseline
                .sites
                .iter()
                .any(|site| site.callee.identifier() == "Method"),
            "workspace receiver method must survive model-backed outgoing selection: {:?}",
            baseline.sites
        );
        let ledger = Arc::new(brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger::new());
        let _ledger_scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_read_ledger(
            analyzer,
            Arc::clone(&ledger),
        );
        let republished = outgoing_after_open(
            analyzer,
            go,
            &caller,
            limits,
            ReceiverAnalysisBudget::default(),
            &cancellation,
            || {
                assert!(workspace.invalidate_dependency_pack_state(&[DependencyPackEcosystem::Go]));
                assert!(Arc::ptr_eq(
                    analyzer
                        .active_query_semantic_model_snapshot()
                        .expect("pinned selection")
                        .expect("active model snapshot")
                        .semantic_model_overlay()
                        .expect("pinned overlay"),
                    &overlay
                ));
            },
        );
        assert_eq!(
            format!("{:?}", republished.sites),
            format!("{:?}", baseline.sites)
        );
        assert_eq!(
            format!("{:?}", republished.diagnostics),
            format!("{:?}", baseline.diagnostics)
        );
        assert_eq!(republished.caller_inventory, baseline.caller_inventory);
        assert_eq!(republished.truncated, baseline.truncated);
        assert_eq!(republished.cancelled, baseline.cancelled);
        assert_eq!(republished.proof_authority, baseline.proof_authority);
        let model_keys: Vec<_> = ledger
            .keys()
            .into_iter()
            .filter(|key| matches!(key, brokk_bifrost_analysis::analyzer::ReadKey::Models(_)))
            .collect();
        assert_eq!(model_keys, [expected_key]);
        drop(_ledger_scope);
        assert!(analyzer.semantic_model_overlay_read().published().is_none());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6811: Go reverse search and outgoing calls read participation without a base profile"
    )]
    fn native_outgoing_excludes_build_ignored_sibling_method() {
        let Some((fixture, go)) = crate::analyzer::go::build_constrained_sibling_fixture_for_test(
            "package workerprofile\n\nfunc Invoke(s *Service) { s.Run() }\n",
        ) else {
            return;
        };
        let caller = go
            .declarations(&fixture.file("service.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Invoke")
            .expect("caller declaration");
        let result = GoNativeCallRelationProvider.outgoing(
            &go,
            &caller,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 4,
                max_source_bytes: 32_768,
                max_candidates: 16,
            },
            None,
        );
        assert!(!result.cancelled && !result.truncated, "{result:?}");
        assert!(result.diagnostics.is_empty(), "{result:?}");
        let [site] = result.sites.as_slice() else {
            panic!("one call to the participating method: {result:?}");
        };
        assert_eq!(site.callee.identifier(), "Run");
        assert_eq!(site.callee.source(), &fixture.file("service_linux.go"));
        assert_eq!(site.kind, CallSyntaxKind::Method);
        assert_eq!(site.proof, UsageProof::Proven);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "06027e7e1d56: exact-fit Go receiver Exceeded left no budget refusal"
    )]
    fn native_outgoing_retains_exact_fit_receiver_budget_refusal() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;

        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file(
                "client.go",
                "package client\nimport \"os\"\nfunc Caller(f *os.File) { f.Close() }\n",
            )
            .build();
        let go = GoAnalyzer::new(fixture.project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        let caller = go
            .declarations(&fixture.file("client.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Caller")
            .expect("caller declaration");
        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 1,
            max_source_bytes: go.indexed_source(caller.source()).unwrap().len(),
            max_candidates: 16,
        };
        let run = |budget| outgoing(&go, &go, &caller, limits, budget, &CancellationToken::new());
        let limited = run(ReceiverAnalysisBudget {
            max_resolution_rounds: 0,
            ..ReceiverAnalysisBudget::default()
        });
        assert_eq!(limited.work.scanned_source_bytes, limits.max_source_bytes);
        assert!(limited.truncated, "{limited:?}");
        assert!(
            limited.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == CallRelationDiagnosticCode::BudgetExhausted
                    && matches!(
                        &diagnostic.facts.payload,
                        CallRelationDiagnosticPayload::GoBudget {
                            limit: ReceiverBudgetLimit::ResolutionRounds,
                            work,
                        } if work.resolution_rounds == 0
                    )
            }),
            "{limited:?}"
        );

        let retried = run(ReceiverAnalysisBudget::default());
        assert!(!retried.truncated, "{retried:?}");
        assert!(
            retried.diagnostics.iter().any(|diagnostic| {
                matches!(
                    &diagnostic.facts.payload,
                    CallRelationDiagnosticPayload::GoExternalReceiver { target }
                        if target == "os.File.Close"
                )
            }),
            "{retried:?}"
        );
    }

    #[test]
    fn native_outgoing_projects_workspace_calls_and_omits_conversions() {
        let (_fixture, go, caller) = fixture();
        let _catalog = crate::analyzer::go::native_points::activate_receiver_models_for_test(&go);
        let overlay = go
            .semantic_model_overlay_read()
            .published()
            .expect("activated receiver models");
        let result = GoNativeCallRelationProvider.outgoing(
            &go,
            &caller,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 1,
                max_source_bytes: 32_768,
                max_candidates: 16,
            },
            None,
        );
        assert!(!result.cancelled && !result.truncated, "{result:?}");
        assert_eq!(
            result
                .sites
                .iter()
                .map(|site| site.callee.identifier())
                .collect::<Vec<_>>(),
            ["Target", "Method", "Method"],
            "method expressions bind to the method, conversions do not become callees: {result:?}"
        );
        assert_eq!(
            result
                .sites
                .iter()
                .map(|site| (
                    (site.range.start_byte, site.range.end_byte),
                    (site.callee_range.start_byte, site.callee_range.end_byte),
                ))
                .collect::<Vec<_>>(),
            [
                ((99, 113), (105, 111)),
                ((115, 125), (117, 123)),
                ((127, 149), (140, 146))
            ],
            "native Go call and callee spans must preserve the structured source sites"
        );
        assert!(
            result
                .sites
                .iter()
                .all(|site| site.proof == UsageProof::Proven)
        );
        assert_eq!(
            result
                .sites
                .iter()
                .map(|site| site.kind)
                .collect::<Vec<_>>(),
            [
                CallSyntaxKind::Function,
                CallSyntaxKind::Method,
                CallSyntaxKind::Method,
            ],
            "bound methods and method expressions retain their syntax kind: {result:?}"
        );
        assert!(
            result.sites[0].receiver.is_none(),
            "a package qualifier is not a receiver: {result:?}"
        );
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic
                    .reason_kind
                    .as_deref()
                    .is_some_and(|kind| kind.contains("incomplete") || kind.contains("unavailable"))
            }),
            "an unsupported Go builtin remains explicitly incomplete: {result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.reason_kind.as_deref()
                    != Some("native_call_resolution_incomplete")),
            "the builtin's return projection must not add a call-target diagnostic: {result:?}"
        );
        let source = go
            .indexed_source(caller.source())
            .expect("indexed caller source");
        let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(&source)
            .expect("parse caller source");
        let mut model_backed_imports = Vec::new();
        crate::analyzer::go::native_points::append_model_backed_external_imports(
            ["os".to_owned()],
            Some(&overlay),
            &CancellationToken::new(),
            &mut model_backed_imports,
        );
        let external_call = GoCallShape {
            report: CallShapeReport {
                outcome: CallShapeOutcome {
                    id: String::new(),
                    site_id: String::new(),
                    site_ast_id: String::new(),
                    file: caller.source().clone(),
                    range: Range {
                        start_byte: 182,
                        end_byte: 191,
                        start_line: 3,
                        end_line: 3,
                    },
                    callee_range: Some(Range {
                        start_byte: 184,
                        end_byte: 189,
                        start_line: 3,
                        end_line: 3,
                    }),
                    callee_name: None,
                    receiver_range: Some(Range {
                        start_byte: 182,
                        end_byte: 183,
                        start_line: 3,
                        end_line: 3,
                    }),
                    call_kind:
                        brokk_bifrost_core::analyzer::structural::callable::CallKind::Function,
                    coverage: CallShapeCoverage::Exact,
                    callee_name_fixed_by_method_syntax: false,
                    callee_provenance: None,
                },
                groups: Vec::new(),
                arguments: Vec::new(),
            },
        };
        let range = external_call.report.outcome.callee_range.unwrap();
        let site = ResolvedReferenceSite {
            path: brokk_bifrost_core::path_utils::rel_path_string(caller.source()),
            text: source[range.start_byte..range.end_byte].to_owned(),
            range,
            focus_start_byte: range.start_byte,
            focus_end_byte: range.end_byte,
        };
        let selected =
            crate::analyzer::go::native_points::resolve_go_definition_with_evidence_bounded(
                BoundedReceiverQuery {
                    analyzer: &go,
                    file: caller.source(),
                    source: &source,
                    tree: Some(&tree),
                    site: &site,
                    budget: ReceiverAnalysisBudget::default(),
                    cancellation: None,
                },
                || {},
            );
        let brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Complete {
            value: selected,
            ..
        } = selected
        else {
            panic!("native selected model receiver")
        };
        let exact_proof = exact_external_call(
            &go,
            &go,
            &caller,
            &source,
            &tree,
            &external_call,
            selected.model_member_selection.as_deref(),
            &model_backed_imports,
            &ResolutionSession::unbounded(),
            ReceiverAnalysisBudget::default(),
            &CancellationToken::new(),
        )
        .expect("the model-backed os import proves f.Close as external");
        assert_eq!(exact_proof.canonical_callee(), "os.File.Close");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6825: Go outgoing calls reported Complete-empty for a method declared in another file than its receiver type"
    )]
    fn native_outgoing_resolves_cross_file_receiver_method() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file(
                "service.go",
                "package service\ntype Service struct{}\nfunc Invoke(s *Service) { s.Run() }\n",
            )
            .file("method.go", "package service\nfunc (s *Service) Run() {}\n")
            .build();
        let go = GoAnalyzer::new(fixture.project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        let caller = go
            .declarations(&fixture.file("service.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Invoke")
            .expect("caller");
        let result = GoNativeCallRelationProvider.outgoing(
            &go,
            &caller,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 4,
                max_source_bytes: 32_768,
                max_candidates: 16,
            },
            None,
        );
        assert_eq!(result.proof_authority, UsageProofAuthority::Native);
        assert!(result.diagnostics.is_empty(), "{result:#?}");
        let [site] = result.sites.as_slice() else {
            panic!("one cross-file method target: {result:#?}")
        };
        assert_eq!(site.callee.source(), &fixture.file("method.go"));
        assert_eq!(site.callee.identifier(), "Run");
        assert_eq!(site.proof, UsageProof::Proven);
    }

    #[test]
    fn native_outgoing_binds_same_package_calls_from_source_inventory() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file(
                "main.go",
                "package main\nfunc Caller() { go writePointer(&Cell{}) }\n",
            )
            .file(
                "helper.go",
                "package main\ntype Cell struct {}\nfunc writePointer(cell *Cell) {}\n",
            )
            .build();
        let go = GoAnalyzer::new(fixture.project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        let caller = go
            .declarations(&fixture.file("main.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Caller")
            .expect("caller declaration");

        let result = GoNativeCallRelationProvider.outgoing(
            &go,
            &caller,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 2,
                max_source_bytes: 32_768,
                max_candidates: 16,
            },
            None,
        );

        assert!(result.diagnostics.is_empty(), "{result:#?}");
        let [site] = result.sites.as_slice() else {
            panic!("one same-package call relation: {result:#?}");
        };
        assert_eq!(
            site.callee.fq_name().to_string(),
            "example.test/calls.writePointer"
        );
        assert_eq!(site.kind, CallSyntaxKind::Function);
        assert_eq!(site.proof, UsageProof::Proven);
    }
}
