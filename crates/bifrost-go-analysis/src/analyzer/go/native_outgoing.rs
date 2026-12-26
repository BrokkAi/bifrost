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
    let effective_cancellation = go
        .effective_query_cancellation(Some(cancellation))
        .unwrap_or_else(|| cancellation.clone());
    let cancellation = &effective_cancellation;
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
        let mut selected_imports = match operation.go_selected_external_imports(
            context.context_id,
            &caller_path,
            cancellation,
        ) {
            Ok(imports) => imports,
            Err(error) if error.is_cancelled() => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
                ));
            }
            Err(error) => return Err(error),
        };
        let semantic_model_overlay = analyzer.semantic_model_overlay_read().published();
        let unresolved_imports = match operation.go_selected_unresolved_imports(
            context.context_id,
            &caller_path,
            cancellation,
        ) {
            Ok(imports) => imports,
            Err(error) if error.is_cancelled() => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
                ));
            }
            Err(error) => return Err(error),
        };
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
                if matches!(
                    callee_at_range(&tree, shape.report.outcome.range),
                    Some(GoCallee::TypeLiteral)
                ) {
                    continue;
                }
                if invokes_function_literal(&tree, shape.report.outcome.range) {
                    // The callee is the literal written here. Its body lies in
                    // the caller's range and the resolver gives its references
                    // the caller as owner, so this loop already reports every
                    // call the literal makes.
                    continue;
                }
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

        // A single callee token can have answers in several namespaces and batches.
        struct CallAnswer {
            site_kind: ResolutionSiteKind,
            namespace: ResolutionNamespace,
            binding: brokk_bifrost_resolution::resolution::model::ResolutionAnswer,
            completion: ResolutionCompletion,
            projected_targets: Vec<Option<CodeUnit>>,
            canonical: HashMap<SemanticId, CallRelationCanonicalTarget>,
            receivers: Vec<CallRelationReceiverDisposition>,
            model_selection: Option<Box<ProjectedNativeModelMemberSelection>>,
        }
        impl CallAnswer {
            fn complete(&self) -> bool {
                self.completion == ResolutionCompletion::Complete
                    && self.binding.completion() == &ResolutionCompletion::Complete
            }
            fn neutral(&self) -> bool {
                self.complete() && self.binding.targets().is_empty()
            }
        }
        #[derive(Default)]
        struct SelectedCall {
            missing_owner: bool,
            owned: Vec<CallAnswer>,
        }
        // An entry with neither a missing owner nor an owned answer belongs to another caller.
        let mut selected_call_indices = std::collections::BTreeMap::<usize, SelectedCall>::new();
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
                    let Some(call_indices) =
                        calls_by_callee.get(&(metadata.start_byte(), metadata.end_byte()))
                    else {
                        continue;
                    };
                    for &call_index in call_indices {
                        let selected = selected_call_indices.entry(call_index).or_default();
                        let Some(owner) = projections[answer_index].reference_owner.as_ref() else {
                            selected.missing_owner = true;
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
                        let projected_targets = &projections[answer_index].binding_targets;
                        let canonical = projections[answer_index]
                            .diagnostic_targets
                            .iter()
                            .map(|(id, target)| {
                                (*id, CallRelationCanonicalTarget::from_projection(target))
                            })
                            .collect::<brokk_bifrost_core::hash::HashMap<_, _>>();
                        let project = |id| {
                            canonical
                                .get(&id)
                                .expect("every diagnostic semantic has a projection slot")
                                .clone()
                        };

                        assert_eq!(
                            binding.targets().len(),
                            projected_targets.len(),
                            "every binding target has a projection slot"
                        );
                        selected.owned.push(CallAnswer {
                            site_kind: metadata.site_kind(),
                            namespace: metadata.namespace(),
                            binding: binding.clone(),
                            completion,
                            projected_targets: projected_targets.clone(),
                            receivers: CallRelationReceiverDisposition::from_resolution(
                                answer.callable_receiver_dispositions(),
                                project,
                            ),
                            canonical,
                            model_selection: answer.answer().model_member_selection().and_then(
                                |selection| {
                                    project_native_model_member_selection(selection, cancellation)
                                },
                            ),
                        });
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

        'calls: for (&call_index, selected) in &mut selected_call_indices {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
                ));
            }
            // A stopped session admits no more work; the calls already
            // decided are kept as a partial result.
            if session.is_stopped() {
                break;
            }
            // An answer without an owner may belong to this caller, so another
            // answer for the same token does not settle it.
            if selected.missing_owner {
                result.diagnostics.push(diagnostic(
                    "native_call_owner_unavailable",
                    CallRelationDiagnosticPayload::GoCanonicalOwnerUnavailable.at(
                        caller.source(),
                        Some(shapes[call_index].report.outcome.range),
                    ),
                    caller,
                ));
            }
            if selected.owned.is_empty() {
                continue;
            }

            // Complete empty answers contribute no targets. All other answers
            // must name one and the same type before we can omit this call as
            // a conversion; several types are an ambiguity to report.
            let named = selected.owned.iter().position(|answer| !answer.neutral());
            if let Some(named) = named
                && let [type_id] = selected.owned[named].binding.targets()
                && selected.owned.iter().all(|answer| {
                    answer.neutral()
                        || (answer.complete()
                            && answer.binding.targets() == [*type_id]
                            && match &answer.projected_targets[0] {
                                Some(unit) => unit.is_class() || go.inner.is_type_alias(unit),
                                None => {
                                    predeclared_namespace(&*operation, *type_id)
                                        == Some(ResolutionNamespace::Type)
                                }
                            })
                })
            {
                continue;
            }
            let first = named.unwrap_or(0);
            // Type parameters are lexical declarations without a workspace unit.
            // Only consult the token when no competing binding could be hidden.
            let targets = selected.owned[first].binding.targets();
            let may_be_parameter = match targets {
                [] => selected.owned[first].neutral(),
                [id] if predeclared_namespace(&*operation, *id).is_none() => {
                    selected.owned.iter().all(|answer| {
                        answer.neutral()
                            || (answer.complete()
                                && answer.binding.targets() == targets
                                && answer.projected_targets[0].is_none())
                    })
                }
                _ => false,
            };
            if may_be_parameter
                && !session.is_stopped()
                && !result.cancelled
                && let Some(token) =
                    unqualified_callee_token(&tree, shapes[call_index].report.outcome.range)
            {
                let names_parameter = !cancellation.is_cancelled()
                    && names_type_parameter(&mut *operation, &file, token, cancellation)?;
                // A cancelled lookup answers false, which proves nothing.
                if cancellation.is_cancelled() {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
                    ));
                }
                if names_parameter {
                    continue;
                }
            }
            // Every answer that names something is checked, since a later one
            // may state a target or a gap that the first does not. Answers that
            // disagree prove no target.
            let mut answers = std::mem::take(&mut selected.owned);
            if named.is_some() {
                answers.retain(|answer| !answer.neutral());
            } else {
                answers.truncate(1);
            }
            let contested = answers.iter().any(|answer| {
                !answer.complete() || answer.binding.targets() != answers[0].binding.targets()
            }) && answers.len() > 1;
            for CallAnswer {
                site_kind,
                namespace,
                binding,
                completion,
                projected_targets,
                canonical,
                receivers,
                model_selection,
            } in answers
            {
                if session.is_stopped() {
                    break 'calls;
                }
                let project = |id| {
                    canonical
                        .get(&id)
                        .expect("every diagnostic semantic has a projection slot")
                        .clone()
                };
                let mut callees = binding
                    .targets()
                    .iter()
                    .zip(&projected_targets)
                    .filter_map(|(_, target)| {
                        target
                            .as_ref()
                            .filter(|target| {
                                is_call_relation_binding(Language::Go, site_kind, namespace, target)
                            })
                            .cloned()
                    })
                    .map(|target| (target, UsageProof::Unproven))
                    .collect::<Vec<_>>();
                callees.sort_by(|left, right| left.0.cmp(&right.0));
                callees.dedup();
                if callees.is_empty() {
                    if completion == ResolutionCompletion::Complete
                        && binds_predeclared_function(&*operation, binding.targets())
                    {
                        // The language supplies this function, so the
                        // call has no workspace callee. Calls in its
                        // arguments are separate shapes.
                        continue;
                    }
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
                    let external = external_call(
                        analyzer,
                        go,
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
                    if !matches!(external, Some(ExternalCall::Exact)) {
                        if completion != ResolutionCompletion::Complete {
                            result.diagnostics.push(diagnostic(
                                "native_call_resolution_incomplete",
                                CallRelationDiagnosticPayload::GoIncomplete {
                                    completion: CallRelationCompletion::from_resolution(
                                        &completion,
                                        project,
                                    ),
                                    receivers,
                                }
                                .at(
                                    caller.source(),
                                    Some(shapes[call_index].report.outcome.range),
                                ),
                                caller,
                            ));
                        }
                        // A stop may have left the callee unread, so
                        // it is no evidence of a missing target.
                        if session.is_stopped() {
                            continue;
                        }
                        result.diagnostics.push(
                            if let Some(ExternalCall::OpenReceiver(target)) = external {
                                diagnostic(
                                    "native_call_resolution_incomplete",
                                    CallRelationDiagnosticPayload::GoExternalReceiver { target },
                                    caller,
                                )
                            } else {
                                diagnostic(
                                    "native_call_target_unavailable",
                                    CallRelationDiagnosticPayload::GoNoWorkspaceTarget {
                                        site_kind,
                                        namespace,
                                        targets: {
                                            let mut targets = binding
                                                .targets()
                                                .iter()
                                                .copied()
                                                .map(project)
                                                .collect::<Vec<_>>();
                                            targets.sort();
                                            targets
                                        },
                                        completion: CallRelationCompletion::from_resolution(
                                            binding.completion(),
                                            project,
                                        ),
                                    }
                                    .at(
                                        caller.source(),
                                        Some(shapes[call_index].report.outcome.range),
                                    ),
                                    caller,
                                )
                            },
                        );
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
                        CallRelationDiagnosticPayload::GoTargetUnavailable.at(
                            caller.source(),
                            Some(shapes[call_index].report.outcome.range),
                        ),
                        caller,
                    ));
                }
                if completion != ResolutionCompletion::Complete {
                    result.diagnostics.push(diagnostic(
                        "native_call_resolution_incomplete",
                        CallRelationDiagnosticPayload::GoIncomplete {
                            completion: CallRelationCompletion::from_resolution(
                                &completion,
                                project,
                            ),
                            receivers,
                        }
                        .at(
                            caller.source(),
                            Some(shapes[call_index].report.outcome.range),
                        ),
                        caller,
                    ));
                }
                if binding.targets().len() > 1 {
                    result.diagnostics.push(
                        CallRelationDiagnostic::new(
                            CallRelationDiagnosticCode::TargetsAmbiguous,
                            CallRelationDiagnosticPayload::GoAmbiguous {
                                targets: {
                                    let mut targets = callees
                                        .iter()
                                        .map(|(unit, _)| unit.into())
                                        .collect::<Vec<CallRelationCanonicalTarget>>(
                                    );
                                    targets.sort();
                                    targets
                                },
                            }
                            .at(
                                caller.source(),
                                Some(shapes[call_index].report.outcome.range),
                            ),
                            caller.fq_name().to_string(),
                        )
                        .with_count(binding.targets().len()),
                    );
                }
                let proof = if !contested
                    && binding.targets().len() == 1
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
                    result.diagnostics.push(
                        CallRelationDiagnostic::new(
                            CallRelationDiagnosticCode::CandidateLimit,
                            CallRelationDiagnosticPayload::GoCandidateBound {
                                limit: limits.max_candidates,
                            }
                            .at(
                                caller.source(),
                                Some(shapes[call_index].report.outcome.range),
                            ),
                            caller.fq_name().to_string(),
                        )
                        .with_count(callees.len().saturating_sub(limits.max_candidates))
                        .with_limit(limits.max_candidates),
                    );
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
                    break 'calls;
                }
            }
        }
        let stopped = session.is_stopped() || result.cancelled;
        for (index, shape) in shapes.iter().enumerate() {
            if !stopped
                && shape.report.outcome.coverage.is_exact()
                && shape.report.outcome.callee_range.is_some()
                && !selected_call_indices.contains_key(&index)
            {
                // No answer names the token; a type parameter has no row.
                if let Some(token) = unqualified_callee_token(&tree, shape.report.outcome.range) {
                    let names_parameter =
                        names_type_parameter(&mut *operation, &file, token, cancellation)?;
                    if cancellation.is_cancelled() {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::Cancelled,
                            ]),
                        ));
                    }
                    if names_parameter {
                        continue;
                    }
                }
                if external_call(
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

use brokk_bifrost_analysis::analyzer::languages::{SelectedLineOpenReason, SelectedLineOpenSite};
use brokk_bifrost_analysis::analyzer::resolution::fact_reference_edges::{
    FactReferenceEdgeDeclarationDomain, FactReferenceEdgeGap,
};
use brokk_bifrost_analysis::analyzer::resolution::{
    FactReferenceBatchAnswer, FactReferenceEdgeBatch,
};
use brokk_bifrost_analysis::analyzer::store::StoreError;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::go_named::GoSelectedExternalImport;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::graph_stage::GraphSkippedCallers;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::{
    ProjectedNativeModelMemberSelection, SelectedNativeDefinition,
    project_native_model_member_selection,
};
use brokk_bifrost_analysis::analyzer::store_bridge::go_graph::{
    GoReferenceBatchProjection, GoSelectedStarts,
};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceEdgeRow;
use brokk_bifrost_core::analyzer::model::{DeclarationKind, ProjectFile, Range};
use brokk_bifrost_resolution::resolution::SemanticId;

/// A call whose callee is outside the workspace.
enum ExternalCall {
    /// The callee is proved to be the only target.
    Exact,
    /// Only the receiver's written type names the callee.
    OpenReceiver(String),
}

#[allow(clippy::too_many_arguments)]
fn external_call(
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
) -> Option<ExternalCall> {
    external_call_at(
        analyzer,
        go,
        caller.source(),
        source,
        tree,
        shape.report.outcome.callee_range?,
        model_selection,
        selected_imports,
        session,
        budget,
        cancellation,
    )
}

/// The external callee of a call of the callee token at `range`.
#[allow(clippy::too_many_arguments)]
fn external_call_at(
    analyzer: &dyn IAnalyzer,
    go: &GoAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    range: Range,
    model_selection: Option<&ProjectedNativeModelMemberSelection>,
    selected_imports: &[GoSelectedExternalImport],
    session: &ResolutionSession,
    budget: ReceiverAnalysisBudget,
    cancellation: &CancellationToken,
) -> Option<ExternalCall> {
    if range.end_byte > source.len() || range.start_byte > range.end_byte {
        return None;
    }
    let site = ResolvedReferenceSite {
        path: brokk_bifrost_core::path_utils::rel_path_string(file),
        text: source[range.start_byte..range.end_byte].to_owned(),
        range,
        focus_start_byte: range.start_byte,
        focus_end_byte: range.end_byte,
    };
    let query = BoundedReceiverQuery {
        analyzer,
        file,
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
            if let Some((_, Some(_), _, _)) = crate::analyzer::usages::get_definition::go::go_native_external_package_member_resolution(
                    query,
                    go,
                    session,
                    analyzer.semantic_model_overlay_read().published(),
                    selected,
                )
            {
                return Some(ExternalCall::Exact);
            }
        }
    }
    let selection = model_selection?;
    if let Some(callee) = super::model_receiver::undeclared_callee(query, selection, session) {
        return Some(ExternalCall::OpenReceiver(callee));
    }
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
    // Only a proved concrete target can suppress native incompleteness
    // diagnostics: an interface method may run a workspace implementation.
    // This relation reports targets only, so a promoted method's unavailable
    // receiver place, which limits memory consumers, does not weaken the proof.
    let target_proved = selected
        .reasons
        .iter()
        .all(|reason| reason == "go-model-promoted-receiver-storage-unavailable");
    selected
        .proof
        .filter(|proof| {
            target_proved
                && proof.dispatch_extensibility()
                    == Some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Closed)
        })
        .map(|_| ExternalCall::Exact)
}

/// Whether the call at `range` applies a function literal written in place, as
/// `defer func() { ... }()` does. A call of a call's result is not one.
fn invokes_function_literal(
    tree: &tree_sitter::Tree,
    range: brokk_bifrost_core::analyzer::model::Range,
) -> bool {
    matches!(
        callee_at_range(tree, range),
        Some(GoCallee::FunctionLiteral)
    )
}

/// The callee token of the call at `range` when it is a bare name, as a type
/// parameter is. The field of a selector or a qualified type is not one.
fn unqualified_callee_token(
    tree: &tree_sitter::Tree,
    range: Range,
) -> Option<tree_sitter::Node<'_>> {
    match callee_at_range(tree, range)? {
        GoCallee::Token(token)
            if !token.parent().is_some_and(|parent| {
                matches!(parent.kind(), "selector_expression" | "qualified_type")
            }) =>
        {
            Some(token)
        }
        _ => None,
    }
}

/// The callee of the call that spans exactly `range`, if it parses cleanly.
fn callee_at_range(tree: &tree_sitter::Tree, range: Range) -> Option<GoCallee<'_>> {
    tree.root_node()
        .descendant_for_byte_range(range.start_byte, range.end_byte)
        .filter(|call| {
            call.start_byte() == range.start_byte
                && call.end_byte() == range.end_byte
                && !call.has_error()
        })
        .and_then(go_call_callee)
}

/// Whether the binding's one target is a function that the Go language
/// declares, such as `len`. The test reads the resolved identity: a workspace
/// declaration that reuses the name has a different one.
fn binds_predeclared_function(
    operation: &dyn GoSelectedOperation<'_>,
    targets: &[brokk_bifrost_resolution::resolution::SemanticId],
) -> bool {
    let [target] = targets else {
        return false;
    };
    predeclared_namespace(operation, *target) == Some(ResolutionNamespace::Callable)
}

/// The namespace of an identity that the Go language declares: `Callable` for
/// `len`, `Type` for `int`.
fn predeclared_namespace(
    operation: &dyn GoSelectedOperation<'_>,
    target: SemanticId,
) -> Option<ResolutionNamespace> {
    target
        .shared_name_id()
        .and_then(|name| operation.inventory().shared_names().digest_for_id(name))
        .and_then(brokk_bifrost_resolution::resolution::universe::entry_for_digest)
        .filter(|entry| entry.language == Language::Go && entry.predeclared)
        .map(|entry| entry.namespace)
}

/// The expression that a Go call applies.
enum GoCallee<'tree> {
    /// A function literal written in place. Its body's calls are calls of
    /// their own.
    FunctionLiteral,
    /// A type literal such as `[]byte`, so the call is a conversion.
    TypeLiteral,
    /// The token that names the callee. An index or a dereference keeps the
    /// token of its operand: `f[int]` instantiates `f`, while `fns[0]` reads
    /// a variable, and only the token's binding tells them apart.
    Token(tree_sitter::Node<'tree>),
    /// A value that no token names, such as the result of a call.
    Computed,
}

/// The callee of a `call_expression`, or of a `type_conversion_expression`,
/// which is how the parser reads `f[int](x)`. `None` for any other node.
fn go_call_callee(call: tree_sitter::Node<'_>) -> Option<GoCallee<'_>> {
    let mut callee = match call.kind() {
        "call_expression" => call.child_by_field_name("function"),
        "type_conversion_expression" => call.child_by_field_name("type"),
        _ => return None,
    };
    while let Some(node) = callee {
        callee = match node.kind() {
            "identifier" | "field_identifier" | "type_identifier" => {
                return Some(GoCallee::Token(node));
            }
            "func_literal" => return Some(GoCallee::FunctionLiteral),
            "array_type"
            | "implicit_length_array_type"
            | "slice_type"
            | "map_type"
            | "channel_type"
            | "function_type"
            | "struct_type"
            | "interface_type" => {
                return Some(GoCallee::TypeLiteral);
            }
            "parenthesized_expression" => {
                let inner =
                    brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(node);
                (inner != node).then_some(inner)
            }
            "parenthesized_type" | "pointer_type" => {
                brokk_bifrost_go::syntax::first_named_child(node)
            }
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "*") =>
            {
                node.child_by_field_name("operand")
            }
            "index_expression" => node.child_by_field_name("operand"),
            "generic_type" | "type_instantiation_expression" => node.child_by_field_name("type"),
            "selector_expression" => node.child_by_field_name("field"),
            "qualified_type" => node.child_by_field_name("name"),
            _ => None,
        };
    }
    Some(GoCallee::Computed)
}

/// What the staged answers at one callee token state together.
#[derive(Default)]
struct GoCalleeAnswers {
    /// An answer names only functions that the call runs, or only types.
    proven: bool,
    /// An answer is open, or names something else, such as a variable.
    contested: bool,
    /// An answer names a workspace declaration, so no external one is called.
    in_workspace: bool,
    model_selection: Option<Box<ProjectedNativeModelMemberSelection>>,
}

struct GoSelectedFile {
    source: String,
    tree: tree_sitter::Tree,
    /// The byte ranges of the selected lines.
    starts: Vec<std::ops::Range<usize>>,
    /// One entry for each selected call's callee token, by its byte range.
    answers: HashMap<(usize, usize), GoCalleeAnswers>,
    /// The byte ranges of references that may name a type or a callable that
    /// no row states.
    gaps: Vec<(usize, usize)>,
}

/// The calls that start on the selected lines of a Go graph projection, and
/// what its staged answers prove about them.
pub(super) struct GoSelectedLineCalls {
    files: std::collections::BTreeMap<ProjectFile, GoSelectedFile>,
    rows: Vec<ReferenceEdgeRow>,
    open_sites: Vec<SelectedLineOpenSite>,
}

impl GoSelectedLineCalls {
    /// Read and parse every selected file. The ranges restrict the projection
    /// that fills the rest of this value.
    pub(super) fn collect(
        go: &GoAnalyzer,
        selected: &std::collections::BTreeMap<ProjectFile, std::collections::BTreeSet<usize>>,
    ) -> Result<(GoSelectedStarts, Self)> {
        let mut files = std::collections::BTreeMap::new();
        for (file, lines) in selected {
            let source = go.indexed_source(file).ok_or_else(|| {
                StoreError::new(format!(
                    "selected Go graph file has no indexed source: {file}"
                ))
            })?;
            if !go
                .inner
                .source_matches_selected_native_content(file, &source)
            {
                return Err(StoreError::new(format!(
                    "selected Go graph source changed before projection: {file}"
                )));
            }
            let tree = crate::analyzer::usages::get_definition::go::parse_go_tree(&source)
                .ok_or_else(|| {
                    StoreError::new(format!("selected Go graph source did not parse: {file}"))
                })?;
            let starts = selected_line_ranges(&source, lines);
            let answers = selected_syntax(&tree, &starts)
                .calls
                .into_iter()
                .filter_map(|(_, callee)| match callee {
                    GoCallee::Token(token) => Some((
                        (token.start_byte(), token.end_byte()),
                        GoCalleeAnswers::default(),
                    )),
                    _ => None,
                })
                .collect();
            files.insert(
                file.clone(),
                GoSelectedFile {
                    source,
                    tree,
                    starts,
                    answers,
                    gaps: Vec::new(),
                },
            );
        }
        let starts = files
            .iter()
            .map(|(file, selected)| (file.clone(), selected.starts.clone()))
            .collect();
        Ok((
            starts,
            Self {
                files,
                rows: Vec::new(),
                open_sites: Vec::new(),
            },
        ))
    }

    /// Keep one staged batch's rows, open references and binding evidence.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_batch(
        &mut self,
        go: &GoAnalyzer,
        operation: &dyn GoSelectedOperation<'_>,
        file: &ProjectFile,
        source_batch: &FactReferenceBatchAnswer,
        edge_batch: &FactReferenceEdgeBatch,
        projections: &[GoReferenceBatchProjection],
        rows: &[ReferenceEdgeRow],
        cancellation: &CancellationToken,
    ) {
        self.rows.extend_from_slice(rows);
        let selected = self
            .files
            .get_mut(file)
            .expect("the projection stages only selected files");
        let mut positions = HashMap::default();
        for (answer, projection) in source_batch.answers().iter().zip(projections) {
            let Some(site) = answer.site_metadata() else {
                continue;
            };
            let position = (site.start_byte(), site.end_byte());
            positions.insert(answer.reference(), position);
            let Some(answers) = selected.answers.get_mut(&position) else {
                continue;
            };
            let answer = answer.answer();
            let targets = answer.binding().targets();
            let complete = answer.call_target_completion() == ResolutionCompletion::Complete;
            assert_eq!(
                targets.len(),
                projection.binding_targets.len(),
                "every binding target has a projection slot"
            );
            if complete && targets.is_empty() {
                // The parser reads `f[int](x)` as a conversion to a type `f`,
                // so the same token also gets a type answer that finds none.
                continue;
            }
            if complete
                && targets
                    .iter()
                    .zip(&projection.binding_targets)
                    .all(|(&id, unit)| is_direct_callee(go, operation, id, unit.as_ref()))
            {
                answers.proven = true;
            } else {
                answers.contested = true;
            }
            answers.in_workspace |= projection.binding_targets.iter().any(Option::is_some);
            if let Some(selection) = answer.model_member_selection() {
                answers.model_selection =
                    project_native_model_member_selection(selection, cancellation);
            }
        }
        let domain = FactReferenceEdgeDeclarationDomain::TypeOrCallable;
        let gaps = edge_batch
            .gaps()
            .iter()
            .filter(|gap| gap.domain().affects(domain))
            .collect::<Vec<_>>();
        if gaps.is_empty()
            && !edge_batch
                .domain_status(domain)
                .completeness()
                .is_complete()
        {
            self.open_sites.push(SelectedLineOpenSite {
                file: file.clone(),
                range: None,
                reason: SelectedLineOpenReason::UnresolvedReference,
            });
        }
        for gap in gaps {
            let reference = match gap {
                FactReferenceEdgeGap::IncompleteBinding { reference, .. }
                | FactReferenceEdgeGap::ConventionEligibilityUnproven { reference, .. }
                | FactReferenceEdgeGap::ReceiverAdmission { reference, .. }
                | FactReferenceEdgeGap::MissingSiteMetadata { reference, .. }
                | FactReferenceEdgeGap::UnknownReferenceOwner { reference, .. }
                | FactReferenceEdgeGap::OutOfGraphReferenceOwner { reference, .. }
                | FactReferenceEdgeGap::MissingReferenceKind { reference, .. } => reference,
            };
            match positions.get(reference) {
                Some(&position) => selected.gaps.push(position),
                None => self.open_sites.push(SelectedLineOpenSite {
                    file: file.clone(),
                    range: None,
                    reason: SelectedLineOpenReason::UnresolvedReference,
                }),
            }
        }
    }

    /// Check every call on the selected lines once the projection has staged
    /// their references. A file in `skipped` has none; the graph names it.
    pub(super) fn check_calls(
        &mut self,
        go: &GoAnalyzer,
        operation: &mut dyn GoSelectedOperation<'_>,
        skipped: &GraphSkippedCallers,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        for (file, selected) in &self.files {
            if skipped.contains_key(file) {
                continue;
            }
            let mut external_imports = None;
            // References that a call answers for: its own token, and the
            // package or value name before it.
            let mut answered = HashSet::default();
            let GoSelectedSyntax { calls, unreadable } =
                selected_syntax(&selected.tree, &selected.starts);
            // The selection and the edge rows count analyzer lines. The parser
            // counts line feeds only, so its rows may name another line.
            let line_starts = brokk_bifrost_core::text_utils::compute_line_starts(&selected.source);
            let range_of = |start_byte, end_byte| {
                brokk_bifrost_core::analyzer::semantic_diagnostics::range_for_byte_span(
                    &line_starts,
                    start_byte,
                    end_byte,
                )
            };
            let mut open = |(start_byte, end_byte), reason| {
                self.open_sites.push(SelectedLineOpenSite {
                    file: file.clone(),
                    range: Some(range_of(start_byte, end_byte)),
                    reason,
                });
            };
            for span in unreadable {
                open(span, SelectedLineOpenReason::SyntaxError);
            }
            for (site, callee) in calls {
                let site = (site.start_byte(), site.end_byte());
                if cancellation.is_cancelled() {
                    return Ok(());
                }
                let token = match callee {
                    GoCallee::FunctionLiteral | GoCallee::TypeLiteral => continue,
                    GoCallee::Computed => {
                        open(site, SelectedLineOpenReason::UnprovenCallTarget);
                        continue;
                    }
                    GoCallee::Token(token) => token,
                };
                let answers = &selected.answers[&(token.start_byte(), token.end_byte())];
                if answers.proven && !answers.contested {
                    continue;
                }
                answered.insert((token.start_byte(), token.end_byte()));
                if let Some(qualifier) = token
                    .parent()
                    .filter(|parent| parent.kind() == "selector_expression")
                    .and_then(|selector| selector.child_by_field_name("operand"))
                {
                    answered.insert((qualifier.start_byte(), qualifier.end_byte()));
                }
                if !answers.in_workspace {
                    if names_type_parameter(operation, file, token, cancellation)? {
                        continue;
                    }
                    let imports = match &external_imports {
                        Some(imports) => imports,
                        None => external_imports.insert(selected_external_imports(
                            go,
                            operation,
                            file,
                            cancellation,
                        )?),
                    };
                    let budget = ReceiverAnalysisBudget::default();
                    let session = ResolutionSession::bounded(budget, Some(cancellation));
                    let external = external_call_at(
                        go,
                        go,
                        file,
                        &selected.source,
                        &selected.tree,
                        range_of(token.start_byte(), token.end_byte()),
                        answers.model_selection.as_deref(),
                        imports,
                        &session,
                        budget,
                        cancellation,
                    );
                    // The written type of a receiver names a callee without proving it.
                    if matches!(external, Some(ExternalCall::Exact)) && !session.is_stopped() {
                        continue;
                    }
                }
                open(site, SelectedLineOpenReason::UnprovenCallTarget);
            }
            for &gap in &selected.gaps {
                if !answered.contains(&gap) {
                    open(gap, SelectedLineOpenReason::UnresolvedReference);
                }
            }
        }
        Ok(())
    }

    pub(super) fn into_rows_and_open_sites(
        self,
    ) -> (Vec<ReferenceEdgeRow>, Vec<SelectedLineOpenSite>) {
        (self.rows, self.open_sites)
    }
}

/// Whether a call of `target` runs exactly that function, or converts to that
/// type. A variable, parameter or field holds a function that this binding
/// does not name, and an interface method runs some implementation.
fn is_direct_callee(
    go: &GoAnalyzer,
    operation: &dyn GoSelectedOperation<'_>,
    target: SemanticId,
    unit: Option<&CodeUnit>,
) -> bool {
    let Some(unit) = unit else {
        return matches!(
            predeclared_namespace(operation, target),
            Some(ResolutionNamespace::Callable | ResolutionNamespace::Type)
        );
    };
    if unit.is_function() {
        let metadata = go.signature_metadata(unit);
        return !metadata.is_empty()
            && metadata.iter().all(|metadata| {
                metadata.dispatch_extensibility()
                    == Some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Closed)
            });
    }
    unit.is_class() || go.inner.is_type_alias(unit)
}

/// Whether the callee `token` binds to a type parameter, so that the call is a
/// conversion. The test reads the declaration that the token resolves to: a
/// local variable that reuses the name has its own.
fn names_type_parameter(
    operation: &mut dyn GoSelectedOperation<'_>,
    file: &ProjectFile,
    token: tree_sitter::Node<'_>,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let locator =
        brokk_bifrost_analysis::analyzer::resolution::SelectedSemanticLocator::for_reference_range(
            "go",
            brokk_bifrost_core::path_utils::rel_path_string(file),
            token.start_byte(),
            token.end_byte(),
        );
    let resolved = operation.resolve_source_declaration_candidate_bounded(
        &locator,
        ReceiverAnalysisBudget::default(),
        cancellation,
    )?;
    Ok(matches!(
        resolved,
        BoundedResolution::Complete {
            value: SelectedResolutionOperationOutcome::Native(Some((
                _,
                SelectedNativeDefinition::Lexical(declaration),
            ))),
            ..
        } if declaration.kind == DeclarationKind::TypeParameter
    ))
}

/// The packages that `file` imports from outside the workspace and that a
/// published model describes.
fn selected_external_imports(
    go: &GoAnalyzer,
    operation: &mut dyn GoSelectedOperation<'_>,
    file: &ProjectFile,
    cancellation: &CancellationToken,
) -> Result<Vec<GoSelectedExternalImport>> {
    let path = brokk_bifrost_core::path_utils::rel_path_string(file);
    let snapshots = go.inner.selected_workspace_snapshots();
    let (Some(snapshot), Some(profile)) = (snapshots.get("go"), go.context_profile_for_file(&path))
    else {
        return Ok(Vec::new());
    };
    let Some(context) = go
        .inner
        .analyzer_store()
        .selected_go_context(snapshot, &profile)?
    else {
        return Ok(Vec::new());
    };
    let mut imports =
        operation.go_selected_external_imports(context.context_id, &path, cancellation)?;
    let unresolved =
        operation.go_selected_unresolved_imports(context.context_id, &path, cancellation)?;
    crate::analyzer::go::native_points::append_model_backed_external_imports(
        unresolved,
        go.semantic_model_overlay_read().published().as_deref(),
        cancellation,
        &mut imports,
    );
    Ok(imports)
}

/// The sorted, disjoint byte ranges of the one-based `lines` of `source`.
fn selected_line_ranges(
    source: &str,
    lines: &std::collections::BTreeSet<usize>,
) -> Vec<std::ops::Range<usize>> {
    let line_starts = brokk_bifrost_core::text_utils::compute_line_starts(source);
    let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
    for &line in lines {
        let Some(&start) = line.checked_sub(1).and_then(|index| line_starts.get(index)) else {
            continue;
        };
        let end = line_starts.get(line).copied().unwrap_or(source.len());
        match ranges.last_mut() {
            Some(last) if last.end == start => last.end = end,
            _ if start < end => ranges.push(start..end),
            _ => {}
        }
    }
    ranges
}

/// The syntax of a file that lies on its selected lines.
struct GoSelectedSyntax<'tree> {
    /// Every call whose callee token, or whose computed callee or argument
    /// list, starts there, with that part of the call.
    calls: Vec<(tree_sitter::Node<'tree>, GoCallee<'tree>)>,
    /// The bytes that the parser could not read, from the first selected one.
    unreadable: Vec<(usize, usize)>,
}

fn selected_syntax<'tree>(
    tree: &'tree tree_sitter::Tree,
    starts: &[std::ops::Range<usize>],
) -> GoSelectedSyntax<'tree> {
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, walk_tree_preorder};
    let next = |byte: usize| starts.get(starts.partition_point(|range| range.end <= byte));
    let is_selected = |byte: usize| next(byte).is_some_and(|range| range.start <= byte);
    let mut calls = Vec::new();
    let mut unreadable = Vec::new();
    walk_tree_preorder(tree.root_node(), true, |node| {
        // A missing token is an empty node, so it counts as one byte wide.
        let end = node.end_byte().max(node.start_byte() + 1);
        let Some(range) = next(node.start_byte()).filter(|range| range.start < end) else {
            return WalkControl::SkipChildren;
        };
        if node.is_error() || node.is_missing() {
            unreadable.push((node.start_byte().max(range.start), end));
        }
        if let Some(callee) = go_call_callee(node) {
            let site = match &callee {
                GoCallee::Token(token) => {
                    Some(*token).filter(|token| is_selected(token.start_byte()))
                }
                _ => ["function", "arguments"]
                    .into_iter()
                    .filter_map(|field| node.child_by_field_name(field))
                    .find(|part| is_selected(part.start_byte())),
            };
            if let Some(site) = site {
                calls.push((site, callee));
            }
        }
        WalkControl::Continue
    });
    GoSelectedSyntax { calls, unreadable }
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
        "#8046: a receiver whose type no provider declares left its member unnamed"
    )]
    fn native_outgoing_names_members_of_undeclared_receiver_types() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file(
                "client.go",
                "package client\nimport \"os\"\ntype Holder struct{ file *os.File }\nfunc Caller(f *os.File, h Holder, data []byte) { f.Close(); h.file.Sync(); (f.Fd)(); f.Write(data...) }\n",
            )
            .build();
        let go = GoAnalyzer::new(fixture.certified_project_dyn());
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
        let result = outgoing(
            &go,
            &go,
            &caller,
            limits,
            ReceiverAnalysisBudget::default(),
            &CancellationToken::new(),
        );
        assert!(!result.truncated, "{result:?}");
        let targets = result
            .diagnostics
            .iter()
            .filter_map(|diagnostic| match &diagnostic.facts.payload {
                CallRelationDiagnosticPayload::GoExternalReceiver { target } => {
                    Some(target.as_str())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            targets,
            [
                "os.File.Close",
                "os.File.Fd",
                "os.File.Sync",
                "os.File.Write"
            ],
            "{result:?}"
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
            result.diagnostics.is_empty(),
            "workspace conversion model.Widget(w), predeclared len and modeled os.File.Close have proven targets: {result:?}"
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
        assert_eq!(
            selected
                .exact_external_call
                .as_ref()
                .map(|proof| proof.canonical_callee()),
            Some("os.File.Close")
        );
        let external = super::external_call(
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
        );
        assert!(
            matches!(external, Some(ExternalCall::Exact)),
            "the model-backed os import proves f.Close as external"
        );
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

    fn selected_line_fixture(
        source: &str,
    ) -> (crate::inline_project::BuiltInlineTestProject, GoAnalyzer) {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file("app/app.go", source)
            .build();
        let go = GoAnalyzer::new(fixture.project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        (fixture, go)
    }

    /// The open sites and the edge targets of the selected lines, by line.
    #[allow(clippy::type_complexity)]
    fn project_lines(
        go: &GoAnalyzer,
        file: &ProjectFile,
        lines: &[usize],
    ) -> (Vec<(usize, SelectedLineOpenReason)>, Vec<(usize, String)>) {
        use brokk_bifrost_analysis::analyzer::languages::SelectedLineCallEdgesOutcome;
        let selected =
            std::collections::BTreeMap::from([(file.clone(), lines.iter().copied().collect())]);
        let outcome = crate::analyzer::go::native_graph::build_go_native_selected_lines_graph(
            go,
            &selected,
            &CancellationToken::new(),
        )
        .unwrap();
        let SelectedLineCallEdgesOutcome::Projected(edges) = outcome else {
            panic!("the selected lines project");
        };
        let mut open = edges
            .open_sites
            .iter()
            .map(|site| {
                let range = site.range.expect("a source position");
                (range.start_line, site.reason)
            })
            .collect::<Vec<_>>();
        open.sort();
        let mut rows = edges
            .rows
            .iter()
            .map(|row| {
                (
                    row.site.range.start_line,
                    row.target.identifier().to_owned(),
                )
            })
            .collect::<Vec<_>>();
        rows.sort();
        (open, rows)
    }

    /// The parser reads a conversion to a type parameter as a call. Only the
    /// declaration that the token resolves to tells the two apart.
    #[test]
    fn selected_line_calls_close_a_conversion_to_a_type_parameter() {
        let source = "package app\n\ntype Box[E any] struct{}\n\nfunc convert[T ~int](x int, p *T, U func(int) T) T {\n\t_ = T(x)\n\t_ = (T)(x)\n\t_ = (*T)(p)\n\t{\n\t\tT := func(int) int { return 0 }\n\t\tT(x)\n\t}\n\tfunc(T func(int)) {\n\t\tT(x)\n\t}(nil)\n\treturn U(x)\n}\n\nfunc (Box[E]) Convert(x any, F func(any)) {\n\t_ = E(x)\n\tF(x)\n}\n";
        let (fixture, go) = selected_line_fixture(source);
        let file = fixture.file("app/app.go");
        for line in [6, 7, 8, 20] {
            assert_eq!(
                project_lines(&go, &file, &[line]),
                (vec![], vec![]),
                "{line}"
            );
        }
        let call = SelectedLineOpenReason::UnprovenCallTarget;
        for line in [11, 14, 16, 21] {
            assert_eq!(
                project_lines(&go, &file, &[line]),
                (vec![(line, call)], vec![]),
                "{line}"
            );
        }
    }

    /// A lone carriage return ends an analyzer line, but not a parser row. The
    /// selection, the edges and the open sites all count analyzer lines.
    #[test]
    fn selected_line_calls_report_analyzer_lines_after_a_lone_carriage_return() {
        let source = "package app\n\nfunc helper() {}\n\nfunc Caller(cb func()) { \r helper(); \r cb(); \r helper(); helper(\r )(); }\n\nfunc Broken() {\n\t) ) )\n\t] ] ]\r ) )\n}\n";
        let (fixture, go) = selected_line_fixture(source);
        let project = |lines: &[usize]| project_lines(&go, &fixture.file("app/app.go"), lines);
        let call = SelectedLineOpenReason::UnprovenCallTarget;
        let helper = |line: usize| (line, "helper".to_owned());
        assert_eq!(project(&[5]), (vec![], vec![]));
        assert_eq!(project(&[6]), (vec![], vec![helper(6)]));
        assert_eq!(project(&[7]), (vec![(7, call)], vec![]));
        assert_eq!(
            project(&[6, 7, 8]),
            (
                vec![(7, call), (8, call)],
                vec![helper(6), helper(8), helper(8)]
            )
        );
        assert_eq!(project(&[9]), (vec![(9, call)], vec![]));
        let mut unreadable = Vec::new();
        for line in 1..=source.split(['\r', '\n']).count() {
            let (open, _) = project(&[line]);
            assert!(open.iter().all(|&(at, _)| at == line), "{line}: {open:?}");
            if open.contains(&(line, SelectedLineOpenReason::SyntaxError)) {
                unreadable.push(line);
            }
        }
        assert_eq!(unreadable, [12, 13, 14]);
    }

    /// A published model proves the function of an imported package, but not
    /// a call through a variable that shadows the import.
    #[test]
    fn selected_line_calls_close_a_modeled_package_function() {
        let source = "package app\n\nimport \"example.com/resfs\"\n\nfunc Read(path string) {\n\tresfs.Open(path)\n\tresfs.NoSuchFunction(path)\n}\n\nfunc Shadow(path string) {\n\tresfs := struct{ Open func(string) }{}\n\tresfs.Open(path)\n}\n";
        let (fixture, go) = selected_line_fixture(source);
        let file = fixture.file("app/app.go");
        let call = SelectedLineOpenReason::UnprovenCallTarget;
        assert_eq!(project_lines(&go, &file, &[6]), (vec![(6, call)], vec![]));
        crate::analyzer::go::resfs_model_fixture::activate_resfs_model_packs(&go);
        assert_eq!(project_lines(&go, &file, &[6]), (vec![], vec![]));
        assert_eq!(project_lines(&go, &file, &[7]), (vec![(7, call)], vec![]));
        assert_eq!(project_lines(&go, &file, &[12]).0, [(12, call)]);
    }

    /// The written type of a receiver names an external callee, but no pack
    /// declares the type, so the call has no proven target (#8046).
    #[test]
    fn selected_line_calls_leave_a_member_of_an_undeclared_type_open() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file(
                "app/app.go",
                "package app\n\nimport \"os\"\n\nfunc Caller(f *os.File) {\n\tf.Close()\n}\n",
            )
            .build();
        let go = GoAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        assert_eq!(
            project_lines(&go, &fixture.file("app/app.go"), &[6]),
            (
                vec![(6, SelectedLineOpenReason::UnprovenCallTarget)],
                vec![]
            )
        );
    }

    /// One line decides nothing about another: each open site lies on the
    /// selected lines, whatever the rest of the file and its chains contain.
    #[test]
    fn selected_line_calls_name_only_open_sites_on_the_selected_lines() {
        let source = "package app\n\nfunc helper() func() { return nil }\n\nfunc Caller(cb func()) {\n\tcb()\n\thelper()\n\tfunc() {\n\t\tcb()\n\t\thelper()\n\t}()\n\thelper()(\n\t\t// no argument\n\t)\n\tmissing()\n\thelper(\n\t)()\n}\n\nfunc Broken() { helper( }\n";
        let (fixture, go) = selected_line_fixture(source);
        let project = |lines: &[usize]| project_lines(&go, &fixture.file("app/app.go"), lines);
        let call = SelectedLineOpenReason::UnprovenCallTarget;
        let helper = |line: usize| (line, "helper".to_owned());
        assert_eq!(project(&[7]), (vec![], vec![helper(7)]));
        assert_eq!(project(&[6, 7]), (vec![(6, call)], vec![helper(7)]));
        assert_eq!(
            project(&[8, 10, 11]),
            (vec![], vec![helper(10)]),
            "a literal's body is checked line by line"
        );
        assert_eq!(project(&[9]), (vec![(9, call)], vec![]));
        assert_eq!(
            project(&[12]),
            (vec![(12, call)], vec![helper(12)]),
            "the call of a call's result has no proven target"
        );
        assert_eq!(project(&[13]), (vec![], vec![]));
        assert_eq!(
            project(&[17]),
            (vec![(17, call)], vec![]),
            "an open call is reported on its selected line"
        );
        assert_eq!(project(&[15]), (vec![(15, call)], vec![]));
        assert_eq!(project(&[99]), (vec![], vec![]));
        let (open, _) = project(&[20]);
        assert!(
            open.contains(&(20, SelectedLineOpenReason::SyntaxError)),
            "{open:?}"
        );
    }

    #[test]
    fn native_outgoing_requires_proof_of_a_type_conversion() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file("pkg/types.go", "package pkg\ntype T int\ntype Alias = T\n")
            .file("dup/a.go", "package dup\ntype D int\n")
            .file(
                "dup/b.go",
                "package dup\ntype D int\nfunc Dup(x int) { _ = D(x) }\n",
            )
            .file(
                "shadow/s.go",
                "package shadow\nfunc int() {}\nfunc Shadow() { int() }\n",
            )
            .file(
                "app/app.go",
                r#"package app
import "example.test/calls/pkg"
import "outside.test/ext"
type T int
type Alias = T
func helper() int { return 1 }
func Convert(x int) {
_ = int(helper())
_ = uint64(x)
_ = int64(x)
_ = string(x)
_ = T(x)
_ = Alias(x)
_ = pkg.T(x)
_ = pkg.Alias(x)
}
func G[T ~int](x int) T { return T(x) }
func Local(x int, fn func(int)) { int := fn; int(x) }
func External(w int) { _ = ext.Widget(w) }
func H[T any](fn func()) { { T := fn; T() } }
"#,
            )
            .build();
        let go = GoAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        for (path, name, targets, open) in [
            ("app/app.go", "Convert", vec!["helper"], false),
            ("app/app.go", "G", vec![], false),
            ("app/app.go", "Local", vec![], true),
            ("app/app.go", "External", vec![], true),
            ("shadow/s.go", "Shadow", vec!["int"], false),
            ("app/app.go", "H", vec![], true),
            ("dup/b.go", "Dup", vec![], true),
        ] {
            let caller = go
                .declarations(&fixture.file(path))
                .into_iter()
                .find(|unit| unit.identifier() == name)
                .expect("caller declaration");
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
            assert!(!result.cancelled && !result.truncated, "{name}: {result:?}");
            assert_eq!(
                result
                    .sites
                    .iter()
                    .map(|site| site.callee.identifier())
                    .collect::<Vec<_>>(),
                targets,
                "{name}: {result:?}"
            );
            assert!(
                result
                    .sites
                    .iter()
                    .all(|site| site.proof == UsageProof::Proven),
                "{name}: {result:?}"
            );
            assert_eq!(!result.diagnostics.is_empty(), open, "{name}: {result:?}");
            if name == "Dup" {
                // Two declarations of one type are an ambiguity, not a proof.
                assert!(
                    result.diagnostics.iter().any(|diagnostic| matches!(
                        &diagnostic.facts.payload,
                        CallRelationDiagnosticPayload::GoNoWorkspaceTarget { targets, .. }
                            if targets.len() == 2
                    )),
                    "{name}: {result:?}"
                );
            }
        }
    }

    /// Calls are decided after staging, so a lookup that exhausts the budget
    /// at a later call must keep the sites of the calls decided before it.
    #[test]
    fn native_outgoing_keeps_decided_calls_after_a_budget_stop() {
        let fixture = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/calls\n\ngo 1.22\n")
            .file(
                "client.go",
                r#"package client
import "strings"
import "os"
func helper() {}
func Caller(b *strings.Builder) {
    helper()
    b.WriteString(os.TempDir())
}
"#,
            )
            .build();
        let go = GoAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::go::persist_live_go_sources_for_test(&go);
        let _catalog = crate::analyzer::go::native_points::activate_receiver_models_for_test(&go);
        let caller = go
            .declarations(&fixture.file("client.go"))
            .into_iter()
            .find(|unit| unit.identifier() == "Caller")
            .expect("caller declaration");
        let result = outgoing(
            &go,
            &go,
            &caller,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 1,
                max_source_bytes: 32_768,
                max_candidates: 16,
            },
            ReceiverAnalysisBudget {
                max_resolution_rounds: 0,
                ..Default::default()
            },
            &CancellationToken::new(),
        );
        assert!(result.truncated, "{result:?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == CallRelationDiagnosticCode::BudgetExhausted),
            "{result:?}"
        );
        assert!(
            result
                .sites
                .iter()
                .any(|site| site.callee.identifier() == "helper"),
            "{result:?}"
        );
    }
}
