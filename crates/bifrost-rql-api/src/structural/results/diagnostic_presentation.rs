//! Presentation-only grouping of the final normalized diagnostic inventory.
//! This does not change the diagnostic product used by query or policy execution.

use std::collections::BTreeMap;

use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationCanonicalTarget, CallRelationCompletion, CallRelationCompletionReasonKind,
    CallRelationDiagnosticCode, CallRelationDiagnosticPayload, CallRelationFailure,
    CallRelationInventoryReason, CallRelationMissingDefinition, CallRelationReceiverDisposition,
    CallRelationReceiverGap, CallRelationScanLimit, CallRelationSelectionReason,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact, DiagnosticRef, Incompleteness,
    QueryDiagnostics,
};

/// Typed cause carried by a diagnostic, without interpreting its message.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DiagnosticCause {
    pub kind: String,
    pub subreason: Option<String>,
    pub cause_codes: Vec<CodeQueryDiagnosticCode>,
}

/// Count of normalized public records sharing this typed presentation key.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DiagnosticSummaryGroup {
    pub code: CodeQueryDiagnosticCode,
    pub cause: DiagnosticCause,
    pub incompleteness: Incompleteness,
    pub impact: CodeQueryDiagnosticImpact,
    pub branch: Vec<usize>,
    pub step_index: Option<usize>,
    pub step_op: Option<String>,
    /// Semantic target when the producer supplies one; otherwise null.
    pub scope: Option<String>,
    pub count: usize,
}

fn canonical_scope(target: &CallRelationCanonicalTarget) -> Option<String> {
    match target {
        CallRelationCanonicalTarget::Declaration { name, .. }
        | CallRelationCanonicalTarget::Named { name } => Some(name.clone()),
        CallRelationCanonicalTarget::Unavailable => None,
    }
}

fn scan_limit_label(limit: CallRelationScanLimit) -> &'static str {
    match limit {
        CallRelationScanLimit::Files => "files",
        CallRelationScanLimit::SourceBytes => "source_bytes",
    }
}

fn selection_reason_label(reason: &CallRelationSelectionReason) -> &'static str {
    use CallRelationSelectionReason as Reason;
    match reason {
        Reason::NestedRustOperation => "nested_rust_operation",
        Reason::CatalogInputUnavailable => "catalog_input_unavailable",
        Reason::NativeDemandUnavailable { .. } => "native_demand_unavailable",
        Reason::JvmContextUnavailable { .. } => "jvm_context_unavailable",
        Reason::GoContextUnavailable { .. } => "go_context_unavailable",
        Reason::MissingWorkspaceSnapshot { .. } => "missing_workspace_snapshot",
        Reason::MissingProducerEpoch { .. } => "missing_producer_epoch",
        Reason::MissingBlob { .. } => "missing_blob",
        Reason::BlobGenerationMismatch { .. } => "blob_generation_mismatch",
        Reason::IncompleteParsedBlob { .. } => "incomplete_parsed_blob",
        Reason::MissingInterior { .. } => "missing_interior",
        Reason::IncompleteInterior { .. } => "incomplete_interior",
        Reason::InteriorOwnershipMismatch { .. } => "interior_ownership_mismatch",
        Reason::MissingTransientReplacement { .. } => "missing_transient_replacement",
        Reason::MissingTransientOverlayInput { .. } => "missing_transient_overlay_input",
        Reason::MissingDefinitionUnit { reason, .. } => match reason {
            CallRelationMissingDefinition::Unprojected { .. } => "missing_definition_unprojected",
            CallRelationMissingDefinition::Uncertified => "missing_definition_uncertified",
            CallRelationMissingDefinition::Universe => "missing_definition_universe",
            CallRelationMissingDefinition::Unplaced => "missing_definition_unplaced",
        },
        Reason::NativeContextPublication { .. } => "native_context_publication",
        Reason::WorkspaceRevision { .. } => "workspace_revision",
        Reason::AnalysisGeneration { .. } => "analysis_generation",
        Reason::ProducerEpoch { .. } => "producer_epoch",
        Reason::MountInventoryChanged => "mount_inventory_changed",
        Reason::TransientAnalysisGeneration => "transient_analysis_generation",
        Reason::TransientOverlayChanged { .. } => "transient_overlay_changed",
    }
}

fn completion_subreason(
    completion: &CallRelationCompletion,
    receivers: &[CallRelationReceiverDisposition],
) -> String {
    use CallRelationCompletionReasonKind as Kind;
    let mut labels = std::collections::BTreeSet::new();
    match completion {
        CallRelationCompletion::Complete => {
            labels.insert("complete".to_owned());
        }
        CallRelationCompletion::Incomplete(reasons) => {
            if reasons.is_empty() {
                labels.insert("incomplete".to_owned());
            }
            for reason in reasons {
                let label = match reason.kind {
                    Kind::ProviderPublicationChanged => "jvm_provider_publication_changed",
                    Kind::Cancelled => "cancelled",
                    Kind::CyclicExpansion => "cyclic_expansion",
                    Kind::CyclicPrefixDependency => "cyclic_prefix_dependency",
                    Kind::InconsistentPrecedence => "inconsistent_precedence",
                    Kind::OpenBoundary => "open_boundary",
                    Kind::UnsupportedSemantic => "unsupported_semantic",
                    Kind::RustUnownedReverseCaller => "rust_unowned_reverse_caller",
                    Kind::ReceiverBudgetExhausted => "receiver_budget_exhausted",
                    Kind::TimeBudgetExceeded => "time_budget_exceeded",
                    Kind::UnmountedFile => "unmounted_file",
                    Kind::ReceiverSubclassObligation => "receiver_subclass_obligation",
                    Kind::Unclassified => "unclassified",
                    Kind::OverlayFrontierUnknown => "overlay_frontier_unknown",
                    Kind::InactiveCfgTarget => "inactive_cfg_target",
                };
                labels.insert(reason.boundary.map_or_else(
                    || label.to_owned(),
                    |boundary| format!("{label}:{}", boundary.label()),
                ));
            }
        }
    }
    for receiver in receivers {
        if let Some(gap) = receiver.gap {
            labels.insert(
                match gap {
                    CallRelationReceiverGap::MissingOrigin => "receiver_gap:missing_origin",
                    CallRelationReceiverGap::UnresolvedReceiver => {
                        "receiver_gap:unresolved_receiver"
                    }
                    CallRelationReceiverGap::AmbiguousReceiver => "receiver_gap:ambiguous_receiver",
                }
                .to_owned(),
            );
        }
    }
    let labels: Vec<_> = labels.into_iter().collect();
    if labels.len() == 1 {
        labels.into_iter().next().unwrap()
    } else {
        serde_json::to_string(&labels).expect("reason labels serialize")
    }
}

/// Group key and optional typed site, used to sort only paged inventories.
pub fn diagnostic_presentation_key(
    diagnostic: DiagnosticRef<'_>,
) -> (
    DiagnosticSummaryGroup,
    Option<(String, u32, Option<String>)>,
) {
    let mut kind = diagnostic.code().as_str().to_owned();
    let mut subreason = None;
    let mut scope = None;
    let mut site = None;
    if let DiagnosticRef::Semantic(value) = diagnostic
        && let Some(call) = value.call_relation_facts.as_deref()
    {
        if let Some(reason) = &call.reason_kind {
            kind.clone_from(reason);
        }
        if let CallRelationDiagnosticCode::ScanGrantRefused(limit) = call.code {
            subreason = Some(scan_limit_label(limit).to_owned());
        }
        match &call.facts.payload {
            CallRelationDiagnosticPayload::RustInventoryIncomplete { target, reason }
            | CallRelationDiagnosticPayload::GoInventoryIncomplete { target, reason }
            | CallRelationDiagnosticPayload::JavaInventoryIncomplete { target, reason } => {
                scope = Some(target.clone());
                subreason = Some(match reason {
                    CallRelationInventoryReason::AxisUnsupported(axis) => {
                        format!("axis_unsupported:{}", axis.label())
                    }
                    CallRelationInventoryReason::NoStructuralAdapter => {
                        "no_structural_adapter".to_owned()
                    }
                    CallRelationInventoryReason::UsageListingTruncated => {
                        "usage_listing_truncated".to_owned()
                    }
                    CallRelationInventoryReason::UsageAnalysisFailed { kind } => {
                        format!("usage_analysis_failed:{kind}")
                    }
                    CallRelationInventoryReason::Cancelled => "cancelled".to_owned(),
                    CallRelationInventoryReason::TimeBudgetExceeded => "time_budget".to_owned(),
                    CallRelationInventoryReason::ReceiverBudgetExhausted => {
                        "receiver_budget".to_owned()
                    }
                    CallRelationInventoryReason::OccurrenceRowsIncomplete { uncovered_roles } => {
                        let mut roles: Vec<_> =
                            uncovered_roles.iter().map(|role| role.label()).collect();
                        roles.sort_unstable();
                        roles.dedup();
                        format!(
                            "occurrence_rows_incomplete:{}",
                            serde_json::to_string(&roles).unwrap()
                        )
                    }
                    CallRelationInventoryReason::ReferenceEnumerationIncomplete => {
                        "reference_enumeration_incomplete".to_owned()
                    }
                    CallRelationInventoryReason::ForwardResolutionIncomplete => {
                        "forward_resolution_incomplete".to_owned()
                    }
                    CallRelationInventoryReason::ForwardAdmissionIncomplete => {
                        "forward_admission_incomplete".to_owned()
                    }
                    CallRelationInventoryReason::ForwardMetadataIncomplete => {
                        "forward_metadata_incomplete".to_owned()
                    }
                    CallRelationInventoryReason::InverseIndexReferenceEnumerationIncomplete => {
                        "inverse_index_reference_enumeration_incomplete".to_owned()
                    }
                    CallRelationInventoryReason::RustUnownedReverseCaller => {
                        "rust_unowned_reverse_caller".to_owned()
                    }
                    CallRelationInventoryReason::InverseIndexResolutionIncomplete => {
                        "inverse_index_resolution_incomplete".to_owned()
                    }
                    CallRelationInventoryReason::InverseIndexOpenSite {
                        reason_kind,
                        file,
                        line,
                        macro_name,
                    } => {
                        site = Some((file.clone(), *line, macro_name.clone()));
                        reason_kind.clone()
                    }
                    CallRelationInventoryReason::InverseIndexQueryObligationsOutstanding => {
                        "inverse_index_query_obligations_outstanding".to_owned()
                    }
                    CallRelationInventoryReason::InverseIndexAdmissionIncomplete => {
                        "inverse_index_admission_incomplete".to_owned()
                    }
                    CallRelationInventoryReason::InverseIndexMetadataIncomplete => {
                        "inverse_index_metadata_incomplete".to_owned()
                    }
                    CallRelationInventoryReason::InverseIndexTargetUncovered => {
                        "inverse_index_target_uncovered".to_owned()
                    }
                    CallRelationInventoryReason::SelectedInverseUnavailable { kind } => {
                        format!("selected_inverse_index_unavailable:{kind}")
                    }
                    CallRelationInventoryReason::InactiveCfgTarget { .. } => {
                        "inactive_cfg_target".to_owned()
                    }
                });
            }
            CallRelationDiagnosticPayload::IncomingScanGrantRefused { target, limit, .. } => {
                scope = Some(target.clone());
                subreason = Some(scan_limit_label(*limit).to_owned());
            }
            CallRelationDiagnosticPayload::SourceBudgetRefused { target }
            | CallRelationDiagnosticPayload::SourceBudgetTruncated { target } => {
                scope = Some(target.clone());
                subreason = Some("source_bytes".to_owned());
            }
            CallRelationDiagnosticPayload::FileBudgetTruncated { target } => {
                scope = Some(target.clone());
                subreason = Some("files".to_owned());
            }
            CallRelationDiagnosticPayload::RetainedCandidates { target, .. }
            | CallRelationDiagnosticPayload::TooManyCandidates { target, .. } => {
                scope = Some(target.clone());
                subreason = Some("candidate_limit".to_owned());
            }
            CallRelationDiagnosticPayload::OutgoingAmbiguous { target, .. }
            | CallRelationDiagnosticPayload::OutgoingOmitted { target, .. } => {
                scope = Some(target.clone());
                subreason = Some("outgoing".to_owned());
            }
            CallRelationDiagnosticPayload::IncomingAmbiguous { target, .. }
            | CallRelationDiagnosticPayload::IncomingOmitted { target, .. } => {
                scope = Some(target.clone());
                subreason = Some("incoming".to_owned());
            }
            CallRelationDiagnosticPayload::UnprovenOmitted { target, .. }
            | CallRelationDiagnosticPayload::IncomingUnproven { target, .. } => {
                scope = Some(target.clone());
                subreason = Some("unproven".to_owned());
            }
            CallRelationDiagnosticPayload::NavigationTruncated { target }
            | CallRelationDiagnosticPayload::DeclarationRangeUnavailable { target }
            | CallRelationDiagnosticPayload::GoExternalReceiver { target }
            | CallRelationDiagnosticPayload::GoIncomingBudget { target }
            | CallRelationDiagnosticPayload::JavaIncomingBudget { target }
            | CallRelationDiagnosticPayload::JavaDispatchUnenumerable { target }
            | CallRelationDiagnosticPayload::JavaWithoutInvocation { target }
            | CallRelationDiagnosticPayload::RustInactiveCfgTarget { target, .. }
            | CallRelationDiagnosticPayload::RustInactiveCfgSite { target, .. } => {
                scope = Some(target.clone())
            }
            CallRelationDiagnosticPayload::BudgetOmitted { subject } => {
                scope = Some(subject.clone())
            }
            CallRelationDiagnosticPayload::RustIncomingOmitted { lane, .. } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some(lane.clone());
            }
            CallRelationDiagnosticPayload::RustBudget { limit, .. }
            | CallRelationDiagnosticPayload::GoBudget { limit, .. } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some(limit.as_str().to_owned());
            }
            CallRelationDiagnosticPayload::RustCandidateBound { .. }
            | CallRelationDiagnosticPayload::GoCandidateBound { .. } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some("candidate_limit".to_owned());
            }
            CallRelationDiagnosticPayload::RustShape { coverage }
            | CallRelationDiagnosticPayload::GoShape { coverage } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some(coverage.label().to_owned());
            }
            CallRelationDiagnosticPayload::RustInventory { completion } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some(completion_subreason(completion, &[]));
            }
            CallRelationDiagnosticPayload::RustIncomplete {
                completion,
                receivers,
            }
            | CallRelationDiagnosticPayload::RustSelectedIncomplete {
                completion,
                receivers,
            }
            | CallRelationDiagnosticPayload::GoIncomplete {
                completion,
                receivers,
            } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some(completion_subreason(completion, receivers));
            }
            CallRelationDiagnosticPayload::UsageIncomplete { diagnostics } => {
                scope = Some(call.facts.subject.clone());
                let mut causes: Vec<_> = diagnostics
                    .iter()
                    .map(|entry| (&entry.strategy, &entry.reason_kind))
                    .collect();
                causes.sort_unstable();
                causes.dedup();
                if !causes.is_empty() {
                    subreason =
                        Some(serde_json::to_string(&causes).expect("typed usage causes serialize"));
                }
            }
            CallRelationDiagnosticPayload::Failure { reason } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some(
                    match reason {
                        CallRelationFailure::Unavailable => "unavailable",
                        CallRelationFailure::Stale => "stale",
                        CallRelationFailure::StoreError => "store_error",
                        CallRelationFailure::InputUnavailable => "input_unavailable",
                        CallRelationFailure::Upstream { kind } => kind,
                    }
                    .to_owned(),
                );
            }
            CallRelationDiagnosticPayload::NativeUnavailable { reason }
            | CallRelationDiagnosticPayload::NativeStale { reason } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some(selection_reason_label(reason).to_owned());
            }
            CallRelationDiagnosticPayload::GoNoWorkspaceTarget {
                site_kind,
                namespace,
                completion,
                ..
            } => {
                scope = Some(call.facts.subject.clone());
                subreason = Some(format!(
                    "no_workspace_target:{}:{}:{}",
                    site_kind.label(),
                    namespace.label(),
                    completion_subreason(completion, &[])
                ));
            }
            CallRelationDiagnosticPayload::RustStructuredReferenceUnavailable
            | CallRelationDiagnosticPayload::GoStructuredReferenceUnavailable => {
                scope = Some(call.facts.subject.clone());
                subreason = Some("structured_reference_unavailable".to_owned());
            }
            CallRelationDiagnosticPayload::RustReferenceUnavailable => {
                scope = Some(call.facts.subject.clone());
                subreason = Some("reference_unavailable".to_owned());
            }
            CallRelationDiagnosticPayload::GoSelectedReferenceUnavailable => {
                scope = Some(call.facts.subject.clone());
                subreason = Some("selected_reference_unavailable".to_owned());
            }
            CallRelationDiagnosticPayload::GoTargetUnavailable => {
                scope = Some(call.facts.subject.clone());
                subreason = Some("target_unavailable".to_owned());
            }
            CallRelationDiagnosticPayload::GoSourceStale => {
                scope = Some(call.facts.subject.clone());
                subreason = Some("source_stale".to_owned());
            }
            CallRelationDiagnosticPayload::GoStructuralSourceStale => {
                scope = Some(call.facts.subject.clone());
                subreason = Some("structural_source_stale".to_owned());
            }
            CallRelationDiagnosticPayload::JavaSourceStale => {
                subreason = Some("source_stale".to_owned())
            }
            CallRelationDiagnosticPayload::JavaStructuralSourceStale => {
                subreason = Some("structural_source_stale".to_owned())
            }
            CallRelationDiagnosticPayload::RustOwnerUnavailable { enclosing }
            | CallRelationDiagnosticPayload::GoOwnerUnavailable { enclosing }
            | CallRelationDiagnosticPayload::JavaOwnerUnavailable { enclosing }
            | CallRelationDiagnosticPayload::JavaBindingCount { enclosing, .. } => {
                scope = enclosing.as_ref().and_then(canonical_scope);
            }
            CallRelationDiagnosticPayload::RustTargetNotCallable { target } => {
                scope = canonical_scope(target)
            }
            CallRelationDiagnosticPayload::JavaCallerIncomplete { kind } => {
                subreason = Some(kind.clone())
            }
            // Audited producers pass a CodeUnit FQN as the subject for these.
            CallRelationDiagnosticPayload::SourceAdmissionRefused { .. }
            | CallRelationDiagnosticPayload::BudgetFileOmitted
            | CallRelationDiagnosticPayload::ParseFailed
            | CallRelationDiagnosticPayload::IndexedSourceUnavailable
            | CallRelationDiagnosticPayload::RustCanonicalOwnerUnavailable
            | CallRelationDiagnosticPayload::RustTargetUnavailable
            | CallRelationDiagnosticPayload::GoCanonicalOwnerUnavailable
            | CallRelationDiagnosticPayload::RustAmbiguous { .. }
            | CallRelationDiagnosticPayload::RustSelectedAmbiguous { .. }
            | CallRelationDiagnosticPayload::RustExternalTerminal
            | CallRelationDiagnosticPayload::RustIncomingBudget { .. }
            | CallRelationDiagnosticPayload::GoAmbiguous { .. }
            | CallRelationDiagnosticPayload::GoSourceUnavailable => {
                scope = Some(call.facts.subject.clone())
            }
            // These producers have only a file/site and the literal subject
            // "call_source", so no semantic scope is available.
            CallRelationDiagnosticPayload::RustFactsUnavailable
            | CallRelationDiagnosticPayload::GoFactsUnavailable
            | CallRelationDiagnosticPayload::JavaFactsUnavailable
            | CallRelationDiagnosticPayload::JavaSourceUnavailable
            | CallRelationDiagnosticPayload::JavaParseFailed => {}
        }
    }
    (
        DiagnosticSummaryGroup {
            code: diagnostic.code(),
            cause: DiagnosticCause {
                kind,
                subreason,
                cause_codes: diagnostic.cause_codes().to_vec(),
            },
            incompleteness: diagnostic.incompleteness(),
            impact: diagnostic.impact(),
            branch: diagnostic.branch().to_vec(),
            step_index: diagnostic.step_index(),
            step_op: diagnostic.step_op().map(str::to_owned),
            scope,
            count: 0,
        },
        site,
    )
}

/// Count final records exactly once, in deterministic group order.
pub fn summarize_query_diagnostics(diagnostics: &QueryDiagnostics) -> Vec<DiagnosticSummaryGroup> {
    let mut groups = BTreeMap::<String, DiagnosticSummaryGroup>::new();
    for diagnostic in diagnostics.iter() {
        let (group, _) = diagnostic_presentation_key(diagnostic);
        let key = serde_json::to_string(&group).expect("diagnostic group is serializable");
        groups.entry(key).or_insert(group).count += 1;
    }
    groups.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structural::results::{DiagnosticExecutionCause, incomplete_diagnostic};
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallRelationDiagnostic, CallRelationDiagnosticCode,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#13950: per-site reverse-call records need typed target and subreason counts")]
    fn groups_normalized_records_by_typed_target_and_cause() {
        let diagnostic = |target: &str, subreason: &str, line| {
            let mut result = incomplete_diagnostic(
                CodeQueryDiagnosticCode::CallRelationAnalysisFailed,
                Incompleteness::Operational(DiagnosticExecutionCause::Provider),
                "rust",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "message deliberately has no structured data",
                ),
                vec![],
            );
            result.call_relation_facts = Some(Box::new(CallRelationDiagnostic::analysis_failed(
                CallRelationDiagnosticPayload::RustInventoryIncomplete {
                    target: target.to_owned(),
                    reason: CallRelationInventoryReason::InverseIndexOpenSite {
                        reason_kind: subreason.to_owned(),
                        file: "a.rs".to_owned(),
                        line,
                        macro_name: None,
                    },
                },
                target.to_owned(),
                "inverse_index_open_site".to_owned(),
            )));
            result.step_index = Some(1);
            result.step_op = Some("call_sites_to".to_owned());
            result
        };
        let mut retained = diagnostic("unused", "unused", 4);
        retained.code = CodeQueryDiagnosticCode::CallRelationCandidateLimit;
        retained.call_relation_facts = Some(Box::new(CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::CandidateLimit,
            CallRelationDiagnosticPayload::RetainedCandidates {
                target: "c.new".to_owned(),
                limit: 2,
            },
            "c.new".to_owned(),
        )));
        let go = |reason| {
            let mut value = incomplete_diagnostic(
                CodeQueryDiagnosticCode::CallRelationAnalysisFailed,
                Incompleteness::Operational(DiagnosticExecutionCause::Provider),
                "go",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("opaque"),
                vec![],
            );
            value.call_relation_facts = Some(Box::new(CallRelationDiagnostic::analysis_failed(
                CallRelationDiagnosticPayload::GoInventoryIncomplete {
                    target: "go.target".to_owned(),
                    reason,
                },
                "go.target".to_owned(),
                "native_call_inventory_incomplete".to_owned(),
            )));
            value
        };
        let rust_omitted = |target: &str, lane: &str| {
            let mut value = incomplete_diagnostic(
                CodeQueryDiagnosticCode::CallRelationBudgetExhausted,
                Incompleteness::Operational(DiagnosticExecutionCause::Budget),
                "rust",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("opaque"),
                vec![],
            );
            value.call_relation_facts = Some(Box::new(CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::BudgetExhausted,
                CallRelationDiagnosticPayload::RustIncomingOmitted {
                    lane: lane.to_owned(),
                    count: 1,
                },
                target.to_owned(),
            )));
            value
        };
        let diagnostics = QueryDiagnostics::from(vec![
            rust_omitted("a.new", "time_budget"),
            rust_omitted("a.new", "files"),
            rust_omitted("b.new", "time_budget"),
            go(CallRelationInventoryReason::NoStructuralAdapter),
            go(CallRelationInventoryReason::ReferenceEnumerationIncomplete),
            diagnostic("a.new", "qualified_reference", 1),
            diagnostic("a.new", "qualified_reference", 2),
            diagnostic("b.new", "qualified_reference", 1),
            diagnostic("a.new", "unsupported_expression", 3),
            retained,
        ]);
        let groups = summarize_query_diagnostics(&diagnostics);
        assert_eq!(groups.iter().map(|g| g.count).sum::<usize>(), 10);
        let a_qualified = groups
            .iter()
            .find(|g| {
                g.scope.as_deref() == Some("a.new")
                    && g.cause.subreason.as_deref() == Some("qualified_reference")
            })
            .unwrap();
        assert_eq!(a_qualified.count, 2);
        assert_eq!(a_qualified.cause.kind, "inverse_index_open_site");
        assert_eq!(a_qualified.step_index, Some(1));
        assert!(groups.iter().any(|g| g.scope.as_deref() == Some("c.new")
            && g.code == CodeQueryDiagnosticCode::CallRelationCandidateLimit));
        for subreason in ["no_structural_adapter", "reference_enumeration_incomplete"] {
            assert!(
                groups
                    .iter()
                    .any(|g| g.scope.as_deref() == Some("go.target")
                        && g.cause.kind == "native_call_inventory_incomplete"
                        && g.cause.subreason.as_deref() == Some(subreason)
                        && g.count == 1)
            );
        }
        for (scope, lane) in [
            ("a.new", "time_budget"),
            ("a.new", "files"),
            ("b.new", "time_budget"),
        ] {
            assert!(
                groups
                    .iter()
                    .any(|group| group.scope.as_deref() == Some(scope)
                        && group.cause.subreason.as_deref() == Some(lane)
                        && group.count == 1)
            );
        }
        assert_eq!(groups.len(), 9);
    }

    #[test]
    #[hardwon("#13950: typed scope and subcause must come from each call producer")]
    fn audited_payload_scopes_and_typed_causes() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
            ReceiverAnalysisWork, ReceiverBudgetLimit,
        };
        let key = |payload, subject: &str, code| {
            let mut value = incomplete_diagnostic(
                CodeQueryDiagnosticCode::CallRelationAnalysisFailed,
                Incompleteness::Operational(DiagnosticExecutionCause::Provider),
                "workspace",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("opaque"),
                vec![],
            );
            value.call_relation_facts = Some(Box::new(CallRelationDiagnostic::new(
                code,
                payload,
                subject.to_owned(),
            )));
            let diagnostics = QueryDiagnostics::from(vec![value]);
            diagnostic_presentation_key(diagnostics.iter().next().unwrap()).0
        };
        let scoped = key(
            CallRelationDiagnosticPayload::RustIncomingBudget {
                limits:
                    brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits {
                        receiver_budget: Default::default(),
                        max_files: 1,
                        max_source_bytes: 1,
                        max_candidates: 1,
                    },
            },
            "a.target",
            CallRelationDiagnosticCode::BudgetExhausted,
        );
        assert_eq!(scoped.scope.as_deref(), Some("a.target"));
        assert_eq!(scoped.cause.subreason, None);
        let scan = key(
            CallRelationDiagnosticPayload::BudgetFileOmitted,
            "a.caller",
            CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes),
        );
        assert_eq!(scan.scope.as_deref(), Some("a.caller"));
        assert_eq!(scan.cause.subreason.as_deref(), Some("source_bytes"));
        let budget = key(
            CallRelationDiagnosticPayload::GoBudget {
                limit: ReceiverBudgetLimit::ResolutionRounds,
                work: ReceiverAnalysisWork::default(),
            },
            "a.caller",
            CallRelationDiagnosticCode::BudgetExhausted,
        );
        assert_eq!(budget.scope.as_deref(), Some("a.caller"));
        assert_eq!(budget.cause.subreason.as_deref(), Some("resolution_rounds"));
        let incoming = key(
            CallRelationDiagnosticPayload::GoSourceUnavailable,
            "a.target",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        assert_eq!(incoming.scope.as_deref(), Some("a.target"));
        let stale = key(
            CallRelationDiagnosticPayload::GoSourceStale,
            "a.target",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        let stale_facts = key(
            CallRelationDiagnosticPayload::GoStructuralSourceStale,
            "a.target",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        assert_eq!(stale.scope.as_deref(), Some("a.target"));
        assert_eq!(stale_facts.scope.as_deref(), Some("a.target"));
        assert_eq!(stale.cause.subreason.as_deref(), Some("source_stale"));
        assert_eq!(
            stale_facts.cause.subreason.as_deref(),
            Some("structural_source_stale")
        );
        let file_only = key(
            CallRelationDiagnosticPayload::JavaSourceUnavailable,
            "call_source",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        assert_eq!(file_only.scope, None);
        let unowned = key(
            CallRelationDiagnosticPayload::RustOwnerUnavailable { enclosing: None },
            "call_source",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        assert_eq!(unowned.scope, None);
        let enclosing = key(
            CallRelationDiagnosticPayload::JavaBindingCount {
                count: None,
                enclosing: Some(CallRelationCanonicalTarget::Named {
                    name: "a.owner".to_owned(),
                }),
            },
            "call_source",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        assert_eq!(enclosing.scope.as_deref(), Some("a.owner"));
        let java = key(
            CallRelationDiagnosticPayload::JavaCallerIncomplete {
                kind: "missing_context".to_owned(),
            },
            "call_source",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        assert_eq!(java.scope, None);
        assert_eq!(java.cause.subreason.as_deref(), Some("missing_context"));
        let selected = key(
            CallRelationDiagnosticPayload::NativeUnavailable {
                reason: CallRelationSelectionReason::MissingBlob {
                    language: "rust".into(),
                    path: "a.rs".into(),
                },
            },
            "a.caller",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        assert_eq!(selected.scope.as_deref(), Some("a.caller"));
        assert_eq!(selected.cause.subreason.as_deref(), Some("missing_blob"));
        let failure = key(
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::StoreError,
            },
            "a.target",
            CallRelationDiagnosticCode::AnalysisFailed,
        );
        assert_eq!(failure.scope.as_deref(), Some("a.target"));
        assert_eq!(failure.cause.subreason.as_deref(), Some("store_error"));
    }
}
