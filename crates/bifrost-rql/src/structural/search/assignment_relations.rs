//! Exact assignment relations over prepared syntax and procedure-local flow.

use super::flow_state::flow_cause;
use super::*;
use brokk_bifrost_analysis::analyzer::declaration_range::DeclarationNameRangeContext;
use brokk_bifrost_analysis::analyzer::read_ledger::reason as derivation_reason;
use brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_definition_batch_with_source_exact_token_focus;
use std::cell::OnceCell;

use crate::analyzer::semantic::{
    BindingOriginIndex, LengthDelimitedDigest, MemoryAccessKind, MemoryLocationKind,
    SemanticCapability, SemanticEffect, SemanticGapKind, SemanticGapSubject, SemanticValueKind,
    SourceMappingKind,
};
use crate::analyzer::usages::effects::EffectCoverage;
use crate::query::{AssignmentRelationFilter, AssignmentRelationKind};
use brokk_bifrost_analysis::analyzer::{
    OverwrittenLocalCandidate, OverwrittenLocalSourceKind, PlainAssignmentCandidate,
    PlainAssignmentVerdict, go_overwritten_local_candidates, java_overwritten_local_candidates,
    js_ts_overwritten_local_candidates, plain_assignment_candidates,
    python_overwritten_local_candidates, rust_dead_write_macro_sources_by_binding,
    single_target_overwritten_local_candidates,
};
use brokk_bifrost_flow_api::flow_state::BindingInitializationAnswer;
use brokk_bifrost_flow_api::flow_state::DeadWriteAnswer;
use brokk_bifrost_flow_api::flow_state::FlowStateAxisSet;
use brokk_bifrost_flow_api::flow_state::FlowStateCompleteness;
use brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason;
use brokk_bifrost_flow_api::flow_state::FlowSubject;
use brokk_bifrost_flow_api::flow_state::OverwrittenUnreadAnswer;
use brokk_bifrost_flow_api::flow_state::SameEvaluationAnswer;
use brokk_bifrost_flow_api::flow_state::StateEventRow;
use brokk_bifrost_flow_lib::flow_state::FlowCertainty;
use brokk_bifrost_flow_lib::flow_state::FlowRelation;
use brokk_bifrost_flow_lib::flow_state::FlowStateAxis;
use brokk_bifrost_flow_lib::flow_state::FlowStateDerivation;
use brokk_bifrost_flow_lib::flow_state::FlowStateRequest;
use brokk_bifrost_flow_lib::flow_state::StateEventClass;

const ASSIGNMENT_RELATION_ID_DOMAIN: &[u8] = b"bifrost.code_query.assignment_relation.v1";
const ASSIGNMENT_RELATION_AXES: &[FlowStateAxis] = &[
    FlowStateAxis::BindingEvents,
    FlowStateAxis::ReachingRelation,
    FlowStateAxis::SameEvaluationRelation,
];
const OVERWRITTEN_UNREAD_AXES: &[FlowStateAxis] = &[
    FlowStateAxis::BindingEvents,
    FlowStateAxis::ReachingRelation,
];

// One procedure's undecided occurrence anchors and their batched answers.
#[derive(Default)]
struct NonbindingDefinitions {
    declaration_names: OnceCell<DeclarationNameRangeContext>,
    outcomes: HashMap<(usize, usize), Option<DefinitionLookupOutcome>>,
    deferred: bool,
}

fn plain_c_candidate(candidate: CAssignmentCandidate) -> PlainAssignmentCandidate {
    PlainAssignmentCandidate {
        points: candidate.point.into_iter().collect(),
        target: candidate.target,
        rhs_value: candidate.rhs_value,
        range: candidate.range,
        rhs_range: candidate.rhs_range,
        rhs_identifier_range: None,
        next_assignment_start: candidate.next_assignment_start,
        swap_type: None,
        verdict: match candidate.verdict {
            CAssignmentSyntaxVerdict::Supported => PlainAssignmentVerdict::Supported,
            CAssignmentSyntaxVerdict::Excluded => PlainAssignmentVerdict::Excluded,
            CAssignmentSyntaxVerdict::Unknown => PlainAssignmentVerdict::Unknown,
        },
        storage_kind: candidate.storage_kind,
        reason: candidate.reason,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn assignment_relation_expansions<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut semantic::SemanticQueryContext<'_>,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    environment_cache: &mut EnvironmentTraversalCache,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    procedure: &semantic::SemanticProcedureValue,
    filter: &AssignmentRelationFilter,
) -> Vec<PipelineExpansion> {
    let mut expansions = if filter.includes(AssignmentRelationKind::SelfAssignment)
        || filter.includes(AssignmentRelationKind::FailedSwap)
    {
        ordinary_assignment_relation_expansions(
            workspace,
            semantic,
            flow_state_cache,
            cancellation,
            diagnostics,
            procedure,
            filter,
        )
    } else {
        Vec::new()
    };
    if filter.includes(AssignmentRelationKind::SelfInitializer) {
        expansions.extend(
            super::initializer_relations::initializer_relation_expansions(
                workspace,
                semantic,
                flow_state_cache,
                cancellation,
                diagnostics,
                procedure,
            ),
        );
    }
    if filter.includes(AssignmentRelationKind::OverwrittenUnread) {
        expansions.extend(overwritten_unread_expansions(
            workspace,
            semantic,
            flow_state_cache,
            cancellation,
            diagnostics,
            procedure,
        ));
    }
    if filter.includes(AssignmentRelationKind::DeadWrite) {
        expansions.extend(dead_write_expansions(
            workspace,
            semantic,
            flow_state_cache,
            cancellation,
            diagnostics,
            procedure,
        ));
    }
    fill_written_binding_names(&mut expansions, environment_cache, workspace, procedure);
    expansions
}

fn fill_written_binding_names(
    expansions: &mut [PipelineExpansion],
    environment_cache: &mut EnvironmentTraversalCache,
    workspace: &WorkspaceAnalyzer,
    procedure: &semantic::SemanticProcedureValue,
) {
    use results::BindingNameUnknownReason as Unknown;
    let semantics = procedure.handle.semantics();
    let mut binding_index = None;
    let mut php_tree = None;
    let mut php_tree_loaded = false;
    let is_php = procedure.handle.artifact().key().language().language() == Language::Php;
    for expansion in expansions.iter_mut() {
        let PipelineValue::AssignmentRelation(row) = &mut expansion.value else {
            continue;
        };
        // Storage decides whether the written target can name a binding.
        if matches!(row.storage_kind, "member" | "element" | "indirect") {
            continue;
        }
        let Some(id) = row.target_value_id else {
            row.name_reason = Some(Unknown::TargetUnresolved);
            continue;
        };
        let id = u32::try_from(id).expect("assignment target originated as a ValueId");
        let target = semantics
            .value(crate::analyzer::semantic::ValueId::new(id))
            .expect("assignment target belongs to the procedure");
        match &target.kind {
            SemanticValueKind::Parameter {
                name: Some(name), ..
            } => {
                row.name = Some(name.to_string());
            }
            SemanticValueKind::Parameter { name: None, .. } => {
                row.name_reason = Some(Unknown::TargetUnnamed);
            }
            SemanticValueKind::Local => {
                let result = (|| {
                    let mapping = semantics
                        .source_mapping(target.source)
                        .expect("validated local value source mapping");
                    if mapping.kind != SourceMappingKind::Exact {
                        return Err(Unknown::SourceMappingInexact);
                    }
                    let span = mapping.locator.anchor().span();
                    let (start, end) = (span.start_byte() as usize, span.end_byte() as usize);
                    let (start, end) = if is_php {
                        if !php_tree_loaded {
                            php_tree = environment_cache
                                .php_assignment_tree_for(workspace.analyzer(), procedure);
                            php_tree_loaded = true;
                        }
                        let tree = php_tree.as_ref().ok_or(Unknown::SyntaxUnavailable)?;
                        let node = tree
                            .root_node()
                            .descendant_for_byte_range(start, end)
                            .filter(|node| node.start_byte() == start && node.end_byte() == end)
                            .ok_or(Unknown::SyntaxUnavailable)?;
                        let name = brokk_bifrost_php::structural::php_variable_name_node(node)
                            .ok_or(Unknown::SyntaxUnavailable)?;
                        (name.start_byte(), name.end_byte())
                    } else {
                        (start, end)
                    };
                    let (environment, index) = binding_index.get_or_insert_with(|| {
                        let environment = environment_cache
                            .environment_for(workspace.analyzer(), procedure.file());
                        let index = environment_cache.assignment_binding_index_for(
                            workspace.analyzer(),
                            procedure.file(),
                            procedure.handle.artifact().key().revision().content(),
                            &environment,
                        );
                        (environment, index)
                    });
                    match index.get(&(start, end)) {
                        Some(Some(i)) => Ok(environment.bindings[*i].name.clone()),
                        Some(None) => Err(Unknown::BinderAmbiguous),
                        None => Err(Unknown::BinderMissing),
                    }
                })();
                match result {
                    Ok(name) => row.name = Some(name),
                    Err(reason) => row.name_reason = Some(reason),
                }
            }
            _ => row.name_reason = Some(Unknown::TargetUnnamed),
        }
    }
}

/// Whether this language dialect publishes the requested assignment relation.
///
/// Keep this predicate next to the expansion dispatch so query preflight and
/// row execution cannot drift into disagreeing support claims.
pub(super) fn supports_relation(
    dialect: crate::analyzer::LanguageDialect,
    relation: AssignmentRelationKind,
) -> bool {
    let language = dialect.language();
    let cpp_family = matches!(
        dialect,
        crate::analyzer::LanguageDialect::CppC
            | crate::analyzer::LanguageDialect::Standard(Language::Cpp)
    );
    match relation {
        AssignmentRelationKind::SelfInitializer => cpp_family,
        AssignmentRelationKind::SelfAssignment | AssignmentRelationKind::FailedSwap => {
            matches!(
                language,
                Language::Java
                    | Language::JavaScript
                    | Language::TypeScript
                    | Language::Python
                    | Language::CSharp
                    | Language::Kotlin
                    | Language::Go
                    | Language::Scala
                    | Language::Rust
                    | Language::Php
                    | Language::Ruby
            ) || cpp_family
        }
        AssignmentRelationKind::OverwrittenUnread => {
            matches!(
                language,
                Language::Java
                    | Language::JavaScript
                    | Language::TypeScript
                    | Language::Python
                    | Language::Go
                    | Language::CSharp
                    | Language::Kotlin
                    | Language::Rust
                    | Language::Scala
                    | Language::Php
                    | Language::Ruby
            ) || cpp_family
        }
        AssignmentRelationKind::DeadWrite => {
            matches!(
                language,
                Language::CSharp
                    | Language::Kotlin
                    | Language::Rust
                    | Language::Scala
                    | Language::Php
                    | Language::Ruby
                    | Language::Java
                    | Language::JavaScript
                    | Language::TypeScript
                    | Language::Python
                    | Language::Go
            ) || cpp_family
        }
    }
}

fn ordinary_assignment_relation_expansions<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut semantic::SemanticQueryContext<'_>,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    procedure: &semantic::SemanticProcedureValue,
    filter: &AssignmentRelationFilter,
) -> Vec<PipelineExpansion> {
    let dialect = procedure.handle.artifact().key().language();
    let language = dialect.language();
    let self_selected = filter.includes(AssignmentRelationKind::SelfAssignment);
    let swap_selected = filter.includes(AssignmentRelationKind::FailedSwap);
    let self_supported = supports_relation(dialect, AssignmentRelationKind::SelfAssignment);
    let swap_supported = supports_relation(dialect, AssignmentRelationKind::FailedSwap);
    let cpp_family = matches!(
        dialect,
        crate::analyzer::LanguageDialect::CppC
            | crate::analyzer::LanguageDialect::Standard(Language::Cpp)
    );
    let mut unsupported = Vec::new();
    if self_selected && !self_supported {
        unsupported.push(AssignmentRelationKind::SelfAssignment.label());
    }
    if swap_selected && !swap_supported {
        unsupported.push(AssignmentRelationKind::FailedSwap.label());
    }
    if !unsupported.is_empty() {
        // Unsupported assignment rows for this procedure stay in its file.
        let _proof = GapCapture::local_diagnostic_proof(
            CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            WorkspaceRelativePath::try_from_path(procedure.file().rel_path()).ok(),
        );
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::single_file(procedure.file()),
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: procedure.diagnostic_source(),
            code: CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "{} has unsupported assignment relations {unsupported:?} for dialect {}",
                    procedure.wire_id(),
                    dialect.stable_label()
                ),
                format_args!(
                    "{} has unsupported assignment relations for dialect {}",
                    procedure.wire_id(),
                    dialect.stable_label()
                ),
                unsupported.iter(),
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: Some(rel_path_string(procedure.file())),
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }
    if !(self_selected && self_supported || swap_selected && swap_supported) {
        return Vec::new();
    }
    let candidates = if cpp_family {
        let candidates = c_assignment_candidates(workspace, &procedure.handle, cancellation);
        brokk_bifrost_analysis::analyzer::PlainAssignmentCandidates {
            rows: candidates.rows.into_iter().map(plain_c_candidate).collect(),
            complete: candidates.complete,
            reason: candidates.reason,
        }
    } else {
        plain_assignment_candidates(workspace, &procedure.handle, cancellation)
    };
    let candidate_cause = (!candidates.complete)
        .then(|| {
            report_candidate_gap(
                workspace,
                semantic,
                procedure,
                diagnostics,
                "assignment syntax qualification",
                candidates.reason,
            )
        })
        .flatten();
    if candidates.rows.is_empty() {
        return Vec::new();
    }
    let self_selected = self_selected && self_supported;
    let pairs = if swap_selected && swap_supported {
        candidates
            .rows
            .iter()
            .enumerate()
            .filter_map(|(first, candidate)| {
                let start = candidate.next_assignment_start?;
                let second = candidates
                    .rows
                    .binary_search_by_key(&start, |row| row.range.start_byte)
                    .ok()?;
                debug_assert!(second == 0 || candidates.rows[second - 1].range.start_byte != start);
                debug_assert!(
                    second + 1 == candidates.rows.len()
                        || candidates.rows[second + 1].range.start_byte != start
                );
                (candidate.verdict != PlainAssignmentVerdict::Excluded
                    && candidates.rows[second].verdict != PlainAssignmentVerdict::Excluded)
                    .then_some((first, second))
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    if !self_selected && pairs.is_empty() {
        return Vec::new();
    }
    if candidates
        .rows
        .iter()
        .all(|candidate| candidate.verdict == PlainAssignmentVerdict::Excluded)
    {
        return candidates
            .rows
            .into_iter()
            .filter(|_| self_selected)
            .map(|candidate| {
                row(
                    procedure,
                    candidate,
                    None,
                    "excluded",
                    "exact",
                    EffectCoverage::Exhaustive,
                    None,
                )
            })
            .collect();
    }

    let result = semantic.materialized_outcome(procedure.file());
    let Ok(outcome) = result else {
        let cause = result.err().and_then(|err| err.cause().execution_cause());
        let mut expansions = unavailable_expansions(
            procedure,
            &candidates.rows,
            &pairs,
            self_selected,
            "semantic_artifact_unavailable",
        );

        for expansion in &mut expansions {
            assignment_value(expansion).open_cause = cause;
        }
        finish_assignment_request(workspace, semantic, 0, procedure, &expansions, diagnostics);
        return expansions;
    };
    // A closed distinct-binding decision precedes all same-evaluation and
    // initialization proofs in the common qualifier. Unknown candidates also
    // return without flow proofs. Keep C/C++ and swap pairs on full flow.
    let narrow = (!cpp_family && pairs.is_empty()).then(|| {
        flow_state_cache.for_materialized_procedure_axes(
            workspace,
            procedure.file(),
            outcome.clone(),
            &procedure.handle,
            FlowStateAxisSet::of(OVERWRITTEN_UNREAD_AXES),
            cancellation,
        )
    });
    let narrow_decides_all = narrow.as_ref().is_some_and(|state| {
        let Some(derivation) = state
            .procedures
            .iter()
            .find(|derived| derived.procedure == procedure.handle.id())
        else {
            return false;
        };
        let origins = BindingOriginIndex::from_semantics(procedure.handle.semantics());
        // Full flow can add a field or property read at a candidate's RHS range;
        // that would make the full identity join ambiguous. Collect those spans
        // once per procedure instead of rescanning every event per candidate.
        let semantics = procedure.handle.semantics();
        let property_read_spans = semantics
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .filter(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Field | MemoryAccessKind::Property,
                        ..
                    }
                )
            })
            .filter_map(|event| {
                let span = semantics
                    .source_mapping(event.source)?
                    .locator
                    .anchor()
                    .span();
                Some((span.start_byte() as usize, span.end_byte() as usize))
            })
            .collect::<HashSet<_>>();
        let blockers = derivation
            .completeness
            .reasons()
            .iter()
            .filter(|reason| {
                reason.blocks(FlowStateAxis::BindingEvents)
                    && !matches!(
                        reason,
                        FlowStateIncompleteReason::BindingWithoutEstablishment { .. }
                    )
            })
            .collect::<Vec<_>>();
        let structural_incomplete = (!candidates.complete || !blockers.is_empty())
            && blockers.iter().all(|reason| match reason {
                FlowStateIncompleteReason::AxisUnsupported(axis) => match axis {
                    FlowStateAxis::BindingEvents => true,
                    FlowStateAxis::PropertyEvents
                    | FlowStateAxis::ReachingRelation
                    | FlowStateAxis::DominanceRelation
                    | FlowStateAxis::PropertyReachingRelation
                    | FlowStateAxis::PropertyDominanceRelation
                    | FlowStateAxis::SameEvaluationRelation => false,
                },
                FlowStateIncompleteReason::LoweringGap { kind, .. } => match kind {
                    SemanticGapKind::Ambiguous
                    | SemanticGapKind::Unknown
                    | SemanticGapKind::Unsupported
                    | SemanticGapKind::Unproven => true,
                    SemanticGapKind::ExceededBudget => false,
                },
                FlowStateIncompleteReason::NoSemanticProvider
                | FlowStateIncompleteReason::SemanticProviderFailed { .. }
                | FlowStateIncompleteReason::SemanticAnalysisPartial { .. }
                | FlowStateIncompleteReason::Cancelled
                | FlowStateIncompleteReason::SourceGenerationChanged
                | FlowStateIncompleteReason::BindingScopeLivenessUnavailable { .. }
                | FlowStateIncompleteReason::ControlProjectionRejected { .. }
                | FlowStateIncompleteReason::ModeledControlProjectionIncomplete { .. }
                | FlowStateIncompleteReason::GoPanicTerminatorUnproven
                | FlowStateIncompleteReason::GoPredeclaredBuiltinUnproven
                | FlowStateIncompleteReason::NoStructuralFacts
                | FlowStateIncompleteReason::BudgetExhausted { .. }
                | FlowStateIncompleteReason::PropertyBaseNotCanonical { .. }
                | FlowStateIncompleteReason::SelectedPropertyEndpointUnavailable { .. }
                | FlowStateIncompleteReason::BindingWithoutEstablishment { .. }
                | FlowStateIncompleteReason::BindingStateNotClosed { .. }
                | FlowStateIncompleteReason::PropertyProviderUnavailable
                | FlowStateIncompleteReason::PropertySnapshotBudgetExhausted { .. }
                | FlowStateIncompleteReason::PropertyProviderFailed { .. }
                | FlowStateIncompleteReason::PropertyAnalysisPartial { .. }
                | FlowStateIncompleteReason::PropertyReaching { .. }
                | FlowStateIncompleteReason::PropertyAxesNotDerived => false,
            });
        candidates
            .rows
            .iter()
            .all(|candidate| match candidate.verdict {
                PlainAssignmentVerdict::Excluded => true,
                PlainAssignmentVerdict::Unknown => true,
                PlainAssignmentVerdict::Supported => {
                    let property_read_at_rhs = candidate
                        .rhs_identifier_range
                        .as_ref()
                        .or(candidate.rhs_range.as_ref())
                        .is_some_and(|rhs| {
                            property_read_spans.contains(&(rhs.start_byte, rhs.end_byte))
                        });
                    let identities = exact_assignment_bindings(derivation, &origins, candidate)
                        .filter(|&(target, rhs)| {
                            binding_identities_are_closed(
                                procedure,
                                derivation,
                                &origins,
                                &[target, rhs],
                            )
                        });
                    (structural_incomplete && identities.is_none())
                        || (!property_read_at_rhs
                            && identities.is_some_and(|(target, rhs)| target != rhs))
                }
            })
    });
    #[cfg(test)]
    let narrow_decides_all = narrow_decides_all && !flow_state_cache.force_full_for_test;
    let state = if narrow_decides_all {
        narrow.expect("a deciding narrow state exists")
    } else {
        flow_state_cache.for_materialized_procedure(
            workspace,
            procedure.file(),
            outcome,
            &procedure.handle,
            cancellation,
        )
    };
    let Some(derivation) = state
        .procedures
        .iter()
        .find(|derived| derived.procedure == procedure.handle.id())
    else {
        let mut expansions = unavailable_expansions(
            procedure,
            &candidates.rows,
            &pairs,
            self_selected,
            "flow_state_unavailable",
        );
        let cause = flow_cause(state.completeness.reasons());
        for expansion in &mut expansions {
            assignment_value(expansion).open_cause = cause;
        }
        finish_assignment_request(workspace, semantic, 0, procedure, &expansions, diagnostics);
        return expansions;
    };
    let (proof_complete, proof_reasons) = if cpp_family {
        // An unrelated local that has no establishment is handled by each
        // candidate's initialization proof below. It must not hide a
        // separately initialized ordinary binding in the same C/C++ procedure
        // (for example, a volatile pointer sibling in one declaration).
        let reasons = derivation
            .completeness
            .reasons()
            .iter()
            .filter(|reason| {
                ASSIGNMENT_RELATION_AXES
                    .iter()
                    .any(|axis| reason.blocks(*axis))
                    && !matches!(
                        reason,
                        FlowStateIncompleteReason::BindingWithoutEstablishment { .. }
                    )
            })
            .cloned()
            .collect::<Vec<_>>();
        let completeness = if reasons.is_empty() {
            FlowStateCompleteness::Complete
        } else {
            FlowStateCompleteness::Incomplete {
                reasons: reasons.clone(),
            }
        };
        (
            candidates.complete
                && completeness.covers(FlowStateAxis::BindingEvents)
                && completeness.covers(FlowStateAxis::ReachingRelation)
                && completeness.covers(FlowStateAxis::SameEvaluationRelation),
            reasons,
        )
    } else {
        // The same-evaluation, reaching, and initialization proofs below
        // scope lowering gaps to each assignment. Only a procedure-wide hole
        // in the binding events blocks every candidate. A declared binding
        // that is never established cannot supply a proven write or an
        // initialized read, so it needs no procedure-wide block.
        let reasons = derivation
            .completeness
            .reasons()
            .iter()
            .filter(|reason| {
                reason.blocks(FlowStateAxis::BindingEvents)
                    && !matches!(
                        reason,
                        FlowStateIncompleteReason::BindingWithoutEstablishment { .. }
                    )
            })
            .cloned()
            .collect::<Vec<_>>();
        let binding_events_complete = reasons.is_empty();
        (candidates.complete && binding_events_complete, reasons)
    };

    let uncancelled = CancellationToken::new();
    let mut request = FlowStateRequest::new(
        cancellation.unwrap_or(&uncancelled),
        brokk_bifrost_flow_lib::flow_state::FlowStateRequestMemos::new(
            workspace.retention_budget(),
        ),
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
    );
    let mut definitions = NonbindingDefinitions::default();
    let mut deferred = Vec::new();
    let mut expansions = if self_selected {
        candidates
            .rows
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, candidate)| {
                definitions.deferred = false;
                let before = request.refusal_count();
                let mut expansion = if cpp_family {
                    qualify_c_candidate(
                        procedure,
                        derivation,
                        proof_complete,
                        candidate,
                        &mut request,
                    )
                } else {
                    qualify_candidate(
                        workspace,
                        &mut definitions,
                        procedure,
                        derivation,
                        proof_complete,
                        candidate,
                        &mut request,
                    )
                };
                record_refusals(&mut expansion, before, &request);
                if definitions.deferred {
                    deferred.push(index);
                }
                expansion
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    // First qualification leaves undecided static loads open. Resolve all
    // their distinct occurrence anchors together, then retry only those rows.
    if !deferred.is_empty() {
        let anchors = definitions.outcomes.keys().copied().collect::<Vec<_>>();
        let requests = anchors
            .iter()
            .map(|&(start_byte, end_byte)| DefinitionLookupRequest {
                file: procedure.file().clone(),
                line: None,
                column: None,
                start_byte: Some(start_byte),
                end_byte: Some(end_byte),
            })
            .collect();
        let outcomes = resolve_definition_batch_with_source_exact_token_focus(
            workspace.analyzer(),
            requests,
            procedure.file().clone(),
            Arc::from(procedure.source_text()),
            cancellation,
        );
        for (anchor, outcome) in anchors.into_iter().zip(outcomes) {
            definitions.outcomes.insert(anchor, Some(outcome));
        }
        // Cancelled resolution leaves the first pass's open rows intact.
        for index in deferred {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                break;
            }
            let before = request.refusal_count();
            expansions[index] = qualify_candidate(
                workspace,
                &mut definitions,
                procedure,
                derivation,
                proof_complete,
                candidates.rows[index].clone(),
                &mut request,
            );
            record_refusals(&mut expansions[index], before, &request);
        }
    }
    for (first, second) in pairs {
        let before = request.refusal_count();
        if let Some(mut pair) = qualify_failed_swap(
            procedure,
            derivation,
            proof_complete,
            &candidates.rows[first],
            &candidates.rows[second],
            &mut request,
        ) {
            record_refusals(&mut pair, before, &request);
            expansions.push(pair);
        }
    }
    // #6409: excluded or identity-decided self/swap candidates need no global
    // flow proof. Same-binding self assignments keep their scoped establishment,
    // same-evaluation and initialization proofs. Report global axes only when
    // a surviving candidate actually consults procedure-wide completeness.
    if expansions.iter().any(|expansion| {
        matches!(&expansion.value, PipelineValue::AssignmentRelation(value)
            if value.reason == Some("flow_state_incomplete"))
    }) {
        let completeness = if proof_reasons.is_empty() {
            FlowStateCompleteness::Complete
        } else {
            FlowStateCompleteness::Incomplete {
                reasons: proof_reasons.clone(),
            }
        };
        let diagnostic_start = diagnostics.len();
        // These diagnostics withhold this procedure's candidate rows, and `row`
        // builds every assignment row in the procedure's file.
        {
            let _proof = GapCapture::local_diagnostic_proof(
                CodeQueryDiagnosticCode::FlowStateAxisUnsupported,
                WorkspaceRelativePath::try_from_path(procedure.file().rel_path()).ok(),
            );
            flow_state_cache.report_completeness(
                workspace.analyzer(),
                &procedure.wire_id(),
                Some(procedure),
                language,
                &completeness,
                if cpp_family {
                    ASSIGNMENT_RELATION_AXES
                } else {
                    &[FlowStateAxis::BindingEvents]
                },
                derivation.generation,
                diagnostics,
            );
        }
        for diagnostic in &mut diagnostics[diagnostic_start..] {
            diagnostic.withheld_rows_path = Some(rel_path_string(procedure.file()));
        }
    }
    let proof_related = procedure.related_flow_reasons(&proof_reasons);
    for expansion in &mut expansions {
        if let PipelineValue::AssignmentRelation(value) = &mut expansion.value
            && value.reason == Some("flow_state_incomplete")
        {
            value.open_cause = value
                .open_cause
                .or_else(|| flow_cause(&proof_reasons))
                .or(candidate_cause);
            value.related.extend(proof_related.iter().cloned());
        }
    }
    finish_assignment_request(
        workspace,
        semantic,
        request.refusal_count(),
        procedure,
        &expansions,
        diagnostics,
    );
    expansions
}

fn report_candidate_gap(
    workspace: &WorkspaceAnalyzer,
    semantic: &mut semantic::SemanticQueryContext<'_>,
    procedure: &semantic::SemanticProcedureValue,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    stage: &str,
    reason: Option<&'static str>,
) -> Option<DerivationExecutionCause> {
    let cause = DerivationExecutionCause::from_reason(reason.unwrap_or(derivation_reason::UNKNOWN));
    if cause.is_some() {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=candidate_derivation detail={reason:?}",
                file!(),
                line!()
            )
        });
        workspace.analyzer().mark_execution_dependent();
        semantic.join_reuse(EXECUTION_DEPENDENT);
    }
    let _proof = (reason.is_some() && cause.is_none()).then(|| {
        GapCapture::local_diagnostic_proof(
            CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            WorkspaceRelativePath::try_from_path(procedure.file().rel_path()).ok(),
        )
    });
    let mut diagnostic = super::incomplete_diagnostic(
        CodeQueryDiagnosticCode::EffectDerivationIncomplete,
        Incompleteness::Content,
        procedure
            .handle
            .artifact()
            .key()
            .language()
            .language()
            .config_label(),
        brokk_bifrost_core::bounded_prose!(
            "{} has incomplete {stage} ({})",
            procedure.wire_id(),
            reason.unwrap_or(derivation_reason::UNKNOWN)
        ),
        Vec::new(),
    );
    diagnostic.source = procedure.diagnostic_source();
    diagnostic.record_source_gap_site();
    diagnostic.withheld_rows_path = Some(rel_path_string(procedure.file()));
    diagnostic.origin_paths = DiagnosticOriginPaths::single_file(procedure.file());
    diagnostics.push(super::QueryExecutionState::diagnostic(
        workspace.analyzer(),
        diagnostic,
        cause,
    ));
    cause
}

fn assignment_value(expansion: &mut PipelineExpansion) -> &mut AssignmentRelationValue {
    let PipelineValue::AssignmentRelation(value) = &mut expansion.value else {
        unreachable!("assignment qualification returns an assignment row")
    };
    value
}
fn record_refusals(
    expansion: &mut PipelineExpansion,
    before: usize,
    request: &FlowStateRequest<'_>,
) {
    if request.refusal_count() > before {
        assignment_value(expansion).open_cause = Some(DerivationExecutionCause::Budget);
    }
}

fn dead_write_expansions<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut semantic::SemanticQueryContext<'_>,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    procedure: &semantic::SemanticProcedureValue,
) -> Vec<PipelineExpansion> {
    let Some(ownership) = semantic.ownership_procedure(procedure) else {
        return Vec::new();
    };
    let procedure = &ownership;
    let infeasible_edges =
        brokk_bifrost_analysis::analyzer::semantic::rust_infeasible_control_edges(
            workspace,
            &procedure.handle,
            cancellation,
        );
    let dialect = procedure.handle.artifact().key().language();
    let cpp_family = matches!(
        dialect,
        crate::analyzer::LanguageDialect::CppC
            | crate::analyzer::LanguageDialect::Standard(Language::Cpp)
    );
    let mut candidates = if cpp_family {
        cpp_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
    } else {
        match dialect.language() {
            Language::Java => {
                java_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
            }
            Language::JavaScript | Language::TypeScript => {
                js_ts_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
            }
            Language::Python => {
                python_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
            }
            Language::Go => {
                go_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
            }
            _ => single_target_overwritten_local_candidates(
                workspace,
                &procedure.handle,
                cancellation,
            ),
        }
    };
    let mut unavailable_cause = None;
    let derivation = semantic
        .materialized_outcome(procedure.file())
        .inspect_err(|err| unavailable_cause = err.cause().execution_cause())
        .ok()
        .and_then(|outcome| {
            let file_state = flow_state_cache.for_materialized_procedure_axes(
                workspace,
                procedure.file(),
                outcome,
                &procedure.handle,
                FlowStateAxisSet::of(OVERWRITTEN_UNREAD_AXES),
                cancellation,
            );
            flow_state_cache.report_completeness(
                workspace.analyzer(),
                &procedure.wire_id(),
                Some(procedure),
                dialect.language(),
                &file_state.completeness,
                OVERWRITTEN_UNREAD_AXES,
                file_state.generation,
                diagnostics,
            );
            unavailable_cause = flow_cause(file_state.completeness.reasons());
            file_state
                .procedures
                .iter()
                .find(|derived| derived.procedure == procedure.handle.id())
                .cloned()
        });
    // Rust state events distinguish binding establishments from partial
    // memory stores. Formal parameters currently lack an entry establishment
    // event; see the closure-parameter golden case.
    if dialect.language() == Language::Rust
        && let Some(derivation) = &derivation
    {
        candidates.rows.clear();
        let mut candidate_by_write: std::collections::HashMap<
            (crate::analyzer::Range, crate::analyzer::semantic::ValueId),
            usize,
        > = std::collections::HashMap::new();
        for event in &derivation.events {
            if event.event_class != StateEventClass::Establish {
                continue;
            }
            let FlowSubject::Binding { value: binding } = event.subject else {
                continue;
            };
            if !matches!(
                procedure
                    .handle
                    .semantics()
                    .value(binding)
                    .map(|value| &value.kind),
                Some(SemanticValueKind::Local | SemanticValueKind::Parameter { .. })
            ) {
                continue;
            }
            if let Some(&row_index) = candidate_by_write.get(&(event.site.range, binding)) {
                candidates.rows[row_index].points.push(event.point);
            } else {
                candidate_by_write.insert((event.site.range, binding), candidates.rows.len());
                candidates.rows.push(OverwrittenLocalCandidate {
                    points: vec![event.point],
                    target: Some(binding),
                    rhs_value: Some(event.value),
                    range: event.site.range,
                    source_kind: OverwrittenLocalSourceKind::PlainAssignment,
                    verdict: PlainAssignmentVerdict::Supported,
                    reason: "qualified",
                });
            }
        }
    }
    let candidate_cause = (!candidates.complete)
        .then(|| {
            report_candidate_gap(
                workspace,
                semantic,
                procedure,
                diagnostics,
                "dead-write candidate discovery",
                candidates.reason,
            )
        })
        .flatten();
    if dialect.language() != Language::Rust {
        // Existing overwritten-unread collectors intentionally exclude
        // compound writes. Dead-write must retain them as explicit Open
        // candidates until each language hook can establish the post-update
        // value, including the compound LHS read.
        for candidate in &mut candidates.rows {
            if candidate.reason == "compound_assignment" {
                candidate.verdict = PlainAssignmentVerdict::Unknown;
                candidate.reason = "compound_assignment_write_unenumerated";
            }
        }
    }
    let formal_sources = procedure
        .handle
        .semantics()
        .values()
        .iter()
        .filter(|value| matches!(&value.kind, SemanticValueKind::Parameter { .. }))
        .map(|value| procedure.mapping_source(value.source))
        .collect::<Vec<_>>();
    if !formal_sources.is_empty() {
        let mut diagnostic = super::incomplete_diagnostic(
            CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            brokk_bifrost_rql::Incompleteness::Content,
            dialect.language().config_label(),
            brokk_bifrost_core::bounded_prose!(
                "{} dead-write formal parameter candidates are not enumerated: {}",
                procedure.wire_id(),
                if dialect.language() == Language::Rust {
                    "no entry establishment (G6 M2)"
                } else {
                    "the current language candidate collector excludes formal writes"
                }
            ),
            Vec::new(),
        );
        diagnostic.source = procedure.diagnostic_source();
        diagnostic.record_source_gap_site();
        diagnostic.origin_paths = DiagnosticOriginPaths::single_file(procedure.file());
        diagnostic.related = formal_sources
            .into_iter()
            .map(|source| CodeQueryRelatedSource {
                source,
                label: "formal_parameter_write_unenumerated".into(),
            })
            .collect();
        diagnostics.push(diagnostic);
    }
    let macro_evidence = if dialect.language() == Language::Rust {
        rust_dead_write_macro_sources_by_binding(
            workspace,
            &procedure.handle,
            &candidates
                .rows
                .iter()
                .filter_map(|row| row.target)
                .collect::<Vec<_>>(),
            cancellation,
        )
    } else {
        std::collections::HashMap::new()
    };
    let establishment_index = derivation.as_ref().map(|derivation| {
        let mut index = std::collections::HashMap::new();
        for event in &derivation.events {
            if event.event_class == StateEventClass::Establish
                && let FlowSubject::Binding { value } = event.subject
            {
                index
                    .entry((event.point, value))
                    .and_modify(|unique| *unique = None)
                    .or_insert(Some(event.event));
            }
        }
        index
    });
    let uncancelled = CancellationToken::new();
    let mut request = FlowStateRequest::new(
        cancellation.unwrap_or(&uncancelled),
        brokk_bifrost_flow_lib::flow_state::FlowStateRequestMemos::new(
            workspace.retention_budget(),
        ),
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
    );
    if dialect.language() == Language::Rust {
        use crate::analyzer::semantic::workspace_oracle::value_flow::{
            GapDischargeVerdict, logical_gap_is_discharged,
        };
        use crate::analyzer::semantic::{SemanticBudget, SemanticRequest};
        let mut budget = SemanticBudget::default();
        let mut cleanup_request = SemanticRequest::new(&mut budget, request.cancellation);
        let mut inert = None;
        let mut discharged = HashSet::default();
        for gap in procedure.handle.semantics().gaps() {
            for logical in procedure.handle.semantics().logical_gaps_of(gap) {
                match logical_gap_is_discharged(
                    &workspace.semantic_oracle_provider(),
                    logical,
                    &procedure.handle,
                    &mut cleanup_request,
                    &mut inert,
                ) {
                    Ok(GapDischargeVerdict::Discharged) if !cleanup_request.stop_observed() => {
                        discharged.insert(logical.key());
                    }
                    Ok(_) | Err(_) => {}
                }
                if cleanup_request.stop_observed() {
                    break;
                }
            }
            if cleanup_request.stop_observed() {
                break;
            }
        }
        request = request.with_discharged_observation_gaps(procedure.handle.clone(), discharged);
    }
    let mut expansions = Vec::with_capacity(candidates.rows.len());
    for candidate in candidates.rows {
        let before = request.refusal_count();
        let mut reasons = Vec::new();
        let mut read_witness = None;
        let (verdict, proof, coverage, reason) = if !candidates.complete {
            (
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                candidates.reason,
            )
        } else if candidate.verdict == PlainAssignmentVerdict::Excluded {
            (
                "excluded",
                "exact",
                EffectCoverage::Exhaustive,
                Some(candidate.reason),
            )
        } else if candidate.verdict == PlainAssignmentVerdict::Unknown {
            (
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some(candidate.reason),
            )
        } else if let (Some(derivation), Some(target)) = (&derivation, candidate.target) {
            let (macro_sources, safe_macro_sources) = macro_evidence
                .get(&target)
                .map(|(all, safe)| (all.as_slice(), safe.as_slice()))
                .unwrap_or((&[], &[]));
            let mut live = false;
            let mut open = false;
            let mut dead = false;
            for &point in &candidate.points {
                let Some(write_event) = establishment_index
                    .as_ref()
                    .and_then(|index| index.get(&(point, target)))
                    .copied()
                    .flatten()
                else {
                    open = true;
                    continue;
                };
                match derivation.dead_write_local_with_feasible_edges(
                    &procedure.handle,
                    write_event,
                    macro_sources,
                    safe_macro_sources,
                    &infeasible_edges,
                    &mut request,
                ) {
                    DeadWriteAnswer::Dead => dead = true,
                    DeadWriteAnswer::Live { read_event } => {
                        live = true;
                        if read_witness.is_none() {
                            read_witness = Some(derivation.event(read_event).clone());
                        }
                    }
                    DeadWriteAnswer::Unreachable => {}
                    DeadWriteAnswer::Open { reasons: opened } => {
                        open = true;
                        reasons.extend(opened);
                    }
                }
            }
            if open {
                (
                    derivation_reason::UNKNOWN,
                    derivation_reason::UNKNOWN,
                    EffectCoverage::Open,
                    Some("write_liveness_open"),
                )
            } else if live {
                ("live", "exact", EffectCoverage::Exhaustive, None)
            } else if dead {
                ("dead", "exact", EffectCoverage::Exhaustive, None)
            } else {
                (
                    "excluded",
                    "exact",
                    EffectCoverage::Exhaustive,
                    Some("unreachable_write"),
                )
            }
        } else {
            (
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some("flow_state_unavailable"),
            )
        };
        let mut expansion = overwritten_row(
            procedure,
            candidate,
            verdict,
            proof,
            coverage,
            reason,
            Vec::new(),
        );
        let PipelineValue::AssignmentRelation(value) = &mut expansion.value else {
            unreachable!()
        };
        value.relation_kind = "dead_write";
        if !candidates.complete {
            value.open_cause = candidate_cause;
        } else if reason == Some("flow_state_unavailable") {
            value.open_cause = unavailable_cause;
        }
        value.open_reasons = reasons
            .iter()
            .map(|reason| write_liveness_open_reason(procedure, reason))
            .collect();
        value.open_reasons.sort_by_cached_key(|reason| {
            serde_json::to_string(reason).expect("typed reason serialization")
        });
        value.reason_codes = value
            .open_reasons
            .iter()
            .map(|reason| reason.code().to_owned())
            .collect();
        if verdict == "live" {
            value.read_event = read_witness;
        }
        let mut digest = LengthDelimitedDigest::new(ASSIGNMENT_RELATION_ID_DOMAIN);
        digest.push(value.id.as_bytes());
        digest.push(value.relation_kind.as_bytes());
        value.id = digest.finish().to_string();
        record_refusals(&mut expansion, before, &request);
        expansions.push(with_flow_reasons(expansion, procedure, &reasons));
    }
    finish_assignment_request(
        workspace,
        semantic,
        request.refusal_count(),
        procedure,
        &expansions,
        diagnostics,
    );
    expansions
}

fn finish_assignment_request(
    workspace: &WorkspaceAnalyzer,
    semantic: &mut semantic::SemanticQueryContext<'_>,
    refusals: usize,
    procedure: &semantic::SemanticProcedureValue,
    expansions: &[PipelineExpansion],
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    let cause = expansions
        .iter()
        .find_map(|expansion| match &expansion.value {
            PipelineValue::AssignmentRelation(value) => value.open_cause,
            _ => None,
        });
    if refusals > 0 || cause.is_some() {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=assignment_request cfg_refusals={refusals} detail={cause:?}",
                file!(),
                line!()
            )
        });
        workspace.analyzer().mark_execution_dependent();
        semantic.join_reuse(EXECUTION_DEPENDENT);
    }
    report_open_candidates(workspace, procedure, expansions, diagnostics);
}

fn overwritten_unread_expansions<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut semantic::SemanticQueryContext<'_>,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    procedure: &semantic::SemanticProcedureValue,
) -> Vec<PipelineExpansion> {
    let dialect = procedure.handle.artifact().key().language();
    let cpp_family = matches!(
        dialect,
        crate::analyzer::LanguageDialect::CppC
            | crate::analyzer::LanguageDialect::Standard(Language::Cpp)
    );
    if !supports_relation(dialect, AssignmentRelationKind::OverwrittenUnread) {
        let _proof = GapCapture::local_diagnostic_proof(
            CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            WorkspaceRelativePath::try_from_path(procedure.file().rel_path()).ok(),
        );
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::single_file(procedure.file()),
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: procedure.diagnostic_source(),
            code: CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: dialect.language().config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "{} has unsupported overwritten-unread assignment relation for dialect {}",
                procedure.wire_id(),
                dialect.stable_label()
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: Some(rel_path_string(procedure.file())),
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
        return Vec::new();
    }
    let mut candidates = if cpp_family {
        cpp_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
    } else {
        match dialect.language() {
            Language::Java => {
                java_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
            }
            Language::JavaScript | Language::TypeScript => {
                js_ts_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
            }
            Language::Python => {
                python_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
            }
            Language::Go => {
                go_overwritten_local_candidates(workspace, &procedure.handle, cancellation)
            }
            Language::CSharp
            | Language::Kotlin
            | Language::Rust
            | Language::Scala
            | Language::Php
            | Language::Ruby => single_target_overwritten_local_candidates(
                workspace,
                &procedure.handle,
                cancellation,
            ),
            _ => unreachable!("dialect was validated"),
        }
    };
    // C/C++ macro and in-procedure preprocessing facts are procedure-wide.
    // Keep every otherwise supported row open when either fact is present;
    // the flow graph alone cannot prove that the source write was the one
    // lowered by the analyzer.
    let mut rewritten_reason = None;
    if cpp_family && !candidates.complete {
        let reason = candidates
            .reason
            .unwrap_or("syntax_qualification_incomplete");
        rewritten_reason = Some(reason);
        for candidate in &mut candidates.rows {
            if candidate.verdict == PlainAssignmentVerdict::Supported {
                candidate.verdict = PlainAssignmentVerdict::Unknown;
                candidate.reason = reason;
            }
        }
    }
    let candidate_cause = (!candidates.complete)
        .then(|| {
            report_candidate_gap(
                workspace,
                semantic,
                procedure,
                diagnostics,
                "overwritten-local syntax qualification",
                candidates.reason,
            )
        })
        .flatten();
    if candidates.rows.is_empty() {
        return Vec::new();
    }
    let result = semantic.materialized_outcome(procedure.file());
    let Ok(outcome) = result else {
        let cause = result.err().and_then(|err| err.cause().execution_cause());
        let mut expansions = candidates
            .rows
            .into_iter()
            .map(|candidate| {
                overwritten_row(
                    procedure,
                    candidate,
                    derivation_reason::UNKNOWN,
                    derivation_reason::UNKNOWN,
                    EffectCoverage::Open,
                    Some("semantic_artifact_unavailable"),
                    Vec::new(),
                )
            })
            .collect::<Vec<_>>();

        for expansion in &mut expansions {
            assignment_value(expansion).open_cause = cause;
        }
        finish_assignment_request(workspace, semantic, 0, procedure, &expansions, diagnostics);
        return expansions;
    };
    let state = flow_state_cache.for_materialized_procedure_axes(
        workspace,
        procedure.file(),
        outcome,
        &procedure.handle,
        FlowStateAxisSet::of(OVERWRITTEN_UNREAD_AXES),
        cancellation,
    );
    let Some(derivation) = state
        .procedures
        .iter()
        .find(|derived| derived.procedure == procedure.handle.id())
    else {
        let mut expansions = candidates
            .rows
            .into_iter()
            .map(|candidate| {
                overwritten_row(
                    procedure,
                    candidate,
                    derivation_reason::UNKNOWN,
                    derivation_reason::UNKNOWN,
                    EffectCoverage::Open,
                    Some("flow_state_unavailable"),
                    Vec::new(),
                )
            })
            .collect::<Vec<_>>();
        let cause = flow_cause(state.completeness.reasons());
        for expansion in &mut expansions {
            assignment_value(expansion).open_cause = cause;
        }
        finish_assignment_request(workspace, semantic, 0, procedure, &expansions, diagnostics);
        return expansions;
    };
    flow_state_cache.report_completeness(
        workspace.analyzer(),
        &procedure.wire_id(),
        Some(procedure),
        dialect.language(),
        &derivation.overwrite_observation_completeness(&procedure.handle),
        OVERWRITTEN_UNREAD_AXES,
        derivation.generation,
        diagnostics,
    );
    let uncancelled = CancellationToken::new();
    let mut request = FlowStateRequest::new(
        cancellation.unwrap_or(&uncancelled),
        brokk_bifrost_flow_lib::flow_state::FlowStateRequestMemos::new(
            workspace.retention_budget(),
        ),
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
    );
    let mut expansions = Vec::with_capacity(candidates.rows.len());
    for candidate in candidates.rows {
        let before = request.refusal_count();
        match candidate.verdict {
            PlainAssignmentVerdict::Excluded => {
                expansions.push(overwritten_row(
                    procedure,
                    candidate,
                    "excluded",
                    "exact",
                    EffectCoverage::Exhaustive,
                    None,
                    Vec::new(),
                ));
                continue;
            }
            PlainAssignmentVerdict::Unknown => {
                // A C row reopened by an incomplete qualification shares its stop.
                let reopened = rewritten_reason == Some(candidate.reason);
                let mut row = overwritten_row(
                    procedure,
                    candidate,
                    derivation_reason::UNKNOWN,
                    derivation_reason::UNKNOWN,
                    EffectCoverage::Open,
                    None,
                    Vec::new(),
                );
                if reopened {
                    assignment_value(&mut row).open_cause = candidate_cause;
                }
                expansions.push(row);
                continue;
            }
            PlainAssignmentVerdict::Supported => {}
        }
        let Some(target) = candidate.target.filter(|_| !candidate.points.is_empty()) else {
            expansions.push(overwritten_row(
                procedure,
                candidate,
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some("semantic_join_missing"),
                Vec::new(),
            ));
            continue;
        };
        // A source assignment can have several cleanup-path copies. A source
        // finding needs the overwrite proof for every reachable copy; a read
        // on any one copy is sufficient to retain the source assignment.
        let mut replacements = Vec::new();
        let mut has_proven_copy = false;
        let mut counterexample = None;
        let mut incomplete = None;
        let mut incomplete_reasons = Vec::new();
        for &point in &candidate.points {
            let Some(write) = unique_establishment(derivation, point, target) else {
                incomplete = Some("assignment_establishment_ambiguous");
                continue;
            };
            if matches!(
                dialect.language(),
                Language::JavaScript | Language::TypeScript
            ) && candidate.source_kind == OverwrittenLocalSourceKind::PlainAssignment
            {
                match derivation.binding_initialization_before_establishment(
                    &procedure.handle,
                    write.event,
                    &mut request,
                ) {
                    BindingInitializationAnswer::Proven => {}
                    BindingInitializationAnswer::Unreachable => continue,
                    BindingInitializationAnswer::MayBeUninitialized => {
                        incomplete = Some("target_initialization_unproved");
                        continue;
                    }
                    BindingInitializationAnswer::Open { reasons } => {
                        incomplete_reasons.extend(reasons);
                        incomplete = Some("target_initialization_unproved");
                        continue;
                    }
                }
            }
            let proof_start = request.refusal_count();
            let answer =
                derivation.overwritten_unread_local(&procedure.handle, write.event, &mut request);
            match answer {
                OverwrittenUnreadAnswer::Proven { replacement_events } => {
                    has_proven_copy = true;
                    replacements.extend(replacement_events);
                }
                OverwrittenUnreadAnswer::ReadBeforeOverwrite { .. } => {
                    counterexample = Some("read_before_overwrite");
                }
                OverwrittenUnreadAnswer::PathWithoutOverwrite => {
                    counterexample = Some("path_without_overwrite");
                }
                OverwrittenUnreadAnswer::Unreachable => {}
                OverwrittenUnreadAnswer::Open { reasons } => {
                    incomplete = Some("overwrite_proof_open");
                    incomplete_reasons.extend(reasons.iter().cloned());
                    let cause = flow_cause(&reasons).or_else(|| {
                        (request.refusal_count() > proof_start)
                            .then_some(DerivationExecutionCause::Budget)
                    });
                    let _proof = cause.is_none().then(|| {
                        GapCapture::local_diagnostic_proof(
                            CodeQueryDiagnosticCode::EffectDerivationIncomplete,
                            WorkspaceRelativePath::try_from_path(procedure.file().rel_path()).ok(),
                        )
                    });
                    diagnostics.push(super::QueryExecutionState::diagnostic(
                        workspace.analyzer(),
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::single_file(procedure.file()),
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: Default::default(),
                            undecided_call_sites: Default::default(),
                            call_relation_facts: None,
                            uses_omissions: Vec::new(),
                            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                            related: procedure.related_flow_reasons(&reasons),
                            source: procedure.diagnostic_source(),
                            code: CodeQueryDiagnosticCode::EffectDerivationIncomplete,
                            impact: CodeQueryDiagnosticImpact::Incomplete,
                            branch: Vec::new(),
                            language: dialect.language().config_label(),
                            message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                                format_args!(
                                    "{} has open overwritten-unread proof at {:?}: {reasons:?}",
                                    procedure.wire_id(),
                                    candidate.range,
                                ),
                                format_args!(
                                    "{} has open overwritten-unread proof at {:?}",
                                    procedure.wire_id(),
                                    candidate.range
                                ),
                                reasons.iter(),
                            ),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: Some(rel_path_string(procedure.file())),
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        }),
                        cause,
                    ));
                }
            }
        }
        let mut expansion = if let Some(reason) = incomplete {
            overwritten_row(
                procedure,
                candidate,
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some(reason),
                Vec::new(),
            )
        } else if let Some(reason) = counterexample {
            overwritten_row(
                procedure,
                candidate,
                "excluded",
                "exact",
                EffectCoverage::Exhaustive,
                Some(reason),
                Vec::new(),
            )
        } else if has_proven_copy {
            replacements.sort_unstable();
            replacements.dedup();
            overwritten_row(
                procedure,
                candidate,
                "overwritten_unread",
                "exact",
                EffectCoverage::Exhaustive,
                None,
                replacements
                    .into_iter()
                    .map(|event| derivation.event(event).clone())
                    .collect(),
            )
        } else {
            overwritten_row(
                procedure,
                candidate,
                "excluded",
                "exact",
                EffectCoverage::Exhaustive,
                Some("unreachable_write"),
                Vec::new(),
            )
        };
        record_refusals(&mut expansion, before, &request);
        expansions.push(with_flow_reasons(expansion, procedure, &incomplete_reasons));
    }
    finish_assignment_request(
        workspace,
        semantic,
        request.refusal_count(),
        procedure,
        &expansions,
        diagnostics,
    );
    expansions
}

fn overwritten_row(
    procedure: &semantic::SemanticProcedureValue,
    candidate: OverwrittenLocalCandidate,
    verdict: &'static str,
    proof: &'static str,
    coverage: EffectCoverage,
    reason: Option<&'static str>,
    replacement_events: Vec<brokk_bifrost_flow_api::flow_state::StateEventRow>,
) -> PipelineExpansion {
    let storage_kind = if candidate.verdict == PlainAssignmentVerdict::Supported {
        "ordinary_local"
    } else {
        derivation_reason::UNKNOWN
    };
    let mut expansion = row(
        procedure,
        PlainAssignmentCandidate {
            points: candidate.points,
            target: candidate.target,
            rhs_value: candidate.rhs_value,
            range: candidate.range,
            rhs_range: None,
            rhs_identifier_range: None,
            next_assignment_start: None,
            swap_type: None,
            verdict: candidate.verdict,
            storage_kind,
            reason: candidate.reason,
        },
        None,
        verdict,
        proof,
        coverage,
        reason,
    );
    let PipelineValue::AssignmentRelation(value) = &mut expansion.value else {
        unreachable!("row constructs an assignment relation")
    };
    value.relation_kind = "overwritten_unread";
    let mut digest = LengthDelimitedDigest::new(ASSIGNMENT_RELATION_ID_DOMAIN);
    digest.push(value.id.as_bytes());
    digest.push(value.relation_kind.as_bytes());
    value.id = digest.finish().to_string();
    value.replacement_events = replacement_events;
    expansion
}

fn unavailable_expansions(
    procedure: &semantic::SemanticProcedureValue,
    candidates: &[PlainAssignmentCandidate],
    pairs: &[(usize, usize)],
    self_selected: bool,
    reason: &'static str,
) -> Vec<PipelineExpansion> {
    let mut expansions = if self_selected {
        candidates
            .iter()
            .cloned()
            .map(|candidate| {
                row(
                    procedure,
                    candidate,
                    None,
                    derivation_reason::UNKNOWN,
                    derivation_reason::UNKNOWN,
                    EffectCoverage::Open,
                    Some(reason),
                )
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    for &(first, second) in pairs {
        expansions.push(swap_row(
            procedure,
            &candidates[first],
            &candidates[second],
            None,
            derivation_reason::UNKNOWN,
            derivation_reason::UNKNOWN,
            EffectCoverage::Open,
            Some(reason),
        ));
    }
    expansions
}

fn report_open_candidates(
    workspace: &WorkspaceAnalyzer,
    procedure: &semantic::SemanticProcedureValue,
    expansions: &[PipelineExpansion],
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    // One summary per cause; the content rows (`None`) come first.
    let mut by_cause = std::collections::BTreeMap::<_, Vec<_>>::new();
    for expansion in expansions {
        if let PipelineValue::AssignmentRelation(value) = &expansion.value
            && value.coverage == EffectCoverage::Open
        {
            by_cause
                .entry(value.open_cause)
                .or_default()
                .push(value.as_ref());
        }
    }
    for (cause, rows) in by_cause {
        let mut open_reasons = rows
            .iter()
            .map(|value| value.reason.unwrap_or(derivation_reason::UNKNOWN))
            .collect::<Vec<_>>();
        open_reasons.sort_unstable();
        open_reasons.dedup();
        if !open_reasons.is_empty() {
            let language = procedure
                .handle
                .artifact()
                .key()
                .language()
                .language()
                .config_label();
            // The stop is part of the text so that query normalization, which
            // ignores incompleteness, keeps each cause's summary separate.
            let stop = match cause {
                None => "",
                Some(DerivationExecutionCause::Cancelled) => " after cancellation",
                Some(DerivationExecutionCause::Budget) => " after an exhausted budget",
                Some(DerivationExecutionCause::Snapshot) => " after a source snapshot change",
                Some(DerivationExecutionCause::Provider) => " after a provider failure",
            };
            let message = brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "{} has open assignment-relation candidates{stop}: {open_reasons:?}",
                    procedure.wire_id()
                ),
                format_args!(
                    "{} has open assignment-relation candidates{stop}",
                    procedure.wire_id()
                ),
                open_reasons.iter(),
            );
            // Only a content gap is a file-local row gap; an operational
            // summary must not record one.
            let mut diagnostic = if cause.is_none() {
                brokk_bifrost_rql_api::structural::results::incomplete_file_gap_diagnostic(
                    CodeQueryDiagnosticCode::EffectDerivationIncomplete,
                    language,
                    message,
                    WorkspaceRelativePath::try_from_path(procedure.file().rel_path()).ok(),
                )
            } else {
                super::incomplete_diagnostic(
                    CodeQueryDiagnosticCode::EffectDerivationIncomplete,
                    Incompleteness::Content,
                    language,
                    message,
                    Vec::new(),
                )
            };
            diagnostic.source = procedure.diagnostic_source();
            diagnostic.record_source_gap_site();
            let mut seen = HashSet::default();
            diagnostic.related = rows
                .iter()
                .flat_map(|value| &value.related)
                .filter(|related| seen.insert((*related).clone()))
                .cloned()
                .collect();
            diagnostic.withheld_rows_path = Some(rel_path_string(procedure.file()));
            diagnostic.origin_paths = DiagnosticOriginPaths::single_file(procedure.file());
            diagnostics.push(super::QueryExecutionState::diagnostic(
                workspace.analyzer(),
                diagnostic,
                cause,
            ));
        }
    }
}

fn write_liveness_open_reason(
    procedure: &semantic::SemanticProcedureValue,
    reason: &FlowStateIncompleteReason,
) -> CodeQueryWriteLivenessOpenReason {
    use CodeQueryWriteLivenessOpenReason as Out;
    use FlowStateIncompleteReason::*;
    match reason {
        AxisUnsupported(axis) => Out::AxisUnsupported { axis: axis.label() },
        NoSemanticProvider => Out::NoSemanticProvider,
        SemanticProviderFailed { detail } => Out::SemanticProviderFailed {
            detail: detail.clone(),
        },
        SemanticAnalysisPartial { detail } => Out::SemanticAnalysisPartial {
            detail: detail.clone(),
        },
        Cancelled => Out::Cancelled,
        SourceGenerationChanged => Out::SourceGenerationChanged,
        BindingScopeLivenessUnavailable { detail } => Out::BindingScopeLivenessUnavailable {
            detail: detail.clone(),
        },
        ControlProjectionRejected { detail } => Out::ControlProjectionRejected {
            detail: detail.clone(),
        },
        ModeledControlProjectionIncomplete { detail } => Out::ModeledControlProjectionIncomplete {
            detail: detail.clone(),
        },
        GoPredeclaredBuiltinUnproven => Out::SemanticAnalysisPartial {
            detail: "a Go predeclared builtin assumption is not proven to refer to the predeclared identifier".into(),
        },
        GoPanicTerminatorUnproven => Out::SemanticAnalysisPartial {
            detail: "the Go panic terminator is not proven to refer to the predeclared builtin"
                .into(),
        },
        NoStructuralFacts => Out::NoStructuralFacts,
        LoweringGap {
            capability,
            kind,
            detail,
            gaps,
        } => Out::LoweringGap {
            capability: capability.label(),
            kind: kind.label(),
            detail: detail.clone(),
            gap_ids: gaps.iter().map(|gap| gap.get()).collect(),
            sources: gaps
                .iter()
                .flat_map(|id| {
                    let gap = procedure
                        .handle
                        .semantics()
                        .gap(*id)
                        .expect("reason gap belongs to procedure");
                    procedure.related_gaps(std::iter::once(gap))
                })
                .collect(),
        },
        BudgetExhausted { axis, detail } => Out::BudgetExhausted {
            axis: axis.label(),
            detail: detail.clone(),
        },
        BindingStateNotClosed { binding } => Out::BindingStateNotClosed {
            binding_value_id: u64::from(binding.get()),
        },
        // The dead-write proof selects binding and reaching reasons and
        // explicitly removes BindingWithoutEstablishment. Property-only
        // reasons cannot pass that construction boundary.
        PropertyBaseNotCanonical { .. }
        | SelectedPropertyEndpointUnavailable { .. }
        | BindingWithoutEstablishment { .. }
        | PropertyProviderUnavailable
        | PropertyProviderFailed { .. }
        | PropertyAnalysisPartial { .. }
        | PropertySnapshotBudgetExhausted { .. }
        | PropertyReaching { .. }
        | PropertyAxesNotDerived => {
            unreachable!("dead-write proof returned a nonbinding reason: {reason:?}")
        }
    }
}

fn with_flow_reasons(
    mut expansion: PipelineExpansion,
    procedure: &semantic::SemanticProcedureValue,
    reasons: &[brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason],
) -> PipelineExpansion {
    let value = assignment_value(&mut expansion);
    value.open_cause = value.open_cause.or_else(|| flow_cause(reasons));
    value
        .related
        .extend(procedure.related_flow_reasons(reasons));
    expansion
}

/// Qualify one C candidate. C proves its prior definition by an exact unique
/// reaching origin over a completely covered procedure.
fn qualify_c_candidate(
    procedure: &semantic::SemanticProcedureValue,
    derivation: &FlowStateDerivation,
    flow_complete: bool,
    candidate: PlainAssignmentCandidate,
    request: &mut FlowStateRequest<'_>,
) -> PipelineExpansion {
    match candidate.verdict {
        PlainAssignmentVerdict::Excluded => {
            return row(
                procedure,
                candidate,
                None,
                "excluded",
                "exact",
                EffectCoverage::Exhaustive,
                None,
            );
        }
        PlainAssignmentVerdict::Unknown => {
            return row(
                procedure,
                candidate,
                None,
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                None,
            );
        }
        PlainAssignmentVerdict::Supported => {}
    }
    if !flow_complete {
        return row(
            procedure,
            candidate,
            None,
            derivation_reason::UNKNOWN,
            derivation_reason::UNKNOWN,
            EffectCoverage::Open,
            Some("flow_state_incomplete"),
        );
    }
    let (&[point], Some(target), Some(rhs_range)) = (
        candidate.points.as_slice(),
        candidate.target,
        candidate.rhs_range,
    ) else {
        return row(
            procedure,
            candidate,
            None,
            derivation_reason::UNKNOWN,
            derivation_reason::UNKNOWN,
            EffectCoverage::Open,
            Some("semantic_join_missing"),
        );
    };
    let Some(establishment) = unique_establishment(derivation, point, target) else {
        return row(
            procedure,
            candidate,
            None,
            derivation_reason::UNKNOWN,
            derivation_reason::UNKNOWN,
            EffectCoverage::Open,
            Some("assignment_establishment_ambiguous"),
        );
    };
    let reads = derivation
        .relations
        .iter()
        .filter(|relation| {
            relation.relation == FlowRelation::SameEvaluation
                && relation.certainty == FlowCertainty::Exact
                && relation.source_event == establishment.event
        })
        .filter_map(|relation| derivation.events.get(relation.target_event))
        .filter(|event| {
            event.event_class == StateEventClass::Read
                && matches!(event.subject, FlowSubject::Binding { .. })
                && (same_range(&event.site.range, &rhs_range)
                    || candidate
                        .rhs_identifier_range
                        .as_ref()
                        .is_some_and(|identifier| same_range(&event.site.range, identifier)))
        })
        .collect::<Vec<_>>();
    let Some(read) = reads.first() else {
        return row(
            procedure,
            candidate,
            None,
            derivation_reason::UNKNOWN,
            derivation_reason::UNKNOWN,
            EffectCoverage::Open,
            Some("rhs_read_join_ambiguous"),
        );
    };
    let rhs_binding = read.subject.value();
    if reads
        .iter()
        .any(|other| other.subject.value() != rhs_binding)
    {
        return row(
            procedure,
            candidate,
            Some(read.value),
            derivation_reason::UNKNOWN,
            derivation_reason::UNKNOWN,
            EffectCoverage::Open,
            Some("rhs_read_join_ambiguous"),
        );
    }
    if rhs_binding != target {
        return row(
            procedure,
            candidate,
            Some(read.value),
            "different",
            "exact",
            EffectCoverage::Exhaustive,
            Some("different_binding"),
        );
    }

    let reaching = reads
        .iter()
        .map(|read| {
            derivation
                .relations
                .iter()
                .filter(|relation| {
                    relation.relation == FlowRelation::Reaching
                        && relation.target_event == read.event
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    if reaching.iter().all(|relations| {
        relations.len() == 1
            && relations[0].certainty == FlowCertainty::Exact
            && relations[0].source_event != establishment.event
    }) {
        return row(
            procedure,
            candidate,
            Some(read.value),
            "self_assignment",
            "exact",
            EffectCoverage::Exhaustive,
            None,
        );
    }
    let mut initialization_reasons = Vec::new();
    if reaching.iter().all(Vec::is_empty)
        && matches!(procedure.handle.semantics().value(target), Some(value) if matches!(&value.kind, SemanticValueKind::Parameter { .. }))
    {
        match derivation.binding_initialization_at_read(&procedure.handle, read.event, request) {
            BindingInitializationAnswer::Proven => {
                return row(
                    procedure,
                    candidate,
                    Some(read.value),
                    "self_assignment",
                    "exact",
                    EffectCoverage::Exhaustive,
                    None,
                );
            }
            BindingInitializationAnswer::Open { reasons } => initialization_reasons = reasons,
            BindingInitializationAnswer::Unreachable
            | BindingInitializationAnswer::MayBeUninitialized => {}
        }
    }
    if reaching.iter().all(Vec::is_empty) {
        return with_flow_reasons(
            row(
                procedure,
                candidate,
                Some(read.value),
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some("initialization_unproved"),
            ),
            procedure,
            &initialization_reasons,
        );
    }
    row(
        procedure,
        candidate,
        Some(read.value),
        derivation_reason::UNKNOWN,
        derivation_reason::UNKNOWN,
        EffectCoverage::Open,
        Some("prior_definition_not_exact"),
    )
}

/// Qualify one supported non-C assignment candidate.
///
/// Every lowered copy of the assignment must read the target binding itself
/// in its own evaluation, and the target must be initialized at that read.
/// Only gaps that can reach this evaluation or this binding's initialization
/// keep the candidate open; a gap elsewhere in the procedure does not.
fn qualify_candidate(
    workspace: &WorkspaceAnalyzer,
    definitions: &mut NonbindingDefinitions,
    procedure: &semantic::SemanticProcedureValue,
    derivation: &FlowStateDerivation,
    flow_complete: bool,
    candidate: PlainAssignmentCandidate,
    request: &mut FlowStateRequest<'_>,
) -> PipelineExpansion {
    match candidate.verdict {
        PlainAssignmentVerdict::Excluded => {
            return row(
                procedure,
                candidate,
                None,
                "excluded",
                "exact",
                EffectCoverage::Exhaustive,
                None,
            );
        }
        PlainAssignmentVerdict::Unknown => {
            return row(
                procedure,
                candidate,
                None,
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                None,
            );
        }
        PlainAssignmentVerdict::Supported => {}
    }
    // #6409: binding identity precedes procedure-wide event completeness.
    // Distinct identities refute self-assignment immediately. Equal identities
    // still need every existing per-point and initialization proof below.
    let origins = BindingOriginIndex::from_semantics(procedure.handle.semantics());
    let identities =
        exact_assignment_bindings(derivation, &origins, &candidate).filter(|&(target, rhs)| {
            binding_identities_are_closed(procedure, derivation, &origins, &[target, rhs])
        });
    if let Some((target, rhs)) = identities
        && target != rhs
    {
        let rhs_read = candidate.rhs_value;
        return row(
            procedure,
            candidate,
            rhs_read,
            "different",
            "exact",
            EffectCoverage::Exhaustive,
            Some("different_binding"),
        );
    }
    // #18793: only a binding RHS has a binding identity to close. A static,
    // constant or unresolved RHS has no binding origin, and the nonbinding
    // proof below decides it from exact IR and declaration identity without
    // reading flow state. A procedure-wide hole such as #18530's
    // `DataDependency` value gap must not preempt that proof.
    let rhs_has_binding_origin = candidate
        .rhs_value
        .and_then(|value| origins.unique_binding_origin(value))
        .is_some();
    if identities.is_none() && !flow_complete && rhs_has_binding_origin {
        return row(
            procedure,
            candidate,
            None,
            derivation_reason::UNKNOWN,
            derivation_reason::UNKNOWN,
            EffectCoverage::Open,
            Some("flow_state_incomplete"),
        );
    }
    let Some(target) = candidate.target.filter(|_| !candidate.points.is_empty()) else {
        return row(
            procedure,
            candidate,
            None,
            derivation_reason::UNKNOWN,
            derivation_reason::UNKNOWN,
            EffectCoverage::Open,
            Some("semantic_join_missing"),
        );
    };
    let mut proven_read = None;
    let mut open = None;
    let mut open_reasons = Vec::new();
    let mut initialization_reads = Vec::new();
    for &point in &candidate.points {
        let Some(establishment) = unique_establishment(derivation, point, target) else {
            return row(
                procedure,
                candidate,
                None,
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some("assignment_establishment_ambiguous"),
            );
        };
        let reads = match rhs_reads(procedure, derivation, &candidate, establishment) {
            Ok(reads) => reads,
            Err(reasons) => {
                return with_flow_reasons(
                    row(
                        procedure,
                        candidate,
                        None,
                        derivation_reason::UNKNOWN,
                        derivation_reason::UNKNOWN,
                        EffectCoverage::Open,
                        Some("same_evaluation_open"),
                    ),
                    procedure,
                    &reasons,
                );
            }
        };
        let Some(read) = reads.first() else {
            if nonbinding_rhs_is_exact(
                workspace,
                definitions,
                procedure,
                &candidate,
                &origins,
                establishment,
            ) {
                let rhs = Some(establishment.value);
                return row(
                    procedure,
                    candidate,
                    rhs,
                    "different",
                    "exact",
                    EffectCoverage::Exhaustive,
                    Some("different_binding"),
                );
            }
            return row(
                procedure,
                candidate,
                None,
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some("rhs_read_join_ambiguous"),
            );
        };
        let rhs_binding = read.subject.value();
        if reads
            .iter()
            .any(|other| other.subject.value() != rhs_binding)
        {
            return row(
                procedure,
                candidate,
                Some(read.value),
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some("rhs_read_join_ambiguous"),
            );
        }
        if rhs_binding != target {
            return row(
                procedure,
                candidate,
                Some(read.value),
                "different",
                "exact",
                EffectCoverage::Exhaustive,
                Some("different_binding"),
            );
        }
        initialization_reads.extend(reads);
    }
    for read in initialization_reads {
        match derivation.binding_initialization_at_read(&procedure.handle, read.event, request) {
            BindingInitializationAnswer::Proven => proven_read = Some(read.value),
            BindingInitializationAnswer::Unreachable => {}
            BindingInitializationAnswer::MayBeUninitialized => {
                open.get_or_insert((read.value, "initialization_unproved"));
            }
            BindingInitializationAnswer::Open { reasons } => {
                open_reasons.extend(reasons);
                open = Some((read.value, "initialization_proof_open"));
            }
        }
    }
    if let Some((read, reason)) = open {
        return with_flow_reasons(
            row(
                procedure,
                candidate,
                Some(read),
                derivation_reason::UNKNOWN,
                derivation_reason::UNKNOWN,
                EffectCoverage::Open,
                Some(reason),
            ),
            procedure,
            &open_reasons,
        );
    }
    let Some(read) = proven_read else {
        return row(
            procedure,
            candidate,
            None,
            "excluded",
            "exact",
            EffectCoverage::Exhaustive,
            Some("unreachable_read"),
        );
    };
    row(
        procedure,
        candidate,
        Some(read),
        "self_assignment",
        "exact",
        EffectCoverage::Exhaustive,
        None,
    )
}

fn qualify_failed_swap(
    procedure: &semantic::SemanticProcedureValue,
    derivation: &FlowStateDerivation,
    flow_complete: bool,
    first: &PlainAssignmentCandidate,
    second: &PlainAssignmentCandidate,
    request: &mut FlowStateRequest<'_>,
) -> Option<PipelineExpansion> {
    if first.verdict == PlainAssignmentVerdict::Excluded
        || second.verdict == PlainAssignmentVerdict::Excluded
    {
        return None;
    }
    let open =
        |rhs_read,
         reason,
         reasons: &[brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason]| {
            Some(with_flow_reasons(
                swap_row(
                    procedure,
                    first,
                    second,
                    rhs_read,
                    derivation_reason::UNKNOWN,
                    derivation_reason::UNKNOWN,
                    EffectCoverage::Open,
                    Some(reason),
                ),
                procedure,
                reasons,
            ))
        };
    if first.verdict == PlainAssignmentVerdict::Unknown
        || second.verdict == PlainAssignmentVerdict::Unknown
    {
        return open(None, "assignment_pair_unqualified", &[]);
    }
    let (first_target, second_target) = (first.target?, second.target?);
    if first_target == second_target {
        return None;
    }
    if failed_swap_is_refuted(procedure, derivation, first, second) {
        return None;
    }
    if !flow_complete {
        return open(None, "flow_state_incomplete", &[]);
    }
    let Some(first_writes) = first
        .points
        .iter()
        .map(|point| unique_establishment(derivation, *point, first_target))
        .collect::<Option<Vec<_>>>()
        .filter(|writes| !writes.is_empty())
    else {
        return open(None, "first_write_unproved", &[]);
    };
    let Some(second_writes) = second
        .points
        .iter()
        .map(|point| unique_establishment(derivation, *point, second_target))
        .collect::<Option<Vec<_>>>()
        .filter(|writes| !writes.is_empty())
    else {
        return open(None, "second_write_unproved", &[]);
    };
    // Each lowered copy of the second assignment must read the value that
    // its own copy of the first assignment wrote. An exact reaching row
    // proves that the first write dominates the read with no other write
    // between them. The two statements are adjacent in one block, so no
    // source construct can transfer control between them.
    let mut proven_read = None;
    for second_write in second_writes {
        let second_read = match rhs_reads(procedure, derivation, second, second_write) {
            Ok(reads) => match reads.as_slice() {
                [read] => *read,
                _ => return open(None, "second_read_unproved", &[]),
            },
            Err(reasons) => return open(None, "same_evaluation_open", &reasons),
        };
        if second_read.subject
            != (FlowSubject::Binding {
                value: first_target,
            })
        {
            return None;
        }
        let reaching = derivation
            .relations
            .iter()
            .filter(|relation| {
                relation.relation == FlowRelation::Reaching
                    && relation.target_event == second_read.event
            })
            .collect::<Vec<_>>();
        let first_write = match reaching.as_slice() {
            [relation] if relation.certainty == FlowCertainty::Exact => first_writes
                .iter()
                .find(|write| write.event == relation.source_event),
            _ => None,
        };
        let Some(first_write) = first_write else {
            return open(Some(second_read.value), "ordered_write_unproved", &[]);
        };
        let first_read = match rhs_reads(procedure, derivation, first, first_write) {
            Ok(reads) => match reads.as_slice() {
                [read] => *read,
                _ => return open(Some(second_read.value), "first_read_unproved", &[]),
            },
            Err(reasons) => return open(Some(second_read.value), "same_evaluation_open", &reasons),
        };
        if first_read.subject
            != (FlowSubject::Binding {
                value: second_target,
            })
        {
            return None;
        }
        if matches!(
            procedure.handle.artifact().key().language().language(),
            Language::Java | Language::CSharp
        ) && (first.swap_type.is_none() || first.swap_type != second.swap_type)
        {
            return open(
                Some(second_read.value),
                "assignment_conversion_unproved",
                &[],
            );
        }
        match derivation.binding_initialization_at_read(
            &procedure.handle,
            first_read.event,
            request,
        ) {
            BindingInitializationAnswer::Proven => proven_read = Some(second_read.value),
            BindingInitializationAnswer::Unreachable => {}
            BindingInitializationAnswer::MayBeUninitialized => {
                return open(
                    Some(second_read.value),
                    "first_value_initialization_unproved",
                    &[],
                );
            }
            BindingInitializationAnswer::Open { reasons } => {
                return open(
                    Some(second_read.value),
                    "initialization_proof_open",
                    &reasons,
                );
            }
        }
    }
    Some(swap_row(
        procedure,
        first,
        second,
        Some(proven_read?),
        "failed_swap",
        "exact",
        EffectCoverage::Exhaustive,
        None,
    ))
}

fn failed_swap_is_refuted(
    procedure: &semantic::SemanticProcedureValue,
    derivation: &FlowStateDerivation,
    first: &PlainAssignmentCandidate,
    second: &PlainAssignmentCandidate,
) -> bool {
    let semantics = procedure.handle.semantics();
    let origins = BindingOriginIndex::from_semantics(semantics);
    let (Some((first_target, first_rhs)), Some((second_target, second_rhs))) = (
        exact_assignment_bindings(derivation, &origins, first),
        exact_assignment_bindings(derivation, &origins, second),
    ) else {
        return false;
    };
    if first_rhs == second_target && second_rhs == first_target {
        return false;
    }
    if !binding_identities_are_closed(
        procedure,
        derivation,
        &origins,
        &[first_target, second_target, first_rhs, second_rhs],
    ) {
        return false;
    }
    // #6409: a Point pattern/LocalFlow gap can hide a shadow between the two
    // statements of a swap. The IR has no lexical scope for it, so treat an
    // earlier such gap as enclosing even if it could be a sibling scope.
    // Self-assignment deliberately omits this blocker: inside one plain
    // target = rhs statement nothing can occur between its read and write,
    // and a shadow before it renames both sides alike. Initialization remains
    // a separate scoped proof for a same-binding self-assignment.
    !semantics.gaps().iter().any(|gap| {
        gap.subject == SemanticGapSubject::Point
            && (gap.capability == SemanticCapability::LocalFlow
                || (gap.kind == SemanticGapKind::Unsupported
                    && gap.capability == SemanticCapability::Values))
            && semantics.source_mapping(gap.source).is_none_or(|mapping| {
                mapping.kind != SourceMappingKind::Exact
                    || mapping.locator.anchor().span().start_byte() as usize
                        <= second.range.end_byte
            })
    })
}

/// Unique structured target and retained RHS read identities, never spelling.
fn exact_assignment_bindings(
    derivation: &FlowStateDerivation,
    origins: &BindingOriginIndex,
    candidate: &PlainAssignmentCandidate,
) -> Option<(
    crate::analyzer::semantic::ValueId,
    crate::analyzer::semantic::ValueId,
)> {
    let target = candidate.target?;
    let binding = origins.unique_binding_origin(candidate.rhs_value?)?;
    let rhs = candidate
        .rhs_identifier_range
        .as_ref()
        .or(candidate.rhs_range.as_ref())?;
    let mut reads = derivation
        .events
        .iter()
        .filter(|event| {
            event.event_class == StateEventClass::Read && same_range(&event.site.range, rhs)
        })
        .peekable();
    (reads.peek().is_some()
        && reads.all(|read| {
            read.subject == FlowSubject::Binding { value: binding }
                && origins.unique_binding_origin(read.value) == Some(binding)
        }))
    .then_some((target, binding))
}

fn identity_preserving_rebinding_gap(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    gap: &crate::analyzer::semantic::SemanticGap,
    value: crate::analyzer::semantic::ValueId,
) -> bool {
    use crate::analyzer::semantic::SemanticGapImpact;
    brokk_bifrost_flow_lib::flow_state::rebinding_gap_binding(semantics, gap) == Some(value)
        && gap.kind == SemanticGapKind::Unsupported
        && gap.impacts.iter().all(|impact| {
            matches!(
                impact,
                SemanticGapImpact::ValueFlow
                    | SemanticGapImpact::HeapRead
                    | SemanticGapImpact::HeapWrite
                    | SemanticGapImpact::Aliasing
            )
        })
}

/// #6409: assignment relations compare binding identities before reaching or
/// initialization proofs. All selected bindings need unique self-origins and
/// exact retained read joins from exact_assignment_bindings. A Value-subject
/// Values gap concerns content or Copy/move semantics, not which binding a read
/// denotes; its kind and ValueFlow/Aliasing impacts cannot equate distinct
/// bindings. Exempt it only when its binding has a unique self-origin.
/// Assignments gaps still hide targets. Whole-procedure gaps, missing origins
/// and non-lowering binding-event evidence keep identity open.
/// A marked rebind cannot rename a local or parameter binding cell. This
/// proves identity alone; initialization, same-evaluation and swap/overwrite
/// proofs retain their own contracts.
fn binding_identities_are_closed(
    procedure: &semantic::SemanticProcedureValue,
    derivation: &FlowStateDerivation,
    origins: &BindingOriginIndex,
    bindings: &[crate::analyzer::semantic::ValueId],
) -> bool {
    if derivation.completeness.reasons().iter().any(|reason| {
        reason.blocks(FlowStateAxis::BindingEvents)
            && !matches!(
                reason,
                FlowStateIncompleteReason::LoweringGap { .. }
                    | FlowStateIncompleteReason::BindingWithoutEstablishment { .. }
            )
    }) || bindings
        .iter()
        .any(|binding| origins.unique_binding_origin(*binding) != Some(*binding))
    {
        return false;
    }
    !procedure
        .handle
        .semantics()
        .logical_gaps()
        .any(|gap| match gap.subject() {
            _ if gap.base.capability == SemanticCapability::Assignments => true,
            SemanticGapSubject::Value(value) => {
                bindings.contains(&value)
                    && !(gap.base.capability == SemanticCapability::Values
                        && origins.unique_binding_origin(value) == Some(value))
                    && !(identity_preserving_rebinding_gap(
                        procedure.handle.semantics(),
                        gap.base,
                        value,
                    ) && origins.unique_binding_origin(value) == Some(value))
            }
            SemanticGapSubject::Procedure => true,
            _ => false,
        })
}

#[allow(clippy::too_many_arguments)]
fn swap_row(
    procedure: &semantic::SemanticProcedureValue,
    first: &PlainAssignmentCandidate,
    second: &PlainAssignmentCandidate,
    rhs_read: Option<crate::analyzer::semantic::ValueId>,
    verdict: &'static str,
    proof: &'static str,
    coverage: EffectCoverage,
    reason: Option<&'static str>,
) -> PipelineExpansion {
    let mut pair = first.clone();
    pair.range.end_byte = second.range.end_byte;
    pair.range.end_line = second.range.end_line;
    let mut expansion = row(procedure, pair, rhs_read, verdict, proof, coverage, reason);
    let PipelineValue::AssignmentRelation(value) = &mut expansion.value else {
        unreachable!("row constructs an assignment relation")
    };
    value.relation_kind = "failed_swap";
    expansion
}

fn unique_establishment(
    derivation: &FlowStateDerivation,
    point: crate::analyzer::semantic::ProgramPointId,
    target: crate::analyzer::semantic::ValueId,
) -> Option<&StateEventRow> {
    let mut events = derivation.events.iter().filter(|event| {
        event.point == point
            && event.event_class == StateEventClass::Establish
            && event.subject == FlowSubject::Binding { value: target }
    });
    let event = events.next()?;
    events.next().is_none().then_some(event)
}

// Static storage is shared across procedures, so it is not a per-procedure
// state event: inventing reads without local establishments would change reaching
// and overwrite answers. Prove this distinct RHS directly from its own IR load.
fn nonbinding_rhs_is_exact(
    workspace: &WorkspaceAnalyzer,
    definitions: &mut NonbindingDefinitions,
    procedure: &semantic::SemanticProcedureValue,
    candidate: &PlainAssignmentCandidate,
    origins: &BindingOriginIndex,
    establishment: &StateEventRow,
) -> bool {
    let semantics = procedure.handle.semantics();
    let Some(rhs) = candidate
        .rhs_identifier_range
        .as_ref()
        .or(candidate.rhs_range.as_ref())
    else {
        return false;
    };
    let mut value_id = establishment.value;
    let mut visited = HashSet::default();
    loop {
        if !visited.insert(value_id) {
            return false;
        }
        let value = semantics
            .value(value_id)
            .expect("validated assignment value");
        let mapping = semantics
            .source_mapping(value.source)
            .expect("validated value mapping");
        let span = mapping.locator.anchor().span();
        let matches = |range: &Range| {
            span.start_byte() as usize == range.start_byte
                && span.end_byte() as usize == range.end_byte
        };
        if mapping.kind != SourceMappingKind::Exact
            || !(matches(rhs) || candidate.rhs_range.as_ref().is_some_and(matches))
            || value.kind.is_binding()
        {
            return false;
        }
        if value.kind.is_constant() {
            return true;
        }
        let mut loads = semantics
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .filter_map(|event| match event.effect {
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Static,
                    location,
                    result,
                } if result == value_id => Some(location),
                _ => None,
            });
        if let Some(location) = loads.next() {
            if loads.next().is_some() {
                return false;
            }
            let Some(target) = candidate.target.and_then(|target| semantics.value(target)) else {
                return false;
            };
            let target_name = match &target.kind {
                SemanticValueKind::Parameter { name, .. } => name.as_deref(),
                SemanticValueKind::Local => {
                    semantics.source_mapping(target.source).and_then(|mapping| {
                        let span = mapping.locator.anchor().span();
                        // qualify_local_write already proved this selects the
                        // local declaration's identifier, not its parent syntax.
                        procedure
                            .source_text()
                            .get(span.start_byte() as usize..span.end_byte() as usize)
                    })
                }
                _ => None,
            };
            if target_name.is_none()
                || target_name == procedure.source_text().get(rhs.start_byte..rhs.end_byte)
            {
                // A static load for the local target's own spelling indicates
                // a lowering binding failure, not distinct bindings. Go's
                // `x := x` shadowing idiom never reaches here: go_plain_write
                // admits only assignment statements as candidates.
                return false;
            }
            let Some(MemoryLocationKind::Static { member }) = semantics
                .memory_location(location)
                .map(|location| &location.kind)
            else {
                return false;
            };
            if member.path() != semantics.locator().path() {
                return false;
            }
            let Some(declaration) = super::dispatch::declaration_at_locator(
                workspace.analyzer(),
                member,
                procedure.file(),
            ) else {
                return false;
            };
            let names = definitions.declaration_names.get_or_init(|| {
                DeclarationNameRangeContext::new(
                    procedure.file(),
                    procedure.source_text().to_owned(),
                )
            });
            let anchor = member.anchor().span();
            if names
                .name_ranges(workspace.analyzer(), &declaration)
                .iter()
                .any(|range| {
                    range.start_byte == anchor.start_byte() as usize
                        && range.end_byte == anchor.end_byte() as usize
                })
            {
                return true;
            }
            // Some adapters can only anchor static storage at its occurrence.
            // Use the same structured definition lookup as the former
            // concurrency provider, then verify the declaration's own anchor.
            let outcome = definitions
                .outcomes
                .entry((anchor.start_byte() as usize, anchor.end_byte() as usize))
                .or_default();
            let Some(outcome) = outcome.as_ref() else {
                definitions.deferred = true;
                return false;
            };
            if outcome.status != DefinitionLookupStatus::Resolved
                || !outcome.diagnostics.is_empty()
                || outcome.lexical_definition.is_some()
            {
                return false;
            }
            let [resolved] = outcome.definitions.as_slice() else {
                return false;
            };
            // Go var and const both lower to module-scope Field; constants
            // cannot alias local storage. An unqualified identifier cannot
            // denote a struct field: that requires a selector.
            if !resolved.is_field() || resolved.package_name() != declaration.package_name() {
                return false;
            }
            let Some(source) = workspace.analyzer().indexed_source(resolved.source()) else {
                return false;
            };
            let resolved_names =
                DeclarationNameRangeContext::new(resolved.source(), source.to_string());
            return resolved_names
                .name_ranges(workspace.analyzer(), resolved)
                .iter()
                .any(|range| {
                    super::dispatch::declaration_at_byte_range(
                        workspace.analyzer(),
                        range.start_byte..range.end_byte,
                        resolved.source(),
                    )
                    .as_ref()
                        == Some(resolved)
                });
        }
        // Follow only a unique producer chain (for example Go's assignment
        // conversion). Multiple inputs, cycles and unknown leaves prove nothing.
        let mut predecessors = origins.value_predecessors(value_id);
        let Some(predecessor) = predecessors.next() else {
            return false;
        };
        if predecessors.next().is_some() {
            return false;
        }
        value_id = predecessor;
    }
}

/// The binding reads spelled by the candidate's RHS that feed this copy of
/// the assignment. A read that feeds another lowered copy is omitted. An open
/// same-evaluation account returns its reasons.
fn rhs_reads<'a>(
    procedure: &semantic::SemanticProcedureValue,
    derivation: &'a FlowStateDerivation,
    candidate: &PlainAssignmentCandidate,
    establishment: &StateEventRow,
) -> Result<Vec<&'a StateEventRow>, Vec<FlowStateIncompleteReason>> {
    let Some(rhs) = candidate.rhs_range.as_ref() else {
        return Ok(Vec::new());
    };
    let mut reads = Vec::new();
    for read in derivation
        .relations
        .iter()
        .filter(|relation| {
            relation.relation == FlowRelation::SameEvaluation
                && relation.certainty == FlowCertainty::Exact
                && relation.source_event == establishment.event
        })
        .filter_map(|relation| derivation.events.get(relation.target_event))
        .filter(|event| {
            event.event_class == StateEventClass::Read
                && matches!(event.subject, FlowSubject::Binding { .. })
                && (same_range(&event.site.range, rhs)
                    || candidate
                        .rhs_identifier_range
                        .as_ref()
                        .is_some_and(|identifier| same_range(&event.site.range, identifier)))
        })
    {
        match derivation.read_feeds_establishment(
            &procedure.handle,
            read.event,
            establishment.event,
        ) {
            SameEvaluationAnswer::Closed => reads.push(read),
            SameEvaluationAnswer::Outside => {}
            SameEvaluationAnswer::Open { reasons } => return Err(reasons),
        }
    }
    // A read used only as the base of a memory access (an implicit `this`
    // receiver, say) is part of the evaluation but is not the assigned
    // value. Decide that from the IR's value dependence, not the spelling.
    if reads.len() > 1 {
        let events = reads.iter().map(|read| read.event).collect::<Vec<_>>();
        let carried =
            derivation.reads_carried_into(&procedure.handle, establishment.event, &events);
        reads.retain(|read| carried.contains(&read.event));
    }
    Ok(reads)
}

#[allow(clippy::too_many_arguments)]
fn row(
    procedure: &semantic::SemanticProcedureValue,
    candidate: PlainAssignmentCandidate,
    rhs_read: Option<crate::analyzer::semantic::ValueId>,
    verdict: &'static str,
    proof: &'static str,
    coverage: EffectCoverage,
    reason: Option<&'static str>,
) -> PipelineExpansion {
    let procedure_id = procedure.wire_id();
    let assignment_point_id = candidate.points.first().and_then(|&point| {
        procedure
            .handle
            .point_handle(point)
            .map(|handle| semantic::program_point_wire_id(&handle))
    });
    let mut digest = LengthDelimitedDigest::new(ASSIGNMENT_RELATION_ID_DOMAIN);
    digest.push(procedure_id.as_bytes());
    digest.push(&(candidate.range.start_byte as u64).to_le_bytes());
    digest.push(&(candidate.range.end_byte as u64).to_le_bytes());
    digest.push(verdict.as_bytes());
    pipeline_expansion(PipelineValue::AssignmentRelation(Box::new(
        AssignmentRelationValue {
            name: None,
            name_reason: None,
            related: Vec::new(),
            file: procedure.file().clone(),
            range: candidate.range,
            ast_id: None,
            id: digest.finish().to_string(),
            procedure_id,
            assignment_point_id,
            target_value_id: candidate.target.map(|value| u64::from(value.get())),
            rhs_value_id: rhs_read
                .or(candidate.rhs_value)
                .map(|value| u64::from(value.get())),
            relation_kind: "self_assignment",
            storage_kind: candidate.storage_kind,
            verdict,
            proof,
            coverage,
            reason: reason.or((candidate.reason != "qualified").then_some(candidate.reason)),
            reason_codes: Vec::new(),
            open_cause: None,
            open_reasons: Vec::new(),
            replacement_events: Vec::new(),
            read_event: None,
        },
    )))
}

use brokk_bifrost_analysis::analyzer::assignment_facts::{
    CAssignmentCandidate, CAssignmentCandidates, CAssignmentSyntaxVerdict,
    OverwrittenLocalCandidates,
};
use brokk_bifrost_analysis::analyzer::read_ledger::reason::CPP_ANALYZER_UNAVAILABLE;
use brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle;

/// C/C++ candidates come from the mounted C/C++ analyzer. Without one the
/// result is incomplete, never an empty complete answer.
fn c_assignment_candidates(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: Option<&CancellationToken>,
) -> CAssignmentCandidates {
    workspace
        .analyzer()
        .c_assignment_candidates(workspace, procedure, cancellation)
        .unwrap_or_else(|| CAssignmentCandidates {
            rows: Vec::new(),
            complete: false,
            reason: Some(CPP_ANALYZER_UNAVAILABLE),
        })
}

fn cpp_overwritten_local_candidates(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: Option<&CancellationToken>,
) -> OverwrittenLocalCandidates {
    workspace
        .analyzer()
        .cpp_overwritten_local_candidates(workspace, procedure, cancellation)
        .unwrap_or_else(|| OverwrittenLocalCandidates {
            rows: Vec::new(),
            complete: false,
            reason: Some(CPP_ANALYZER_UNAVAILABLE),
        })
}

#[cfg(test)]
mod tests {
    use super::super::tests::inline_project::InlineTestProject;
    use super::*;
    use crate::analyzer::AnalyzerConfig;

    fn with_dead_write(
        run: impl FnOnce(
            &WorkspaceAnalyzer,
            &mut semantic::SemanticQueryContext<'_>,
            &semantic::SemanticProcedureValue,
        ),
    ) {
        let source = "fn f() { let mut a = 0; a = 1; }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = project.file("src/lib.rs");
        let mut context = semantic::SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        );
        let [procedure]: [_; 1] = context
            .procedure_of_source_range(
                &file,
                Range {
                    start_byte: 3,
                    end_byte: source.len(),
                    start_line: 1,
                    end_line: 1,
                },
                ContentIdentity::hash_bytes(source.as_bytes()),
            )
            .try_into()
            .expect("one function");

        run(&workspace, &mut context, &procedure);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23398: dead-write candidate cancellation was reported as file content"
    )]
    fn dead_write_cancelled_discovery() {
        with_dead_write(|workspace, context, procedure| {
            let token = CancellationToken::new();
            token.cancel();
            let mut diagnostics = Vec::new();
            dead_write_expansions(
                workspace,
                context,
                &mut FlowStateTraversalCache::default(),
                Some(&token),
                &mut diagnostics,
                procedure,
            );
            let diagnostic = diagnostics
                .iter()
                .find(|d| {
                    d.message
                        .to_string()
                        .contains("incomplete dead-write candidate discovery")
                })
                .expect("candidate diagnostic");
            assert_eq!(
                diagnostic.incompleteness,
                Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            );
            assert!(matches!(
                diagnostic.origin_paths,
                DiagnosticOriginPaths::Global
            ));
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23398: dead-write CFG refusal left semantic reuse enabled"
    )]
    fn dead_write_cfg_refusal() {
        with_dead_write(|workspace, context, procedure| {
            assert_ne!(context.reuse(), EXECUTION_DEPENDENT);
            finish_assignment_request(workspace, context, 1, procedure, &[], &mut Vec::new());
            assert_eq!(context.reuse(), EXECUTION_DEPENDENT);
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23398: typed dead-write open causes were erased or merged in the open summary"
    )]
    fn dead_write_open_summary() {
        with_dead_write(|workspace, context, procedure| {
            let candidate =
                single_target_overwritten_local_candidates(workspace, &procedure.handle, None)
                    .rows
                    .pop()
                    .expect("write");
            let make_row = || {
                overwritten_row(
                    procedure,
                    candidate.clone(),
                    "unknown",
                    "unknown",
                    EffectCoverage::Open,
                    Some("write_liveness_open"),
                    vec![],
                )
            };
            let content = make_row();
            let budget = with_flow_reasons(
                make_row(),
                procedure,
                &[FlowStateIncompleteReason::BudgetExhausted {
                    axis: brokk_bifrost_flow_api::flow_state::FlowStateAxis::ReachingRelation,
                    detail: String::new(),
                }],
            );
            let cancelled = with_flow_reasons(
                make_row(),
                procedure,
                &[FlowStateIncompleteReason::Cancelled],
            );
            let mut diagnostics = Vec::new();
            finish_assignment_request(
                workspace,
                context,
                0,
                procedure,
                &[budget, cancelled, content],
                &mut diagnostics,
            );
            let expected = [
                (Incompleteness::Content, false),
                (
                    Incompleteness::Operational(DerivationExecutionCause::Cancelled),
                    true,
                ),
                (
                    Incompleteness::Operational(DerivationExecutionCause::Budget),
                    true,
                ),
            ];
            let observed = |diagnostics: &[CodeQueryDiagnostic]| {
                diagnostics
                    .iter()
                    .map(|diagnostic| {
                        (
                            diagnostic.incompleteness,
                            matches!(diagnostic.origin_paths, DiagnosticOriginPaths::Global),
                        )
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(observed(&diagnostics), expected);
            // Query normalization ignores incompleteness when it merges equal
            // diagnostics, so each summary must stay distinct through it.
            let mut normalized = observed(&crate::structural::search::normalize_query_diagnostics(
                diagnostics,
            ));
            normalized.sort_by_key(|(incompleteness, _)| format!("{incompleteness:?}"));
            let mut expected = expected.to_vec();
            expected.sort_by_key(|(incompleteness, _)| format!("{incompleteness:?}"));
            assert_eq!(normalized, expected);
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21571: only a marked capture rebind with default impacts preserves binding identity"
    )]
    fn rebind_identity_guard_rejects_other_gaps() {
        use crate::analyzer::semantic::{SemanticGapDischarge, SemanticGapImpact};
        let source =
            "async function check(run) { let x = 1; run(() => { x = 2; }); await 0; x = x; }";
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("src/main.js", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = project.file("src/main.js");
        let mut context = semantic::SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        );
        let procedures = context.procedure_of_source_range(
            &file,
            Range {
                start_byte: 0,
                end_byte: source.len(),
                start_line: 1,
                end_line: 1,
            },
            ContentIdentity::hash_bytes(source.as_bytes()),
        );
        let procedure = procedures
            .iter()
            .find(|p| {
                p.handle
                    .semantics()
                    .gaps()
                    .iter()
                    .any(|g| g.discharge == SemanticGapDischarge::RebindAtCallOrSuspension)
            })
            .expect("outer rebind");
        let semantics = procedure.handle.semantics();
        let gap = semantics
            .gaps()
            .iter()
            .find(|g| g.discharge == SemanticGapDischarge::RebindAtCallOrSuspension)
            .unwrap();
        let SemanticGapSubject::Value(value) = gap.subject else {
            panic!("value subject")
        };
        assert!(identity_preserving_rebinding_gap(semantics, gap, value));
        let mut changed = gap.clone();
        changed.kind = SemanticGapKind::ExceededBudget;
        assert!(!identity_preserving_rebinding_gap(
            semantics, &changed, value
        ));
        changed = gap.clone();
        changed.impacts = changed.impacts.with(SemanticGapImpact::CallEvaluation);
        assert!(!identity_preserving_rebinding_gap(
            semantics, &changed, value
        ));
        changed = gap.clone();
        changed.discharge = SemanticGapDischarge::None;
        assert!(!identity_preserving_rebinding_gap(
            semantics, &changed, value
        ));
        changed = gap.clone();
        changed.subject = SemanticGapSubject::Point;
        assert!(!identity_preserving_rebinding_gap(
            semantics, &changed, value
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15151: dead-write silently dropped a flow artifact mismatch when no candidates existed"
    )]
    fn empty_dead_write_reports_flow_artifact_mismatch() {
        let source = "fn f() {}\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .file("src/other.rs", "fn other() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = project.file("src/lib.rs");
        let mut context = semantic::SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        );
        let [procedure]: [_; 1] = context
            .procedure_of_source_range(
                &file,
                Range {
                    start_byte: 3,
                    end_byte: source.trim_end().len(),
                    start_line: 1,
                    end_line: 1,
                },
                ContentIdentity::hash_bytes(source.as_bytes()),
            )
            .try_into()
            .expect("one exact function");
        let foreign = context
            .materialized_outcome(&project.file("src/other.rs"))
            .unwrap();
        assert!(foreign.is_complete());
        assert_ne!(
            foreign.available_value().unwrap().key(),
            procedure.handle.artifact().key()
        );
        context.replace_materialized_outcome_for_test(&file, foreign);

        let mut diagnostics = Vec::new();
        let rows = dead_write_expansions(
            &workspace,
            &mut context,
            &mut FlowStateTraversalCache::default(),
            None,
            &mut diagnostics,
            &procedure,
        );
        assert!(rows.is_empty());
        assert!(
            diagnostics.iter().any(|d| d.code
                == CodeQueryDiagnosticCode::FlowStateDerivationIncomplete
                && d.impact == CodeQueryDiagnosticImpact::Incomplete),
            "{diagnostics:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13905: assignment flow can outlive its file artifact cache entry"
    )]
    fn overwritten_assignment_rebinds_after_artifact_eviction() {
        let source = "fn f() -> i32 { let mut value = 1; value = 2; value }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = project.file("src/lib.rs");
        let mut context = semantic::SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        );
        context.start_artifact_window(file.clone());
        let [procedure]: [_; 1] = context
            .procedure_of_source_range(
                &file,
                Range {
                    start_byte: 3,
                    end_byte: source.trim_end().len(),
                    start_line: 1,
                    end_line: 1,
                },
                ContentIdentity::hash_bytes(source.as_bytes()),
            )
            .try_into()
            .expect("one exact function");
        // A second analyzer rematerializes the same input independently,
        // as a reload can after the original cache entry is evicted.
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut context = semantic::SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        );
        let reloaded = context.materialized_outcome(&file).unwrap();
        let reloaded = reloaded.available_value().unwrap();
        assert_eq!(reloaded.key(), procedure.handle.artifact().key());
        assert!(!std::sync::Arc::ptr_eq(
            reloaded,
            procedure.handle.artifact()
        ));

        let mut diagnostics = Vec::new();
        let rows = assignment_relation_expansions(
            &workspace,
            &mut context,
            &mut FlowStateTraversalCache::default(),
            &mut EnvironmentTraversalCache::default(),
            None,
            &mut diagnostics,
            &procedure,
            &AssignmentRelationFilter {
                relations: vec![AssignmentRelationKind::OverwrittenUnread],
            },
        );
        assert!(
            rows.iter().any(|row| matches!(&row.value,
                PipelineValue::AssignmentRelation(value) if value.verdict == "overwritten_unread"
            )),
            "{diagnostics:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18460: unknown destructuring candidates forced expensive full flow and timed out"
    )]
    fn unknown_assignment_uses_narrow_flow_and_preserves_open_output() {
        for source in [
            "fn f(mut a: i32, mut b: i32) { (a, b) = pair(); }",
            "fn f(mut a: i32, mut b: i32) { a = a + 1; (a, b) = pair(); a = b; }",
        ] {
            let project = InlineTestProject::with_language(Language::Rust)
                .file("src/lib.rs", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
            let file = project.file("src/lib.rs");
            let mut context = semantic::SemanticQueryContext::new(
                &workspace,
                None,
                CodeQuerySemanticLimits::default(),
            );
            let [procedure]: [_; 1] = context
                .procedure_of_source_range(
                    &file,
                    Range {
                        start_byte: 3,
                        end_byte: source.len(),
                        start_line: 1,
                        end_line: 1,
                    },
                    ContentIdentity::hash_bytes(source.as_bytes()),
                )
                .try_into()
                .expect("one function");
            let candidates = plain_assignment_candidates(&workspace, &procedure.handle, None);
            assert!(
                candidates
                    .rows
                    .iter()
                    .any(|c| matches!(c.verdict, PlainAssignmentVerdict::Unknown))
            );
            if source.contains("a = a + 1") {
                assert!(
                    candidates
                        .rows
                        .iter()
                        .any(|c| matches!(c.verdict, PlainAssignmentVerdict::Excluded))
                );
                assert!(
                    candidates
                        .rows
                        .iter()
                        .any(|c| matches!(c.verdict, PlainAssignmentVerdict::Supported))
                );
            }
            let filter = AssignmentRelationFilter {
                relations: vec![AssignmentRelationKind::SelfAssignment],
            };
            let mut narrow = FlowStateTraversalCache::default();
            let mut narrow_diagnostics = Vec::new();
            let rows = ordinary_assignment_relation_expansions(
                &workspace,
                &mut context,
                &mut narrow,
                None,
                &mut narrow_diagnostics,
                &procedure,
                &filter,
            );
            assert_eq!(
                narrow.requested_axes,
                vec![FlowStateAxisSet::of(OVERWRITTEN_UNREAD_AXES)]
            );
            assert!(rows.iter().any(|row| matches!(&row.value, PipelineValue::AssignmentRelation(value) if value.coverage == EffectCoverage::Open && value.verdict == "unknown")));
            assert!(
                narrow_diagnostics
                    .iter()
                    .any(|d| d.code == CodeQueryDiagnosticCode::EffectDerivationIncomplete)
            );
            let mut full = FlowStateTraversalCache::default();
            full.force_full_for_test = true;
            let mut full_diagnostics = Vec::new();
            let full_rows = ordinary_assignment_relation_expansions(
                &workspace,
                &mut context,
                &mut full,
                None,
                &mut full_diagnostics,
                &procedure,
                &filter,
            );
            assert_eq!(
                full.requested_axes,
                vec![
                    FlowStateAxisSet::of(OVERWRITTEN_UNREAD_AXES),
                    FlowStateAxisSet::ALL
                ]
            );
            assert_eq!(
                rows.iter()
                    .map(|r| format!("{:?}", r.value))
                    .collect::<Vec<_>>(),
                full_rows
                    .iter()
                    .map(|r| format!("{:?}", r.value))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                format!("{narrow_diagnostics:?}"),
                format!("{full_diagnostics:?}")
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18460: a narrow cached flow derivation must not answer the full fallback"
    )]
    fn self_assignment_fallback_derives_full_axes() {
        let source = "fn f(mut a: i32) { a = a; }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = project.file("src/lib.rs");
        let mut context = semantic::SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        );
        let [procedure]: [_; 1] = context
            .procedure_of_source_range(
                &file,
                Range {
                    start_byte: 3,
                    end_byte: source.len(),
                    start_line: 1,
                    end_line: 1,
                },
                ContentIdentity::hash_bytes(source.as_bytes()),
            )
            .try_into()
            .expect("one function");
        let mut cache = FlowStateTraversalCache::default();
        let rows = ordinary_assignment_relation_expansions(
            &workspace,
            &mut context,
            &mut cache,
            None,
            &mut Vec::new(),
            &procedure,
            &AssignmentRelationFilter {
                relations: vec![AssignmentRelationKind::SelfAssignment],
            },
        );
        assert!(rows.iter().any(|row| matches!(&row.value,
            PipelineValue::AssignmentRelation(value) if value.verdict == "self_assignment")));
        let expected = vec![
            FlowStateAxisSet::of(OVERWRITTEN_UNREAD_AXES),
            FlowStateAxisSet::ALL,
        ];
        assert_eq!(cache.requested_axes, expected);
        // FlowStateCacheScope::complete_superset permits full-to-narrow reuse only.
        assert_eq!(
            cache.derived_axes,
            vec![
                FlowStateAxisSet::of(OVERWRITTEN_UNREAD_AXES).derived_for(),
                FlowStateAxisSet::ALL
            ]
        );
    }

    #[test]
    fn assignment_fixture_narrow_full_parity() {
        // The distinct-local controls are taken from assignment_lints policy fixtures.
        for (path, source, marker) in [
            (
                "Sample.java",
                "class Safe { void check() { int a = 1; int b = 2; a = b; b = 3; } }",
                "a = b",
            ),
            (
                "sample.js",
                "function safe() { let a = 1; let b = 2; a = b; b = 3; }",
                "a = b",
            ),
            (
                "sample.ts",
                "function safe() { let a = 1; let b = 2; a = b; b = 3; }",
                "a = b",
            ),
            (
                "sample.py",
                "def f(y):\n    x = 1\n    x = y\n    return x\n",
                "x = y",
            ),
            (
                "Sample.cs",
                "class Sample { int F(int y) { int x = 1; x = y; return x; } }",
                "x = y",
            ),
            (
                "Sample.kt",
                "fun f(y: Int): Int {\n    var x = 1\n    x = y\n    return x\n}\n",
                "x = y",
            ),
            (
                "main.go",
                "package main\n\nfunc f(a, b int) int { a = b; return a }\n",
                "a = b",
            ),
            (
                "src/lib.rs",
                "fn f(mut a: i32, b: i32) -> i32 { a = b; a }",
                "a = b",
            ),
            (
                "Sample.scala",
                "object Sample { def f(y: Int): Int = { var x = 1; x = y; x } }",
                "x = y",
            ),
            (
                "sample.php",
                "<?php function f($a, $b) { $a = $b; }",
                "$a = $b",
            ),
            (
                "sample.rb",
                "def f(y)\n  x = 1\n  x = y\n  x\nend\n",
                "x = y",
            ),
        ] {
            let language = match path {
                "Sample.java" => Language::Java,
                "sample.js" => Language::JavaScript,
                "sample.ts" => Language::TypeScript,
                "sample.py" => Language::Python,
                "Sample.cs" => Language::CSharp,
                "Sample.kt" => Language::Kotlin,
                "main.go" => Language::Go,
                "src/lib.rs" => Language::Rust,
                "Sample.scala" => Language::Scala,
                "sample.php" => Language::Php,
                "sample.rb" => Language::Ruby,
                _ => unreachable!(),
            };
            let project = InlineTestProject::with_language(language)
                .file(path, source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
            let file = project.file(path);
            let mut context = semantic::SemanticQueryContext::new(
                &workspace,
                None,
                CodeQuerySemanticLimits::default(),
            );
            assert!(source.contains(marker));
            let outcome = context.materialized_outcome(&file).expect("artifact");
            let artifact = outcome.available_value().expect("available artifact");
            let offset = source.find(marker).unwrap();
            let procedures = artifact.procedures();
            let selected = procedures
                .iter()
                .filter(|procedure| {
                    let span = procedure.locator().anchor().span();
                    span.start_byte() as usize <= offset
                        && span.end_byte() as usize >= offset + marker.len()
                })
                .min_by_key(|procedure| {
                    let span = procedure.locator().anchor().span();
                    span.end_byte() - span.start_byte()
                })
                .or_else(|| {
                    procedures
                        .iter()
                        .filter(|procedure| {
                            procedure.locator().anchor().span().start_byte() as usize <= offset
                        })
                        .max_by_key(|procedure| procedure.locator().anchor().span().start_byte())
                })
                .unwrap_or_else(|| panic!("{path}: no unique procedure"));
            let handle = artifact.procedure_handle(selected.id()).expect("procedure");
            let handle = context
                .select_procedure(&file, handle)
                .expect("selected procedure");
            let procedure = semantic::SemanticProcedureValue::fixture(handle, file.clone(), source);
            let filter = AssignmentRelationFilter {
                relations: vec![AssignmentRelationKind::SelfAssignment],
            };
            let mut narrow = FlowStateTraversalCache::default();
            let rows = ordinary_assignment_relation_expansions(
                &workspace,
                &mut context,
                &mut narrow,
                None,
                &mut Vec::new(),
                &procedure,
                &filter,
            );
            let mut full = FlowStateTraversalCache::default();
            full.force_full_for_test = true;
            let full_rows = ordinary_assignment_relation_expansions(
                &workspace,
                &mut context,
                &mut full,
                None,
                &mut Vec::new(),
                &procedure,
                &filter,
            );
            assert!(!rows.is_empty(), "{path}: production path returned no rows");
            assert_eq!(rows.len(), full_rows.len(), "{path}");
            for (row, full_row) in rows.iter().zip(&full_rows) {
                let (
                    PipelineValue::AssignmentRelation(row),
                    PipelineValue::AssignmentRelation(full_row),
                ) = (&row.value, &full_row.value)
                else {
                    panic!("{path}: unexpected row")
                };
                if narrow.requested_axes.len() == 1 {
                    assert_ne!(full_row.verdict, "self_assignment", "{path}");
                }
                let mut normalized = full_row.clone();
                if row.related.len() < full_row.related.len()
                    && row.reason == Some("flow_state_incomplete")
                    && full_row.reason == row.reason
                {
                    assert!(
                        row.related
                            .iter()
                            .all(|r| full_row
                                .related
                                .iter()
                                .any(|f| format!("{r:?}") == format!("{f:?}"))),
                        "{path}"
                    );
                    normalized.related = row.related.clone();
                }
                if full_row.coverage == EffectCoverage::Open
                    && full_row.reason == Some("flow_state_incomplete")
                    && row.verdict == "different"
                    && row.coverage == EffectCoverage::Exhaustive
                    && row.proof == "exact"
                {
                    assert_eq!(narrow.requested_axes.len(), 1, "{path}");
                    assert_eq!(full_row.verdict, "unknown", "{path}");
                    // The row id includes the verdict; the open row also carries
                    // incomplete-flow evidence that an exact decision no longer needs.
                    normalized.id = row.id.clone();
                    normalized.verdict = row.verdict;
                    normalized.proof = row.proof;
                    normalized.coverage = row.coverage;
                    normalized.reason = row.reason;
                    normalized.reason_codes = row.reason_codes.clone();
                    normalized.open_reasons = row.open_reasons.clone();
                    normalized.related = row.related.clone();
                }
                assert_eq!(format!("{row:?}"), format!("{normalized:?}"), "{path}");
            }
        }
    }

    #[test]
    fn static_rhs_with_the_local_targets_spelling_stays_ambiguous() {
        // Replay a broken lowering: the assignment writes a local END, but
        // its RHS still loads the class's static END. Correct lowering cannot
        // produce this combination, so retain a separate local to retarget
        // the prepared write and its derived establishment in this witness.
        let source = "class Sample { static final char END = 'z'; char check() { char x = 'a'; x = END; char END = 'b'; return END; } }";
        let project = InlineTestProject::new().file("Sample.java", source).build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("Sample.java");
        let mut context = semantic::SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        );
        let offset = source.find("x = END").unwrap();
        let mut procedures = context.procedure_of_source_range(
            &file,
            Range {
                start_byte: offset,
                end_byte: offset + "x = END".len(),
                start_line: 0,
                end_line: 0,
            },
            ContentIdentity::hash_bytes(source.as_bytes()),
        );
        assert_eq!(procedures.len(), 1);
        let procedure = procedures.pop().unwrap();
        let outcome = context.materialized_outcome(&file).unwrap();
        let mut cache = FlowStateTraversalCache::default();
        let state =
            cache.for_materialized_procedure(&workspace, &file, outcome, &procedure.handle, None);
        let derivation = state
            .procedures
            .iter()
            .find(|row| row.procedure == procedure.handle.id())
            .unwrap();
        let mut candidate = plain_assignment_candidates(&workspace, &procedure.handle, None)
            .rows
            .into_iter()
            .find(|row| row.range.start_byte == offset)
            .unwrap();
        let mut definitions = NonbindingDefinitions::default();
        let cancellation = CancellationToken::new();
        let mut request = FlowStateRequest::new(
            &cancellation,
            brokk_bifrost_flow::flow_state::FlowStateRequestMemos::new(
                workspace.retention_budget(),
            ),
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
        );
        let ordinary = qualify_candidate(
            &workspace,
            &mut definitions,
            &procedure,
            derivation,
            true,
            candidate.clone(),
            &mut request,
        );
        let PipelineValue::AssignmentRelation(ordinary) = ordinary.value else {
            panic!("relation");
        };
        assert_eq!(
            (ordinary.verdict, ordinary.reason),
            ("different", Some("different_binding"))
        );
        let target = procedure
            .handle
            .semantics()
            .values()
            .iter()
            .find(|value| {
                value.kind == SemanticValueKind::Local && {
                    let span = procedure
                        .handle
                        .semantics()
                        .source_mapping(value.source)
                        .unwrap()
                        .locator
                        .anchor()
                        .span();
                    &source[span.start_byte() as usize..span.end_byte() as usize] == "END"
                }
            })
            .unwrap()
            .id;
        let previous = candidate.target.replace(target).unwrap();
        let mut derivation = derivation.clone();
        let establishment = derivation
            .events
            .iter_mut()
            .find(|event| {
                candidate.points.contains(&event.point)
                    && event.event_class == StateEventClass::Establish
                    && event.subject == FlowSubject::Binding { value: previous }
            })
            .unwrap();
        establishment.subject = FlowSubject::Binding { value: target };
        let guarded = qualify_candidate(
            &workspace,
            &mut definitions,
            &procedure,
            &derivation,
            true,
            candidate,
            &mut request,
        );
        let PipelineValue::AssignmentRelation(guarded) = guarded.value else {
            panic!("relation");
        };
        assert_eq!(
            (
                guarded.verdict,
                guarded.reason,
                guarded.proof,
                guarded.coverage
            ),
            (
                "unknown",
                Some("rhs_read_join_ambiguous"),
                "unknown",
                EffectCoverage::Open
            )
        );
    }
}
