//! Pipeline execution for the `call_shape`, `call_argument_groups`, and
//! `call_arguments` steps (issue #1478).
//!
//! The `call_shape` step maps a structural match, call site, or occurrence to
//! the exact facts-arena call node at that position and derives one
//! [`crate::analyzer::usages::call_shape::CallShapeReport`]. Group and
//! argument steps are pure projections over the shared derived report; they
//! never re-derive or re-parse. An input whose position is not inside any
//! call node produces no row: the step is a projection like
//! `occurrence_target`, not a per-input mandatory analysis, and the mandatory
//! outcome contract applies per exact call site, not per arbitrary input.
//!
//! A shape whose `coverage` is not `exact` suppresses the argument-group and
//! argument rows it heads, and every family derived from the same shape --
//! `call_argument_groups`, `call_arguments`, `call_bindings` -- inherits that
//! suppression. Deriving the shape is therefore where the suppression is
//! reported, once per site, as a `call_shape_coverage_incomplete` diagnostic
//! of `incomplete` impact (issue #1949). Reporting it at the derivation point
//! rather than on the bound row is what lets a plan that binds only
//! `call_arguments` see the gap: that plan's legitimately empty argument set
//! and a real zero-argument call are byte-identical, and only the diagnostic
//! separates them.

use super::*;
use crate::analyzer::resolution::ResolutionCompletion;
use crate::analyzer::usages::get_definition::CallApplicationKind;
use brokk_bifrost_core::analyzer::model::DispatchExtensibility;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind;
use brokk_bifrost_core::analyzer::structural::callable::{
    CallKind, CallShapeCoverage, CalleeProvenance, CalleeProvenanceFact, CalleeTypeShape,
};

/// Facts-only Rust shape used before any row-specific resolution. File-level
/// admission and recovery diagnostics remain owned by the structural input.
pub(super) fn rust_call_shape_input(
    row: &PipelineRow,
) -> Option<(&ProjectFile, Range, Option<u32>)> {
    let input = match &row.value {
        PipelineValue::StructuralMatch(seed) => (
            &seed.file,
            seed.facts.node(seed.fact_match.node).range,
            Some(seed.fact_match.node),
        ),
        PipelineValue::Occurrence(value) => (value.file(), value.row.range, None),
        PipelineValue::CallSite(site) => (&site.0.file, site.0.range, None),
        _ => return None,
    };
    (input.0.language() == Language::Rust).then_some(input)
}

pub(super) fn facts_only_rust_outcome(
    row: &PipelineRow,
    facts: &Arc<FileFacts>,
) -> Option<crate::analyzer::usages::call_shape::CallShapeOutcome> {
    let (file, range, known_node) = rust_call_shape_input(row)?;
    facts_only_rust_outcome_at(file, range, known_node, facts)
}

pub(super) fn facts_only_rust_outcome_at(
    file: &ProjectFile,
    range: Range,
    known_node: Option<u32>,
    facts: &Arc<FileFacts>,
) -> Option<crate::analyzer::usages::call_shape::CallShapeOutcome> {
    let call_id = known_node
        .filter(|&node| facts.node(node).kind.satisfies(NormalizedKind::Call))
        .map(|node| spawn_operand_call(facts, node).unwrap_or(node))
        .or_else(|| innermost_call_for_range(facts, range))?;
    crate::analyzer::usages::call_shape::call_shape_for_call(facts, file, call_id, None)
        .map(|report| report.outcome)
}

pub(super) fn needs_rust_provenance_refinement(
    outcome: &crate::analyzer::usages::call_shape::CallShapeOutcome,
) -> bool {
    outcome.coverage.is_exact()
        && outcome.receiver_range.is_some()
        && outcome
            .callee_provenance
            .as_ref()
            .is_some_and(|fact| fact.provenance == CalleeProvenance::Unknown)
        && outcome.callee_range.is_some()
}

/// Acquire a step-local semantic context whenever any call-shape input needs
/// macro admission or Go multi-result sole-argument expansion. Keeping this
/// predicate invariant per row prevents an unrelated batch row from changing
/// another row's `argument_count`.
pub(super) fn needs_semantic_context(analyzer: &dyn IAnalyzer, rows: &[PipelineRow]) -> bool {
    rows.iter().any(|row| {
        let (file, range, facts, known_node) = match &row.value {
            PipelineValue::StructuralMatch(seed) => (
                &seed.file,
                seed.facts.node(seed.fact_match.node).range,
                Some(Arc::clone(&seed.facts)),
                Some(seed.fact_match.node),
            ),
            PipelineValue::Occurrence(value) => (value.file(), value.row.range, None, None),
            PipelineValue::CallSite(site) => (&site.0.file, site.0.range, None, None),
            _ => return false,
        };
        let Some(facts) = facts.or_else(|| {
            analyzer
                .structural_fact_providers()
                .into_iter()
                .find_map(|provider| provider.structural_facts(file))
        }) else {
            return false;
        };
        let call_id = known_node
            .filter(|&node| facts.node(node).kind.satisfies(NormalizedKind::Call))
            .map(|node| spawn_operand_call(&facts, node).unwrap_or(node))
            .or_else(|| innermost_call_for_range(&facts, range));
        call_id
            .and_then(|id| {
                let report = crate::analyzer::usages::call_shape::call_shape_for_call(
                    &facts, file, id, None,
                )?;
                Some(
                    report.outcome.coverage == CallShapeCoverage::CandidateMacroDerived
                        || (crate::analyzer::common::language_for_file(file) == Language::Go
                            && matches!(
                                report.arguments.as_slice(),
                                [argument]
                                    if !argument.spread
                                        && argument.name.is_none()
                                        && innermost_call_for_range(&facts, argument.range)
                                            .is_some_and(|inner| inner != id)
                            )),
                )
            })
            .unwrap_or(false)
    })
}

/// Derive call-shape expansions for one pipeline input position.
///
/// `known_facts` short-circuits the facts lookup when the input already
/// carries its arena (a structural match); other inputs share the receiver
/// facts cache and its budget accounting. `known_node` is the exact arena
/// node of a structural match, used directly when it is a call node.
#[allow(clippy::too_many_arguments)]
pub(super) fn call_shape_expansions_for_input(
    analyzer: &dyn IAnalyzer,
    mut semantic: Option<&mut SemanticQueryContext<'_>>,
    traces: &[PipelineTrace],
    file: &ProjectFile,
    range: Range,
    known_facts: Option<&Arc<FileFacts>>,
    known_node: Option<u32>,
    bindings: &mut CallBindingCache,
    selected_python_callees: Option<&Arc<[Range]>>,
    isolated_rust_refinement: bool,
    rust_scalar_session: Option<
        &mut crate::analyzer::usages::call_relations::CallTargetScalarSession<'_>,
    >,
    receiver_facts: &mut HashMap<ProjectFile, Arc<FileFacts>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reported_suppressed_shapes: &mut HashSet<(ProjectFile, String)>,
    cache_profile: &mut Option<QueryCacheProfile>,
    shared_budget_exhausted: &mut bool,
) -> Vec<PipelineExpansion> {
    let mut refusals = Vec::new();
    let facts = match known_facts {
        Some(facts) => Arc::clone(facts),
        None => match receiver::receiver_facts_for_pipeline_row(
            analyzer,
            traces,
            file,
            receiver_facts,
            budget,
            limits,
            cancellation,
            diagnostics,
            cache_profile,
        ) {
            PipelineReceiverFacts::Available(facts, _) => facts,
            PipelineReceiverFacts::Unavailable => return Vec::new(),
            PipelineReceiverFacts::Halted => {
                *shared_budget_exhausted = true;
                return Vec::new();
            }
        },
    };
    // A selection that resolution admits as a parameterless call (#9479) is
    // its own call site; it must not fall through to the call enclosing it.
    let selection_call = known_node.filter(|&node| {
        super::relations::selection_application_at(
            analyzer,
            file,
            &facts,
            node,
            bindings,
            cancellation,
        ) == Some(super::super::matcher::SelectionApplication::Call)
    });
    let (call_id, mut report) = if let Some(selection) = selection_call {
        (
            selection,
            crate::analyzer::usages::call_shape::selection_call_shape(&facts, file, selection),
        )
    } else {
        let call_id = known_node
            .filter(|&node| facts.node(node).kind.satisfies(NormalizedKind::Call))
            .map(|node| spawn_operand_call(&facts, node).unwrap_or(node))
            .or_else(|| innermost_call_for_range(&facts, range));
        let Some(call_id) = call_id else {
            return Vec::new();
        };
        let Some(mut report) =
            crate::analyzer::usages::call_shape::call_shape_for_call(&facts, file, call_id, None)
        else {
            return Vec::new();
        };
        if report.outcome.coverage == CallShapeCoverage::CandidateMacroDerived
            && semantic.as_mut().is_some_and(|semantic| {
                semantic.admitted_intrinsic_at_source(
                    file,
                    facts.node(call_id).range,
                    facts.source_identity(),
                )
            })
        {
            // An admitted intrinsic is control flow and values, not a call.
            return Vec::new();
        }
        if report.outcome.coverage == CallShapeCoverage::CandidateMacroDerived
            && let Some((selected, evidence)) = semantic.as_mut().and_then(|semantic| {
                semantic.exact_call_site_at_source(
                    file,
                    facts.node(call_id).range,
                    facts.source_identity(),
                )
            })
        {
            refusals = evidence;
            report = crate::analyzer::usages::call_shape::call_shape_for_call(
                &facts,
                file,
                call_id,
                Some(selected.procedure()),
            )
            .expect("the structurally selected call has a shape");
        }
        (call_id, report)
    };
    // Go's sole written call argument may supply several producer-proven
    // results. Reuse its ordinary persisted actuals, without consulting an
    // imported declaration or manufacturing result ports at query time.
    if crate::analyzer::common::language_for_file(file) == Language::Go
        && let [argument] = report.arguments.as_slice()
        && !argument.spread
        && argument.name.is_none()
        && innermost_call_for_range(&facts, argument.range).is_some_and(|inner| inner != call_id)
        && let Some(count) = semantic
            .and_then(|semantic| semantic.call_argument_count_at_source(file, report.outcome.range))
        && count > 1
    {
        report.expand_sole_argument(count);
    }
    // A recognized Rust token-tree grammar supplies only a candidate runtime
    // layout. Publish its synthetic ports only after macro dispatch proves
    // the standard identity; a shadowed or unresolved macro stays opaque.
    if crate::analyzer::common::language_for_file(file) == Language::Rust
        && report.outcome.coverage == CallShapeCoverage::ExactMacroDerived
        && bindings
            .resolved_external_call_dispatch(analyzer, file, report.outcome.range, cancellation)
            .is_none()
    {
        report.outcome.coverage = CallShapeCoverage::UnknownMacroDerived;
        report.groups.clear();
        report.arguments.clear();
    }
    // Python's grammar uses the same call expression for functions and
    // classes. Match the resolved-source rule used by the binding relation:
    // only one complete resolver result that names a class upgrades the
    // syntactic function/method kind to a constructor.
    if crate::analyzer::common::language_for_file(file) == Language::Python
        && let Some(callee_range) = report.outcome.callee_range
        && let Some(lookup) = bindings.resolved_selected_call_target(
            analyzer,
            file,
            callee_range,
            selected_python_callees,
            cancellation,
        )
        && lookup.outcome.status == DefinitionLookupStatus::Resolved
    {
        let model_definitions = lookup.outcome.modeled_definitions;
        let mut definitions = lookup.outcome.definitions;
        definitions.sort();
        definitions.dedup();
        let unique_source_class = model_definitions.is_empty()
            && matches!(definitions.as_slice(), [class] if class.is_class());
        let unique_model_class = definitions.is_empty()
            && matches!(model_definitions.as_slice(), [class]
                if class.language == Language::Python.config_label()
                    && class.kind == crate::analyzer::semantic_model::SemanticModelSymbolKind::Class
                    && !class.provenance.ambiguous);
        if unique_source_class || unique_model_class {
            report.outcome.call_kind = CallKind::Constructor;
        }
    }
    // Refine only undecided method provenance with the resolver's complete,
    // closed declaration proof. The binding cache also replays query reads on hits.
    if crate::analyzer::common::language_for_file(file) == Language::Rust
        && needs_rust_provenance_refinement(&report.outcome)
        && let Some(callee_range) = report.outcome.callee_range
        && let Some(lookup) = if isolated_rust_refinement {
            bindings.resolved_call_target_with_exact_shared_batch_in_session(
                analyzer,
                file,
                callee_range,
                cancellation,
                rust_scalar_session,
            )
        } else {
            bindings.resolved_call_target_in_session(
                analyzer,
                file,
                callee_range,
                cancellation,
                rust_scalar_session,
            )
        }
        && lookup.outcome.status == DefinitionLookupStatus::Resolved
        && lookup.outcome.diagnostics.is_empty()
        && !lookup.truncated
        && !lookup.structure_unavailable
        && !lookup.unproven_link_unit
        && cancellation.is_none_or(|token| !token.is_cancelled())
        // Incumbent Rust supplies completeness through status and gap diagnostics;
        // selected-native answers additionally carry an explicit completion.
        && lookup
            .native_resolution
            .as_ref()
            .is_none_or(|native| matches!(native.completion, ResolutionCompletion::Complete))
        && lookup.call_application == CallApplicationKind::BoundReceiver
        && lookup.dispatch_extensibility == Some(DispatchExtensibility::Closed)
    {
        let mut definitions = lookup.outcome.definitions;
        definitions.sort();
        definitions.dedup();
        let source_method = lookup.outcome.modeled_definitions.is_empty()
            && matches!(definitions.as_slice(), [definition]
                if lookup.source_member_evidence.as_deref().is_some_and(|evidence|
                    !evidence.is_empty() && evidence.iter().all(|member|
                        member.definition == *definition
                        && member.kind == ResolutionMemberKind::Method
                        && member.call_application == CallApplicationKind::BoundReceiver)));
        let external_method = definitions.is_empty()
            && lookup.outcome.modeled_definitions.len() == 1
            && lookup.exact_external_call.as_ref().is_some_and(|proof| {
                proof.call_application() == CallApplicationKind::BoundReceiver
                    && proof.dispatch_extensibility() == Some(DispatchExtensibility::Closed)
            });
        if (source_method || external_method)
            && bindings.receiver_type_parameter_dependency(
                analyzer,
                file,
                report.outcome.receiver_range.expect("receiver guarded"),
            ) == crate::analyzer::languages::ReceiverTypeParameterDependency::No
        {
            debug_assert!(
                report
                    .outcome
                    .callee_provenance
                    .as_ref()
                    .is_some_and(|fact| fact.provenance == CalleeProvenance::Unknown)
            );
            report.outcome.callee_provenance = Some(CalleeProvenanceFact {
                provenance: CalleeProvenance::Declared,
                supplier: None,
                shape: CalleeTypeShape::Nominal,
                bounds: Vec::new(),
            });
        }
    }
    report_suppressed_call_shape(
        &report.outcome,
        &refusals,
        diagnostics,
        reported_suppressed_shapes,
    );
    let value = CallShapeValue {
        report: Arc::new(report),
        seed: traces.first().map(|trace| Arc::clone(&trace.seed)),
        facts: Some(facts),
        resolved_external_callee: None,
        fixed_array_invocation: None,
    };
    vec![pipeline_expansion(PipelineValue::CallShape(value))]
}

/// Resolve, in one resolver batch per file, the callees that the Python rows
/// of one `call_shape` or `exact_external_callee` step are about to ask for.
///
/// [`call_shape_expansions_for_input`] resolves a Python call's callee to tell
/// a constructor from a function call, and [`exact_external_callee_expansions`]
/// reads the same resolution for the callee's external identity. When both
/// steps ask for the same calls, the second reuses the first one's batch.
/// Asked one row at a time, every call opens its own resolver operation, and
/// an operation derives data whose size follows the file (the module's
/// initialization order, its parse tree). A step over every call of a file then
/// costs calls times file size: 1,179 calls in one 3,000-line test file took
/// minutes (#14721). A batch pays that setup once per file.
///
/// Only a call shape, or a row whose own match is a call node, is batched, so
/// this pass costs one step per row. A row that needs a facts lookup or a
/// search for its enclosing call, and any late miss, still resolves on demand.
/// `limit` is the number of rows the step can still emit, under its own output
/// limit and the query's remaining row budget; each input row yields at most one
/// shape, so rows past it are left to that on-demand path as well.
pub(super) fn prefetch_python_callees(
    analyzer: &dyn IAnalyzer,
    rows: &[PipelineRow],
    limit: usize,
    bindings: &mut CallBindingCache,
    cancellation: Option<&CancellationToken>,
) -> HashMap<ProjectFile, Arc<[Range]>> {
    let mut files = Vec::<(&ProjectFile, Vec<Range>)>::new();
    let mut indices = HashMap::default();
    for row in rows.iter().take(limit) {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return HashMap::default();
        }
        let is_python = |file| crate::analyzer::common::language_for_file(file) == Language::Python;
        let (file, callee) = match &row.value {
            PipelineValue::StructuralMatch(seed) if is_python(&seed.file) => {
                let node = seed.fact_match.node;
                if !seed.facts.node(node).kind.satisfies(NormalizedKind::Call) {
                    continue;
                }
                let callee = crate::analyzer::usages::call_shape::call_site_callee_range(
                    &seed.facts,
                    spawn_operand_call(&seed.facts, node).unwrap_or(node),
                );
                (&seed.file, callee)
            }
            PipelineValue::CallShape(value) if is_python(&value.report.outcome.file) => (
                &value.report.outcome.file,
                value.report.outcome.callee_range,
            ),
            _ => continue,
        };
        let Some(callee) = callee else {
            continue;
        };
        let next = files.len();
        let index = *indices.entry(file).or_insert(next);
        if index == next {
            files.push((file, Vec::new()));
        }
        files[index].1.push(callee);
    }
    let mut selected = HashMap::default();
    for (file, mut ranges) in files {
        // A batch reads and parses its file before it resolves anything, so a
        // cancelled step must not start the next file.
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            break;
        }
        ranges.sort();
        ranges.dedup();
        bindings.prefetch_call_targets_in_file(
            analyzer,
            file,
            ranges.iter().copied(),
            cancellation,
        );
        if let Some(batch) = bindings.selected_call_batch(file, &ranges) {
            selected.insert(file.clone(), batch);
        }
    }
    selected
}

/// Resolve the requested target names once for the whole step. The locator's
/// stable identity and Rust facade routes may both name its canonical symbol.
pub(super) fn exact_external_callee_target_names(
    analyzer: &dyn IAnalyzer,
    target: &crate::query::CallIdentity,
    language: Language,
    cancellation: Option<&CancellationToken>,
) -> HashSet<String> {
    assert_eq!(
        language,
        Language::Rust,
        "Rust-only validation must reject non-Rust targeted external callees"
    );
    let expected = match target {
        crate::query::CallIdentity::Qualified { value, .. }
        | crate::query::CallIdentity::Stable(value) => value,
    };
    let mut names = HashSet::default();
    if target.effective_identity().is_none() {
        names.insert(expected.clone());
    }
    if let Some(overlay) = analyzer.semantic_model_overlay_read().published() {
        if let Some(identity) = target.effective_identity() {
            let language_name = "rust";
            for symbol in overlay.symbols_with_id_for(identity, language_name).records {
                if crate::analyzer::semantic_model::overlay::member_is_callable(&symbol) {
                    names.insert(symbol.qualified_name.clone());
                }
            }
            if let crate::query::CallIdentity::Qualified {
                resolved: Some(resolved),
                ..
            } = target
            {
                names.extend(
                    super::pipeline::attested_model_callable_names(
                        analyzer,
                        resolved,
                        language_name,
                    )
                    .into_iter()
                    .map(|(_, qualified)| qualified),
                );
            }
        }
        use crate::analyzer::semantic_model::overlay::{RustReexportLookup, RustReexportNamespace};
        if target.effective_identity().is_none()
            && let RustReexportLookup::Bound { symbol } = overlay
                .rust_reexport_lookup_recording_with_cancellation(
                    expected,
                    RustReexportNamespace::Value,
                    cancellation,
                )
        {
            names.insert(symbol.qualified_name.clone());
        }
    }
    if names.is_empty() {
        analyzer.record_query_incomplete(
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                "external callee target could not be expanded".into(),
            ),
        );
    }
    names
}

/// Attach the resolver's exact external identity to a call shape only when a
/// query explicitly requests the `exact_external_callee` relation.
pub(super) fn exact_external_callee_expansions(
    analyzer: &dyn IAnalyzer,
    bindings: &mut CallBindingCache,
    value: &CallShapeValue,
    target: Option<&HashSet<String>>,
    target_identity: Option<&crate::query::CallIdentity>,
    selected_python_callees: Option<&Arc<[Range]>>,
    cancellation: Option<&CancellationToken>,
) -> Vec<PipelineExpansion> {
    let outcome = &value.report.outcome;
    assert!(
        target.is_none() || outcome.file.language() == Language::Rust,
        "Rust-only validation must reject non-Rust targeted external callees"
    );
    let mut proven_different = false;
    let resolved_external_callee = match crate::analyzer::common::language_for_file(&outcome.file) {
        Language::Python => outcome.callee_range.and_then(|callee_range| {
            bindings
                .resolved_selected_call_target(
                    analyzer,
                    &outcome.file,
                    callee_range,
                    selected_python_callees,
                    cancellation,
                )?
                .exact_external_call
                .map(|proof| proof.canonical_callee().to_owned())
        }),
        Language::Rust => {
            let macro_call = matches!(
                outcome.coverage,
                CallShapeCoverage::ExactMacroDerived | CallShapeCoverage::AdmittedCandidateMacro
            );
            let dispatch = if let Some(target_names) = target {
                let (dispatch, different) = bindings
                    .targeted_external_call_dispatch_with_exclusion(
                        analyzer,
                        &outcome.file,
                        outcome.range,
                        cancellation,
                        macro_call,
                        target_names,
                    );
                proven_different = different;
                dispatch
            } else if macro_call {
                bindings.complete_macro_external_call_dispatch(
                    analyzer,
                    &outcome.file,
                    outcome.range,
                    cancellation,
                )
            } else {
                bindings.complete_external_call_dispatch(
                    analyzer,
                    &outcome.file,
                    outcome.range,
                    cancellation,
                )
            };
            dispatch.map(|target| {
                format!(
                    "{}.{}",
                    target.identity().owner_fqn(),
                    target.identity().member()
                )
            })
        }
        _ => None,
    };
    if resolved_external_callee.is_none()
        && !proven_different
        && target_identity
            .is_some_and(crate::query::CallIdentity::is_resolved_possible_semantic_model)
    {
        analyzer.record_query_incomplete(
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                "possible overload family call could not be resolved".into(),
            ),
        );
    }
    if target.is_some_and(|names| {
        !resolved_external_callee
            .as_ref()
            .is_some_and(|actual| names.contains(actual))
    }) {
        return Vec::new();
    }
    let mut value = value.clone();
    value.resolved_external_callee = resolved_external_callee;
    vec![pipeline_expansion(PipelineValue::CallShape(value))]
}

/// A Go `go_statement` wraps the call it starts. Project its call shape onto
/// that exact child call so selectors do not publish the wrapper and call as
/// two independently bindable invocations. Standalone spawn-call expressions
/// (such as Rust `tokio::spawn`) keep their own shape.
fn spawn_operand_call(facts: &FileFacts, node_id: u32) -> Option<u32> {
    let node = facts.node(node_id);
    if node.kind != NormalizedKind::ConcurrentSpawn {
        return None;
    }
    (node_id + 1..node.subtree_end).find(|&candidate_id| {
        let candidate = facts.node(candidate_id);
        candidate.parent == Some(node_id) && candidate.kind == NormalizedKind::Call
    })
}

/// The innermost (smallest) call node whose exact span contains `range`.
///
/// Exact-span equality wins outright, so the whole-call span of a nested call
/// such as `outer(inner())` is never confused with the outer call a cursor
/// range would also land in.
fn innermost_call_for_range(facts: &FileFacts, range: Range) -> Option<u32> {
    facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, node)| node.kind.satisfies(NormalizedKind::Call))
        .filter(|(_, node)| {
            node.range.start_byte <= range.start_byte && range.end_byte <= node.range.end_byte
        })
        .min_by_key(|(_, node)| {
            (
                node.range.end_byte - node.range.start_byte,
                node.range.start_byte,
            )
        })
        .map(|(id, _)| u32::try_from(id).expect("facts arena node IDs fit u32"))
}

/// Expand one call shape into its ordered argument-list group rows.
pub(super) fn call_argument_group_expansions(value: &CallShapeValue) -> Vec<PipelineExpansion> {
    (0..value.report.groups.len())
        .map(|group_index| {
            pipeline_expansion(PipelineValue::CallArgumentGroup(CallArgumentGroupValue {
                shape: value.clone(),
                group_index,
            }))
        })
        .collect()
}

/// Expand one argument-list group into its ordered argument rows.
pub(super) fn call_argument_expansions(value: &CallArgumentGroupValue) -> Vec<PipelineExpansion> {
    let group_id = &value.shape.report.groups[value.group_index].id;
    value
        .shape
        .report
        .arguments
        .iter()
        .enumerate()
        .filter(|(_, argument)| &argument.group_id == group_id)
        .map(|(argument_index, _)| {
            pipeline_expansion(PipelineValue::CallArgument(CallArgumentValue {
                shape: value.shape.clone(),
                argument_index,
            }))
        })
        .collect()
}

fn report_suppressed_call_shape(
    outcome: &crate::analyzer::usages::call_shape::CallShapeOutcome,
    refusals: &[crate::analyzer::semantic::service::CandidateMacroRefusalEvidence],
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reported_suppressed_shapes: &mut HashSet<(ProjectFile, String)>,
) {
    if !outcome.coverage.is_exact()
        && reported_suppressed_shapes.insert((outcome.file.clone(), outcome.site_ast_id.clone()))
    {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::single_file(&outcome.file),
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::CallShapeCoverageIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: crate::analyzer::common::language_for_file(&outcome.file).config_label(),
            message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "call_shape coverage is {} at {}:{} (site_ast_id={}), so the argument-group, argument and binding rows this shape heads were suppressed rather than emitted empty{}",
                    outcome.coverage.label(),
                    crate::path_utils::workspace_relative_slash_path(outcome.file.rel_path()),
                    outcome.range.start_line,
                    outcome.site_ast_id,
                    if refusals.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "; candidate macro refusals: {}",
                            crate::analyzer::semantic::service::candidate_macro_refusal_detail(refusals)
                        )
                    },
                ),
                format_args!(
                    "call_shape coverage is {} at {}:{} (site_ast_id={}); candidate macro refusals",
                    outcome.coverage.label(),
                    crate::path_utils::workspace_relative_slash_path(outcome.file.rel_path()),
                    outcome.range.start_line,
                    outcome.site_ast_id
                ),
                refusals.iter(),
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::inline_project::InlineTestProject;
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#15246: byte-identical calls in separate files share an AST ID but each suppresses its own rows"
    )]
    fn suppressed_call_shapes_are_reported_once_per_file() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("a.py", "f(42)\n")
            .file("b.py", "f(42)\n")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let mut diagnostics = Vec::new();
        let mut seen = HashSet::default();
        let mut shared_id: Option<String> = None;
        for path in ["a.py", "b.py"] {
            let file = project.file(path);
            let facts = analyzer
                .structural_fact_providers()
                .into_iter()
                .find_map(|provider| provider.structural_facts(&file))
                .expect("Python structural facts");
            let call = facts
                .nodes()
                .iter()
                .enumerate()
                .find(|(_, node)| node.kind.satisfies(NormalizedKind::Call))
                .map(|(id, _)| u32::try_from(id).unwrap())
                .expect("written call");
            let mut outcome =
                crate::analyzer::usages::call_shape::call_shape_for_call(&facts, &file, call, None)
                    .expect("written call shape")
                    .outcome;
            assert_eq!(
                shared_id
                    .get_or_insert_with(|| outcome.site_ast_id.clone())
                    .as_str(),
                outcome.site_ast_id.as_str()
            );
            outcome.coverage = CallShapeCoverage::Partial;
            for _ in 0..2 {
                report_suppressed_call_shape(&outcome, &[], &mut diagnostics, &mut seen);
            }
        }
        assert_eq!(diagnostics.len(), 2);
        for (diagnostic, path) in diagnostics.iter().zip(["a.py", "b.py"]) {
            assert_eq!(
                diagnostic.origin_paths(),
                &DiagnosticOriginPaths::single_portable_path(path)
            );
        }
    }
}
