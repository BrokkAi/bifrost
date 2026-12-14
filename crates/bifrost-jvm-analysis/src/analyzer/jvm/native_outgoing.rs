//! JVM native outgoing call relations from one selected forward operation.
//!
//! The provider enumerates call shapes from structural facts inside the
//! caller ranges, resolves them with one whole-caller-file forward staging
//! (`stage_jvm_graph_units`, the same batches the JVM ICFG graph provider
//! consumes), and publishes static bindings only. A withheld Declaration
//! row whose answer is a complete binding of the same cardinality is
//! admitted through the same grammar gate: the projector withheld it for
//! receiver-channel classification, not target identity. Every other
//! fail-closed drop (grammar reject, shapeless edge, unresolved shape,
//! open dispatch) adds a diagnostic and lowers the inventory to
//! Incomplete; unsupported convention, delegation, or dispatch sites are not fabricated.

use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::operation::SelectedOperationExt;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
    FullSelectedOperation, SelectedResolutionContextMetrics,
};
use brokk_bifrost_analysis::analyzer::store_bridge::jvm_graph::JvmGraphStageExt;
use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
    EdgeCompleteness, ReferenceEdgeRow, WithheldCallee, WithheldReferenceReason,
};
use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallArgument, CallRelationBudgetRefusal, CallRelationDiagnostic, CallRelationDiagnosticCode,
    CallRelationDiagnosticPayload, CallRelationFailure, CallRelationLimits, CallRelationResult,
    CallRelationScanLimit, CallRelationWork, CallSite, CallerInventoryCoverage,
    is_call_relation_binding, is_call_relation_unit, nearest_call_relation_unit, raw_call_site,
};
use brokk_bifrost_analysis::analyzer::usages::call_shape::{ArgumentRow, call_shape_for_call};
use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSyntaxKind;
use brokk_bifrost_core::analyzer::common::{language_for_file, language_for_target};
use brokk_bifrost_core::analyzer::model::{CodeUnit, DispatchExtensibility, ProjectFile, Range};
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionCallableReceiverOrigin, ResolutionNamespace, ResolutionSiteKind,
};
use brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict;
use brokk_bifrost_core::analyzer::structural::callable::CallKind;
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_core::analyzer::usages::model::{UsageProof, UsageProofAuthority};
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_resolution::resolution::model::{
    ResolutionCompletion, ResolutionIncompleteReason,
};

use super::call_relation_hooks::{
    CallerTree, accepts_invocation, caller_language_has_hook, convention_call_syntax,
    convention_call_syntax_for_name, parse_caller_tree,
};
use super::native_call_relations::{
    admits_scala_primary_constructor, cancelled_result, diagnostic,
};
use super::reverse_hooks::jvm_reverse_hooks_for;
use super::selected_operation::{SelectedJvmOperationOutcome, SelectedJvmRecipe};

fn failure(
    caller: &CodeUnit,
    kind: &str,
    at: Option<(
        brokk_bifrost_core::analyzer::model::ProjectFile,
        Option<Range>,
    )>,
) -> CallRelationDiagnostic {
    let payload = CallRelationDiagnosticPayload::Failure {
        reason: CallRelationFailure::Upstream {
            kind: kind.to_owned(),
        },
    };
    let located = match at {
        Some((file, range)) => payload.at(&file, range),
        None => payload.into(),
    };
    diagnostic(
        CallRelationDiagnosticCode::AnalysisFailed,
        located,
        caller.fq_name().to_string(),
        kind,
    )
}

fn failed(caller: &CodeUnit, kind: &str, reason: CallRelationFailure) -> CallRelationResult {
    let mut result = CallRelationResult {
        caller_inventory: CallerInventoryCoverage::Incomplete,
        proof_authority: UsageProofAuthority::Native,
        ..CallRelationResult::default()
    };
    result.diagnostics.push(diagnostic(
        CallRelationDiagnosticCode::AnalysisFailed,
        CallRelationDiagnosticPayload::Failure { reason },
        caller.fq_name().to_string(),
        kind,
    ));
    result
}

fn upstream(caller: &CodeUnit, kind: &str) -> CallRelationResult {
    failed(
        caller,
        kind,
        CallRelationFailure::Upstream {
            kind: kind.to_owned(),
        },
    )
}

fn next_shape_source<I: Iterator>(
    sources: &mut I,
    session: &ResolutionSession,
    cancellation: &CancellationToken,
) -> Result<Option<I::Item>, ()> {
    let Some(source) = sources.next() else {
        return Ok(None);
    };
    if cancellation.is_cancelled() || !session.scope_step() {
        return Err(());
    }
    Ok(Some(source))
}

fn staging_budget_stopped(completion: &ResolutionCompletion) -> bool {
    completion.has_reason(|reason| {
        matches!(
            reason,
            ResolutionIncompleteReason::Cancelled
                | ResolutionIncompleteReason::ReceiverBudgetExhausted(_)
        )
    })
}

struct OutgoingShape {
    convention: bool,
    range: Range,
    callee_range: Range,
    receiver: Option<Range>,
    call_kind: CallKind,
    arguments: Vec<ArgumentRow>,
    positions: Vec<(Option<usize>, Option<usize>)>,
}

#[derive(Clone)]
struct AnswerInfo {
    complete: bool,
    binding_len: usize,
    site_kind: ResolutionSiteKind,
    namespace: ResolutionNamespace,
}

/// Whether `[start_byte, end_byte)` lies inside one caller range.
/// Ranges are sorted by start byte with `prefix_max_end[i]` the largest
/// end byte among the first `i + 1` ranges, so a query descends only
/// while some predecessor could still contain it (one step for the
/// usual disjoint ranges).
fn inside_caller_ranges(
    sorted_by_start: &[Range],
    prefix_max_end: &[usize],
    start_byte: usize,
    end_byte: usize,
) -> bool {
    let mut index = sorted_by_start.partition_point(|range| range.start_byte <= start_byte);
    while index > 0 {
        if prefix_max_end[index - 1] < end_byte {
            return false;
        }
        index -= 1;
        if end_byte <= sorted_by_start[index].end_byte {
            return true;
        }
    }
    false
}

/// Whether the receiver range is a super receiver in the caller AST:
/// Java `super` / `Outer.super` terminal tokens, Kotlin
/// `super_expression`, Scala super selectors. Classification walks the
/// parsed tree to the receiver's rightmost terminal — a variable named
/// `base` (or any ordinary receiver) is never super by spelling.
fn receiver_is_super(tree: &CallerTree, range: Range) -> bool {
    let root = match tree {
        CallerTree::Java(tree) | CallerTree::Kotlin(tree) => tree.root_node(),
        CallerTree::Scala(tree, _) => tree.root_node(),
    };
    if receiver_is_super_node(root, range) {
        return true;
    }
    // The Scala grammar aliases the super selector token to identifier
    // (nameChoice: alias("super", $.identifier)), so no node kind
    // distinguishes `super.m()` from `base.m()`. An unquoted `super`
    // identifier can only be the keyword (a variable spelling needs
    // backquotes, whose text differs), so the scoped text check on the
    // receiver span is exact for Scala.
    match tree {
        CallerTree::Scala(_, source) => {
            source.get(range.start_byte..range.end_byte) == Some("super")
        }
        _ => false,
    }
}

fn receiver_is_super_node(root: tree_sitter::Node<'_>, range: Range) -> bool {
    // Descend to the node spanning the receiver range (Java qualified
    // `Outer.super` spans an identifier plus the super terminal under
    // the invocation, so no single child may span it exactly).
    let mut node = root;
    loop {
        if node.start_byte() == range.start_byte && node.end_byte() == range.end_byte {
            break;
        }
        let Some(child) = (0..node.child_count())
            .filter_map(|index| node.child(index))
            .find(|child| {
                child.start_byte() <= range.start_byte && range.end_byte <= child.end_byte()
            })
        else {
            break;
        };
        if child.id() == node.id() {
            break;
        }
        node = child;
    }
    loop {
        match node.kind() {
            "super" | "super_expression" => return true,
            _ => {
                let Some(last) = (0..node.child_count())
                    .rev()
                    .filter_map(|index| node.child(index))
                    .find(|child| {
                        child.start_byte() >= range.start_byte && child.end_byte() <= range.end_byte
                    })
                else {
                    return false;
                };
                if last.id() == node.id() {
                    return false;
                }
                node = last;
            }
        }
    }
}

/// Published call kind from the shape's producer `CallKind`, mirroring
/// the shared call-syntax mapping (super receiver spells Super).
fn kind_for_shape(shape: &OutgoingShape, tree: &CallerTree) -> CallSyntaxKind {
    let java_super = if let CallerTree::Java(tree) = tree {
        tree.root_node()
            .descendant_for_byte_range(shape.callee_range.start_byte, shape.callee_range.end_byte)
            .and_then(|node| {
                brokk_bifrost_core::analyzer::tree_walk::find_node_or_ancestor(node, |node| {
                    node.kind() == "method_invocation"
                        && node.start_byte() == shape.range.start_byte
                        && node.end_byte() == shape.range.end_byte
                })
            })
            .is_some_and(|node| {
                brokk_bifrost_jvm::java::graph_support::java_callable_receiver_origin(node)
                    == ResolutionCallableReceiverOrigin::Super
            })
    } else {
        false
    };
    let super_receiver = java_super
        || shape
            .receiver
            .is_some_and(|range| receiver_is_super(tree, range));
    match shape.call_kind {
        CallKind::Function => CallSyntaxKind::Function,
        CallKind::Constructor => CallSyntaxKind::Constructor,
        CallKind::Method
        | CallKind::Extractor
        | CallKind::Infix
        | CallKind::Operator
        | CallKind::MethodValue => {
            if super_receiver {
                CallSyntaxKind::Super
            } else {
                CallSyntaxKind::Method
            }
        }
    }
}

fn selected_source_refusal(
    operation: &dyn FullSelectedOperation<'_>,
    storage: &str,
    caller: &CodeUnit,
    source_oid: git2::Oid,
    cancellation: &CancellationToken,
) -> Option<CallRelationResult> {
    let source_path = brokk_bifrost_core::path_utils::rel_path_string(caller.source());
    let selected_oid = operation
        .mount_table()
        .blob_oid_for_path(storage, &source_path);
    if cancellation.is_cancelled() {
        return Some(cancelled_result());
    }
    match selected_oid {
        Ok(Some(oid)) if oid == source_oid => None,
        Ok(_) => Some(upstream(caller, "native_stale")),
        Err(_) => Some(failed(
            caller,
            "native_store_error",
            CallRelationFailure::StoreError,
        )),
    }
}

/// Resolve the static callees of one JVM caller through the selected
/// operation. Test-support only: registration is the cutover slice's job.
pub(crate) fn outgoing(
    analyzer: &dyn IAnalyzer,
    caller: &CodeUnit,
    limits: CallRelationLimits,
    cancellation: &CancellationToken,
) -> CallRelationResult {
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let model_scope = AnalyzerQueryScope::pin_selected_model_snapshot(analyzer);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let _model_scope = match model_scope {
        Ok(scope) => scope,
        Err(_) => return upstream(caller, "native_stale"),
    };
    if !is_call_relation_unit(caller) {
        return upstream(caller, "native_caller_not_callable");
    }
    if let Some(refusal) = CallRelationBudgetRefusal::preflight(limits) {
        let mut result = CallRelationResult {
            caller_inventory: CallerInventoryCoverage::Incomplete,
            proof_authority: UsageProofAuthority::Native,
            truncated: true,
            budget_refusals: vec![refusal],
            diagnostics: vec![CallRelationDiagnostic::new(
                if limits.max_files == 0 {
                    CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files)
                } else if limits.max_source_bytes == 0 {
                    CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes)
                } else {
                    CallRelationDiagnosticCode::BudgetExhausted
                },
                CallRelationDiagnosticPayload::BudgetOmitted {
                    subject: caller.fq_name().to_string(),
                },
                caller.fq_name().to_string(),
            )],
            ..CallRelationResult::default()
        };
        result.diagnostics[0].reason_kind = None;
        let result = result.with_diagnostic_limits(limits);
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        return result;
    }
    let language = language_for_file(caller.source());
    let Some(hooks) = jvm_reverse_hooks_for(language_for_target(caller)) else {
        return failed(
            caller,
            "native_call_unavailable",
            CallRelationFailure::Unavailable,
        );
    };
    if !caller_language_has_hook(language) {
        return failed(
            caller,
            "native_call_unavailable",
            CallRelationFailure::Unavailable,
        );
    }
    let delegate = hooks.target_analyzer(analyzer);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let Some(delegate) = delegate else {
        return failed(
            caller,
            "native_call_unavailable",
            CallRelationFailure::Unavailable,
        );
    };
    let inner = hooks.target_inner(analyzer);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let Some(inner) = inner else {
        return failed(
            caller,
            "native_call_unavailable",
            CallRelationFailure::Unavailable,
        );
    };
    let source = delegate.indexed_source(caller.source());
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let Some(source) = source else {
        return upstream(caller, "native_source_unavailable");
    };
    if source.len() > limits.max_source_bytes {
        let mut result = CallRelationResult {
            caller_inventory: CallerInventoryCoverage::Incomplete,
            proof_authority: UsageProofAuthority::Native,
            truncated: true,
            budget_refusals: vec![CallRelationBudgetRefusal::SourceBytes {
                consumed: 0,
                attempted: source.len(),
                limit: limits.max_source_bytes,
            }],
            diagnostics: vec![diagnostic(
                CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes),
                CallRelationDiagnosticPayload::BudgetFileOmitted.at(caller.source(), None),
                caller.fq_name().to_string(),
                "native_call_budget",
            )],
            ..CallRelationResult::default()
        };
        result.diagnostics[0].reason_kind = None;
        let result = result.with_diagnostic_limits(limits);
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        return result;
    }
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let source_oid = inner.selected_native_content_oid(caller.source(), &source);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let Some(source_oid) = source_oid else {
        return upstream(caller, "native_source_mismatch");
    };
    let mut caller_ranges = delegate.ranges_of(caller);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    if caller_ranges.is_empty() {
        return upstream(caller, "native_caller_range_unavailable");
    }
    caller_ranges.sort_by_key(|range| (range.start_byte, range.end_byte));
    let mut caller_range_prefix_max_end = Vec::with_capacity(caller_ranges.len());
    let mut running_max_end = 0usize;
    for range in &caller_ranges {
        running_max_end = running_max_end.max(range.end_byte);
        caller_range_prefix_max_end.push(running_max_end);
    }
    let facts = delegate
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| provider.structural_facts(caller.source()));
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let Some(facts) = facts else {
        return upstream(caller, "native_structural_facts_unavailable");
    };
    let facts_match = facts.source() == source.as_str();
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    if !facts_match {
        return upstream(caller, "native_source_mismatch");
    }
    let tree = parse_caller_tree(caller.source(), language, &source);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let Some(tree) = tree else {
        return upstream(caller, "native_parse_failed");
    };
    let session = ResolutionSession::bounded(limits.receiver_budget, Some(cancellation));
    let mut diagnostics: Vec<CallRelationDiagnostic> = Vec::new();
    let mut incomplete = false;
    let mut omitted = 0usize;
    let mut truncated = false;
    let mut budget_refusals: Vec<CallRelationBudgetRefusal> = Vec::new();
    let mut scanned_files = 1usize;
    let mut scanned_source_bytes = source.len();
    let mut eligibility_sources: HashMap<ProjectFile, Option<String>> = HashMap::default();
    let mut operator_eligibility = super::selected_reverse::OperatorEligibility::default();
    let mut shapes: Vec<OutgoingShape> = Vec::new();
    let mut seen_spans = HashSet::default();
    let mut method_value_ranges: HashSet<(usize, usize)> = HashSet::default();
    let recipe = SelectedJvmRecipe::new(inner);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let recipe = match recipe {
        Ok(recipe) => recipe,
        Err(_) => {
            return failed(
                caller,
                "native_store_error",
                CallRelationFailure::StoreError,
            );
        }
    };
    let operation = recipe.open(cancellation);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let mut operation = match operation {
        Ok(SelectedJvmOperationOutcome::Ready(operation)) => operation,
        Ok(SelectedJvmOperationOutcome::Cancelled) => return cancelled_result(),
        Ok(SelectedJvmOperationOutcome::Stale(_)) => return upstream(caller, "native_stale"),
        Ok(SelectedJvmOperationOutcome::Unavailable(_)) => {
            return failed(
                caller,
                "native_call_unavailable",
                CallRelationFailure::Unavailable,
            );
        }
        Err(_) => {
            return failed(
                caller,
                "native_store_error",
                CallRelationFailure::StoreError,
            );
        }
    };
    if let Some(result) = selected_source_refusal(
        operation.as_ref(),
        hooks.storage_label(),
        caller,
        source_oid,
        cancellation,
    ) {
        return result;
    }
    let generation = analyzer.project().analysis_generation();
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let mut edges_by_range: HashMap<(usize, usize), Vec<ReferenceEdgeRow>> = HashMap::default();
    let mut convention_anchors: HashMap<(usize, usize), Range> = HashMap::default();
    let mut withheld_convention_names: HashMap<(usize, usize), Vec<String>> = HashMap::default();
    let mut answers_by_range: HashMap<(usize, usize), Vec<AnswerInfo>> = HashMap::default();
    let mut withheld_owned: HashSet<(usize, usize)> = HashSet::default();
    let mut withheld_other: HashSet<(usize, usize)> = HashSet::default();
    let mut withheld_unknown: HashSet<(usize, usize)> = HashSet::default();
    let mut withheld_declarations: HashMap<(usize, usize), Vec<CodeUnit>> = HashMap::default();
    let mut batch_incomplete = false;
    let mut generation_stale = false;
    let staged = {
        operation.stage_jvm_graph_units(
            analyzer,
            std::slice::from_ref(caller.source()),
            brokk_bifrost_resolution::resolution::batch::MAX_REFERENCE_SEEDS_PER_BATCH,
            inner.analyzer_config().parallelism(),
            cancellation,
            &mut SelectedResolutionContextMetrics,
            // The receiver budget is per analysis; a whole JVM file can require
            // thousands of rounds across unrelated references. Source admission
            // is bounded by max_files and max_source_bytes; max_candidates
            // bounds call shapes, not staging. Per-receiver budgeting: #20728.
            None,
            &mut |source_batch,
                  edge_batch|
             -> brokk_bifrost_analysis::analyzer::store::Result<()> {
                if edge_batch.generation() != generation {
                    generation_stale = true;
                    return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                        "JVM call batch crossed an analyzer generation",
                    ));
                }
                if !matches!(edge_batch.completeness, EdgeCompleteness::Complete) {
                    batch_incomplete = true;
                }
                for answer in source_batch.answers() {
                    let Some(metadata) = answer.site_metadata() else {
                        continue;
                    };
                    let info = AnswerInfo {
                        complete: answer.answer().call_target_completion()
                            == ResolutionCompletion::Complete
                            && (metadata.site_kind() != ResolutionSiteKind::ConventionReference
                                || answer.answer().query_obligations.is_empty()),
                        binding_len: answer.answer().binding().targets().len(),
                        site_kind: metadata.site_kind(),
                        namespace: metadata.namespace(),
                    };
                    answers_by_range
                        .entry((metadata.start_byte(), metadata.end_byte()))
                        .or_default()
                        .push(info);
                }
                for edge in edge_batch.edges() {
                    if edge.site.file != *caller.source() {
                        continue;
                    }
                    let anchor = (edge.site.range.start_byte, edge.site.range.end_byte);
                    if edge.site.site_kind == Some(ResolutionSiteKind::ConventionReference)
                        && edge.site.enclosing.as_ref() == Some(caller)
                    {
                        convention_anchors.insert(anchor, edge.site.range);
                    }
                    edges_by_range.entry(anchor).or_default().push(edge.clone());
                }
                for withheld in edge_batch.withheld_references() {
                    if withheld.site.file != *caller.source() {
                        continue;
                    }
                    if !withheld.owner_resolved {
                        withheld_unknown
                            .insert((withheld.site.range.start_byte, withheld.site.range.end_byte));
                        continue;
                    }
                    let publishable_reason = matches!(
                        withheld.reason,
                        WithheldReferenceReason::ReceiverAdmission(_)
                            | WithheldReferenceReason::UnclassifiedOwnerRelation
                            | WithheldReferenceReason::UndecidedCallableReceiver
                    );
                    if withheld.site.enclosing.as_ref() == Some(caller) && withheld.owner_resolved {
                        if withheld.site.site_kind == Some(ResolutionSiteKind::ConventionReference)
                        {
                            convention_anchors.insert(
                                (withheld.site.range.start_byte, withheld.site.range.end_byte),
                                withheld.site.range,
                            );
                            let name = match &withheld.callee {
                                WithheldCallee::Named(name) => name.as_str(),
                                WithheldCallee::Declaration(unit) => unit.terminal_name(),
                            };
                            withheld_convention_names
                                .entry((
                                    withheld.site.range.start_byte,
                                    withheld.site.range.end_byte,
                                ))
                                .or_default()
                                .push(name.to_owned());
                        }
                        withheld_owned
                            .insert((withheld.site.range.start_byte, withheld.site.range.end_byte));
                        if publishable_reason
                            && let WithheldCallee::Declaration(unit) = &withheld.callee
                        {
                            withheld_declarations
                                .entry((
                                    withheld.site.range.start_byte,
                                    withheld.site.range.end_byte,
                                ))
                                .or_default()
                                .push(unit.clone());
                        }
                    } else if withheld.site.enclosing.is_some() && withheld.owner_resolved {
                        withheld_other
                            .insert((withheld.site.range.start_byte, withheld.site.range.end_byte));
                    }
                }
                Ok(())
            },
        )
    };
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    if generation_stale {
        return upstream(caller, "native_stale");
    }
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome as StagedOutcome;
    let summary = match staged {
        Ok(StagedOutcome::Native(result)) => result.summary,
        Ok(StagedOutcome::Cancelled(_)) => return cancelled_result(),
        Ok(StagedOutcome::Stale(_)) => return upstream(caller, "native_stale"),
        Ok(StagedOutcome::Unavailable(_)) => {
            return failed(
                caller,
                "native_call_unavailable",
                CallRelationFailure::Unavailable,
            );
        }
        Err(_) => {
            return failed(
                caller,
                "native_store_error",
                CallRelationFailure::StoreError,
            );
        }
    };
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let summary_incomplete = summary.completion != ResolutionCompletion::Complete
        || summary.reference_enumeration_completion != ResolutionCompletion::Complete;
    // The file-wide stage can lose evidence before a reference has an owner
    // or even a site. Do not infer caller completeness from withheld rows.
    if batch_incomplete || summary_incomplete {
        incomplete = true;
        diagnostics.push(failure(caller, "native_call_inventory_incomplete", None));
    }
    // Preserve the original structural walk and its per-node charges. Convention
    // anchors join the same collector after the walk and carry their own charge.
    enum ShapeSource {
        Structural(usize),
        Convention((usize, usize), Range),
    }
    let mut anchors: Vec<_> = convention_anchors.into_iter().collect();
    anchors.sort_unstable_by_key(|(anchor, _)| *anchor);
    let mut sources = (0..facts.nodes().len()).map(ShapeSource::Structural).chain(
        anchors
            .into_iter()
            .map(|(anchor, range)| ShapeSource::Convention(anchor, range)),
    );
    loop {
        let source_item = match next_shape_source(&mut sources, &session, cancellation) {
            Ok(Some(item)) => item,
            Ok(None) => break,
            Err(()) => {
                if cancellation.is_cancelled() {
                    return cancelled_result();
                }
                truncated = true;
                incomplete = true;
                diagnostics.push(diagnostic(
                    CallRelationDiagnosticCode::BudgetExhausted,
                    CallRelationDiagnosticPayload::Failure {
                        reason: CallRelationFailure::Upstream {
                            kind: "native_call_budget".to_owned(),
                        },
                    },
                    caller.fq_name().to_string(),
                    "native_call_budget",
                ));
                break;
            }
        };
        let node_id = match source_item {
            ShapeSource::Structural(node_id) => node_id,
            ShapeSource::Convention(anchor, range) => {
                let syntax = edges_by_range
                    .get(&anchor)
                    .into_iter()
                    .flatten()
                    .filter(|edge| {
                        edge.site.site_kind == Some(ResolutionSiteKind::ConventionReference)
                            && edge.site.enclosing.as_ref() == Some(caller)
                    })
                    .find_map(|edge| convention_call_syntax(&tree, edge.site.range, &edge.target))
                    .or_else(|| {
                        withheld_convention_names
                            .get(&anchor)
                            .into_iter()
                            .flatten()
                            .find_map(|name| convention_call_syntax_for_name(&tree, range, name))
                    });
                let Some(syntax) = syntax else {
                    // Already accounted for here; do not count the same edge
                    // again in the final shapeless-edge sweep.
                    method_value_ranges.insert(anchor);
                    incomplete = true;
                    omitted = omitted.saturating_add(1);
                    diagnostics.push(failure(
                        caller,
                        "native_call_shape_unavailable",
                        Some((caller.source().clone(), Some(range))),
                    ));
                    continue;
                };
                let arguments: Vec<ArgumentRow> = syntax
                    .arguments
                    .iter()
                    .enumerate()
                    .map(|(index, arg)| ArgumentRow {
                        id: String::new(),
                        group_id: String::new(),
                        argument_index: index,
                        name: arg.name.clone(),
                        spread: arg.spread,
                        node: None,
                        position: arg.position,
                        range: arg.range,
                    })
                    .collect();
                let positions = syntax
                    .arguments
                    .iter()
                    .enumerate()
                    .map(|(index, arg)| (arg.position, Some(index)))
                    .collect();
                shapes.push(OutgoingShape {
                    convention: true,
                    range: syntax.range,
                    callee_range: syntax.callee_range,
                    receiver: syntax.receiver,
                    call_kind: CallKind::Method,
                    arguments,
                    positions,
                });
                continue;
            }
        };
        let node = &facts.nodes()[node_id];
        if !node.kind.satisfies(NormalizedKind::Call) {
            continue;
        }
        let inside = inside_caller_ranges(
            &caller_ranges,
            &caller_range_prefix_max_end,
            node.range.start_byte,
            node.range.end_byte,
        );
        if !inside {
            continue;
        }
        let call_id = u32::try_from(node_id).expect("source node ID fits u32");
        let Some(shape) = call_shape_for_call(&facts, caller.source(), call_id, None) else {
            incomplete = true;
            omitted = omitted.saturating_add(1);
            diagnostics.push(failure(
                caller,
                "native_call_shape_incomplete",
                Some((caller.source().clone(), Some(node.range))),
            ));
            continue;
        };
        if shape.outcome.call_kind == CallKind::MethodValue {
            // A method/callable reference names a callable without
            // invoking it: not a call shape. Record nothing — no cap
            // charge, no diagnostic, no inventory effect. Remember the
            // range so its staged edge is not counted shapeless below.
            if let Some(callee_range) = shape.outcome.callee_range {
                method_value_ranges.insert((callee_range.start_byte, callee_range.end_byte));
            }
            continue;
        }
        if !seen_spans.insert((shape.outcome.range.start_byte, shape.outcome.range.end_byte)) {
            continue;
        }
        if !shape.outcome.coverage.is_exact() {
            incomplete = true;
            omitted = omitted.saturating_add(1);
            diagnostics.push(failure(
                caller,
                "native_call_shape_incomplete",
                Some((caller.source().clone(), Some(shape.outcome.range))),
            ));
            continue;
        }
        let Some(callee_range) = shape.outcome.callee_range else {
            incomplete = true;
            omitted = omitted.saturating_add(1);
            diagnostics.push(failure(
                caller,
                "native_call_reference_unavailable",
                Some((caller.source().clone(), Some(shape.outcome.range))),
            ));
            continue;
        };
        let positions = shape.call_wide_positions();
        shapes.push(OutgoingShape {
            convention: false,
            range: shape.outcome.range,
            callee_range,
            receiver: shape.outcome.receiver_range,
            call_kind: shape.outcome.call_kind,
            arguments: shape.arguments,
            positions,
        });
    }
    shapes.sort_by_key(|shape| (shape.range.start_byte, shape.range.end_byte));
    if shapes.len() > limits.max_candidates {
        let excess = shapes.len().saturating_sub(limits.max_candidates);
        truncated = true;
        incomplete = true;
        CallRelationBudgetRefusal::Candidates {
            consumed: limits.max_candidates,
            limit: limits.max_candidates,
        }
        .record(&mut budget_refusals);
        diagnostics.push(
            CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::CandidateLimit,
                CallRelationDiagnosticPayload::RetainedCandidates {
                    target: caller.fq_name().to_string(),
                    limit: limits.max_candidates,
                },
                caller.fq_name().to_string(),
            )
            .with_count(excess),
        );
        for shape in &shapes[limits.max_candidates..] {
            method_value_ranges
                .insert((shape.callee_range.start_byte, shape.callee_range.end_byte));
        }
        shapes.truncate(limits.max_candidates);
    }
    let mut calls_by_callee: HashMap<(usize, usize), Vec<usize>> = HashMap::default();
    for (index, shape) in shapes.iter().enumerate() {
        calls_by_callee
            .entry((shape.callee_range.start_byte, shape.callee_range.end_byte))
            .or_default()
            .push(index);
    }
    let mut sites: Vec<brokk_bifrost_analysis::analyzer::usages::call_relations::CallSite> =
        Vec::new();
    let mut examined = 0usize;
    let mut ambiguous_shapes = 0usize;
    let mut dispatch_open = false;
    let mut stopped = false;
    for shape in &shapes {
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        if !session.scope_step() {
            stopped = true;
            break;
        }
        let key = (shape.callee_range.start_byte, shape.callee_range.end_byte);
        if withheld_unknown.contains(&key) {
            incomplete = true;
            omitted = omitted.saturating_add(1);
            diagnostics.push(failure(
                caller,
                "native_call_target_unavailable",
                Some((caller.source().clone(), Some(shape.range))),
            ));
            continue;
        }
        let edges_here = edges_by_range.get(&key).cloned().unwrap_or_default();
        let caller_edges: Vec<ReferenceEdgeRow> = edges_here
            .iter()
            .filter(|edge| edge.site.enclosing.as_ref() == Some(caller))
            .cloned()
            .collect();
        let other_owner = edges_here.iter().any(|edge| {
            edge.site.enclosing.is_some() && edge.site.enclosing.as_ref() != Some(caller)
        });
        let infos = answers_by_range.get(&key).cloned().unwrap_or_default();
        let callable_infos: Vec<&AnswerInfo> = infos
            .iter()
            .filter(|info| {
                matches!(
                    info.namespace,
                    ResolutionNamespace::Callable | ResolutionNamespace::Constructor
                )
            })
            .collect();
        let binding_source: Vec<&AnswerInfo> = if callable_infos.is_empty() {
            infos.iter().collect()
        } else {
            callable_infos
        };
        let binding_len: usize = binding_source.iter().map(|info| info.binding_len).sum();
        examined = examined.saturating_add(binding_len);
        let complete =
            !binding_source.is_empty() && binding_source.iter().all(|info| info.complete);
        // S3b's inverse eligibility gate only admits a closed singleton
        // binding with no query obligations. Without a reference identity in
        // the range-keyed staging maps, multiple answers cannot be separated.
        if shape.convention
            && (binding_source.len() != 1
                || binding_source[0].site_kind != ResolutionSiteKind::ConventionReference
                || !complete
                || binding_len != 1
                || caller_edges.first().is_some_and(|first| {
                    caller_edges.iter().any(|edge| edge.target != first.target)
                }))
        {
            incomplete = true;
            omitted = omitted.saturating_add(1);
            diagnostics.push(failure(
                caller,
                "native_call_target_unavailable",
                Some((caller.source().clone(), Some(shape.range))),
            ));
            continue;
        }
        let mut withheld_units: Vec<CodeUnit> =
            withheld_declarations.get(&key).cloned().unwrap_or_default();
        withheld_units.sort();
        withheld_units.dedup();
        let publish_withheld = caller_edges.is_empty()
            && !withheld_units.is_empty()
            && complete
            && binding_len == withheld_units.len();
        if caller_edges.is_empty() && other_owner {
            continue;
        }
        if caller_edges.is_empty() && !publish_withheld {
            // Skip only on positive evidence of another owner (a withheld
            // row enclosing declaration other than the caller, or the
            // other-owner edges handled above). Absent ownership
            // evidence counts as an unresolved call in this caller.
            if withheld_other.contains(&key) {
                continue;
            }
            let withheld_here = withheld_owned.contains(&key);
            incomplete = true;
            omitted = omitted.saturating_add(1);
            if withheld_here || !infos.is_empty() {
                diagnostics.push(failure(
                    caller,
                    "native_call_target_unavailable",
                    Some((caller.source().clone(), Some(shape.range))),
                ));
            } else {
                diagnostics.push(failure(
                    caller,
                    "native_call_reference_unavailable",
                    Some((caller.source().clone(), Some(shape.callee_range))),
                ));
            }
            continue;
        }
        let candidate_sources: Vec<(CodeUnit, Option<DispatchExtensibility>)> = if publish_withheld
        {
            withheld_units
                .iter()
                .map(|unit| (unit.clone(), None))
                .collect()
        } else {
            caller_edges
                .iter()
                .map(|edge| (edge.target.clone(), edge.dispatch_extensibility))
                .collect()
        };
        let mut retained: Vec<(CodeUnit, Option<DispatchExtensibility>)> = Vec::new();
        let mut failures = 0usize;
        let mut projected_target = false;
        for (target, dispatch) in &candidate_sources {
            if cancellation.is_cancelled() {
                return cancelled_result();
            }
            if !session.scope_step() {
                stopped = true;
                break;
            }
            let admitted_constructor = !is_call_relation_unit(target)
                && jvm_reverse_hooks_for(language_for_target(target))
                    .and_then(|hooks| hooks.target_analyzer(analyzer))
                    .is_some_and(|delegate| admits_scala_primary_constructor(delegate, target));
            if cancellation.is_cancelled() {
                return cancelled_result();
            }
            let candidate = if is_call_relation_unit(target) || admitted_constructor {
                Some(target.clone())
            } else {
                nearest_call_relation_unit(analyzer, target.clone())
            };
            if cancellation.is_cancelled() {
                return cancelled_result();
            }
            let Some(candidate) = candidate else {
                failures += 1;
                continue;
            };
            // The shared binding gate rejects synthetic units before checking
            // language conversions. The admitted constructor retains its real
            // identity while the non-synthetic proxy runs that conversion check.
            let binding_candidate = admitted_constructor.then(|| candidate.with_synthetic(false));
            if let Some(info) = binding_source.first()
                && !is_call_relation_binding(
                    language,
                    info.site_kind,
                    info.namespace,
                    binding_candidate.as_ref().unwrap_or(&candidate),
                )
            {
                failures += 1;
                continue;
            }
            if shape.convention {
                let eligible = operator_eligibility.get_or_compute(&candidate, |trees| {
                    if cancellation.is_cancelled() || language_for_target(&candidate) != brokk_bifrost_core::analyzer::model::Language::Kotlin {
                        return false;
                    }
                    if candidate.source() == caller.source() {
                        let CallerTree::Kotlin(caller_tree) = &tree else { return false };
                        return super::selected_reverse::operator_eligible_in_source(analyzer, &candidate, &source, trees, Some(caller_tree));
                    }
                    if !eligibility_sources.contains_key(candidate.source()) {
                        let file_grant = brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(scanned_files, limits.max_files).try_allow(1);
                        let admitted = match file_grant {
                            Err(refused) => {
                                analyzer.join_reuse_verdict(refused.reuse_verdict());
                                truncated = true;
                                CallRelationBudgetRefusal::Files { consumed: scanned_files, limit: limits.max_files }.record(&mut budget_refusals);
                                diagnostics.push(diagnostic(CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files), CallRelationDiagnosticPayload::BudgetFileOmitted.at(candidate.source(), None), caller.fq_name().to_string(), "native_call_budget"));
                                None
                            }
                            Ok(()) => {
                                scanned_files += 1;
                                let target_source = analyzer.indexed_source(candidate.source());
                                target_source.and_then(|target_source| {
                                    let bytes_grant = brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(scanned_source_bytes, limits.max_source_bytes).try_allow(target_source.len());
                                    match bytes_grant {
                                        Err(refused) => {
                                            analyzer.join_reuse_verdict(refused.reuse_verdict());
                                            truncated = true;
                                            CallRelationBudgetRefusal::SourceBytes { consumed: scanned_source_bytes, attempted: scanned_source_bytes.saturating_add(target_source.len()), limit: limits.max_source_bytes }.record(&mut budget_refusals);
                                            diagnostics.push(diagnostic(CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes), CallRelationDiagnosticPayload::BudgetFileOmitted.at(candidate.source(), None), caller.fq_name().to_string(), "native_call_budget"));
                                            None
                                        }
                                        Ok(()) => {
                                            scanned_source_bytes += target_source.len();
                                            Some(target_source)
                                        }
                                    }
                                })
                            }
                        };
                        eligibility_sources.insert(candidate.source().clone(), admitted);
                    }
                    eligibility_sources.get(candidate.source()).and_then(Option::as_deref).is_some_and(|target_source| {
                        !cancellation.is_cancelled() && super::selected_reverse::operator_eligible_in_source(analyzer, &candidate, target_source, trees, None)
                    })
                });
                if cancellation.is_cancelled() {
                    return cancelled_result();
                }
                if !eligible {
                    failures += 1;
                    incomplete = true;
                    diagnostics.push(failure(
                        caller,
                        "native_call_target_unavailable",
                        Some((caller.source().clone(), Some(shape.range))),
                    ));
                    continue;
                }
            }
            if shape.convention
                && convention_call_syntax(&tree, shape.callee_range, &candidate).is_none()
            {
                failures += 1;
                incomplete = true;
                continue;
            }
            if !shape.convention
                && !accepts_invocation(
                    &tree,
                    shape.callee_range.start_byte,
                    shape.callee_range.end_byte,
                    Some(&candidate),
                )
            {
                failures += 1;
                incomplete = true;
                diagnostics.push(failure(
                    caller,
                    "native_call_grammar_rejected",
                    Some((caller.source().clone(), Some(shape.callee_range))),
                ));
                continue;
            }
            if candidate != *target {
                projected_target = true;
                incomplete = true;
                diagnostics.push(failure(
                    caller,
                    "native_call_target_projected",
                    Some((caller.source().clone(), Some(shape.callee_range))),
                ));
            }
            retained.push((candidate, *dispatch));
        }
        if stopped {
            break;
        }
        retained.sort_by(|left, right| left.0.cmp(&right.0));
        retained.dedup_by(|left, right| left.0 == right.0);
        if retained.iter().any(|(callee, _)| !callee.is_class()) {
            retained.retain(|(callee, _)| !callee.is_class());
        }
        omitted = omitted.saturating_add(failures);
        if failures > 0 {
            incomplete = true;
        }
        if retained.is_empty() {
            incomplete = true;
            continue;
        }
        let fully_projected =
            !projected_target && failures == 0 && binding_len == retained.len() && binding_len > 0;
        if shape.convention && (!fully_projected || retained.len() != 1) {
            incomplete = true;
            omitted = omitted.saturating_add(1);
            diagnostics.push(failure(
                caller,
                "native_call_target_unavailable",
                Some((caller.source().clone(), Some(shape.range))),
            ));
            continue;
        }
        if retained.len() > 1 && fully_projected {
            ambiguous_shapes = ambiguous_shapes.saturating_add(1);
        }
        if retained
            .iter()
            .any(|(_, dispatch)| *dispatch != Some(DispatchExtensibility::Closed))
        {
            dispatch_open = true;
            incomplete = true;
        }
        // Convention eligibility was admitted and memoized per target above.
        let proof = if retained.len() == 1 && complete && fully_projected {
            UsageProof::Proven
        } else {
            UsageProof::Unproven
        };
        let kind = kind_for_shape(shape, &tree);
        let arguments: Vec<CallArgument> = shape
            .arguments
            .iter()
            .zip(&shape.positions)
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
        let site_start = sites.len();
        for (callee, _) in &retained {
            if cancellation.is_cancelled() {
                return cancelled_result();
            }
            if !session.scope_step() {
                stopped = true;
                break;
            }
            let mut site = if shape.convention {
                let syntax = convention_call_syntax(&tree, shape.callee_range, callee)
                    .expect("retained convention target has syntax");
                raw_call_site(
                    caller.source().clone(),
                    caller.clone(),
                    callee.clone(),
                    syntax,
                    proof,
                )
            } else {
                CallSite {
                    file: caller.source().clone(),
                    range: shape.range,
                    callee_range: shape.callee_range,
                    caller: caller.clone(),
                    callee: callee.clone(),
                    kind,
                    proof,
                    receiver: shape.receiver,
                    arguments: arguments.clone(),
                }
            };
            let callee_is_constructor = jvm_reverse_hooks_for(language_for_target(callee))
                .is_some_and(|callee_hooks| callee_hooks.is_constructor_target(analyzer, callee));
            if cancellation.is_cancelled() {
                return cancelled_result();
            }
            if callee.is_class() || callee_is_constructor {
                site.kind = CallSyntaxKind::Constructor;
            }
            sites.push(site);
        }
        if stopped {
            sites.truncate(site_start);
            break;
        }
    }
    if !stopped && !cancellation.is_cancelled() {
        let mut shapeless_ranges: Vec<(usize, usize)> = Vec::new();
        for (key, rows) in &edges_by_range {
            if calls_by_callee.contains_key(key) || method_value_ranges.contains(key) {
                continue;
            }
            let Some(first) = rows.first() else { continue };
            let inside = inside_caller_ranges(
                &caller_ranges,
                &caller_range_prefix_max_end,
                first.site.range.start_byte,
                first.site.range.end_byte,
            );
            if !inside {
                continue;
            }
            let callable_owned = rows.iter().any(|edge| {
                edge.site.enclosing.as_ref() == Some(caller) && edge.target.is_callable()
            });
            if callable_owned {
                shapeless_ranges.push(*key);
            }
        }
        shapeless_ranges.sort();
        shapeless_ranges.dedup();
        for (start, end) in shapeless_ranges {
            incomplete = true;
            omitted = omitted.saturating_add(1);
            diagnostics.push(failure(
                caller,
                "native_call_shape_unavailable",
                Some((
                    caller.source().clone(),
                    Some(Range {
                        start_byte: start,
                        end_byte: end,
                        start_line: 0,
                        end_line: 0,
                    }),
                )),
            ));
        }
    }
    if dispatch_open {
        diagnostics.push(failure(caller, "native_call_dispatch_open", None));
    }
    if ambiguous_shapes > 0 {
        diagnostics.push(
            CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::TargetsAmbiguous,
                CallRelationDiagnosticPayload::OutgoingAmbiguous {
                    target: caller.fq_name().to_string(),
                    count: ambiguous_shapes,
                },
                caller.fq_name().to_string(),
            )
            .with_count(ambiguous_shapes),
        );
    }
    if omitted > 0 {
        diagnostics.push(
            CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::CandidatesOmitted,
                CallRelationDiagnosticPayload::OutgoingOmitted {
                    target: caller.fq_name().to_string(),
                    count: omitted,
                },
                caller.fq_name().to_string(),
            )
            .with_count(omitted),
        );
    }
    let completion = summary
        .completion
        .combine(&summary.reference_enumeration_completion);
    // Forward staging can encode a bounded-session stop as Cancelled even
    // when the request token is still live. Preserve the partial answer as
    // incomplete and revalidate it without treating that stop as user cancellation.
    let budget_stopped = staging_budget_stopped(&completion);
    if stopped || budget_stopped {
        truncated = true;
        diagnostics.push(diagnostic(
            CallRelationDiagnosticCode::BudgetExhausted,
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_call_budget".to_owned(),
                },
            },
            caller.fq_name().to_string(),
            "native_call_budget",
        ));
        incomplete = true;
    }
    let Some(validation_completion) = completion
        .without_reasons_with_poll(&[ResolutionIncompleteReason::Cancelled], &mut || {
            cancellation.is_cancelled()
        })
    else {
        return cancelled_result();
    };
    let finished = operation.finish_native(summary, &validation_completion, cancellation);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    match finished {
        Ok(StagedOutcome::Native(_)) => {}
        Ok(StagedOutcome::Cancelled(_)) => return cancelled_result(),
        Ok(StagedOutcome::Stale(_)) => return upstream(caller, "native_stale"),
        Ok(StagedOutcome::Unavailable(_)) => {
            return failed(
                caller,
                "native_call_unavailable",
                CallRelationFailure::Unavailable,
            );
        }
        Err(_) => {
            return failed(
                caller,
                "native_store_error",
                CallRelationFailure::StoreError,
            );
        }
    }
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    sites.sort_by(|left, right| {
        (left.range.start_byte, left.range.end_byte, &left.callee).cmp(&(
            right.range.start_byte,
            right.range.end_byte,
            &right.callee,
        ))
    });
    sites.dedup();
    if sites.len() > limits.max_candidates {
        let omitted_sites = sites.len().saturating_sub(limits.max_candidates);
        sites.truncate(limits.max_candidates);
        truncated = true;
        incomplete = true;
        CallRelationBudgetRefusal::Candidates {
            consumed: limits.max_candidates,
            limit: limits.max_candidates,
        }
        .record(&mut budget_refusals);
        diagnostics.push(
            CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::CandidateLimit,
                CallRelationDiagnosticPayload::RetainedCandidates {
                    target: caller.fq_name().to_string(),
                    limit: limits.max_candidates,
                },
                caller.fq_name().to_string(),
            )
            .with_count(omitted_sites),
        );
    }
    if omitted > 0 {
        incomplete = true;
    }
    diagnostics.sort();
    diagnostics.dedup();
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    let result = CallRelationResult {
        caller_inventory: if incomplete {
            CallerInventoryCoverage::Incomplete
        } else {
            CallerInventoryCoverage::Unknown
        },
        sites,
        truncated,
        cancelled: false,
        diagnostics,
        proof_authority: UsageProofAuthority::Native,
        work: CallRelationWork {
            scanned_files,
            scanned_source_bytes,
            examined_candidates: examined,
        },
        budget_refusals,
        ..CallRelationResult::default()
    }
    .with_diagnostic_limits(limits);
    if cancellation.is_cancelled() {
        return cancelled_result();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20770: convention collection must stop at its work budget"
    )]
    fn convention_shape_collection_stops_on_budget() {
        let cancel = CancellationToken::new();
        let session =
            ResolutionSession::bounded_with_total_work(Default::default(), 3, Some(&cancel));
        // One structural node followed by three convention anchors.
        let mut sources = [0, 1, 2, 3].into_iter();
        assert_eq!(
            next_shape_source(&mut sources, &session, &cancel),
            Ok(Some(0))
        );
        assert_eq!(
            next_shape_source(&mut sources, &session, &cancel),
            Ok(Some(1))
        );
        assert_eq!(
            next_shape_source(&mut sources, &session, &cancel),
            Ok(Some(2))
        );
        assert_eq!(next_shape_source(&mut sources, &session, &cancel), Err(()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2771: budget exhaustion was reported as caller cancellation"
    )]
    fn cancelled_staging_completion_is_a_budget_stop() {
        let stopped = ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]);
        assert!(staging_budget_stopped(&stopped));
        assert!(!staging_budget_stopped(&ResolutionCompletion::Complete));
    }

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationProvider;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::model::{
        DeclarationInfo, Language, ProjectFile, SignatureMetadata,
    };
    use std::collections::BTreeSet;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2771: stale selected blobs could be joined by byte range"
    )]
    fn selected_caller_blob_mismatch_is_stale() {
        use crate::analyzer::java::JavaAnalyzer;
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::test_support::ensure_analyzer_resolution;
        let source = "package sample; class Use { int run() { return 1; } }";
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>blob</artifactId><version>1</version></project>")
            .file("src/main/java/sample/Use.java", source)
            .build();
        let analyzer = JavaAnalyzer::new(fixture.project_dyn());
        ensure_analyzer_resolution(&analyzer);
        let file = fixture.file("src/main/java/sample/Use.java");
        let caller = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.terminal_name() == "run")
            .expect("caller declaration");
        let token = CancellationToken::new();
        let recipe = SelectedJvmRecipe::new(analyzer.inner()).unwrap();
        let operation = match recipe.open(&token).unwrap() {
            SelectedJvmOperationOutcome::Ready(operation) => operation,
            _ => panic!("selected JVM operation must open"),
        };
        let actual = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        assert!(
            selected_source_refusal(operation.as_ref(), "java", &caller, actual, &token).is_none(),
            "control must match selected blob"
        );
        let changed = git2::Oid::hash_object(git2::ObjectType::Blob, b"different source").unwrap();
        let result = selected_source_refusal(operation.as_ref(), "java", &caller, changed, &token)
            .expect("mismatch must refuse");
        assert!(result.sites.is_empty(), "{result:?}");
        assert_eq!(result.caller_inventory, CallerInventoryCoverage::Incomplete);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.reason_kind.as_deref() == Some("native_stale")),
            "{result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2771: Java qualified super receivers lost their invocation kind"
    )]
    fn qualified_super_uses_produced_java_call_shapes() {
        use brokk_bifrost_analysis::analyzer::structural::extract::extract_file_facts;
        use brokk_bifrost_analysis::analyzer::usages::call_shape::call_shapes_in_file;
        use brokk_bifrost_jvm::java::structural::JAVA_STRUCTURAL_SPEC;
        let source = r#"class Base { int ping() { return 1; } }
class Outer extends Base { class Nested { int a() { return Outer.super.ping(); } } }
interface Iface { default int ping() { return 2; } }
class Impl implements Iface { int b() { return Iface.super.ping(); } }
"#;
        let file = ProjectFile::new(std::env::temp_dir(), "QualifiedSuper.java");
        let facts = extract_file_facts(
            &JAVA_STRUCTURAL_SPEC,
            &tree_sitter_java::LANGUAGE.into(),
            source,
        )
        .expect("Java structural facts");
        let reports = call_shapes_in_file(&facts, &file, usize::MAX);
        let tree = parse_caller_tree(&file, Language::Java, source).expect("Java caller tree");
        for text in ["Outer.super.ping()", "Iface.super.ping()"] {
            let report = reports
                .iter()
                .find(|report| {
                    let range = report.outcome.range;
                    source.get(range.start_byte..range.end_byte) == Some(text)
                })
                .unwrap_or_else(|| panic!("missing produced call shape for {text}: {reports:?}"));
            let shape = OutgoingShape {
                convention: false,
                range: report.outcome.range,
                callee_range: report.outcome.callee_range.expect("callee range"),
                receiver: report.outcome.receiver_range,
                call_kind: report.outcome.call_kind,
                arguments: report.arguments.clone(),
                positions: report.call_wide_positions(),
            };
            assert_eq!(
                kind_for_shape(&shape, &tree),
                CallSyntaxKind::Super,
                "{text}: {report:?}"
            );
        }
    }

    /// An analyzer that must never be queried: an already-cancelled
    /// outgoing request short-circuits before resolution or source load.
    struct PanicOnQueryAnalyzer;

    impl CodeUnitIndex for PanicOnQueryAnalyzer {
        fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project {
            panic!("cancelled request must not touch the analyzer")
        }

        fn languages(&self) -> BTreeSet<Language> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn declarations(&self, _file: &ProjectFile) -> BTreeSet<CodeUnit> {
            panic!("cancelled request must not load declarations")
        }

        fn signature_metadata(&self, _code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
            panic!("cancelled request must not read signature metadata")
        }

        fn indexed_source(&self, _file: &ProjectFile) -> Option<String> {
            panic!("cancelled request must not load source")
        }

        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit>> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn search_definitions(&self, _query: &str, _exact: bool) -> BTreeSet<CodeUnit> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn enclosing_code_unit(&self, _file: &ProjectFile, _range: &Range) -> Option<CodeUnit> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn enclosing_code_unit_for_lines(
            &self,
            _file: &ProjectFile,
            _start_line: usize,
            _end_line: usize,
        ) -> Option<CodeUnit> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn get_skeleton(&self, _unit: &CodeUnit) -> Option<String> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn get_skeleton_header(&self, _unit: &CodeUnit) -> Option<String> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn get_sources(&self, _unit: &CodeUnit, _include_dependents: bool) -> BTreeSet<String> {
            panic!("cancelled request must not touch the analyzer")
        }
    }

    impl IAnalyzer for PanicOnQueryAnalyzer {
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }

        fn update_all(&self) -> Self {
            unimplemented!()
        }

        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<DeclarationInfo> {
            unimplemented!()
        }

        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            false
        }
    }

    #[test]
    fn cancelled_outgoing_request_short_circuits() {
        use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
        use brokk_bifrost_core::analyzer::model::CodeUnitType;
        let fq = FqName::new()
            .with_pushed(segment_interner().intern("sample", SegmentKind::Package))
            .with_pushed(segment_interner().intern("Caller", SegmentKind::Type))
            .with_pushed(segment_interner().intern("run", SegmentKind::Member));
        let caller = CodeUnit::with_signature_and_fq(
            ProjectFile::new(std::env::temp_dir(), "Caller.java"),
            CodeUnitType::Function,
            "sample",
            "Caller.run",
            Some("()".to_string()),
            false,
            fq,
        );
        let analyzer = PanicOnQueryAnalyzer;
        let token = CancellationToken::new();
        token.cancel();
        let result = super::super::native_call_relations::JvmNativeCallRelations.outgoing(
            &analyzer,
            &caller,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 100,
                max_source_bytes: usize::MAX,
                max_candidates: 100,
            },
            Some(&token),
        );
        assert!(result.cancelled);
        assert_eq!(result.caller_inventory, CallerInventoryCoverage::Incomplete);
        assert!(result.sites.is_empty());
        assert!(result.diagnostics.is_empty());
    }

    fn receiver_range(source: &str, needle: &str) -> Range {
        let start_byte = source.find(needle).expect("receiver present");
        Range {
            start_byte,
            end_byte: start_byte + needle.len(),
            start_line: 0,
            end_line: 0,
        }
    }

    #[test]
    fn receiver_is_super_reads_ast_kinds() {
        use brokk_bifrost_core::analyzer::model::Language;
        fn tree(source: &str, file_name: &str, language: Language) -> CallerTree {
            let file = ProjectFile::new(std::env::temp_dir(), file_name);
            parse_caller_tree(&file, language, source).expect("caller tree parses")
        }
        let java = "class C extends B { void f() { super.m(); base.m(); } }";
        let java_tree = tree(java, "C.java", Language::Java);
        assert!(receiver_is_super(&java_tree, receiver_range(java, "super")));
        assert!(!receiver_is_super(&java_tree, receiver_range(java, "base")));

        let qualified = "class C { void f() { Outer.super.m(); } }";
        let qualified_tree = tree(qualified, "C.java", Language::Java);
        assert!(receiver_is_super(
            &qualified_tree,
            receiver_range(qualified, "Outer.super")
        ));

        let kotlin = "class C : B() { fun f() { super.m(); base.m() } }";
        let kotlin_tree = tree(kotlin, "C.kt", Language::Kotlin);
        assert!(receiver_is_super(
            &kotlin_tree,
            receiver_range(kotlin, "super")
        ));
        assert!(!receiver_is_super(
            &kotlin_tree,
            receiver_range(kotlin, "base")
        ));

        let scala = "class C extends B { def f(base: B): Int = super.m() }";
        let scala_tree = tree(scala, "C.scala", Language::Scala);
        assert!(receiver_is_super(
            &scala_tree,
            receiver_range(scala, "super")
        ));
        assert!(!receiver_is_super(
            &scala_tree,
            receiver_range(scala, "base")
        ));
    }
}
