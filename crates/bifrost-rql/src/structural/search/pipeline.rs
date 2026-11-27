use super::*;

use crate::structural::execution::plan::StepOutputCap;

use crate::analyzer::semantic::{
    RuntimeKeyedReadEndpoint, RuntimeKeyedReadFilter, RuntimeKeyedReadKeyKind,
    RuntimeKeyedReadResult, SemanticOutcome,
};
use crate::query::ResolvedCallReceiverType;
use crate::query::{
    AbsentMemberProofFilter, QueryRowLiteral, QueryRowPredicate, QueryRowPredicateOp,
    QueryRowPredicateOperand,
};

pub(super) fn capture_anchor_matches(
    fact_match: &FactMatch,
    facts: &FileFacts,
    capture: &str,
) -> Vec<FactMatch> {
    let mut seen = HashSet::default();
    fact_match
        .captures
        .iter()
        .filter(|binding| binding.name == capture)
        .filter_map(|binding| {
            let range = Range {
                start_byte: binding.span.start_byte,
                end_byte: binding.span.end_byte,
                start_line: binding.start_line,
                end_line: binding.end_line,
            };
            if !seen.insert((range.start_byte, range.end_byte)) {
                return None;
            }
            let mut anchored = fact_match.clone();
            if anchored.effective_range(facts) != range {
                anchored.selected_pattern_source = Default::default();
            }
            anchored.reported_range = Some(range);
            Some(anchored)
        })
        .collect()
}

/// One pipeline step's diagnostic sites, discarded when that step returns.
/// Seed once from earlier diagnostics so repeated inputs preserve exact-site
/// deduplication without scanning a growing vector for every source site.
struct PythonFactDiagnostics {
    sites: HashSet<(
        CodeQueryDiagnosticCode,
        &'static str,
        String,
        CodeQuerySourceSpan,
        Option<String>,
    )>,
    source_cache: PipelineRenderCache,
}

impl PythonFactDiagnostics {
    fn new(diagnostics: &[CodeQueryDiagnostic]) -> Self {
        Self {
            sites: diagnostics
                .iter()
                .filter_map(|diagnostic| {
                    if !matches!(
                        diagnostic.code,
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial
                            | CodeQueryDiagnosticCode::PythonHierarchyDerivationIncomplete
                    ) {
                        return None;
                    }
                    diagnostic.source.as_ref().map(|source| {
                        (
                            diagnostic.code,
                            diagnostic.language,
                            diagnostic.message.clone(),
                            source.clone(),
                            diagnostic.withheld_rows_path.clone(),
                        )
                    })
                })
                .collect(),
            source_cache: PipelineRenderCache::default(),
        }
    }

    fn record_rule_fact(
        &mut self,
        analyzer: &dyn IAnalyzer,
        expansion: &PipelineExpansion,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let PipelineValue::PythonRuleFact(value) = &expansion.value else {
            return;
        };
        if value.row.completeness == "complete" {
            return;
        }
        let source = CodeQuerySourceSpan {
            path: value.row.path.clone(),
            range: value.row.range,
            start_byte: value.anchor.start_byte,
            end_byte: value.anchor.end_byte,
        };
        let message = format!(
            "{}: {}",
            value.row.relation,
            value
                .row
                .reason
                .as_deref()
                .unwrap_or("Python rule fact is incomplete")
        );
        self.record_site(
            analyzer,
            (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                value.incompleteness,
            ),
            value.row.language,
            message,
            (
                source,
                value
                    .file_local_completeness
                    .then(|| super::attributed_rows_path(&value.file))
                    .flatten(),
            ),
            diagnostics,
        );
    }

    fn record_hierarchy_fact(
        &mut self,
        analyzer: &dyn IAnalyzer,
        value: &python_class_hierarchy::PythonHierarchyFactValue,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        if value.coverage != "open" {
            return;
        }
        // Locate the affected root, not an inferred unavailable dependency.
        // Base/member expansions of the same root and reason share this site.
        let range = value.root.range;
        let source = CodeQuerySourceSpan {
            path: rel_path_string(value.file()),
            range: render::render_source_range(
                analyzer,
                value.file(),
                &range,
                &mut self.source_cache,
            ),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        };
        self.record_site(
            analyzer,
            (
                CodeQueryDiagnosticCode::PythonHierarchyDerivationIncomplete,
                value.incompleteness,
            ),
            "python",
            format!(
                "Python class hierarchy is open: {}",
                value.reason.unwrap_or("unspecified reason")
            ),
            (source, None),
            diagnostics,
        );
    }

    fn record_site(
        &mut self,
        analyzer: &dyn IAnalyzer,
        (code, incompleteness): (CodeQueryDiagnosticCode, Incompleteness),
        language: &'static str,
        message: String,
        (source, withheld_rows_path): (CodeQuerySourceSpan, Option<String>),
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let site = (
            code,
            language,
            message.clone(),
            source.clone(),
            withheld_rows_path.clone(),
        );
        let diagnostic = super::QueryExecutionState::diagnostic(
            analyzer,
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::single_portable_path(&source.path),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness,
                related: Vec::new(),
                source: Some(source),
                code,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language,
                message,
                exhausted_roots: Vec::new(),
                withheld_rows_path,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }),
            incompleteness.execution_cause(),
        );
        if self.sites.insert(site) {
            diagnostics.push(diagnostic);
        }
    }
}

use brokk_bifrost_core::analyzer::query_token::QueryToken;

fn result_contract_artifact_file(value: &PipelineValue) -> Option<&ProjectFile> {
    match value {
        PipelineValue::CallShape(shape) => Some(&shape.report.outcome.file),
        PipelineValue::CallResultContract(contract) => Some(contract.file()),
        PipelineValue::CallResultObligation(obligation) => Some(obligation.file()),
        PipelineValue::ResultContractUse(result_use) => Some(result_use.file()),
        PipelineValue::ResultContractFailureUse(result_use) => Some(result_use.file()),
        _ => None,
    }
}

fn procedure_reference_expansions(
    semantic: &mut SemanticQueryContext<'_>,
    inventory: &mut HashMap<ProjectFile, Vec<semantic::SemanticProcedureReferenceValue>>,
    file: &ProjectFile,
    range: Range,
    name: Option<&str>,
) -> Vec<PipelineExpansion> {
    let references = inventory
        .entry(file.clone())
        .or_insert_with(|| semantic.procedure_references(file));
    let mut selected = references
        .iter()
        .filter(|reference| {
            let span = &reference.byte_span;
            let name_matches = name.is_none_or(|name| {
                reference
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            });
            // Inventory must preserve the same ownership exclusions as lowered
            // procedure lookup, without materializing executable artifacts.
            let excluded = reference.source_range_holes.iter().any(|hole| {
                hole.start_byte() as usize <= range.start_byte
                    && range.end_byte <= hole.end_byte() as usize
            });
            name_matches
                && !excluded
                && ((span.start <= range.start_byte && span.end >= range.end_byte)
                    || (range.start_byte <= span.start && range.end_byte >= span.end))
        })
        .collect::<Vec<_>>();
    let rank = |reference: &semantic::SemanticProcedureReferenceValue| {
        let span = &reference.byte_span;
        let alignment = if span.start == range.start_byte && span.end == range.end_byte {
            0
        } else if span.start == range.start_byte || span.end == range.end_byte {
            1
        } else if span.start <= range.start_byte && span.end >= range.end_byte {
            2
        } else {
            3
        };
        (alignment, span.len())
    };
    let best = selected.iter().map(|reference| rank(reference)).min();
    selected.retain(|reference| Some(rank(reference)) == best);
    if selected.is_empty() && !references.is_empty() {
        semantic.report_no_enclosing_procedure(file, false);
    }
    selected
        .into_iter()
        .cloned()
        .map(|reference| SemanticPipelineValue::ProcedureReference(Box::new(reference)))
        .map(PipelineValue::Semantic)
        .map(pipeline_expansion)
        .collect()
}

fn semantic_artifact_window_file<'a>(
    value: &'a PipelineValue,
    step: &QueryStep,
) -> Option<&'a ProjectFile> {
    if matches!(
        step,
        QueryStep::DecoratorBindings(_)
            | QueryStep::LambdaForwarding
            | QueryStep::PythonAssertionContext
            | QueryStep::TupleReturnAssignment
            | QueryStep::PythonImplicitStringConcatenation
            | QueryStep::PythonSpecialMethodRaise
    ) {
        return match value {
            PipelineValue::StructuralMatch(seed) => Some(&seed.file),
            _ => None,
        };
    }
    if matches!(step, QueryStep::ResultSubjectUses) {
        return match value {
            PipelineValue::Semantic(SemanticPipelineValue::CallResult(result)) => {
                Some(result.file())
            }
            _ => None,
        };
    }
    match value {
        PipelineValue::Semantic(SemanticPipelineValue::ProcedureReference(reference)) => {
            return Some(&reference.file);
        }
        PipelineValue::Semantic(SemanticPipelineValue::ProgramPointReference(reference)) => {
            return Some(&reference.procedure.file);
        }
        PipelineValue::Semantic(SemanticPipelineValue::ControlEdgeReference(reference)) => {
            return Some(&reference.procedure.file);
        }
        _ => {}
    }
    match value {
        PipelineValue::Declaration(_) | PipelineValue::StructuralMatch(_) => {
            terminal_source_file(value)
        }
        _ => result_contract_artifact_file(value),
    }
}

/// Join a semantic runtime endpoint back to the exact structural seed that
/// requested it. Runtime model evidence is never accepted on equal byte
/// ranges alone: the endpoint must carry the same source-content identity and
/// its normalized node identity must be the exact candidate seed. The
/// executable expression can extend beyond that seed for indexed reads.
fn keyed_endpoint_matches_seed(seed: &SeedMatch, endpoint: &RuntimeKeyedReadEndpoint) -> bool {
    if endpoint.structural_identity.content() != seed.facts.source_identity()
        || endpoint.file != seed.file
        || !same_range(
            &endpoint.candidate_anchor,
            &seed.facts.node(seed.fact_match.node).range,
        )
    {
        return false;
    }

    endpoint.structural_identity.node_id() == seed.fact_match.node
}

fn project_result_subject_assignment(
    result: &SemanticCallResultValue,
    evidence: &crate::analyzer::JavaLocalAssignmentEvidence,
) -> Option<CodeQueryResultSubjectAssignment> {
    if !evidence.preserves_reference_identity() {
        return None;
    }
    Some(CodeQueryResultSubjectAssignment {
        source_digest: evidence.source_digest.to_string(),
        assignment: result.public_range_for_source_range(evidence.assignment),
        target_binding: result.public_range_for_source_range(evidence.target_binding),
        source_type_id: evidence.source_reference_type_id()?,
        target_type_id: evidence.target_reference_type_id()?,
        conversion: evidence.conversion.kind.label(),
    })
}

fn resolved_call_identity_matches(value: &CallBindingValue, identity: &CallIdentity) -> bool {
    let Some(expected) = identity.effective_identity() else {
        return false;
    };
    match identity {
        CallIdentity::Stable(_) => stable_model_identity_matches(
            value.site.model_id.as_deref(),
            &value.site.model_aliases,
            expected,
        ),
        CallIdentity::Qualified { resolved, .. } => match resolved
            .as_ref()
            .expect("effective qualified identity is resolved")
            .kind
        {
            ResolvedCallIdentityKind::WorkspaceDeclaration => value
                .site
                .target
                .as_ref()
                .is_some_and(|target| target.unit.declaration_id().as_str() == expected),
            // A possible family identity lives in its own digest domain, so
            // only a site bound through the same possible family carries it.
            ResolvedCallIdentityKind::ActiveSemanticModel
            | ResolvedCallIdentityKind::PossibleSemanticModel => {
                value.site.model_callable_id.as_deref() == Some(expected)
            }
        },
    }
}

/// Every call a possible family identity selects is a possible match: the
/// model may omit the overload the code calls (#10761).
fn possible_family_match_diagnostic(
    value: &CallBindingValue,
    filter: &ResolvedCallFilter,
) -> CodeQueryDiagnostic {
    let report = &value.site.report;
    let path = rel_path_string(&report.file);
    let CallIdentity::Qualified { value: locator, .. } = &filter.resolves_to else {
        unreachable!("a possible family identity is a resolved qualified locator")
    };
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(&report.file).config_label(),
        message: format!(
            "resolved_call {locator:?} selected a call in {path} through a possible overload family: no active model certifies the family complete"
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: Some(path),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

fn stable_model_identity_matches(
    model_id: Option<&str>,
    model_aliases: &[String],
    expected: &str,
) -> bool {
    model_id == Some(expected) || model_aliases.iter().any(|alias| alias == expected)
}

fn resolved_call_receiver_matches(
    value: &CallBindingValue,
    receiver: &ResolvedCallReceiverType,
) -> bool {
    let Some(actual) = value.site.receiver_type_id.as_deref() else {
        return false;
    };
    match receiver {
        ResolvedCallReceiverType::Exact(identity) => identity.effective_identity() == Some(actual),
        ResolvedCallReceiverType::AssignableTo {
            resolved_identities,
            ..
        } => resolved_identities
            .binary_search_by(|identity| identity.as_str().cmp(actual))
            .is_ok(),
    }
}

fn resolved_call_receiver_is_resolved(receiver: &ResolvedCallReceiverType) -> bool {
    match receiver {
        ResolvedCallReceiverType::Exact(identity) => identity.effective_identity().is_some(),
        ResolvedCallReceiverType::AssignableTo {
            root,
            resolved_identities,
        } => root.effective_identity().is_some() && !resolved_identities.is_empty(),
    }
}

/// Whether the call binds exactly, with exhaustive coverage, to a unique
/// target whose identity differs from the one the filter selects: a proven
/// non-match rather than an unresolved candidate.
fn resolved_call_proven_different(value: &CallBindingValue, filter: &ResolvedCallFilter) -> bool {
    filter.resolves_to.effective_identity().is_some()
        && !resolved_call_identity_matches(value, &filter.resolves_to)
        && value.site.selector.exact
        && value.site.semantic_target_id.is_some()
        && value.site.report.coverage
            == crate::analyzer::usages::call_binding::CallBindingCoverage::Exhaustive
}

fn resolved_call_filter_matches(value: &CallBindingValue, filter: &ResolvedCallFilter) -> bool {
    let row = value.row();
    let workspace_declaration = filter.resolves_to.is_resolved_workspace_declaration();
    let exact_empty_call = row.terminal
        && row.mapping == crate::analyzer::usages::call_binding::CallBindingMapping::Exact
        && value.site.report.coverage
            == crate::analyzer::usages::call_binding::CallBindingCoverage::Exhaustive
        && value.site.report.actual_count == 0
        && value.site.report.bound_count == 0;
    if !resolved_call_identity_matches(value, &filter.resolves_to)
        || (!workspace_declaration && value.site.semantic_target_id.is_none())
        || value.site.formal_layout_id.is_none()
        || filter
            .receiver_type
            .as_ref()
            .is_some_and(|receiver| !resolved_call_receiver_matches(value, receiver))
    {
        return false;
    }
    match filter.proof {
        ResolvedCallProof::Exact => workspace_declaration || value.site.selector.exact,
        ResolvedCallProof::Declared => value.site.model_id.is_some()
            && value.site.signature_id.is_some()
            && value.site.pack_id.is_some()
            && value
                .site
                .semantic_model_provenance
                .as_ref()
                .is_some_and(|provenance| !provenance.ambiguous)
            && matches!(
                row.mapping,
                crate::analyzer::usages::call_binding::CallBindingMapping::Exact
            )
            && matches!(
                value.site.report.coverage,
                crate::analyzer::usages::call_binding::CallBindingCoverage::Exhaustive
            )
            && (exact_empty_call
                || (!row.terminal
                    && (row.argument_id.is_some()
                        || row.binding_kind
                            == Some(
                                crate::analyzer::usages::call_binding::CallBindingKind::Receiver,
                            )))),
    }
}

/// Whether this row binds one written actual exactly at a site whose bindings
/// are exhaustive, which is what `call-argument` selects among.
fn call_argument_row_bound(value: &CallBindingValue) -> bool {
    let row = value.row();
    matches!(
        row.mapping,
        crate::analyzer::usages::call_binding::CallBindingMapping::Exact
    ) && matches!(
        value.site.report.coverage,
        crate::analyzer::usages::call_binding::CallBindingCoverage::Exhaustive
    ) && !row.terminal
        && row.argument_id.is_some()
        && row.formal_index.is_some()
        && row.binding_kind
            != Some(crate::analyzer::usages::call_binding::CallBindingKind::Receiver)
}

fn call_argument_filter_matches(value: &CallBindingValue, selector: &CallArgumentSelector) -> bool {
    let row = value.row();
    call_argument_row_bound(value)
        && match selector {
            CallArgumentSelector::FormalName(name) => row.formal_name.as_ref() == Some(name),
            CallArgumentSelector::FormalIndex(index) => row.formal_index == Some(*index),
            CallArgumentSelector::FormalAnnotationType(_) => {
                unreachable!("a formal annotation type is matched against the callee declaration")
            }
        }
}

/// The diagnostic for a bound actual whose formal's annotations could not be
/// read or resolved, so `:formal-annotation-type` can neither select nor
/// reject it. Dropping the row silently would read as "no actual reaches an
/// annotated formal".
fn formal_annotation_undecided_diagnostic(
    value: &CallBindingValue,
    annotation_type: &str,
    reason: &str,
) -> CodeQueryDiagnostic {
    let report = &value.site.report;
    let path = rel_path_string(&report.file);
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(&report.file).config_label(),
        message: format!(
            "call_argument :formal-annotation-type {annotation_type:?} is undecided at a call in {path}: formal {} of {}: {reason}",
            value
                .row()
                .formal_index
                .expect("an exactly bound actual has a formal index"),
            value.site.target.as_ref().map_or_else(
                || "the resolved callee".to_string(),
                |target| target.unit.fq_name()
            ),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: Some(path),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

/// The diagnostic for a bound actual whose formal has no recorded name, so a
/// `:formal-name` selector can neither select nor reject it (#7473). A class
/// jar without a sources jar or `MethodParameters` records no parameter names,
/// and silently dropping the row would read as "this call is not the source".
fn formal_name_unrecorded_diagnostic(value: &CallBindingValue, name: &str) -> CodeQueryDiagnostic {
    let report = &value.site.report;
    let path = rel_path_string(&report.file);
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(&report.file).config_label(),
        message: format!(
            "call_argument :formal-name {name:?} is undecided at a call in {path}: formal {} of {} has no recorded parameter name (its declaring artifact publishes none); select it by :formal-index",
            value
                .row()
                .formal_index
                .expect("an exactly bound actual has a formal index"),
            value
                .site
                .model_callable_id
                .as_deref()
                .or(value.site.semantic_target_id.as_deref())
                .unwrap_or("the resolved callee"),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: Some(path),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

fn row_literal_matches(actual: CodeQueryRowScalarRef<'_>, literal: &QueryRowLiteral) -> bool {
    if !actual
        .scalar_type()
        .accepts_literal_type(literal.scalar_type())
    {
        return false;
    }
    match (actual, literal) {
        (CodeQueryRowScalarRef::StableId(actual), QueryRowLiteral::String(expected))
        | (CodeQueryRowScalarRef::String(actual), QueryRowLiteral::String(expected))
        | (CodeQueryRowScalarRef::DeclarationIdentity(actual), QueryRowLiteral::String(expected))
        | (
            CodeQueryRowScalarRef::ConstrainedEnum(actual),
            QueryRowLiteral::ConstrainedEnum(expected),
        ) => actual == expected,
        (CodeQueryRowScalarRef::StringList(actual), QueryRowLiteral::StringList(expected)) => {
            actual == expected
        }
        (CodeQueryRowScalarRef::IntegerList(actual), QueryRowLiteral::IntegerList(expected)) => {
            actual == expected
        }
        (CodeQueryRowScalarRef::Integer(actual), QueryRowLiteral::Integer(expected)) => {
            actual == *expected
        }
        (CodeQueryRowScalarRef::Boolean(actual), QueryRowLiteral::Boolean(expected)) => {
            actual == *expected
        }
        _ => false,
    }
}

fn row_regex_matches(actual: CodeQueryRowScalarRef<'_>, pattern: &str) -> bool {
    let value = match actual {
        CodeQueryRowScalarRef::StableId(value)
        | CodeQueryRowScalarRef::String(value)
        | CodeQueryRowScalarRef::DeclarationIdentity(value) => value,
        CodeQueryRowScalarRef::StringList(_)
        | CodeQueryRowScalarRef::IntegerList(_)
        | CodeQueryRowScalarRef::Integer(_)
        | CodeQueryRowScalarRef::Boolean(_)
        | CodeQueryRowScalarRef::ConstrainedEnum(_) => {
            unreachable!("regex row predicates are validated over string fields")
        }
    };
    regex::Regex::new(pattern)
        .expect("regex row predicate is validated before execution")
        .is_match(value)
}

fn row_field_source<'a>(row: &'a PipelineRow, visible: &'a str) -> &'a str {
    row.row_projection
        .iter()
        .find(|column| column.name == visible)
        .map_or(visible, |column| column.source.as_str())
}

pub(super) fn is_occurrence_target_field(field: &str) -> bool {
    matches!(field, "target_id" | "target_kind" | "target_count")
}

fn predicate_reads_occurrence_target(row: &PipelineRow, predicate: &QueryRowPredicate) -> bool {
    is_occurrence_target_field(row_field_source(row, &predicate.field))
        || matches!(
            &predicate.operand,
            QueryRowPredicateOperand::Field(field)
                if is_occurrence_target_field(row_field_source(row, field))
        )
}

/// Resolve occurrence rows selected by one target-consuming pipeline step.
/// Rows are grouped by file in first-seen order, and each file's surviving
/// references go through one shared definition batch.
fn resolve_pipeline_occurrence_targets(
    analyzer: &dyn IAnalyzer,
    occurrence_cache: &mut OccurrenceTraversalCache,
    rows: &mut [PipelineRow],
    selected: &[usize],
    cancellation: Option<&CancellationToken>,
) -> bool {
    let mut groups: Vec<(ProjectFile, Vec<usize>)> = Vec::new();
    let mut group_indexes: HashMap<ProjectFile, usize> = HashMap::default();
    for &index in selected {
        let PipelineValue::Occurrence(value) = &rows[index].value else {
            continue;
        };
        let file = value.file().clone();
        let group = match group_indexes.get(&file) {
            Some(&group) => group,
            None => {
                let group = groups.len();
                group_indexes.insert(file.clone(), group);
                groups.push((file, Vec::new()));
                group
            }
        };
        groups[group].1.push(index);
    }

    for (file, indexes) in groups {
        let mut occurrence_rows = indexes
            .iter()
            .map(|&index| {
                let PipelineValue::Occurrence(value) = &rows[index].value else {
                    unreachable!("the occurrence row group contains only occurrences")
                };
                value.row.as_ref().clone()
            })
            .collect::<Vec<_>>();
        if !occurrence_cache.resolve_targets_for_rows(
            analyzer,
            &file,
            &mut occurrence_rows,
            cancellation,
        ) {
            return false;
        }
        for (index, occurrence) in indexes.into_iter().zip(occurrence_rows) {
            let PipelineValue::Occurrence(value) = &mut rows[index].value else {
                unreachable!("the occurrence row group contains only occurrences")
            };
            value.row = Arc::new(occurrence);
        }
    }
    true
}

#[derive(Debug)]
pub(super) struct RowPredicateReason {
    ordinal: usize,
    field: String,
    sentinel: String,
    detail: String,
}

#[derive(Debug)]
pub(super) enum RowPredicateMatch {
    Match,
    NoMatch,
    Undecided(Vec<RowPredicateReason>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BindingPredicateDecision {
    DefinitelyTrue,
    DefinitelyFalse,
    Unknown,
}

impl BindingPredicateDecision {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::DefinitelyFalse, _) | (_, Self::DefinitelyFalse) => Self::DefinitelyFalse,
            (Self::DefinitelyTrue, Self::DefinitelyTrue) => Self::DefinitelyTrue,
            _ => Self::Unknown,
        }
    }
}

pub(super) fn binding_seed_invariant_decision(
    binding: &BindingValue,
    filter: &crate::query::BindingFilter,
) -> BindingPredicateDecision {
    use BindingPredicateDecision::*;
    let row = binding.canonical_row();
    // Matching the representative's hoisting does not prove that an omitted
    // representative of the same key has the same hoisting.
    if !filter.matches_identity(row.kind, &row.name) {
        DefinitelyFalse
    } else if filter.hoisting.is_empty() {
        DefinitelyTrue
    } else {
        Unknown
    }
}

pub(super) fn binding_filter_invariant_decision(
    analyzer: &dyn IAnalyzer,
    binding: &BindingValue,
    predicates: &[QueryRowPredicate],
) -> BindingPredicateDecision {
    use BindingPredicateDecision::*;
    let row = PipelineRow {
        value: PipelineValue::Binding(BindingValue {
            index: binding.canonical_index(),
            shadowed: false,
            reached_from: None,
            ..binding.clone()
        }),
        call_path_evidence: None,
        traces: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
        tracked_bytes: 0,
    };
    // Filter IR is a conjunction of scalar predicates. A false conjunct is
    // decisive even if other conjuncts refer to physical row properties.
    let mut decision = DefinitelyTrue;
    for predicate in predicates {
        let answer = if matches!(predicate.field.as_str(), "name" | "kind")
            && !matches!(predicate.operand, QueryRowPredicateOperand::Field(_))
        {
            match row_predicates_match(analyzer, &row, std::slice::from_ref(predicate)) {
                Ok(RowPredicateMatch::Match) => DefinitelyTrue,
                Ok(RowPredicateMatch::NoMatch) => DefinitelyFalse,
                Ok(RowPredicateMatch::Undecided(_)) | Err(_) => Unknown,
            }
        } else {
            Unknown
        };
        decision = decision.and(answer);
        if decision == DefinitelyFalse {
            break;
        }
    }
    decision
}

pub(super) fn row_predicates_match(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    predicates: &[QueryRowPredicate],
) -> Result<RowPredicateMatch, String> {
    let public = scalar_projection::PipelineScalarRow::new(analyzer, row);
    let mut reasons = Vec::new();
    for (ordinal, predicate) in predicates.iter().enumerate() {
        let left = public
            .field(row_field_source(row, &predicate.field))
            .map_err(|error| error.to_string())?;
        // Resolve both operands through the projection before consulting metadata.
        let mut uncertain = Vec::new();
        let mut inspect = |visible: &str, actual: Option<CodeQueryRowScalarRef<'_>>| {
            let canonical = row_field_source(row, visible);
            if let Some(CodeQueryRowScalarRef::ConstrainedEnum(label)) = actual {
                let domain = public
                    .fields()
                    .iter()
                    .find(|field| field.name == canonical)
                    .and_then(|field| field.value_domain)
                    .expect("enum fields declare a domain");
                if domain.is_undecided(label) {
                    uncertain.push((
                        canonical.to_string(),
                        visible.to_string(),
                        label.to_string(),
                        domain,
                    ));
                }
            }
        };
        inspect(&predicate.field, left);
        let explicit = match &predicate.operand {
            QueryRowPredicateOperand::None => true,
            QueryRowPredicateOperand::Literal(value) => {
                left.is_some_and(|actual| row_literal_matches(actual, value))
            }
            QueryRowPredicateOperand::Set(values) => left.is_some_and(|actual| {
                values
                    .iter()
                    .any(|value| row_literal_matches(actual, value))
            }),
            QueryRowPredicateOperand::Field(field) => {
                let right_source = row_field_source(row, field);
                let right = public
                    .field(right_source)
                    .map_err(|error| error.to_string())?;
                inspect(field, right);
                if left.is_none() || right.is_none() {
                    // A certified absence cannot satisfy a field comparison.
                    uncertain.clear();
                    true
                } else {
                    // Equal undecided labels in two different fields do not show that
                    // the underlying properties are equal; only a field compared with
                    // itself is decided.
                    row_field_source(row, &predicate.field) == right_source
                }
            }
        };
        if !uncertain.is_empty() && !explicit {
            for (field, visible, label, domain) in uncertain {
                reasons.push(RowPredicateReason {
                    ordinal,
                    field,
                    sentinel: label,
                    detail: format!(
                        "alias={visible:?}, domain={domain:?}, predicate={predicate:?}"
                    ),
                });
            }
            continue;
        }
        let holds = match (predicate.op, &predicate.operand) {
            (QueryRowPredicateOp::IsNull, QueryRowPredicateOperand::None) => left.is_none(),
            (QueryRowPredicateOp::IsNotNull, QueryRowPredicateOperand::None) => left.is_some(),
            (QueryRowPredicateOp::In, QueryRowPredicateOperand::Set(values)) => {
                left.is_some_and(|actual| {
                    values
                        .iter()
                        .any(|value| row_literal_matches(actual, value))
                })
            }
            (op, QueryRowPredicateOperand::Literal(value)) => left.is_some_and(|actual| match op {
                QueryRowPredicateOp::Eq => row_literal_matches(actual, value),
                QueryRowPredicateOp::Ne => !row_literal_matches(actual, value),
                QueryRowPredicateOp::Regex => {
                    let QueryRowLiteral::String(pattern) = value else {
                        unreachable!("regex row predicate literal is validated as a string")
                    };
                    row_regex_matches(actual, pattern)
                }
                QueryRowPredicateOp::Lt
                | QueryRowPredicateOp::Le
                | QueryRowPredicateOp::Gt
                | QueryRowPredicateOp::Ge => {
                    let CodeQueryRowScalarRef::Integer(actual) = actual else {
                        unreachable!("ordered row predicates are validated over integers")
                    };
                    let QueryRowLiteral::Integer(expected) = value else {
                        unreachable!("ordered row predicate literal is validated as an integer")
                    };
                    match op {
                        QueryRowPredicateOp::Lt => actual < *expected,
                        QueryRowPredicateOp::Le => actual <= *expected,
                        QueryRowPredicateOp::Gt => actual > *expected,
                        QueryRowPredicateOp::Ge => actual >= *expected,
                        _ => unreachable!("ordered operator matched above"),
                    }
                }
                _ => unreachable!("predicate operand shape is validated before execution"),
            }),
            (op, QueryRowPredicateOperand::Field(field)) => {
                let right = public
                    .field(row_field_source(row, field))
                    .map_err(|error| error.to_string())?;
                match (left, right) {
                    (Some(left), Some(right)) => match op {
                        QueryRowPredicateOp::Eq => left == right,
                        QueryRowPredicateOp::Ne => left != right,
                        QueryRowPredicateOp::Lt
                        | QueryRowPredicateOp::Le
                        | QueryRowPredicateOp::Gt
                        | QueryRowPredicateOp::Ge => {
                            let (
                                CodeQueryRowScalarRef::Integer(left),
                                CodeQueryRowScalarRef::Integer(right),
                            ) = (left, right)
                            else {
                                unreachable!(
                                    "ordered row field comparison is validated over integers"
                                )
                            };
                            match op {
                                QueryRowPredicateOp::Lt => left < right,
                                QueryRowPredicateOp::Le => left <= right,
                                QueryRowPredicateOp::Gt => left > right,
                                QueryRowPredicateOp::Ge => left >= right,
                                _ => unreachable!("ordered operator matched above"),
                            }
                        }
                        _ => unreachable!("predicate operand shape is validated before execution"),
                    },
                    _ => false,
                }
            }
            _ => unreachable!("predicate operator and operand are validated before execution"),
        };
        if !holds {
            return Ok(RowPredicateMatch::NoMatch);
        }
    }
    Ok(if reasons.is_empty() {
        RowPredicateMatch::Match
    } else {
        RowPredicateMatch::Undecided(reasons)
    })
}

fn release_input_row(row: PipelineRow, input_reservation: &mut MemoryReservation) {
    let bytes = row.tracked_bytes;
    drop(row);
    input_reservation.release(bytes);
}

fn retain_row_local_step(
    mut row: PipelineRow,
    step: &QueryStep,
    op_bytes: usize,
    input_reservation: &mut MemoryReservation,
    output_reservation: &mut MemoryReservation,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> Result<PipelineRow, MemoryBudgetExceeded> {
    if !row.traces.is_empty() {
        let value = pipeline_trace_value(&row.value)
            .expect("every typed row domain has a detailed provenance value");
        let step = retain_trace_step(memory_budget, seed_cache, step, op_bytes, value, None)?;
        for trace in &mut row.traces {
            trace.push_step(memory_budget, seed_cache, step.clone())?;
        }
    }
    let old_bytes = row.tracked_bytes;
    let bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
        &row.value,
        &row.traces,
        &row.row_projection,
        row.call_path_evidence.as_ref(),
    );
    reserve_query_bytes(
        seed_cache,
        output_reservation,
        bytes.saturating_sub(old_bytes),
    )?;
    input_reservation.transfer_to(old_bytes.min(bytes), output_reservation);
    input_reservation.release(old_bytes.saturating_sub(bytes));
    row.tracked_bytes = bytes;
    Ok(row)
}

/// One terminal step request and whether it narrowed any admitted procedure.
pub(super) type ReachesStepDemand<'a> = (
    &'a Result<Arc<super::ControlReachesDemand>, MemoryBudgetExceeded>,
    &'a std::cell::Cell<bool>,
);

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_plan_step(
    step: &QueryStep,
    token: QueryToken<'_>,
    derived_layer_request: Option<DerivedLayerRequest>,
    diagnostic_relation_predicates: &[QueryRowPredicate],
    final_in_authored_suffix: bool,
    rows: Vec<PipelineRow>,
    input_truncated: bool,
    mut input_reservation: MemoryReservation,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    step_output_cap: StepOutputCap,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    reaches_demand: Option<ReachesStepDemand<'_>>,
) -> PlanExecution {
    // Each authored expansion has its own incoming-miss allowance. Outgoing
    // work and earlier expansions remain charged to the query-wide scan limit.
    state.budget.callers_scanned_files = 0;
    state.budget.callers_scanned_source_bytes = 0;
    let input_incomplete =
        code_query_completion(input_truncated, diagnostics) != CodeQueryCompletion::Complete;
    let mut truncated = false;
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        return PlanExecution::cancelled();
    }
    if matches!(step, QueryStep::CallSitesTo(_))
        && let Some(file) = state.call_cache.incoming_file.clone()
    {
        let mut seen = HashSet::default();
        let targets: Vec<_> = rows
            .iter()
            .filter_map(|row| match &row.value {
                PipelineValue::Declaration(value) if seen.insert(value.unit.clone()) => {
                    Some(value.unit.clone())
                }
                _ => None,
            })
            .collect();
        let scan_grants = IncomingCallScanGrants::remaining(&state.budget, limits);
        let relation_limits = scan_grants.provider;
        let answers = CallRelationService::incoming_in_file(
            state.analyzer,
            token,
            &file,
            &targets,
            relation_limits,
            state.cancellation,
        )
        .unwrap_or_else(|| {
            targets
                .iter()
                .map(|_| CallRelationResult {
                    proof_authority: UsageProofAuthority::Native,
                    caller_inventory: CallerInventoryCoverage::Incomplete,
                    ..CallRelationResult::default()
                })
                .collect()
        });
        assert_eq!(answers.len(), targets.len());
        for (target, answer) in targets.into_iter().zip(answers) {
            let relation_start = state.budget;
            // Prefetch scans spend the operational query and expansion limits.
            // Consumption separately charges answer-determined admission.
            state.budget.call_scanned_files = state
                .budget
                .call_scanned_files
                .saturating_add(answer.work.scanned_files);
            state.budget.call_scanned_source_bytes = state
                .budget
                .call_scanned_source_bytes
                .saturating_add(answer.work.scanned_source_bytes);
            state.budget.call_examined_references = state
                .budget
                .call_examined_references
                .saturating_add(answer.work.examined_candidates);
            state.budget.callers_scanned_files = state
                .budget
                .callers_scanned_files
                .saturating_add(answer.work.scanned_files);
            state.budget.callers_scanned_source_bytes = state
                .budget
                .callers_scanned_source_bytes
                .saturating_add(answer.work.scanned_source_bytes);
            if !answer.cancelled
                && (call_scan_budget_exceeded(&state.budget, limits) || answer.scan_grant_refused())
            {
                if call_scan_budget_exceeded(&state.budget, limits)
                    || scan_grants.user_refused(&answer)
                {
                    push_call_relation_budget_diagnostics(
                        diagnostics,
                        &state.budget,
                        limits,
                        &relation_start,
                        &answer.budget_refusals,
                    );
                } else {
                    push_call_scan_budget_diagnostic(diagnostics, target.source());
                }
                return PlanExecution::truncated();
            }
            if !answer.cancelled
                && (state.budget.callers_scanned_files > limits.max_call_scanned_files
                    || state.budget.callers_scanned_source_bytes
                        > limits.max_call_scanned_source_bytes)
            {
                push_call_scan_budget_diagnostic(diagnostics, target.source());
                return PlanExecution::truncated();
            }
            if !answer.cancelled && !answer.budget_refusals.is_empty() {
                let mut evidence = Vec::new();
                push_call_relation_budget_diagnostics(
                    &mut evidence,
                    &state.budget,
                    limits,
                    &relation_start,
                    &answer.budget_refusals,
                );
                state
                    .call_cache
                    .incoming_scan_refusals
                    .insert(target.clone(), evidence);
            } else {
                state.call_cache.incoming_scan_refusals.remove(&target);
            }
            state.call_cache.reporting.reported_incoming.remove(&target);
            state
                .call_cache
                .incoming
                .read_mut(&memo_attribution(state.analyzer), |memo| {
                    memo.insert(target, answer);
                });
        }
    }
    let mut use_snapshot_imports = false;
    let mut use_persisted_imports = false;
    let mut snapshot_lifecycle = None;
    let mut snapshot_relation_complete = true;
    let mut persisted_import_content = None;
    let mut persisted_import_adjacency = None;
    let mut persisted_imports_exhausted = false;
    if !rows.is_empty() && matches!(step, QueryStep::ImportsOf | QueryStep::ImportersOf) {
        discard_stale_request_import_graph(state);
        if state.access_mode.permits_persisted_import_graph()
            && let Some(content_identity) = state.analyzer.workspace_content_identity()
        {
            // The receipt pairs the target content identity with the refusal.
            if state
                .import_refresh_refusal
                .is_some_and(|(cached_content, _)| cached_content != content_identity)
            {
                state.import_refresh_refusal = None;
            }
            let mut seeds = rows
                .iter()
                .filter_map(|row| match &row.value {
                    PipelineValue::File(file) => Some(file.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            seeds.sort_by_key(rel_path_string);
            seeds.dedup();
            if !seeds.is_empty() {
                if brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
                    state.analyzer.read_ledger_attached()
                }) {
                    let languages = state.analyzer.languages().into_iter().collect::<Vec<_>>();
                    state
                        .analyzer
                        .record_read(state.analyzer.workspace_scope_read_key(&languages));
                }
                let direction = if step == &QueryStep::ImportersOf {
                    PersistedImportDirection::Reverse
                } else {
                    PersistedImportDirection::Forward
                };
                let edge_limit = limits
                    .max_pipeline_rows
                    .saturating_sub(state.budget.import_edges_resolved);
                match state.analyzer.read_persisted_import_adjacency(
                    content_identity,
                    direction,
                    &seeds,
                    edge_limit,
                ) {
                    Ok(Some(adjacency))
                        if state.analyzer.workspace_content_matches(content_identity) =>
                    {
                        state.budget.import_edges_resolved = state
                            .budget
                            .import_edges_resolved
                            .saturating_add(adjacency.rows_read);
                        persisted_imports_exhausted = adjacency.exhausted;
                        persisted_import_content = Some(content_identity);
                        use_persisted_imports = true;
                        if let Some(profile) = &mut state.cache_profile {
                            let relation = if step == &QueryStep::ImportersOf {
                                &mut profile.import_reverse
                            } else {
                                &mut profile.import_forward
                            };
                            relation.record_hit(Some(true), adjacency.rows_read);
                        }
                        persisted_import_adjacency = Some(adjacency);
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {}
                    Err(error) => {
                        crate::profiling::note(format!(
                            "query_code persistent import graph read failed: {error}"
                        ));
                        if state.access_mode == StructuralAccessMode::IndexedRequired {
                            state.access_failure.get_or_insert_with(|| {
                                format!("reading persistent import graph failed: {error}")
                            });
                        }
                    }
                }
                if !use_persisted_imports {
                    let max_files = limits
                        .max_scanned_files
                        .saturating_sub(state.budget.import_files_resolved);
                    let max_edges = limits
                        .max_pipeline_rows
                        .saturating_sub(state.budget.import_edges_resolved);
                    // A refusal is reusable only against the same stored base
                    // and while the remaining allowance is below the recorded need.
                    let refused_before = match state.import_refresh_refusal {
                        Some((_, refusal)) if max_files < refusal.files => state
                            .analyzer
                            .persisted_import_graph_base()
                            .map(|base| base == refusal.base),
                        _ => Ok(false),
                    };
                    let refreshed = match refused_before {
                        Ok(true) => Ok(Default::default()),
                        Ok(false) => state.analyzer.refresh_persisted_import_graph(
                            content_identity,
                            state.cancellation,
                            max_files,
                            max_edges,
                        ),
                        Err(error) => Err(error),
                    };
                    if let Ok(outcome) = &refreshed
                        && let Some(refusal) = outcome.refused
                    {
                        state.import_refresh_refusal = Some((content_identity, refusal));
                    } else if let Ok(outcome) = &refreshed
                        && outcome.durable
                    {
                        state.import_refresh_refusal = None;
                    }
                    // A refresh that published nothing still resolved files and edges;
                    // the fallback below starts from what is left (#14219).
                    if let Ok(outcome) = &refreshed {
                        state.budget.import_files_resolved = state
                            .budget
                            .import_files_resolved
                            .saturating_add(outcome.work.recomputed_files);
                        state.budget.import_edges_resolved = state
                            .budget
                            .import_edges_resolved
                            .saturating_add(outcome.work.recomputed_edges);
                    }
                    // The refresh's store failure follows its charge.
                    let refreshed = refreshed.and_then(|outcome| match outcome.error {
                        Some(error) => Err(error),
                        None => Ok(outcome),
                    });
                    match refreshed.map(|outcome| outcome.durable.then_some(outcome.work)) {
                        Ok(Some(_)) => {
                            if state.analyzer.workspace_content_matches(content_identity) {
                                // The refresh was charged above: what is left is less than
                                // the allowance the first read used.
                                let refreshed_edge_limit = limits
                                    .max_pipeline_rows
                                    .saturating_sub(state.budget.import_edges_resolved);
                                match state.analyzer.read_persisted_import_adjacency(
                                    content_identity,
                                    direction,
                                    &seeds,
                                    refreshed_edge_limit,
                                ) {
                                    Ok(Some(adjacency))
                                        if state
                                            .analyzer
                                            .workspace_content_matches(content_identity) =>
                                    {
                                        state.budget.import_edges_resolved = state
                                            .budget
                                            .import_edges_resolved
                                            .saturating_add(adjacency.rows_read);
                                        persisted_imports_exhausted = adjacency.exhausted;
                                        persisted_import_content = Some(content_identity);
                                        use_persisted_imports = true;
                                        if let Some(profile) = &mut state.cache_profile {
                                            let relation = if step == &QueryStep::ImportersOf {
                                                &mut profile.import_reverse
                                            } else {
                                                &mut profile.import_forward
                                            };
                                            relation.record_hit(Some(true), adjacency.rows_read);
                                        }
                                        persisted_import_adjacency = Some(adjacency);
                                    }
                                    Ok(Some(_)) | Ok(None) => {}
                                    Err(error) => {
                                        crate::profiling::note(format!(
                                            "query_code persistent import graph read after refresh failed: {error}"
                                        ));
                                        if state.access_mode
                                            == StructuralAccessMode::IndexedRequired
                                        {
                                            state.access_failure.get_or_insert_with(|| {
                                                format!(
                                                    "reading refreshed import graph failed: {error}"
                                                )
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            crate::profiling::note(format!(
                                "query_code incremental import graph refresh failed: {error}"
                            ));
                            if state.access_mode == StructuralAccessMode::IndexedRequired {
                                state.access_failure.get_or_insert_with(|| {
                                    format!("refreshing persistent import graph failed: {error}")
                                });
                            }
                        }
                    }
                }
            }
        }
        if !use_persisted_imports && state.access_mode.permits_snapshot_import_topology() {
            let request = derived_layer_request
                .unwrap_or_else(DerivedLayerRequest::complete_direct_import_topology);
            let build_if_missing = derived_layer_request.is_some();
            snapshot_lifecycle =
                acquire_direct_import_layer(state, token, request, limits, build_if_missing);
        }
        discard_stale_direct_import_layer(state, derived_layer_request.is_some());
        if let Some(topology) = state
            .direct_import_layer
            .as_ref()
            .map(|layer| layer.direct_import_topology())
        {
            let within_request_budget = topology.resolved_files() <= limits.max_scanned_files
                && topology.resolved_edges() <= limits.max_pipeline_rows;
            let relation_complete =
                step == &QueryStep::ImportsOf || topology.reverse_relation_complete();
            use_snapshot_imports = within_request_budget;
            snapshot_relation_complete = relation_complete;
            if !within_request_budget || !relation_complete {
                record_direct_import_fallback(
                    state,
                    "complete direct import topology cannot satisfy this request",
                    derived_layer_request.is_some(),
                );
            }
        }

        if use_snapshot_imports {
            let topology = state
                .direct_import_layer
                .as_deref()
                .expect("snapshot import layer was selected")
                .direct_import_topology();
            let replayed_edges = rows
                .iter()
                .filter_map(|row| match &row.value {
                    PipelineValue::File(file) if step == &QueryStep::ImportersOf => {
                        Some(topology.known_importer_count(file))
                    }
                    PipelineValue::File(file) => topology.import_count(file),
                    PipelineValue::StructuralMatch(_)
                    | PipelineValue::Declaration(_)
                    | PipelineValue::Semantic(_)
                    | PipelineValue::ReferenceSite(_)
                    | PipelineValue::CallSite(_)
                    | PipelineValue::ExpressionSite(_)
                    | PipelineValue::JsxAttributeValue(_)
                    | PipelineValue::ReceiverAnalysis(_)
                    | PipelineValue::MemberTargetAnalysis(_)
                    | PipelineValue::ReceiverOutcome(_)
                    | PipelineValue::ReceiverEvidence(_)
                    | PipelineValue::PointsToCandidate(_)
                    | PipelineValue::FieldWriteValue(_)
                    | PipelineValue::RuntimeKeyedReadValue(_)
                    | PipelineValue::CallShape(_)
                    | PipelineValue::CallArgumentGroup(_)
                    | PipelineValue::CallArgument(_)
                    | PipelineValue::CallBinding(_)
                    | PipelineValue::CallEffect(_)
                    | PipelineValue::CallResultContract(_)
                    | PipelineValue::CallResultObligation(_)
                    | PipelineValue::ResultSubjectUse(_)
                    | PipelineValue::ResultContractUse(_)
                    | PipelineValue::ResultContractFailureUse(_)
                    | PipelineValue::NilnessOperation(_)
                    | PipelineValue::SwitchCoverage(_)
                    | PipelineValue::AssignmentRelation(_)
                    | PipelineValue::ClassSetRow(_)
                    | PipelineValue::AbsentMemberFinding(_)
                    | PipelineValue::DetachedTaskTransfer(_)
                    | PipelineValue::ProcedureEffect(_)
                    | PipelineValue::CallableSignature(_)
                    | PipelineValue::LiteralOccurrence(_)
                    | PipelineValue::CallableMetrics(_)
                    | PipelineValue::SignatureParameter(_)
                    | PipelineValue::DecoratedParameter(_)
                    | PipelineValue::CallableApplicability(_)
                    | PipelineValue::OverloadSelection(_)
                    | PipelineValue::MemberSelection(_)
                    | PipelineValue::Occurrence(_)
                    | PipelineValue::LexicalScope(_)
                    | PipelineValue::Binding(_)
                    | PipelineValue::ResolutionCandidate(_)
                    | PipelineValue::CandidateHop(_)
                    | PipelineValue::DispatchOutcome(_)
                    | PipelineValue::DispatchTarget(_)
                    | PipelineValue::MemberFamily(_)
                    | PipelineValue::MemberFamilyEdge(_)
                    | PipelineValue::PythonHierarchyFact(_)
                    | PipelineValue::GenerationSite(_)
                    | PipelineValue::Export(_)
                    | PipelineValue::DeclarationState(_)
                    | PipelineValue::ReferenceEdge(_) => None,
                    PipelineValue::DependencyEvidence(_)
                    | PipelineValue::ConfigurationFact(_)
                    | PipelineValue::CrossDomain(_) => None,
                    PipelineValue::StateEvent(_)
                    | PipelineValue::BindingInitializerCall(_)
                    | PipelineValue::FieldWrite(_)
                    | PipelineValue::FieldRead(_)
                    | PipelineValue::FlowRelation(_)
                    | PipelineValue::ControlRelation(_)
                    | PipelineValue::BranchRelation(_)
                    | PipelineValue::CppExpression(_)
                    | PipelineValue::LoopRelation(_)
                    | PipelineValue::FailureHandlerState(_)
                    | PipelineValue::StatementReachability(_)
                    | PipelineValue::PendingCleanupFlow(_)
                    | PipelineValue::Guard(_)
                    | PipelineValue::SourceSet(_)
                    | PipelineValue::BuildTarget(_)
                    | PipelineValue::TopologyEdge(_)
                    | PipelineValue::BuildConfiguration(_)
                    | PipelineValue::RewritePath(_)
                    | PipelineValue::QualifiedPath(_)
                    | PipelineValue::PathSegment(_)
                    | PipelineValue::PythonRuleFact(_) => None,
                })
                .sum();
            if let Some(profile) = &mut state.cache_profile {
                let relation = if step == &QueryStep::ImportersOf {
                    &mut profile.import_reverse
                } else {
                    &mut profile.import_forward
                };
                if snapshot_lifecycle == Some(DerivedLayerLifecycle::Built) {
                    relation.record_miss();
                    relation.record_build(Some(snapshot_relation_complete));
                } else {
                    relation.record_hit(Some(snapshot_relation_complete), replayed_edges);
                }
            }
        } else if !use_persisted_imports {
            if state.import_graph.is_none() {
                state.import_graph = Some(RequestLocalDirectImportGraph::new(state.analyzer));
                state.import_graph_content = state.analyzer.workspace_content_identity();
            }
            let graph = state
                .import_graph
                .as_mut()
                .expect("request import graph was initialized");
            let graph_exhausted = if step == &QueryStep::ImportersOf {
                let cache_observation = state
                    .cache_profile
                    .as_ref()
                    .map(|_| (graph.is_complete(), graph.reverse_relation_complete()));
                if let (Some(profile), Some((cache_hit, cache_complete))) =
                    (&mut state.cache_profile, cache_observation)
                {
                    if cache_hit {
                        let replayed_edges = rows
                            .iter()
                            .filter_map(|row| match &row.value {
                                PipelineValue::File(file) => Some(graph.importer_count(file)),
                                PipelineValue::StructuralMatch(_)
                                | PipelineValue::Declaration(_)
                                | PipelineValue::Semantic(_)
                                | PipelineValue::ReferenceSite(_)
                                | PipelineValue::CallSite(_)
                                | PipelineValue::ExpressionSite(_)
                                | PipelineValue::JsxAttributeValue(_)
                                | PipelineValue::ReceiverAnalysis(_)
                                | PipelineValue::MemberTargetAnalysis(_)
                                | PipelineValue::ReceiverOutcome(_)
                                | PipelineValue::ReceiverEvidence(_)
                                | PipelineValue::PointsToCandidate(_)
                                | PipelineValue::FieldWriteValue(_)
                                | PipelineValue::RuntimeKeyedReadValue(_)
                                | PipelineValue::CallShape(_)
                                | PipelineValue::CallArgumentGroup(_)
                                | PipelineValue::CallArgument(_)
                                | PipelineValue::CallBinding(_)
                                | PipelineValue::CallEffect(_)
                                | PipelineValue::CallResultContract(_)
                                | PipelineValue::CallResultObligation(_)
                                | PipelineValue::ResultContractUse(_)
                                | PipelineValue::ResultContractFailureUse(_)
                                | PipelineValue::ResultSubjectUse(_)
                                | PipelineValue::NilnessOperation(_)
                                | PipelineValue::SwitchCoverage(_)
                                | PipelineValue::AssignmentRelation(_)
                                | PipelineValue::ClassSetRow(_)
                                | PipelineValue::AbsentMemberFinding(_)
                                | PipelineValue::DetachedTaskTransfer(_)
                                | PipelineValue::ProcedureEffect(_)
                                | PipelineValue::CallableSignature(_)
                                | PipelineValue::LiteralOccurrence(_)
                                | PipelineValue::CallableMetrics(_)
                                | PipelineValue::SignatureParameter(_)
                                | PipelineValue::DecoratedParameter(_)
                                | PipelineValue::CallableApplicability(_)
                                | PipelineValue::OverloadSelection(_)
                                | PipelineValue::MemberSelection(_)
                                | PipelineValue::Occurrence(_)
                                | PipelineValue::LexicalScope(_)
                                | PipelineValue::Binding(_)
                                | PipelineValue::ResolutionCandidate(_)
                                | PipelineValue::CandidateHop(_)
                                | PipelineValue::DispatchOutcome(_)
                                | PipelineValue::DispatchTarget(_)
                                | PipelineValue::MemberFamily(_)
                                | PipelineValue::MemberFamilyEdge(_)
                                | PipelineValue::PythonHierarchyFact(_)
                                | PipelineValue::GenerationSite(_)
                                | PipelineValue::Export(_)
                                | PipelineValue::DeclarationState(_)
                                | PipelineValue::ReferenceEdge(_)
                                | PipelineValue::DependencyEvidence(_)
                                | PipelineValue::ConfigurationFact(_)
                                | PipelineValue::CrossDomain(_)
                                | PipelineValue::StateEvent(_)
                                | PipelineValue::BindingInitializerCall(_)
                                | PipelineValue::FieldWrite(_)
                                | PipelineValue::FieldRead(_)
                                | PipelineValue::FlowRelation(_)
                                | PipelineValue::ControlRelation(_)
                                | PipelineValue::BranchRelation(_)
                                | PipelineValue::CppExpression(_)
                                | PipelineValue::LoopRelation(_)
                                | PipelineValue::FailureHandlerState(_)
                                | PipelineValue::StatementReachability(_)
                                | PipelineValue::PendingCleanupFlow(_)
                                | PipelineValue::Guard(_)
                                | PipelineValue::SourceSet(_)
                                | PipelineValue::BuildTarget(_)
                                | PipelineValue::TopologyEdge(_)
                                | PipelineValue::BuildConfiguration(_)
                                | PipelineValue::RewritePath(_)
                                | PipelineValue::QualifiedPath(_)
                                | PipelineValue::PathSegment(_)
                                | PipelineValue::PythonRuleFact(_) => None,
                            })
                            .sum();
                        profile
                            .import_reverse
                            .record_hit(Some(cache_complete), replayed_edges);
                    } else {
                        profile.import_reverse.record_miss();
                    }
                }
                let resolved_files_before = graph.resolved_files();
                let resolved_edges_before = graph.resolved_edges();
                let max_files = graph.resolved_files().saturating_add(
                    limits
                        .max_scanned_files
                        .saturating_sub(state.budget.import_files_resolved),
                );
                let max_edges = graph.resolved_edges().saturating_add(
                    limits
                        .max_pipeline_rows
                        .saturating_sub(state.budget.import_edges_resolved),
                );
                let exhausted = graph.ensure_complete(
                    state.analyzer,
                    token,
                    max_files,
                    max_edges,
                    state.cancellation,
                );
                state.budget.import_files_resolved = state
                    .budget
                    .import_files_resolved
                    .saturating_add(graph.resolved_files().saturating_sub(resolved_files_before));
                state.budget.import_edges_resolved = state
                    .budget
                    .import_edges_resolved
                    .saturating_add(graph.resolved_edges().saturating_sub(resolved_edges_before));
                if cache_observation.is_some_and(|(cache_hit, _)| !cache_hit)
                    && let Some(profile) = &mut state.cache_profile
                {
                    profile
                        .import_reverse
                        .record_build(Some(!exhausted && graph.reverse_relation_complete()));
                }
                exhausted
            } else {
                let mut frontier = rows
                    .iter()
                    .filter_map(|row| match &row.value {
                        PipelineValue::File(file) => Some(file.clone()),
                        PipelineValue::StructuralMatch(_)
                        | PipelineValue::Declaration(_)
                        | PipelineValue::Semantic(_)
                        | PipelineValue::ReferenceSite(_)
                        | PipelineValue::CallSite(_)
                        | PipelineValue::ExpressionSite(_)
                        | PipelineValue::JsxAttributeValue(_)
                        | PipelineValue::ReceiverAnalysis(_)
                        | PipelineValue::MemberTargetAnalysis(_)
                        | PipelineValue::ReceiverOutcome(_)
                        | PipelineValue::ReceiverEvidence(_)
                        | PipelineValue::PointsToCandidate(_)
                        | PipelineValue::FieldWriteValue(_)
                        | PipelineValue::RuntimeKeyedReadValue(_)
                        | PipelineValue::CallShape(_)
                        | PipelineValue::CallArgumentGroup(_)
                        | PipelineValue::CallArgument(_)
                        | PipelineValue::CallBinding(_)
                        | PipelineValue::CallEffect(_)
                        | PipelineValue::CallResultContract(_)
                        | PipelineValue::CallResultObligation(_)
                        | PipelineValue::ResultContractUse(_)
                        | PipelineValue::ResultContractFailureUse(_)
                        | PipelineValue::ResultSubjectUse(_)
                        | PipelineValue::NilnessOperation(_)
                        | PipelineValue::SwitchCoverage(_)
                        | PipelineValue::AssignmentRelation(_)
                        | PipelineValue::ClassSetRow(_)
                        | PipelineValue::AbsentMemberFinding(_)
                        | PipelineValue::DetachedTaskTransfer(_)
                        | PipelineValue::ProcedureEffect(_)
                        | PipelineValue::CallableSignature(_)
                        | PipelineValue::LiteralOccurrence(_)
                        | PipelineValue::CallableMetrics(_)
                        | PipelineValue::SignatureParameter(_)
                        | PipelineValue::DecoratedParameter(_)
                        | PipelineValue::CallableApplicability(_)
                        | PipelineValue::OverloadSelection(_)
                        | PipelineValue::MemberSelection(_)
                        | PipelineValue::Occurrence(_)
                        | PipelineValue::LexicalScope(_)
                        | PipelineValue::Binding(_)
                        | PipelineValue::ResolutionCandidate(_)
                        | PipelineValue::CandidateHop(_)
                        | PipelineValue::DispatchOutcome(_)
                        | PipelineValue::DispatchTarget(_)
                        | PipelineValue::MemberFamily(_)
                        | PipelineValue::MemberFamilyEdge(_)
                        | PipelineValue::PythonHierarchyFact(_)
                        | PipelineValue::GenerationSite(_)
                        | PipelineValue::Export(_)
                        | PipelineValue::DeclarationState(_)
                        | PipelineValue::ReferenceEdge(_) => None,
                        PipelineValue::DependencyEvidence(_)
                        | PipelineValue::ConfigurationFact(_)
                        | PipelineValue::CrossDomain(_) => None,
                        PipelineValue::StateEvent(_)
                        | PipelineValue::BindingInitializerCall(_)
                        | PipelineValue::FieldWrite(_)
                        | PipelineValue::FieldRead(_)
                        | PipelineValue::FlowRelation(_)
                        | PipelineValue::ControlRelation(_)
                        | PipelineValue::BranchRelation(_)
                        | PipelineValue::CppExpression(_)
                        | PipelineValue::LoopRelation(_)
                        | PipelineValue::FailureHandlerState(_)
                        | PipelineValue::StatementReachability(_)
                        | PipelineValue::PendingCleanupFlow(_)
                        | PipelineValue::Guard(_)
                        | PipelineValue::SourceSet(_)
                        | PipelineValue::BuildTarget(_)
                        | PipelineValue::TopologyEdge(_)
                        | PipelineValue::BuildConfiguration(_)
                        | PipelineValue::RewritePath(_)
                        | PipelineValue::QualifiedPath(_)
                        | PipelineValue::PathSegment(_)
                        | PipelineValue::PythonRuleFact(_) => None,
                    })
                    .collect::<Vec<_>>();
                frontier.sort_by_key(rel_path_string);
                frontier.dedup();
                let cache_observation = state.cache_profile.as_ref().map(|_| {
                    let cache_hit = frontier.iter().all(|file| graph.has_cached_forward(file));
                    let cache_complete = cache_hit && graph.forward_relation_complete(&frontier);
                    let replayed_edges = frontier
                        .iter()
                        .map(|file| graph.cached_forward_edge_count(file))
                        .sum();
                    (cache_hit, cache_complete, replayed_edges)
                });
                if let (Some(profile), Some((cache_hit, cache_complete, replayed_edges))) =
                    (&mut state.cache_profile, cache_observation)
                {
                    if cache_hit {
                        profile
                            .import_forward
                            .record_hit(Some(cache_complete), replayed_edges);
                    } else {
                        profile.import_forward.record_miss();
                    }
                }
                let resolved_files_before = graph.resolved_files();
                let resolved_edges_before = graph.resolved_edges();
                let max_files = graph.resolved_files().saturating_add(
                    limits
                        .max_scanned_files
                        .saturating_sub(state.budget.import_files_resolved),
                );
                let max_edges = graph.resolved_edges().saturating_add(
                    limits
                        .max_pipeline_rows
                        .saturating_sub(state.budget.import_edges_resolved),
                );
                let exhausted = graph.ensure_forward(
                    state.analyzer,
                    token,
                    &frontier,
                    max_files,
                    max_edges,
                    state.cancellation,
                );
                state.budget.import_files_resolved = state
                    .budget
                    .import_files_resolved
                    .saturating_add(graph.resolved_files().saturating_sub(resolved_files_before));
                state.budget.import_edges_resolved = state
                    .budget
                    .import_edges_resolved
                    .saturating_add(graph.resolved_edges().saturating_sub(resolved_edges_before));
                if cache_observation.is_some_and(|(cache_hit, _, _)| !cache_hit)
                    && let Some(profile) = &mut state.cache_profile
                {
                    profile.import_forward.record_build(Some(
                        !exhausted && graph.forward_relation_complete(&frontier),
                    ));
                }
                exhausted
            };
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                return PlanExecution::cancelled();
            }
            if graph_exhausted {
                truncated = true;
                push_import_graph_budget_diagnostic(
                    diagnostics,
                    graph.resolved_files(),
                    graph.resolved_edges(),
                    graph.refused_file_charge(),
                    graph.refused_edge_charge(),
                );
            }
        }
        if persisted_imports_exhausted {
            truncated = true;
            push_import_graph_budget_diagnostic(
                diagnostics,
                0,
                persisted_import_adjacency
                    .as_ref()
                    .map_or(0, |adjacency| adjacency.rows_read),
                None,
                Some((state.budget.import_edges_resolved, limits.max_pipeline_rows)),
            );
        }
    }
    let max_step_outputs = match step_output_cap {
        StepOutputCap::PipelineRows => PipelineOutputLimit::Budget(limits.max_pipeline_rows),
        StepOutputCap::Terminal(cap) => PipelineOutputLimit::Authored(cap),
    };
    let import_access = if use_persisted_imports {
        persisted_import_adjacency
            .as_ref()
            .map(DirectImportAccess::Persisted)
    } else if use_snapshot_imports {
        state
            .direct_import_layer
            .as_ref()
            .map(|layer| layer.direct_import_topology())
            .map(DirectImportAccess::Snapshot)
    } else {
        state
            .import_graph
            .as_ref()
            .map(DirectImportAccess::RequestLocal)
    };
    let selected_layer_content = if use_persisted_imports {
        persisted_import_content
    } else if use_snapshot_imports {
        state.direct_import_layer_content
    } else {
        state.import_graph_content
    };
    let mut shape_context = if state.semantic.is_none()
        && matches!(step, QueryStep::CallShape)
        && call_shape::needs_semantic_context(state.analyzer, &rows)
    {
        (state.semantic_factory)()
    } else {
        None
    };
    state.call_cache.refusal_subject_limit = state.scope.refusal_subject_limit;
    let (mut rows, output_reservation, mut exhausted, mut step_truncated) = apply_pipeline_step(
        state.analyzer,
        token,
        state.workspace,
        state.access_mode,
        step,
        diagnostic_relation_predicates,
        state.call_binding_identity_request,
        rows,
        &mut input_reservation,
        import_access,
        Some(&mut state.indexed_declarations),
        &mut state.reference_cache,
        &mut state.call_cache,
        &mut state.occurrence_cache,
        &mut state.environment_cache,
        &mut state.materialization_cache,
        &mut state.edge_cache,
        &mut state.flow_state_cache,
        &mut state.control_relation_cache,
        &mut state.branch_relation_cache,
        &mut state.cpp_expression_cache,
        &mut state.cpp_class_fact_cache,
        &mut state.cpp_class_declaration_cache,
        &mut state.rust_marker_impls_cache,
        &mut state.callable_metrics_cache,
        &mut state.failure_handler_state_cache,
        &mut state.topology_cache,
        &mut state.rewrite_path_cache,
        &mut state.path_cache,
        &mut state.receiver_facts,
        &mut state.receiver_service,
        if matches!(step, QueryStep::CallShape) && state.semantic.is_none() {
            &mut shape_context
        } else {
            &mut state.semantic
        },
        &mut state.budget,
        input_incomplete,
        state.scope.computes_depth_bound_status(),
        &mut state.depth_bound_status,
        &mut state.depth_answers,
        &mut state.access_failure,
        &mut state.reuse,
        limits,
        max_step_outputs,
        state.cancellation,
        diagnostics,
        state.receiver_budget_override,
        &mut state.cache_profile,
        instrumentation,
        state.scope.sink_sites.as_deref(),
        reaches_demand,
        &state.memory_budget,
        &mut state.seed_cache,
    );
    if let Some(semantic) = &mut shape_context {
        diagnostics.extend(semantic.take_diagnostics());
        state.call_shape_work = state.call_shape_work.saturating_add(semantic.work());
        state.reuse.join_in(semantic.reuse());
    }
    if let Some(semantic) = &mut state.semantic {
        diagnostics.extend(semantic.take_diagnostics());
    }
    if let Some(selected_content) = selected_layer_content
        && !state.analyzer.workspace_content_matches(selected_content)
    {
        rows.clear();
        exhausted = true;
        step_truncated = true;
        state.direct_import_layer = None;
        state.direct_import_layer_content = None;
        state.import_graph = None;
        state.import_graph_content = None;
        diagnostics.push(super::QueryExecutionState::diagnostic(state.analyzer, CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: "workspace content changed during direct import relation replay; retry the query for a coherent snapshot".to_string(),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }), Some(DerivationExecutionCause::Snapshot)));
        if state.access_mode == StructuralAccessMode::IndexedRequired {
            state.access_failure.get_or_insert_with(|| {
                "direct import topology became stale during replay".to_string()
            });
        }
    }
    truncated |= step_truncated;
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        // A partially produced row is usable only after the final step:
        // before then its value belongs to an intermediate domain and
        // cannot satisfy the query's validated terminal contract.
        if !final_in_authored_suffix {
            rows.clear();
        }
        let mut execution = PlanExecution::new(rows, true, output_reservation);
        execution.release_discarded_rows();
        execution.mark_cancelled();
        return execution;
    }
    if exhausted {
        truncated = true;
        if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            state.budget.pipeline_rows,
            limits.max_pipeline_rows,
        )
        .try_allow(1)
        .is_err()
            || brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                state.budget.provenance_steps,
                limits.max_pipeline_rows,
            )
            .try_allow(1)
            .is_err()
        {
            push_pipeline_budget_diagnostic(diagnostics, &state.budget);
        }
        if !final_in_authored_suffix {
            rows.clear();
        }
    }
    if exhausted && !final_in_authored_suffix {
        return PlanExecution::halted_pipeline();
    }
    let mut execution = PlanExecution::new(rows, truncated, output_reservation);
    execution.release_discarded_rows();
    execution
}

fn fair_cap(current: usize, maximum: usize, remaining: usize) -> usize {
    current.saturating_add(maximum.saturating_sub(current).div_ceil(remaining.max(1)))
}

pub(super) fn fair_branch_limits(
    budget: &CodeQueryExecutionBudget,
    parent: CodeQueryExecutionLimits,
    remaining_branches: usize,
) -> CodeQueryExecutionLimits {
    CodeQueryExecutionLimits {
        // Physical scan work is operational, outside content admission sharing.
        max_call_scanned_files: parent.max_call_scanned_files,
        max_call_scanned_source_bytes: parent.max_call_scanned_source_bytes,
        max_pipeline_bytes: parent.max_pipeline_bytes,
        max_scanned_files: fair_cap(
            budget.scanned_files,
            parent.max_scanned_files,
            remaining_branches,
        ),
        max_scanned_source_bytes: fair_cap(
            budget.scanned_source_bytes,
            parent.max_scanned_source_bytes,
            remaining_branches,
        ),
        max_call_answers: fair_cap(
            budget
                .call_declarations
                .saturating_add(budget.call_sites)
                .saturating_add(budget.call_terminals),
            parent.max_call_answers,
            remaining_branches,
        ),
        max_fact_nodes: fair_cap(
            budget.fact_nodes.saturating_add(budget.examined_references),
            parent.max_fact_nodes,
            remaining_branches,
        ),
        max_pipeline_rows: fair_cap(
            budget.pipeline_rows.max(budget.provenance_steps),
            parent.max_pipeline_rows,
            remaining_branches,
        ),
        // Semantic materialization is request-scoped and shared rather than
        // divided among independently scheduled structural seed branches.
        semantic: parent.semantic,
        typestate: parent.typestate,
        value_flow: parent.value_flow,
        taint: parent.taint,
    }
}

pub(super) fn prefix_branch_rows(
    execution: &mut PlanExecution,
    branch: usize,
    state: &mut QueryExecutionState<'_>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    if let Err(exceeded) = execution.prefix_trace_branches(&[branch], &mut state.seed_cache) {
        push_memory_budget_diagnostic(diagnostics, exceeded, "set_branch_provenance");
        state.mark_execution_dependent();
    }
}

pub(super) fn prefix_branch_diagnostics(diagnostics: &mut [CodeQueryDiagnostic], branch: usize) {
    for diagnostic in diagnostics {
        diagnostic.branch.insert(0, branch);
    }
}

pub(super) struct SetMergeMeasurement {
    pub(super) rows_discarded: usize,
    pub(super) temporary_capacity_bytes_lower_bound: u64,
}

pub(super) fn combine_set_rows(
    op: SetOperator,
    mut branches: Vec<PlanExecution>,
    measure: bool,
    state: &mut QueryExecutionState<'_>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> (PlanExecution, Option<SetMergeMeasurement>) {
    let input_rows = if measure {
        branches.iter().map(|branch| branch.rows.len()).sum()
    } else {
        0usize
    };
    let mut output = Vec::new();
    let mut rows_reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut index_reservation = MemoryReservation::new(state.memory_budget.clone());
    for branch in &mut branches {
        branch.reservation.take_into(&mut rows_reservation);
    }
    let mut index_capacity_bytes = 0u64;
    let merge = (|| {
        match op {
            SetOperator::Union => {
                let mut indexes = HashMap::default();
                for branch in branches {
                    for row in branch.rows {
                        let charged = row.tracked_bytes;
                        merge_pipeline_row_with_reserved_bytes(
                            &mut output,
                            &mut indexes,
                            row,
                            &mut rows_reservation,
                            &mut index_reservation,
                            charged,
                            &mut state.seed_cache,
                        )?;
                    }
                }
                index_capacity_bytes =
                    hash_capacity_bytes_lower_bound::<PipelineKey, usize>(indexes.capacity());
            }
            SetOperator::Intersect => {
                let first = branches.remove(0);
                let mut later = Vec::with_capacity(branches.len());
                for branch in branches {
                    let mut by_key = HashMap::default();
                    for row in branch.rows {
                        let key = row.value.key();
                        let index_bytes = memory_accounting::pipeline_key_bytes(&key);
                        match by_key.entry(key) {
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                reserve_query_bytes(
                                    &mut state.seed_cache,
                                    &mut index_reservation,
                                    index_bytes,
                                )?;
                                entry.insert(row);
                            }
                            std::collections::hash_map::Entry::Occupied(mut entry) => {
                                let replaced: PipelineRow = entry.insert(row);
                                rows_reservation.release(replaced.tracked_bytes);
                            }
                        }
                    }
                    index_capacity_bytes =
                        index_capacity_bytes.saturating_add(hash_capacity_bytes_lower_bound::<
                            PipelineKey,
                            PipelineRow,
                        >(
                            by_key.capacity()
                        ));
                    later.push(by_key);
                }
                let mut indexes = HashMap::default();
                for mut row in first.rows {
                    let key = row.value.key();
                    let mut charged = row.tracked_bytes;
                    if later.iter().all(|branch| branch.contains_key(&key)) {
                        for branch in &mut later {
                            let contribution =
                                branch.remove(&key).expect("intersection key was present");
                            charged = charged.saturating_add(contribution.tracked_bytes);
                            row.value.merge_intersect_evidence(
                                contribution.value,
                                &mut rows_reservation,
                                &mut state.seed_cache,
                            )?;
                            if let Some(evidence) = contribution.call_path_evidence {
                                match &mut row.call_path_evidence {
                                    Some(existing) => existing.merge(evidence),
                                    slot @ None => *slot = Some(evidence),
                                }
                            }
                            row.traces.extend(contribution.traces);
                            row.provenance_truncated |= contribution.provenance_truncated;
                        }
                        row.tracked_bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
                            &row.value,
                            &row.traces,
                            &row.row_projection,
                            row.call_path_evidence.as_ref(),
                        );
                        merge_pipeline_row_with_reserved_bytes(
                            &mut output,
                            &mut indexes,
                            row,
                            &mut rows_reservation,
                            &mut index_reservation,
                            charged,
                            &mut state.seed_cache,
                        )?;
                    } else {
                        rows_reservation.release(charged);
                    }
                }
                index_capacity_bytes =
                    index_capacity_bytes
                        .saturating_add(hash_capacity_bytes_lower_bound::<PipelineKey, usize>(
                            indexes.capacity(),
                        ));
            }
            SetOperator::Except => {
                let first = branches.remove(0);
                let mut excluded = HashSet::default();
                for branch in branches {
                    for row in branch.rows {
                        let key = row.value.set_difference_key();
                        let charged = row.tracked_bytes;
                        drop(row);
                        rows_reservation.release(charged);
                        if !excluded.contains(&key) {
                            reserve_query_bytes(
                                &mut state.seed_cache,
                                &mut index_reservation,
                                memory_accounting::pipeline_key_bytes(&key),
                            )?;
                            excluded.insert(key);
                        }
                    }
                }
                for row in first.rows {
                    if !excluded.contains(&row.value.set_difference_key()) {
                        output.push(row);
                    }
                }
                index_capacity_bytes =
                    hash_capacity_bytes_lower_bound::<PipelineKey, ()>(excluded.capacity());
            }
        }
        Ok::<_, MemoryBudgetExceeded>(())
    })();
    if let Err(exceeded) = merge {
        push_memory_budget_diagnostic(diagnostics, exceeded, "set_merge");
        state.mark_execution_dependent();
        if op == SetOperator::Except {
            output.clear();
        }
    }
    let measurement = measure.then(|| SetMergeMeasurement {
        rows_discarded: input_rows.saturating_sub(output.len()),
        temporary_capacity_bytes_lower_bound: index_capacity_bytes,
    });
    let mut execution = PlanExecution::new(output, merge.is_err(), rows_reservation);
    execution.release_discarded_rows();
    (execution, measurement)
}

pub(super) fn hash_capacity_bytes_lower_bound<K, V>(capacity: usize) -> u64 {
    u64::try_from(
        capacity.saturating_mul(std::mem::size_of::<K>().saturating_add(std::mem::size_of::<V>())),
    )
    .unwrap_or(u64::MAX)
}

pub(super) fn cancelled_query_result(session_subset: Option<SubsetCoverage>) -> CodeQueryResult {
    let mut diagnostics = Vec::new();
    push_cancelled_diagnostic(&mut diagnostics);
    CodeQueryResult {
        results: Vec::new(),
        truncated: true,
        depth_bound_status: None,
        session_subset,
        diagnostics: normalize_query_diagnostics(diagnostics).into(),
    }
}

pub(super) fn invalid_plan_result(
    session_subset: Option<SubsetCoverage>,
    error: impl ToString,
) -> CodeQueryResult {
    CodeQueryResult {
        results: Vec::new(),
        truncated: false,
        depth_bound_status: None,
        session_subset,
        diagnostics: normalize_query_diagnostics(vec![CodeQueryDiagnostic::new(
            CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                ),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::InvalidPlan,
                impact: CodeQueryDiagnosticImpact::Invalid,
                branch: Vec::new(),
                language: "workspace",
                message: error.to_string(),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            },
        )])
        .into(),
    }
}

pub(super) fn query_plan_requires_semantic(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if matches!(plan.source, CodeQueryPlanSource::CallReachability(_))
            || plan.steps.iter().any(query_step_requires_semantic)
        {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

fn query_plan_has_step(
    plan: &CodeQueryPlan,
    mut matches_step: impl FnMut(&QueryStep) -> bool,
) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if plan.steps.iter().any(&mut matches_step) {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

/// Whether a seed of the plan selects by a Rust language rule. Those rules read
/// each file's selected pattern admission, so the query needs its semantic
/// context: the file's artifact is then materialized once per query under the
/// query's semantic budget instead of by the rule on its own.
pub(super) fn query_plan_uses_rust_language_rule(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if let CodeQueryPlanSource::Seed(seed) = &plan.source
            && matches!(
                seed.root.language_rule,
                Some(crate::query::LanguageRule::Rust(_))
            )
        {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

pub(super) fn query_plan_has_call_site_rows(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if plan.steps.iter().any(|step| {
            matches!(
                step,
                QueryStep::CallSitesTo(_) | QueryStep::CallSitesFrom(_)
            )
        }) {
            return true;
        }
        if let CodeQueryPlanSource::Set { branches, .. } = &plan.source {
            pending.extend(branches);
        }
    }
    false
}

pub(super) fn query_plan_requires_call_binding_identity(
    plan: &CodeQueryPlan,
) -> call_binding::CallBindingIdentityRequest {
    let mut needs_path_identity = false;
    let mut needs_program_point = false;
    query_plan_has_step(plan, |step| {
        match step {
            QueryStep::Filter(predicates) => {
                predicates.iter().for_each(|predicate| {
                    needs_path_identity |=
                        matches!(predicate.field.as_str(), "binding_id" | "path_identity");
                    needs_program_point |= predicate.field == "program_point_id";
                    if let QueryRowPredicateOperand::Field(field) = &predicate.operand {
                        needs_path_identity |=
                            matches!(field.as_str(), "binding_id" | "path_identity");
                        needs_program_point |= field == "program_point_id";
                    }
                });
            }
            QueryStep::Project(columns) => {
                columns.iter().for_each(|column| {
                    needs_path_identity |=
                        matches!(column.source.as_str(), "binding_id" | "path_identity");
                    needs_program_point |= column.source == "program_point_id";
                });
            }
            _ => {}
        }
        false
    });
    if needs_path_identity {
        call_binding::CallBindingIdentityRequest::PathIdentityAndProgramPoint
    } else if needs_program_point {
        call_binding::CallBindingIdentityRequest::ProgramPoint
    } else {
        call_binding::CallBindingIdentityRequest::None
    }
}

pub(super) fn query_plan_requires_typestate(plan: &CodeQueryPlan) -> bool {
    query_plan_has_step(plan, |step| matches!(step, QueryStep::Typestate(_)))
}

pub(super) fn query_plan_requires_value_flow(plan: &CodeQueryPlan) -> bool {
    query_plan_has_step(plan, |step| {
        matches!(
            step,
            QueryStep::ValueFlow(_)
                | QueryStep::ClassSet
                | QueryStep::AbsentMember(_)
                | QueryStep::PythonIteratorReturnProtocol
                | QueryStep::RustPointerFindings
        )
    })
}

pub(super) fn query_plan_requests_witnesses(plan: &CodeQueryPlan) -> bool {
    query_plan_has_step(plan, |step| matches!(step, QueryStep::Witness(_)))
}

/// Whether this query can ask the Python absence solver to prove a missing
/// member from a selected Python structural seed. The declaration-surface
/// capability gate must run before seed enumeration, including when selected
/// files contain no procedures, so this intentionally reasons from files
/// rather than from produced rows.
pub(super) fn python_absent_member_file<'files>(
    plan: &CodeQueryPlan,
    files: impl Fn() -> &'files [ProjectFile],
) -> Option<ProjectFile> {
    let mut pending = vec![(plan, false)];
    while let Some((plan, downstream_absence)) = pending.pop() {
        let needs_absence = downstream_absence
            || plan
                .steps
                .iter()
                .any(|step| matches!(step, QueryStep::AbsentMember(_)));
        let (languages, globs) = match &plan.source {
            CodeQueryPlanSource::Seed(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Occurrences(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Scopes(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Bindings(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Paths(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::GenerationSites(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::Exports(seed) => (&seed.languages, &seed.where_globs),
            CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::ConfigurationFacts(_) => continue,
            CodeQueryPlanSource::Set { .. }
            | CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_) => {
                pending.extend(
                    plan.source
                        .child_plans()
                        .into_iter()
                        .rev()
                        .map(|branch| (branch, needs_absence)),
                );
                continue;
            }
        };
        if needs_absence
            && (languages.is_empty() || languages.contains(&Language::Python))
            && let Some(file) = files().iter().find(|file| {
                crate::analyzer::common::language_for_file(file) == Language::Python
                    && globs.matches(&rel_path_string(file))
            })
        {
            return Some(file.clone());
        }
    }
    None
}

pub(super) fn query_plan_requires_taint(plan: &CodeQueryPlan) -> bool {
    query_plan_has_step(plan, |step| matches!(step, QueryStep::Taint(_)))
}

pub(super) fn requested_protocol_refs(plan: &CodeQueryPlan) -> Vec<ProtocolRef> {
    requested_plan_refs(plan, |step| match step {
        QueryStep::Typestate(traversal) => Some(&traversal.protocol_ref),
        _ => None,
    })
}

pub(super) fn requested_value_flow_refs(plan: &CodeQueryPlan) -> Vec<ValueFlowPlanRef> {
    requested_plan_refs(plan, |step| match step {
        QueryStep::ValueFlow(traversal) => Some(&traversal.plan_ref),
        _ => None,
    })
}

pub(super) fn requested_taint_result_refs(plan: &CodeQueryPlan) -> Vec<TaintResultRef> {
    requested_plan_refs(plan, |step| match step {
        QueryStep::Taint(traversal) => Some(&traversal.taint_ref),
        _ => None,
    })
}

fn requested_plan_refs<'a, T>(
    plan: &'a CodeQueryPlan,
    mut reference_for_step: impl FnMut(&'a QueryStep) -> Option<&'a T>,
) -> Vec<T>
where
    T: Clone + PartialEq + 'a,
{
    let mut pending = vec![plan];
    let mut requested = Vec::new();
    while let Some(plan) = pending.pop() {
        for step in &plan.steps {
            if let Some(reference) = reference_for_step(step)
                && !requested.contains(reference)
            {
                requested.push(reference.clone());
            }
        }
        pending.extend(plan.source.child_plans().into_iter().rev());
    }
    requested
}

pub(super) fn query_analysis_context_error_result(
    session_subset: Option<SubsetCoverage>,
    error: QueryAnalysisContextError,
) -> CodeQueryResult {
    let code = match error {
        QueryAnalysisContextError::UnresolvedReference { .. } => {
            CodeQueryDiagnosticCode::UnresolvedProtocolReference
        }
        QueryAnalysisContextError::AnalysisRootMismatch => {
            CodeQueryDiagnosticCode::TypestateRootMismatch
        }
        QueryAnalysisContextError::StaleHandle => CodeQueryDiagnosticCode::TypestateHandleStale,
        QueryAnalysisContextError::UnresolvedValueFlowPlanReference { .. } => {
            CodeQueryDiagnosticCode::UnresolvedValueFlowPlanReference
        }
        QueryAnalysisContextError::ValueFlowRootMismatch => {
            CodeQueryDiagnosticCode::ValueFlowRootMismatch
        }
        QueryAnalysisContextError::StaleValueFlowPlanHandle => {
            CodeQueryDiagnosticCode::ValueFlowHandleStale
        }
        QueryAnalysisContextError::ValueFlowRetentionUnavailable { .. }
        | QueryAnalysisContextError::ValueFlowRegistrationInvalid { .. } => {
            CodeQueryDiagnosticCode::ValueFlowRegistrationStale
        }
        QueryAnalysisContextError::UnresolvedTaintResultReference { .. } => {
            CodeQueryDiagnosticCode::UnresolvedTaintResultReference
        }
        QueryAnalysisContextError::TaintRegistrationInvalid { .. } => {
            CodeQueryDiagnosticCode::TaintRegistrationStale
        }
        QueryAnalysisContextError::TaintResultRootMismatch => {
            CodeQueryDiagnosticCode::TaintRootMismatch
        }
        QueryAnalysisContextError::TaintPlanReportMismatch => {
            CodeQueryDiagnosticCode::TaintPlanReportMismatch
        }
        QueryAnalysisContextError::StaleTaintResultHandle => {
            CodeQueryDiagnosticCode::TaintHandleStale
        }
        QueryAnalysisContextError::Cancelled => CodeQueryDiagnosticCode::Cancelled,
        QueryAnalysisContextError::ValidationBudgetExceeded { .. } => {
            CodeQueryDiagnosticCode::SemanticBudgetExhausted
        }
        QueryAnalysisContextError::GenerationExhausted
        | QueryAnalysisContextError::TooManyResolvedProtocols
        | QueryAnalysisContextError::TooManyResolvedValueFlowPlans
        | QueryAnalysisContextError::TooManyResolvedTaintResults
        | QueryAnalysisContextError::WorkspaceGenerationMismatch { .. }
        | QueryAnalysisContextError::StaleArtifact { .. }
        | QueryAnalysisContextError::ArtifactIdentityUnavailable { .. }
        | QueryAnalysisContextError::ArtifactValidationFailed { .. } => {
            CodeQueryDiagnosticCode::TypestateRegistrationStale
        }
    };
    CodeQueryResult {
        results: Vec::new(),
        truncated: true,
        depth_bound_status: None,
        session_subset,
        diagnostics: normalize_query_diagnostics(vec![CodeQueryDiagnostic::new(
            CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: super::context_error_incompleteness(&error),
                related: Vec::new(),
                source: None,
                code,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: error.to_string(),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            },
        )])
        .into(),
    }
}

pub(super) fn query_step_requires_semantic(step: &QueryStep) -> bool {
    !step.semantic_facets().is_empty()
}

pub(super) fn push_cancelled_diagnostic(diagnostics: &mut Vec<CodeQueryDiagnostic>) {
    if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::Cancelled)
    {
        return;
    }
    push_diagnostic_with(diagnostics, || {
        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled,
            ),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::Cancelled,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: "query_code cancelled; any already-produced results are partial".to_string(),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        })
    });
}

/// Push a diagnostic whose fields the caller computes.
///
/// `apply_pipeline_step_general` is a debug-build frame of well over 100 KiB.
/// A diagnostic literal written inside it reserves one `CodeQueryDiagnostic`
/// slot for the whole function, even though the value is consumed by the push
/// immediately. `#[inline(never)]` keeps the product's slot in this small
/// frame instead, one diagnostic at a time. The 2 MiB Windows test-thread
/// stack cannot afford another page in the step dispatcher (#14115).
#[inline(never)]
fn push_diagnostic_with(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    produce: impl FnOnce() -> CodeQueryDiagnostic,
) {
    diagnostics.push(produce());
}

#[allow(clippy::too_many_arguments)]
fn apply_pipeline_step<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    workspace: Option<&'a WorkspaceAnalyzer>,
    access_mode: StructuralAccessMode,
    step: &QueryStep,
    diagnostic_relation_predicates: &[QueryRowPredicate],
    identity_request: call_binding::CallBindingIdentityRequest,
    rows: Vec<PipelineRow>,
    input_reservation: &mut MemoryReservation,
    import_graph: Option<DirectImportAccess<'_>>,
    indexed_declarations: Option<&mut IndexedDeclarations>,
    reference_cache: &mut ReferenceTraversalCache,
    call_cache: &mut CallTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    materialization_cache: &mut materialization::MaterializationTraversalCache,
    edge_cache: &mut EdgeTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    control_relation_cache: &mut ControlRelationTraversalCache,
    branch_relation_cache: &mut BranchRelationTraversalCache,
    cpp_expression_cache: &mut HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppExpressionSourceFacts>,
    >,
    cpp_class_fact_cache: &mut HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppClassFactRows>,
    >,
    cpp_class_declaration_cache: &mut HashMap<
        ProjectFile,
        Arc<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>>,
    >,
    rust_marker_impls_cache: &mut rust_marker_impls::RustMarkerImplsCache,
    callable_metrics_cache: &mut HashMap<
        ProjectFile,
        Option<
            Vec<(
                CodeUnit,
                brokk_bifrost_core::analyzer::cognitive_complexity::CallableMetrics,
            )>,
        >,
    >,
    failure_handler_state_cache: &mut FailureHandlerStateCache,
    topology_cache: &mut TopologyTraversalCache,
    rewrite_path_cache: &mut RewritePathTraversalCache,
    path_cache: &mut PathTraversalCache,
    receiver_facts: &mut HashMap<ProjectFile, Arc<FileFacts>>,
    receiver_service_slot: &mut Option<ReceiverQueryService<'a>>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    input_incomplete: bool,
    compute_depth_bound_status: bool,
    depth_bound_status: &mut Option<DepthBoundStatus>,
    depth_answers: &mut Vec<units::BoundedCallAnswer>,
    access_failure: &mut Option<String>,
    reuse: &mut ReuseVerdict,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    cache_profile: &mut Option<QueryCacheProfile>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    sink_sites: Option<&super::reached_sinks::ReachedSinkSites>,
    reaches_demand: Option<ReachesStepDemand<'_>>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    let mut rows = rows;
    let target_rows = match step {
        QueryStep::OccurrenceTarget => rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                matches!(&row.value, PipelineValue::Occurrence(_)).then_some(index)
            })
            .collect::<Vec<_>>(),
        QueryStep::Filter(predicates) => {
            let mut selected = Vec::new();
            for (index, row) in rows.iter().enumerate() {
                if !matches!(&row.value, PipelineValue::Occurrence(_))
                    || !predicates
                        .iter()
                        .any(|predicate| predicate_reads_occurrence_target(row, predicate))
                {
                    continue;
                }
                let identity_predicates = predicates
                    .iter()
                    .filter(|predicate| !predicate_reads_occurrence_target(row, predicate))
                    .cloned()
                    .collect::<Vec<_>>();
                if row_predicates_match(analyzer, row, &identity_predicates)
                    .is_ok_and(|result| !matches!(result, RowPredicateMatch::NoMatch))
                {
                    selected.push(index);
                }
            }
            selected
        }
        QueryStep::Project(columns) => rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                (matches!(&row.value, PipelineValue::Occurrence(_))
                    && columns.iter().any(|column| {
                        is_occurrence_target_field(row_field_source(row, &column.source))
                    }))
                .then_some(index)
            })
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    if !target_rows.is_empty()
        && !resolve_pipeline_occurrence_targets(
            analyzer,
            occurrence_cache,
            &mut rows,
            &target_rows,
            cancellation,
        )
    {
        return (Vec::new(), MemoryReservation::empty(), true, false);
    }

    if matches!(step, QueryStep::CallBindings) {
        let isolated = call_cache.isolated_call_binding_receipts.clone();
        let execute = || {
            apply_call_bindings_pipeline_step(
                analyzer,
                step,
                rows,
                indexed_declarations,
                call_cache,
                occurrence_cache,
                environment_cache,
                identity_request,
                semantic,
                budget,
                limits,
                max_step_outputs,
                reuse,
                cancellation,
                diagnostics,
                instrumentation,
                memory_budget,
                seed_cache,
            )
        };
        return if let Some(sink) = isolated {
            // Call-shape and target-plan preparation have already finished.
            // Reads still forward to the enclosing ledger (#10985).
            let _candidate = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::capturing_candidate_classification(analyzer);
            let (result, receipt) =
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                    analyzer, execute,
                );
            sink.store_isolated(receipt);
            result
        } else {
            execute()
        };
    }

    if let QueryStep::IdenticalCaptures { left, right } = step {
        return apply_identical_captures_pipeline_step(
            analyzer,
            rows,
            left,
            right,
            environment_cache,
            budget,
            limits,
            max_step_outputs,
            reuse,
            cancellation,
            diagnostics,
            instrumentation,
            memory_budget,
            seed_cache,
        );
    }

    apply_pipeline_step_general(
        analyzer,
        token,
        workspace,
        access_mode,
        step,
        diagnostic_relation_predicates,
        rows,
        input_reservation,
        import_graph,
        indexed_declarations,
        reference_cache,
        call_cache,
        occurrence_cache,
        environment_cache,
        materialization_cache,
        edge_cache,
        flow_state_cache,
        control_relation_cache,
        branch_relation_cache,
        cpp_expression_cache,
        cpp_class_fact_cache,
        cpp_class_declaration_cache,
        rust_marker_impls_cache,
        callable_metrics_cache,
        failure_handler_state_cache,
        topology_cache,
        rewrite_path_cache,
        path_cache,
        receiver_facts,
        receiver_service_slot,
        semantic,
        budget,
        input_incomplete,
        compute_depth_bound_status,
        depth_bound_status,
        depth_answers,
        access_failure,
        reuse,
        limits,
        max_step_outputs,
        cancellation,
        diagnostics,
        receiver_budget_override,
        cache_profile,
        instrumentation,
        sink_sites,
        reaches_demand,
        memory_budget,
        seed_cache,
    )
}

#[derive(Clone, Copy)]
enum PipelineOutputLimit {
    Authored(usize),
    Budget(usize),
}

impl PipelineOutputLimit {
    fn maximum(self) -> usize {
        match self {
            Self::Authored(maximum) | Self::Budget(maximum) => maximum,
        }
    }

    fn saturating_sub(self, used: usize) -> usize {
        self.maximum().saturating_sub(used)
    }

    /// Whether one more output fits. The caller stops the step on `false`.
    ///
    /// A budget refusal leaves input rows unread, so it sets `exhausted` and
    /// joins its verdict into `reuse`, like every other `max_pipeline_rows`
    /// refusal (#12047). The cumulative row counter normally refuses first,
    /// because seeds and outputs are charged to it, but a step must not rely
    /// on that to report its truncation. An authored cap is one above the
    /// terminal limit, so the terminal limit reports that cut.
    fn allows_next(self, used: usize, reuse: &mut ReuseVerdict, exhausted: &mut bool) -> bool {
        match self {
            Self::Authored(maximum) => used < maximum,
            Self::Budget(maximum) => {
                brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(used, maximum)
                    .try_allow(1)
                    .inspect_err(|refused| {
                        reuse.join_in(refused.reuse_verdict());
                        *exhausted = true;
                    })
                    .is_ok()
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_identical_captures_pipeline_step(
    analyzer: &dyn IAnalyzer,
    rows: Vec<PipelineRow>,
    left: &str,
    right: &str,
    environment_cache: &mut EnvironmentTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    reuse: &mut ReuseVerdict,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    mut instrumentation: Option<&mut QueryStepInstrumentation>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    use super::super::provider::StructuralSyntaxLimitedOutcome;
    use crate::analyzer::semantic::StableDigest;
    use brokk_bifrost_analysis::analyzer::structural::identity::{
        ComparisonContext, IdentityBudget, IdentityOpenReason, IdentityVerdict,
        StandardIdentityBudget, compare_trees,
    };
    use brokk_bifrost_rql::BranchRelationKind;

    enum Decision {
        Keep,
        Drop,
        Open(Vec<String>),
    }
    let captures = |seed: &SeedMatch, name: &str| -> Vec<Range> {
        seed.fact_match
            .captures
            .iter()
            .filter(|binding| binding.name == name)
            .map(|binding| Range {
                start_byte: binding.span.start_byte,
                end_byte: binding.span.end_byte,
                start_line: binding.start_line,
                end_line: binding.end_line,
            })
            .collect()
    };
    const MAX_OPEN_PAIR_REASONS: usize = 16;
    // The pair walk polls cancellation once per this many pairs.
    const PAIR_CANCELLATION_INTERVAL: usize = 256;
    let open_pairs = |_seed: &SeedMatch, reason: &str| -> Vec<String> {
        vec![format!("identical-captures: {reason}")]
    };
    let mut groups: Vec<(ProjectFile, Vec<usize>)> = Vec::new();
    let mut group_indices = HashMap::default();
    for (index, row) in rows.iter().enumerate() {
        let PipelineValue::StructuralMatch(seed) = &row.value else {
            unreachable!("identical-captures accepts structural matches")
        };
        let group = *group_indices.entry(seed.file.clone()).or_insert_with(|| {
            groups.push((seed.file.clone(), Vec::new()));
            groups.len() - 1
        });
        groups[group].1.push(index);
    }
    let mut decisions = (0..rows.len()).map(|_| Decision::Drop).collect::<Vec<_>>();
    for (_file, indices) in groups {
        let indices = indices
            .into_iter()
            .filter(|&index| {
                let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                    unreachable!()
                };
                // A label bound only by some alternatives can be absent from a
                // row. Such a row has no pair, so it is not identical whatever
                // the syntax or language support would say: it stays dropped.
                !captures(seed, left).is_empty() && !captures(seed, right).is_empty()
            })
            .collect::<Vec<_>>();
        if indices.is_empty() {
            continue;
        }
        let PipelineValue::StructuralMatch(first) = &rows[indices[0]].value else {
            unreachable!()
        };
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            for index in indices {
                let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                    unreachable!()
                };
                decisions[index] = Decision::Open(open_pairs(seed, "cancelled"));
            }
            continue;
        }
        if !branch_relations::supports_relation(first.language, BranchRelationKind::IdenticalBodies)
        {
            for index in indices {
                let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                    unreachable!()
                };
                decisions[index] = Decision::Open(open_pairs(seed, "unsupported_language"));
            }
            continue;
        }
        let syntax = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == first.language)
            .map_or(StructuralSyntaxLimitedOutcome::Unavailable, |provider| {
                if let Some(key) = provider.structural_file_read_key(&first.file) {
                    analyzer.record_read(key);
                } else {
                    analyzer.record_unattributed_read();
                }
                provider.structural_syntax_limited(&first.file, 1024 * 1024, cancellation)
            });
        let syntax = match syntax {
            StructuralSyntaxLimitedOutcome::Available(value) => Ok(value.clone_prepared()),
            StructuralSyntaxLimitedOutcome::Exceeded { .. } => Err("source_limit"),
            StructuralSyntaxLimitedOutcome::Cancelled => Err("cancelled"),
            StructuralSyntaxLimitedOutcome::Unavailable => Err("syntax_unavailable"),
        };
        let syntax = match syntax {
            Ok(syntax) => syntax,
            Err(reason) => {
                for index in indices {
                    let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                        unreachable!()
                    };
                    decisions[index] = Decision::Open(open_pairs(seed, reason));
                }
                continue;
            }
        };
        let actual = ContentIdentity::from_source_digest(
            StableDigest::from_array(syntax.source_sha256()),
            syntax.dialect().language(),
            syntax.parse_variant(),
        );
        let Some(proof_seed) = indices.iter().find_map(|&index| {
            let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                unreachable!()
            };
            (seed.facts.source_identity() == actual).then_some(seed)
        }) else {
            for index in indices {
                let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                    unreachable!()
                };
                decisions[index] = Decision::Open(open_pairs(seed, "snapshot_mismatch"));
            }
            continue;
        };
        let env = environment_cache.environment_for(analyzer, &first.file);
        let mut ranges = Vec::new();
        for &index in &indices {
            let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                unreachable!()
            };
            if seed.facts.source_identity() == actual {
                ranges.extend(captures(seed, left));
                ranges.extend(captures(seed, right));
            }
        }
        ranges.sort_by_key(|range| (range.start_byte, range.end_byte));
        ranges.dedup_by_key(|range| (range.start_byte, range.end_byte));
        let mut syntax_cache = super::bounded_file_lru::BoundedFileLru::default();
        let proofs = branch_relations::resolve_references_in_ranges(
            analyzer,
            proof_seed,
            &syntax,
            &env,
            &ranges,
            &mut syntax_cache,
            cancellation,
        );
        for index in indices {
            let PipelineValue::StructuralMatch(seed) = &rows[index].value else {
                unreachable!()
            };
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                decisions[index] = Decision::Open(open_pairs(seed, "cancelled"));
                continue;
            }
            if seed.facts.source_identity() != actual {
                decisions[index] = Decision::Open(open_pairs(seed, "snapshot_mismatch"));
                continue;
            }
            let mut open = Vec::new();
            let mut open_count = 0usize;
            let mut identical = false;
            let mut cancelled = false;
            let mut exhausted_after = None;
            let mut work = StandardIdentityBudget::standard();
            let left_ranges = captures(seed, left);
            let right_ranges = captures(seed, right);
            let root = syntax.tree().root_node();
            // Every comparison charges the budget, so the walk ends within the
            // budget's pair allowance. An identical pair found before it runs
            // out keeps the row; after it runs out no further pair is tried.
            let pairs = left_ranges
                .iter()
                .flat_map(|left_range| right_ranges.iter().map(move |right| (left_range, right)));
            for (pair, (left_range, right_range)) in pairs.enumerate() {
                if pair.is_multiple_of(PAIR_CANCELLATION_INTERVAL)
                    && cancellation.is_some_and(CancellationToken::is_cancelled)
                {
                    cancelled = true;
                    break;
                }
                let l = root
                    .named_descendant_for_byte_range(left_range.start_byte, left_range.end_byte)
                    .filter(|node| {
                        node.start_byte() == left_range.start_byte
                            && node.end_byte() == left_range.end_byte
                    });
                let r = root
                    .named_descendant_for_byte_range(right_range.start_byte, right_range.end_byte)
                    .filter(|node| {
                        node.start_byte() == right_range.start_byte
                            && node.end_byte() == right_range.end_byte
                    });
                let verdict = match (l, r) {
                    (Some(l), Some(r)) => compare_trees(
                        l,
                        r,
                        &ComparisonContext {
                            language: seed.language,
                            owner_region: seed.facts.node(seed.fact_match.node).range,
                            source: syntax.source(),
                            env: &env,
                            members: &proofs,
                            enclosing_binders: &[],
                        },
                        &mut work,
                    ),
                    // A capture without an exact node is still a pair the walk
                    // examined, so it is charged like a comparison.
                    _ => IdentityVerdict::Open(
                        work.charge_comparison()
                            .err()
                            .unwrap_or(IdentityOpenReason::MissingField),
                    ),
                };
                match verdict {
                    IdentityVerdict::Identical => {
                        identical = true;
                        break;
                    }
                    IdentityVerdict::Distinct => {}
                    IdentityVerdict::Open(IdentityOpenReason::ComparisonBudget) => {
                        exhausted_after = Some(pair);
                        break;
                    }
                    IdentityVerdict::Open(reason) => {
                        open_count += 1;
                        if open.len() < MAX_OPEN_PAIR_REASONS {
                            open.push(format!(
                                "{:?} vs {:?}: {:?}",
                                left_range, right_range, reason
                            ));
                        }
                    }
                }
            }
            decisions[index] = if identical {
                Decision::Keep
            } else if cancelled {
                Decision::Open(open_pairs(seed, "cancelled"))
            } else if open.is_empty() && exhausted_after.is_none() {
                Decision::Drop
            } else {
                // Keep the reason list unchanged until the cap hides pairs.
                if open_count > open.len() {
                    open.push(format!(
                        "{open_count} open pairs total; {} not listed",
                        open_count - open.len()
                    ));
                }
                if let Some(compared) = exhausted_after {
                    open.push(format!(
                        "identical-captures: comparison budget exhausted after {compared} of {} pairs",
                        left_ranges.len().saturating_mul(right_ranges.len())
                    ));
                }
                Decision::Open(open)
            };
        }
    }
    let mut output = Vec::new();
    let mut output_reservation = MemoryReservation::new(memory_budget.clone());
    let mut index_reservation = MemoryReservation::new(memory_budget.clone());
    let mut indexes = HashMap::default();
    let mut exhausted = false;
    for (row, decision) in rows.into_iter().zip(decisions) {
        if !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted) {
            break;
        }
        let decision = if cancellation.is_some_and(CancellationToken::is_cancelled) {
            let PipelineValue::StructuralMatch(seed) = &row.value else {
                unreachable!()
            };
            Decision::Open(open_pairs(seed, "cancelled"))
        } else {
            decision
        };
        match decision {
            Decision::Drop => continue,
            Decision::Open(reasons) => {
                let PipelineValue::StructuralMatch(seed) = &row.value else {
                    unreachable!()
                };
                push_diagnostic_with(diagnostics, || {
                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: DiagnosticOriginPaths::single_file(&seed.file),
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::IdenticalCapturesOpen,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: seed.language.config_label(),
                        message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!(
                                "identical-captures in {}: {:?}",
                                rel_path_string(&seed.file),
                                reasons
                            ),
                            format_args!("identical-captures in {}", rel_path_string(&seed.file)),
                            reasons.iter(),
                        ),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    })
                });
                continue;
            }
            Decision::Keep => {}
        }
        if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            budget.pipeline_rows,
            limits.max_pipeline_rows,
        )
        .try_allow(1)
        .is_err()
        {
            exhausted = true;
            break;
        }
        budget.pipeline_rows += 1;
        if let Some(instrumentation) = instrumentation.as_deref_mut() {
            instrumentation.relation_expansions =
                instrumentation.relation_expansions.saturating_add(1);
        }
        let traces = row.traces;
        if let Err(exceeded) = insert_pipeline_row_budgeted(
            &mut output,
            &mut indexes,
            row.value,
            traces,
            row.provenance_truncated,
            &mut output_reservation,
            &mut index_reservation,
            seed_cache,
        ) {
            push_memory_budget_diagnostic(diagnostics, exceeded, "identical_captures");
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
            exhausted = true;
            break;
        }
    }
    if let Some(instrumentation) = instrumentation {
        let index_bytes = indexes.capacity().saturating_mul(
            std::mem::size_of::<PipelineKey>().saturating_add(std::mem::size_of::<usize>()),
        );
        instrumentation.temporary_capacity_bytes_lower_bound =
            u64::try_from(index_bytes).unwrap_or(u64::MAX);
    }
    (output, output_reservation, exhausted, exhausted)
}

#[allow(clippy::too_many_arguments)]
fn apply_call_bindings_pipeline_step(
    analyzer: &dyn IAnalyzer,
    step: &QueryStep,
    rows: Vec<PipelineRow>,
    indexed_declarations: Option<&mut IndexedDeclarations>,
    call_cache: &mut CallTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    identity_request: call_binding::CallBindingIdentityRequest,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    reuse: &mut ReuseVerdict,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    let sink = call_cache.call_binding_receipts.clone();
    let mut captured = None;
    let diagnostics_before = diagnostics.len();
    let result = apply_call_bindings_pipeline_step_with_receipts(
        analyzer,
        step,
        rows,
        indexed_declarations,
        call_cache,
        occurrence_cache,
        environment_cache,
        identity_request,
        semantic,
        budget,
        limits,
        max_step_outputs,
        reuse,
        cancellation,
        diagnostics,
        instrumentation,
        memory_budget,
        seed_cache,
        sink.as_ref().map(|_| &mut captured),
    );
    if let Some(sink) = sink {
        let captured = captured.map(|(setup, requests)| {
            // A binding can report incomplete coverage without performing an
            // incomplete analyzer read (for example an absent formal layout).
            // Keep this structured producer result in the request union too.
            let (_, union) = brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                requests.replay(analyzer);
                for diagnostic in &diagnostics[diagnostics_before..] {
                    if diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                        && matches!(diagnostic.incompleteness, Incompleteness::Content)
                    {
                        analyzer.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(diagnostic.message.clone().into_boxed_str()));
                    }
                }
            });
            (setup, union)
        });
        sink.store(captured);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn apply_call_bindings_pipeline_step_with_receipts(
    analyzer: &dyn IAnalyzer,
    step: &QueryStep,
    rows: Vec<PipelineRow>,
    indexed_declarations: Option<&mut IndexedDeclarations>,
    call_cache: &mut CallTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    identity_request: call_binding::CallBindingIdentityRequest,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    reuse: &mut ReuseVerdict,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    mut receipts: Option<
        &mut Option<(
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
        )>,
    >,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    assert!(matches!(step, QueryStep::CallBindings));
    let rows = if let Some(owned) = &call_cache.owned_call_anchors {
        rows.into_iter()
            .filter(|row| {
                let PipelineValue::CallShape(value) = &row.value else {
                    unreachable!("call_bindings accepts only call-shape rows")
                };
                owned.contains(&value.report.outcome.file, value.report.outcome.range)
            })
            .collect::<Vec<_>>()
    } else {
        rows
    };
    #[cfg(any(test, feature = "test-support"))]
    if let Some(probe) = &call_cache.binding_candidate_probe {
        probe.record(rows.len());
    }

    // The preceding predicates already chose these call rows. Prefetch only
    // their callee ranges; resolving the rest of each file discards that work.
    if let Some(service) = semantic.as_ref() {
        let candidates = rows.iter().filter_map(|row| {
            let PipelineValue::CallShape(value) = &row.value else {
                unreachable!("call_bindings accepts only call-shape rows");
            };
            value
                .report
                .outcome
                .callee_range
                .map(|range| (value.report.outcome.file.clone(), range))
        });
        if let Some(receipts) = receipts.as_deref_mut() {
            *receipts = call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |memo| {
                    service.prefetch_call_bindings_with_receipts(memo, candidates)
                });
            if receipts.is_none() {
                return (Vec::new(), MemoryReservation::empty(), true, false);
            }
        } else if let Err(error) = call_cache
            .bindings
            .read_mut(&memo_attribution(analyzer), |memo| {
                service.prefetch_call_bindings(memo, candidates)
            })
        {
            push_diagnostic_with(diagnostics, || {
                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticProviderFailed,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: format!("call-target prefetch failed: {error}"),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                })
            });
            return (Vec::new(), MemoryReservation::empty(), true, false);
        }
    }

    let execute = || {
        let max_pipeline_rows = limits.max_pipeline_rows;
        let mut output = Vec::new();
        let mut output_reservation = MemoryReservation::new(memory_budget.clone());
        let mut index_reservation = MemoryReservation::new(memory_budget.clone());
        let mut indexes: HashMap<PipelineKey, usize> = HashMap::default();
        let mut exhausted = false;
        let mut instrumentation = instrumentation;
        let mut indexed_declarations = indexed_declarations;

        let mut current_caller_file: Option<ProjectFile> = None;
        'rows: for row in rows {
            if !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted) {
                break;
            }
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return (output, output_reservation, true, false);
            }

            let PipelineValue::CallShape(value) = &row.value else {
                unreachable!("call_bindings accepts only call-shape rows");
            };
            // Binding rows keep no artifact handle, so the previous caller
            // file's artifact is released before the next file loads.
            let caller_file = &value.report.outcome.file;
            if current_caller_file
                .as_ref()
                .is_some_and(|previous| previous != caller_file)
                && let Some(semantic) = semantic.as_mut()
            {
                semantic.release_unreferenced_artifacts();
            }
            if current_caller_file.as_ref() != Some(caller_file) {
                current_caller_file = Some(caller_file.clone());
            }
            if semantic.is_none()
                && !diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::SemanticWorkspaceRequired
                })
            {
                push_diagnostic_with(diagnostics, || {
                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: DiagnosticOriginPaths::Global,
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::SemanticWorkspaceRequired,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: "workspace",
                        message:
                            "call_bindings requires WorkspaceAnalyzer-backed dispatch services"
                                .to_string(),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    })
                });
            }
            let indexed = indexed_declarations
                .as_deref_mut()
                .expect("semantic declaration index exists");
            let refusal_subject_limit = call_cache.refusal_subject_limit;
            let expansions = call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |memo| {
                    call_binding::call_binding_expansions(
                        analyzer,
                        semantic.as_mut(),
                        indexed,
                        memo,
                        occurrence_cache,
                        environment_cache,
                        identity_request,
                        value,
                        cancellation,
                        refusal_subject_limit,
                        diagnostics,
                    )
                });

            if let Some(instrumentation) = instrumentation.as_deref_mut() {
                instrumentation.relation_expansions = instrumentation
                    .relation_expansions
                    .saturating_add(expansions.len());
            }
            let row_exhausted = semantic
                .as_ref()
                .is_some_and(|service| service.work().budget_exhausted);

            for expansion in expansions {
                if !expansion.budgeted
                    && brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                        budget.pipeline_rows,
                        max_pipeline_rows,
                    )
                    .try_allow(1)
                    .is_err()
                {
                    exhausted = true;
                    break 'rows;
                }
                if !expansion.budgeted {
                    budget.pipeline_rows += 1;
                }
                let key = expansion.value.key();
                let trace_count = retained_expansion_traces(
                    &row.traces,
                    indexes.get(&key).map(|&idx| &output[idx]),
                    None,
                );
                let traces = match link_expansion_traces(
                    memory_budget,
                    seed_cache,
                    row.traces[..trace_count].iter(),
                    step,
                    memory_accounting::query_step_heap_bytes(step),
                    expansion.trace,
                    None,
                ) {
                    Ok(traces) => traces,
                    Err(exceeded) => {
                        push_memory_budget_diagnostic(diagnostics, exceeded, "call_bindings");
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        exhausted = true;
                        break 'rows;
                    }
                };
                let path_evidence = expansion.call_path_evidence.or_else(|| {
                    (key == row.value.key())
                        .then(|| row.call_path_evidence.clone())
                        .flatten()
                });
                let tracked_bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
                    &expansion.value,
                    &traces,
                    &[],
                    path_evidence.as_ref(),
                );
                if let Err(exceeded) = merge_pipeline_row_budgeted(
                    &mut output,
                    &mut indexes,
                    PipelineRow {
                        value: expansion.value,
                        traces,
                        call_path_evidence: path_evidence,
                        provenance_truncated: row.provenance_truncated
                            || trace_count < row.traces.len(),
                        row_projection: Vec::new(),
                        tracked_bytes,
                    },
                    &mut output_reservation,
                    &mut index_reservation,
                    seed_cache,
                ) {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "call_bindings");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    exhausted = true;
                    break 'rows;
                }
            }
            if row_exhausted {
                exhausted = true;
                break;
            }
        }

        if let Some(instrumentation) = instrumentation {
            let index_bytes = indexes.capacity().saturating_mul(
                std::mem::size_of::<PipelineKey>().saturating_add(std::mem::size_of::<usize>()),
            );
            instrumentation.temporary_capacity_bytes_lower_bound =
                u64::try_from(index_bytes).unwrap_or(u64::MAX);
        }

        (output, output_reservation, exhausted, exhausted)
    };
    if let Some(receipts) = receipts {
        // Definition lookup is only the first part of binding construction.
        // Dispatch/formal-layout reads in the row loop belong to the same
        // request union, never to the shared setup partition.
        let (result, bindings) =
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                analyzer, execute,
            );
        if let Some((setup, requests)) = receipts.take() {
            let (_, union) =
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                    analyzer,
                    || {
                        requests.replay(analyzer);
                        bindings.replay(analyzer);
                    },
                );
            *receipts = Some((setup, union));
        }
        result
    } else {
        execute()
    }
}

/// The file a row carries for the `FileOf` step, if its kind has one.
///
/// This is a function, not one match arm per row kind inside
/// `apply_pipeline_step_general`: a debug build gives every arm its own stack
/// slots, and the arms together cost that frame about 60 KB (#11691).
fn file_of_pipeline_value(value: &PipelineValue) -> Option<&ProjectFile> {
    match value {
        PipelineValue::Semantic(SemanticPipelineValue::ProcedureReference(reference)) => {
            Some(&reference.file)
        }
        PipelineValue::Semantic(SemanticPipelineValue::ProgramPointReference(reference)) => {
            Some(&reference.procedure.file)
        }
        PipelineValue::Semantic(SemanticPipelineValue::ControlEdgeReference(reference)) => {
            Some(&reference.procedure.file)
        }
        PipelineValue::FailureHandlerState(value) => Some(&value.file),
        PipelineValue::BranchRelation(value) => Some(&value.file),
        PipelineValue::CppExpression(value) => Some(&value.file),
        PipelineValue::LoopRelation(value) => Some(&value.file),
        PipelineValue::StatementReachability(value) => Some(&value.file),
        PipelineValue::PendingCleanupFlow(value) => Some(&value.file),
        PipelineValue::StructuralMatch(seed) => Some(&seed.file),
        PipelineValue::Declaration(declaration) => Some(declaration.unit.source()),
        PipelineValue::AbsentMemberFinding(finding) => Some(finding.file()),
        PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)) => {
            Some(procedure.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(point)) => Some(point.file()),
        PipelineValue::Semantic(SemanticPipelineValue::ControlEdge(edge)) => Some(edge.file()),
        PipelineValue::Semantic(SemanticPipelineValue::TypestateFinding(finding)) => {
            Some(finding.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::TypestateWitness(witness)) => {
            Some(witness.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::FlowEndpoint(endpoint)) => {
            Some(endpoint.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::FlowWitness(witness)) => {
            Some(witness.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::AbsentMemberWitness(witness)) => {
            Some(witness.file())
        }
        PipelineValue::Semantic(SemanticPipelineValue::TaintFinding(finding)) => {
            Some(finding.file())
        }
        PipelineValue::ReferenceSite(site) => Some(&site.file),
        PipelineValue::CallSite(site) => Some(&site.0.file),
        PipelineValue::ExpressionSite(site) => Some(&site.call_site.0.file),
        PipelineValue::ReceiverAnalysis(value) | PipelineValue::MemberTargetAnalysis(value) => {
            Some(&value.report.site.file)
        }
        PipelineValue::DispatchOutcome(value) => Some(value.file()),
        PipelineValue::DispatchTarget(value) => Some(value.file()),
        PipelineValue::MemberFamily(value) => Some(value.file()),
        PipelineValue::MemberFamilyEdge(value) => Some(value.file()),
        PipelineValue::PythonHierarchyFact(value) => Some(value.file()),
        PipelineValue::ReceiverOutcome(value) => Some(&value.report.site.file),
        PipelineValue::CallableApplicability(value) => Some(&value.occurrence.file),
        PipelineValue::OverloadSelection(value) => Some(&value.occurrence.file),
        PipelineValue::CallableSignature(value) => Some(value.file()),
        PipelineValue::LiteralOccurrence(value) => Some(&value.file),
        PipelineValue::CallableMetrics(value) => Some(value.file()),
        PipelineValue::SignatureParameter(value) => Some(value.file()),
        PipelineValue::DecoratedParameter(value) => Some(&value.file),
        PipelineValue::CallShape(value) => Some(&value.report.outcome.file),
        PipelineValue::CallArgumentGroup(value) => Some(&value.shape.report.outcome.file),
        PipelineValue::CallArgument(value) => Some(&value.shape.report.outcome.file),
        PipelineValue::CallBinding(value) => Some(value.file()),
        PipelineValue::CallEffect(value) => Some(value.file()),
        PipelineValue::ProcedureEffect(value) => Some(value.file()),
        PipelineValue::ReceiverEvidence(value) => Some(&value.receiver.report.site.file),
        PipelineValue::PointsToCandidate(value) => Some(&value.file),
        PipelineValue::FieldWriteValue(value) => Some(&value.seed.file),
        PipelineValue::FieldWrite(value) => Some(&value.file),
        PipelineValue::FieldRead(value) => Some(&value.file),
        PipelineValue::Occurrence(value) => Some(value.file()),
        PipelineValue::LexicalScope(value) => Some(value.file()),
        PipelineValue::Binding(value) => Some(value.file()),
        PipelineValue::GenerationSite(value) => Some(value.file()),
        PipelineValue::Export(value) => Some(value.file()),
        PipelineValue::DeclarationState(value) => Some(value.file()),
        PipelineValue::QualifiedPath(value) => Some(&value.file),
        PipelineValue::PathSegment(value) => Some(&value.file),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_pipeline_step_general<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    workspace: Option<&'a WorkspaceAnalyzer>,
    access_mode: StructuralAccessMode,
    step: &QueryStep,
    diagnostic_relation_predicates: &[QueryRowPredicate],
    rows: Vec<PipelineRow>,
    input_reservation: &mut MemoryReservation,
    import_graph: Option<DirectImportAccess<'_>>,
    indexed_declarations: Option<&mut IndexedDeclarations>,
    reference_cache: &mut ReferenceTraversalCache,
    call_cache: &mut CallTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    materialization_cache: &mut materialization::MaterializationTraversalCache,
    edge_cache: &mut EdgeTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    control_relation_cache: &mut ControlRelationTraversalCache,
    branch_relation_cache: &mut BranchRelationTraversalCache,
    cpp_expression_cache: &mut HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppExpressionSourceFacts>,
    >,
    cpp_class_fact_cache: &mut HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppClassFactRows>,
    >,
    cpp_class_declaration_cache: &mut HashMap<
        ProjectFile,
        Arc<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>>,
    >,
    rust_marker_impls_cache: &mut rust_marker_impls::RustMarkerImplsCache,
    callable_metrics_cache: &mut HashMap<
        ProjectFile,
        Option<
            Vec<(
                CodeUnit,
                brokk_bifrost_core::analyzer::cognitive_complexity::CallableMetrics,
            )>,
        >,
    >,
    failure_handler_state_cache: &mut FailureHandlerStateCache,
    topology_cache: &mut TopologyTraversalCache,
    rewrite_path_cache: &mut RewritePathTraversalCache,
    path_cache: &mut PathTraversalCache,
    receiver_facts: &mut HashMap<ProjectFile, Arc<FileFacts>>,
    receiver_service_slot: &mut Option<ReceiverQueryService<'a>>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    input_incomplete: bool,
    compute_depth_bound_status: bool,
    depth_bound_status: &mut Option<DepthBoundStatus>,
    depth_answers: &mut Vec<units::BoundedCallAnswer>,
    access_failure: &mut Option<String>,
    reuse: &mut ReuseVerdict,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: PipelineOutputLimit,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    cache_profile: &mut Option<QueryCacheProfile>,
    instrumentation: Option<&mut QueryStepInstrumentation>,
    sink_sites: Option<&super::reached_sinks::ReachedSinkSites>,
    reaches_demand: Option<ReachesStepDemand<'_>>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
) -> (Vec<PipelineRow>, MemoryReservation, bool, bool) {
    let max_pipeline_rows = limits.max_pipeline_rows;
    let mut python_fact_diagnostics = PythonFactDiagnostics::new(diagnostics);
    let has_input_rows = !rows.is_empty();
    let dynamic_import_seed_files = (step == &QueryStep::ImportsOf).then(|| {
        let mut files = rows
            .iter()
            .filter_map(|row| match &row.value {
                PipelineValue::File(file) => Some(file.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        files.sort();
        files.dedup();
        files
    });
    let mut output = Vec::new();
    let mut output_reservation = MemoryReservation::new(memory_budget.clone());
    let mut index_reservation = MemoryReservation::new(memory_budget.clone());
    let mut python_import_site_cache = super::python_imports::PythonImportSiteCache::default();
    let mut python_commented_out_code_cache =
        super::python_commented_out_code::PythonCommentedOutCodeCache::default();
    let mut python_import_cycle_cache =
        super::python_import_cycles::PythonImportCycleCache::default();
    let mut configuration_absence_memo = configuration_absence::AbsenceStepMemo::default();
    let mut python_format_syntax_cache =
        super::python_format_issues::PythonFormatSyntaxCache::default();
    let mut indexes: HashMap<PipelineKey, usize> = HashMap::default();
    let mut unsupported_languages = BTreeSet::new();
    let mut semantic_omissions: BTreeMap<(Language, &'static str), usize> = BTreeMap::new();
    let mut receiver_diagnostics = ReceiverDiagnostics::new();
    // One per step execution, so every input row shares the member-form memo,
    // the charged files and the parsed syntax (#10229).
    let mut member_step = MemberFormStep::new(step);
    let mut procedure_reference_inventory = HashMap::default();
    let mut enclosing_declarations: HashMap<ProjectFile, EnclosingDeclarationIndex> =
        HashMap::default();
    // Every actual bound to one callee formal shares its answer; this step
    // carries one annotation type, so the callee declaration and formal key it.
    let mut formal_annotations: HashMap<
        (ProjectFile, usize, usize),
        decorator_binding::FormalAnnotationMatch,
    > = HashMap::default();
    let mut exhausted = false;
    let mut receiver_truncated = false;
    let mut filter_witnessed_candidate = false;
    let mut filter_selected_candidate = false;
    let receiver_service = if matches!(
        step,
        QueryStep::ReceiverTargets(_)
            | QueryStep::PointsTo(_)
            | QueryStep::MemberTargets(_)
            | QueryStep::ReceiverOutcome
            | QueryStep::ReceiverEvidence
    ) {
        if receiver_service_slot.is_none() {
            *receiver_service_slot = Some(workspace.map_or_else(
                || ReceiverQueryService::new(analyzer),
                ReceiverQueryService::from_workspace,
            ));
        }
        receiver_service_slot.as_ref()
    } else {
        None
    };
    if query_step_requires_semantic(step)
        && semantic.is_none()
        && !matches!(step, QueryStep::CallBindings)
    {
        if !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::SemanticWorkspaceRequired)
        {
            push_diagnostic_with(diagnostics, || {
                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticWorkspaceRequired,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "workspace",
                    message: format!(
                        "{} requires WorkspaceAnalyzer-backed semantic services",
                        step.label()
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                })
            });
        }
        return (Vec::new(), output_reservation, true, false);
    }
    // A loaded policy leaves a locator unresolved only where its plan selects
    // no analyzed file (#8854). With no input row there is nothing for the
    // identity to filter, so only a step that has rows needs the identity.
    if let QueryStep::ResolvedCall(filter) = step
        && has_input_rows
        && (filter.resolves_to.effective_identity().is_none()
            || filter
                .receiver_type
                .as_ref()
                .is_some_and(|receiver| !resolved_call_receiver_is_resolved(receiver)))
    {
        push_diagnostic_with(diagnostics, || {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::InvalidPlan,
            impact: CodeQueryDiagnosticImpact::Invalid,
            branch: Vec::new(),
            language: "workspace",
            message: "resolved_call contains a qualified locator or receiver family that was not resolved at a loaded-policy boundary"
                .to_owned(),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        })
        });
        return (Vec::new(), output_reservation, true, false);
    }
    if let QueryStep::ResolvedValue(filter) = step
        && ((has_input_rows && filter.resolves_to.effective_identity().is_none())
            || filter.proof != ResolvedCallProof::Exact)
    {
        push_diagnostic_with(diagnostics, || {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                ),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::InvalidPlan,
                impact: CodeQueryDiagnosticImpact::Invalid,
                branch: Vec::new(),
                language: "workspace",
                message: "resolved_value requires a loaded-policy identity and exact proof"
                    .to_owned(),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            })
        });
        return (Vec::new(), output_reservation, true, false);
    }
    let window_result_contract_artifacts = matches!(
        step,
        QueryStep::ResultContractCalls
            | QueryStep::CallResultContracts
            | QueryStep::CallResultObligations
            | QueryStep::ResultContractUses
            | QueryStep::ResultContractOperationUses
            | QueryStep::ResultContractFailureUses(_)
    ) && semantic
        .as_ref()
        .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_call_effect_artifacts = matches!(step, QueryStep::CallEffects)
        && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_result_subject_artifacts = matches!(step, QueryStep::ResultSubjectUses)
        && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_decorated_parameter_artifacts = matches!(step, QueryStep::DecoratorBindings(_))
        && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_procedure_producer =
        matches!(step, QueryStep::ProcedureOf | QueryStep::ProgramPointOf)
            && semantic
                .as_ref()
                .is_some_and(SemanticQueryContext::can_start_artifact_windows);
    let window_procedure_artifacts = window_procedure_producer
        || (!matches!(
            step,
            QueryStep::FileOf
                | QueryStep::Project(_)
                | QueryStep::Filter(_)
                | QueryStep::ValueFlow(_)
                | QueryStep::Taint(_)
                | QueryStep::Typestate(_)
                | QueryStep::StateEventsOf(_)
                | QueryStep::FlowRelationsOf(_)
                | QueryStep::GuardsOf
        ) && rows.iter().any(|row| {
            matches!(
                row.value,
                PipelineValue::Semantic(
                    SemanticPipelineValue::ProcedureReference(_)
                        | SemanticPipelineValue::ProgramPointReference(_)
                        | SemanticPipelineValue::ControlEdgeReference(_)
                )
            )
        }) && semantic
            .as_ref()
            .is_some_and(SemanticQueryContext::can_start_artifact_windows));
    let requested_step_outputs = max_step_outputs;
    // Grouping may visit a later input before an earlier one in another file.
    // Apply the authored output cap after restoring the original row order.
    let max_step_outputs = if window_procedure_artifacts {
        PipelineOutputLimit::Budget(max_pipeline_rows)
    } else {
        max_step_outputs
    };
    let window_semantic_artifacts = window_procedure_artifacts
        || window_call_effect_artifacts
        || window_result_contract_artifacts
        || window_result_subject_artifacts
        || window_decorated_parameter_artifacts;
    let mut rows = rows;
    let input_order = window_procedure_artifacts.then(|| {
        rows.iter()
            .enumerate()
            .map(|(index, row)| (row.value.key(), index))
            .collect::<HashMap<_, _>>()
    });
    let mut output_order: HashMap<PipelineKey, (usize, usize)> = HashMap::default();
    #[derive(Default)]
    struct UndecidedPredicateSites {
        details: BTreeSet<String>,
        sites: BTreeSet<String>,
    }
    let mut undecided_predicate_sites: BTreeMap<_, UndecidedPredicateSites> = BTreeMap::new();
    let window_result_contract_candidates = matches!(step, QueryStep::ResultContractCalls);
    let window_native_cpp_dispatch = matches!(step, QueryStep::CallResultObligations);
    let sort_result_contract_rows = window_result_contract_candidates
        || window_result_contract_artifacts
        || window_native_cpp_dispatch;
    let sort_artifact_rows = window_procedure_artifacts
        || window_call_effect_artifacts
        || sort_result_contract_rows
        || window_result_subject_artifacts
        || window_decorated_parameter_artifacts;
    let release_effect_file_windows = window_procedure_artifacts
        || window_call_effect_artifacts
        || sort_result_contract_rows
        || window_result_subject_artifacts;
    if sort_artifact_rows {
        rows.sort_by(|left, right| {
            semantic_artifact_window_file(&left.value, step)
                .cmp(&semantic_artifact_window_file(&right.value, step))
        });
    }
    let mut artifact_window_file: Option<ProjectFile> = None;
    let mut artifact_window_has_policy_row = false;
    let mut result_contract_file_prepared = false;
    let mut native_cpp_file_prepared = false;
    let mut instrumentation = instrumentation;

    let mut indexed_declarations = indexed_declarations;
    let mut call_depth_probe = CallDepthProbeInput::for_consumer(compute_depth_bound_status);
    // Dropped upstream seeds can hide a shorter path or a frontier target's
    // bounded membership, even when this traversal itself finishes.
    call_depth_probe.undecided = input_incomplete;
    if matches!(step, QueryStep::CallShape) {
        call_cache
            .bindings
            .read_mut(&memo_attribution(analyzer), |memo| {
                call_shape::prefetch_python_callees(
                    analyzer,
                    &rows,
                    // No more rows than the step can still emit.
                    max_step_outputs
                        .maximum()
                        .min(max_pipeline_rows.saturating_sub(budget.pipeline_rows)),
                    memo,
                    cancellation,
                )
            });
    }
    // Definition batches per file for this step's builtin rows (#14591).
    let mut builtin_definitions = matches!(step, QueryStep::PythonBuiltinIdentity).then(|| {
        python_rule_facts::PythonBuiltinDefinitions::for_rows(
            rows.iter().filter_map(|row| match &row.value {
                PipelineValue::Occurrence(value) => Some(&*value.row),
                _ => None,
            }),
            max_step_outputs
                .maximum()
                .min(max_pipeline_rows.saturating_sub(budget.pipeline_rows)),
            cancellation,
        )
    });
    let op_bytes = memory_accounting::query_step_heap_bytes(step);
    let mut rows = rows.into_iter();
    // The strongest absent-member tier is known only after equal findings
    // from every procedure root have merged below.
    let merge_absent_member_findings_before_filter = matches!(step, QueryStep::AbsentMember(_));
    'rows: while let Some(mut row) = rows.next() {
        if !merge_absent_member_findings_before_filter
            && !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted)
        {
            call_depth_probe.undecided = true;
            break;
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            if window_semantic_artifacts {
                semantic
                    .as_mut()
                    .expect("windowed semantic context exists")
                    .release_artifact_window();
                flow_state_cache.release_file_window();
                control_relation_cache.release_file_window();
            }
            if release_effect_file_windows {
                call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |effects| {
                        effects.release_file_window()
                    });
            }
            if let Some(semantic) = semantic.as_mut() {
                semantic.release_definition_operations();
            }
            reuse.join_in(member_step.reuse);
            reuse.join_in(python_import_site_cache.reuse);
            return (output, output_reservation, true, receiver_truncated);
        }
        let mut opened_result_contract_file = false;
        if sort_artifact_rows {
            let file = semantic_artifact_window_file(&row.value, step)
                .expect("windowed steps accept only artifact-backed rows");
            if artifact_window_file.as_ref() != Some(file) {
                if artifact_window_file.is_some() {
                    if window_semantic_artifacts {
                        if artifact_window_has_policy_row {
                            semantic
                                .as_mut()
                                .expect("windowed semantic context exists")
                                .retain_artifact_window_dependencies();
                        }
                        semantic
                            .as_mut()
                            .expect("windowed semantic context exists")
                            .release_artifact_window();
                        flow_state_cache.release_file_window();
                        control_relation_cache.release_file_window();
                    }
                    if window_call_effect_artifacts
                        || window_result_contract_artifacts
                        || window_result_contract_candidates
                        || window_native_cpp_dispatch
                        || window_result_subject_artifacts
                    {
                        call_cache
                            .effects
                            .read_mut(&memo_attribution(analyzer), |effects| {
                                effects.release_file_window()
                            });
                    }
                }
                artifact_window_file = Some(file.clone());
                artifact_window_has_policy_row = false;
                result_contract_file_prepared = false;
                native_cpp_file_prepared = false;
                opened_result_contract_file = window_result_contract_candidates;
                if window_semantic_artifacts {
                    semantic
                        .as_mut()
                        .expect("windowed semantic context exists")
                        .start_artifact_window(file.clone());
                }
            }
        }
        if let Some(instrumentation) = instrumentation.as_deref_mut() {
            instrumentation.rows_visited = instrumentation.rows_visited.saturating_add(1);
        }
        if let QueryStep::Project(columns) = step {
            let prior = std::mem::take(&mut row.row_projection);
            row.row_projection = columns
                .iter()
                .map(|column| QueryRowProjectionColumn {
                    source: prior
                        .iter()
                        .find(|prior| prior.name == column.source)
                        .map_or_else(|| column.source.clone(), |prior| prior.source.clone()),
                    name: column.name.clone(),
                })
                .collect();
            if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                budget.pipeline_rows,
                max_pipeline_rows,
            )
            .try_allow(1)
            .is_err()
            {
                exhausted = true;
                break;
            }
            budget.pipeline_rows += 1;
            match retain_row_local_step(
                row,
                step,
                op_bytes,
                input_reservation,
                &mut output_reservation,
                memory_budget,
                seed_cache,
            ) {
                Ok(row) => output.push(row),
                Err(exceeded) => {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    exhausted = true;
                    break;
                }
            }
            continue;
        }
        if let QueryStep::Filter(predicates) = step {
            let withheld_rows_path = || {
                if predicates
                    .iter()
                    .any(|predicate| predicate_reads_occurrence_target(&row, predicate))
                {
                    return None;
                }
                super::attributed_rows_path(code_row_file(&row.value))
            };
            match row_predicates_match(analyzer, &row, predicates) {
                Ok(RowPredicateMatch::NoMatch) => {
                    release_input_row(row, input_reservation);
                    continue;
                }
                Ok(RowPredicateMatch::Match) => {}
                Ok(RowPredicateMatch::Undecided(reasons)) => {
                    let public = scalar_projection::PipelineScalarRow::new(analyzer, &row);
                    let path = rel_path_string(code_row_file(&row.value));
                    let Some(CodeQueryRowScalarRef::StableId(id)) = public
                        .field("id")
                        .expect("every typed row registers its identity")
                    else {
                        unreachable!("every typed row has a stable identity")
                    };
                    let range = public.predicate_range().map(|range| {
                        (
                            range.start_line,
                            range.start_column,
                            range.end_line,
                            range.end_column,
                        )
                    });
                    let origin_path = attributed_rows_path(code_row_file(&row.value));
                    let withheld_rows_path = withheld_rows_path();
                    for reason in reasons {
                        let group = undecided_predicate_sites
                            .entry((
                                reason.ordinal,
                                reason.field,
                                path.clone(),
                                withheld_rows_path.clone(),
                                origin_path.clone(),
                            ))
                            .or_default();
                        group.details.insert(reason.detail);
                        group
                            .sites
                            .insert(format!("{id} at {range:?}, actual={:?}", reason.sentinel));
                    }
                    release_input_row(row, input_reservation);
                    continue;
                }
                Err(message) => {
                    exhausted = true;
                    push_diagnostic_with(diagnostics, || {
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::single_file(code_row_file(
                                &row.value,
                            )),
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: Default::default(),
                            call_relation_facts: None,
                            uses_omissions: Vec::new(),
                            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                            related: Vec::new(),
                            source: None,
                            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                            impact: CodeQueryDiagnosticImpact::Incomplete,
                            branch: Vec::new(),
                            language: "workspace",
                            message: format!("filter could not read typed row evidence: {message}"),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: withheld_rows_path(),
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        })
                    });
                    release_input_row(row, input_reservation);
                    continue;
                }
            }
            if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                budget.pipeline_rows,
                max_pipeline_rows,
            )
            .try_allow(1)
            .is_err()
            {
                exhausted = true;
                break;
            }
            budget.pipeline_rows += 1;
            match retain_row_local_step(
                row,
                step,
                op_bytes,
                input_reservation,
                &mut output_reservation,
                memory_budget,
                seed_cache,
            ) {
                Ok(row) => output.push(row),
                Err(exceeded) => {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    exhausted = true;
                    break;
                }
            }
            continue;
        }
        if query_step_requires_semantic(step)
            && semantic
                .as_mut()
                .is_some_and(|semantic| !semantic_row_seed_generations_current(semantic, &row))
        {
            release_input_row(row, input_reservation);
            continue;
        }
        let original_key = row.value.key();
        if step != &QueryStep::FileOf {
            let loaded = match &row.value {
                PipelineValue::Semantic(SemanticPipelineValue::ProcedureReference(reference)) => {
                    Some(
                        semantic
                            .as_mut()
                            .expect("semantic context exists")
                            .resolve_procedure_reference(reference)
                            .map(|value| SemanticPipelineValue::Procedure(Box::new(value))),
                    )
                }
                PipelineValue::Semantic(SemanticPipelineValue::ProgramPointReference(
                    reference,
                )) => Some(
                    semantic
                        .as_mut()
                        .expect("semantic context exists")
                        .resolve_point_reference(reference)
                        .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value))),
                ),
                PipelineValue::Semantic(SemanticPipelineValue::ControlEdgeReference(reference)) => {
                    Some(
                        semantic
                            .as_mut()
                            .expect("semantic context exists")
                            .resolve_edge_reference(reference)
                            .map(|value| SemanticPipelineValue::ControlEdge(Box::new(value))),
                    )
                }
                _ => None,
            };
            if let Some(loaded) = loaded {
                let Some(loaded) = loaded else {
                    if semantic
                        .as_ref()
                        .is_some_and(|context| context.work().budget_exhausted)
                    {
                        exhausted = true;
                        break;
                    }
                    release_input_row(row, input_reservation);
                    continue;
                };
                row.value = PipelineValue::Semantic(loaded);
            }
        }
        if matches!(step, QueryStep::ResultContractCalls) {
            let PipelineValue::CallShape(shape) = &row.value else {
                unreachable!("result_contract_calls accepts only call-shape rows");
            };
            let file = &shape.report.outcome.file;
            if opened_result_contract_file || !result_contract_file_prepared {
                let mut file_shapes = Vec::new();
                file_shapes.push(shape);
                file_shapes.extend(
                    rows.as_slice()
                        .iter()
                        .take_while(|candidate| {
                            matches!(
                                &candidate.value,
                                PipelineValue::CallShape(candidate_shape)
                                    if candidate_shape.report.outcome.file == *file
                            )
                        })
                        .map(|candidate| {
                            let PipelineValue::CallShape(candidate_shape) = &candidate.value else {
                                unreachable!("result_contract_calls accepts only call-shape rows");
                            };
                            candidate_shape
                        }),
                );
                call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        effects::prepare_result_contract_call_lookups(
                            analyzer,
                            memo,
                            limits,
                            cancellation,
                            &file_shapes,
                        )
                    });
                result_contract_file_prepared = true;
            }
        }
        if matches!(step, QueryStep::CallResultObligations) && !native_cpp_file_prepared {
            let PipelineValue::CallShape(shape) = &row.value else {
                unreachable!("call_result_obligations accepts only call-shape rows");
            };
            let file = &shape.report.outcome.file;
            let mut file_shapes = Vec::new();
            file_shapes.push(shape);
            file_shapes.extend(
                rows.as_slice()
                    .iter()
                    .take_while(|candidate| {
                        matches!(
                            &candidate.value,
                            PipelineValue::CallShape(candidate_shape)
                                if candidate_shape.report.outcome.file == *file
                        )
                    })
                    .map(|candidate| {
                        let PipelineValue::CallShape(candidate_shape) = &candidate.value else {
                            unreachable!("call_result_obligations accepts only call-shape rows");
                        };
                        candidate_shape
                    }),
            );
            call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::prepare_native_cpp_dispatches(
                        analyzer,
                        memo,
                        limits,
                        cancellation,
                        &file_shapes,
                    )
                });
            native_cpp_file_prepared = true;
        }
        let mut row_exhausted = false;
        if let (PipelineValue::StructuralMatch(seed), QueryStep::KeyedReadValue(filter)) =
            (&row.value, step)
        {
            let range = seed.facts.node(seed.fact_match.node).range;
            let request_filter = RuntimeKeyedReadFilter {
                runtime: filter.runtime.clone(),
                global: filter.global.clone(),
                container: filter.container.clone(),
                property: match filter.key.as_ref() {
                    Some(crate::query::KeyedReadKeySelector::ExactProperty(property)) => {
                        Some(property.clone())
                    }
                    _ => None,
                },
                index: match filter.key.as_ref() {
                    Some(crate::query::KeyedReadKeySelector::ExactIndex(index)) => Some(*index),
                    _ => None,
                },
                key_kind: filter.key.as_ref().and_then(|key| match key {
                    crate::query::KeyedReadKeySelector::StaticProperty => {
                        Some(RuntimeKeyedReadKeyKind::StaticProperty)
                    }
                    crate::query::KeyedReadKeySelector::StaticIndexRange { .. } => {
                        Some(RuntimeKeyedReadKeyKind::StaticIndex)
                    }
                    crate::query::KeyedReadKeySelector::ExactProperty(_)
                    | crate::query::KeyedReadKeySelector::ExactIndex(_) => None,
                }),
                index_min: match filter.key.as_ref() {
                    Some(crate::query::KeyedReadKeySelector::StaticIndexRange { min, .. }) => *min,
                    _ => None,
                },
                index_max: match filter.key.as_ref() {
                    Some(crate::query::KeyedReadKeySelector::StaticIndexRange { max, .. }) => *max,
                    _ => None,
                },
                pristine_input: filter.pristine_input,
            };
            let (result, interrupted) = match semantic.as_mut() {
                None => {
                    push_diagnostic_with(diagnostics, || {
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: DiagnosticOriginPaths::Global,
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::SemanticWorkspaceRequired,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: "workspace",
                        message:
                            "keyed_read_value requires WorkspaceAnalyzer-backed semantic services"
                                .to_owned(),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    })
                    });
                    (RuntimeKeyedReadResult::default(), true)
                }
                Some(semantic) => {
                    match semantic.runtime_keyed_read_at_source(&seed.file, range, &request_filter)
                    {
                        Ok(outcome) => match outcome {
                            SemanticOutcome::Complete { value, .. } => (value, false),
                            SemanticOutcome::Unproven { partial: value, .. } => (value, true),
                            SemanticOutcome::Cancelled { partial, .. }
                            | SemanticOutcome::ExceededBudget { partial, .. } => {
                                (partial.unwrap_or_default(), true)
                            }
                            SemanticOutcome::Ambiguous { candidates, .. } => (candidates, true),
                            SemanticOutcome::Unknown { partial, .. }
                            | SemanticOutcome::Unsupported { partial, .. } => {
                                (partial.unwrap_or_default(), true)
                            }
                        },
                        Err(error) => {
                            // Provider errors are operational failures, rather than an
                            // impossible state. Retain the mandatory terminal row and
                            // route the typed failure through the normal diagnostic and
                            // truncation plumbing so it cannot be mistaken for a clean
                            // empty keyed-read relation.
                            push_diagnostic_with(diagnostics, || {
                                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                                    origin_paths: DiagnosticOriginPaths::Global,
                                    ambiguity_sites: Vec::new(),
                                    has_non_utf8_refusal: false,
                                    refusal_sites: Default::default(),
                                    call_relation_facts: None,
                                    uses_omissions: Vec::new(),
                                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                                    ),
                                    related: Vec::new(),
                                    source: None,
                                    code: CodeQueryDiagnosticCode::SemanticProviderFailed,
                                    impact: CodeQueryDiagnosticImpact::Incomplete,
                                    branch: Vec::new(),
                                    language: "workspace",
                                    message: format!("runtime keyed-read analysis failed: {error}"),
                                    exhausted_roots: Vec::new(),
                                    withheld_rows_path: None,
                                    step_index: None,
                                    step_op: None,
                                    no_rows_reason: None,
                                    cause_codes: Vec::new(),
                                })
                            });
                            (RuntimeKeyedReadResult::default(), true)
                        }
                    }
                }
            };
            let terminal_required =
                interrupted || result.conclusive_exclusion || !result.limitations.is_empty();
            let mut expansions = result
                .endpoints
                .into_iter()
                .filter(|endpoint| keyed_endpoint_matches_seed(seed, endpoint))
                .enumerate()
                .map(|(ordinal, endpoint)| PipelineExpansion {
                    value: PipelineValue::RuntimeKeyedReadValue(Box::new(RuntimeKeyedReadValue {
                        file: seed.file.clone(),
                        range: endpoint.expression,
                        endpoint: Some(endpoint),
                        limitations: result.limitations.clone(),
                        conclusive_exclusion: result.conclusive_exclusion,
                        ordinal,
                    })),
                    trace: vec![],
                    call_path_evidence: None,
                    budgeted: false,
                })
                .collect::<Vec<_>>();
            if expansions.is_empty() && terminal_required {
                expansions.push(PipelineExpansion {
                    value: PipelineValue::RuntimeKeyedReadValue(Box::new(RuntimeKeyedReadValue {
                        file: seed.file.clone(),
                        range,
                        endpoint: None,
                        limitations: result.limitations,
                        conclusive_exclusion: result.conclusive_exclusion,
                        ordinal: 0,
                    })),
                    trace: vec![],
                    call_path_evidence: None,
                    budgeted: false,
                });
            }
            if expansions.is_empty() {
                release_input_row(row, input_reservation);
                continue;
            }
            for expansion in expansions {
                // This derived relation is handled before the generic
                // expansion loop below, so apply the same row and output
                // caps here. A keyed read may produce one endpoint per
                // source observation; allowing it to bypass either cap
                // makes a policy query appear complete after exhausting the
                // shared pipeline budget.
                if !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted) {
                    exhausted = true;
                    break 'rows;
                }
                if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                    budget.pipeline_rows,
                    max_pipeline_rows,
                )
                .try_allow(1)
                .is_err()
                {
                    exhausted = true;
                    break 'rows;
                }
                budget.pipeline_rows = budget.pipeline_rows.saturating_add(1);
                if let Err(exceeded) = insert_pipeline_row_budgeted(
                    &mut output,
                    &mut indexes,
                    expansion.value,
                    row.traces
                        .iter()
                        .take(MAX_PROVENANCE_TRACES)
                        .cloned()
                        .collect(),
                    row.provenance_truncated,
                    &mut output_reservation,
                    &mut index_reservation,
                    seed_cache,
                ) {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    exhausted = true;
                    break 'rows;
                }
            }
            row_exhausted |= interrupted;
            if row_exhausted {
                exhausted = true;
                break 'rows;
            }
            release_input_row(row, input_reservation);
            continue;
        }
        if let (
            PipelineValue::StructuralMatch(_),
            QueryStep::ReceiverTargets(filter)
            | QueryStep::PointsTo(filter)
            | QueryStep::MemberTargets(filter),
        ) = (&row.value, step)
            && filter.capture.is_some()
        {
            let operation = receiver_operation(step);
            for trace in &row.traces {
                if !max_step_outputs.allows_next(output.len(), reuse, &mut exhausted) {
                    break;
                }
                let (ranges, input) =
                    structural_receiver_ranges(&trace.seed, operation, filter.capture.as_deref());
                let mut trace_exhausted = false;
                let expansions = receiver_analysis_expansions(
                    receiver_service
                        .as_ref()
                        .expect("receiver query service exists for receiver steps"),
                    analyzer,
                    operation,
                    &trace.seed.file,
                    Some(&trace.seed.facts),
                    ranges,
                    input,
                    filter.capture.clone(),
                    budget,
                    limits,
                    receiver_budget_override,
                    max_step_outputs.saturating_sub(output.len()),
                    cancellation,
                    &mut receiver_diagnostics,
                    &mut member_step,
                    &mut trace_exhausted,
                    &mut receiver_truncated,
                );
                if let Some(instrumentation) = instrumentation.as_deref_mut() {
                    instrumentation.relation_expansions = instrumentation
                        .relation_expansions
                        .saturating_add(expansions.len());
                }
                for expansion in expansions {
                    let trace_count = retained_expansion_traces(
                        std::slice::from_ref(trace),
                        indexes.get(&expansion.value.key()).map(|&idx| &output[idx]),
                        None,
                    );
                    let result = link_expansion_traces(
                        memory_budget,
                        seed_cache,
                        std::slice::from_ref(trace)[..trace_count].iter(),
                        step,
                        op_bytes,
                        expansion.trace,
                        None,
                    )
                    .and_then(|traces| {
                        insert_pipeline_row_budgeted(
                            &mut output,
                            &mut indexes,
                            expansion.value,
                            traces,
                            row.provenance_truncated || trace_count == 0,
                            &mut output_reservation,
                            &mut index_reservation,
                            seed_cache,
                        )
                    });
                    if let Err(exceeded) = result {
                        push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        exhausted = true;
                        break 'rows;
                    }
                }
                if trace_exhausted {
                    exhausted = true;
                    break 'rows;
                }
            }
            release_input_row(row, input_reservation);
            continue;
        }
        let mut control_expansions = None;
        let mut control_expansion_subject = None;
        let expansions = match (&row.value, step) {
            (PipelineValue::ConfigurationFact(value), QueryStep::ConfigurationAbsence(filter)) => {
                configuration_absence::expansions(
                    value,
                    filter,
                    &mut configuration_absence_memo,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CaptureAnchor(capture)) => {
                let expansions = capture_anchor_matches(&seed.fact_match, &seed.facts, capture)
                    .into_iter()
                    .map(|fact_match| {
                        let mut anchored = (**seed).clone();
                        anchored.fact_match = fact_match;
                        pipeline_expansion(PipelineValue::StructuralMatch(Arc::new(anchored)))
                    })
                    .collect::<Vec<_>>();
                // An alternative may match without binding this optional capture.
                expansions
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::StatementFacts(kind)) => {
                statement_facts::statement_fact_expansions(
                    workspace,
                    analyzer,
                    semantic,
                    seed,
                    *kind,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppFacts(kind)) => {
                cpp_class_facts::cpp_class_fact_expansions(
                    analyzer,
                    cpp_class_fact_cache,
                    cpp_class_declaration_cache,
                    token,
                    seed,
                    *kind,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonImportSite) => {
                python_import_site_cache
                    .site_for_match(analyzer, environment_cache, token, seed, cancellation)
                    .map_or_else(Vec::new, |python_import| {
                        let mut enriched = (**seed).clone();
                        enriched.python_import = Some(python_import);
                        vec![pipeline_expansion(PipelineValue::StructuralMatch(
                            Arc::new(enriched),
                        ))]
                    })
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonCommentedOutCode) => {
                python_commented_out_code_cache.expansions_for_match(seed)
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonImportCycles) => {
                python_import_site_cache
                    .site_for_match(analyzer, environment_cache, token, seed, cancellation)
                    .map_or_else(Vec::new, |mut python_import| {
                        let mut context = super::python_import_cycles::PythonImportCycleContext {
                            analyzer,
                            access_mode,
                            budget,
                            access_failure,
                            limits,
                            cancellation,
                            reuse,
                        };
                        super::python_import_cycles::annotate_import_site(
                            &mut context,
                            &seed.file,
                            &mut python_import,
                            &mut python_import_cycle_cache,
                            diagnostics,
                        );
                        let mut enriched = (**seed).clone();
                        enriched.python_import = Some(python_import);
                        vec![pipeline_expansion(PipelineValue::StructuralMatch(
                            Arc::new(enriched),
                        ))]
                    })
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonComparisonConstants) => {
                super::python_comparisons::comparison_constants_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonComparisonUsingIs) => {
                super::python_comparisons::comparison_using_is_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::PythonComparisonUsingIsNonPortable,
            ) => super::python_comparisons::comparison_using_is_non_portable_expansions(
                analyzer,
                environment_cache,
                seed,
                cancellation,
                diagnostics,
            ),
            (PipelineValue::StructuralMatch(seed), QueryStep::IdenticalOperands) => {
                super::python_comparisons::identical_operands_expansions(
                    analyzer,
                    occurrence_cache,
                    environment_cache,
                    seed,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonMissingSelf) => {
                super::python_comparisons::python_missing_self_expansions(
                    analyzer,
                    occurrence_cache,
                    environment_cache,
                    seed,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::JsxAttributeValue(filter)) => {
                jsx::jsx_attribute_value_expansions(analyzer, seed, filter, diagnostics)
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::ProcedureOf)
                if crate::analyzer::common::language_for_file(&seed.file) == Language::Python =>
            {
                let declaration =
                    exact_callable_declaration_value(analyzer, seed, &mut enclosing_declarations);
                procedure_reference_expansions(
                    semantic
                        .as_mut()
                        .expect("procedure inventory requires semantic services"),
                    &mut procedure_reference_inventory,
                    &seed.file,
                    seed_range(seed),
                    declaration
                        .as_ref()
                        .map(|declaration| declaration.unit.terminal_name()),
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::ProcedureOf)
                if crate::analyzer::common::language_for_file(declaration.unit.source())
                    == Language::Python =>
            {
                procedure_reference_expansions(
                    semantic
                        .as_mut()
                        .expect("procedure inventory requires semantic services"),
                    &mut procedure_reference_inventory,
                    declaration.unit.source(),
                    declaration.range,
                    Some(declaration.unit.terminal_name()),
                )
            }
            (value, QueryStep::FileOf) if let Some(file) = file_of_pipeline_value(value) => {
                vec![pipeline_expansion(PipelineValue::File(file.clone()))]
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::ProcedureOf) => {
                let declaration =
                    exact_callable_declaration_value(analyzer, seed, &mut enclosing_declarations);
                let file_local_completeness =
                    super::execution::is_strictly_file_local_procedure_language(seed.language);
                let semantic = semantic
                    .as_mut()
                    .expect("CFG query service exists for semantic steps");
                let procedures = match declaration {
                    Some(declaration) => semantic.procedure_of_declaration_with_completeness(
                        &declaration,
                        file_local_completeness,
                    ),
                    None => {
                        semantic.procedure_of_match_with_completeness(seed, file_local_completeness)
                    }
                };
                procedures
                    .into_iter()
                    .map(|value| SemanticPipelineValue::Procedure(Box::new(value)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::ProgramPointOf) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .program_point_of_match(seed)
                .into_iter()
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (PipelineValue::Declaration(declaration), QueryStep::ProcedureOf) => {
                let language =
                    crate::analyzer::common::language_for_file(declaration.unit.source());
                let file_local_completeness =
                    super::execution::is_strictly_file_local_procedure_language(language);
                semantic
                    .as_mut()
                    .expect("CFG query service exists for semantic steps")
                    .procedure_of_declaration_with_completeness(
                        declaration,
                        file_local_completeness,
                    )
                    .into_iter()
                    .map(|value| SemanticPipelineValue::Procedure(Box::new(value)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::Callees(filter),
            ) => {
                // Callback procedure edges currently apply one hop, not the requested depth.
                // Their bounded membership cannot certify a declaration frontier.
                call_depth_probe.undecided = true;
                semantic
                    .as_mut()
                    .expect("callback call traversal requires semantic services")
                    .cfg()
                    .callback_invocation_edges(
                        procedure,
                        max_step_outputs.saturating_sub(output.len()),
                    )
                    .into_iter()
                    .filter(|edge| edge.callback_invocation)
                    .filter(|edge| match filter.proof {
                        None => true,
                        Some(proof) => {
                            let expected = match proof {
                                crate::analyzer::usages::UsageProof::Proven => "proven",
                                crate::analyzer::usages::UsageProof::Unproven => "unproven",
                            };
                            edge.proof.label() == expected
                        }
                    })
                    .map(|edge| SemanticPipelineValue::Procedure(Box::new(edge.target)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ProcedureReturnProfile,
            ) => procedure_return_profile::procedure_return_profile_expansions(
                analyzer,
                environment_cache,
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::TupleReturnGroups,
            ) => python_rule_facts::tuple_return_group_expansions(
                analyzer,
                environment_cache,
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ProgramPointById { id },
            ) => semantic
                .as_mut()
                .expect("point-ID selection requires semantic services")
                .cfg()
                .program_point_by_id(procedure, id)
                .into_iter()
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::CfgEntry,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .entry(procedure)
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .into_iter()
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::CfgExits,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .exits(procedure)
                .into_iter()
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(point)),
                QueryStep::CfgSuccessorEdges,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .successor_edges(point, max_step_outputs.saturating_sub(output.len()))
                .into_iter()
                .map(|value| SemanticPipelineValue::ControlEdge(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(point)),
                QueryStep::CfgPredecessorEdges,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .predecessor_edges(point, max_step_outputs.saturating_sub(output.len()))
                .into_iter()
                .map(|value| SemanticPipelineValue::ControlEdge(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::ControlEdge(edge)),
                QueryStep::CfgEdgeSource,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .edge_source(edge)
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .into_iter()
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::ControlEdge(edge)),
                QueryStep::CfgEdgeTarget,
            ) => semantic
                .as_mut()
                .expect("CFG query service exists for semantic steps")
                .cfg()
                .edge_target(edge)
                .map(|value| SemanticPipelineValue::ProgramPoint(Box::new(value)))
                .map(PipelineValue::Semantic)
                .into_iter()
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::Typestate(traversal),
            ) => semantic
                .as_mut()
                .expect("typestate query service exists for semantic steps")
                .typestate_findings(procedure, &traversal.protocol_ref)
                .into_iter()
                .map(|value| SemanticPipelineValue::TypestateFinding(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (PipelineValue::StructuralMatch(seed), QueryStep::RustMarkerImplsOf) => {
                let declaration =
                    enclosing_declaration_value(analyzer, seed, &mut enclosing_declarations).0;
                match declaration {
                    Some(declaration) => rust_marker_impls::expansions(
                        analyzer,
                        rust_marker_impls_cache,
                        &declaration.unit,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                    ),
                    None => Vec::new(),
                }
            }
            (PipelineValue::Declaration(declaration), QueryStep::RustMarkerImplsOf) => {
                rust_marker_impls::expansions(
                    analyzer,
                    rust_marker_impls_cache,
                    &declaration.unit,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::RustPointerFindings,
            ) => semantic
                .as_mut()
                .expect("Rust pointer provenance service exists for semantic steps")
                .rust_pointer_findings(procedure)
                .into_iter()
                .map(Box::new)
                .map(SemanticPipelineValue::RustPointerFinding)
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ClassSet,
            ) => semantic
                .as_mut()
                .expect("class-set query service exists for semantic steps")
                .class_set_rows(procedure)
                .into_iter()
                .map(Box::new)
                .map(PipelineValue::ClassSetRow)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::PythonIteratorReturnProtocol,
            ) => {
                let class_sets = semantic
                    .as_mut()
                    .expect("iterator return query service exists for semantic steps")
                    .python_iterator_return_sets(procedure);
                python_rule_facts::iterator_return_protocol_expansions(
                    analyzer,
                    environment_cache,
                    workspace,
                    &class_sets,
                    cancellation,
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::AbsentMember(_),
            ) => semantic
                .as_mut()
                .expect("absent-member query service exists for semantic steps")
                .absent_member_findings(procedure)
                .into_iter()
                .map(Box::new)
                .map(PipelineValue::AbsentMemberFinding)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ValueFlow(traversal),
            ) => semantic
                .as_mut()
                .expect("value-flow query service exists for semantic steps")
                .value_flow_endpoints(
                    procedure,
                    &traversal.plan_ref,
                    max_step_outputs.saturating_sub(output.len()),
                )
                .into_iter()
                .map(|endpoint| SemanticPipelineValue::FlowEndpoint(Box::new(endpoint)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::Taint(traversal),
            ) => semantic
                .as_mut()
                .expect("taint projection service exists for semantic steps")
                .taint_findings(
                    procedure,
                    &traversal.taint_ref,
                    max_step_outputs.saturating_sub(output.len()),
                )
                .into_iter()
                .map(|finding| SemanticPipelineValue::TaintFinding(Box::new(finding)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::TypestateFinding(finding)),
                QueryStep::Witness(traversal),
            ) => {
                let (witnesses, truncated_count) = finding.witnesses(
                    workspace.expect("typestate findings require a workspace"),
                    traversal,
                    limits.typestate,
                );
                semantic
                    .as_mut()
                    .expect("typestate witness projection retains its semantic context")
                    .typestate_witness_truncated(truncated_count);
                witnesses
                    .into_iter()
                    .map(|value| SemanticPipelineValue::TypestateWitness(Box::new(value)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::FlowEndpoint(endpoint)),
                QueryStep::Witness(traversal),
            ) => semantic
                .as_mut()
                .expect("value-flow witness projection retains its semantic context")
                .value_flow_witnesses(endpoint, traversal)
                .into_iter()
                .map(|value| SemanticPipelineValue::FlowWitness(Box::new(value)))
                .map(PipelineValue::Semantic)
                .map(pipeline_expansion)
                .collect(),
            (PipelineValue::AbsentMemberFinding(finding), QueryStep::Witness(traversal)) => {
                semantic
                    .as_mut()
                    .expect("absent-member witness projection retains its semantic context")
                    .absent_member_witnesses(finding, traversal)
                    .into_iter()
                    .map(|value| SemanticPipelineValue::AbsentMemberWitness(Box::new(value)))
                    .map(PipelineValue::Semantic)
                    .map(pipeline_expansion)
                    .collect()
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::EnclosingDecl) => {
                let (enclosing, projection_omitted) =
                    enclosing_declaration_value(analyzer, seed, &mut enclosing_declarations);
                if projection_omitted {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &CodeUnit::file_scope(seed.file.clone()),
                        "a real declaration in the seed file had no exact indexed range",
                    );
                    row_exhausted = true;
                }
                enclosing
                    .map(PipelineValue::Declaration)
                    .into_iter()
                    .map(pipeline_expansion)
                    .collect()
            }
            (PipelineValue::DispatchTarget(target), QueryStep::EnclosingDecl) => {
                enclosing_declaration_for_range(
                    analyzer,
                    &target.site.file,
                    target.site.range,
                    &mut enclosing_declarations,
                )
                .map(PipelineValue::Declaration)
                .into_iter()
                .map(pipeline_expansion)
                .collect()
            }
            (PipelineValue::File(file), QueryStep::ImportsOf) => {
                let graph = import_graph.expect("import graph exists for import steps");
                match graph.imports_of(file) {
                    Some(imports) => imports
                        .into_iter()
                        .map(PipelineValue::File)
                        .map(pipeline_expansion)
                        .collect(),
                    None => {
                        unsupported_languages
                            .insert(crate::analyzer::common::language_for_file(file));
                        Vec::new()
                    }
                }
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonUnsafeCyclicImport) => {
                let mut context = super::python_import_cycles::PythonImportCycleContext {
                    analyzer,
                    access_mode,
                    budget,
                    access_failure,
                    limits,
                    cancellation,
                    reuse,
                };
                let facts = super::python_unsafe_import_cycles::unsafe_cyclic_import_expansions(
                    &mut context,
                    token,
                    environment_cache,
                    &mut python_import_site_cache,
                    &mut python_import_cycle_cache,
                    seed,
                    diagnostics,
                );
                facts
                    .into_iter()
                    .map(|fact| pipeline_expansion(PipelineValue::PythonRuleFact(Box::new(fact))))
                    .collect()
            }
            (PipelineValue::File(file), QueryStep::ImportersOf) => import_graph
                .expect("import graph exists for import steps")
                .importers_of(file)
                .into_iter()
                .map(PipelineValue::File)
                .map(pipeline_expansion)
                .collect(),
            (
                PipelineValue::Declaration(declaration),
                QueryStep::Supertypes(traversal) | QueryStep::Subtypes(traversal),
            ) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, hierarchy_exhausted) = expand_hierarchy(
                    analyzer,
                    declaration,
                    step,
                    *traversal,
                    indexed,
                    budget,
                    max_pipeline_rows,
                    &mut semantic_omissions,
                    diagnostics,
                );
                row_exhausted = hierarchy_exhausted;
                expansions
            }
            (PipelineValue::Declaration(declaration), QueryStep::Members) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                if !is_type_declaration(analyzer, &declaration.unit) {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &declaration.unit,
                        "input is not a type declaration",
                    );
                    Vec::new()
                } else {
                    let (expansions, members_exhausted) = direct_member_expansions(
                        analyzer,
                        declaration,
                        analyzer.direct_children(&declaration.unit),
                        indexed,
                        budget,
                        max_pipeline_rows,
                        &mut semantic_omissions,
                    );
                    row_exhausted = members_exhausted;
                    expansions
                }
            }
            (PipelineValue::Declaration(declaration), QueryStep::Owner) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (owner, owner_exhausted) = indexed.owner_of(
                    analyzer,
                    &declaration.unit,
                    &mut budget.pipeline_rows,
                    max_pipeline_rows,
                );
                row_exhausted = owner_exhausted;
                match owner {
                    Some(owner) => vec![budgeted_declaration_expansion(owner)],
                    None if !owner_exhausted => {
                        record_semantic_omission(
                            &mut semantic_omissions,
                            &declaration.unit,
                            "input is not a direct member declaration",
                        );
                        Vec::new()
                    }
                    None => Vec::new(),
                }
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::ReferencesOf(filter) | QueryStep::UsedBy(filter),
            ) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, reference_exhausted) = inbound_reference_expansions(
                    analyzer,
                    declaration,
                    step,
                    filter,
                    indexed,
                    reference_cache,
                    environment_cache,
                    budget,
                    limits,
                    diagnostics,
                    max_pipeline_rows.saturating_sub(budget.pipeline_rows),
                    cancellation,
                    cache_profile,
                );
                row_exhausted = reference_exhausted;
                expansions
            }
            (PipelineValue::Declaration(declaration), QueryStep::FieldWritesOf) => {
                let semantic = semantic
                    .as_mut()
                    .expect("field_writes_of requires semantic context");
                if !declaration.unit.is_field() {
                    field_access::report_not_a_field(semantic, "field_writes_of", declaration);
                    Vec::new()
                } else {
                    let indexed = indexed_declarations
                        .as_deref_mut()
                        .expect("semantic declaration index exists");
                    let (expansions, access_exhausted) = field_access::field_write_expansions(
                        analyzer,
                        semantic,
                        declaration,
                        indexed,
                        reference_cache,
                        environment_cache,
                        budget,
                        limits,
                        diagnostics,
                        max_pipeline_rows.saturating_sub(budget.pipeline_rows),
                        cancellation,
                        cache_profile,
                    );
                    row_exhausted = access_exhausted;
                    expansions
                }
            }
            (PipelineValue::Declaration(declaration), QueryStep::FieldReadsOf) => {
                let semantic = semantic
                    .as_mut()
                    .expect("field_reads_of requires semantic context");
                if !declaration.unit.is_field() {
                    field_access::report_not_a_field(semantic, "field_reads_of", declaration);
                    Vec::new()
                } else {
                    let indexed = indexed_declarations
                        .as_deref_mut()
                        .expect("semantic declaration index exists");
                    let (expansions, access_exhausted) = field_access::field_read_expansions(
                        analyzer,
                        semantic,
                        declaration,
                        indexed,
                        reference_cache,
                        environment_cache,
                        budget,
                        limits,
                        diagnostics,
                        max_pipeline_rows.saturating_sub(budget.pipeline_rows),
                        cancellation,
                        cache_profile,
                    );
                    row_exhausted = access_exhausted;
                    expansions
                }
            }
            (PipelineValue::Declaration(declaration), QueryStep::Uses(filter)) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, reference_exhausted) = outbound_reference_expansions(
                    analyzer,
                    declaration,
                    filter,
                    indexed,
                    reference_cache,
                    budget,
                    limits,
                    max_step_outputs.maximum(),
                    cancellation,
                    diagnostics,
                    cache_profile,
                );
                row_exhausted = reference_exhausted;
                expansions
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::Callers(filter) | QueryStep::Callees(filter),
            ) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, call_exhausted) = call_declaration_expansions(
                    analyzer,
                    token,
                    declaration,
                    step,
                    filter,
                    indexed,
                    call_cache,
                    budget,
                    limits,
                    max_step_outputs.maximum(),
                    cancellation,
                    diagnostics,
                    cache_profile,
                    &mut call_depth_probe,
                    None,
                );
                row_exhausted = call_exhausted;
                expansions
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::CallSitesTo(filter) | QueryStep::CallSitesFrom(filter),
            ) => {
                let (expansions, call_exhausted) = call_site_expansions(
                    analyzer,
                    token,
                    declaration,
                    step,
                    filter,
                    call_cache,
                    budget,
                    limits,
                    max_step_outputs.maximum(),
                    cancellation,
                    diagnostics,
                    cache_profile,
                    semantic,
                );
                row_exhausted = call_exhausted;
                expansions
            }
            (PipelineValue::CallSite(site), QueryStep::CallInput(selector)) => {
                // An unresolved (not external) target leaves the formals of
                // written actuals unknown, so a formal selector over it cannot
                // be answered: that is a content gap, not an advisory. An
                // external library target keeps the advisory boundary.
                let formal_binding_required =
                    relations::call_input_requires_formal_binding(&site.0, selector);
                if site.6.as_ref().is_some_and(|target| {
                    target.boundary_kind.is_some_and(|kind| {
                        kind != super::dispatch::DispatchBoundaryClass::External.label()
                    })
                }) && formal_binding_required
                {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &site.0.callee,
                        "a retained call site's target is unresolved, so its formals are unknown",
                    );
                    continue;
                }
                if site
                    .6
                    .as_ref()
                    .is_some_and(|target| target.boundary_kind.is_some())
                {
                    push_diagnostic_with(diagnostics, || {
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                        incompleteness: Incompleteness::Content,
                        related: Vec::new(), source: None,
                        code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                        impact: CodeQueryDiagnosticImpact::Advisory,
                        branch: Vec::new(),
                        language: crate::analyzer::common::language_for_file(&site.0.file).config_label(),
                        message: "call-input has no indexed declaration for an external or unresolved call target".to_string(),
                        exhausted_roots: Vec::new(), withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                    })
                    });
                    continue;
                }
                // Rust outgoing sites (the only producer that attaches source
                // target evidence, `site.6`) are left unbound so call-sites-from
                // and reachability never pay for formal layouts. Bind a resolved
                // one here, with the shared rule the incoming direction and
                // call_bindings use, the first time its inputs are asked for
                // (#15017).
                // Binding the retained candidate says nothing about dispatch
                // candidates outside it, nor settles an unproven or partial
                // target (an open or truncated candidate set, or one that is
                // exhaustive but ambiguous).
                let unsettled = site.has_unsettled_target_evidence();
                let bound;
                // Only a site with an exact semantic call point binds: without
                // one, source dispatch may have answered for an enclosing call
                // (a call inside a `const` block the lowering skips), and its
                // target's formals would be pinned on the wrong actuals. Such a
                // site stays unbound and reports the binding gap.
                let site = if site.1 == CallBindingStatus::Unavailable
                    && site.6.is_some()
                    && site.3.is_some()
                    && formal_binding_required
                {
                    let mut value = site.clone();
                    value.1 = call_cache
                        .bindings
                        .read_mut(&memo_attribution(analyzer), |memo| {
                            bind_call_site_arguments(analyzer, &mut value.0, memo)
                        });
                    if unsettled {
                        // A positional slot names the same written actual for
                        // every Rust candidate, but a formal name belongs to
                        // this candidate only, so no row may carry it: name
                        // selectors find nothing and index rows have no name.
                        for argument in &mut value.0.arguments {
                            argument.formal_name = None;
                        }
                    }
                    bound = value;
                    &bound
                } else {
                    site
                };
                let (expansions, binding_incomplete) = call_input_expansions(site, selector);
                // The step stays incomplete for an unsettled target even when
                // the retained candidate binds.
                if site.1 == CallBindingStatus::Complete && unsettled {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &site.0.callee,
                        "a retained call site's dispatch target is not proven, complete and exhaustive",
                    );
                }
                // Each gap is reported per site and the step continues: one
                // site's gap must not drop the inputs of every later site.
                if binding_incomplete {
                    record_semantic_omission(
                        &mut semantic_omissions,
                        &site.0.callee,
                        "a retained call site had no exact formal-parameter binding layout",
                    );
                }
                expansions
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::ReceiverTargets(filter)
                | QueryStep::PointsTo(filter)
                | QueryStep::MemberTargets(filter),
            ) => {
                let operation = receiver_operation(step);
                let (ranges, input) =
                    structural_receiver_ranges(seed, operation, filter.capture.as_deref());
                receiver_analysis_expansions(
                    receiver_service
                        .as_ref()
                        .expect("receiver query service exists for receiver steps"),
                    analyzer,
                    operation,
                    &seed.file,
                    Some(&seed.facts),
                    ranges,
                    input,
                    filter.capture.clone(),
                    budget,
                    limits,
                    receiver_budget_override,
                    max_step_outputs.saturating_sub(output.len()),
                    cancellation,
                    &mut receiver_diagnostics,
                    &mut member_step,
                    &mut row_exhausted,
                    &mut receiver_truncated,
                )
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::ReceiverOutcome | QueryStep::ReceiverEvidence,
            ) => {
                let operation = receiver_operation(step);
                let (ranges, input) = structural_receiver_ranges(seed, operation, None);
                receiver_analysis_expansions(
                    receiver_service
                        .as_ref()
                        .expect("receiver query service exists for receiver steps"),
                    analyzer,
                    operation,
                    &seed.file,
                    Some(&seed.facts),
                    ranges,
                    input,
                    None,
                    budget,
                    limits,
                    receiver_budget_override,
                    max_step_outputs.saturating_sub(output.len()),
                    cancellation,
                    &mut receiver_diagnostics,
                    &mut member_step,
                    &mut row_exhausted,
                    &mut receiver_truncated,
                )
            }
            (
                PipelineValue::ReferenceSite(site),
                QueryStep::ReceiverTargets(_)
                | QueryStep::PointsTo(_)
                | QueryStep::MemberTargets(_)
                | QueryStep::ReceiverOutcome
                | QueryStep::ReceiverEvidence,
            ) => receiver_analysis_expansions_for_pipeline_row(
                analyzer,
                receiver_service
                    .as_ref()
                    .expect("receiver query service exists for receiver steps"),
                receiver_operation(step),
                &site.file,
                &row.traces,
                vec![site.range],
                if matches!(step, QueryStep::PointsTo(_)) {
                    ReceiverQueryInput::Expression
                } else {
                    ReceiverQueryInput::ContainingSite
                },
                receiver_facts,
                budget,
                limits,
                receiver_budget_override,
                max_step_outputs.saturating_sub(output.len()),
                cancellation,
                diagnostics,
                cache_profile,
                &mut receiver_diagnostics,
                &mut member_step,
                &mut row_exhausted,
                &mut receiver_truncated,
            ),
            (
                PipelineValue::CallSite(site),
                QueryStep::ReceiverTargets(_)
                | QueryStep::ReceiverOutcome
                | QueryStep::ReceiverEvidence,
            ) => receiver_analysis_expansions_for_pipeline_row(
                analyzer,
                receiver_service
                    .as_ref()
                    .expect("receiver query service exists for receiver steps"),
                ReceiverQueryOperation::ReceiverTargets,
                &site.0.file,
                &row.traces,
                vec![site.0.range],
                ReceiverQueryInput::ContainingSite,
                receiver_facts,
                budget,
                limits,
                receiver_budget_override,
                max_step_outputs.saturating_sub(output.len()),
                cancellation,
                diagnostics,
                cache_profile,
                &mut receiver_diagnostics,
                &mut member_step,
                &mut row_exhausted,
                &mut receiver_truncated,
            ),
            (
                PipelineValue::ExpressionSite(site),
                QueryStep::ReceiverTargets(_)
                | QueryStep::PointsTo(_)
                | QueryStep::ReceiverOutcome
                | QueryStep::ReceiverEvidence,
            ) => receiver_analysis_expansions_for_pipeline_row(
                analyzer,
                receiver_service
                    .as_ref()
                    .expect("receiver query service exists for receiver steps"),
                receiver_operation(step),
                &site.call_site.0.file,
                &row.traces,
                vec![site.range],
                ReceiverQueryInput::Expression,
                receiver_facts,
                budget,
                limits,
                receiver_budget_override,
                max_step_outputs.saturating_sub(output.len()),
                cancellation,
                diagnostics,
                cache_profile,
                &mut receiver_diagnostics,
                &mut member_step,
                &mut row_exhausted,
                &mut receiver_truncated,
            ),
            (
                PipelineValue::Occurrence(value),
                QueryStep::ReceiverTargets(_)
                | QueryStep::PointsTo(_)
                | QueryStep::MemberTargets(_)
                | QueryStep::ReceiverOutcome
                | QueryStep::ReceiverEvidence,
            ) => {
                let operation = receiver_operation(step);
                let input = if value.row.role == OccurrenceRole::ReceiverPosition
                    && operation != ReceiverQueryOperation::MemberTargets
                {
                    ReceiverQueryInput::Expression
                } else {
                    ReceiverQueryInput::ContainingSite
                };
                let mut expansions = receiver_analysis_expansions_for_pipeline_row(
                    analyzer,
                    receiver_service
                        .as_ref()
                        .expect("receiver query service exists for receiver steps"),
                    operation,
                    value.file(),
                    &row.traces,
                    vec![value.row.range],
                    input,
                    receiver_facts,
                    budget,
                    limits,
                    receiver_budget_override,
                    max_step_outputs.saturating_sub(output.len()),
                    cancellation,
                    diagnostics,
                    cache_profile,
                    &mut receiver_diagnostics,
                    &mut member_step,
                    &mut row_exhausted,
                    &mut receiver_truncated,
                );
                correlate_receiver_expansions(&mut expansions, value.row.ast_id());
                expansions
            }
            (
                PipelineValue::ReceiverAnalysis(value) | PipelineValue::MemberTargetAnalysis(value),
                QueryStep::ReceiverOutcome,
            ) => {
                vec![PipelineExpansion {
                    value: PipelineValue::ReceiverOutcome(value.clone()),
                    trace: vec![(PipelineTraceValue::ReceiverOutcome(value.clone()), None)],
                    call_path_evidence: None,
                    budgeted: false,
                }]
            }
            (PipelineValue::ReceiverAnalysis(value), QueryStep::ReceiverEvidence) => {
                receiver_evidence_expansions(value)
            }
            (PipelineValue::ReceiverAnalysis(value), QueryStep::PointsToCandidates) => {
                let mut call_ranges = row
                    .traces
                    .iter()
                    .filter_map(|trace| {
                        if trace.seed.file != value.report.site.file {
                            return None;
                        }
                        let node = trace.seed.facts.node(trace.seed.fact_match.node);
                        if node.kind != crate::analyzer::structural::NormalizedKind::Call
                            || node.range.start_byte > value.report.site.range.start_byte
                            || node.range.end_byte < value.report.site.range.end_byte
                        {
                            return None;
                        }
                        Some(node.range)
                    })
                    .collect::<Vec<_>>();
                call_ranges.sort_unstable_by_key(|range| (range.start_byte, range.end_byte));
                call_ranges.dedup_by_key(|range| (range.start_byte, range.end_byte));
                let semantic_identity =
                    (call_ranges.len() == 1)
                        .then(|| call_ranges[0])
                        .and_then(|range| {
                            semantic.as_mut().and_then(|semantic| {
                                semantic
                                    .call_site_identity_at_source(&value.report.site.file, range)
                            })
                        });
                receiver::points_to_candidate_expansions(value, semantic_identity)
            }
            (PipelineValue::MemberTargetAnalysis(value), QueryStep::FieldWriteValue(filter)) => {
                field_write::field_write_value_expansions(
                    analyzer,
                    value,
                    filter,
                    &row.traces,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CallShape) => {
                let fact_range = seed.facts.node(seed.fact_match.node).range;
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        call_shape::call_shape_expansions_for_input(
                            analyzer,
                            semantic.as_mut(),
                            &row.traces,
                            &seed.file,
                            fact_range,
                            Some(&seed.facts),
                            Some(seed.fact_match.node),
                            memo,
                            receiver_facts,
                            budget,
                            limits,
                            cancellation,
                            diagnostics,
                            &mut call_cache.reporting.reported_suppressed_shapes,
                            cache_profile,
                            &mut row_exhausted,
                        )
                    })
            }
            (PipelineValue::CallShape(value), QueryStep::ExactExternalCallee) => call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |memo| {
                    call_shape::exact_external_callee_expansions(
                        analyzer,
                        memo,
                        value,
                        cancellation,
                    )
                }),
            (PipelineValue::Occurrence(value), QueryStep::CallShape) => call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |memo| {
                    call_shape::call_shape_expansions_for_input(
                        analyzer,
                        semantic.as_mut(),
                        &row.traces,
                        value.file(),
                        value.row.range,
                        None,
                        None,
                        memo,
                        receiver_facts,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                        &mut call_cache.reporting.reported_suppressed_shapes,
                        cache_profile,
                        &mut row_exhausted,
                    )
                }),
            (PipelineValue::CallShape(value), QueryStep::CallResultUse) => {
                python_rule_facts::call_result_use_expansions(
                    analyzer,
                    environment_cache,
                    semantic
                        .as_mut()
                        .expect("semantic context exists for Python call-result-use steps"),
                    value,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::LambdaForwarding) => {
                python_rule_facts::lambda_forwarding_expansions(
                    analyzer,
                    seed,
                    semantic
                        .as_mut()
                        .expect("semantic context exists for Python lambda-forwarding steps"),
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonAssertionContext) => {
                python_rule_facts::python_assertion_context_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::TupleReturnAssignment) => {
                python_rule_facts::tuple_return_assignment_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    semantic
                        .as_mut()
                        .expect("semantic context exists for Python tuple assignment steps"),
                )
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::PythonImplicitStringConcatenation,
            ) => python_rule_facts::implicit_string_concatenation_expansions(
                analyzer,
                environment_cache,
                seed,
            ),
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonFormatIssues) => {
                python_format_issues::expansions_for_seed(
                    analyzer,
                    seed,
                    environment_cache,
                    &mut python_format_syntax_cache,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonUrlConstruction) => {
                python_url_construction::expansions_for_seed(
                    analyzer,
                    seed,
                    environment_cache,
                    &mut python_format_syntax_cache,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonRaiseLegality) => {
                python_rule_facts::python_raise_legality_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    cancellation,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonSpecialMethodRaise) => {
                python_rule_facts::python_special_method_raise_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    semantic
                        .as_mut()
                        .expect("semantic context exists for special-method raise steps"),
                    cancellation,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::DecoratorBindings(filter)) => {
                let expansions = decorator_binding::expansions_for_seed(
                    analyzer,
                    seed,
                    &mut enclosing_declarations,
                    semantic.as_mut(),
                    cancellation,
                )
                .into_iter()
                .filter(|expansion| match &expansion.value {
                    PipelineValue::DecoratedParameter(value) => {
                        filter
                            .module
                            .as_deref()
                            .is_none_or(|module| value.row.module.as_deref() == Some(module))
                            && filter.imported_name.as_deref().is_none_or(|imported_name| {
                                value.row.imported_name.as_deref() == Some(imported_name)
                            })
                            // An annotation whose type is unproven may be the
                            // requested one: keep its incomplete row so the
                            // selection stays incomplete instead of empty.
                            && filter.annotation_type.as_deref().is_none_or(|annotation_type| {
                                value.row.annotation_fq_name.as_deref() == Some(annotation_type)
                                    || value.row.annotation_status.is_some_and(|status| {
                                        status != crate::analyzer::JavaAnnotationTypeStatus::Resolved
                                    })
                            })
                    }
                    _ => true,
                })
                .collect::<Vec<_>>();
                if expansions.iter().any(|expansion| {
                    matches!(
                        &expansion.value,
                        PipelineValue::DecoratedParameter(value)
                            if value.row.completion != "complete"
                                || value.row.coverage != "complete"
                    )
                }) && !diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
                        && diagnostic.language == seed.language.config_label()
                        && diagnostic.message == "decorator_bindings retained one or more parameter rows whose decorator binding or parameter-port identity is incomplete"
                }) {
                    push_diagnostic_with(diagnostics, || CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: seed.language.config_label(),
                        message: "decorator_bindings retained one or more parameter rows whose decorator binding or parameter-port identity is incomplete".to_string(),
                    exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                    }));
                }
                expansions
            }
            (PipelineValue::CallSite(site), QueryStep::CallShape) => {
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        call_shape::call_shape_expansions_for_input(
                            analyzer,
                            semantic.as_mut(),
                            &row.traces,
                            &site.0.file,
                            site.0.range,
                            None,
                            None,
                            memo,
                            receiver_facts,
                            budget,
                            limits,
                            cancellation,
                            diagnostics,
                            &mut call_cache.reporting.reported_suppressed_shapes,
                            cache_profile,
                            &mut row_exhausted,
                        )
                    })
            }
            (
                PipelineValue::StructuralMatch(seed),
                QueryStep::DispatchOutcome | QueryStep::DispatchTargets,
            ) => dispatch::dispatch_expansions_for_input(
                analyzer,
                semantic
                    .as_mut()
                    .expect("semantic context exists for semantic steps"),
                &row.traces,
                &seed.file,
                seed_range(seed),
                None,
                matches!(step, QueryStep::DispatchTargets),
            ),
            (
                PipelineValue::CallSite(site),
                QueryStep::DispatchOutcome | QueryStep::DispatchTargets,
            ) => dispatch::dispatch_expansions_for_input(
                analyzer,
                semantic
                    .as_mut()
                    .expect("semantic context exists for semantic steps"),
                &row.traces,
                &site.0.file,
                site.0.range,
                None,
                matches!(step, QueryStep::DispatchTargets),
            ),
            (
                PipelineValue::ReferenceSite(site),
                QueryStep::DispatchOutcome | QueryStep::DispatchTargets,
            ) => dispatch::dispatch_expansions_for_input(
                analyzer,
                semantic
                    .as_mut()
                    .expect("semantic context exists for semantic steps"),
                &row.traces,
                &site.file,
                site.range,
                None,
                matches!(step, QueryStep::DispatchTargets),
            ),
            (
                PipelineValue::Occurrence(value),
                QueryStep::DispatchOutcome | QueryStep::DispatchTargets,
            ) => dispatch::dispatch_expansions_for_input(
                analyzer,
                semantic
                    .as_mut()
                    .expect("semantic context exists for semantic steps"),
                &row.traces,
                value.file(),
                value.row.range,
                Some(value.row.ast_id()),
                matches!(step, QueryStep::DispatchTargets),
            ),
            (PipelineValue::Declaration(declaration), QueryStep::CallableSignature) => {
                callable_signature::callable_signature_expansions_for_declaration(
                    analyzer,
                    environment_cache,
                    declaration,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::LiteralOccurrences) => {
                literal_occurrences::expansions_for_seed(seed)
            }
            (PipelineValue::Declaration(declaration), QueryStep::CallableMetrics) => {
                callable_metrics::callable_metrics_expansions_for_declaration(
                    analyzer,
                    declaration,
                    callable_metrics_cache,
                )
            }
            (PipelineValue::CallableSignature(value), QueryStep::SignatureParameters) => {
                callable_signature::signature_parameter_expansions(value)
            }
            (PipelineValue::CallShape(value), QueryStep::CallArgumentGroups) => {
                call_shape::call_argument_group_expansions(value)
            }
            (PipelineValue::CallShape(value), QueryStep::CallResults) => semantic
                .as_mut()
                .map(|semantic| {
                    let outcome = &value.report.outcome;
                    semantic
                        .call_results_at_source(
                            &outcome.file,
                            outcome.range,
                            &outcome.site_id,
                            &outcome.site_ast_id,
                        )
                        .into_iter()
                        .map(|value| SemanticPipelineValue::CallResult(Box::new(value)))
                        .map(PipelineValue::Semantic)
                        .map(pipeline_expansion)
                        .collect()
                })
                .unwrap_or_default(),
            (
                PipelineValue::Semantic(SemanticPipelineValue::CallResult(result)),
                QueryStep::ResultSubjectUses,
            ) => {
                let expanded = call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        let expanded = effects::result_subject_use_expansions(
                            workspace.expect(
                                "result-subject use expansion requires a semantic workspace",
                            ),
                            semantic
                                .as_mut()
                                .expect("semantic context exists for semantic steps"),
                            memo,
                            flow_state_cache,
                            limits,
                            cancellation,
                            result,
                        );
                        memo.reuse.join_in(expanded.reuse);
                        expanded
                    });
                expanded
                    .uses
                    .into_iter()
                    .map(|expanded| {
                        let mut row = expanded.row;
                        let certificate_count = expanded.assignment_conversions.len();
                        let conversion_witnesses = expanded
                            .assignment_conversions
                            .iter()
                            .map(|evidence| project_result_subject_assignment(result, evidence))
                            .collect::<Option<Vec<_>>>();
                        match conversion_witnesses {
                            Some(conversion_witnesses)
                                if conversion_witnesses.len() == certificate_count =>
                            {
                                row.conversion_witnesses = conversion_witnesses;
                            }
                            _ => {
                                row.conversion_witnesses.clear();
                                row.subject_id = None;
                                row.proof = "unproven";
                                row.completeness = "partial";
                                row.outcome = CodeQueryResultSubjectOutcome::Incomplete;
                                row.reason =
                                    Some("result_subject_assignment_witness_projection_incomplete");
                            }
                        }
                        if row.completeness != "complete" {
                            let code = match row.outcome {
                                CodeQueryResultSubjectOutcome::Cancelled => {
                                    CodeQueryDiagnosticCode::Cancelled
                                }
                                CodeQueryResultSubjectOutcome::BudgetExhausted => {
                                    CodeQueryDiagnosticCode::SemanticBudgetExhausted
                                }
                                _ => CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                            };
                            let message = format!(
                                "result_subject_uses: {}",
                                row.reason.unwrap_or("receiver partition is incomplete")
                            );
                            if !diagnostics.iter().any(|diagnostic| {
                                diagnostic.code == code
                                    && diagnostic.language == row.language
                                    && diagnostic.message == message
                            }) {
                                push_diagnostic_with(diagnostics, || {
                                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                                        origin_paths: DiagnosticOriginPaths::Global,
                                        ambiguity_sites: Vec::new(),
                                        has_non_utf8_refusal: false,
                                        refusal_sites: Default::default(),
                                        call_relation_facts: None,
                                        uses_omissions: Vec::new(),
                                        incompleteness: match row.outcome {
                                            CodeQueryResultSubjectOutcome::Cancelled => {
                                                Incompleteness::Operational(
                                                    DerivationExecutionCause::Cancelled,
                                                )
                                            }
                                            CodeQueryResultSubjectOutcome::BudgetExhausted => {
                                                Incompleteness::Operational(
                                                    DerivationExecutionCause::Budget,
                                                )
                                            }
                                            _ => Incompleteness::Content,
                                        },
                                        related: Vec::new(),
                                        source: None,
                                        code,
                                        impact: CodeQueryDiagnosticImpact::Incomplete,
                                        branch: Vec::new(),
                                        language: row.language,
                                        message,
                                        exhausted_roots: Vec::new(),
                                        withheld_rows_path: None,
                                        step_index: None,
                                        step_op: None,
                                        no_rows_reason: None,
                                        cause_codes: Vec::new(),
                                    })
                                });
                            }
                        }
                        pipeline_expansion(PipelineValue::ResultSubjectUse(Box::new(
                            ResultSubjectUseValue {
                                row,
                                assignment_conversions: expanded.assignment_conversions,
                                file: result.file().clone(),
                            },
                        )))
                    })
                    .collect()
            }
            (PipelineValue::CallArgumentGroup(value), QueryStep::CallArguments) => {
                call_shape::call_argument_expansions(value)
            }
            (PipelineValue::CallShape(value), QueryStep::CallEffects) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::call_effect_expansions(
                        analyzer,
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        diagnostics,
                        value,
                    )
                }),
            (PipelineValue::CallShape(value), QueryStep::ResultContractCalls) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::result_contract_call_expansions(analyzer, memo, diagnostics, value)
                }),
            (PipelineValue::CallShape(value), QueryStep::CallResultContracts) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::call_result_contract_expansions(
                        analyzer,
                        workspace
                            .expect("result-contract validation requires a semantic workspace"),
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        flow_state_cache,
                        cancellation,
                        diagnostics,
                        value,
                    )
                }),
            (PipelineValue::CallShape(value), QueryStep::CallResultObligations) => call_cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |bindings| {
                    call_cache
                        .effects
                        .read_mut(&memo_attribution(analyzer), |memo| {
                            effects::call_result_obligation_expansions(
                                analyzer,
                                semantic
                                    .as_mut()
                                    .expect("semantic context exists for semantic steps"),
                                memo,
                                bindings,
                                diagnostics,
                                value,
                            )
                        })
                }),
            (PipelineValue::CallResultContract(value), QueryStep::ResultContractUses) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::result_contract_use_expansions(
                        analyzer,
                        workspace
                            .expect("result-contract validation requires a semantic workspace"),
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        flow_state_cache,
                        limits,
                        cancellation,
                        diagnostics,
                        value,
                    )
                }),
            (PipelineValue::CallResultContract(value), QueryStep::ResultContractOperationUses) => {
                call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        effects::result_contract_operation_use_expansions(
                            analyzer,
                            workspace
                                .expect("result-contract validation requires a semantic workspace"),
                            semantic
                                .as_mut()
                                .expect("semantic context exists for semantic steps"),
                            memo,
                            flow_state_cache,
                            limits,
                            cancellation,
                            diagnostics,
                            value,
                        )
                    })
            }
            (
                PipelineValue::CallResultContract(value),
                QueryStep::ResultContractFailureUses(filter),
            ) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::result_contract_failure_use_expansions(
                        analyzer,
                        workspace.expect("failure-use projection requires a semantic workspace"),
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        flow_state_cache,
                        cancellation,
                        diagnostics,
                        filter,
                        value,
                    )
                }),
            (PipelineValue::Declaration(declaration), QueryStep::ProcedureEffects) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::procedure_effect_expansions(
                        analyzer,
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                        cache_profile,
                        declaration,
                    )
                }),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ProcedureEffects,
            ) => call_cache
                .effects
                .read_mut(&memo_attribution(analyzer), |memo| {
                    effects::procedure_effect_expansions_for_procedure(
                        analyzer,
                        semantic
                            .as_mut()
                            .expect("semantic context exists for semantic steps"),
                        memo,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                        cache_profile,
                        procedure,
                    )
                }),
            // A candidate bound exactly and exhaustively to another identity
            // is a proven non-match, not missing evidence, so it does not
            // count toward the step-level rejection (#11323).
            (PipelineValue::CallBinding(value), QueryStep::ResolvedCall(filter)) => {
                let proven_different = resolved_call_proven_different(value, filter);
                filter_witnessed_candidate |= match filter.proof {
                    ResolvedCallProof::Exact => !proven_different,
                    ResolvedCallProof::Declared => filter
                        .resolves_to
                        .effective_identity()
                        .is_some_and(|expected| {
                            value.site.model_callable_id.as_deref() == Some(expected)
                                || stable_model_identity_matches(
                                    value.site.model_id.as_deref(),
                                    &value.site.model_aliases,
                                    expected,
                                )
                        }),
                };
                if resolved_call_filter_matches(value, filter) {
                    filter_selected_candidate = true;
                    if filter.resolves_to.is_resolved_possible_semantic_model() {
                        diagnostics.push(possible_family_match_diagnostic(value, filter));
                    }
                    vec![pipeline_expansion(PipelineValue::CallBinding(
                        value.clone(),
                    ))]
                } else {
                    // A failed predicate alone is not a rejection proof. Retain
                    // only a unique complete target known to be different.
                    if proven_different && let Some(sink) = &call_cache.call_binding_receipts {
                        sink.reject(value.file().clone(), value.site.shape.report.outcome.range);
                    }
                    Vec::new()
                }
            }
            (
                PipelineValue::CallBinding(value),
                QueryStep::CallArgument(CallArgumentSelector::FormalAnnotationType(
                    annotation_type,
                )),
            ) => {
                filter_witnessed_candidate = true;
                if !call_argument_row_bound(value) {
                    Vec::new()
                } else {
                    let decided = match value.site.target.as_ref() {
                        Some(target) => formal_annotations
                            .entry((
                                target.unit.source().clone(),
                                target.range.start_byte,
                                value
                                    .row()
                                    .formal_index
                                    .expect("an exactly bound actual has a formal index"),
                            ))
                            .or_insert_with(|| {
                                decorator_binding::formal_annotation_match(
                                    analyzer,
                                    value,
                                    annotation_type,
                                    cancellation,
                                )
                            })
                            .clone(),
                        None => decorator_binding::formal_annotation_match(
                            analyzer,
                            value,
                            annotation_type,
                            cancellation,
                        ),
                    };
                    match decided {
                        decorator_binding::FormalAnnotationMatch::Carries => {
                            filter_selected_candidate = true;
                            vec![pipeline_expansion(PipelineValue::CallBinding(
                                value.clone(),
                            ))]
                        }
                        decorator_binding::FormalAnnotationMatch::Lacks => Vec::new(),
                        decorator_binding::FormalAnnotationMatch::Undecided(reason) => {
                            diagnostics.push(formal_annotation_undecided_diagnostic(
                                value,
                                annotation_type,
                                &reason,
                            ));
                            Vec::new()
                        }
                    }
                }
            }
            (PipelineValue::CallBinding(value), QueryStep::CallArgument(selector)) => {
                filter_witnessed_candidate = true;
                if call_argument_filter_matches(value, selector) {
                    filter_selected_candidate = true;
                    vec![pipeline_expansion(PipelineValue::CallBinding(
                        value.clone(),
                    ))]
                } else {
                    if let CallArgumentSelector::FormalName(name) = selector
                        && call_argument_row_bound(value)
                        && value.row().formal_name.is_none()
                    {
                        diagnostics.push(formal_name_unrecorded_diagnostic(value, name));
                    }
                    Vec::new()
                }
            }
            (PipelineValue::CallBinding(value), QueryStep::CppBadStrncpySize) => {
                cpp_range_relations::bad_strncpy_size_expansions(
                    analyzer,
                    value,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::CallBinding(value),
                QueryStep::CppNetworkToHostFunctionAsArrayBound,
            ) => cpp_range_relations::network_to_host_function_as_array_bound_expansions(
                analyzer,
                value,
                cancellation,
                diagnostics,
            ),
            (PipelineValue::CallBinding(value), QueryStep::CppNonConstantFormat) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::NonConstant,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppWrongNumberFormatArguments) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::WrongNumber,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppTooManyFormatArguments) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::TooMany,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppWrongTypeFormatArgument) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::WrongType,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppNonPortablePrintf) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::NonPortable,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppOverflowingSnprintf) => {
                cpp_format::format_rule_expansions(
                    analyzer,
                    value,
                    cpp_format::FormatRule::OverflowingSnprintf,
                    diagnostics,
                )
            }
            // `resolved_value` decides each candidate itself: a candidate whose
            // identity it cannot prove records its own incomplete diagnostic,
            // and one that resolves exactly to another identity is a proven
            // non-match. Neither counts toward the step-level rejection, which
            // would otherwise turn a clean near miss inconclusive (#8300).
            (PipelineValue::CallBinding(value), QueryStep::ResolvedValue(filter)) => {
                resolved_value::call_binding_expansions(
                    analyzer,
                    environment_cache,
                    value,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::ResolvedValue(filter)) => {
                resolved_value::structural_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::File(file), QueryStep::OccurrencesIn(filter)) => {
                occurrence_expansions_for_file(
                    analyzer,
                    occurrence_cache,
                    file,
                    filter,
                    None,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::LexicalScope(scope), QueryStep::OccurrencesIn(filter)) => {
                occurrence_expansions_in_scope(
                    analyzer,
                    occurrence_cache,
                    scope,
                    filter,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::OccurrencesIn(filter)) => {
                // Containment is the arena's own pre-order subtree interval,
                // not a byte-range comparison: facts are stored in pre-order,
                // so a node's descendants are exactly `node..subtree_end`.
                let containing = OccurrenceSubtree {
                    content_identity: seed.facts.source_identity(),
                    root: seed.fact_match.node,
                    subtree_end: seed.facts.node(seed.fact_match.node).subtree_end,
                };
                occurrence_expansions_for_file(
                    analyzer,
                    occurrence_cache,
                    &seed.file,
                    filter,
                    Some(containing),
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::CallShape(shape), QueryStep::OccurrencesIn(filter)) => {
                // A filtered call shape retains the structural seed that
                // produced it. Use the exact call-site subtree so a generic
                // call-kind filter can be composed with lexical binding
                // joins without falling back to source-text matching.
                let containing = shape.seed.as_ref().map(|seed| OccurrenceSubtree {
                    content_identity: seed.facts.source_identity(),
                    root: seed.fact_match.node,
                    subtree_end: seed.facts.node(seed.fact_match.node).subtree_end,
                });
                let containing = containing.or_else(|| {
                    let facts = shape.facts.as_ref()?;
                    let node = facts
                        .nodes()
                        .iter()
                        .enumerate()
                        .find(|(_, node)| {
                            node.kind.satisfies(NormalizedKind::Call)
                                && node.range == shape.report.outcome.range
                        })
                        .map(|(node, _)| node as u32)?;
                    Some(OccurrenceSubtree {
                        content_identity: facts.source_identity(),
                        root: node,
                        subtree_end: facts.node(node).subtree_end,
                    })
                });
                occurrence_expansions_for_file(
                    analyzer,
                    occurrence_cache,
                    &shape.report.outcome.file,
                    filter,
                    containing,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::OccurrencesOf(filter)) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let (expansions, occurrence_exhausted) = occurrences_of_declaration(
                    analyzer,
                    declaration,
                    filter,
                    indexed,
                    reference_cache,
                    environment_cache,
                    occurrence_cache,
                    budget,
                    limits,
                    diagnostics,
                    max_pipeline_rows.saturating_sub(budget.pipeline_rows),
                    cancellation,
                    cache_profile,
                );
                row_exhausted = occurrence_exhausted;
                expansions
            }
            (PipelineValue::Occurrence(value), QueryStep::OccurrenceTarget) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                match &value.row.target {
                    OccurrenceTarget::Resolved(units) => units
                        .iter()
                        .filter_map(|unit| indexed.get(analyzer, unit))
                        .map(|declaration| {
                            pipeline_expansion(PipelineValue::Declaration(declaration))
                        })
                        .collect(),
                    OccurrenceTarget::None
                    | OccurrenceTarget::Lexical(_)
                    | OccurrenceTarget::Unresolved(_) => Vec::new(),
                    // Unreachable in practice: a plan carrying this step
                    // derives targets. Stated rather than folded into the
                    // empty arm so a future plan that forgets to ask cannot
                    // silently read "not attempted" as "resolves to nothing".
                    OccurrenceTarget::NotDerived => {
                        debug_assert!(false, "an occurrence-target step requires derived targets");
                        Vec::new()
                    }
                }
            }
            (PipelineValue::Binding(value), QueryStep::ScopeOf) => {
                vec![pipeline_expansion(PipelineValue::LexicalScope(
                    ScopeValue {
                        file: value.file.clone(),
                        result: Arc::clone(&value.result),
                        index: value.row().declaring_scope,
                    },
                ))]
            }
            (PipelineValue::Occurrence(value), QueryStep::ScopeOf) => scope_of_position(
                analyzer,
                environment_cache,
                &value.row.file,
                value.row.range.start_byte,
                diagnostics,
            ),
            (PipelineValue::StructuralMatch(seed), QueryStep::ScopeOf) => scope_of_position(
                analyzer,
                environment_cache,
                &seed.file,
                seed.facts.node(seed.fact_match.node).range.start_byte,
                diagnostics,
            ),
            (PipelineValue::LexicalScope(value), QueryStep::ScopeAncestors) => {
                // `scope_ancestry` returns the scope itself first; the step is
                // documented as excluding it, so the chain is skipped by one.
                value
                    .result
                    .scope_ancestry(value.index)
                    .into_iter()
                    .skip(1)
                    .map(|index| {
                        pipeline_expansion(PipelineValue::LexicalScope(ScopeValue {
                            file: value.file.clone(),
                            result: Arc::clone(&value.result),
                            index,
                        }))
                    })
                    .collect()
            }
            (PipelineValue::LexicalScope(value), QueryStep::BindingsIn(filter)) => {
                environment_cache.report_completeness(
                    &value.file,
                    &value.result,
                    environment::BINDING_QUERY_AXES,
                    diagnostics,
                );
                environment::select_bindings(&value.result, filter)
                    .filter(|index| value.result.bindings[*index].declaring_scope == value.index)
                    .map(|index| {
                        pipeline_expansion(PipelineValue::Binding(BindingValue {
                            file: value.file.clone(),
                            result: Arc::clone(&value.result),
                            index,
                            shadowed: false,
                            reached_from: None,
                        }))
                    })
                    .collect()
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::BindingsIn(filter)) => {
                // Containment over a structural match is the arena's own
                // pre-order subtree interval on the *binder token*, so a
                // binding is inside a match exactly when its declaring token is.
                let node = seed.facts.node(seed.fact_match.node);
                let (start, end) = (node.range.start_byte, node.range.end_byte);
                let result = environment_cache.environment_for(analyzer, &seed.file);
                environment_cache.report_completeness(
                    &seed.file,
                    &result,
                    environment::BINDING_QUERY_AXES,
                    diagnostics,
                );
                environment::select_bindings(&result, filter)
                    .filter(|index| {
                        let row = &result.bindings[*index];
                        row.range.start_byte >= start && row.range.end_byte <= end
                    })
                    .map(|index| {
                        pipeline_expansion(PipelineValue::Binding(BindingValue {
                            file: seed.file.clone(),
                            result: Arc::clone(&result),
                            index,
                            shadowed: false,
                            reached_from: None,
                        }))
                    })
                    .collect()
            }
            (PipelineValue::Occurrence(value), QueryStep::BindingOf(options)) => {
                binding_of_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    options.include_shadowed,
                    true,
                    diagnostics,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::PythonBuiltinIdentity) => {
                python_rule_facts::builtin_identity_expansions(
                    analyzer,
                    environment_cache,
                    builtin_definitions
                        .as_mut()
                        .expect("prepared for the builtin-identity step"),
                    value,
                    cancellation,
                    max_step_outputs
                        .saturating_sub(output.len())
                        .min(max_pipeline_rows.saturating_sub(budget.pipeline_rows)),
                    diagnostics,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::PythonUninitializedVariable) => {
                let (Some(workspace), Some(semantic)) = (workspace, semantic.as_mut()) else {
                    unreachable!("semantic query steps require a workspace-backed context");
                };
                python_rule_facts::uninitialized_variable_expansions(
                    analyzer,
                    workspace,
                    semantic,
                    flow_state_cache,
                    environment_cache,
                    value,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::PythonRaiseNotImplemented) => {
                python_rule_facts::raise_not_implemented_expansions(
                    analyzer,
                    environment_cache,
                    seed,
                    diagnostics,
                )
            }
            (PipelineValue::Binding(value), QueryStep::BindingOccurrence) => {
                binding_occurrence_expansions(
                    analyzer,
                    occurrence_cache,
                    value,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::Binding(value), QueryStep::BindingUses) => binding_uses_expansions(
                analyzer,
                occurrence_cache,
                environment_cache,
                value,
                cancellation,
                diagnostics,
                &mut row_exhausted,
            ),
            (PipelineValue::Binding(value), QueryStep::PythonVariableOf) => {
                python_variables::variable_of_binding_expansions(
                    analyzer,
                    environment_cache,
                    value,
                    diagnostics,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::PythonVariableOf) => {
                python_variables::variable_of_occurrence_expansions(
                    analyzer,
                    environment_cache,
                    value,
                    diagnostics,
                )
            }
            (PipelineValue::PythonRuleFact(value), QueryStep::PythonVariableDefinitions) => {
                python_variables::definitions(value)
            }
            (PipelineValue::PythonRuleFact(value), QueryStep::PythonVariableUses) => {
                python_variables::uses(value)
            }
            (PipelineValue::PythonRuleFact(value), QueryStep::PythonVariablePeers) => {
                python_variables::variable_peer_expansions(
                    analyzer,
                    environment_cache,
                    value,
                    diagnostics,
                )
            }
            (PipelineValue::PythonRuleFact(value), QueryStep::PythonVariableNestedLoops) => {
                python_variables::nested_loop_expansions(value)
            }
            (PipelineValue::Occurrence(value), QueryStep::CandidatesOf(filter)) => {
                candidate_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    filter,
                    cancellation,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::CandidateHierarchy) => {
                candidate_hierarchy_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    cancellation,
                    &mut row_exhausted,
                )
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::MemberFamily | QueryStep::FamilyEdges,
            ) => member_family::member_family_expansions_for_declaration(
                analyzer,
                declaration,
                cancellation,
                matches!(step, QueryStep::FamilyEdges),
                diagnostics,
            ),
            (PipelineValue::Declaration(declaration), QueryStep::PythonOverrideSignatures) => {
                python_class_hierarchy::python_override_signature_expansions_for_declaration(
                    analyzer,
                    declaration,
                    cancellation,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::PythonDocumentation) => {
                python_rule_facts::documentation_expansions(
                    analyzer,
                    environment_cache,
                    declaration,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::PythonUselessClass) => {
                python_rule_facts::useless_class_expansions(
                    analyzer,
                    environment_cache,
                    declaration,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::PythonAttributeShadowsMethod) => {
                python_attribute_shadow::expansions(
                    analyzer,
                    environment_cache,
                    declaration,
                    cancellation,
                )
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::PythonModificationOfDefaultValue,
            ) => python_mutable_default::expansions(
                analyzer,
                environment_cache,
                declaration,
                cancellation,
            ),
            (PipelineValue::Declaration(declaration), QueryStep::PythonOverlyComplexDelete) => {
                let Some(semantic) = semantic.as_mut() else {
                    unreachable!("semantic query steps require a workspace-backed context");
                };
                let procedures = semantic.cfg().procedure_of_declaration(declaration);
                call_cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        python_rule_facts::overly_complex_delete_expansions(
                            analyzer,
                            environment_cache,
                            semantic,
                            memo,
                            declaration,
                            &procedures,
                            cancellation,
                            diagnostics,
                        )
                    })
            }
            (
                PipelineValue::Declaration(declaration),
                QueryStep::ClassHierarchy
                | QueryStep::ClassBases
                | QueryStep::ClassMro
                | QueryStep::MroMembers
                | QueryStep::PythonOverrides,
            ) => python_class_hierarchy::python_hierarchy_expansions_for_declaration(
                analyzer,
                environment_cache,
                declaration,
                step.clone(),
                cancellation,
            ),
            (PipelineValue::Declaration(declaration), QueryStep::PythonCallRelations) => {
                let file = declaration.unit.source();
                match receiver::receiver_facts_for_pipeline_row(
                    analyzer,
                    &row.traces,
                    file,
                    receiver_facts,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                    cache_profile,
                ) {
                    PipelineReceiverFacts::Available(facts) => {
                        python_call_relations::expansions_for_declaration(
                            analyzer,
                            declaration,
                            &facts,
                            semantic
                                .as_mut()
                                .expect("Python call relations require semantic dispatch"),
                            occurrence_cache,
                            cancellation,
                            diagnostics,
                        )
                    }
                    PipelineReceiverFacts::Unavailable => {
                        vec![python_call_relations::unavailable_fact(
                            analyzer,
                            declaration,
                            "unsupported_call_shape",
                        )]
                    }
                    PipelineReceiverFacts::Halted => {
                        row_exhausted = true;
                        vec![python_call_relations::unavailable_fact(
                            analyzer,
                            declaration,
                            "visit_limit",
                        )]
                    }
                }
            }
            (PipelineValue::Occurrence(value), QueryStep::CallableApplicability) => {
                applicability::callable_applicability_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    cancellation,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::OverloadSelection) => {
                applicability::overload_selection_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    cancellation,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::MemberSelection) => {
                member_selection_expansions(
                    analyzer,
                    environment_cache,
                    &value.row,
                    cancellation,
                    &mut row_exhausted,
                )
            }
            (PipelineValue::Declaration(declaration), QueryStep::EdgesOf(filter)) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                inverse_edge_expansions(
                    analyzer,
                    edge_cache,
                    environment_cache,
                    indexed,
                    declaration,
                    filter,
                    cancellation,
                    budget,
                    limits,
                    diagnostics,
                )
            }
            (PipelineValue::Occurrence(value), QueryStep::EdgesFrom(filter)) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                forward_edge_expansions(
                    analyzer,
                    edge_cache,
                    environment_cache,
                    indexed,
                    value,
                    filter,
                    cancellation,
                    budget,
                    limits,
                    diagnostics,
                    &mut row_exhausted,
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::NilnessOperations,
            ) => {
                let facts = match receiver::receiver_facts_for_pipeline_row(
                    analyzer,
                    &row.traces,
                    procedure.file(),
                    receiver_facts,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                    cache_profile,
                ) {
                    receiver::PipelineReceiverFacts::Available(facts) => Some(facts),
                    receiver::PipelineReceiverFacts::Unavailable => None,
                    receiver::PipelineReceiverFacts::Halted => {
                        row_exhausted = true;
                        None
                    }
                };
                call_cache
                    .effects
                    .read_mut(&memo_attribution(analyzer), |memo| {
                        effects::nilness_operation_expansions(
                            analyzer,
                            workspace.expect("nilness operations require a semantic workspace"),
                            semantic
                                .as_mut()
                                .expect("semantic context exists for nilness operations"),
                            memo,
                            flow_state_cache,
                            limits,
                            cancellation,
                            diagnostics,
                            procedure,
                            facts.as_deref(),
                        )
                    })
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::SwitchCoverage,
            ) => effects::switch_coverage_expansions(procedure),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::AssignmentRelations(filter),
            ) => assignment_relations::assignment_relation_expansions(
                workspace.expect("assignment relations require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("semantic context exists for assignment relations"),
                flow_state_cache,
                cancellation,
                diagnostics,
                procedure,
                filter,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::DetachedTaskTransfers,
            ) => effects::detached_task_transfer_expansions(
                semantic
                    .as_mut()
                    .expect("semantic context exists for detached task transfers"),
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::StateEventsOf(filter),
            ) => state_event_expansions(
                workspace.expect("flow-state steps require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("semantic context exists for flow-state steps"),
                flow_state_cache,
                procedure,
                filter,
                cancellation,
                diagnostics,
            ),
            (PipelineValue::Declaration(declaration), QueryStep::StateEventsOf(filter)) => {
                let procedures = semantic
                    .as_mut()
                    .expect("CFG query service exists for semantic steps")
                    .cfg()
                    .procedure_of_declaration(declaration);
                // A class seed reaches only its constructors, and other
                // non-callable seeds reach no procedure, so neither answer
                // covers the declaration's state events in other procedures.
                if !declaration.unit.is_callable() {
                    let file = declaration.unit.source();
                    let mut diagnostic = super::incomplete_diagnostic(
                        CodeQueryDiagnosticCode::FlowStateDerivationIncomplete,
                        Incompleteness::Content,
                        crate::analyzer::common::language_for_file(file).config_label(),
                        format!(
                            "{}: state_events_of evaluates only a callable declaration's own procedures, or a class's constructors; it did not evaluate state events about declaration {} ({:?}) in other procedures",
                            rel_path_string(file),
                            declaration.unit.fq_name(),
                            declaration.unit.kind()
                        ),
                        Vec::new(),
                    );
                    diagnostic.withheld_rows_path = Some(rel_path_string(file));
                    diagnostics.push(diagnostic);
                }
                let workspace = workspace.expect("flow-state steps require a semantic workspace");
                procedures
                    .iter()
                    .flat_map(|procedure| {
                        state_event_expansions(
                            workspace,
                            semantic
                                .as_mut()
                                .expect("semantic context exists for flow-state steps"),
                            flow_state_cache,
                            procedure,
                            filter,
                            cancellation,
                            diagnostics,
                        )
                    })
                    .collect()
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(point)),
                QueryStep::SelectedPropertyRelationsOf,
            ) => row_relations::selected_property_relation_expansions(
                workspace.expect("selected property relations require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("selected property relations require semantic context"),
                flow_state_cache,
                point,
                cancellation,
                diagnostics,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::FlowRelationsOf(filter),
            ) => flow_relation_expansions(
                workspace.expect("flow-state steps require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("semantic context exists for flow-state steps"),
                flow_state_cache,
                procedure,
                filter,
                cancellation,
                diagnostics,
            ),
            (PipelineValue::StateEvent(value), QueryStep::FlowRelationsOf(filter)) => {
                flow_relations_of_event(analyzer, value, filter, flow_state_cache, diagnostics)
            }
            (PipelineValue::StateEvent(value), QueryStep::BindingInitializerCallsOf) => {
                row_relations::binding_initializer_call_expansions(
                    workspace
                        .expect("binding initializer projection requires a semantic workspace"),
                    value,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::ControlRelations(filter),
            ) => {
                control_expansion_subject = Some((
                    procedure.wire_id(),
                    crate::analyzer::common::language_for_file(procedure.file()),
                ));
                let relations = match reaches_demand {
                    Some((request, applied)) => {
                        let token = cancellation.cloned().unwrap_or_default();
                        let result = match request {
                            Ok(demand) => control_relation_cache.for_demand(
                                &procedure.handle,
                                procedure.wire_path(),
                                analyzer.project().analysis_generation(),
                                demand,
                                &token,
                                memory_budget,
                            ),
                            Err(exceeded) => Err(*exceeded),
                        };
                        match result {
                            Ok(relations) => {
                                applied.set(true);
                                relations
                            }
                            Err(exceeded) => {
                                analyzer.mark_execution_dependent();
                                reuse.join_in(EXECUTION_DEPENDENT);
                                push_memory_budget_diagnostic(
                                    diagnostics,
                                    exceeded,
                                    "control_reaches_demand",
                                );
                                exhausted = true;
                                break 'rows;
                            }
                        }
                    }
                    None => control_relation_cache.for_procedure(
                        analyzer,
                        semantic
                            .as_mut()
                            .expect("control relations require semantic context"),
                        procedure,
                        analyzer.project().analysis_generation(),
                        filter,
                        cancellation,
                    ),
                };
                control_expansions = Some(control_relation_expansions(
                    analyzer,
                    control_relation_cache,
                    procedure,
                    filter,
                    relations,
                    cancellation,
                    diagnostics,
                ));
                Vec::new()
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::FailureHandlerState) => {
                failure_handler_state::failure_handler_state_expansions(
                    analyzer,
                    workspace,
                    failure_handler_state_cache,
                    seed,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::BranchRelations(filter)) => {
                branch_relations::branch_relation_expansions(
                    analyzer,
                    workspace,
                    semantic,
                    branch_relation_cache,
                    environment_cache,
                    seed,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppExpressions) => {
                cpp_expressions::expansions_for_seed(analyzer, cpp_expression_cache, seed)
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppInconsistentLoopDirection) => {
                cpp_range_relations::inconsistent_loop_direction_expansions(
                    analyzer,
                    seed,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppUnsafeArrayForDaysOfTheYear) => {
                cpp_range_relations::unsafe_array_for_days_of_the_year_expansions(
                    analyzer,
                    seed,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::StructuralMatch(seed), QueryStep::CppProvenance(filter)) => {
                provenance::provenance_expansions(
                    workspace,
                    semantic,
                    seed,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::CallBinding(value), QueryStep::CppProvenance(filter)) => {
                provenance::provenance_expansions_for_call_binding(
                    workspace,
                    semantic,
                    value,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::LoopRelations,
            ) => loop_relations::loop_relation_expansions(
                workspace.expect("loop relations require a semantic workspace"),
                semantic
                    .as_mut()
                    .expect("loop relations require semantic context"),
                flow_state_cache,
                cancellation,
                diagnostics,
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::StatementReachability,
            ) => statement_reachability::statement_reachability_expansions(
                workspace.expect("statement reachability requires a semantic workspace"),
                cancellation,
                diagnostics,
                procedure,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::PendingCleanupFlows,
            ) => pending_cleanup_flow::pending_cleanup_flow_expansions(
                analyzer,
                procedure,
                cancellation,
                diagnostics,
                reuse,
            ),
            (
                PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)),
                QueryStep::GuardsOf,
            ) => guard_expansions(procedure, diagnostics),
            (PipelineValue::File(file), QueryStep::TargetOf) => {
                build_target_expansions(topology_cache, analyzer, file, diagnostics)
            }
            (PipelineValue::File(file), QueryStep::SourceSetOf) => {
                source_set_expansions(topology_cache, analyzer, file, diagnostics)
            }
            (PipelineValue::File(file), QueryStep::BuildConfigurationOf) => {
                build_configuration_expansions(topology_cache, analyzer, token, file, diagnostics)
            }
            (PipelineValue::BuildTarget(target), QueryStep::TopologyEdgesOf) => {
                topology_edge_expansions(analyzer, topology_cache, target, diagnostics)
            }
            (PipelineValue::File(file), QueryStep::RewritePathsOf(filter)) => {
                rewrite_path_expansions(
                    analyzer,
                    rewrite_path_cache,
                    file,
                    filter,
                    cancellation,
                    diagnostics,
                )
            }
            (PipelineValue::FlowRelation(value), QueryStep::FlowSource) => {
                vec![pipeline_expansion(PipelineValue::StateEvent(Box::new(
                    value.endpoint(false),
                )))]
            }
            (PipelineValue::FlowRelation(value), QueryStep::FlowTarget) => {
                vec![pipeline_expansion(PipelineValue::StateEvent(Box::new(
                    value.endpoint(true),
                )))]
            }
            (PipelineValue::ReferenceEdge(value), QueryStep::EdgeTarget) => {
                vec![pipeline_expansion(PipelineValue::Declaration(
                    value.target.clone(),
                ))]
            }
            (PipelineValue::ResolutionCandidate(value), QueryStep::CandidateTarget) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                environment::candidate_unit(&value.candidate.candidate)
                    .and_then(|unit| indexed.get(analyzer, unit))
                    .map(|declaration| {
                        vec![pipeline_expansion(PipelineValue::Declaration(declaration))]
                    })
                    .unwrap_or_default()
            }
            (PipelineValue::GenerationSite(value), QueryStep::Generates) => {
                let result = &value.result;
                value
                    .row()
                    .generated
                    .iter()
                    .filter_map(|(unit, _)| {
                        result.states.iter().position(|state| &state.unit == unit)
                    })
                    .map(|index| {
                        pipeline_expansion(PipelineValue::DeclarationState(
                            materialization::DeclarationStateValue {
                                file: value.file.clone(),
                                result: Arc::clone(result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::Declaration(declaration), QueryStep::DeclarationStateOf(filter)) => {
                let file = declaration.unit.source().clone();
                let result = materialization_cache.materialization_for(analyzer, &file);
                // A filter over the configuration gate depends on the gating
                // axis: an unevaluated configuration must surface as
                // incomplete, never as a confidently gated/ungated answer.
                let required_axes: &[crate::structural::materialization::MaterializationAxis] =
                    if filter.config_gated.is_some() {
                        materialization::DECLARATION_STATE_AND_GATING_QUERY_AXES
                    } else {
                        materialization::DECLARATION_STATE_QUERY_AXES
                    };
                materialization_cache.report_completeness(
                    &file,
                    &result,
                    required_axes,
                    diagnostics,
                );
                result
                    .states
                    .iter()
                    .enumerate()
                    .filter(|(_, state)| {
                        state.unit == declaration.unit
                            && filter.matches(
                                state.origin,
                                state.declaration_only,
                                state.config_gated,
                            )
                    })
                    .map(|(index, _)| {
                        pipeline_expansion(PipelineValue::DeclarationState(
                            materialization::DeclarationStateValue {
                                file: file.clone(),
                                result: Arc::clone(&result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::Declaration(declaration), QueryStep::GeneratedBy) => {
                let file = declaration.unit.source().clone();
                let result = materialization_cache.materialization_for(analyzer, &file);
                materialization_cache.report_completeness(
                    &file,
                    &result,
                    materialization::GENERATION_SITE_QUERY_AXES,
                    diagnostics,
                );
                result
                    .sites
                    .iter()
                    .enumerate()
                    .filter(|(_, site)| {
                        site.generated
                            .iter()
                            .any(|(unit, _)| unit == &declaration.unit)
                    })
                    .map(|(index, _)| {
                        pipeline_expansion(PipelineValue::GenerationSite(
                            materialization::GenerationSiteValue {
                                file: file.clone(),
                                result: Arc::clone(&result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::DeclarationState(value), QueryStep::GeneratedBy) => {
                let unit = value.row().unit.clone();
                let result = &value.result;
                result
                    .sites
                    .iter()
                    .enumerate()
                    .filter(|(_, site)| {
                        site.generated
                            .iter()
                            .any(|(candidate, _)| candidate == &unit)
                    })
                    .map(|(index, _)| {
                        pipeline_expansion(PipelineValue::GenerationSite(
                            materialization::GenerationSiteValue {
                                file: value.file.clone(),
                                result: Arc::clone(result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::DeclarationState(value), QueryStep::ImplementationOf) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let unit = &value.row().unit;
                value
                    .result
                    .links
                    .iter()
                    .filter(|link| &link.stub == unit)
                    .filter_map(|link| link.implementation.as_ref())
                    .filter_map(|implementation| indexed.get(analyzer, implementation))
                    .map(|declaration| pipeline_expansion(PipelineValue::Declaration(declaration)))
                    .collect()
            }
            (PipelineValue::Declaration(declaration), QueryStep::ImplementationOf) => {
                let file = declaration.unit.source().clone();
                let result = materialization_cache.materialization_for(analyzer, &file);
                materialization_cache.report_completeness(
                    &file,
                    &result,
                    materialization::IMPLEMENTATION_QUERY_AXES,
                    diagnostics,
                );
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                result
                    .links
                    .iter()
                    .filter(|link| link.stub == declaration.unit)
                    .filter_map(|link| link.implementation.as_ref())
                    .filter_map(|implementation| indexed.get(analyzer, implementation))
                    .map(|found| pipeline_expansion(PipelineValue::Declaration(found)))
                    .collect()
            }
            (PipelineValue::Declaration(declaration), QueryStep::StubsOf) => {
                // The inverse of `implementation-of` (#1660): the linkage is
                // derived per file, and a stub links only within its own file,
                // so the implementation's file holds every link that answers.
                let file = declaration.unit.source().clone();
                let result = materialization_cache.materialization_for(analyzer, &file);
                materialization_cache.report_completeness(
                    &file,
                    &result,
                    materialization::IMPLEMENTATION_QUERY_AXES,
                    diagnostics,
                );
                result
                    .links
                    .iter()
                    .filter(|link| link.implementation.as_ref() == Some(&declaration.unit))
                    .filter_map(|link| {
                        result
                            .states
                            .iter()
                            .position(|state| state.unit == link.stub)
                    })
                    .map(|index| {
                        pipeline_expansion(PipelineValue::DeclarationState(
                            materialization::DeclarationStateValue {
                                file: file.clone(),
                                result: Arc::clone(&result),
                                index,
                            },
                        ))
                    })
                    .collect()
            }
            (PipelineValue::Export(value), QueryStep::ExportTarget) => {
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                value
                    .row()
                    .target
                    .as_ref()
                    .and_then(|unit| indexed.get(analyzer, unit))
                    .map(|declaration| {
                        vec![pipeline_expansion(PipelineValue::Declaration(declaration))]
                    })
                    .unwrap_or_default()
            }
            (PipelineValue::QualifiedPath(value), QueryStep::SegmentsOf(options)) => {
                // A resolved request derives the file's resolved variant and
                // re-anchors this path's segments in it, so the rows carry
                // statuses; a plain request reuses the result the path row
                // already shares.
                let derived = if options.resolved {
                    path_cache
                        .paths_for(analyzer, &value.file, true, cancellation)
                        .map(|result| (result, RESOLVED_PATH_QUERY_AXES))
                } else {
                    Some((Arc::clone(&value.result), PATH_QUERY_AXES))
                };
                let Some((result, axes)) = derived else {
                    // Only cancellation makes the derivation refuse; the
                    // surrounding loop's own cancellation check reports it,
                    // and an empty expansion list adds nothing meanwhile.
                    release_input_row(row, input_reservation);
                    continue;
                };
                path_cache.report_completeness(analyzer, &value.file, &result, axes, diagnostics);
                let terminal = value.row().terminal_node;
                result
                    .segments
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| row.path_terminal_node == terminal)
                    .map(|(index, _)| {
                        pipeline_expansion(PipelineValue::PathSegment(SegmentValue {
                            file: value.file.clone(),
                            result: Arc::clone(&result),
                            index,
                        }))
                    })
                    .collect()
            }
            (PipelineValue::PathSegment(value), QueryStep::SegmentTarget) => {
                // The step needs each segment's own resolution; a row from a
                // rows-only derivation is re-anchored in the resolved variant
                // by its (path, ordinal) identity.
                let indexed = indexed_declarations
                    .as_deref_mut()
                    .expect("semantic declaration index exists");
                let row = value.row();
                let resolved_row;
                let resolution = if row.resolution.is_some() {
                    row.resolution.as_ref()
                } else {
                    match path_cache.paths_for(analyzer, &value.file, true, cancellation) {
                        Some(result) => {
                            path_cache.report_completeness(
                                analyzer,
                                &value.file,
                                &result,
                                RESOLVED_PATH_QUERY_AXES,
                                diagnostics,
                            );
                            resolved_row = result
                                .segments
                                .iter()
                                .find(|candidate| {
                                    candidate.path_terminal_node == row.path_terminal_node
                                        && candidate.ordinal == row.ordinal
                                })
                                .cloned();
                            resolved_row
                                .as_ref()
                                .and_then(|row| row.resolution.as_ref())
                        }
                        None => None,
                    }
                };
                resolution
                    .map(|resolution| {
                        resolution
                            .targets
                            .iter()
                            .filter_map(|unit| indexed.get(analyzer, unit))
                            .map(|declaration| {
                                pipeline_expansion(PipelineValue::Declaration(declaration))
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            }
            _ => unreachable!("query step domains are validated before execution"),
        };
        let mut expansions = expansions
            .into_iter()
            .map(|mut expansion| {
                expansion.value = match expansion.value {
                    PipelineValue::Semantic(SemanticPipelineValue::Procedure(value)) => {
                        PipelineValue::Semantic(SemanticPipelineValue::ProcedureReference(
                            Box::new(value.reference()),
                        ))
                    }
                    PipelineValue::Semantic(SemanticPipelineValue::ProgramPoint(value)) => {
                        PipelineValue::Semantic(SemanticPipelineValue::ProgramPointReference(
                            Box::new(value.reference()),
                        ))
                    }
                    PipelineValue::Semantic(SemanticPipelineValue::ControlEdge(value)) => {
                        PipelineValue::Semantic(SemanticPipelineValue::ControlEdgeReference(
                            Box::new(value.reference()),
                        ))
                    }
                    value => value,
                };
                expansion
            })
            .collect::<Vec<_>>();
        // Canonical endpoint identity is fixed before row keys or deduplication.
        for expansion in &mut expansions {
            if let PipelineValue::PythonRuleFact(value) = &mut expansion.value {
                let premises = std::mem::take(&mut value.hierarchy_premises);
                if let Some((PipelineTraceValue::PythonRuleFact(traced), _)) =
                    expansion.trace.last_mut()
                {
                    traced.hierarchy_premises.clear();
                }
                python_class_hierarchy::attach_hierarchy_premises(expansion, &premises);
            }
            if let PipelineValue::PythonHierarchyFact(value) = &mut expansion.value {
                value.finalize_endpoints(analyzer);
                // Producers attach the final basis/coverage after constructing
                // the expansion. Refresh its retained step value as well.
                if let Some((PipelineTraceValue::PythonHierarchyFact(traced), _)) =
                    expansion.trace.last_mut()
                {
                    *traced = value.clone();
                }
            }
        }
        // Record every produced fact before downstream filters can discard partial rows.
        for expansion in &expansions {
            if let PipelineValue::PythonHierarchyFact(value) = &expansion.value {
                python_fact_diagnostics.record_hierarchy_fact(analyzer, value, diagnostics);
            }
            let PipelineValue::PythonRuleFact(value) = &expansion.value else {
                continue;
            };
            if value.row.completeness == "complete" {
                continue;
            }
            if !diagnostic_relation_predicates.is_empty() {
                let mut diagnostic_row = row.clone();
                diagnostic_row.value = expansion.value.clone();
                diagnostic_row.row_projection.clear();
                // Metadata uses canonical fields. An unreadable predicate
                // cannot establish irrelevance, so retain its obligation.
                if matches!(
                    row_predicates_match(analyzer, &diagnostic_row, diagnostic_relation_predicates),
                    Ok(RowPredicateMatch::NoMatch)
                ) {
                    continue;
                }
            }
            python_fact_diagnostics.record_rule_fact(analyzer, expansion, diagnostics);
        }
        let expansions = project_direct_receiver_terminal(step, expansions);
        // The base and summary result-contract projections are total relations. The base step
        // emits a modeled contract or terminal uncertainty row for every call
        // shape, and optional use validation preserves every contract row even
        // when its semantic answer is open. The generic semantic stop would
        // otherwise retain the first exhausted row and silently omit the rest.
        if !matches!(
            step,
            QueryStep::CallResultContracts
                | QueryStep::CallResultObligations
                | QueryStep::ResultContractUses
                | QueryStep::ResultSubjectUses
        ) && semantic
            .as_ref()
            .is_some_and(|service| service.work().budget_exhausted)
        {
            row_exhausted = true;
        }

        if let Some(instrumentation) = instrumentation.as_deref_mut() {
            instrumentation.relation_expansions = instrumentation
                .relation_expansions
                .saturating_add(expansions.len());
        }

        enum ProducedExpansion {
            Ordinary(PipelineExpansion),
            Control(control_relations::ControlRelationCandidate),
        }
        let streaming_control = control_expansions.is_some();
        for (expansion_index, expansion) in expansions
            .into_iter()
            .map(|expansion| Ok(ProducedExpansion::Ordinary(expansion)))
            .chain(
                control_expansions
                    .into_iter()
                    .flatten()
                    .map(|result| result.map(ProducedExpansion::Control)),
            )
            .enumerate()
        {
            let mut expansion = match expansion {
                Ok(ProducedExpansion::Ordinary(expansion)) => expansion,
                Ok(ProducedExpansion::Control(candidate)) => {
                    let PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)) =
                        &row.value
                    else {
                        unreachable!("control relation rows expand from a procedure");
                    };
                    let value = candidate.project(procedure);
                    let heap = memory_accounting::control_relation_heap(&value);
                    match BudgetedArc::try_new(memory_budget, seed_cache, value, heap) {
                        Ok(value) => pipeline_expansion(PipelineValue::ControlRelation(value)),
                        Err(exceeded) => {
                            push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                            analyzer.mark_execution_dependent();
                            reuse.join_in(EXECUTION_DEPENDENT);
                            row_exhausted = true;
                            break;
                        }
                    }
                }
                Err(stop) => {
                    // The lazy control expansion yields `Err` only from its
                    // cancellation/deadline stop (`ControlRelationExpansionStop`
                    // is built nowhere else), so any other reason is a bug.
                    assert!(
                        matches!(
                            stop.reason,
                            super::control_relations::ControlRelationIncompleteReason::Stopped { .. }
                        ),
                        "control expansion stop must be a cancellation or deadline stop"
                    );
                    let (subject, language) = control_expansion_subject
                        .as_ref()
                        .expect("only control expansion produces a stop");
                    control_relation_cache.report_expansion_stop(
                        analyzer,
                        subject,
                        *language,
                        stop,
                        diagnostics,
                    );
                    break 'rows;
                }
            };
            if streaming_control && let Some(instrumentation) = instrumentation.as_deref_mut() {
                instrumentation.relation_expansions =
                    instrumentation.relation_expansions.saturating_add(1);
            }
            if !expansion.budgeted
                && brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                    budget.pipeline_rows,
                    max_pipeline_rows,
                )
                .try_allow(1)
                .is_err()
            {
                exhausted = true;
                break 'rows;
            }
            if !expansion.budgeted {
                budget.pipeline_rows += 1;
            }
            // Preserve full nonlocal dependencies, but retain only demanded
            // terminal rows before allocating their provenance/output table.
            if sink_sites.is_some_and(|sites| !sites.contains(&expansion.value)) {
                continue;
            }
            if (window_result_contract_artifacts
                && matches!(
                    &expansion.value,
                    PipelineValue::CallResultContract(value)
                        if !value.terminal && value.result_ordinal.is_some()
                ))
                || (window_result_subject_artifacts
                    && matches!(&expansion.value, PipelineValue::ResultSubjectUse(_)))
                || (window_decorated_parameter_artifacts
                    && matches!(
                        &expansion.value,
                        PipelineValue::DecoratedParameter(value) if value.semantic.is_some()
                    ))
            {
                artifact_window_has_policy_row = true;
            }
            if let Some(input_order) = &input_order {
                let rank = (input_order[&original_key], expansion_index);
                output_order
                    .entry(expansion.value.key())
                    .and_modify(|existing| *existing = (*existing).min(rank))
                    .or_insert(rank);
            }
            let key = expansion.value.key();
            // Dispatch rows get their final root-specific key at insertion.
            let existing = if matches!(expansion.value, PipelineValue::DispatchTarget(_)) {
                None
            } else {
                indexes.get(&key).map(|&idx| &output[idx])
            };
            let window_order = input_order
                .as_ref()
                .map(|order| (order[&original_key], expansion_index));
            let trace_count = retained_expansion_traces(&row.traces, existing, window_order);
            let mut estimated_delta = row.traces[..trace_count]
                .iter()
                .map(|trace| trace.tracked_bytes)
                .sum::<usize>();
            if trace_count != 0 {
                estimated_delta = estimated_delta
                    .saturating_add(memory_accounting::expansion_step_bytes(
                        op_bytes,
                        &expansion.trace,
                    ))
                    .saturating_add(
                        BudgetedArc::<PipelineTraceStepNode>::allocation_bytes(0)
                            .saturating_mul(trace_count)
                            .saturating_mul(expansion.trace.len()),
                    );
            }
            if existing.is_none() {
                estimated_delta = estimated_delta
                    .saturating_add(std::mem::size_of::<PipelineRow>())
                    .saturating_add(memory_accounting::pipeline_value_heap_bytes(
                        &expansion.value,
                    ))
                    .saturating_add(memory_accounting::pipeline_key_bytes(&key));
            }
            if let Err(exceeded) = retry_after_seed_eviction(seed_cache, || {
                let live_bytes = memory_budget.local_live_bytes();
                let capacity_bytes = memory_budget.local_capacity_bytes();
                if estimated_delta > 0
                    && live_bytes.saturating_add(estimated_delta) > capacity_bytes
                {
                    Err(MemoryBudgetExceeded {
                        scope:
                            brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::Policy,
                        attempted_bytes: estimated_delta,
                        live_bytes,
                        capacity_bytes,
                    })
                } else {
                    Ok(())
                }
            }) {
                push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                row_exhausted = true;
                break;
            }
            if let PipelineValue::StructuralMatch(seed) = &mut expansion.value
                && seed.memory.owned.bytes() == 0
            {
                let mut charged = (**seed).clone();
                let mut reservation = MemoryReservation::new(Arc::clone(memory_budget));
                if let Err(exceeded) = charged.charge(&mut reservation, seed_cache) {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    row_exhausted = true;
                    break;
                }
                *seed = Arc::new(charged);
                for (value, _) in &mut expansion.trace {
                    if let PipelineTraceValue::StructuralMatch(traced) = value {
                        *traced = Arc::clone(seed);
                    }
                }
            }
            let traces = match link_expansion_traces(
                memory_budget,
                seed_cache,
                row.traces[..trace_count].iter(),
                step,
                op_bytes,
                expansion.trace,
                window_order,
            ) {
                Ok(traces) => traces,
                Err(exceeded) => {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                    analyzer.mark_execution_dependent();
                    reuse.join_in(EXECUTION_DEPENDENT);
                    row_exhausted = true;
                    break;
                }
            };
            let path_evidence = expansion.call_path_evidence.or_else(|| {
                (key == row.value.key())
                    .then(|| row.call_path_evidence.clone())
                    .flatten()
            });
            let path_bytes = path_evidence
                .as_ref()
                .map_or(0, memory_accounting::call_path_evidence_bytes);
            if let Err(exceeded) =
                reserve_query_bytes(seed_cache, &mut output_reservation, path_bytes)
            {
                push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                row_exhausted = true;
                break;
            }
            if let Err(exceeded) = insert_pipeline_row_budgeted(
                &mut output,
                &mut indexes,
                expansion.value,
                traces,
                row.provenance_truncated || trace_count < row.traces.len(),
                &mut output_reservation,
                &mut index_reservation,
                seed_cache,
            ) {
                output_reservation.release(path_bytes);
                push_memory_budget_diagnostic(diagnostics, exceeded, "pipeline_step");
                analyzer.mark_execution_dependent();
                reuse.join_in(EXECUTION_DEPENDENT);
                row_exhausted = true;
                break;
            }
            if let Some(evidence) = path_evidence {
                let target = &mut output[indexes[&key]];
                let old_bytes = target
                    .call_path_evidence
                    .as_ref()
                    .map_or(0, memory_accounting::call_path_evidence_bytes);
                match &mut target.call_path_evidence {
                    Some(existing) => existing.merge(evidence),
                    slot @ None => *slot = Some(evidence),
                }
                let new_bytes = target
                    .call_path_evidence
                    .as_ref()
                    .map_or(0, memory_accounting::call_path_evidence_bytes);
                output_reservation.release((old_bytes + path_bytes).saturating_sub(new_bytes));
                target.tracked_bytes = target.tracked_bytes - old_bytes + new_bytes;
            }
        }
        release_input_row(row, input_reservation);
        if row_exhausted {
            exhausted = true;
            break;
        }
    }

    // The key ledger can refuse before this binding starts. Retain that
    // stop even when its ordinary semantic admission yielded no procedure.
    if let Some((Err(exceeded), _)) = reaches_demand
        && !exhausted
    {
        analyzer.mark_execution_dependent();
        reuse.join_in(EXECUTION_DEPENDENT);
        push_memory_budget_diagnostic(diagnostics, *exceeded, "control_reaches_demand");
        exhausted = true;
    }

    if let Some(semantic) = semantic.as_mut() {
        semantic.release_definition_operations();
    }

    if window_semantic_artifacts {
        if artifact_window_has_policy_row {
            semantic
                .as_mut()
                .expect("windowed semantic context exists")
                .retain_artifact_window_dependencies();
        }
        semantic
            .as_mut()
            .expect("windowed semantic context exists")
            .release_artifact_window();
        flow_state_cache.release_file_window();
        control_relation_cache.release_file_window();
    }
    if release_effect_file_windows {
        call_cache
            .effects
            .read_mut(&memo_attribution(analyzer), |effects| {
                effects.release_file_window()
            });
    }

    if step == &QueryStep::ProcedureOf {
        semantic
            .as_mut()
            .expect("procedure inventory has a semantic context")
            .finish_reference_inventory();
    }
    if window_procedure_artifacts {
        output.sort_by_key(|row| output_order[&row.value.key()]);
    }
    for (
        (ordinal, field, path, withheld_rows_path, origin_path),
        UndecidedPredicateSites { details, sites },
    ) in undecided_predicate_sites
    {
        let items = details
            .iter()
            .map(|item| item as &dyn std::fmt::Debug)
            .chain(sites.iter().map(|item| item as &dyn std::fmt::Debug))
            .collect::<Vec<_>>();
        push_diagnostic_with(diagnostics, || {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: origin_path.as_deref().map_or(
                    DiagnosticOriginPaths::Global,
                    DiagnosticOriginPaths::single_portable_path,
                ),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::RowPredicateUndecided,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "row predicate {ordinal} on {field:?} in {path:?} is undecided ({details:?}); withheld sites: {sites:?}"
                    ),
                    format_args!(
                        "row predicate {ordinal} on {field:?} in {path:?} is undecided; details_count={}, withheld_site_count={}",
                        details.len(),
                        sites.len()
                    ),
                    items.iter(),
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            })
        });
    }

    if let QueryStep::AbsentMember(proof) = step {
        output.retain(|row| {
            let PipelineValue::AbsentMemberFinding(finding) = &row.value else {
                unreachable!("absent_member emits only absent-member findings");
            };
            match proof {
                AbsentMemberProofFilter::Proven => finding.proof.is_proven(),
                AbsentMemberProofFilter::Conditional => !finding.proof.is_proven(),
                AbsentMemberProofFilter::Any => true,
            }
        });
        output.truncate(max_step_outputs.maximum());
    }

    if window_procedure_artifacts {
        output.truncate(requested_step_outputs.maximum());
        for row in &mut output {
            for trace in &mut row.traces {
                trace.window_order = None;
            }
        }
    }

    if filter_witnessed_candidate && !filter_selected_candidate {
        push_diagnostic_with(diagnostics, || {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::CallBindingSelectorRejected,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: format!(
                    "{} rejected every witnessed call-binding candidate",
                    step.label()
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            })
        });
    }

    if step == &QueryStep::ImportersOf
        && let Some(graph) = import_graph
    {
        unsupported_languages.extend(graph.unsupported_languages());
    }

    for language in unsupported_languages {
        push_diagnostic_with(diagnostics, || {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::UnsupportedImportAnalysis,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message: format!(
                    "{} does not provide structured import analysis; {} omitted its affected files",
                    language.config_label(),
                    step.label()
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            })
        });
    }
    if matches!(step, QueryStep::ImportsOf | QueryStep::ImportersOf) && has_input_rows {
        let seed_files = dynamic_import_seed_files.as_deref();
        match analyzer.dynamic_import_sources(seed_files) {
            Ok(sources) => {
                let mut by_language = BTreeMap::<String, Vec<String>>::new();
                for (language, path) in sources {
                    by_language.entry(language).or_default().push(path);
                }
                for (language, mut paths) in by_language {
                    paths.sort_unstable();
                    paths.dedup();
                    push_diagnostic_with(diagnostics, || {
                        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::Global,
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: Default::default(),
                            call_relation_facts: None,
                            uses_omissions: Vec::new(),
                            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                            related: Vec::new(),
                            source: None,
                            code: CodeQueryDiagnosticCode::DynamicImportTarget,
                            impact: CodeQueryDiagnosticImpact::Incomplete,
                            branch: Vec::new(),
                            language: Language::from_config_label(&language)
                                .expect("workspace language labels map to diagnostic languages")
                                .config_label(),
                            message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                                format_args!(
                                    "dynamic include/require targets in workspace files {:?} were omitted from import traversal",
                                    paths
                                ),
                                format_args!(
                                    "dynamic include/require targets were omitted from import traversal"
                                ),
                                paths.iter(),
                            ),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: None,
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        })
                    });
                }
            }
            Err(error) => {
                access_failure.get_or_insert_with(|| {
                    format!("reading live dynamic import sources failed: {error}")
                });
            }
        }
    }
    append_semantic_omission_diagnostics(diagnostics, step, semantic_omissions);
    // Each input owns its diagnostic. Shared step counts change with slicing.
    for (code, language, operation, reason, cause) in receiver_diagnostics {
        let message = if reason == RECEIVER_PIPELINE_OUTPUT_CAP_REASON {
            format!("{operation} omitted receiver analysis inputs at the pipeline output cap")
        } else if code == CodeQueryDiagnosticCode::ReceiverAnalysisFailed {
            format!("{operation} receiver analysis failed: {reason}")
        } else {
            format!("{operation} receiver analysis is incomplete: {reason}")
        };
        diagnostics.push(super::QueryExecutionState::diagnostic(
            analyzer,
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: match cause {
                    Some(cause) => brokk_bifrost_rql::Incompleteness::Operational(cause),
                    None => brokk_bifrost_rql::Incompleteness::Content,
                },
                related: Vec::new(),
                source: None,
                code,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message,
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }),
            cause,
        ));
    }
    reuse.join_in(member_step.reuse);
    reuse.join_in(python_import_site_cache.reuse);
    diagnostics.extend(member_step.diagnostics());
    if let Some(instrumentation) = instrumentation {
        let index_bytes = indexes.capacity().saturating_mul(
            std::mem::size_of::<PipelineKey>().saturating_add(std::mem::size_of::<usize>()),
        );
        instrumentation.temporary_capacity_bytes_lower_bound =
            u64::try_from(index_bytes).unwrap_or(u64::MAX);
    }
    if compute_depth_bound_status
        && let QueryStep::Callers(filter) | QueryStep::Callees(filter) = step
    {
        let bounded_exhausted = exhausted;
        let status = if exhausted {
            DepthBoundStatus::Unknown
        } else {
            probe_call_depth_bound(
                analyzer,
                token,
                step,
                filter,
                call_cache,
                budget,
                limits,
                cancellation,
                &mut call_depth_probe,
            )
        };
        if let Some(mut answer) = call_depth_probe.answer.take() {
            if answer.budget_stopped {
                exhausted = true;
                push_budget_diagnostic(diagnostics, budget, limits, Some(budget), "call_depth");
            }
            answer.membership_unknown |= bounded_exhausted || input_incomplete;
            depth_answers.push(answer);
        } else {
            depth_answers.push(units::BoundedCallAnswer {
                traversal: String::new(),
                members: Vec::new(),
                frontier: Vec::new(),
                bound: filter.depth.get(),
                undecided_frontier: Vec::new(),
                membership_unknown: true,
                budget_stopped: exhausted,
            });
        }
        join_depth_bound_status(depth_bound_status, Some(status));
    }
    drop(indexes);
    drop(index_reservation);
    (output, output_reservation, exhausted, receiver_truncated)
}

pub(super) fn retain_trace_step(
    budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    op: &QueryStep,
    op_bytes: usize,
    value: PipelineTraceValue,
    via: Option<PipelineVia>,
) -> Result<BudgetedArc<PipelineTraceStep>, MemoryBudgetExceeded> {
    let value = match value {
        PipelineTraceValue::PreparedSemantic(snapshot) => {
            let heap = memory_accounting::semantic_trace_snapshot_heap(&snapshot);
            PipelineTraceValue::Semantic(BudgetedArc::try_new(budget, seed_cache, *snapshot, heap)?)
        }
        other => other,
    };
    let heap = memory_accounting::pipeline_trace_step_bytes_with_op(op_bytes, &value, via.as_ref());
    BudgetedArc::try_new(
        budget,
        seed_cache,
        PipelineTraceStep {
            op: Box::new(op.clone()),
            value,
            via,
        },
        heap,
    )
}

fn link_expansion_traces<'a>(
    budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    source: impl ExactSizeIterator<Item = &'a PipelineTrace>,
    op: &QueryStep,
    op_bytes: usize,
    expansion: Vec<(PipelineTraceValue, Option<PipelineVia>)>,
    window_order: Option<(usize, usize)>,
) -> Result<Vec<PipelineTrace>, MemoryBudgetExceeded> {
    let mut traces = Vec::with_capacity(source.len());
    if source.len() != 0 {
        let shared_steps = expansion
            .into_iter()
            .map(|(value, via)| retain_trace_step(budget, seed_cache, op, op_bytes, value, via))
            .collect::<Result<Vec<_>, _>>()?;
        for (trace_index, trace) in source.enumerate() {
            let mut trace = trace.clone();
            trace.tracked_bytes = trace.thin_bytes();
            if let Some((input_index, expansion_index)) = window_order {
                trace.window_order = Some((input_index, expansion_index, trace_index));
            }
            for step in &shared_steps {
                trace.push_step(budget, seed_cache, step.clone())?;
            }
            traces.push(trace);
        }
    }
    Ok(traces)
}

/// Count only incoming links that can survive a provenance merge. Windowed
/// inputs can displace existing traces according to their original order.
fn retained_expansion_traces(
    traces: &[PipelineTrace],
    existing: Option<&PipelineRow>,
    window_order: Option<(usize, usize)>,
) -> usize {
    let limit = match (existing, window_order) {
        (Some(existing), Some((input, expansion))) => {
            return (0..traces.len().min(MAX_PROVENANCE_TRACES))
                .take_while(|&index| {
                    let earlier = existing.traces.partition_point(|trace| {
                        trace
                            .window_order
                            .expect("windowed provenance has input order")
                            <= (input, expansion, index)
                    });
                    earlier + index < MAX_PROVENANCE_TRACES
                })
                .count();
        }
        (Some(existing), None) => MAX_PROVENANCE_TRACES.saturating_sub(existing.traces.len()),
        (None, _) => MAX_PROVENANCE_TRACES,
    };
    traces.len().min(limit)
}

#[test]
fn accepts_the_selected_model_id_and_its_declared_alias() {
    let aliases = vec!["member.system.getenv-string".to_owned()];

    assert!(stable_model_identity_matches(
        Some("jdk.java.lang.System.getenv(String)"),
        &aliases,
        "jdk.java.lang.System.getenv(String)"
    ));
    assert!(stable_model_identity_matches(
        Some("jdk.java.lang.System.getenv(String)"),
        &aliases,
        "member.system.getenv-string"
    ));
}

#[test]
fn rejects_an_unrelated_or_partial_alias() {
    let aliases = vec!["member.system.getenv-string".to_owned()];

    assert!(!stable_model_identity_matches(
        Some("jdk.java.lang.System.getenv(String)"),
        &aliases,
        "member.runtime.exec-string"
    ));
    assert!(!stable_model_identity_matches(
        Some("jdk.java.lang.System.getenv(String)"),
        &aliases,
        "member.system.getenv"
    ));
}

#[cfg(test)]
mod capture_anchor_tests {
    use super::*;
    use crate::structural::matcher::CaptureBinding;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#10229: round 6 found anchor copied the entire capture set for every captured range"
    )]
    fn anchored_rows_share_capture_allocation() {
        let bindings = (0..2048)
            .map(|index| CaptureBinding {
                name: "x".into(),
                span: crate::structural::facts::Span {
                    start_byte: index,
                    end_byte: index + 1,
                },
                text: "x".into(),
                start_line: 0,
                start_column: index,
                end_line: 0,
                end_column: index + 1,
                kind: None,
                source_identity: crate::analyzer::semantic::ContentIdentity::hash_bytes(b"x"),
                node: None,
            })
            .collect::<Vec<_>>();
        let matched = FactMatch {
            selected_pattern_source: Default::default(),
            node: 0,
            captures: bindings.into(),
            reported_range: None,
            heuristic: None,
        };
        let facts = FileFacts::from_source_and_rows(
            "x".into(),
            brokk_bifrost_core::analyzer::source_facts::SourceFactRows::new(Vec::new(), Vec::new()),
            brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows::new(
                Vec::new(),
                brokk_bifrost_core::compact_graph::CompactRows::from_parts(vec![0], Vec::new()),
                brokk_bifrost_core::compact_graph::CompactRows::from_parts(vec![0], Vec::new()),
                vec![crate::structural::facts::Span {
                    start_byte: 0,
                    end_byte: 1,
                }],
            ),
        );
        let anchored = capture_anchor_matches(&matched, &facts, "x");
        assert_eq!(anchored.len(), 2048);
        for row in anchored {
            assert!(Arc::ptr_eq(&row.captures, &matched.captures));
        }
    }
}
