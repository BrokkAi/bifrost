use super::super::lexical_environment::EnvironmentFileResult;
use super::results::CodeQueryBindingInitializerCall;
use super::*;
use crate::analyzer::structural::OccurrenceFileResult;
use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;

#[cfg(test)]
thread_local! {
    pub(super) static BINDING_USES_EXPANSIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) struct BindingUsesIndex {
    occurrences: Arc<OccurrenceFileResult>,
    environment: Arc<EnvironmentFileResult>,
    rows: HashMap<String, Vec<usize>>,
    scopes: Vec<u32>,
}

fn traced_occurrences_for_row(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    row: &OccurrenceRow,
    cancellation: Option<&CancellationToken>,
    row_exhausted: &mut bool,
) -> Option<Arc<OccurrenceFileResult>> {
    let traced = environment_cache.traced_occurrences_for(analyzer, &row.file, cancellation);
    if traced.is_none() {
        *row_exhausted = true;
    }
    traced
}

fn traced_occurrence_row<'a>(
    traced: &'a OccurrenceFileResult,
    row: &OccurrenceRow,
) -> Option<&'a OccurrenceRow> {
    traced
        .rows
        .iter()
        .find(|other| other.node == row.node && other.role == row.role)
}

/// How one edge row fares against an edge filter. A row whose owner relation
/// is Unknown cannot be decided against a relation filter that does not list
/// Unknown, nor a row whose reference kind is unclassified against a
/// reference-kind filter. The caller reports either only after every other
/// filter, including the enclosing pattern, has kept the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeFilterMatch {
    Excluded,
    Kept,
    Undecided { relation: bool, kind: bool },
}

/// `unclassified` receives the row's site only when its reference kind is
/// undecided; the caller keeps it once the row survives the enclosing filter.
fn edge_filter_matches(
    filter: &EdgeFilter,
    row: &super::super::reference_edges::ReferenceEdgeRow,
    unclassified: &mut Vec<String>,
) -> EdgeFilterMatch {
    use brokk_bifrost_core::analyzer::structural::edges::OwnerRelation;
    let relation_listed =
        filter.relations.is_empty() || filter.relations.contains(&row.owner_relation);
    // A known relation outside the filter excludes the row before the
    // reference-kind check can record it as unclassified.
    if !(filter.proof.is_none_or(|proof| row.proof == proof)
        && filter
            .surface
            .is_none_or(|surface| row.included_in(surface))
        && (filter.usage_kinds.is_empty() || filter.usage_kinds.contains(&row.usage_kind))
        && (filter.site_classes.is_empty() || filter.site_classes.contains(&row.site_class))
        && (relation_listed || row.owner_relation == OwnerRelation::Unknown))
    {
        return EdgeFilterMatch::Excluded;
    }
    let before = unclassified.len();
    let kind_matches = classified_reference_kind_matches(
        row.reference_kind,
        &filter.reference_kinds,
        &row.site.file,
        row.site.range,
        unclassified,
    );
    let kind_undecided = unclassified.len() > before;
    if !kind_matches && !kind_undecided {
        return EdgeFilterMatch::Excluded;
    }
    if relation_listed && !kind_undecided {
        EdgeFilterMatch::Kept
    } else {
        EdgeFilterMatch::Undecided {
            relation: !relation_listed,
            kind: kind_undecided,
        }
    }
}

fn undecided_owner_relation(
    filter: &EdgeFilter,
    row: &super::super::reference_edges::ReferenceEdgeRow,
) -> CodeQueryDiagnostic {
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::single_file(&row.site.file),
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::EdgeDerivationIncomplete,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(&row.site.file).config_label(),
        message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!(
                "owner relation unknown at {}:{}@{}; requested relations {:?} cannot be decided",
                rel_path_string(&row.site.file),
                row.site.range.start_line,
                row.site.range.start_byte,
                filter.relations
            ),
            format_args!(
                "owner relation unknown at {}:{}@{}; requested relations cannot be decided",
                rel_path_string(&row.site.file),
                row.site.range.start_line,
                row.site.range.start_byte
            ),
            filter.relations.iter(),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

/// Expand one file's occurrence rows, optionally restricted to those lexically
/// inside `containing`.
///
/// Containment is a byte-range test against the facts arena's own ranges, not a
/// re-scan of source text: the enclosing node and the occurrence are both arena
/// nodes of the same file.
#[allow(clippy::too_many_arguments)]
/// The pre-order arena interval of one structural match, used to scope
/// `occurrences-in` by AST identity rather than by byte-range comparison.
#[derive(Debug, Clone, Copy)]
pub(super) struct OccurrenceSubtree {
    pub(super) content_identity: ContentIdentity,
    pub(super) root: u32,
    pub(super) subtree_end: u32,
}

impl OccurrenceSubtree {
    pub(super) fn contains_ambiguity(&self, identity: ContentIdentity, nodes: &[u32]) -> bool {
        assert_eq!(
            self.content_identity, identity,
            "subtree and ambiguity must share an arena"
        );
        nodes
            .get(nodes.partition_point(|&node| node < self.root))
            .is_some_and(|&node| node < self.subtree_end)
    }

    fn contains(&self, row: &OccurrenceRow) -> bool {
        assert_eq!(
            row.content_identity, self.content_identity,
            "one query execution sees one revision of a file, so arena node ids are comparable"
        );
        row.node >= self.root && row.node < self.subtree_end
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn occurrence_expansions_for_file(
    analyzer: &dyn IAnalyzer,
    cache: &mut OccurrenceTraversalCache,
    file: &ProjectFile,
    filter: &OccurrenceFilter,
    containing: Option<OccurrenceSubtree>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    row_exhausted: &mut bool,
) -> Vec<PipelineExpansion> {
    let Some(result) = cache.rows_for_file(analyzer, file, filter, cancellation) else {
        *row_exhausted = true;
        return Vec::new();
    };
    cache.report_subtree_completeness(file, &result, filter, containing, diagnostics);
    occurrences::select_rows(&result, filter)
        .filter(|row| containing.is_none_or(|containing| containing.contains(row)))
        .map(|row| {
            pipeline_expansion(PipelineValue::Occurrence(OccurrenceValue {
                row: Arc::new(row.clone()),
            }))
        })
        .collect()
}

/// Expand occurrences whose exact innermost lexical scope is `scope`.
///
/// Scope membership is answered by the same per-file environment result that
/// produced the scope row; nested scopes are not treated as part of their
/// parent's direct membership.
#[allow(clippy::too_many_arguments)]
pub(super) fn occurrence_expansions_in_scope(
    analyzer: &dyn IAnalyzer,
    cache: &mut OccurrenceTraversalCache,
    scope: &ScopeValue,
    filter: &OccurrenceFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    row_exhausted: &mut bool,
) -> Vec<PipelineExpansion> {
    let Some(result) = cache.rows_for_file(analyzer, &scope.file, filter, cancellation) else {
        *row_exhausted = true;
        return Vec::new();
    };
    cache.report_local_completeness(&scope.file, &result, filter, diagnostics);
    occurrences::select_rows(&result, filter)
        .filter(|row| scope.result.innermost_scope(row.range.start_byte) == Some(scope.index))
        .map(|row| {
            pipeline_expansion(PipelineValue::Occurrence(OccurrenceValue {
                row: Arc::new(row.clone()),
            }))
        })
        .collect()
}

/// Every occurrence of one declaration: its own declaration-name row plus every
/// reference-class row anywhere in the workspace whose resolved target is it.
///
/// Candidate files come from the existing budgeted inbound-reference traversal
/// rather than from a fresh workspace scan, so the step inherits the reference
/// layer's budget accounting and its incompleteness diagnostics. The join
/// itself is on resolved `CodeUnit` identity, never on spelling.
#[allow(clippy::too_many_arguments)]
pub(super) fn occurrences_of_declaration(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    filter: &OccurrenceFilter,
    indexed: &mut IndexedDeclarations,
    reference_cache: &mut ReferenceTraversalCache,
    environment_cache: &mut super::environment::EnvironmentTraversalCache,
    occurrence_cache: &mut OccurrenceTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    max_hits: usize,
    cancellation: Option<&CancellationToken>,
    cache_profile: &mut Option<QueryCacheProfile>,
) -> (Vec<PipelineExpansion>, bool) {
    let (reference_expansions, exhausted) = inbound_reference_expansions(
        analyzer,
        declaration,
        &QueryStep::ReferencesOf(ReferenceTraversalFilter::default()),
        &ReferenceTraversalFilter::default(),
        indexed,
        reference_cache,
        environment_cache,
        budget,
        limits,
        diagnostics,
        max_hits,
        cancellation,
        cache_profile,
        None,
    );

    let mut files = BTreeSet::new();
    files.insert(declaration.unit.source().clone());
    for expansion in &reference_expansions {
        if let PipelineValue::ReferenceSite(site) = &expansion.value {
            files.insert(site.file.clone());
        }
    }

    let mut expansions = Vec::new();
    let mut cancelled = false;
    for file in files {
        let declares_here = file == *declaration.unit.source();
        let Some(result) = occurrence_cache.rows_for_file(analyzer, &file, filter, cancellation)
        else {
            cancelled = true;
            break;
        };
        occurrence_cache.report_completeness(&file, &result, filter, diagnostics);
        let mut selected_rows = occurrences::select_rows(&result, filter)
            .cloned()
            .collect::<Vec<_>>();
        if !occurrence_cache.resolve_targets_for_rows(
            analyzer,
            &file,
            &mut selected_rows,
            cancellation,
        ) {
            cancelled = true;
            break;
        }
        for row in &selected_rows {
            if row.target.is_undecided() {
                // Candidates are withheld for undecided outcomes, so no
                // candidate-file reference can be ruled out of this join.
                diagnostics.push(incomplete_diagnostic(
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    pipeline::occurrence_target_execution_cause(row)
                        .map_or(Incompleteness::Content, Incompleteness::Operational),
                    "workspace",
                    brokk_bifrost_core::bounded_prose!(
                        "occurrences-of target resolution is {} at {}:{}",
                        occurrences::target_status_label(&row.target),
                        crate::path_utils::workspace_relative_slash_path(row.file.rel_path()),
                        row.range.start_byte,
                    ),
                    Vec::new(),
                ));
            }
            let selected = match &row.target {
                OccurrenceTarget::Resolved(units) => units.contains(&declaration.unit),
                OccurrenceTarget::None => {
                    declares_here
                        && row.class == OccurrenceClass::Declaration
                        && row.range.start_byte >= declaration.range.start_byte
                        && row.range.end_byte <= declaration.range.end_byte
                }
                OccurrenceTarget::Lexical(_)
                | OccurrenceTarget::ModeledExternal(_)
                | OccurrenceTarget::Unresolved(_) => false,
                // Same reasoning as the occurrence-target step: this relation
                // is a question about resolution, so a plan reaching it must
                // have asked for it.
                OccurrenceTarget::NotDerived => {
                    debug_assert!(false, "occurrences-of requires derived targets");
                    false
                }
            };
            if selected {
                expansions.push(pipeline_expansion(PipelineValue::Occurrence(
                    OccurrenceValue {
                        row: Arc::new(row.clone()),
                    },
                )));
            }
        }
    }
    (expansions, exhausted || cancelled)
}

/// The innermost lexical scope containing one byte position (#1474).
///
/// A position with no containing scope yields no row rather than a synthesized
/// one: every file has a file scope, so an empty answer means the file has no
/// derivable environment at all, which the completeness report already states.
pub(super) fn scope_of_position(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    file: &ProjectFile,
    position_byte: usize,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let result = environment_cache.environment_for(analyzer, file);
    environment_cache.report_completeness(
        file,
        &result,
        environment::SCOPE_QUERY_AXES,
        diagnostics,
    );
    result
        .innermost_scope(position_byte)
        .map(|index| {
            vec![pipeline_expansion(PipelineValue::LexicalScope(
                ScopeValue {
                    file: file.clone(),
                    result: Arc::clone(&result),
                    index,
                },
            ))]
        })
        .unwrap_or_default()
}

/// The binding of an occurrence's name in effect at its exact position.
///
/// `Incomplete` and `NoBinding` both yield zero rows, but only `Incomplete`
/// reports a diagnostic: "no binding of this name is in effect here" is a
/// complete answer (the name resolves to something other than a lexical
/// binding), while "this file's intervals are not stateable" is not.
pub(super) fn binding_of_expansions(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    row: &OccurrenceRow,
    include_shadowed: bool,
    attribute_file: bool,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let result = environment_cache.environment_for(analyzer, &row.file);
    let report = if attribute_file {
        EnvironmentTraversalCache::report_local_completeness
    } else {
        EnvironmentTraversalCache::report_completeness
    };
    report(
        environment_cache,
        &row.file,
        &result,
        environment::BINDING_QUERY_AXES,
        diagnostics,
    );
    expand_lexical_binding(analyzer, environment_cache, row, &result, include_shadowed)
}

fn expand_lexical_binding(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    row: &OccurrenceRow,
    result: &Arc<EnvironmentFileResult>,
    include_shadowed: bool,
) -> Vec<PipelineExpansion> {
    let outcome = super::super::lexical_environment::binding_of_occurrence(result, row);
    // The occurrence's identity travels with the answer: a binding-of answer is
    // an answer *about one occurrence*, and a consumer that captured that token
    // joins on this rather than guessing which returned binding is theirs.
    let reached_from = row.ast_id();
    let mut binding = |index: usize, shadowed: bool| {
        environment_cache.record_joined_scope(
            analyzer,
            &row.file,
            result.bindings[index].declaring_scope,
        );
        pipeline_expansion(PipelineValue::Binding(BindingValue {
            file: row.file.clone(),
            result: Arc::clone(result),
            index,
            shadowed,
            reached_from: Some(reached_from.clone()),
        }))
    };
    match outcome {
        BindingOfOutcome::Reached(index) => vec![binding(index, false)],
        BindingOfOutcome::Shadowed { winner, shadowed } => {
            let mut expansions = vec![binding(winner, false)];
            if include_shadowed {
                expansions.extend(shadowed.into_iter().map(|index| binding(index, true)));
            }
            expansions
        }
        BindingOfOutcome::NoBinding => Vec::new(),
        BindingOfOutcome::Incomplete(_) => Vec::new(),
    }
}

/// Resolve the lexical binding identity of one exact call argument. This is
/// deliberately a query-local join over the existing occurrence and lexical
/// environment facts; the call-binding producer does not infer identity from
/// a spelling or a rendered range.
#[allow(clippy::too_many_arguments)]
pub(super) fn binding_identity_for_range(
    analyzer: &dyn IAnalyzer,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    file: &ProjectFile,
    facts: &FileFacts,
    range: Range,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Option<String> {
    let filter = OccurrenceFilter {
        classes: vec![OccurrenceClass::Reference],
        roles: vec![
            OccurrenceRole::TypeOperand,
            OccurrenceRole::PathSegment,
            OccurrenceRole::ReceiverPosition,
            OccurrenceRole::ValueReference,
        ],
        ..OccurrenceFilter::default()
    };
    let result = occurrence_cache.rows_for_file(analyzer, file, &filter, cancellation)?;
    occurrence_cache.report_completeness(file, &result, &filter, diagnostics);
    let identity_for = |start_byte: usize,
                        end_byte: usize,
                        environment_cache: &mut EnvironmentTraversalCache,
                        diagnostics: &mut Vec<CodeQueryDiagnostic>| {
        let identities = result
            .rows
            .iter()
            .filter(|row| row.range.start_byte == start_byte && row.range.end_byte == end_byte)
            .flat_map(|row| {
                binding_of_expansions(analyzer, environment_cache, row, false, false, diagnostics)
            })
            .map(|expansion| match expansion.value {
                PipelineValue::Binding(binding) => binding.id(),
                _ => unreachable!("binding_of emits binding rows"),
            })
            .collect::<HashSet<_>>();
        (identities.len() == 1).then(|| identities.into_iter().next().unwrap())
    };
    let mut identities = HashSet::default();
    identities.extend(
        result
            .rows
            .iter()
            .filter(|row| row.range == range)
            .flat_map(|row| {
                binding_of_expansions(analyzer, environment_cache, row, false, false, diagnostics)
            })
            .map(|expansion| match expansion.value {
                PipelineValue::Binding(binding) => binding.id(),
                _ => unreachable!("binding_of emits binding rows"),
            }),
    );
    let identity = (identities.len() == 1).then(|| identities.into_iter().next().unwrap())?;

    let reassigned = facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(node_id, node)| {
            node.kind == NormalizedKind::Assignment
                && facts
                    .role_targets(*node_id as u32, Role::Operator)
                    .next()
                    .is_some()
        })
        .flat_map(|(node_id, _)| facts.role_targets(node_id as u32, Role::Left))
        .map(|target| target.span)
        .filter_map(|target_range| {
            identity_for(
                target_range.start_byte,
                target_range.end_byte,
                environment_cache,
                diagnostics,
            )
        })
        .any(|target_identity| target_identity == identity);
    if reassigned {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            ambiguity_sites: Vec::new(),
            origin_paths: DiagnosticOriginPaths::single_file(file),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: crate::analyzer::common::language_for_file(file).config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "{} lexical path binding has an assignment write in its file; same-path identity is incomplete",
                super::rel_path_string(file)
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
        return None;
    }
    Some(identity)
}

/// The binder-class occurrence row of one binding's declaring token.
///
/// A binding whose local name is not spelled by a classified token has no
/// occurrence to return; that is the honest answer, and the binding row's
/// absent `ast_id` already says so.
pub(super) fn binding_occurrence_expansions(
    analyzer: &dyn IAnalyzer,
    occurrence_cache: &mut OccurrenceTraversalCache,
    value: &BindingValue,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    row_exhausted: &mut bool,
) -> Vec<PipelineExpansion> {
    let Some(node) = value.selected_row().node else {
        return Vec::new();
    };
    let filter = OccurrenceFilter {
        classes: vec![OccurrenceClass::Binding],
        ..OccurrenceFilter::default()
    };
    let Some(result) =
        occurrence_cache.rows_for_file(analyzer, value.file(), &filter, cancellation)
    else {
        *row_exhausted = true;
        return Vec::new();
    };
    occurrence_cache.report_local_completeness(value.file(), &result, &filter, diagnostics);
    result
        .rows
        .iter()
        .filter(|row| row.node == node && row.class == OccurrenceClass::Binding)
        .map(|row| {
            pipeline_expansion(PipelineValue::Occurrence(OccurrenceValue {
                row: Arc::new(row.clone()),
            }))
        })
        .collect()
}

/// Reference occurrences whose exact lexical binding is `value`.
///
/// The relation is a query-local join over classified occurrences and
/// `binding-of`, indexed per occurrence and environment product. Member names and
/// import targets are excluded because their spelling does not name a lexical
/// value binding.
#[allow(clippy::too_many_arguments)]
pub(super) fn binding_uses_expansions(
    analyzer: &dyn IAnalyzer,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    value: &BindingValue,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    row_exhausted: &mut bool,
) -> Vec<PipelineExpansion> {
    let language = crate::analyzer::common::language_for_file(value.file());
    let mut roles = vec![
        OccurrenceRole::TypeOperand,
        OccurrenceRole::PathSegment,
        OccurrenceRole::ReceiverPosition,
        OccurrenceRole::ValueReference,
    ];
    // Called local bindings and imports are uses even though policies must
    // opt in to callee paths when selecting variable-source occurrences.
    if language == Language::Rust {
        roles.push(OccurrenceRole::CalleePosition);
    }
    // Pattern-position namespaces are currently incomplete for Rust. Import
    // binders can be used solely in a pattern, so demand that role and keep
    // their no-access proof Open until the adapter can classify it.
    if language == Language::Rust
        && value.row().kind
            == brokk_bifrost_core::analyzer::structural::resolution::BindingKind::ImportBinder
    {
        roles.push(OccurrenceRole::PatternPosition);
    }
    let filter = OccurrenceFilter {
        classes: vec![OccurrenceClass::Reference],
        roles,
        ..OccurrenceFilter::default()
    };
    let Some(result) =
        occurrence_cache.rows_for_file(analyzer, value.file(), &filter, cancellation)
    else {
        *row_exhausted = true;
        return Vec::new();
    };
    let report_occurrences = if language == Language::Rust {
        OccurrenceTraversalCache::report_completeness
    } else {
        OccurrenceTraversalCache::report_local_completeness
    };
    let report_environment = if language == Language::Rust {
        EnvironmentTraversalCache::report_completeness
    } else {
        EnvironmentTraversalCache::report_local_completeness
    };
    report_occurrences(
        occurrence_cache,
        value.file(),
        &result,
        &filter,
        diagnostics,
    );
    report_environment(
        environment_cache,
        value.file(),
        &value.result,
        environment::BINDING_QUERY_AXES,
        diagnostics,
    );
    let binding_scope = value.result.scope(value.row().declaring_scope);
    let dynamic_calls = environment_cache.python_dynamic_scope_calls(analyzer, value.file());
    let contains_dynamic_call = dynamic_calls.iter().any(|call| {
        binding_scope.range.start_byte <= call.start_byte
            && call.end_byte <= binding_scope.range.end_byte
    });
    let rust_binding_name = (language == Language::Rust).then_some(value.row().name.as_str());
    let mut unresolved_candidates = result
        .rows
        .iter()
        .filter(|occurrence| {
            binding_scope.contains(occurrence.range.start_byte)
                && rust_binding_name.is_none_or(|name| occurrence.effective_spelling() == name)
                && matches!(
                    super::super::lexical_environment::binding_of(
                        &value.result,
                        occurrence.effective_spelling(),
                        occurrence.range.start_byte,
                        Some(occurrence.namespace),
                    ),
                    super::super::lexical_environment::BindingOfOutcome::NoBinding
                )
        })
        .cloned()
        .collect::<Vec<_>>();
    if !occurrence_cache.resolve_targets_for_rows(
        analyzer,
        value.file(),
        &mut unresolved_candidates,
        cancellation,
    ) {
        *row_exhausted = true;
        return Vec::new();
    }
    let rust_facts = rust_binding_name.and_then(|_| {
        analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Rust)
            .and_then(|provider| provider.structural_facts(value.file()))
    });
    let opaque_rust_macro = if let Some(name) = rust_binding_name {
        match rust_facts.as_ref() {
            Some(facts) => {
                let Some(index) = occurrence_cache.rust_macro_access_index(
                    analyzer,
                    value.file(),
                    facts,
                    cancellation,
                ) else {
                    *row_exhausted = true;
                    return Vec::new();
                };
                let activation = value.row().activation;
                // This is the same ScopeRow range used by the access query.
                // Intersect it with activation once; looking up each macro's
                // innermost scope would rescan all later file scopes.
                let start = activation.start_byte.max(binding_scope.range.start_byte);
                let end = activation.end_byte.min(binding_scope.range.end_byte);
                let has_macro = index.may_access(start, end, name);
                // Opaque expansion inside visibility stays Open after
                // shadowing: definition-site hygiene may retain the binder.
                rust_binding_has_decorator(facts, value.row().node) || has_macro
            }
            None => true,
        }
    } else {
        false
    };
    // A Rust unresolved constructor or constant with a different spelling
    // cannot access this lexical binder. Keep the existing conservative rule
    // for other languages until their own binding-access proof is reviewed.
    let contains_unresolved_reference = unresolved_candidates.iter().any(|occurrence| {
        rust_binding_name.is_none_or(|name| occurrence.effective_spelling() == name)
            && matches!(
                &occurrence.target,
                OccurrenceTarget::Unresolved(_) | OccurrenceTarget::ModeledExternal(_)
            )
    });
    // A semantic target does not prove this lexical access belongs to a
    // different binder. If the lexical join itself cannot place a same-name
    // reference, the no-access answer remains open even when target resolution
    // returned a symbol.
    let unjoined_rust_reference = rust_binding_name.is_some_and(|name| {
        result.rows.iter().any(|occurrence| {
            value.row().activation.start_byte <= occurrence.range.start_byte
                && occurrence.range.end_byte <= value.row().activation.end_byte
                && Some(occurrence.node) != value.row().node
                && occurrence.effective_spelling() == name
                && matches!(
                    super::super::lexical_environment::binding_of(
                        &value.result,
                        occurrence.effective_spelling(),
                        occurrence.range.start_byte,
                        Some(occurrence.namespace),
                    ),
                    super::super::lexical_environment::BindingOfOutcome::NoBinding
                        | super::super::lexical_environment::BindingOfOutcome::Incomplete(_)
                )
        })
    });
    // An ambiguous binder elsewhere in a Rust file makes the file-wide
    // BindingIntervals axis incomplete. An existing binder with an exact
    // anchor can still prove no access within its own activation interval:
    // any same-name reference that the lexical join cannot place is checked
    // above and keeps only that binding open.
    let binding_axes_complete =
        if rust_binding_name.is_some() && value.row().logical_anchor.is_some() {
            value
                .result
                .completeness
                .covers(super::super::resolution::EnvironmentAxis::Scopes)
        } else {
            environment::BINDING_QUERY_AXES
                .iter()
                .all(|axis| value.result.completeness.covers(*axis))
        };
    let scope_complete = binding_axes_complete
        && filter
            .required_roles()
            .iter()
            .all(|role| result.completeness.covers(*role))
        && !contains_dynamic_call
        && !contains_unresolved_reference
        && !unjoined_rust_reference
        && !opaque_rust_macro;
    environment_cache.record_binding_use_completeness(analyzer, value, scope_complete);
    if contains_dynamic_call
        || contains_unresolved_reference
        || unjoined_rust_reference
        || opaque_rust_macro
    {
        let message = brokk_bifrost_core::bounded_prose!(
            "{} lexical scope {} has unresolved or dynamic references; binding uses are incomplete",
            super::rel_path_string(value.file()),
            binding_scope.index
        );
        if !diagnostics.iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete
                && diagnostic.message == message
        }) {
            // Outside Rust, lexical uses withheld here belong to the same
            // file as the binding. Rust macros can have a different owner.
            let _proof = (language != Language::Rust).then(|| {
                GapCapture::local_diagnostic_proof(
                    CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete,
                    WorkspaceRelativePath::try_from_path(value.file().rel_path()).ok(),
                )
            });
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::single_file(value.file()),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message,
                exhausted_roots: Vec::new(),
                // Rust macro definitions can come from outside the binder's file.
                withheld_rows_path: (language != Language::Rust)
                    .then(|| super::attributed_rows_path(value.file()))
                    .flatten(),
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
        }
    }
    let variant = usize::from(filter.roles.contains(&OccurrenceRole::PatternPosition));
    let attribution = memo_attribution(analyzer);
    let cached = environment_cache
        .binding_uses_indexes
        .read_mut(&attribution, |indexes| {
            indexes
                .get(value.file())
                .and_then(|variants| variants[variant].as_ref())
                .filter(|index| {
                    Arc::ptr_eq(&index.occurrences, &result)
                        && Arc::ptr_eq(&index.environment, &value.result)
                })
                .cloned()
        });
    let index = if let Some(index) = cached {
        for &scope in &index.scopes {
            environment_cache.record_joined_scope(analyzer, value.file(), scope);
        }
        index
    } else {
        let mut rows: HashMap<String, Vec<usize>> = HashMap::default();
        let mut scopes = HashSet::default();
        for (ordinal, occurrence) in result.rows.iter().enumerate() {
            #[cfg(test)]
            BINDING_USES_EXPANSIONS.with(|count| count.set(count.get() + 1));
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                *row_exhausted = true;
                return Vec::new();
            }
            for expansion in expand_lexical_binding(
                analyzer,
                environment_cache,
                occurrence,
                &value.result,
                false,
            ) {
                if let PipelineValue::Binding(binding) = expansion.value {
                    scopes.insert(binding.row().declaring_scope);
                    rows.entry(binding.id()).or_default().push(ordinal);
                }
            }
        }
        let index = Arc::new(BindingUsesIndex {
            occurrences: Arc::clone(&result),
            environment: Arc::clone(&value.result),
            rows,
            scopes: scopes.into_iter().collect(),
        });
        environment_cache
            .binding_uses_indexes
            .read_mut(&attribution, |indexes| {
                let mut variants = indexes.get(value.file()).cloned().unwrap_or_default();
                if variants
                    .iter()
                    .flatten()
                    .any(|old| !Arc::ptr_eq(&old.environment, &value.result))
                {
                    variants = Default::default();
                }
                variants[variant] = Some(Arc::clone(&index));
                indexes.insert(value.file().clone(), variants);
            });
        index
    };
    index
        .rows
        .get(&value.id())
        .into_iter()
        .flatten()
        .map(|&ordinal| {
            pipeline_expansion(PipelineValue::Occurrence(OccurrenceValue {
                row: Arc::new(result.rows[ordinal].clone()),
            }))
        })
        .collect()
}

fn rust_binding_has_decorator(
    facts: &crate::analyzer::structural::FileFacts,
    binder_node: Option<u32>,
) -> bool {
    let mut current = binder_node;
    while let Some(index) = current {
        let node = facts.node(index);
        if facts
            .role_targets(
                index,
                brokk_bifrost_core::analyzer::structural::kinds::Role::Decorator,
            )
            .any(|target| {
                target.node.is_none_or(|decorator| {
                    facts.node(decorator).construct.as_deref()
                        != Some("rust_body_preserving_attribute")
                })
            })
        {
            return true;
        }
        current = node.parent;
    }
    false
}

/// The candidates the resolver considered for one reference occurrence.
///
/// The trace is a second, opt-in derivation of the occurrence's file, so this
/// re-locates the reference row inside the traced result by AST identity --
/// node plus role -- rather than by position.
#[allow(clippy::too_many_arguments)]
pub(super) fn candidate_expansions(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    row: &OccurrenceRow,
    filter: &CandidateFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    row_exhausted: &mut bool,
    mut producer_unknown: Option<&mut bool>,
    groups: &mut pipeline::OccurrenceTargetGroups,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    reuse: &mut ReuseVerdict,
) -> Vec<PipelineExpansion> {
    let Some(traced) = traced_occurrences_for_row(
        analyzer,
        environment_cache,
        row,
        cancellation,
        row_exhausted,
    ) else {
        return Vec::new();
    };
    let Some(traced_row) = traced_occurrence_row(&traced, row) else {
        if row.class == OccurrenceClass::Reference {
            if let Some(unknown) = producer_unknown.as_deref_mut() {
                *unknown = true;
            }
            if !pipeline::record_occurrence_gap(
                groups,
                memory_budget,
                seed_cache,
                row,
                analyzer,
                diagnostics,
                reuse,
                pipeline::OccurrenceGap::TraceUnavailable,
                Some(DerivationExecutionCause::Provider),
                None,
            ) {
                *row_exhausted = true;
            }
        }
        return Vec::new();
    };
    let Some(trace) = &traced_row.candidates else {
        if row.class == OccurrenceClass::Reference {
            if let Some(unknown) = producer_unknown.as_deref_mut() {
                *unknown = true;
            }
            if !pipeline::record_occurrence_gap(
                groups,
                memory_budget,
                seed_cache,
                row,
                analyzer,
                diagnostics,
                reuse,
                pipeline::OccurrenceGap::TraceUnavailable,
                Some(DerivationExecutionCause::Provider),
                None,
            ) {
                *row_exhausted = true;
            }
        }
        return Vec::new();
    };
    if let Some(selection) = &traced_row.selection_incompleteness {
        if let Some(unknown) = producer_unknown.as_deref_mut() {
            *unknown = true;
        }
        let recorded = if crate::analyzer::common::language_for_file(&row.file) == Language::Python
            && row.class == OccurrenceClass::Reference
            && row.role == OccurrenceRole::MemberPosition
            && trace.read_incompleteness.is_none()
            && matches!(
                selection.execution_cause,
                None | Some(DerivationExecutionCause::Provider)
            ) {
            pipeline::record_certified_python_selection_gap(
                groups,
                memory_budget,
                seed_cache,
                row,
                analyzer,
                diagnostics,
                reuse,
                selection.execution_cause,
                selection.label,
            )
        } else {
            pipeline::record_occurrence_gap(
                groups,
                memory_budget,
                seed_cache,
                row,
                analyzer,
                diagnostics,
                reuse,
                pipeline::OccurrenceGap::Selection,
                selection.execution_cause,
                selection.label,
            )
        };
        if !recorded {
            *row_exhausted = true;
            return Vec::new();
        }
    }
    if trace.read_incompleteness.is_some() {
        if let Some(unknown) = producer_unknown.as_deref_mut() {
            *unknown = true;
        }
        let reporter = TraceReadReporter {
            groups,
            memory_budget,
            seed_cache,
            diagnostics,
            reuse,
        };
        if !reporter.record(analyzer, row, trace) {
            *row_exhausted = true;
            return Vec::new();
        }
    } else {
        environment_cache.report_trace_completeness(&row.file, trace, filter, diagnostics);
    }
    if let Some(unknown) = producer_unknown.as_deref_mut()
        && !trace.completeness.covers_rejections()
    {
        *unknown = true;
    }
    let occurrence = Arc::new(traced_row.clone());
    trace
        .candidates
        .iter()
        .enumerate()
        .filter(|(_, candidate)| {
            let keep = filter.matches(candidate.tier, candidate.outcome, candidate.boundary);
            if let Some(unknown) = producer_unknown.as_deref_mut()
                && !keep
                && matches!(candidate.boundary,
                crate::analyzer::structural::resolution::BoundaryStatus::ExternalDeclaredUnindexed
                | crate::analyzer::structural::resolution::BoundaryStatus::ExternalUnknown)
            {
                *unknown = true;
            }
            keep
        })
        .map(|(ordinal, candidate)| {
            pipeline_expansion(PipelineValue::ResolutionCandidate(Box::new(
                CandidateValue {
                    occurrence: Arc::clone(&occurrence),
                    candidate: Arc::new(candidate.clone()),
                    ordinal,
                    completeness: trace.completeness,
                },
            )))
        })
        .collect()
}

pub(super) struct TraceReadReporter<'a> {
    pub(super) groups: &'a mut pipeline::OccurrenceTargetGroups,
    pub(super) memory_budget: &'a Arc<ExecutionMemoryBudget>,
    pub(super) seed_cache: &'a mut SeedMemo,
    pub(super) diagnostics: &'a mut Vec<CodeQueryDiagnostic>,
    pub(super) reuse: &'a mut ReuseVerdict,
}

impl TraceReadReporter<'_> {
    pub(super) fn record(
        self,
        analyzer: &dyn IAnalyzer,
        row: &OccurrenceRow,
        trace: &crate::analyzer::usages::get_definition::ResolutionTraceResult,
    ) -> bool {
        let Some(gap) = &trace.read_incompleteness else {
            return true;
        };
        pipeline::record_occurrence_gap(
            self.groups,
            self.memory_budget,
            self.seed_cache,
            row,
            analyzer,
            self.diagnostics,
            self.reuse,
            pipeline::OccurrenceGap::TraceRead(brokk_bifrost_core::bounded_prose!(
                "resolution candidates are incomplete because a required read failed: {gap:?}"
            )),
            gap.execution_cause(),
            None,
        )
    }
}

/// The exact hierarchy hops each traced member candidate of one reference
/// occurrence was found through.
///
/// One row is one edge the resolver's own member walk took, so a candidate
/// found at depth `n` contributes exactly `n` contiguous rows. A depth-zero
/// candidate contributes none by construction, and a candidate the resolver
/// recorded without member attribution contributes none because nothing about
/// its route is known. Neither absence is a claim, and neither is converted
/// into one here: the mandatory per-occurrence outcome row is
/// `member_selection`'s, not this step's.
pub(super) fn candidate_hierarchy_expansions(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    row: &OccurrenceRow,
    cancellation: Option<&CancellationToken>,
    row_exhausted: &mut bool,
    trace_gaps: TraceReadReporter<'_>,
) -> Vec<PipelineExpansion> {
    let Some(traced) = traced_occurrences_for_row(
        analyzer,
        environment_cache,
        row,
        cancellation,
        row_exhausted,
    ) else {
        return Vec::new();
    };
    let Some(traced_row) = traced_occurrence_row(&traced, row) else {
        return Vec::new();
    };
    let Some(trace) = &traced_row.candidates else {
        return Vec::new();
    };
    if !trace_gaps.record(analyzer, row, trace) {
        *row_exhausted = true;
        return Vec::new();
    }
    let occurrence = Arc::new(traced_row.clone());
    trace
        .candidates
        .iter()
        .enumerate()
        .flat_map(|(ordinal, candidate)| {
            candidate
                .member
                .as_deref()
                .map(|member| member.route.as_slice())
                .unwrap_or_default()
                .iter()
                .map(move |hop| (ordinal, hop))
        })
        .map(|(ordinal, hop)| {
            pipeline_expansion(PipelineValue::CandidateHop(Box::new(CandidateHopValue {
                occurrence: Arc::clone(&occurrence),
                ordinal,
                hop: Arc::new(hop.clone()),
            })))
        })
        .collect()
}

/// The mandatory member-selection summary for one occurrence.
///
/// Exactly one row is always produced for the row the traced file can
/// re-locate: a missing candidate trace becomes an `untraced` summary rather
/// than an absent row, so a policy can never mistake a language without trace
/// support for a proven-empty candidate set. Only a file whose traced
/// derivation cannot be produced at all (budget) yields no row, and that is
/// reported through `row_exhausted`.
pub(super) fn member_selection_expansions(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    row: &OccurrenceRow,
    cancellation: Option<&CancellationToken>,
    row_exhausted: &mut bool,
    trace_gaps: TraceReadReporter<'_>,
) -> Vec<PipelineExpansion> {
    let Some(traced) = environment_cache.traced_occurrences_for(analyzer, &row.file, cancellation)
    else {
        *row_exhausted = true;
        return Vec::new();
    };
    let traced_row = traced
        .rows
        .iter()
        .find(|other| other.node == row.node && other.role == row.role);
    let occurrence = Arc::new(traced_row.cloned().unwrap_or_else(|| row.clone()));
    let (selected, candidates, completeness) =
        match traced_row.and_then(|row| row.candidates.as_ref()) {
            Some(trace) => {
                if !trace_gaps.record(analyzer, row, trace) {
                    *row_exhausted = true;
                    return Vec::new();
                }
                (
                    trace
                        .candidates
                        .iter()
                        .filter(|row| row.is_selected())
                        .count(),
                    trace.candidates.len(),
                    Some(trace.completeness),
                )
            }
            None => (0, 0, None),
        };
    vec![pipeline_expansion(PipelineValue::MemberSelection(
        MemberSelectionValue {
            occurrence,
            selected,
            candidates,
            completeness,
        },
    ))]
}

/// The canonical inverse edges of one declaration, filtered and indexed.
///
/// A row whose target cannot be located as an exact indexed declaration is
/// omitted with a `EdgeDerivationIncomplete` diagnostic rather than silently
/// dropped: the derivation asserted an edge, and losing it without a trace
/// would be the silent gap the domain exists to remove.
#[allow(clippy::too_many_arguments)]
pub(super) fn inverse_edge_expansions(
    analyzer: &dyn IAnalyzer,
    edge_cache: &mut EdgeTraversalCache,
    environment_cache: &mut super::environment::EnvironmentTraversalCache,
    indexed: &mut IndexedDeclarations,
    declaration: &DeclarationValue,
    filter: &EdgeFilter,
    cancellation: Option<&CancellationToken>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    producer_unknown: Option<&mut bool>,
) -> Vec<PipelineExpansion> {
    let result = edge_cache.inverse_for(analyzer, &declaration.unit, cancellation);
    let language = crate::analyzer::common::language_for_file(declaration.unit.source());
    edge_cache.report_inverse_completeness(
        analyzer,
        &declaration.unit,
        language,
        &result,
        diagnostics,
    );
    edge_row_expansions(
        analyzer,
        indexed,
        &result,
        filter,
        None,
        environment_cache,
        budget,
        limits,
        cancellation,
        diagnostics,
        producer_unknown,
    )
}

/// The state events of one seed procedure.
///
/// Derive the seed procedure through its file's shared operation and apply
/// the author's filter. Completeness is reported before applying the filter so
/// the response retains the reason for a partial answer even with no rows.
pub(super) fn state_event_expansions<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    procedure: &SemanticProcedureValue,
    filter: &StateEventFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let published_axes =
        brokk_bifrost_flow_lib::flow_state::FlowStateAxisSet::for_selectors(&filter.subjects, None);
    let axes = published_axes.iter().collect::<Vec<_>>();
    let Some((file_state, procedure_index, procedure_id, file)) = seed_derivation(
        workspace,
        semantic,
        flow_state_cache,
        procedure,
        &axes,
        cancellation,
        diagnostics,
    ) else {
        return Vec::new();
    };
    let derivation = &file_state.procedures[procedure_index];
    let mut expansions = Vec::new();
    for event in 0..derivation.events.len() {
        if !flow_state::state_event_filter_matches(filter, derivation.event(event)) {
            continue;
        }
        expansions.push(pipeline_expansion(PipelineValue::StateEvent(Box::new(
            StateEventValue {
                file_state: Arc::clone(&file_state),
                procedure_index,
                event,
                published_axes,
                file: file.clone(),
                procedure_id: Arc::clone(&procedure_id),
                procedure: procedure.handle.clone(),
                diagnostic_procedure: procedure.clone(),
                selected_property_origin: None,
            },
        ))));
    }
    expansions
}

/// The flow relations of one seed procedure.
pub(super) fn flow_relation_expansions<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    procedure: &SemanticProcedureValue,
    filter: &FlowRelationFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let published_axes = brokk_bifrost_flow_lib::flow_state::FlowStateAxisSet::for_selectors(
        &[],
        Some(&filter.relations),
    );
    let axes = published_axes.iter().collect::<Vec<_>>();
    let Some((file_state, procedure_index, procedure_id, file)) = seed_derivation(
        workspace,
        semantic,
        flow_state_cache,
        procedure,
        &axes,
        cancellation,
        diagnostics,
    ) else {
        return Vec::new();
    };
    relation_expansions(
        &file_state,
        procedure_index,
        &procedure_id,
        procedure,
        &file,
        filter,
        None,
        published_axes,
    )
}

/// Derive only the property-reaching relations for the exact read point
/// selected by the caller. Completeness comes from the scoped derivation, and
/// its full typed reasons are retained in one diagnostic rather than folded
/// into the aggregate flow-state summary.
pub(super) fn selected_property_relation_expansions<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    point: &SemanticProgramPointValue,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let file = point.file();
    let public_point = point.public();
    if let Some(reason) = point.exact_selection_incomplete_reason() {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_prose!(
                "{} selected property relations require complete program-point selection for {}: {reason}",
                rel_path_string(file),
                public_point.id
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
        return Vec::new();
    }
    let Ok(outcome) = semantic.materialized_outcome(file) else {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_prose!(
                "{} selected property relations for program point {} have no retained semantic artifact",
                rel_path_string(file),
                public_point.id
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
        return Vec::new();
    };

    let diagnostic_procedure = point.procedure_value();
    let procedure = point.handle.procedure().clone();
    let aggregate = flow_state_cache.for_materialized_procedure(
        workspace,
        file,
        outcome.clone(),
        &procedure,
        cancellation,
    );
    let scoped = flow_state_cache.for_selected_property(
        workspace,
        file,
        outcome,
        &procedure,
        point.handle.id(),
        cancellation,
    );
    report_selected_property_completeness(
        workspace.analyzer(),
        &diagnostic_procedure,
        &public_point.id,
        &scoped,
        diagnostics,
    );

    let Some(procedure_index) = aggregate
        .procedures
        .iter()
        .position(|derivation| derivation.procedure == procedure.id())
    else {
        return Vec::new();
    };
    if scoped.procedures.is_empty() {
        return Vec::new();
    }
    let scoped = Arc::try_unwrap(scoped).expect("the selected answer has one query-local owner");
    assert_eq!(scoped.procedures.len(), 1, "one selected procedure");
    let derived = scoped
        .procedures
        .into_iter()
        .next()
        .expect("selected procedure");
    let proof = Arc::new(flow_state::SelectedPropertyRelations {
        point: point.handle.id(),
        relations: derived.relations.into_boxed_slice(),
        completeness: derived.completeness,
    });
    let procedure_id: Arc<str> = Arc::from(public_point.procedure_id);
    (0..proof.relations.len())
        .map(|relation| {
            pipeline_expansion(PipelineValue::FlowRelation(Box::new(FlowRelationValue {
                file_state: Arc::clone(&aggregate),
                procedure_index,
                relation,
                file: file.clone(),
                procedure_id: Arc::clone(&procedure_id),
                procedure: procedure.clone(),
                diagnostic_procedure: diagnostic_procedure.clone(),
                selected_property: Some(Arc::clone(&proof)),
                published_axes: brokk_bifrost_flow_lib::flow_state::FlowStateAxisSet::for_selectors(
                    &[brokk_bifrost_flow_lib::flow_state::FlowSubjectKind::Property],
                    Some(&[brokk_bifrost_flow_lib::flow_state::FlowRelation::Reaching]),
                ),
            })))
        })
        .collect()
}

// #12482: long locator records must not hide later typed causes. This summary
// uses only deduplicated enum vocabulary, so its memory is independent of the
// number and size of reasons. Full Debug records remain whole detail items.
fn selected_property_incomplete_message(
    path: &str,
    point_id: &str,
    generation: u64,
    reasons: &[brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason],
) -> brokk_bifrost_core::bounded_output::BoundedProse {
    use crate::analyzer::semantic::PropertyReachingIncompleteReason as PropertyReason;
    use brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason as Reason;
    use std::collections::BTreeSet;

    let mut cause_kinds = BTreeSet::new();
    let mut capabilities = BTreeSet::new();
    let mut gap_kinds = Vec::new();
    for reason in reasons {
        let kind = match reason {
            Reason::NoSemanticProvider => "NoSemanticProvider",
            Reason::Cancelled => "Cancelled",
            Reason::SourceGenerationChanged => "SourceGenerationChanged",
            Reason::NoStructuralFacts => "NoStructuralFacts",
            Reason::PropertyProviderUnavailable => "PropertyProviderUnavailable",
            Reason::PropertyAxesNotDerived => "PropertyAxesNotDerived",
            Reason::AxisUnsupported(..) => "AxisUnsupported",
            Reason::SemanticProviderFailed { .. } => "SemanticProviderFailed",
            Reason::SemanticAnalysisPartial { .. } => "SemanticAnalysisPartial",
            Reason::BindingScopeLivenessUnavailable { .. } => "BindingScopeLivenessUnavailable",
            Reason::ControlProjectionRejected { .. } => "ControlProjectionRejected",
            Reason::ModeledControlProjectionIncomplete { .. } => {
                "ModeledControlProjectionIncomplete"
            }
            Reason::GoPredeclaredBuiltinUnproven => "GoPredeclaredBuiltinUnproven",
            Reason::GoPanicTerminatorUnproven => "GoPanicTerminatorUnproven",
            Reason::BudgetExhausted { .. } | Reason::PropertySnapshotBudgetExhausted { .. } => {
                "BudgetExhausted"
            }
            Reason::PropertyBaseNotCanonical { .. } => "PropertyBaseNotCanonical",
            Reason::SelectedPropertyEndpointUnavailable { .. } => {
                "SelectedPropertyEndpointUnavailable"
            }
            Reason::BindingWithoutEstablishment { .. } => "BindingWithoutEstablishment",
            Reason::BindingStateNotClosed { .. } => "BindingStateNotClosed",
            Reason::PropertyProviderFailed { .. } => "PropertyProviderFailed",
            Reason::PropertyAnalysisPartial { .. } => "PropertyAnalysisPartial",
            Reason::LoweringGap {
                capability, kind, ..
            } => {
                capabilities.insert(*capability);
                if !gap_kinds.contains(kind) {
                    gap_kinds.push(*kind);
                }
                "LoweringGap"
            }
            Reason::PropertyReaching { reason } => {
                let kind = match reason.as_ref() {
                    PropertyReason::SelectedReadMissing { .. } => "SelectedReadMissing",
                    PropertyReason::SelectedReadAmbiguous { .. } => "SelectedReadAmbiguous",
                    PropertyReason::SelectedRelationEndpointUnavailable { .. } => {
                        "SelectedRelationEndpointUnavailable"
                    }
                    PropertyReason::SelectedRuntimeAccess { .. } => "SelectedRuntimeAccess",
                    PropertyReason::SelectedAncestorStore { .. } => "SelectedAncestorStore",
                    PropertyReason::SelectedAliasClosureUnavailable { .. } => {
                        "SelectedAliasClosureUnavailable"
                    }
                    PropertyReason::InputRelationBudgetExceeded { .. } => {
                        "InputRelationBudgetExceeded"
                    }
                    PropertyReason::ReachingPairBudgetExceeded { .. } => {
                        "ReachingPairBudgetExceeded"
                    }
                    PropertyReason::UnsupportedLocation { .. } => "UnsupportedLocation",
                    PropertyReason::DurableIdentityUnavailable { .. } => {
                        "DurableIdentityUnavailable"
                    }
                    PropertyReason::SourceMappingUnavailable { .. } => "SourceMappingUnavailable",
                    PropertyReason::StoreEvidenceIncomplete { .. } => "StoreEvidenceIncomplete",
                    PropertyReason::ReadEvidenceIncomplete { .. } => "ReadEvidenceIncomplete",
                    PropertyReason::FieldMemoryEndpointUnavailable { .. } => {
                        "FieldMemoryEndpointUnavailable"
                    }
                    PropertyReason::EvaluationEndpointUnavailable { .. } => {
                        "EvaluationEndpointUnavailable"
                    }
                    PropertyReason::EvaluationEvidenceIncomplete { .. } => {
                        "EvaluationEvidenceIncomplete"
                    }
                    PropertyReason::CandidateCoverage(..) => "CandidateCoverage",
                    PropertyReason::ReachingDefinitions(..) => "ReachingDefinitions",
                    PropertyReason::Reachability(..) => "Reachability",
                    PropertyReason::Dominators(..) => "Dominators",
                    PropertyReason::ReachingPairs(..) => "ReachingPairs",
                    PropertyReason::Cancelled => "Cancelled",
                    PropertyReason::EvaluationSourceUnknown => "EvaluationSourceUnknown",
                    PropertyReason::SelectedSemanticGap { gap }
                    | PropertyReason::SelectedCleanupMemberGap { gap, .. } => {
                        capabilities.insert(gap.capability);
                        if !gap_kinds.contains(&gap.kind) {
                            gap_kinds.push(gap.kind);
                        }
                        match reason.as_ref() {
                            PropertyReason::SelectedSemanticGap { .. } => "SelectedSemanticGap",
                            PropertyReason::SelectedCleanupMemberGap { .. } => {
                                "SelectedCleanupMemberGap"
                            }
                            _ => unreachable!("matched selected gap"),
                        }
                    }
                };
                cause_kinds.insert(kind);
                "PropertyReaching"
            }
        };
        cause_kinds.insert(kind);
    }
    gap_kinds.sort_unstable_by_key(|kind| kind.label());
    let summary = format!(
        "cause_kinds={cause_kinds:?}; capabilities={capabilities:?}; gap_kinds={gap_kinds:?}"
    );
    brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
        format_args!(
            "{path} selected property-reaching relations for program point {point_id} are incomplete in generation {generation}: reasons={reasons:?}"
        ),
        &summary,
        format_args!(
            "{path} selected property-reaching relations for program point {point_id} are incomplete in generation {generation}"
        ),
        reasons.iter(),
    )
}

fn report_selected_property_completeness(
    analyzer: &dyn IAnalyzer,
    procedure: &SemanticProcedureValue,
    point_id: &str,
    scoped: &super::super::flow_state::FileFlowState,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    // Each diagnostic has one typed cause. Keep separate cause groups so a
    // later cancellation cannot disappear behind an earlier budget refusal.
    let mut reasons_by_cause = std::collections::BTreeMap::<_, Vec<_>>::new();
    for reason in scoped.completeness.reasons().iter().filter(|reason| {
        reason.blocks(super::super::flow_state::FlowStateAxis::PropertyReachingRelation)
    }) {
        reasons_by_cause
            .entry(flow_state::classify_reason(reason).2)
            .or_default()
            .push(reason.clone());
    }
    for (cause, reasons) in reasons_by_cause {
        diagnostics.push(QueryExecutionState::diagnostic(
            analyzer,
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                // A property-flow gap has no call-binding refusal site.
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
                code: CodeQueryDiagnosticCode::FlowStateDerivationIncomplete,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: "workspace",
                message: selected_property_incomplete_message(
                    &rel_path_string(procedure.file()),
                    point_id,
                    scoped.generation,
                    &reasons,
                ),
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
}

#[cfg(test)]
thread_local! {
    pub(super) static RELATION_REPORT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The flow relations incident to one state event: seeded from an event, an
/// author is asking what serves (or is served by) exactly that event, so both
/// ends are matched rather than the read end alone.
pub(super) fn flow_relations_of_event(
    analyzer: &dyn IAnalyzer,
    value: &StateEventValue,
    filter: &FlowRelationFilter,
    flow_state_cache: &mut FlowStateTraversalCache<'_>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let published_axes = brokk_bifrost_flow_lib::flow_state::FlowStateAxisSet::for_selectors(
        &[value.row().subject.kind()],
        Some(&filter.relations),
    );
    let file_completeness = &value.file_state.completeness;
    let derivation_completeness = &value.derivation().completeness;
    if [file_completeness, derivation_completeness]
        .into_iter()
        .flat_map(|completeness| completeness.reasons())
        .any(|reason| published_axes.iter().any(|axis| reason.blocks(axis)))
    {
        let language = crate::analyzer::common::language_for_file(&value.file);
        #[cfg(test)]
        RELATION_REPORT_CALLS.with(|count| count.set(count.get() + 1));
        let subject = rel_path_string(&value.file);
        let axes = published_axes.iter().collect::<Vec<_>>();
        flow_state_cache.report_completeness(
            analyzer,
            &subject,
            Some(&value.diagnostic_procedure),
            language,
            &value.file_state.completeness,
            &axes,
            value.file_state.generation,
            diagnostics,
        );
        #[cfg(test)]
        RELATION_REPORT_CALLS.with(|count| count.set(count.get() + 1));
        flow_state_cache.report_completeness(
            analyzer,
            &subject,
            Some(&value.diagnostic_procedure),
            language,
            &value.derivation().completeness,
            &axes,
            value.file_state.generation,
            diagnostics,
        );
    }
    relation_expansions(
        &value.file_state,
        value.procedure_index,
        &value.procedure_id,
        &value.diagnostic_procedure,
        &value.file,
        filter,
        Some(value.event),
        published_axes,
    )
}

#[allow(clippy::too_many_arguments)]
fn relation_expansions(
    file_state: &Arc<super::super::flow_state::FileFlowState>,
    procedure_index: usize,
    procedure_id: &Arc<str>,
    procedure: &SemanticProcedureValue,
    file: &ProjectFile,
    filter: &FlowRelationFilter,
    incident_to: Option<usize>,
    published_axes: brokk_bifrost_flow_lib::flow_state::FlowStateAxisSet,
) -> Vec<PipelineExpansion> {
    let derivation = &file_state.procedures[procedure_index];
    let mut expansions = Vec::new();
    for relation in 0..derivation.relations.len() {
        let row = &derivation.relations[relation];
        if let Some(event) = incident_to
            && row.source_event != event
            && row.target_event != event
        {
            continue;
        }
        if !flow_state::flow_relation_filter_matches(filter, row) {
            continue;
        }
        expansions.push(pipeline_expansion(PipelineValue::FlowRelation(Box::new(
            FlowRelationValue {
                file_state: Arc::clone(file_state),
                procedure_index,
                relation,
                file: file.clone(),
                procedure_id: Arc::clone(procedure_id),
                procedure: procedure.handle.clone(),
                diagnostic_procedure: procedure.clone(),
                selected_property: None,
                published_axes,
            },
        ))));
    }
    expansions
}

/// Relate one Rust binding establishment to the exact call sites in its
/// initializer result/receiver chain. The stable call AST identity is shared
/// with call-effect and dispatch-target rows.
pub(super) fn binding_initializer_call_expansions(
    workspace: &WorkspaceAnalyzer,
    event: &StateEventValue,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let state = event.row();
    if state.event_class
        != brokk_bifrost_core::analyzer::structural::flow_state::StateEventClass::Establish
        || !matches!(
            &state.subject,
            crate::structural::flow_state::FlowSubject::Binding { .. }
        )
    {
        return Vec::new();
    }

    let file = &event.file;
    let language = crate::analyzer::common::language_for_file(file);
    if language != Language::Rust {
        binding_initializer_incomplete(
            diagnostics,
            Incompleteness::Content,
            file,
            language.config_label(),
            "only Rust binding initializers have an exact structured result/receiver relation",
        );
        return Vec::new();
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        binding_initializer_incomplete(
            diagnostics,
            Incompleteness::Operational(DerivationExecutionCause::Cancelled),
            file,
            language.config_label(),
            "initializer projection was cancelled",
        );
        return Vec::new();
    }

    let Some(facts) = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .and_then(|provider| provider.structural_facts(file))
    else {
        binding_initializer_incomplete(
            diagnostics,
            Incompleteness::Operational(DerivationExecutionCause::Provider),
            file,
            language.config_label(),
            "Rust structural facts for the establishing event are unavailable",
        );
        return Vec::new();
    };

    let Some(event_ast_id) = state.site.ast_id.as_deref() else {
        binding_initializer_incomplete(
            diagnostics,
            Incompleteness::Content,
            file,
            language.config_label(),
            "establishing event has no exact structural AST identity",
        );
        return Vec::new();
    };
    let matching_nodes = (0..facts.nodes().len())
        .map(|node| node as u32)
        .filter(|node| {
            crate::analyzer::structural::occurrence_rows::ast_id(facts.source_identity(), *node)
                == event_ast_id
        })
        .collect::<Vec<_>>();
    let [establishment_node] = matching_nodes.as_slice() else {
        binding_initializer_incomplete(
            diagnostics,
            Incompleteness::Content,
            file,
            language.config_label(),
            &format!(
                "establishing AST identity matched {} structural nodes",
                matching_nodes.len()
            ),
        );
        return Vec::new();
    };
    if facts.node(*establishment_node).kind
        != brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Assignment
    {
        // Parameters and other non-assignment establishments have no
        // initializer call site to relate.
        return Vec::new();
    }
    let right_nodes = facts
        .role_targets(
            *establishment_node,
            brokk_bifrost_core::analyzer::structural::kinds::Role::Right,
        )
        .filter_map(|target| target.node)
        .collect::<Vec<_>>();
    let [right_node] = right_nodes.as_slice() else {
        if right_nodes.is_empty() {
            // A declaration without an initializer has no call result to link.
            return Vec::new();
        }
        binding_initializer_incomplete(
            diagnostics,
            Incompleteness::Content,
            file,
            language.config_label(),
            &format!(
                "binding assignment has {} structured right-hand sides",
                right_nodes.len()
            ),
        );
        return Vec::new();
    };
    if facts.node(*right_node).kind
        != brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Call
    {
        return Vec::new();
    }

    let semantics = event.procedure.semantics();
    let mut calls_by_span = crate::hash::HashMap::<
        (usize, usize),
        Vec<&crate::analyzer::semantic::SemanticCallSite>,
    >::default();
    for call in semantics.call_sites() {
        let Some(mapping) = semantics.source_mapping(call.source) else {
            continue;
        };
        if mapping.kind == crate::analyzer::semantic::SourceMappingKind::Exact {
            let span = mapping.locator.anchor().span();
            calls_by_span
                .entry((span.start_byte() as usize, span.end_byte() as usize))
                .or_default()
                .push(call);
        }
    }

    let mut initializer_calls = Vec::new();
    let mut current_node = *right_node;
    let mut current_call =
        match exact_initializer_call(&facts, current_node, &calls_by_span, state.value, None) {
            Ok(call) => call,
            Err(reason) => {
                binding_initializer_incomplete(
                    diagnostics,
                    Incompleteness::Content,
                    file,
                    language.config_label(),
                    reason,
                );
                return Vec::new();
            }
        };
    initializer_calls.push((current_node, current_call, "result"));

    loop {
        let receivers = facts
            .role_targets(
                current_node,
                brokk_bifrost_core::analyzer::structural::kinds::Role::Receiver,
            )
            .filter_map(|target| target.node)
            .filter(|node| {
                facts.node(*node).kind
                    == brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Call
            })
            .collect::<Vec<_>>();
        let receiver_node = match receivers.as_slice() {
            [] => break,
            [node] => *node,
            _ => {
                binding_initializer_incomplete(
                    diagnostics,
                    Incompleteness::Content,
                    file,
                    language.config_label(),
                    &format!(
                        "initializer call has {} call-valued receiver roles",
                        receivers.len()
                    ),
                );
                return Vec::new();
            }
        };
        let receiver_value = current_call.receiver;
        let next_call = match exact_initializer_call(
            &facts,
            receiver_node,
            &calls_by_span,
            receiver_value.unwrap_or(state.value),
            receiver_value,
        ) {
            Ok(call) => call,
            Err(reason) => {
                binding_initializer_incomplete(
                    diagnostics,
                    Incompleteness::Content,
                    file,
                    language.config_label(),
                    reason,
                );
                return Vec::new();
            }
        };
        current_node = receiver_node;
        current_call = next_call;
        initializer_calls.push((current_node, current_call, "receiver"));
    }

    let establishment_event_id = event.id();
    let path = rel_path_string(file);
    initializer_calls
        .into_iter()
        .map(|(node, _call, initializer_role)| {
            let site_ast_id =
                crate::analyzer::structural::occurrence_rows::ast_id(facts.source_identity(), node);
            let range = facts.node(node).range;
            let row = CodeQueryBindingInitializerCall {
                id: binding_initializer_call_id(
                    &establishment_event_id,
                    &site_ast_id,
                    initializer_role,
                ),
                establishment_event_id: establishment_event_id.clone(),
                site_ast_id,
                initializer_role,
                path: path.clone(),
                language: language.config_label(),
                range: super::render::public_range(&facts, range),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
            };
            pipeline_expansion(PipelineValue::BindingInitializerCall(Box::new(
                BindingInitializerCallValue {
                    row,
                    file: file.clone(),
                },
            )))
        })
        .collect()
}

fn exact_initializer_call<'a>(
    facts: &crate::analyzer::structural::FileFacts,
    node: u32,
    calls_by_span: &crate::hash::HashMap<
        (usize, usize),
        Vec<&'a crate::analyzer::semantic::SemanticCallSite>,
    >,
    expected_result: crate::analyzer::semantic::ValueId,
    receiver_result: Option<crate::analyzer::semantic::ValueId>,
) -> Result<&'a crate::analyzer::semantic::SemanticCallSite, &'static str> {
    let range = facts.node(node).range;
    let span = (range.start_byte, range.end_byte);
    let candidates = calls_by_span
        .get(&span)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let [call] = candidates else {
        return Err("initializer call AST identity has no unique exact semantic call site");
    };
    if let Some(receiver_result) = receiver_result {
        if !call
            .normal_result_values()
            .any(|value| value == receiver_result)
        {
            return Err(
                "receiver call result does not match the consuming call's semantic receiver",
            );
        }
    } else if !call
        .normal_result_values()
        .any(|value| value == expected_result)
    {
        return Err("initializer call result does not match the binding establishment value");
    }
    Ok(*call)
}

fn binding_initializer_call_id(
    establishment_event_id: &str,
    site_ast_id: &str,
    initializer_role: &str,
) -> String {
    let mut digest = crate::analyzer::semantic::LengthDelimitedDigest::new(
        b"bifrost.code_query.binding_initializer_call.v1",
    );
    digest.push(establishment_event_id.as_bytes());
    digest.push(site_ast_id.as_bytes());
    digest.push(initializer_role.as_bytes());
    digest.finish().to_string()
}

fn binding_initializer_incomplete(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    incompleteness: Incompleteness,
    file: &ProjectFile,
    language: &'static str,
    reason: &str,
) {
    let message = brokk_bifrost_core::bounded_prose!(
        "{}: binding_initializer_calls_of: {reason}",
        rel_path_string(file)
    );
    if diagnostics.iter().any(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
            && diagnostic.language == language
            && diagnostic.message == message
    }) {
        return;
    }
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::single_file(file),
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language,
        message,
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    }));
}

/// Derive one exact selected procedure and report its applicable completeness.
/// Unavailable artifacts and stopped empty derivations publish their actual
/// diagnostics before returning `None`, independently of downstream filters.
pub(super) fn seed_derivation<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    procedure: &SemanticProcedureValue,
    axes: &[brokk_bifrost_core::analyzer::structural::flow_state::FlowStateAxis],
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Option<(
    Arc<super::super::flow_state::FileFlowState>,
    usize,
    Arc<str>,
    ProjectFile,
)> {
    let file = procedure.file().clone();
    let language = crate::analyzer::common::language_for_file(&file);
    let native = semantic.materialized_outcome(&file).ok()?;
    let file_state = match flow_state_cache.for_seed_procedure(
        workspace,
        &file,
        native,
        &procedure.handle,
        cancellation,
    ) {
        Ok(state) => state,
        Err(exceeded) => {
            semantic.report_seed_admission_refusal(&file, exceeded);
            return None;
        }
    };
    flow_state_cache.report_completeness(
        workspace.analyzer(),
        &rel_path_string(&file),
        Some(procedure),
        language,
        &file_state.completeness,
        axes,
        file_state.generation,
        diagnostics,
    );
    let wanted = procedure.handle.id();
    let Some(procedure_index) = file_state
        .procedures
        .iter()
        .position(|derivation| derivation.procedure == wanted)
    else {
        assert!(
            file_state
                .completeness
                .reasons()
                .iter()
                .any(|reason| axes.iter().any(|axis| reason.blocks(*axis))),
            "a procedure-scoped derivation without its selected row reports why"
        );
        return None;
    };
    flow_state_cache.report_completeness(
        workspace.analyzer(),
        &rel_path_string(&file),
        Some(procedure),
        language,
        &file_state.procedures[procedure_index].completeness,
        axes,
        file_state.procedures[procedure_index].generation,
        diagnostics,
    );
    let procedure_id: Arc<str> = Arc::from(procedure.wire_id());
    Some((file_state, procedure_index, procedure_id, file))
}

/// Compact requested control relations, expanded only as the pipeline consumes
/// them. Coverage is reported even when a requested family has no emitted row.
pub(super) fn control_relation_expansions(
    analyzer: &dyn IAnalyzer,
    control_relation_cache: &mut ControlRelationTraversalCache,
    procedure: &SemanticProcedureValue,
    filter: &ControlRelationFilter,
    relations: Arc<control_relations::ProcedureControlRelations>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> impl Iterator<
    Item = Result<
        control_relations::ControlRelationCandidate,
        control_relations::ControlRelationExpansionStop,
    >,
> + use<> {
    let language = crate::analyzer::common::language_for_file(procedure.file());
    control_relation_cache.report_completeness(
        analyzer,
        &procedure.wire_id(),
        language,
        super::DiagnosticOriginPaths::single_file(procedure.file()),
        &relations,
        diagnostics,
    );
    let rows = control_relations::ControlRelationRows::new(
        relations,
        procedure.clone(),
        cancellation.cloned().unwrap_or_default(),
    );
    let filter = filter.clone();
    rows.filter(move |value| match value {
        Ok(value) => control_relations::control_relation_filter_matches(&filter, &value.row),
        Err(_) => true,
    })
}

/// The guard facts one seed procedure's lowerer recorded (#2443 slice 2).
///
/// Project the recorded guards and report uncovered procedure decisions.
pub(super) fn guard_expansions(
    procedure: &SemanticProcedureValue,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    guards::guards_of_procedure(procedure, diagnostics)
        .into_iter()
        .map(|guard| pipeline_expansion(PipelineValue::Guard(Box::new(guard))))
        .collect()
}

/// The bounded rewrite paths one file engages.
///
/// The file's whole derivation is computed (and memoised) once; this applies
/// the author's filter. The derivation's completeness is reported *before* the
/// filter runs, so a filter that drops every row still leaves the reason the
/// answer is partial on the response.
pub(super) fn rewrite_path_expansions(
    analyzer: &dyn IAnalyzer,
    rewrite_path_cache: &mut RewritePathTraversalCache,
    file: &ProjectFile,
    filter: &RewritePathFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let language = crate::analyzer::common::language_for_file(file);
    let file_paths = rewrite_path_cache.for_file(analyzer, file, cancellation);
    rewrite_path_cache.report_completeness(
        analyzer,
        &rel_path_string(file),
        language,
        &file_paths.completeness,
        file_paths.generation,
        diagnostics,
    );
    let mut expansions = Vec::new();
    for index in 0..file_paths.paths.len() {
        if !rewrite_paths::rewrite_path_filter_matches(filter, &file_paths.paths[index]) {
            continue;
        }
        expansions.push(pipeline_expansion(PipelineValue::RewritePath(Box::new(
            RewritePathValue {
                file_paths: Arc::clone(&file_paths),
                index,
                file: file.clone(),
            },
        ))));
    }
    expansions
}

/// The build target one file compiles into (#2448).
///
/// The workspace's topology is read (and memoised) once per query; this
/// projects the ownership relation for one file. The derivation's own
/// incompleteness is reported before any row is emitted, so a step that returns
/// nothing still leaves the reason on the response.
pub(super) fn build_target_expansions(
    topology_cache: &mut TopologyTraversalCache,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    topology_rows::build_targets_of_file(topology_cache, analyzer, file, diagnostics)
        .into_iter()
        .map(|value| pipeline_expansion(PipelineValue::BuildTarget(Box::new(value))))
        .collect()
}

/// The declared source set one file belongs to (#2448).
pub(super) fn source_set_expansions(
    topology_cache: &mut TopologyTraversalCache,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    topology_rows::source_sets_of_file(topology_cache, analyzer, file, diagnostics)
        .into_iter()
        .map(|value| pipeline_expansion(PipelineValue::SourceSet(Box::new(value))))
        .collect()
}

/// The build configuration one file is analyzed under (#9048).
pub(super) fn build_configuration_expansions(
    topology_cache: &mut TopologyTraversalCache,
    analyzer: &dyn IAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &ProjectFile,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    super::build_configuration_rows::build_configurations_of_file(
        topology_cache,
        analyzer,
        token,
        file,
        diagnostics,
    )
    .into_iter()
    .map(|value| pipeline_expansion(PipelineValue::BuildConfiguration(Box::new(value))))
    .collect()
}

/// The dependencies one build target declares on other targets of the same
/// workspace (#2448).
pub(super) fn topology_edge_expansions(
    analyzer: &dyn IAnalyzer,
    topology_cache: &mut TopologyTraversalCache,
    target: &TopologyEntityValue,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    topology_rows::topology_edges_of_target(analyzer, topology_cache, target, diagnostics)
        .into_iter()
        .map(|value| pipeline_expansion(PipelineValue::TopologyEdge(Box::new(value))))
        .collect()
}

/// The canonical forward edges of one reference occurrence: the file's forward
/// derivation narrowed to rows whose site is that exact AST node.
#[allow(clippy::too_many_arguments)]
pub(super) fn forward_edge_expansions(
    analyzer: &dyn IAnalyzer,
    edge_cache: &mut EdgeTraversalCache,
    environment_cache: &mut super::environment::EnvironmentTraversalCache,
    indexed: &mut IndexedDeclarations,
    value: &OccurrenceValue,
    filter: &EdgeFilter,
    cancellation: Option<&CancellationToken>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    row_exhausted: &mut bool,
    producer_unknown: Option<&mut bool>,
) -> Vec<PipelineExpansion> {
    let row = &value.row;
    let Some(result) = edge_cache.forward_for(analyzer, &row.file, cancellation) else {
        *row_exhausted = true;
        return Vec::new();
    };
    let language = crate::analyzer::common::language_for_file(&row.file);
    edge_cache.report_completeness(
        analyzer,
        &rel_path_string(&row.file),
        language,
        &result,
        diagnostics,
    );
    let site_ast_id = row.ast_id();
    edge_row_expansions(
        analyzer,
        indexed,
        &result,
        filter,
        Some(site_ast_id.as_str()),
        environment_cache,
        budget,
        limits,
        cancellation,
        diagnostics,
        producer_unknown,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn edge_row_expansions(
    analyzer: &dyn IAnalyzer,
    indexed: &mut IndexedDeclarations,
    result: &super::super::reference_edges::EdgeDerivationResult,
    filter: &EdgeFilter,
    site_ast_id: Option<&str>,
    environment_cache: &mut super::environment::EnvironmentTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    mut producer_unknown: Option<&mut bool>,
) -> Vec<PipelineExpansion> {
    let mut expansions = Vec::new();
    let mut omitted = 0usize;
    let mut omitted_language = None;
    let mut unclassified = Vec::new();
    let mut unclassified_language = None;
    let mut enclosing = filter
        .enclosing
        .as_ref()
        .map(|pattern| EnclosingPatternEvaluator::new(analyzer, pattern));
    let owner_classified = result.covers(super::super::edges::EdgeAxis::OwnerClassification);
    for row in &result.edges {
        if let Some(site_ast_id) = site_ast_id
            && row.site.ast_id.as_deref() != Some(site_ast_id)
        {
            continue;
        }
        let mut row_unclassified = Vec::new();
        let matches = edge_filter_matches(filter, row, &mut row_unclassified);
        if matches == EdgeFilterMatch::Excluded {
            if let Some(unknown) = producer_unknown.as_deref_mut()
                && filter.proof == Some(UsageProof::Proven)
                && row.proof == UsageProof::Unproven
            {
                *unknown = true;
            }
            continue;
        }
        if let Some(enclosing) = enclosing.as_mut() {
            let site = format!(
                "{}:{}@{}",
                crate::path_utils::workspace_relative_slash_path(row.site.file.rel_path()),
                row.site.range.start_line,
                row.site.range.start_byte
            );
            // An unknown owner and a file-scope owner both project to `None`;
            // only a result that classified every owner proves there is none.
            let keep = match row.site.enclosing.as_ref() {
                None if !owner_classified => {
                    enclosing.withhold(site);
                    false
                }
                owner => enclosing.keeps(
                    environment_cache,
                    owner,
                    site,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                ),
            };
            if !keep {
                continue;
            }
        }
        if let EdgeFilterMatch::Undecided { relation, kind } = matches {
            if kind {
                unclassified.append(&mut row_unclassified);
                unclassified_language.get_or_insert_with(|| {
                    crate::analyzer::common::language_for_file(&row.site.file)
                });
            }
            if relation {
                diagnostics.push(undecided_owner_relation(filter, row));
            }
            continue;
        }
        let Some(target) = indexed.get(analyzer, &row.target) else {
            omitted += 1;
            omitted_language
                .get_or_insert_with(|| crate::analyzer::common::language_for_file(&row.site.file));
            continue;
        };
        let enclosing = row
            .site
            .enclosing
            .as_ref()
            .and_then(|unit| indexed.get(analyzer, unit));
        expansions.push(pipeline_expansion(PipelineValue::ReferenceEdge(Box::new(
            EdgeValue {
                row: Arc::new(row.clone()),
                target,
                enclosing,
            },
        ))));
    }
    if let Some(language) = unclassified_language {
        report_unclassified_reference_kinds(
            &filter.reference_kinds,
            unclassified,
            language,
            diagnostics,
        );
    }
    if let (Some(enclosing), Some(first)) = (enclosing, result.edges.first()) {
        enclosing.finish(
            crate::analyzer::common::language_for_file(&first.site.file),
            diagnostics,
        );
    }
    if omitted > 0 {
        let language = omitted_language.expect("an omitted edge names its language");
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::EdgeDerivationIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "{omitted} derived reference edge{} had no exact indexed target declaration and were omitted",
                if omitted == 1 { "" } else { "s" }
            ),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
    expansions
}

#[cfg(test)]
mod owner_relation_tests {
    use super::super::super::reference_edges::{EdgeSite, ReferenceEdgeRow};
    use super::*;
    use brokk_bifrost_core::analyzer::structural::edges::{
        EdgeProvenance, OwnerRelation, SiteClass,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#14370: selected-property reporting kept only the first of budget and cancellation causes"
    )]
    fn selected_property_diagnostics_preserve_budget_and_cancellation() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_flow_api::flow_state::FlowStateCompleteness;
        use brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason;
        use brokk_bifrost_flow_lib::flow_state::FlowStateRequest;
        use brokk_bifrost_flow_lib::flow_state::FlowStateRequestMemos;
        use brokk_bifrost_flow_lib::flow_state::flow_state_for_file;
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "src/main.js",
                "function sample() { const ns = {}; ns.value = 1; return ns.value; }",
            )
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let file = project.file("src/main.js");
        let declarations = workspace.analyzer().declarations_named(&file, "sample");
        let [declaration] = declarations.as_slice() else {
            panic!("one fixture declaration: {declarations:?}");
        };
        let ranges = workspace.analyzer().ranges_of(declaration);
        let [range] = ranges.as_slice() else {
            panic!("one fixture range: {ranges:?}");
        };
        let source = workspace
            .analyzer()
            .indexed_source(&file)
            .expect("fixture source");
        let mut context = SemanticQueryContext::new(&workspace, None, Default::default());
        let procedures = context.procedure_of_source_range(
            &file,
            *range,
            crate::analyzer::semantic::ContentIdentity::hash_bytes(source.as_bytes()),
        );
        let [procedure] = procedures.as_slice() else {
            panic!("one fixture procedure: {procedures:?}");
        };
        let token = CancellationToken::default();
        let mut scoped = flow_state_for_file(
            &workspace,
            &file,
            &mut FlowStateRequest::new(
                &token,
                FlowStateRequestMemos::new(workspace.retention_budget()),
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(
                    workspace.analyzer(),
                ),
            ),
        );
        let budget = FlowStateIncompleteReason::PropertySnapshotBudgetExhausted {
            detail: crate::analyzer::semantic::SemanticBudgetExceeded::new(
                crate::analyzer::semantic::SemanticBudgetDimension::Values,
                1,
                2,
            )
            .to_string(),
        };
        // Inject the two typed stops at the reporting boundary in both orders;
        // duplicate cancellation evidence must not create duplicate causes.
        for reasons in [
            vec![budget.clone(), FlowStateIncompleteReason::Cancelled],
            vec![
                FlowStateIncompleteReason::Cancelled,
                budget.clone(),
                FlowStateIncompleteReason::Cancelled,
            ],
        ] {
            scoped.completeness = FlowStateCompleteness::Incomplete { reasons };
            let mut diagnostics = Vec::new();
            report_selected_property_completeness(
                workspace.analyzer(),
                procedure,
                "point",
                &scoped,
                &mut diagnostics,
            );
            assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
            assert_eq!(
                diagnostics
                    .iter()
                    .map(|diagnostic| { diagnostic.incompleteness.execution_cause() })
                    .collect::<Vec<_>>(),
                vec![
                    Some(DerivationExecutionCause::Cancelled),
                    Some(DerivationExecutionCause::Budget),
                ]
            );
            assert!(diagnostics.iter().all(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::FlowStateDerivationIncomplete
                    && diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
            }));
        }
    }

    #[test]
    #[hardwon("#12482: oversized real locator records hid later selected-property cause kinds")]
    fn selected_property_summary_survives_oversized_locators() {
        use crate::analyzer::semantic::ir::SemanticGapKind;
        use crate::analyzer::semantic::{
            DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, ProgramPointId,
            PropertyReachingIncompleteReason, SemanticCapability, SemanticLanguage,
            SemanticLocator, SemanticRole, SourceAnchor, SourceMappingId, SourcePosition,
            SourceSpan, WorkspaceMountId, WorkspaceRelativePath,
        };
        use brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason;

        let root = tempfile::tempdir().unwrap();
        let anchor = SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
            0,
        );
        let locator = SemanticLocator::new(
            WorkspaceMountId::from_root(root.path()),
            WorkspaceRelativePath::new(format!("src/{}.js", "long".repeat(1_300))).unwrap(),
            SemanticLanguage::Standard(Language::JavaScript),
            DeclarationLocator::new(vec![
                DeclarationSegment::named(DeclarationSegmentKind::File, "main.js", anchor, 0)
                    .unwrap(),
            ])
            .unwrap(),
            SemanticRole::SourceMapping,
            anchor,
        );
        assert!(format!("{locator:?}").len() > 4_096);
        let reasons = vec![
            FlowStateIncompleteReason::PropertyReaching {
                reason: Box::new(PropertyReachingIncompleteReason::SelectedRuntimeAccess {
                    point: ProgramPointId::new(0),
                    event_index: 0,
                    source: SourceMappingId::new(0),
                    source_locator: Some(locator.clone()),
                    receiver: None,
                }),
            },
            FlowStateIncompleteReason::PropertyReaching {
                reason: Box::new(PropertyReachingIncompleteReason::SelectedAncestorStore {
                    point: ProgramPointId::new(0),
                    event_index: 1,
                    source: SourceMappingId::new(0),
                    source_locator: Some(locator),
                    location: None,
                }),
            },
            FlowStateIncompleteReason::LoweringGap {
                gaps: vec![],
                capability: SemanticCapability::IndexMemory,
                kind: SemanticGapKind::Unsupported,
                detail: "runtime index".to_owned(),
            },
        ];
        let message = selected_property_incomplete_message("src/main.js", "point", 0, &reasons);
        assert!(message.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
        for token in [
            "PropertyReaching",
            "SelectedRuntimeAccess",
            "SelectedAncestorStore",
            "LoweringGap",
            "IndexMemory",
            "Unsupported",
        ] {
            assert!(message.contains(token), "missing {token}: {message}");
        }
        assert!(message.contains("total_items=3, retained_items=[]"));
        assert!(message.ends_with("omitted_items=3"));
    }

    #[test]
    #[hardwon(
        "#11089: an Unknown owner relation was silently excluded from relation-filtered edge answers"
    )]
    fn unknown_owner_relation_is_incomplete() {
        let root = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(root.path(), "app.py");
        let row = ReferenceEdgeRow {
            dispatch_extensibility: None,
            target: CodeUnit::new(
                file.clone(),
                crate::analyzer::CodeUnitType::Function,
                "",
                "helper",
            ),
            site: EdgeSite {
                site_kind: None,
                file,
                range: Range {
                    start_byte: 0,
                    end_byte: 1,
                    start_line: 1,
                    end_line: 1,
                },
                ast_id: None,
                enclosing: None,
            },
            reference_kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(
                None,
            ),
            proof: UsageProof::Proven,
            ambiguous_candidate: false,
            usage_kind: UsageHitKind::Reference,
            site_class: SiteClass::UseSite,
            owner_relation: OwnerRelation::Unknown,
            provenance: EdgeProvenance::Forward,
            generation: 0,
        };
        for (relations, expected) in [
            (vec![], EdgeFilterMatch::Kept),
            (vec![OwnerRelation::Unknown], EdgeFilterMatch::Kept),
            (
                vec![OwnerRelation::External],
                EdgeFilterMatch::Undecided {
                    relation: true,
                    kind: false,
                },
            ),
            (
                vec![OwnerRelation::InheritedOwner],
                EdgeFilterMatch::Undecided {
                    relation: true,
                    kind: false,
                },
            ),
        ] {
            let filter = EdgeFilter {
                relations,
                ..EdgeFilter::default()
            };
            assert_eq!(
                edge_filter_matches(&filter, &row, &mut Vec::new()),
                expected
            );
            let diagnostic = undecided_owner_relation(&filter, &row);
            assert_eq!(
                diagnostic.code,
                CodeQueryDiagnosticCode::EdgeDerivationIncomplete
            );
            assert_eq!(diagnostic.impact, CodeQueryDiagnosticImpact::Incomplete);
        }
        // A known relation outside the filter excludes the row before an
        // unclassified reference kind is recorded.
        let known = ReferenceEdgeRow {
            owner_relation: OwnerRelation::SameOwner,
            ..row.clone()
        };
        let filter = EdgeFilter {
            relations: vec![OwnerRelation::External],
            reference_kinds: vec![
                brokk_bifrost_core::analyzer::usages::model::ReferenceKind::MethodCall,
            ],
            ..EdgeFilter::default()
        };
        let mut unclassified = Vec::new();
        assert_eq!(
            edge_filter_matches(&filter, &known, &mut unclassified),
            EdgeFilterMatch::Excluded
        );
        assert!(unclassified.is_empty(), "{unclassified:?}");
        // An Unknown relation with an unclassified kind is undecided on both
        // axes; the caller records either only after the enclosing filter.
        assert_eq!(
            edge_filter_matches(&filter, &row, &mut unclassified),
            EdgeFilterMatch::Undecided {
                relation: true,
                kind: true,
            }
        );
        assert_eq!(unclassified.len(), 1, "{unclassified:?}");
    }
}
