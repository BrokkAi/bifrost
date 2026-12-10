//! Query-time JavaScript and TypeScript directive prologues.
use super::results::{CodeQueryDirective, CodeQueryResultRef, DetailedCodeQueryKey};
use super::*;
use brokk_bifrost_analysis::analyzer::structural::provider::StructuralSyntaxLimitedOutcome;
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::analyzer::tree_walk::{NamedChildren, named_children_iter};
use brokk_bifrost_js_ts::syntax::{
    DirectivePrologueFailure, is_function_like, ts_type_wrapper_operand, visit_directive_prologue,
};
use std::cell::Cell;
use tree_sitter::Node;

const MAX_OWNER_RANGES: usize = 64;

#[derive(Debug, Clone)]
pub(super) struct DirectiveValue {
    pub(super) row: CodeQueryDirective,
    pub(super) file: ProjectFile,
    pub(super) anchor: Range,
    pub(super) owner: Option<CodeQueryStableOwnerCandidate>,
    pub(super) source_occurrence: u32,
}

pub(super) fn result_ref(value: &DirectiveValue) -> CodeQueryResultRef {
    CodeQueryResultRef::Directive {
        id: value.row.id.clone(),
        path: value.row.path.clone(),
        range: value.row.range,
    }
}

pub(super) fn detailed_key(value: &DirectiveValue) -> DetailedCodeQueryKey {
    DetailedCodeQueryKey::Directive {
        id: value.row.id.clone(),
    }
}

// JS/TS declaration publication receives an export wrapper for exported
// declarations, while the directive walker visits the callable inside it.
fn export_declaration(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "export_statement")
        .then(|| node.child_by_field_name("declaration"))
        .flatten()
}

pub(super) type DirectiveSyntaxSlot =
    Option<(ProjectFile, Arc<PreparedSyntaxTree>, Option<Arc<FileFacts>>)>;

type ByteRange = (usize, usize);

enum Binder {
    Unique { range: ByteRange, ordinal: usize },
    Ambiguous,
}

struct DeclarationIndex {
    binders: HashMap<String, Binder>,
    _reservation: MemoryReservation,
}

#[derive(Default)]
pub(super) struct DirectiveDeclarationIndexes {
    declarations: HashMap<(ProjectFile, ByteRange), DeclarationIndex>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn expansions(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    selected: Option<Range>,
    cancellation: Option<&CancellationToken>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    expected_facts: Option<&Arc<FileFacts>>,
    declaration: Option<&CodeUnit>,
    syntax_cache: &mut DirectiveSyntaxSlot,
    declaration_indexes: &mut DirectiveDeclarationIndexes,
    fact_cache: &mut HashMap<ProjectFile, Arc<FileFacts>>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    seed_cache: &mut SeedMemo,
    exhausted: &mut bool,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let language = crate::analyzer::common::language_for_file(file);
    let incomplete = |diagnostics: &mut Vec<CodeQueryDiagnostic>,
                      reason: &str,
                      cause: Option<DerivationExecutionCause>| {
        let mut gaps = language_rules::LanguageRuleMatches::incomplete(
            Vec::<Range>::new(),
            language.config_label(),
            brokk_bifrost_core::bounded_prose!(
                "directives in {} are incomplete: {reason}",
                rel_path_string(file)
            ),
        )
        .diagnostics;
        if let Some(cause) = cause {
            for gap in &mut gaps {
                gap.incompleteness = Incompleteness::Operational(cause);
            }
        }
        diagnostics.extend(gaps);
    };
    if !matches!(language, Language::JavaScript | Language::TypeScript) {
        incomplete(diagnostics, "unsupported language", None);
        return Vec::new();
    }
    let Some(provider) = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == language)
    else {
        incomplete(
            diagnostics,
            "syntax provider unavailable",
            Some(DerivationExecutionCause::Provider),
        );
        return Vec::new();
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        incomplete(
            diagnostics,
            "cancelled",
            Some(DerivationExecutionCause::Cancelled),
        );
        return Vec::new();
    }
    let prepared = if let Some((_, prepared, _)) = syntax_cache
        .as_ref()
        .filter(|(cached_file, _, _)| cached_file == file)
    {
        Arc::clone(prepared)
    } else {
        // Release the previous file and its indexes before acquiring another tree.
        *syntax_cache = None;
        *declaration_indexes = DirectiveDeclarationIndexes::default();
        let remaining_source = limits.max_scanned_source_bytes.saturating_sub(
            budget
                .scanned_source_bytes
                .saturating_add(budget.call_scanned_source_bytes),
        );
        let syntax = match provider.structural_syntax_limited(file, remaining_source, cancellation)
        {
            StructuralSyntaxLimitedOutcome::Available(syntax) => syntax,
            StructuralSyntaxLimitedOutcome::Exceeded { .. } => {
                incomplete(
                    diagnostics,
                    "source limit exceeded",
                    Some(DerivationExecutionCause::Budget),
                );
                return Vec::new();
            }
            outcome @ StructuralSyntaxLimitedOutcome::Stopped(_) => {
                incomplete(
                    diagnostics,
                    outcome.stop_reason().expect("stopped syntax has a reason"),
                    Some(outcome.stop_cause().expect("stopped syntax has a cause")),
                );
                return Vec::new();
            }
            StructuralSyntaxLimitedOutcome::Cancelled => {
                incomplete(
                    diagnostics,
                    "cancelled",
                    Some(DerivationExecutionCause::Cancelled),
                );
                return Vec::new();
            }
            StructuralSyntaxLimitedOutcome::Unavailable => {
                incomplete(
                    diagnostics,
                    "syntax unavailable",
                    Some(DerivationExecutionCause::Provider),
                );
                return Vec::new();
            }
        };
        let prepared = syntax.into_inner();
        budget.scanned_source_bytes = budget
            .scanned_source_bytes
            .saturating_add(prepared.source().len());
        *syntax_cache = Some((file.clone(), Arc::clone(&prepared), None));
        prepared
    };
    let source = prepared.source();
    let remaining = limits
        .max_fact_nodes
        .saturating_sub(budget.fact_nodes.saturating_add(budget.examined_references));
    let mut charged_facts = 0;
    let facts = if let Some(facts) = expected_facts.or_else(|| fact_cache.get(file)).or_else(|| {
        syntax_cache
            .as_ref()
            .and_then(|(_, _, facts)| facts.as_ref())
    }) {
        Arc::clone(facts)
    } else {
        let facts = match provider.structural_facts_limited(file, source, remaining, cancellation) {
            StructuralFactsLimitedOutcome::Available { facts, .. } => facts,
            StructuralFactsLimitedOutcome::Exceeded { .. } => {
                incomplete(
                    diagnostics,
                    "fact limit exceeded",
                    Some(DerivationExecutionCause::Budget),
                );
                return Vec::new();
            }
            StructuralFactsLimitedOutcome::Cancelled => {
                incomplete(
                    diagnostics,
                    "cancelled",
                    Some(DerivationExecutionCause::Cancelled),
                );
                return Vec::new();
            }
            StructuralFactsLimitedOutcome::Unavailable => {
                incomplete(
                    diagnostics,
                    "structural facts unavailable",
                    Some(DerivationExecutionCause::Provider),
                );
                return Vec::new();
            }
        };
        charged_facts = facts.work_item_count();
        facts
    };
    // The content identity is derived from immutable source bytes, and may
    // also include language and parse variant. Once this window validated one
    // facts snapshot,
    // matching identities need no further whole-source comparison.
    let slot = syntax_cache.as_mut().expect("prepared syntax retained");
    let already_validated = slot
        .2
        .as_ref()
        .is_some_and(|validated| validated.source_identity() == facts.source_identity());
    if !already_validated {
        if facts.source() != source {
            incomplete(
                diagnostics,
                "source snapshot mismatch",
                Some(DerivationExecutionCause::Provider),
            );
            return Vec::new();
        }
        slot.2 = Some(Arc::clone(&facts));
    }
    budget.fact_nodes = budget.fact_nodes.saturating_add(charged_facts);
    // JS/TS structural facts are collected in AST preorder, hence start bytes
    // are nondecreasing. Reuse that order for exact owner lookup without a
    // second file-sized index.
    let root = prepared.tree().root_node();
    let mut selected_bodyless = false;
    let mut visited = 0usize;
    // Selection work shares the same allowance as the subsequent syntax walk.
    macro_rules! charge_selection {
        () => {
            charge_selection!(1)
        };
        ($count:expr) => {{
            let count = $count;
            if cancellation.is_some_and(CancellationToken::is_cancelled)
                || count
                    > remaining
                        .saturating_sub(charged_facts)
                        .saturating_sub(visited)
            {
                budget.fact_nodes = budget.fact_nodes.saturating_add(visited);
                incomplete(
                    diagnostics,
                    "cancelled or declaration selection limit exceeded",
                    Some(
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            DerivationExecutionCause::Cancelled
                        } else {
                            DerivationExecutionCause::Budget
                        },
                    ),
                );
                return Vec::new();
            }
            visited += count;
        }};
    }

    let mut stack = if let Some(range) = selected {
        let mut current = root.named_descendant_for_byte_range(range.start_byte, range.end_byte);
        let mut found = None;
        while let Some(node) = current {
            charge_selection!();
            if node.start_byte() == range.start_byte && node.end_byte() == range.end_byte {
                if is_function_like(node.kind()) {
                    found = Some(node);
                    break;
                }
                if is_bodyless_callable(node.kind()) {
                    selected_bodyless = true;
                    break;
                }
                if node.kind() == "ambient_declaration" {
                    let mut cursor = node.walk();
                    if node
                        .named_children(&mut cursor)
                        .any(|child| is_bodyless_callable(child.kind()))
                    {
                        selected_bodyless = true;
                        break;
                    }
                }
                // Declaration ranges may include an export or several
                // declarators. Only a unique direct identifier binder selects
                // the associated initializer; never search descendants.
                let declaration_node = if node.kind() == "export_statement" {
                    export_declaration(node).or_else(|| node.child_by_field_name("value"))
                } else {
                    Some(node)
                };
                if let Some(candidate) = declaration_node {
                    if is_bodyless_callable(candidate.kind()) {
                        selected_bodyless = true;
                        break;
                    }
                    if is_function_like(candidate.kind()) {
                        found = Some(candidate);
                    } else if let Some(unit) = declaration {
                        let selected_declarator = if candidate.kind() == "variable_declarator" {
                            candidate
                                .child_by_field_name("name")
                                .filter(|name| {
                                    name.kind() == "identifier"
                                        && name.utf8_text(source.as_bytes()).ok()
                                            == Some(unit.identifier())
                                })
                                .map(|_| candidate)
                        } else if matches!(
                            candidate.kind(),
                            "lexical_declaration" | "variable_declaration"
                        ) {
                            // Comments are named extras; only a sole non-extra named
                            // declarator can avoid the per-statement binder index.
                            let key =
                                (file.clone(), (candidate.start_byte(), candidate.end_byte()));
                            let mut cursor = candidate.walk();
                            let mut children = candidate.children(&mut cursor).enumerate();
                            let mut sole = None;
                            let mut second = None;
                            let cached = declaration_indexes.declarations.contains_key(&key);
                            if !cached {
                                for (ordinal, child) in children.by_ref() {
                                    charge_selection!();
                                    if child.is_named() && !child.is_extra() {
                                        if sole.is_some() {
                                            second = Some((ordinal, child));
                                            break;
                                        }
                                        sole = Some((ordinal, child));
                                    }
                                }
                            }
                            let multiple = cached || second.is_some();
                            if !multiple
                                && sole
                                    .is_some_and(|(_, node)| node.kind() == "variable_declarator")
                            {
                                let selected = sole.filter(|(_, node)| {
                                    node.child_by_field_name("name").is_some_and(|name| {
                                        name.kind() == "identifier"
                                            && name.utf8_text(source.as_bytes()).ok()
                                                == Some(unit.identifier())
                                    })
                                });
                                if let Some((ordinal, _)) = selected {
                                    charge_selection!(ordinal.saturating_add(1));
                                }
                                selected.map(|(_, node)| node)
                            } else {
                                if !declaration_indexes.declarations.contains_key(&key) {
                                    let mut reservation =
                                        MemoryReservation::new(Arc::clone(memory_budget));
                                    if let Err(exceeded) = reserve_query_bytes(
                                        seed_cache,
                                        &mut reservation,
                                        512 + file.rel_path().to_string_lossy().len(),
                                    ) {
                                        budget.fact_nodes =
                                            budget.fact_nodes.saturating_add(visited);
                                        push_memory_budget_diagnostic(
                                            diagnostics,
                                            exceeded,
                                            "directives_of",
                                        );
                                        // dual-write: exhausted
                                        analyzer.mark_execution_dependent();
                                        *exhausted = true;
                                        return Vec::new();
                                    }
                                    let mut binders = HashMap::default();
                                    // The probe already charged its prefix. Resume the
                                    // same iterator after its first two named children.
                                    let prefix = sole.into_iter().chain(second);
                                    for (already_charged, (ordinal, declarator)) in prefix
                                        .map(|entry| (true, entry))
                                        .chain(children.map(|entry| (false, entry)))
                                    {
                                        if !already_charged {
                                            charge_selection!();
                                        }
                                        if declarator.kind() != "variable_declarator" {
                                            continue;
                                        }
                                        let Some(name) = declarator
                                            .child_by_field_name("name")
                                            .filter(|name| name.kind() == "identifier")
                                        else {
                                            continue;
                                        };
                                        let Ok(spelling) = name.utf8_text(source.as_bytes()) else {
                                            continue;
                                        };
                                        if let Some(entry) = binders.get_mut(spelling) {
                                            *entry = Binder::Ambiguous;
                                        } else {
                                            let bytes = spelling.len().saturating_add(256);
                                            if let Err(exceeded) = reserve_query_bytes(
                                                seed_cache,
                                                &mut reservation,
                                                bytes,
                                            ) {
                                                budget.fact_nodes =
                                                    budget.fact_nodes.saturating_add(visited);
                                                push_memory_budget_diagnostic(
                                                    diagnostics,
                                                    exceeded,
                                                    "directives_of",
                                                );
                                                // dual-write: exhausted
                                                analyzer.mark_execution_dependent();
                                                *exhausted = true;
                                                return Vec::new();
                                            }
                                            binders.insert(
                                                spelling.to_owned(),
                                                Binder::Unique {
                                                    range: (
                                                        declarator.start_byte(),
                                                        declarator.end_byte(),
                                                    ),
                                                    ordinal,
                                                },
                                            );
                                        }
                                    }
                                    declaration_indexes.declarations.insert(
                                        key.clone(),
                                        DeclarationIndex {
                                            binders,
                                            _reservation: reservation,
                                        },
                                    );
                                }
                                match declaration_indexes
                                    .declarations
                                    .get(&key)
                                    .and_then(|index| index.binders.get(unit.identifier()))
                                {
                                    Some(Binder::Unique {
                                        range: (start, end),
                                        ordinal,
                                    }) => {
                                        charge_selection!(ordinal.saturating_add(1));
                                        candidate
                                            .named_descendant_for_byte_range(*start, *end)
                                            .filter(|node| {
                                                node.start_byte() == *start
                                                    && node.end_byte() == *end
                                            })
                                    }
                                    _ => None,
                                }
                            }
                        } else {
                            None
                        };
                        if let Some(mut value) =
                            selected_declarator.and_then(|node| node.child_by_field_name("value"))
                        {
                            loop {
                                let parenthesized = value.kind() == "parenthesized_expression";
                                if !parenthesized
                                    && !matches!(
                                        value.kind(),
                                        "as_expression"
                                            | "satisfies_expression"
                                            | "non_null_expression"
                                            | "type_assertion"
                                    )
                                {
                                    break;
                                }
                                let mut cursor = value.walk();
                                let mut operand = None;
                                let mut invalid = false;
                                let mut errors = 0usize;
                                let mut last_error_id = None;
                                for child in value.children(&mut cursor) {
                                    charge_selection!();
                                    if child.is_missing() || child.is_error() {
                                        invalid = true;
                                        break;
                                    }
                                    if child.has_error() {
                                        errors += 1;
                                        last_error_id = Some(child.id());
                                    }
                                    if parenthesized && child.is_named() && !child.is_extra() {
                                        if operand.is_some() {
                                            invalid = true;
                                            break;
                                        }
                                        operand = Some(child);
                                    }
                                }
                                if invalid {
                                    break;
                                }
                                let next = if parenthesized {
                                    operand
                                } else {
                                    // The helper scans only children already charged above.
                                    ts_type_wrapper_operand(value)
                                };
                                let Some(next) = next else { break };
                                if errors > 1 || (errors == 1 && last_error_id != Some(next.id())) {
                                    break;
                                }
                                charge_selection!();
                                if value.is_error()
                                    || value.is_missing()
                                    || next.is_error()
                                    || next.is_missing()
                                {
                                    break;
                                }
                                value = next;
                            }
                            if is_function_like(value.kind()) {
                                found = Some(value);
                            }
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
            }
            current = node.parent();
        }
        found.into_iter().map(syntax_frame).collect::<Vec<_>>()
    } else {
        vec![syntax_frame(root)]
    };
    let mut rows = Vec::new();
    let mut selected_callable_found = selected_bodyless;
    let prologue_nodes = Cell::new(0usize);
    let lookup_nodes = Cell::new(0usize);
    let uncancelled = CancellationToken::new();
    loop {
        if fact_node_budget_exhausted(
            cancellation,
            visited,
            prologue_nodes.get(),
            lookup_nodes.get(),
            remaining,
            charged_facts,
        ) {
            if !has_pending_syntax_node(&stack, selected.is_none()) {
                break;
            }
            incomplete(
                diagnostics,
                "cancelled or syntax walk limit exceeded",
                Some(
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        DerivationExecutionCause::Cancelled
                    } else {
                        DerivationExecutionCause::Budget
                    },
                ),
            );
            break;
        }
        let Some(node) = next_syntax_node(&mut stack, selected.is_none()) else {
            break;
        };
        visited += 1;
        let (container, owner) = if node.id() == root.id() && selected.is_none() {
            (Some(node), None)
        } else if is_function_like(node.kind()) {
            (node.child_by_field_name("body"), Some(node))
        } else {
            continue;
        };
        if owner.is_some() && selected.is_some() {
            selected_callable_found = true;
        }
        let Some(container) = container else {
            incomplete(diagnostics, "callable body unavailable", None);
            continue;
        };
        if container.kind() != "program" && container.kind() != "statement_block" {
            continue;
        }
        let mut owner_index = None;
        let mut missing_owner = false;
        let mut source_occurrences = HashMap::<&str, u32>::default();
        let mut occurrences_reservation = MemoryReservation::new(Arc::clone(memory_budget));
        let mut owner_reservation = MemoryReservation::new(Arc::clone(memory_budget));
        let mut owner_candidate: Option<Option<CodeQueryStableOwnerCandidate>> = None;
        let outcome = visit_directive_prologue(
            container,
            source,
            || {
                if fact_node_budget_exhausted(
                    cancellation,
                    visited,
                    prologue_nodes.get(),
                    lookup_nodes.get(),
                    remaining,
                    charged_facts,
                ) {
                    return false;
                }
                prologue_nodes.set(prologue_nodes.get().saturating_add(1));
                true
            },
            |directive| {
                if budget.pipeline_rows >= limits.max_pipeline_rows {
                    *exhausted = true;
                    incomplete(
                        diagnostics,
                        "directive row limit exceeded",
                        Some(DerivationExecutionCause::Budget),
                    );
                    return false;
                }
                if let Some(owner) = owner
                    && owner_index.is_none()
                {
                    let key = (owner.start_byte(), owner.end_byte());
                    let nodes = facts.nodes();
                    let first = nodes.partition_point(|fact| fact.range.start_byte < key.0);
                    let mut matches = nodes[first..]
                        .iter()
                        .enumerate()
                        .take_while(|(_, fact)| fact.range.start_byte == key.0)
                        .filter(|(_, fact)| {
                            fact.kind.satisfies(NormalizedKind::Callable)
                                && fact.range.end_byte == key.1
                        });
                    let first_match = matches.next().map(|(index, _)| (first + index) as u32);
                    if first_match.is_none() || matches.next().is_some() {
                        missing_owner = true;
                        return false;
                    }
                    owner_index = first_match;
                }
                if owner.is_some() && owner_candidate.is_none() {
                    if fact_node_budget_exhausted(
                        cancellation,
                        visited,
                        prologue_nodes.get(),
                        lookup_nodes.get(),
                        remaining,
                        charged_facts,
                    ) {
                        return false;
                    }
                    lookup_nodes.set(lookup_nodes.get().saturating_add(1));
                }
                // Reserve the value and temporary expansion before constructing
                // either. The spelling remains borrowed until admission.
                let path_len = file.rel_path().to_string_lossy().len();
                let heap = path_len
                    .saturating_mul(2)
                    .saturating_add(directive.spelling.len())
                    .saturating_add(256)
                    .saturating_add(2 * std::mem::size_of::<PipelineExpansion>())
                    .saturating_add(
                        std::mem::size_of::<(PipelineTraceValue, Option<PipelineVia>)>(),
                    );
                let mut reservation = MemoryReservation::new(Arc::clone(memory_budget));
                if let Err(exceeded) = reserve_query_bytes(
                    seed_cache,
                    &mut reservation,
                    BudgetedArc::<DirectiveValue>::allocation_bytes(heap),
                ) {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "directives_of");
                    // dual-write: exhausted
                    analyzer.mark_execution_dependent();
                    *exhausted = true;
                    return false;
                }
                budget.pipeline_rows += 1;
                let path = rel_path_string(file);
                let node = directive.node;
                let anchor = Range {
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    start_line: node.start_position().row,
                    end_line: node.end_position().row,
                };
                let id =
                    brokk_bifrost_rql_api::structural::search::unit_rows::format_directive_row_id(
                        &path,
                        &crate::analyzer::semantic::StableDigest::from_array(
                            prepared.source_sha256(),
                        )
                        .to_string(),
                        node.start_byte(),
                        node.end_byte(),
                    );
                let owner_id = owner_index.map(|index| {
                    crate::analyzer::structural::occurrence_rows::ast_id(
                        facts.source_identity(),
                        index,
                    )
                });
                let slice = &source[node.start_byte()..node.end_byte()];
                if !source_occurrences.contains_key(slice)
                    && let Err(exceeded) =
                        reserve_query_bytes(seed_cache, &mut occurrences_reservation, 64)
                {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "directives_of");
                    // dual-write: exhausted
                    analyzer.mark_execution_dependent();
                    *exhausted = true;
                    return false;
                }
                let count = source_occurrences.entry(slice).or_default();
                let source_occurrence = *count;
                *count = count
                    .checked_add(1)
                    .expect("directive occurrence count overflow");
                if let Some(callable) = owner
                    && owner_candidate.is_none()
                {
                    let callable_range =
                        brokk_bifrost_core::analyzer::tree_walk::node_range(callable);
                    // Only a named function declaration is published under its
                    // direct export wrapper. Callable variable initializers and
                    // anonymous default exports do not gain a declaration owner.
                    let export_node = (callable.kind() == "function_declaration"
                        && callable.child_by_field_name("name").is_some())
                    .then(|| callable.parent())
                    .flatten()
                    .filter(|parent| {
                        export_declaration(*parent)
                            .is_some_and(|declaration| declaration.id() == callable.id())
                    });
                    if let Err(exceeded) = reserve_query_bytes(
                        seed_cache,
                        &mut owner_reservation,
                        256 + (MAX_OWNER_RANGES + 1) * std::mem::size_of::<Range>(),
                    ) {
                        push_memory_budget_diagnostic(diagnostics, exceeded, "directives_of");
                        // dual-write: exhausted
                        analyzer.mark_execution_dependent();
                        *exhausted = true;
                        return false;
                    }
                    let token = cancellation.unwrap_or(&uncancelled);
                    let allowance = || {
                        remaining.saturating_sub(charged_facts).saturating_sub(
                            visited
                                .saturating_add(prologue_nodes.get())
                                .saturating_add(lookup_nodes.get()),
                        )
                    };
                    let mut provider_failed = false;
                    let Some(candidate) = analyzer
                        .enclosing_code_unit(file, &callable_range)
                        .map(|unit| {
                            // Range rows are work like syntax nodes: bound the
                            // read by the remaining allowance and charge the
                            // rows inspected whether or not the read completed.
                            // One row past the cap tells an over-cap unit apart
                            // from a full page on every reader.
                            let limit = (MAX_OWNER_RANGES + 1).min(allowance());
                            if limit == 0 || token.is_cancelled() {
                                return None;
                            }
                            let (ranges, inspected, incomplete) =
                                analyzer.ranges_with_limit(&unit, limit, token);
                            lookup_nodes.set(lookup_nodes.get().saturating_add(inspected));
                            if token.is_cancelled() {
                                return None;
                            }
                            // A truncated read returns `limit` rows; fewer rows
                            // with more work remaining is a provider failure.
                            if incomplete && ranges.len() < limit {
                                provider_failed = true;
                                return None;
                            }
                            // The allowance lowered the limit. A full page is a
                            // budget stop even when this reader knows it was
                            // complete, so every reader stops at the same point.
                            if limit <= MAX_OWNER_RANGES && ranges.len() == limit {
                                return None;
                            }
                            if incomplete || ranges.len() > MAX_OWNER_RANGES {
                                return Some(None);
                            }
                            let step = || {
                                if token.is_cancelled() || allowance() == 0 {
                                    return false;
                                }
                                lookup_nodes.set(lookup_nodes.get() + 1);
                                true
                            };
                            let unique = unique_callable_body(
                                export_node.unwrap_or(callable),
                                callable,
                                &ranges,
                                step,
                            )?;
                            Some(
                                unique
                                    .then(|| stable_owner_candidate_for_unit(file, &unit))
                                    .flatten(),
                            )
                        })
                        .unwrap_or(Some(None))
                    else {
                        // A provider failure, cancellation or the work limit
                        // stopped the owner lookup; report that instead of a
                        // weak owner.
                        missing_owner = provider_failed;
                        return false;
                    };
                    owner_candidate = Some(candidate);
                }
                let stable_owner = owner_candidate.as_ref().and_then(Clone::clone);
                if let Some(CodeQueryStableOwnerCandidate::Declaration { namespace, id }) =
                    &stable_owner
                    && let Err(exceeded) = reserve_query_bytes(
                        seed_cache,
                        &mut reservation,
                        namespace.len().saturating_add(id.len()),
                    )
                {
                    push_memory_budget_diagnostic(diagnostics, exceeded, "directives_of");
                    // dual-write: exhausted
                    analyzer.mark_execution_dependent();
                    *exhausted = true;
                    return false;
                }
                let value = DirectiveValue {
                    row: CodeQueryDirective {
                        id,
                        path,
                        language: language.config_label(),
                        range: super::render::public_range(&facts, anchor),
                        directive: directive.spelling.to_owned(),
                        scope: if owner.is_some() {
                            "function"
                        } else {
                            "module"
                        },
                        enclosing_callable_ast_id: owner_id,
                    },
                    file: file.clone(),
                    anchor,
                    owner: stable_owner.clone(),
                    source_occurrence,
                };
                let mut expansion = pipeline_expansion(PipelineValue::Directive(
                    BudgetedArc::from_reservation(value, reservation),
                ));
                expansion.budgeted = true;
                rows.push(expansion);
                true
            },
        );
        match outcome {
            Ok(()) => {}
            Err(DirectivePrologueFailure::Invalid) => {
                incomplete(diagnostics, "recovered directive prologue", None);
            }
            Err(DirectivePrologueFailure::Stopped) if missing_owner => {
                incomplete(
                    diagnostics,
                    "callable structural identity unavailable or ambiguous",
                    Some(DerivationExecutionCause::Provider),
                );
            }
            Err(DirectivePrologueFailure::Stopped) if *exhausted => break,
            Err(DirectivePrologueFailure::Stopped) => {
                let cause = if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    DerivationExecutionCause::Cancelled
                } else {
                    DerivationExecutionCause::Budget
                };
                incomplete(
                    diagnostics,
                    "cancelled or directive prologue limit exceeded",
                    Some(cause),
                );
                break;
            }
        }
    }
    if selected.is_some() && !selected_callable_found {
        incomplete(diagnostics, "selected callable syntax unavailable", None);
    }
    budget.fact_nodes = budget
        .fact_nodes
        .saturating_add(visited)
        .saturating_add(prologue_nodes.get())
        .saturating_add(lookup_nodes.get());
    rows
}

fn fact_node_budget_exhausted(
    cancellation: Option<&CancellationToken>,
    visited: usize,
    prologue_nodes: usize,
    lookup_nodes: usize,
    remaining: usize,
    charged_facts: usize,
) -> bool {
    cancellation.is_some_and(CancellationToken::is_cancelled)
        || visited
            .saturating_add(prologue_nodes)
            .saturating_add(lookup_nodes)
            >= remaining.saturating_sub(charged_facts)
}

/// Whether `ranges` of one CodeUnit hold exactly one range of the directive's
/// `callable` or its export wrapper `implementation` and otherwise only the
/// bodyless overload signatures that TypeScript requires to directly precede
/// the implementation (TS2391). The walk goes back over `implementation`'s
/// named siblings, skipping comments and decorators, so it costs one step per
/// signature. Duplicate bodies, non-adjacent or ambient declarations and
/// ranges of other nodes are not unique. `None` means `step` stopped the walk.
fn unique_callable_body(
    implementation: Node<'_>,
    callable: Node<'_>,
    ranges: &[Range],
    mut step: impl FnMut() -> bool,
) -> Option<bool> {
    let same = |range: &Range, node: Node<'_>| {
        range.start_byte == node.start_byte() && range.end_byte == node.end_byte()
    };
    let bodies = ranges
        .iter()
        .filter(|range| same(range, implementation) || same(range, callable))
        .count();
    if bodies != 1 {
        return Some(false);
    }
    let mut signatures = ranges.len() - 1;
    let mut sibling = implementation.prev_named_sibling();
    while signatures > 0 {
        let Some(node) = sibling else {
            return Some(false);
        };
        if !step() {
            return None;
        }
        sibling = node.prev_named_sibling();
        if node.is_extra() || node.kind() == "decorator" {
            continue;
        }
        let declaration = export_declaration(node).unwrap_or(node);
        if !is_bodyless_callable(declaration.kind())
            || !ranges.iter().any(|range| same(range, node))
        {
            return Some(false);
        }
        signatures -= 1;
    }
    Some(true)
}

fn is_bodyless_callable(kind: &str) -> bool {
    matches!(
        kind,
        "function_signature" | "method_signature" | "abstract_method_signature"
    )
}

/// Preorder with at most one retained cursor per ancestor, even for wide files.
type SyntaxFrame<'tree> = (tree_sitter::Node<'tree>, NamedChildren<'tree>, usize, bool);

fn syntax_frame(node: tree_sitter::Node<'_>) -> SyntaxFrame<'_> {
    (
        node,
        named_children_iter(node),
        node.named_child_count(),
        false,
    )
}

fn next_syntax_node<'tree>(
    stack: &mut Vec<SyntaxFrame<'tree>>,
    descend: bool,
) -> Option<tree_sitter::Node<'tree>> {
    loop {
        let (node, children, remaining, visited) = stack.last_mut()?;
        if !*visited {
            *visited = true;
            return Some(*node);
        }
        if !descend || *remaining == 0 {
            stack.pop();
            continue;
        }
        let child = children.next().expect("named child exists");
        *remaining -= 1;
        stack.push(syntax_frame(child));
    }
}

fn has_pending_syntax_node(stack: &[SyntaxFrame<'_>], descend: bool) -> bool {
    stack
        .iter()
        .rev()
        .any(|(_, _, remaining, visited)| !visited || (descend && *remaining > 0))
}
