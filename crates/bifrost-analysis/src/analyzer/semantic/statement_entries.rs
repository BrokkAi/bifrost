//! Exact source statement entries from one immutable procedure artifact.
//!
//! A query must enumerate executable syntax from a prepared tree before asking
//! for an entry. A missing producer site for such syntax is open coverage, not
//! evidence that the statement is unreachable.

use crate::analyzer::languages::ProcedureSyntaxRoles;
use crate::analyzer::languages::language_support_for_hook;
use crate::analyzer::read_ledger::reason as derivation_reason;
use crate::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmRequest, DenseBidirectionalGraph, FeasibleSuccessors,
    TryReachabilityError, forward_reachability_with_successors,
    try_forward_reachability_with_filtered_successors,
};

use crate::analyzer::semantic::type_flow::{
    source_span_for_node, validate_prepared_syntax_source_for_procedure,
};

use crate::analyzer::semantic::{
    ControlEdgeId, ControlEdgeKind, EvidenceCompleteness, GuardPredicate, ProcedureHandle,
    ProcedureSemantics, ProgramPointId, ProofStatus, SemanticCapability, SemanticGapDischarge,
    SemanticGapSubject, SemanticRole, SourceMappingKind, SourceSpan,
};

use crate::analyzer::structural::provider::StructuralSyntaxLimitedOutcome;
use crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree;
use crate::analyzer::{ProjectFile, WorkspaceAnalyzer};
use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, HashSet};
use crate::text_utils::{compute_line_starts, line_column_for_offset};
use brokk_bifrost_core::analyzer::prepared_syntax::StatementOccurrences;
use brokk_bifrost_core::analyzer::tree_walk::node_range;
use brokk_bifrost_core::retention_budget::Accounted;
pub use brokk_bifrost_semantic::analyzer::semantic::statement_entries::*;
use tree_sitter::Node;

/// The control edges of `procedure` that its language proves no execution
/// takes once workspace declarations are read, in ascending order; see
/// [`crate::analyzer::languages::LanguageSupport::infeasible_control_edges`].
///
/// The answer depends on the workspace, so only a query that records its
/// reads may consume it. The ICFG provider does; statement assessments, which
/// are kept by content, must not. Unavailable syntax excludes none.
pub fn language_infeasible_control_edges(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: &CancellationToken,
) -> Vec<ControlEdgeId> {
    let semantics = procedure.semantics();
    let Some(support) = language_support_for_hook(
        procedure.artifact().key().language().language(),
        "infeasible_control_edges",
    ) else {
        return Vec::new();
    };
    if !support.has_infeasible_control_edge_candidate(semantics) {
        return Vec::new();
    }
    let prepared = match ProcedureSyntax::prepare(workspace, procedure, Some(cancellation)) {
        Ok(prepared) => prepared,
        Err(open) => {
            workspace
                .analyzer()
                .join_reuse_verdict(open.reuse_verdict());
            return Vec::new();
        }
    };
    support.infeasible_control_edges(
        workspace.analyzer(),
        &prepared.file,
        &prepared.syntax,
        semantics,
    )
}

/// Rust's literal guard and bare wildcard pattern edges proven infeasible by
/// exact prepared syntax. Other languages and unavailable syntax exclude none.
///
/// This proof reads the procedure's own artifact and syntax, so a product kept
/// by content may consume it.
pub fn rust_infeasible_control_edges(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: Option<&CancellationToken>,
) -> Vec<ControlEdgeId> {
    if procedure.artifact().key().language().language() != crate::analyzer::Language::Rust {
        return Vec::new();
    }
    let prepared = match ProcedureSyntax::prepare(workspace, procedure, cancellation) {
        Ok(prepared) => prepared,
        Err(open) => {
            workspace
                .analyzer()
                .join_reuse_verdict(open.reuse_verdict());
            return Vec::new();
        }
    };
    rust_infeasible_edges(procedure.semantics(), &prepared.syntax)
}

fn rust_infeasible_edges(
    semantics: &ProcedureSemantics,
    syntax: &PreparedSyntaxTree,
) -> Vec<ControlEdgeId> {
    let root = syntax.tree().root_node();
    let exact_node = |source| {
        let mapping = semantics.source_mapping(source)?;
        if mapping.kind != SourceMappingKind::Exact {
            return None;
        }
        let span = mapping.locator.anchor().span();
        let node = root.named_descendant_for_byte_range(
            span.start_byte() as usize,
            span.end_byte() as usize,
        )?;
        (source_span_for_node(node) == span).then_some(node)
    };
    let mut excluded = HashSet::default();
    for guard in semantics.guard_facts() {
        let Some(node) = exact_node(guard.source) else {
            continue;
        };
        if let GuardPredicate::ConstantBoolean { value } = guard.predicate {
            let mut literal = node;
            while matches!(
                literal.kind(),
                "parenthesized_expression" | "boolean_literal"
            ) {
                let Some(child) = literal.named_child(0).or_else(|| literal.child(0)) else {
                    break;
                };
                literal = child;
            }
            if matches!((literal.kind(), value), ("true", true) | ("false", false))
                && let Some(edge) = guard.infeasible_edge()
                && semantics.control_edge(edge).is_some_and(|row| {
                    row.kind
                        == if value {
                            ControlEdgeKind::ConditionalFalse
                        } else {
                            ControlEdgeKind::ConditionalTrue
                        }
                })
            {
                excluded.insert(edge);
            }
        } else if node.kind() == "let_condition"
            && node
                .child_by_field_name("pattern")
                .is_some_and(|pattern| pattern.kind() == "_")
            && let Some(edge) = guard.false_edge
            && semantics
                .control_edge(edge)
                .is_some_and(|row| row.kind == ControlEdgeKind::ConditionalFalse)
        {
            excluded.insert(edge);
        }
    }
    for point in semantics.points() {
        let Some(node) = exact_node(point.source) else {
            continue;
        };
        if node.kind() != "let_declaration"
            || !node
                .child_by_field_name("pattern")
                .is_some_and(|pattern| pattern.kind() == "_")
            || node.child_by_field_name("alternative").is_none()
        {
            continue;
        }
        for (id, edge) in semantics.successor_edges(point.id) {
            if edge.kind == ControlEdgeKind::ConditionalFalse {
                excluded.insert(id);
            }
        }
    }
    let mut excluded = excluded.into_iter().collect::<Vec<_>>();
    excluded.sort_unstable();
    excluded
}

/// For each statement of one file whose source text occurs at least twice, the
/// number of earlier statements of the file whose text is byte-identical. A
/// statement with unique text has occurrence 0 and no entry.
///
/// The walk is syntax only, so the table does not depend on verdicts, on which
/// procedures were assessed or complete, or on which rows a query keeps. That
/// is what lets a finding anchor use the occurrence as an ordinal: a sibling
/// that is withheld cannot shift it.
///
/// The table counts every node the grammar classifies as a statement, except
/// the body of a `nested_procedure` node, which is a procedure's entry and not
/// one of its statements (as `assess_statements` excludes it). Whether a node
/// is a procedure of a given kind is decided per procedure, so the walk cannot
/// tell which statements lie in a callable: statements outside any callable,
/// such as Python module level, count too. Every statement a per-procedure
/// walk enumerates is counted.
///
/// Text is compared only among statements of equal byte length. Tree nodes are
/// nested or disjoint, so a chain of nested statements has distinct lengths
/// and is never hashed; statements with one span share their text without
/// being compared. Returns `None` when cancelled.
fn statement_occurrence_table(
    syntax: &PreparedSyntaxTree,
    roles: &ProcedureSyntaxRoles,
    cancellation: Option<&CancellationToken>,
) -> Option<StatementOccurrences> {
    let source = syntax.source().as_bytes();
    // (node, is the body of the enclosing `nested_procedure` node)
    let mut stack = vec![(syntax.tree().root_node(), false)];
    let mut statements = Vec::new();
    while let Some((node, is_body)) = stack.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        if !is_body && (roles.statement_kind)(node).is_some() {
            statements.push((node.start_byte(), node.end_byte()));
        }
        let body = if (roles.nested_procedure)(node) {
            node.child_by_field_name("body")
        } else {
            None
        };
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push((child, body.is_some_and(|body| body.id() == child.id())));
        }
    }
    statements.sort_unstable();
    let mut by_length = HashMap::<usize, Vec<usize>>::default();
    for (index, (start, end)) in statements.iter().enumerate() {
        by_length.entry(end - start).or_default().push(index);
    }
    // Occurrence by statement index, for statements whose text repeats.
    let mut repeated = HashMap::<usize, u32>::default();
    for indices in by_length.values().filter(|indices| indices.len() > 1) {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let mut by_text = HashMap::<&[u8], Vec<usize>>::default();
        for &index in indices {
            let (start, end) = statements[index];
            by_text.entry(&source[start..end]).or_default().push(index);
        }
        for same_text in by_text.into_values().filter(|same| same.len() > 1) {
            for (occurrence, index) in (0_u32..).zip(same_text) {
                repeated.insert(index, occurrence);
            }
        }
    }
    Some(StatementOccurrences::new(
        statements
            .iter()
            .enumerate()
            .filter_map(|(index, (start, end))| {
                repeated
                    .get(&index)
                    .map(|occurrence| (*start, *end, *occurrence))
            }),
    ))
}

/// Prepared syntax validated against one procedure's artifact snapshot, with
/// the syntax roles of the procedure's language.
pub(crate) struct ProcedureSyntax {
    pub(crate) file: ProjectFile,
    pub(crate) syntax: std::sync::Arc<PreparedSyntaxTree>,
    pub(crate) roles: ProcedureSyntaxRoles,
}

/// Why [`ProcedureSyntax::prepare`] could not open a procedure's syntax.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProcedureSyntaxOpen {
    pub(crate) reason: &'static str,
    pub(crate) minimum_source_bytes: Option<usize>,
    pub(crate) cancelled: bool,
    reuse: ReuseVerdict,
}

impl ProcedureSyntaxOpen {
    /// An open reason that depends on content alone. A cancellation is a token
    /// observation, which stays ambient until the token latch replaces it.
    fn content(reason: &'static str) -> Self {
        Self {
            reason,
            minimum_source_bytes: None,
            cancelled: reason == derivation_reason::CANCELLED,
            reuse: ReuseVerdict::Content,
        }
    }

    /// The open reason, for a caller whose own answer cannot carry a verdict
    /// yet. The verdict joins the analyzer's current captures, where the
    /// ambient mark that accompanied it went.
    pub(crate) fn reason_joined(self, analyzer: &dyn crate::analyzer::IAnalyzer) -> &'static str {
        analyzer.join_reuse_verdict(self.reuse);
        self.reason
    }
}

impl CarriesReuseVerdict for ProcedureSyntaxOpen {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse
    }
}

impl ProcedureSyntax {
    /// Load and validate the prepared tree for `procedure`. The error carries
    /// a stable open reason for the caller's row or diagnostic, and its reuse
    /// verdict.
    pub(crate) fn prepare(
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Self, ProcedureSyntaxOpen> {
        Self::prepare_with_max_source_bytes(
            workspace,
            procedure,
            MAX_STATEMENT_SOURCE_BYTES,
            cancellation,
        )
    }

    pub(crate) fn prepare_with_max_source_bytes(
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        max_source_bytes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Self, ProcedureSyntaxOpen> {
        let language = procedure.artifact().key().language().language();
        let roles = language_support_for_hook(language, "procedure_syntax_roles")
            .and_then(|support| support.procedure_syntax_roles())
            .ok_or(ProcedureSyntaxOpen::content(
                derivation_reason::UNSUPPORTED_LANGUAGE,
            ))?;
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(ProcedureSyntaxOpen::content(derivation_reason::CANCELLED));
        }
        let file = ProjectFile::new(
            workspace.analyzer().project().root().to_path_buf(),
            procedure.artifact().key().path().as_path(),
        );
        let syntax = workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == language)
            .map(|provider| {
                provider.structural_syntax_limited(&file, max_source_bytes, cancellation)
            });
        let syntax = match syntax {
            Some(StructuralSyntaxLimitedOutcome::Available(syntax)) => syntax,
            Some(
                outcome @ (StructuralSyntaxLimitedOutcome::Exceeded { .. }
                | StructuralSyntaxLimitedOutcome::Stopped(_)),
            ) => {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "policy.units unbounded origin={}:{} cause={:?}:{}",
                        file!(),
                        line!(),
                        outcome.stop_cause().unwrap_or(brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Budget),
                        outcome.stop_reason().unwrap_or("source")
                    )
                });
                let minimum_source_bytes = match &outcome {
                    StructuralSyntaxLimitedOutcome::Exceeded {
                        minimum_source_bytes,
                    } => Some(*minimum_source_bytes),
                    _ => None,
                };
                let cancelled = matches!(&outcome, StructuralSyntaxLimitedOutcome::Stopped(stop) if stop.cause() == brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Cancelled);
                return Err(ProcedureSyntaxOpen {
                    minimum_source_bytes,
                    cancelled,
                    reason: outcome
                        .stop_reason()
                        .unwrap_or(derivation_reason::SOURCE_BUDGET_EXHAUSTED),
                    reuse: crate::analyzer::i_analyzer::execution_dependent(workspace.analyzer()),
                });
            }
            Some(StructuralSyntaxLimitedOutcome::Cancelled) => {
                return Err(ProcedureSyntaxOpen::content(derivation_reason::CANCELLED));
            }
            Some(StructuralSyntaxLimitedOutcome::Unavailable) | None => {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "policy.units unbounded origin={}:{} cause=provider:prepared_syntax",
                        file!(),
                        line!()
                    )
                });
                return Err(ProcedureSyntaxOpen {
                    reason: derivation_reason::PREPARED_SYNTAX_UNAVAILABLE,
                    minimum_source_bytes: None,
                    cancelled: false,
                    reuse: crate::analyzer::i_analyzer::execution_dependent(workspace.analyzer()),
                });
            }
        };
        let syntax = validate_prepared_syntax_source_for_procedure(
            workspace,
            procedure,
            &file,
            syntax.into_inner(),
        )
        .map_err(|_| ProcedureSyntaxOpen::content(derivation_reason::SOURCE_IDENTITY_MISMATCH))?;
        Ok(Self {
            file,
            syntax,
            roles,
        })
    }

    /// The unique syntax node that owns `procedure`: its exact source span
    /// and a node role that matches the procedure kind. Wrappers can share a
    /// callable's span, so the role match must select exactly one node.
    pub(crate) fn procedure_node(
        &self,
        procedure: &ProcedureHandle,
    ) -> Result<Node<'_>, &'static str> {
        let semantics = procedure.semantics();
        let mut callable_mapping = None;
        for candidate in semantics.source_mappings().iter().filter(|mapping| {
            mapping.kind == SourceMappingKind::Exact
                && mapping.locator.role() == SemanticRole::SourceMapping
        }) {
            assert!(
                callable_mapping.replace(candidate).is_none(),
                "a procedure publishes at most one exact callable source mapping"
            );
        }
        let mapping = callable_mapping.unwrap_or_else(|| {
            semantics
                .source_mapping(semantics.source())
                .expect("validated procedure source exists")
        });
        if mapping.kind != SourceMappingKind::Exact {
            return Err(derivation_reason::PROCEDURE_MAPPING_INEXACT);
        }
        let span = mapping.locator.anchor().span();
        let mut node = self
            .syntax
            .tree()
            .root_node()
            .named_descendant_for_byte_range(span.start_byte() as usize, span.end_byte() as usize)
            .ok_or(derivation_reason::PROCEDURE_SYNTAX_MISSING)?;
        let mut matching_roles = 0;
        let mut selected = None;
        loop {
            if source_span_for_node(node) != span {
                break;
            }
            if (self.roles.procedure_matches)(semantics.kind(), node) {
                matching_roles += 1;
                selected = Some(node);
            }
            let Some(parent) = node.parent() else {
                break;
            };
            node = parent;
        }
        let node = selected
            .filter(|_| matching_roles == 1)
            .ok_or(derivation_reason::PROCEDURE_SYNTAX_AMBIGUOUS)?;
        if node.has_error() {
            return Err(derivation_reason::PROCEDURE_SYNTAX_RECOVERY);
        }
        Ok(node)
    }
}

/// Assess every executable statement owned by one exact semantic procedure.
/// A missing site or incomplete control proof is an open row.
pub fn statement_assessments(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: Option<&CancellationToken>,
) -> StatementAssessments {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        let (assessments, reuse) = build_statement_assessments(workspace, procedure, cancellation);
        workspace.analyzer().join_reuse_verdict(reuse);
        return assessments;
    }
    (*workspace
        .analyzer()
        .statement_assessments_for(workspace, procedure, cancellation))
    .clone()
}

/// Build the assessments with the reuse verdict of every refusal that shaped
/// them.
pub(crate) fn build_statement_assessments(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: Option<&CancellationToken>,
) -> (StatementAssessments, ReuseVerdict) {
    let mut drop_budget = crate::analyzer::semantic::SemanticBudget::default();
    assess_with_drop_budget(workspace, procedure, cancellation, &mut drop_budget)
}

fn assess_with_drop_budget(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: Option<&CancellationToken>,
    drop_budget: &mut crate::analyzer::semantic::SemanticBudget,
) -> (StatementAssessments, ReuseVerdict) {
    let mut reuse = ReuseVerdict::Content;
    let assessments =
        assess_statements(workspace, procedure, cancellation, &mut reuse, drop_budget);
    (assessments, reuse)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn statement_assessments_with_drop_budget_for_test(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    drop_budget: &mut crate::analyzer::semantic::SemanticBudget,
) -> (StatementAssessments, ReuseVerdict) {
    assess_with_drop_budget(workspace, procedure, None, drop_budget)
}

fn assess_statements(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: Option<&CancellationToken>,
    reuse: &mut ReuseVerdict,
    drop_budget: &mut crate::analyzer::semantic::SemanticBudget,
) -> StatementAssessments {
    let prepared = match ProcedureSyntax::prepare(workspace, procedure, cancellation) {
        Ok(prepared) => prepared,
        Err(open) => {
            reuse.join_in(open.reuse_verdict());
            return unavailable(open.reason);
        }
    };
    let ProcedureSyntax {
        file,
        syntax,
        roles: grammar,
    } = &prepared;
    let Ok(index) = StatementEntryIndex::new(procedure, file, syntax) else {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=snapshot",
                file!(),
                line!()
            )
        });
        reuse.join_in(crate::analyzer::i_analyzer::execution_dependent(
            workspace.analyzer(),
        ));
        return unavailable(derivation_reason::SOURCE_IDENTITY_MISMATCH);
    };
    let semantics = procedure.semantics();
    let procedure_node = match prepared.procedure_node(procedure) {
        Ok(node) => node,
        Err(reason) => return unavailable(reason),
    };
    // The procedure's own body block is its entry, not a statement of it.
    let procedure_body = procedure_node
        .child_by_field_name("body")
        .unwrap_or(procedure_node);

    let line_starts = compute_line_starts(syntax.source());
    let Some(occurrences) = syntax.statement_occurrences(|| {
        let table = statement_occurrence_table(syntax, grammar, cancellation)?;
        Some(Accounted::charged_required(
            workspace.retention_budget(),
            table,
        ))
    }) else {
        return unavailable(derivation_reason::CANCELLED);
    };
    let mut stack = vec![procedure_node];
    let mut candidates = Vec::new();
    let mut candidate_nodes = Vec::new();
    let mut span_counts = HashMap::<SourceSpan, usize>::default();
    while let Some(node) = stack.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return unavailable(derivation_reason::CANCELLED);
        }
        if node.id() != procedure_node.id() && (grammar.nested_procedure)(node) {
            continue;
        }
        if node.id() != procedure_body.id()
            && let Some(kind) = (grammar.statement_kind)(node)
        {
            let span = source_span_for_node(node);
            let same_span = span_counts.entry(span).or_default();
            let same_span_before = *same_span;
            *same_span += 1;
            let (start_line, start_column) =
                line_column_for_offset(syntax.source(), &line_starts, node.start_byte());
            let (end_line, end_column) =
                line_column_for_offset(syntax.source(), &line_starts, node.end_byte());
            candidates.push((
                span,
                node.has_error(),
                StatementAssessment {
                    range: node_range(node),
                    coordinates: StatementCoordinates {
                        start_line,
                        start_column,
                        end_line,
                        end_column,
                    },
                    kind,
                    verdict: StatementVerdict::Open(derivation_reason::SYNTAX_RECOVERY),
                    region_first: None,
                    // Statements with one span are nested nodes, enumerated
                    // parent first here and in the table: the k-th takes the
                    // k-th entry of that span, so each keeps its own
                    // occurrence. A statement with unique text has none.
                    source_occurrence: occurrences.occurrence(
                        node.start_byte(),
                        node.end_byte(),
                        same_span_before,
                    ),
                },
            ));
            candidate_nodes.push(node);
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    let uncancelled = CancellationToken::new();
    let mut budget = CfgAlgorithmBudget::default();
    let mut request = CfgAlgorithmRequest::new(&mut budget, cancellation.unwrap_or(&uncancelled));
    let rust = procedure.artifact().key().language().language() == crate::analyzer::Language::Rust;
    let feasible = FeasibleSuccessors::new(
        semantics,
        if rust {
            rust_infeasible_edges(semantics, syntax)
        } else {
            Vec::new()
        },
    );
    let (potential, suffix, uncertain, source_order, pending_cleanup_gaps) =
        match control_projection(
            workspace,
            procedure,
            (syntax, &index),
            procedure_node,
            &feasible,
            cancellation.unwrap_or(&uncancelled),
            &mut request,
            reuse,
        ) {
            Ok(projection) => projection,
            Err(reason) => return unavailable(reason),
        };
    let mut drop_request = crate::analyzer::semantic::SemanticRequest::new(
        drop_budget,
        cancellation.unwrap_or(&uncancelled),
    );
    let mut inert_drop_memo = None;
    let active_cancellation = workspace.analyzer().active_query_cancellation();
    let proof_cancelled = || {
        let token = cancellation.unwrap_or(&uncancelled);
        token.is_cancelled()
            || token.soft_deadline_passed()
            || active_cancellation
                .as_ref()
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
    };
    let certain = match try_forward_reachability_with_filtered_successors(
        &feasible,
        semantics.entry_point(),
        &mut |point: ProgramPointId| {
            if uncertain[point.index()] {
                return Ok(false);
            }
            for &gap_index in &pending_cleanup_gaps[point.index()] {
                for logical in semantics.logical_gaps_of(&semantics.gaps()[gap_index]) {
                    if proof_cancelled() {
                        reuse.join_in(crate::analyzer::i_analyzer::execution_dependent(
                            workspace.analyzer(),
                        ));
                        return Err(reason::CANCELLED);
                    }
                    let verdict = crate::analyzer::semantic::workspace_oracle::value_flow::logical_gap_is_discharged(
                        &workspace.semantic_oracle_provider(), logical, procedure, &mut drop_request, &mut inert_drop_memo,
                    );
                    if proof_cancelled() {
                        reuse.join_in(crate::analyzer::i_analyzer::execution_dependent(
                            workspace.analyzer(),
                        ));
                        return Err(reason::CANCELLED);
                    }
                    let verdict = verdict.map_err(|_| "cleanup proof unavailable")?;
                    if drop_request.stop_observed()
                        || matches!(verdict,
                            crate::analyzer::semantic::workspace_oracle::value_flow::GapDischargeVerdict::RefusedByRequestBudget(_)
                            | crate::analyzer::semantic::workspace_oracle::value_flow::GapDischargeVerdict::RefusedByRequestLimit)
                    {
                        reuse.join_in(crate::analyzer::i_analyzer::execution_dependent(
                            workspace.analyzer(),
                        ));
                        return Err("cleanup proof stopped");
                    }
                    if verdict != crate::analyzer::semantic::workspace_oracle::value_flow::GapDischargeVerdict::Discharged {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        },
        |edge| {
            control_edge_proves_route(semantics, semantics.control_edges()[edge.index()].evidence)
        },
        |_| (&[], &[]),
        &mut request,
    ) {
        Ok(reachable) => reachable,
        Err(TryReachabilityError::Algorithm(error)) => {
            return unavailable(execution_open_reason(workspace.analyzer(), error, reuse));
        }
        Err(TryReachabilityError::Callback(reason)) => return unavailable(reason),
    };
    let may_reach = match forward_reachability_with_successors(
        &feasible,
        semantics.entry_point(),
        |_| true,
        |point| {
            (
                &potential[point.index()],
                &source_order[suffix[point.index()]..],
            )
        },
        &mut request,
    ) {
        Ok(reachable) => reachable,
        Err(error) => {
            return unavailable(execution_open_reason(workspace.analyzer(), error, reuse));
        }
    };
    // Rust's prepared source has no expansion nodes. Every mapped statement is
    // visible, including a macro invocation; an isolated statement has no
    // producer entry and remains Open. Non-statement IR points are bridged.
    let mut entry_owners = HashMap::<ProgramPointId, Vec<usize>>::default();
    if rust {
        for (ordinal, (span, malformed, _)) in candidates.iter().enumerate() {
            if !malformed
                && span_counts[span] == 1
                && let Ok(entries) = index.at_span(*span)
            {
                for entry in entries {
                    entry_owners.entry(*entry).or_default().push(ordinal);
                }
            }
        }
    }
    let mut rows = Vec::with_capacity(candidates.len());
    for (span, malformed, mut row) in candidates.iter().cloned() {
        if let Err(error) = request.visit_node::<ProgramPointId>() {
            return unavailable(execution_open_reason(workspace.analyzer(), error, reuse));
        }
        if !malformed {
            row.verdict = if span_counts[&span] != 1 {
                StatementVerdict::Open(derivation_reason::AMBIGUOUS_STATEMENT_SPAN)
            } else {
                match index.at_span(span) {
                    Err(StatementEntryOpen::MissingProducerSite) => {
                        StatementVerdict::Open(derivation_reason::MISSING_STATEMENT_ENTRY)
                    }
                    Err(StatementEntryOpen::SourceSnapshotMismatch) => {
                        StatementVerdict::Open(derivation_reason::SOURCE_IDENTITY_MISMATCH)
                    }
                    Ok(entries) => {
                        if entries
                            .iter()
                            .any(|point| certain.contains(semantics, *point))
                        {
                            StatementVerdict::Reachable
                        } else if entries
                            .iter()
                            .any(|point| may_reach.contains(semantics, *point))
                        {
                            StatementVerdict::Open(reason::CONTROL_EVIDENCE_INCOMPLETE)
                        } else {
                            StatementVerdict::Unreachable
                        }
                    }
                }
            };
        }
        rows.push(row);
    }
    if rust {
        // Region first is a projection of the existing reachability verdicts.
        // The CFG supplies only predecessor identity, bridged over points with
        // no visible statement owner; it never supplies a second control proof.
        // Structural succession supplies the predecessor the CFG lacks after an
        // abrupt exit: an unreachable `return` has no normal successor, yet the
        // statement after it continues the same unreachable region.
        let structural = structural_predecessors(&candidate_nodes);
        // Only a statement whose span names it alone owns its entries, as in
        // the reachability pass; any other has no predecessor set.
        let spans = candidates
            .iter()
            .map(|(span, malformed, _)| (!malformed && span_counts[span] == 1).then_some(*span))
            .collect::<Vec<_>>();
        let mut predecessors = RegionPredecessors {
            graph: &feasible,
            index: &index,
            spans: &spans,
            owners: &entry_owners,
            structural: &structural,
            memo: vec![None; candidates.len()],
        };
        let mut first = Vec::with_capacity(candidates.len());
        for ordinal in 0..candidates.len() {
            match region_first_for_statement(&mut predecessors, ordinal, &rows, &mut request) {
                Ok(verdict) => first.push(verdict),
                Err(error) => {
                    return unavailable(execution_open_reason(workspace.analyzer(), error, reuse));
                }
            }
        }
        for (row, verdict) in rows.iter_mut().zip(first) {
            row.region_first = verdict;
        }
    }
    rows.sort_unstable_by_key(|row| (row.range.start_byte, row.range.end_byte));
    StatementAssessments {
        rows,
        complete: true,
        reason: None,
        execution_cause: None,
    }
}

/// For each statement candidate, the nearest earlier candidate among its
/// syntax siblings: the statement it follows in its block. Siblings that are
/// not statements, such as attributes, comments and items, are passed over.
/// This is structural succession only; it never becomes a control edge.
fn structural_predecessors(candidates: &[Node<'_>]) -> Vec<Option<usize>> {
    let ordinals = candidates
        .iter()
        .enumerate()
        .map(|(ordinal, node)| (node.id(), ordinal))
        .collect::<HashMap<_, _>>();
    candidates
        .iter()
        .map(|node| {
            let mut sibling = node.prev_named_sibling();
            while let Some(previous) = sibling {
                if let Some(ordinal) = ordinals.get(&previous.id()) {
                    return Some(*ordinal);
                }
                sibling = previous.prev_named_sibling();
            }
            None
        })
        .collect()
}

type RegionFirstError =
    crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError<ProgramPointId>;

/// The statement predecessors of each candidate, computed on demand: its
/// visible CFG predecessors, bridged over points with no visible statement
/// owner, and its structural predecessor. `None` is an unavailable
/// predecessor set: the statement has no producer entry, or its span does not
/// identify it uniquely.
struct RegionPredecessors<'a, G> {
    graph: &'a G,
    index: &'a StatementEntryIndex,
    spans: &'a [Option<SourceSpan>],
    owners: &'a HashMap<ProgramPointId, Vec<usize>>,
    structural: &'a [Option<usize>],
    memo: Vec<Option<Option<Vec<usize>>>>,
}

impl<G: DenseBidirectionalGraph<Node = ProgramPointId, Edge = ControlEdgeId>>
    RegionPredecessors<'_, G>
{
    fn of(
        &mut self,
        ordinal: usize,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<Option<Vec<usize>>, RegionFirstError> {
        if let Some(predecessors) = &self.memo[ordinal] {
            return Ok(predecessors.clone());
        }
        let Some(Ok(entries)) = self.spans[ordinal].map(|span| self.index.at_span(span)) else {
            self.memo[ordinal] = Some(None);
            return Ok(None);
        };
        let mut predecessors = self.structural[ordinal].into_iter().collect::<Vec<_>>();
        let mut pending = entries.to_vec();
        let mut seen = HashSet::default();
        while let Some(point) = pending.pop() {
            if !seen.insert(point) {
                continue;
            }
            request.visit_node::<ProgramPointId>()?;
            for (_, source) in self.graph.predecessors(point) {
                request.visit_node::<ProgramPointId>()?;
                if let Some(owners) = self.owners.get(&source) {
                    let others = owners.iter().copied().filter(|owner| *owner != ordinal);
                    let before = predecessors.len();
                    predecessors.extend(others);
                    if predecessors.len() != before {
                        continue;
                    }
                }
                pending.push(source);
            }
        }
        predecessors.sort_unstable();
        predecessors.dedup();
        self.memo[ordinal] = Some(Some(predecessors.clone()));
        Ok(Some(predecessors))
    }
}

/// Classify an unreachable statement from its existing verdict and those of
/// its predecessors: the visible CFG predecessors and the structural one, the
/// statement it follows in its block. Executable CFG edges stop at an abrupt
/// exit, while structural succession continues through unreachable code, so
/// an unreachable `return` and the statements after it form one region.
///
/// First names the earliest proven-unreachable statement of a region. An
/// unreachable predecessor makes this not first. Otherwise the walk continues
/// backward through Open predecessors: an unreachable statement behind them
/// may begin the same region, so the answer is Open, as it is for an
/// unavailable predecessor set. A statement behind which every path stops at
/// a reachable statement or at the procedure start is first, even when an
/// Open statement precedes it: that statement can never be reported as first.
/// A candidate whose own reachability is Open cannot claim to be first.
fn region_first_for_statement<
    G: DenseBidirectionalGraph<Node = ProgramPointId, Edge = ControlEdgeId>,
>(
    predecessors: &mut RegionPredecessors<'_, G>,
    ordinal: usize,
    rows: &[StatementAssessment],
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Option<RegionFirstVerdict>, RegionFirstError> {
    match rows[ordinal].verdict {
        StatementVerdict::Reachable => return Ok(None),
        StatementVerdict::Open(_) => return Ok(Some(RegionFirstVerdict::Open)),
        StatementVerdict::Unreachable => {}
    }
    let Some(immediate) = predecessors.of(ordinal, request)? else {
        return Ok(Some(RegionFirstVerdict::Open));
    };
    if immediate
        .iter()
        .any(|predecessor| rows[*predecessor].verdict == StatementVerdict::Unreachable)
    {
        return Ok(Some(RegionFirstVerdict::NotFirst));
    }
    let mut pending = immediate;
    pending.retain(|predecessor| matches!(rows[*predecessor].verdict, StatementVerdict::Open(_)));
    let mut seen = HashSet::default();
    while let Some(statement) = pending.pop() {
        if !seen.insert(statement) {
            continue;
        }
        request.visit_node::<ProgramPointId>()?;
        let Some(earlier) = predecessors.of(statement, request)? else {
            return Ok(Some(RegionFirstVerdict::Open));
        };
        for predecessor in earlier.into_iter().filter(|earlier| *earlier != ordinal) {
            match rows[predecessor].verdict {
                StatementVerdict::Unreachable => return Ok(Some(RegionFirstVerdict::Open)),
                StatementVerdict::Open(_) => pending.push(predecessor),
                StatementVerdict::Reachable => {}
            }
        }
    }
    Ok(Some(RegionFirstVerdict::First))
}

/// Potential control destinations and points whose normal continuation is
/// uncertain. The language default is the whole procedure: it cannot create
/// a new Unreachable answer for a language without a structured hook.
type ControlProjection = (
    Vec<Vec<ProgramPointId>>,
    Vec<usize>,
    Vec<bool>,
    Vec<ProgramPointId>,
    Vec<Vec<usize>>,
);

// The verdict sink is the eighth input; bundling unrelated inputs to dodge the
// lint would only add indirection.
#[allow(clippy::too_many_arguments)]
fn control_projection(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    source: (&PreparedSyntaxTree, &StatementEntryIndex),
    procedure_node: Node<'_>,
    feasible: &FeasibleSuccessors<'_, ProcedureSemantics>,
    cancellation: &CancellationToken,
    request: &mut CfgAlgorithmRequest<'_>,
    reuse: &mut ReuseVerdict,
) -> Result<ControlProjection, &'static str> {
    let (syntax, index) = source;
    let semantics = procedure.semantics();
    let rust = procedure.artifact().key().language().language() == crate::analyzer::Language::Rust;
    let mut source_order = semantics
        .points()
        .iter()
        .map(|point| {
            // Points without an exact source position may follow any gap.
            // Keep them in every source-order suffix to over-approximate
            // normal continuation rather than silently dropping a route.
            let start = semantics
                .source_mapping(point.source)
                .filter(|source| source.kind == SourceMappingKind::Exact)
                .map(|source| source.locator.anchor().span().start_byte() as usize)
                .unwrap_or(usize::MAX);
            (start, point.id)
        })
        .collect::<Vec<_>>();
    source_order.sort_unstable_by_key(|(start, point)| (*start, *point));
    let ordered_points = source_order
        .iter()
        .map(|(_, point)| *point)
        .collect::<Vec<_>>();
    let mut potential = vec![Vec::new(); ordered_points.len()];
    let mut suffix = vec![ordered_points.len(); ordered_points.len()];
    let mut uncertain = vec![false; ordered_points.len()];
    let mut pending_cleanup_gaps = vec![Vec::new(); ordered_points.len()];
    let macro_points = semantics
        .gaps()
        .iter()
        .filter(|gap| gap.capability == SemanticCapability::NonLocalControl)
        .map(|gap| gap.point)
        .collect::<HashSet<_>>();
    let exits = [
        semantics.normal_exit_point(),
        semantics.exceptional_exit_point(),
    ];
    for (gap_index, gap) in semantics.gaps().iter().enumerate() {
        request
            .visit_node::<ProgramPointId>()
            .map_err(|error| execution_open_reason(workspace.analyzer(), error, reuse))?;
        if gap.control_flow_discharge() == SemanticGapDischarge::RetainedControlTopology
            || (!rust
                && gap.control_flow_discharge()
                    == SemanticGapDischarge::NonRejoiningExceptionalExit)
            || !matches!(
                gap.capability,
                SemanticCapability::NormalControlFlow
                    | SemanticCapability::ExceptionalControlFlow
                    | SemanticCapability::CleanupControlFlow
                    | SemanticCapability::NonLocalControl
                    | SemanticCapability::GuardFacts
                    | SemanticCapability::SwitchFacts
            )
        {
            continue;
        }
        let origin = if gap.subject == SemanticGapSubject::Procedure {
            semantics.entry_point()
        } else {
            gap.point
        };
        let (targets, from, certain_continuation) = if !rust {
            (Vec::new(), 0, false)
        } else if macro_points.contains(&gap.point) {
            let (targets, from) = rust_structured_successors(
                semantics,
                feasible,
                syntax,
                index,
                procedure_node,
                gap.point,
                &source_order,
            )
            .unwrap_or_default();
            (targets, from, false)
        } else if gap.capability == SemanticCapability::CleanupControlFlow {
            let mut targets = feasible
                .successors(gap.point)
                .map(|(_, target)| target)
                .collect::<Vec<_>>();
            targets.extend(exits);
            pending_cleanup_gaps[origin.index()].push(gap_index);
            (targets, ordered_points.len(), true)
        } else if gap.capability == SemanticCapability::ExceptionalControlFlow
            && gap.subject.is_point_or_value(semantics.cleanup_chains())
            && matches!(
                gap.control_flow_discharge(),
                SemanticGapDischarge::NonRejoiningExceptionalExit
                    | SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops
                    | SemanticGapDischarge::ExitOnlyProcedureCompletion
            )
        {
            // These typed obligations cannot rejoin Rust's ordinary body.
            // The IR has no primitive-operation event that could establish
            // certain normal completion, so the retained continuation stays
            // uncertain while MayReach adds only exit routes.
            (exits.to_vec(), ordered_points.len(), false)
        } else if matches!(
            gap.control_flow_discharge(),
            SemanticGapDischarge::InertDropGlue
                | SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops
        ) {
            // A drop obligation outside CleanupControlFlow has no reviewed
            // structured route. Keep the language default until family B
            // assigns it a typed cleanup capability.
            (Vec::new(), 0, false)
        } else if gap.capability == SemanticCapability::NormalControlFlow
            && matches!(gap.subject, SemanticGapSubject::CallSite(_))
        {
            (exits.to_vec(), ordered_points.len(), false)
        } else {
            let (targets, from) = rust_structured_successors(
                semantics,
                feasible,
                syntax,
                index,
                procedure_node,
                gap.point,
                &source_order,
            )
            .unwrap_or_default();
            (targets, from, false)
        };
        potential[origin.index()].extend(targets);
        suffix[origin.index()] = suffix[origin.index()].min(from);
        uncertain[origin.index()] |= !certain_continuation;
    }
    let complete_evidence = |id| {
        let evidence = semantics
            .evidence_row(id)
            .expect("validated control evidence");
        evidence.proof == ProofStatus::Proven
            && evidence.completeness == EvidenceCompleteness::Complete
    };
    for point in semantics.points() {
        request
            .visit_node::<ProgramPointId>()
            .map_err(|error| execution_open_reason(workspace.analyzer(), error, reuse))?;
        if !complete_evidence(point.evidence)
            || (point.id != exits[0]
                && point.id != exits[1]
                && semantics.successor_edges(point.id).len() == 0)
        {
            uncertain[point.id.index()] = true;
            if rust {
                if let Some((targets, from)) = rust_structured_successors(
                    semantics,
                    feasible,
                    syntax,
                    index,
                    procedure_node,
                    point.id,
                    &source_order,
                ) {
                    potential[point.id.index()].extend(targets);
                    suffix[point.id.index()] = suffix[point.id.index()].min(from);
                } else {
                    suffix[point.id.index()] = 0;
                }
            } else {
                suffix[point.id.index()] = 0;
            }
        }
    }
    for edge in semantics.control_edges() {
        request
            .visit_edge::<ProgramPointId>()
            .map_err(|error| execution_open_reason(workspace.analyzer(), error, reuse))?;
        if !complete_evidence(edge.evidence) {
            uncertain[edge.source_point.index()] = true;
            if rust {
                if let Some((targets, from)) = rust_structured_successors(
                    semantics,
                    feasible,
                    syntax,
                    index,
                    procedure_node,
                    edge.source_point,
                    &source_order,
                ) {
                    potential[edge.source_point.index()].extend(targets);
                    suffix[edge.source_point.index()] = suffix[edge.source_point.index()].min(from);
                } else {
                    suffix[edge.source_point.index()] = 0;
                }
            } else {
                suffix[edge.source_point.index()] = 0;
            }
        }
    }
    if cancellation.is_cancelled() {
        return Err(reason::CANCELLED);
    }
    for targets in &mut potential {
        targets.sort_unstable();
        targets.dedup();
    }
    Ok((
        potential,
        suffix,
        uncertain,
        ordered_points,
        pending_cleanup_gaps,
    ))
}

/// Rust has no goto. An unknown expansion can continue normally, return or
/// unwind, or break/continue any enclosing loop (including labeled loops).
/// The exit over-approximation includes every later point after each enclosing
/// loop or labeled block; this is intentionally wider than its exact next site.
fn rust_structured_successors(
    semantics: &ProcedureSemantics,
    feasible: &FeasibleSuccessors<'_, ProcedureSemantics>,
    syntax: &PreparedSyntaxTree,
    index: &StatementEntryIndex,
    procedure_node: Node<'_>,
    origin: ProgramPointId,
    source_order: &[(usize, ProgramPointId)],
) -> Option<(Vec<ProgramPointId>, usize)> {
    let point = semantics.points().get(origin.index())?;
    let mapping = semantics.source_mapping(point.source)?;
    let span = mapping.locator.anchor().span();
    if mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let mut node = syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(span.start_byte() as usize, span.end_byte() as usize)?;
    // A potential continuation may use retained feasible edges, but must not
    // reintroduce a literal or wildcard failure edge pruned for both walks.
    let mut targets = feasible
        .successors(origin)
        .map(|(_, target)| target)
        .collect::<Vec<_>>();
    targets.extend([
        semantics.normal_exit_point(),
        semantics.exceptional_exit_point(),
    ]);
    // A retained boundary can omit its ordinary edge entirely (for example
    // an unsupported `try {}` expression). Find the next statement in the
    // enclosing block, rather than jumping over intervening return/break.
    let mut normal_successor_found = false;
    let mut normal_successor_blocked = false;
    let mut suffix = source_order.len();
    loop {
        if node.has_error() {
            return None;
        }
        if matches!(
            node.kind(),
            "function_item" | "closure_expression" | "async_block" | "gen_block"
        ) {
            // A nested body has its own control domain. Its return must not
            // suppress a continuation in the enclosing procedure.
            if node.id() != procedure_node.id() {
                return None;
            }
            break;
        }
        let loop_node = matches!(
            node.kind(),
            "loop_expression" | "while_expression" | "for_expression"
        );
        // tree-sitter-rust puts a block label directly among the block's
        // named children; there is no `labeled_expression` wrapper.
        let labeled_block = node.kind() == "block" && {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .any(|child| child.kind() == "label")
        };
        if loop_node || labeled_block {
            let loop_span = source_span_for_node(node);
            if loop_node {
                let mut found_header = false;
                for site in semantics.loop_sites() {
                    let Some(site_mapping) = semantics.source_mapping(site.source) else {
                        continue;
                    };
                    if site_mapping.locator.anchor().span() == loop_span {
                        targets.push(site.header);
                        found_header = true;
                    }
                }
                if !found_header {
                    return None;
                }
            }
            // A macro can break out of this loop or labeled block. Include
            // points after it even if the next statement lacks an entry.
            suffix = suffix.min(
                source_order.partition_point(|(start, _)| *start < loop_span.end_byte() as usize),
            );
        }
        let Some(parent) = node.parent() else {
            break;
        };
        let transfers_control = |kind| {
            matches!(
                kind,
                "return_expression" | "break_expression" | "continue_expression"
            )
        };
        if transfers_control(node.kind())
            || (node.kind() == "expression_statement"
                && node
                    .named_child(0)
                    .is_some_and(|child| transfers_control(child.kind())))
        {
            normal_successor_blocked = true;
        }
        if parent.kind() == "block" && !normal_successor_found && !normal_successor_blocked {
            // Tree-sitter extras and Rust attributes have no control entry.
            // A trailing comment on an unreachable statement must not turn
            // its bounded continuation into a procedure-wide fallback.
            let mut next = node.next_named_sibling();
            while next
                .is_some_and(|sibling| sibling.is_extra() || sibling.kind() == "attribute_item")
            {
                next = next.and_then(|sibling| sibling.next_named_sibling());
            }
            if let Some(next) = next {
                let Ok(entries) = index.at_span(source_span_for_node(next)) else {
                    return None;
                };
                targets.extend_from_slice(entries);
                normal_successor_found = true;
            }
        }
        node = parent;
    }
    Some((targets, suffix))
}

/// Classify the typed refusal before its public row erases it to a label.
fn execution_open_reason(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    error: crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError<ProgramPointId>,
    reuse: &mut ReuseVerdict,
) -> &'static str {
    let cause = crate::analyzer::semantic::derivation_cause::from_cfg_error(&error);
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "policy.units unbounded origin={}:{} cause=cfg:{cause:?} detail={error:?}",
            file!(),
            line!()
        )
    });
    reuse.join_in(crate::analyzer::i_analyzer::execution_dependent(analyzer));
    algorithm_open_reason(error)
}

#[derive(Debug)]
pub struct AccountedStatementAssessments(
    pub StatementAssessments,
    pub(crate) Option<std::sync::Arc<crate::analyzer::ReadLedger>>,
);
impl AccountedStatementAssessments {
    pub(crate) fn new(value: StatementAssessments) -> Self {
        Self(value, None)
    }
}
impl std::ops::Deref for AccountedStatementAssessments {
    type Target = StatementAssessments;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for AccountedStatementAssessments {
    fn retained_bytes(&self) -> usize {
        let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::allocated();
        heap.add(std::mem::size_of_val(self));
        heap.vec(&self.0.rows);
        if let Some(reads) = &self.1 {
            heap.arc(reads, |reads, heap| reads.retained_heap(heap));
        }
        if let Some(reason) = &self.0.reason {
            heap.add_allocation(reason.capacity());
        }
        heap.total()
    }
}

/// Withhold all rows while preserving the read producer's classification.
pub(crate) fn incomplete_read(
    reason: &crate::analyzer::i_analyzer::QueryReadIncomplete,
) -> StatementAssessments {
    StatementAssessments {
        rows: Vec::new(),
        complete: false,
        reason: Some(format!("{:?}", reason.base_cause())),
        execution_cause: reason.execution_cause(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::analyzer::i_analyzer::QueryReadIncomplete;
    use crate::analyzer::read_ledger::DerivationExecutionCause;

    #[test]
    fn incomplete_reads_preserve_content_and_operational_causes() {
        let mut cases = vec![
            (
                QueryReadIncomplete::SemanticEvidenceGap("inventory incomplete".into()),
                None,
            ),
            (
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                        "depth_limit",
                    ),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                },
                None,
            ),
            (
                QueryReadIncomplete::Cancelled,
                Some(DerivationExecutionCause::Cancelled),
            ),
            (
                QueryReadIncomplete::SemanticEvidenceUnavailable("provider failed".into()),
                Some(DerivationExecutionCause::Provider),
            ),
        ];
        for cause in [
            DerivationExecutionCause::Provider,
            DerivationExecutionCause::Cancelled,
            DerivationExecutionCause::Budget,
            DerivationExecutionCause::Snapshot,
        ] {
            cases.push((
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable, cause),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                },
                Some(cause),
            ));
        }
        for (reason, expected) in cases {
            let cold = incomplete_read(&reason);
            let repeated = incomplete_read(&reason);
            assert!(!cold.complete);
            assert!(cold.rows.is_empty());
            assert_eq!(cold.execution_cause, expected);
            assert_eq!(repeated.execution_cause, cold.execution_cause);
            assert_eq!(repeated.reason, cold.reason);
            assert_eq!(
                cold.reason.as_deref(),
                Some(format!("{:?}", reason.base_cause()).as_str())
            );
        }
    }
}
