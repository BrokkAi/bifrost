//! Contract-case projection of the guarded-paths local walk.

use super::exit_run::{ExitRun, exit_seed, with_exit_summary};
use super::payload::{ExitPayload, ReturnType};
use super::traverse::{PathParts, push_open};
use super::*;
use crate::analyzer::semantic::LengthDelimitedDigest;
use brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariant;
use brokk_bifrost_rql_api::structural::results::{ContractDependency, ContractStateWrite};

struct CaseDraft {
    sort_key: Vec<u32>,
    row: CodeQueryContractCase,
    location: Option<(ProjectFile, std::ops::Range<usize>)>,
}

impl BudgetTailRow for CaseDraft {
    fn opens(&self) -> impl Iterator<Item = &GuardedPathOpenFrontier> {
        self.row.open.iter()
    }
    fn complete(&self) -> bool {
        self.row.complete
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::structural::search) fn execute_contract_cases<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    _workspace: Option<&'a WorkspaceAnalyzer>,
    semantic: Option<&mut SemanticQueryContext<'_>>,
    _flow_state_cache: &mut FlowStateTraversalCache<'a>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
    seed: &PipelineValue,
    filter: ContractCaseKindFilter,
    depth: u8,
) -> Vec<PipelineValue> {
    let Some((language, procedure)) = exit_seed(seed, "contract-cases", diagnostics, sink) else {
        return Vec::new();
    };
    if matches!(
        filter,
        ContractCaseKindFilter::Panic | ContractCaseKindFilter::All
    ) {
        let diagnostic = bounded_diagnostic(
            language,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "panic cases cover explicit std panic and assert macro sites and calls that PR2's control view proves never return. Indexing, arithmetic overflow, unwrap/expect, other callee panics and implicit trait calls are not modeled.",
            ),
            CodeQueryDiagnosticImpact::Advisory,
        );
        push_once(diagnostics, sink, diagnostic);
    }
    if filter == ContractCaseKindFilter::All {
        let diagnostic = bounded_diagnostic(
            language,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "callback cases are not modeled",
            ),
            CodeQueryDiagnosticImpact::Advisory,
        );
        push_once(diagnostics, sink, diagnostic);
    }
    let wanted = |kind| {
        matches!(
            kind,
            GuardedPathEventKind::Return | GuardedPathEventKind::Raise
        )
    };
    with_exit_summary(
        analyzer,
        token,
        semantic,
        cancellation,
        diagnostics,
        sink,
        language,
        "contract-cases",
        procedure,
        &wanted,
        depth > 0,
        None,
        None,
        |_| Vec::new(),
        |run| project_cases(run, language, procedure, budget, limits, filter, depth),
    )
}

fn project_cases(
    run: ExitRun<'_, '_, '_, '_, '_>,
    language: &'static str,
    procedure: &SemanticProcedureValue,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    filter: ContractCaseKindFilter,
    depth: u8,
) -> Vec<PipelineValue> {
    let ExitRun {
        report,
        engine,
        summary,
        path,
        classification,
    } = run;
    let mut rows = Vec::new();
    let row_cap = limits
        .max_pipeline_rows
        .saturating_sub(budget.pipeline_rows)
        .saturating_add(1);
    'events: for facts in &summary.events {
        if !matches!(
            facts.kind,
            GuardedPathEventKind::Return | GuardedPathEventKind::Raise
        ) {
            continue;
        }
        let Some(detail) = &facts.detail else {
            continue;
        };
        for parts in &detail.parts {
            let Some(payload) = &parts.payload else {
                report.budget(
                    CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                    budget_prose!("contract-cases could not retain a payload for an event"),
                    exhausted_root(
                        path.clone(),
                        procedure.wire_id(),
                        "guarded_paths/retained_bytes",
                        0,
                        0,
                    ),
                );
                continue;
            };
            let kind = case_kind(facts, detail, payload);
            let selected = match filter {
                ContractCaseKindFilter::All => true,
                ContractCaseKindFilter::Panic => kind == ContractCaseKind::Panic,
                ContractCaseKindFilter::Error => matches!(
                    kind,
                    ContractCaseKind::Error | ContractCaseKind::Undetermined
                ),
                ContractCaseKindFilter::Return => matches!(
                    kind,
                    ContractCaseKind::Return | ContractCaseKind::Undetermined
                ),
            };
            if !selected {
                continue;
            }
            let candidate = Candidate::new(facts, detail, parts, payload);
            let mut open = parts.open.clone();
            // The row builder keeps the list-detail omitted aggregate in
            // `PathParts::omitted`/`omitted_open`; guarded-paths rows emit it in
            // `Engine::compose`, and contract cases assemble their own row, so
            // they emit the same aggregate here.
            super::expand::finish_omitted_opens(
                &mut open,
                parts.omitted.clone(),
                parts.omitted_open.clone(),
            );
            let unconditional = detail.record.raise_certainty
                == Some(GuardedPathRaiseCertainty::UnconditionalOnEntry);
            for &index in &payload.origin.predicate {
                let predicate = payload
                    .operands
                    .get(index as usize)
                    .expect("predicate indexes the row operands");
                assert!(
                    unconditional || predicate.flow == ContractOperandFlow::Open,
                    "a conditional assertion predicate must remain open"
                );
            }
            for operand in &payload.operands {
                assert!(
                    operand.flow == ContractOperandFlow::Open
                        || !matches!(
                            operand.leaf,
                            ContractOperandLeaf::Opaque
                                | ContractOperandLeaf::CallResult
                                | ContractOperandLeaf::Binding
                        ),
                    "an opaque or unresolved operand must be open"
                );
                if operand.flow == ContractOperandFlow::Open {
                    let reason = operand.open_reason.expect("an open operand has a reason");
                    let predicate_suffix = if !unconditional
                        && payload.origin.predicate.contains(&operand.index)
                        && reason != ContractOperandOpenReason::PredicateNotInGuards
                    {
                        "; predicate_not_in_guards"
                    } else {
                        ""
                    };
                    push_open(
                        &mut open,
                        GuardedPathOpenKind::ExitOperandOpen,
                        format!(
                            "operand {} ({}): {}{}",
                            operand.index,
                            operand.written,
                            reason.label(),
                            predicate_suffix
                        ),
                        operand.file.clone(),
                        operand.range,
                    );
                } else {
                    assert!(
                        operand.open_reason.is_none(),
                        "a proven operand has no open reason"
                    );
                }
            }
            if kind == ContractCaseKind::Undetermined {
                push_open(
                    &mut open,
                    GuardedPathOpenKind::OutcomeConstructorUnresolved,
                    "the outcome constructor is not proven".to_owned(),
                    detail.record.file.clone(),
                    detail.record.range,
                );
            }
            // Contract cases never enter callees, so at depth above zero a
            // call on the route has neither its outcomes nor its effects
            // substituted. The call may be an operand (`f(x)`, `f(x)?`), run
            // before the exit with its result unused, or have run inside a
            // collapsed or folded branch.
            if depth > 0 && candidate.calls_on_route() {
                push_open(
                    &mut open,
                    GuardedPathOpenKind::CalleeNotEntered,
                    "a call on the route was not entered: callee substitution is not implemented"
                        .to_owned(),
                    detail.record.file.clone(),
                    detail.record.range,
                );
            }
            let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.contract_case.v1");
            digest.push(
                summary
                    .reference
                    .procedure_id
                    .as_deref()
                    .expect("a contract-case seed has a procedure identity")
                    .as_bytes(),
            );
            digest.push(
                detail
                    .record
                    .point_id
                    .as_deref()
                    .expect("a contract-case exit has a point identity")
                    .as_bytes(),
            );
            digest.push(&u64::from(facts.index).to_le_bytes());
            engine.push_route_identity(&[], parts, &mut digest);
            let mut alternatives = Vec::new();
            expand::push_alternatives(&mut alternatives, 0, parts);
            let conditional = detail
                .record
                .raise_certainty
                .is_some_and(|certainty| certainty.fallthrough_detail().is_some())
                || detail.record.cfg_gate.is_some();
            let feasibility = if conditional {
                GuardedPathFeasibility::RepresentedCfgPath
            } else {
                parts.feasibility
            };
            let mut outcome = payload.outcome.clone();
            if kind == ContractCaseKind::Return
                && payload.variant.is_none()
                && matches!(payload.return_type, ReturnType::Unit | ReturnType::NonUnit)
                && let Some(outcome) = &mut outcome
            {
                outcome.constructor.identity = ContractConstructorIdentity::Exact;
            }
            let row = CodeQueryContractCase {
                case_id: digest.finish().to_string(),
                kind,
                procedure: summary.reference.clone(),
                exit: detail.record.clone(),
                outcome,
                origin: payload.origin.clone(),
                operands: payload.operands.clone(),
                guards: parts.guards.clone(),
                collapsed_branches: parts.collapsed_branches.clone(),
                may_prior: parts.may_prior.clone(),
                prior: parts.prior.clone(),
                alternatives,
                route_count: parts.route_count,
                loops: parts.loops.clone(),
                feasibility,
                complete: open.is_empty(),
                open,
                dependencies: candidate.dependencies,
                dependencies_truncated: candidate.dependencies_truncated,
                writes: candidate.writes.to_vec(),
                writes_truncated: candidate.writes_truncated,
            };
            let bytes = 1024usize
                .saturating_add(super::summary::estimate_witnesses(
                    &row.collapsed_branches,
                    &row.guards,
                    &row.prior,
                    &row.may_prior,
                    &row.alternatives,
                    &[],
                    &row.loops,
                    &row.open,
                ))
                .saturating_add(payload.operand_bytes())
                .saturating_add(state_bytes(&row.dependencies, &row.writes));
            // One charge covers everything the row owns, so a refusal drops
            // the whole row and nothing else needs refunding.
            if !engine.charge(bytes) {
                report.budget(
                    CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                    budget_prose!("contract-cases could not retain a composed row"),
                    exhausted_root(
                        path.clone(),
                        procedure.wire_id(),
                        "guarded_paths/retained_bytes",
                        0,
                        0,
                    ),
                );
                continue;
            }
            let mut key = vec![facts.point, facts.index];
            key.extend_from_slice(parts.identity_key());
            rows.push(CaseDraft {
                sort_key: key,
                row,
                location: detail.location.clone(),
            });
            if rows.len() >= row_cap {
                break 'events;
            }
        }
    }
    rows.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    debug_assert!(
        {
            let mut ids: Vec<_> = rows.iter().map(|draft| &draft.row.case_id).collect();
            ids.sort_unstable();
            ids.windows(2).all(|pair| pair[0] != pair[1])
        },
        "two contract cases have the same identity"
    );
    finish_budget_tail(
        &mut rows,
        classification,
        engine.truncation,
        language,
        "contract-cases",
        path,
        procedure.wire_id(),
        budget,
        limits,
        report.diagnostics,
        report.sink,
    );
    if rows
        .iter()
        .any(|draft| draft.row.feasibility == GuardedPathFeasibility::RepresentedCfgPath)
    {
        let diagnostic = bounded_diagnostic(
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "contract-cases does not SMT-decide guard conjunctions; rows with feasibility: represented_cfg_path certify represented control-flow paths only",
            ),
            CodeQueryDiagnosticImpact::Advisory,
        );
        push_once(report.diagnostics, report.sink, diagnostic);
    }
    // Callee substitution (depth >= 1) is a later slice. The query is partial
    // when a returned row has a call on its route; a call-free procedure is
    // complete at any depth.
    // The rows kept after byte charging and the row cap decide the partial.
    if rows.iter().any(|draft| {
        draft
            .row
            .open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::CalleeNotEntered)
    }) {
        push_once(
            report.diagnostics,
            report.sink,
            partial_diagnostic(
                language,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "callee substitution is not implemented; calls on the route are not entered",
                ),
            ),
        );
    }
    rows.into_iter()
        .map(|CaseDraft { row, location, .. }| {
            PipelineValue::ContractCase(Box::new(super::super::located_row::ContractCaseValue {
                row,
                procedure_file: procedure.file().clone(),
                event_location: location.map(|(file, span)| (file, Some(span))),
            }))
        })
        .collect()
}

fn case_kind(
    facts: &summary::EventFacts,
    detail: &summary::EventDetail,
    payload: &ExitPayload,
) -> ContractCaseKind {
    if facts.kind == GuardedPathEventKind::Raise {
        ContractCaseKind::Panic
    } else if detail.record.exit_or_panic_origin.as_deref() == Some("fallthrough") {
        ContractCaseKind::Return
    } else if payload.origin.kind == ContractErrorOriginKind::TryPropagation {
        match payload.return_type {
            ReturnType::StdResult | ReturnType::StdOption => ContractCaseKind::Error,
            _ => ContractCaseKind::Undetermined,
        }
    } else {
        match payload.variant {
            Some(RustStdVariant::Err) => ContractCaseKind::Error,
            Some(RustStdVariant::Ok | RustStdVariant::Some | RustStdVariant::None) => {
                ContractCaseKind::Return
            }
            None if matches!(payload.return_type, ReturnType::Unit | ReturnType::NonUnit) => {
                ContractCaseKind::Return
            }
            None => ContractCaseKind::Undetermined,
        }
    }
}

/// One case with the state it was observed to read and write.
struct Candidate<'s> {
    detail: &'s summary::EventDetail,
    payload: &'s ExitPayload,
    dependencies: Vec<ContractDependency>,
    /// Borrowed from the route's retained effects.
    writes: &'s [ContractStateWrite],
    has_call: bool,
    dependencies_truncated: bool,
    writes_truncated: bool,
}

impl<'s> Candidate<'s> {
    fn new(
        _facts: &'s summary::EventFacts,
        detail: &'s summary::EventDetail,
        parts: &'s PathParts,
        payload: &'s ExitPayload,
    ) -> Self {
        let mut writes: &'s [ContractStateWrite] = &[];
        let mut has_call = false;
        let mut writes_truncated = false;
        if let Some(effects) = &parts.effects {
            writes = &effects.writes;
            has_call = effects.has_call;
            writes_truncated = effects.writes_truncated;
        }
        Self {
            detail,
            payload,
            dependencies: payload
                .dependencies
                .iter()
                .map(|draft| {
                    draft
                        .wire()
                        .expect("a collected dependency is not a constant")
                })
                .collect(),
            writes,
            has_call,
            dependencies_truncated: payload.dependencies_truncated,
            writes_truncated,
        }
    }

    /// Whether a call ran, or may have run, on the route: as an operand, as a
    /// call before the exit whose result is unused, inside a branch, or as the
    /// exit itself (a call proven never to return).
    fn calls_on_route(&self) -> bool {
        self.has_call
            || self.detail.record.exit_or_panic_origin.as_deref() == Some("never_returning_call")
            || self
                .payload
                .operands
                .iter()
                .any(|operand| operand.leaf == ContractOperandLeaf::CallResult)
    }
}

/// The heap bytes of a row's dependencies and writes: each list's capacity
/// and everything its entries own.
#[allow(clippy::ptr_arg)]
fn state_bytes(dependencies: &Vec<ContractDependency>, writes: &Vec<ContractStateWrite>) -> usize {
    state_effects::list_heap(dependencies, |dependency| {
        state_effects::place_heap(&dependency.place) + state_effects::site_heap(&dependency.site)
    }) + state_effects::list_heap(writes, state_effects::write_heap)
}
