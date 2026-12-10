//! Request-local proof of a bound on direct self recursion.

use super::*;
use crate::analyzer::semantic::CallSiteId;

#[cfg(test)]
thread_local! {
    pub(super) static RECURSION_EXCLUSION_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RECURSION_INVENTORIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RECURSION_SOLVES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RECURSION_GUARDS_SCANNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RECURSION_DOMINANCE_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RECURSION_CONTEXT_UNAVAILABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static RECURSION_CONTEXT_MISSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Select a unique declaration and its exact selected semantic call. Source
/// ranges, rather than a call-range fallback, establish the containing owner.
fn selected_owner_call(
    analyzer: &dyn IAnalyzer,
    context: &mut semantic::SemanticQueryContext<'_>,
    site: &CallSiteValue,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    memory: &Arc<ExecutionMemoryBudget>,
) -> Result<
    Option<(
        DeclarationValue,
        semantic::SemanticProcedureValue,
        CallSiteId,
    )>,
    DiagnosticExecutionCause,
> {
    if !site.0.caller.is_function() || site.0.caller.is_synthetic() || site.7.is_some() {
        return Ok(None);
    }
    let ranges = analyzer.ranges_of(&site.0.caller);
    let _ranges_memory = memory
        .try_reserve(brokk_bifrost_core::allocation_size::allocation_size(
            ranges
                .capacity()
                .saturating_mul(std::mem::size_of::<crate::analyzer::Range>()),
        ))
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let mut selected = None;
    for range in ranges {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        if range.start_byte <= site.0.range.start_byte
            && range.end_byte >= site.0.range.end_byte
            && selected.replace(range).is_some()
        {
            return Ok(None);
        }
    }
    let Some(range) = selected else {
        return Ok(None);
    };
    let declaration = DeclarationValue::new(site.0.caller.clone(), range);
    let Some(owner) = context.unique_procedure_of_declaration(&declaration) else {
        return Ok(None);
    };
    let Some((procedure, call)) = context.selected_source_call(site, "self_recursion_bound") else {
        return Ok(None);
    };
    if owner.exact_identity() != procedure.handle.exact_identity() {
        return Ok(None);
    }
    Ok(Some((declaration, procedure, call)))
}

struct CallInventory {
    self_calls: Vec<CallSiteId>,
    dispatched: HashSet<CallSiteId>,
}

/// Reconcile source occurrences with the exact procedure-local semantic calls.
/// An incomplete dispatch or a non-unique mapping keeps the inventory open.
#[allow(clippy::too_many_arguments)]
fn inventory(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    procedure: &semantic::SemanticProcedureValue,
    exclusions: &[CallSiteId],
    cache: &mut CallTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    semantic: &mut Option<semantic::SemanticQueryContext<'_>>,
) -> Result<Option<CallInventory>, DiagnosticExecutionCause> {
    #[cfg(test)]
    RECURSION_INVENTORIES.with(|count| count.set(count.get() + 1));
    let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_advisory_read(analyzer);
    let allowance = limits
        .max_pipeline_rows
        .saturating_sub(budget.pipeline_rows);
    let diagnostic_start = diagnostics.len();
    let (rows, completion) = relations::source_call_site_expansions(
        analyzer,
        declaration,
        &CallSiteTraversalFilter::default(),
        cache,
        budget,
        limits,
        allowance,
        cancellation,
        diagnostics,
        semantic,
        relations::SourceCallInventoryMode::Reachability,
        None,
    );
    if let Some(context) = semantic.as_mut() {
        let stopped = context.work().budget_exhausted;
        let local = context.take_diagnostics();
        let checked = recursion_diagnostics_incomplete(&local, budget, limits, cancellation);
        diagnostics.extend(local);
        checked?;
        if stopped {
            return Err(DiagnosticExecutionCause::Budget);
        }
    }
    if let Err(causes) = completion {
        for cause in causes {
            if cancellation
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
            {
                return Err(DiagnosticExecutionCause::Cancelled);
            }
            charge_recursion_work(budget, limits, 1)?;
            if matches!(
                cause,
                DiagnosticExecutionCause::Budget | DiagnosticExecutionCause::Cancelled
            ) {
                return Err(cause);
            }
        }
        return Ok(None);
    }
    if recursion_diagnostics_incomplete(
        &diagnostics[diagnostic_start..],
        budget,
        limits,
        cancellation,
    )? || recursion_captured_incomplete(&scope, budget, limits, cancellation)?
    {
        return Ok(None);
    }
    charge_recursion_work(
        budget,
        limits,
        rows.len()
            .saturating_mul(2)
            .saturating_add(exclusions.len()),
    )?;
    let mut bytes = rows
        .capacity()
        .saturating_mul(std::mem::size_of::<PipelineExpansion>());
    for row in &rows {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, row.trace.len())?;
        bytes = bytes
            .saturating_add(memory_accounting::pipeline_value_heap_bytes(&row.value))
            .saturating_add(memory_accounting::expansion_step_bytes(0, &row.trace))
            .saturating_add(
                row.call_path_evidence
                    .as_ref()
                    .map_or(0, memory_accounting::call_path_evidence_bytes),
            );
    }
    let hash_bytes = brokk_bifrost_core::domain_memo::hash_table_allocation_bytes;
    let bytes = bytes
        .saturating_add(hash_bytes(
            rows.len().saturating_mul(2).saturating_add(1),
            std::mem::size_of::<CallSiteId>(),
        ))
        .saturating_add(hash_bytes(
            exclusions.len().saturating_mul(2).saturating_add(1),
            std::mem::size_of::<CallSiteId>(),
        ))
        .saturating_add(
            rows.len()
                .saturating_mul(2)
                .saturating_mul(std::mem::size_of::<CallSiteId>()),
        );
    let _memory = memory_budget
        .try_reserve(bytes)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let mut seen = HashSet::default();
    let mut self_calls = Vec::new();
    let mut excluded = HashSet::default();
    for &id in exclusions {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        excluded.insert(id);
    }
    for row in rows {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        let PipelineValue::CallSite(site) = row.value else {
            return Ok(None);
        };
        if site.7.is_some() {
            // A closure is a different semantic procedure. It can be skipped
            // only when its target is uniquely certified and differs from f.
            let Some(target) = &site.6 else {
                return Ok(None);
            };
            let external = target.static_proof == Some(StaticCallProof::ExactExternalProcedure)
                && target.target_id.is_some()
                && target.target_fq_name.is_some();
            let local = target.static_proof.is_some()
                && target.boundary_kind.is_none()
                && stable_identity_candidate_for_unit(&site.0.callee).is_some();
            if !site.9
                || site.0.proof != UsageProof::Proven
                || !(external || local)
                || target.reason.is_some()
                || target.is_unsettled()
                || (!external && site.0.callee == declaration.unit)
            {
                return Ok(None);
            }
            continue;
        }
        let Some(context) = semantic.as_mut() else {
            return Ok(None);
        };
        let selected = context.selected_source_call(&site, "self_recursion_bound");
        let stopped = context.work().budget_exhausted;
        let local_diagnostics = context.take_diagnostics();
        let checked =
            recursion_diagnostics_incomplete(&local_diagnostics, budget, limits, cancellation);
        diagnostics.extend(local_diagnostics);
        let incomplete = checked?;
        if stopped {
            return Err(DiagnosticExecutionCause::Budget);
        }
        if incomplete {
            return Ok(None);
        }
        let Some((selected, call)) = selected else {
            return Ok(None);
        };
        if selected.handle.exact_identity() != procedure.handle.exact_identity() {
            return Ok(None);
        }
        if excluded.contains(&call) {
            // Several partial dispatch arms can describe the same source call.
            seen.insert(call);
            continue;
        }
        if !site.9 || site.0.proof != UsageProof::Proven || !seen.insert(call) {
            return Ok(None);
        }
        let Some(target) = &site.6 else {
            return Ok(None);
        };
        let external = target.static_proof == Some(StaticCallProof::ExactExternalProcedure)
            && target.target_id.is_some()
            && target.target_fq_name.is_some();
        let local = target.static_proof.is_some()
            && target.boundary_kind.is_none()
            && stable_identity_candidate_for_unit(&site.0.callee).is_some();
        if !(external || local) || target.reason.is_some() || target.is_unsettled() {
            return Ok(None);
        }
        if !external && site.0.callee == declaration.unit {
            self_calls.push(call);
        }
    }
    if recursion_diagnostics_incomplete(
        &diagnostics[diagnostic_start..],
        budget,
        limits,
        cancellation,
    )? || recursion_captured_incomplete(&scope, budget, limits, cancellation)?
    {
        return Ok(None);
    }
    if seen.len() != procedure.handle.semantics().call_sites().len() || self_calls.is_empty() {
        return Ok(None);
    }
    Ok(Some(CallInventory {
        self_calls,
        dispatched: seen,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelfRecursionBound {
    Proven,
    NotProven,
    Undecided,
}

/// Test the conservative M + k requirement without overflowing either scalar
/// domain, including the full-width 128-bit cases.
fn bound_fits(
    formal: &brokk_bifrost_analysis::analyzer::languages::RecursionFormal,
    constant: &crate::analyzer::semantic::SemanticValueKind,
    increment: u128,
) -> bool {
    use crate::analyzer::semantic::SemanticValueKind;
    if !(1..=128).contains(&formal.bits) || increment == 0 {
        return false;
    }
    if formal.signed {
        let min = if formal.bits == 128 {
            i128::MIN
        } else {
            -(1i128 << (formal.bits - 1))
        };
        let max = if formal.bits == 128 {
            i128::MAX
        } else {
            (1i128 << (formal.bits - 1)) - 1
        };
        let value = match constant {
            SemanticValueKind::SignedInteger(value) => *value,
            SemanticValueKind::UnsignedInteger(value) => match i128::try_from(*value) {
                Ok(value) => value,
                Err(_) => return false,
            },
            _ => return false,
        };
        let Ok(increment) = i128::try_from(increment) else {
            return false;
        };
        value >= min
            && value <= max
            && increment <= max
            && value.checked_add(increment).is_some_and(|sum| sum <= max)
    } else {
        let max = if formal.bits == 128 {
            u128::MAX
        } else {
            (1u128 << formal.bits) - 1
        };
        let value = match constant {
            SemanticValueKind::UnsignedInteger(value) => *value,
            SemanticValueKind::SignedInteger(value) => match u128::try_from(*value) {
                Ok(value) => value,
                Err(_) => return false,
            },
            _ => return false,
        };
        value <= max
            && increment <= max
            && value.checked_add(increment).is_some_and(|sum| sum <= max)
    }
}

fn charge_recursion_work(
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    work: usize,
) -> Result<(), DiagnosticExecutionCause> {
    if budget
        .fact_nodes
        .saturating_add(budget.examined_references)
        .saturating_add(work)
        > limits.max_fact_nodes
    {
        return Err(DiagnosticExecutionCause::Budget);
    }
    budget.fact_nodes = budget.fact_nodes.saturating_add(work);
    Ok(())
}

fn recursion_captured_incomplete(
    scope: &brokk_bifrost_analysis::analyzer::AnalyzerQueryScope<'_>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> Result<bool, DiagnosticExecutionCause> {
    if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
        return Err(DiagnosticExecutionCause::Cancelled);
    }
    let mut incomplete = false;
    let mut operational = None;
    scope.try_visit_captured_causes(|cause| {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        incomplete = true;
        match cause.reason().execution_cause() {
            Some(DiagnosticExecutionCause::Cancelled) => {
                operational = Some(DiagnosticExecutionCause::Cancelled)
            }
            Some(DiagnosticExecutionCause::Budget) if operational.is_none() => {
                operational = Some(DiagnosticExecutionCause::Budget)
            }
            _ => {}
        }
        Ok(())
    })?;
    if let Some(cause) = operational {
        return Err(cause);
    }
    Ok(incomplete)
}

fn recursion_diagnostics_incomplete(
    diagnostics: &[CodeQueryDiagnostic],
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> Result<bool, DiagnosticExecutionCause> {
    let mut incomplete = false;
    for diagnostic in diagnostics {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        if let Some(
            cause @ (DiagnosticExecutionCause::Budget | DiagnosticExecutionCause::Cancelled),
        ) = diagnostic.incompleteness.execution_cause()
        {
            return Err(cause);
        }
        for read in diagnostic.call_relation_incomplete_reads() {
            if cancellation
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
            {
                return Err(DiagnosticExecutionCause::Cancelled);
            }
            charge_recursion_work(budget, limits, 1)?;
            if let Some(
                cause @ (DiagnosticExecutionCause::Budget | DiagnosticExecutionCause::Cancelled),
            ) = read.execution_cause()
            {
                return Err(cause);
            }
        }
        incomplete |= diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete;
    }
    Ok(incomplete)
}

fn contains_recursion_call(
    calls: &[CallSiteId],
    target: CallSiteId,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> Result<bool, DiagnosticExecutionCause> {
    for &call in calls {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        if call == target {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A positive answer requires one ordinary slot to satisfy every direct
/// self-call and every call to be dominated by a qualifying guard edge.
#[allow(clippy::too_many_arguments)]
fn prove(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    flow: &brokk_bifrost_flow_lib::flow_state::FlowStateDerivation,
    inventory: &CallInventory,
    syntax: &brokk_bifrost_analysis::analyzer::languages::RecursionSyntaxFacts,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    memory: &Arc<ExecutionMemoryBudget>,
    cancellation: Option<&CancellationToken>,
) -> Result<SelfRecursionBound, DiagnosticExecutionCause> {
    use crate::analyzer::semantic::{
        ControlEdgeHandle, GuardPredicate, IntegerComparison, ProgramPointId, SemanticCapability,
        SemanticGapId, SemanticGapImpact, SemanticValueKind, ValueId,
    };
    use brokk_bifrost_analysis::analyzer::languages::{RecursionCallGap, RecursionIncrement};
    use brokk_bifrost_flow_lib::flow_state::GuardDominanceAnswer;
    #[cfg(test)]
    RECURSION_SOLVES.with(|count| count.set(count.get() + 1));
    let sem = procedure.semantics();
    if inventory.self_calls.is_empty() {
        return Ok(SelfRecursionBound::Undecided);
    }
    let gap_work = sem
        .gaps()
        .len()
        .saturating_mul(2)
        .saturating_add(syntax.gaps.len());
    charge_recursion_work(budget, limits, gap_work)?;
    let gap_index_bytes = brokk_bifrost_core::domain_memo::hash_table_allocation_bytes(
        syntax.gaps.len().saturating_mul(2).saturating_add(1),
        std::mem::size_of::<(SemanticGapId, RecursionCallGap)>(),
    );
    let _gap_index_reservation = memory
        .try_reserve(gap_index_bytes)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let mut certificates = HashMap::with_capacity_and_hasher(syntax.gaps.len(), Default::default());
    for &(id, certificate) in &syntax.gaps {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        if certificates.insert(id, certificate).is_some() {
            return Ok(SelfRecursionBound::Undecided);
        }
    }
    let mut gap_count = 0usize;
    let mut gap_impacts = 0usize;
    for gap in sem.gaps() {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        gap_count += usize::from(gap.capability == SemanticCapability::Calls);
        gap_impacts = gap_impacts.saturating_add(SemanticGapImpact::ALL.len());
    }
    if gap_count != syntax.gaps.len() {
        return Ok(SelfRecursionBound::Undecided);
    }
    for gap in sem.gaps() {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        if gap.capability != SemanticCapability::Calls {
            continue;
        }
        let Some(certificate) = certificates.get(&gap.id) else {
            return Ok(SelfRecursionBound::Undecided);
        };
        match certificate {
            RecursionCallGap::Implicit => {}
            RecursionCallGap::RefinedCall(id) if inventory.dispatched.contains(id) => {}
            _ => return Ok(SelfRecursionBound::Undecided),
        }
    }
    let guard_count = sem.guard_facts().len();
    type GuardEdge<'a> = (&'a SemanticValueKind, ControlEdgeHandle);
    let hash_bytes = brokk_bifrost_core::domain_memo::hash_table_allocation_bytes;
    let index_bytes = hash_bytes(
        syntax.actuals.len().saturating_mul(2).saturating_add(1),
        std::mem::size_of::<((CallSiteId, u32), RecursionIncrement)>(),
    )
    .saturating_add(hash_bytes(
        syntax.subjects.len().saturating_mul(2).saturating_add(1),
        std::mem::size_of::<(ValueId, ValueId)>(),
    ))
    .saturating_add(hash_bytes(
        syntax.formals.len().saturating_mul(2).saturating_add(1),
        std::mem::size_of::<ValueId>(),
    ))
    .saturating_add(hash_bytes(
        syntax.formals.len().saturating_mul(2).saturating_add(1),
        std::mem::size_of::<u32>(),
    ));
    let _index_reservation = memory
        .try_reserve(index_bytes)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let index_work = syntax
        .actuals
        .len()
        .saturating_add(syntax.subjects.len())
        .saturating_add(syntax.formals.len())
        .saturating_add(guard_count.saturating_mul(3));
    charge_recursion_work(budget, limits, index_work)?;
    let mut actuals = HashMap::with_capacity_and_hasher(syntax.actuals.len(), Default::default());
    for actual in &syntax.actuals {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        if actuals
            .insert((actual.call, actual.ordinal), actual.increment)
            .is_some()
        {
            return Ok(SelfRecursionBound::Undecided);
        }
    }
    let mut formal_values = HashSet::default();
    let mut ordinals = HashSet::default();
    for formal in &syntax.formals {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        if !ordinals.insert(formal.ordinal) {
            return Ok(SelfRecursionBound::Undecided);
        }
        formal_values.insert(formal.value);
    }
    let mut subjects = HashMap::with_capacity_and_hasher(syntax.subjects.len(), Default::default());
    for &(subject, parameter) in &syntax.subjects {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        if subjects
            .insert(subject, parameter)
            .is_some_and(|previous| previous != parameter)
        {
            return Ok(SelfRecursionBound::Undecided);
        }
    }
    // Resolve each subject once; per-call work only visits this formal's edges.
    let mut guard_edges: HashMap<ValueId, Vec<GuardEdge<'_>>> = HashMap::default();
    let mut guard_memory = memory
        .try_reserve(0)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let mut guard_lookup_bytes = 0usize;
    let allocation = brokk_bifrost_core::allocation_size::allocation_size;
    for fact in sem.guard_facts() {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        #[cfg(test)]
        RECURSION_GUARDS_SCANNED.with(|count| count.set(count.get() + 1));
        let GuardPredicate::OrderedIntegerComparison { relation, constant } = fact.predicate else {
            continue;
        };
        let Some(subject) = fact.subject else {
            continue;
        };
        let Some(constant) = sem.value(constant) else {
            continue;
        };
        let edge = if matches!(
            relation,
            IntegerComparison::LessThan | IntegerComparison::LessThanOrEqual
        ) {
            fact.true_edge
        } else {
            fact.false_edge
        };
        let Some(edge) = edge.and_then(|id| procedure.control_edge_handle(id)) else {
            continue;
        };
        let targets = [
            formal_values.contains(&subject).then_some(subject),
            subjects
                .get(&subject)
                .copied()
                .filter(|parameter| *parameter != subject && formal_values.contains(parameter)),
        ];
        for target in targets.into_iter().flatten() {
            if cancellation
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
            {
                return Err(DiagnosticExecutionCause::Cancelled);
            }
            if !guard_edges.contains_key(&target) {
                let next_bytes = if guard_edges.len() == guard_edges.capacity() {
                    charge_recursion_work(budget, limits, guard_edges.len())?;
                    let bytes = hash_bytes(
                        guard_edges.len().saturating_add(1).saturating_mul(2),
                        std::mem::size_of::<(ValueId, Vec<GuardEdge<'_>>)>(),
                    );
                    guard_memory
                        .reserve(bytes)
                        .map_err(|_| DiagnosticExecutionCause::Budget)?;
                    Some(bytes)
                } else {
                    None
                };
                guard_edges.insert(target, Vec::new());
                if let Some(bytes) = next_bytes {
                    guard_memory.release(guard_lookup_bytes);
                    guard_lookup_bytes = bytes;
                }
            }
            let edges = guard_edges
                .get_mut(&target)
                .expect("guard group was inserted");
            if edges.len() == edges.capacity() {
                let old = edges.capacity();
                let next = old.saturating_mul(2).max(4);
                charge_recursion_work(budget, limits, edges.len())?;
                guard_memory
                    .reserve(allocation(
                        next.saturating_mul(std::mem::size_of::<GuardEdge<'_>>()),
                    ))
                    .map_err(|_| DiagnosticExecutionCause::Budget)?;
                edges.reserve_exact(next - old);
                guard_memory.release(allocation(
                    old.saturating_mul(std::mem::size_of::<GuardEdge<'_>>()),
                ));
            }
            edges.push((&constant.kind, edge.clone()));
        }
    }
    let mut open = syntax.incomplete_formals;
    for formal in &syntax.formals {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        let mut slot_open = false;
        let mut slot_failed = false;
        // A group stores each edge set twice: once as a lookup key and once
        // in insertion order, so proof and budget order remain deterministic.
        let mut group_memory = memory
            .try_reserve(0)
            .map_err(|_| DiagnosticExecutionCause::Budget)?;
        let allocation = brokk_bifrost_core::allocation_size::allocation_size;
        let mut lookup_bytes = 0usize;
        let mut group_lookup: HashMap<Vec<ControlEdgeHandle>, usize> = HashMap::default();
        let mut groups: Vec<(Vec<ControlEdgeHandle>, Vec<ProgramPointId>)> = Vec::new();
        for &id in &inventory.self_calls {
            if cancellation
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
            {
                return Err(DiagnosticExecutionCause::Cancelled);
            }
            charge_recursion_work(budget, limits, 1)?;
            let Some(actual) = actuals.get(&(id, formal.ordinal)) else {
                slot_open = true;
                continue;
            };
            let increment = match *actual {
                RecursionIncrement::Positive(increment) => increment,
                RecursionIncrement::Mismatch => {
                    slot_failed = true;
                    break;
                }
                RecursionIncrement::Unavailable => {
                    slot_open = true;
                    continue;
                }
            };
            let candidates = guard_edges
                .get(&formal.value)
                .map(Vec::as_slice)
                .unwrap_or_default();
            charge_recursion_work(budget, limits, candidates.len().saturating_mul(4))?;
            let _edge_reservation = memory
                .try_reserve(allocation(
                    candidates
                        .len()
                        .saturating_mul(std::mem::size_of::<ControlEdgeHandle>()),
                ))
                .map_err(|_| DiagnosticExecutionCause::Budget)?;
            let mut edges = Vec::with_capacity(candidates.len());
            for (constant, edge) in candidates {
                if cancellation
                    .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
                {
                    return Err(DiagnosticExecutionCause::Cancelled);
                }
                if bound_fits(formal, constant, increment) {
                    edges.push(edge.clone());
                }
            }
            if edges.is_empty() {
                slot_open = true;
                continue;
            }
            let Some(call) = sem.call_site(id) else {
                slot_open = true;
                continue;
            };
            let index = if let Some(&index) = group_lookup.get(&edges) {
                index
            } else {
                let index = groups.len();
                if groups.len() == groups.capacity() {
                    let old = groups.capacity();
                    let next = old.saturating_mul(2).max(4);
                    charge_recursion_work(budget, limits, groups.len())?;
                    group_memory
                        .reserve(allocation(next.saturating_mul(std::mem::size_of::<(
                            Vec<ControlEdgeHandle>,
                            Vec<ProgramPointId>,
                        )>(
                        ))))
                        .map_err(|_| DiagnosticExecutionCause::Budget)?;
                    groups.reserve_exact(next - old);
                    group_memory.release(allocation(old.saturating_mul(std::mem::size_of::<(
                        Vec<ControlEdgeHandle>,
                        Vec<ProgramPointId>,
                    )>())));
                }
                let next_lookup_bytes = if group_lookup.len() == group_lookup.capacity() {
                    charge_recursion_work(budget, limits, group_lookup.len())?;
                    let bytes = hash_bytes(
                        group_lookup.len().saturating_add(1).saturating_mul(2),
                        std::mem::size_of::<(Vec<ControlEdgeHandle>, usize)>(),
                    );
                    group_memory
                        .reserve(bytes)
                        .map_err(|_| DiagnosticExecutionCause::Budget)?;
                    Some(bytes)
                } else {
                    None
                };
                group_memory
                    .reserve(
                        allocation(
                            edges
                                .capacity()
                                .saturating_mul(std::mem::size_of::<ControlEdgeHandle>()),
                        )
                        .saturating_add(allocation(
                            edges
                                .len()
                                .saturating_mul(std::mem::size_of::<ControlEdgeHandle>()),
                        )),
                    )
                    .map_err(|_| DiagnosticExecutionCause::Budget)?;
                group_lookup.insert(edges.clone(), index);
                if let Some(bytes) = next_lookup_bytes {
                    group_memory.release(lookup_bytes);
                    lookup_bytes = bytes;
                }
                groups.push((edges, Vec::new()));
                index
            };
            let targets = &mut groups[index].1;
            if targets.len() == targets.capacity() {
                let old = targets.capacity();
                let next = old.saturating_mul(2).max(4);
                charge_recursion_work(budget, limits, targets.len())?;
                group_memory
                    .reserve(allocation(
                        next.saturating_mul(std::mem::size_of::<ProgramPointId>()),
                    ))
                    .map_err(|_| DiagnosticExecutionCause::Budget)?;
                targets.reserve_exact(next - old);
                group_memory.release(allocation(
                    old.saturating_mul(std::mem::size_of::<ProgramPointId>()),
                ));
            }
            targets.push(call.point);
        }
        if slot_failed {
            continue;
        }
        for (edges, targets) in groups {
            if cancellation
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
            {
                return Err(DiagnosticExecutionCause::Cancelled);
            }
            let points = sem.points().len();
            let control_edges = sem.control_edges().len();
            let gaps = sem.gaps().len();
            let target_count = targets.len();
            let candidate_count = edges.len();
            // The body-target helper validates each edge against guards,
            // traverses the graph per candidate and completion endpoint, and
            // compares each target/candidate against the control gaps.
            let graph_work = points
                .saturating_add(control_edges)
                .saturating_add(gaps)
                .saturating_add(1);
            let walk_work = candidate_count
                .saturating_add(gaps)
                .saturating_add(target_count.min(gaps))
                .saturating_add(8)
                .saturating_mul(graph_work)
                .saturating_add(candidate_count.saturating_mul(guard_count))
                .saturating_add(gap_impacts)
                .saturating_add(flow.completeness.reasons().len())
                .saturating_add(target_count.saturating_mul(gaps).saturating_mul(gaps))
                .saturating_add(
                    candidate_count
                        .saturating_mul(target_count)
                        .saturating_mul(gaps.max(1)),
                );
            charge_recursion_work(budget, limits, walk_work)?;
            let pair_count = target_count.saturating_mul(gaps);
            let scratch_bytes = hash_bytes(
                points.saturating_mul(2).saturating_add(1),
                std::mem::size_of::<ProgramPointId>(),
            )
            .saturating_mul(candidate_count.saturating_add(8))
            .saturating_add(hash_bytes(
                pair_count.saturating_mul(2).saturating_add(1),
                std::mem::size_of::<(ProgramPointId, SemanticGapId)>(),
            ))
            .saturating_add(
                graph_work
                    .saturating_add(target_count)
                    .saturating_add(candidate_count)
                    .saturating_mul(64),
            );
            let _scratch_reservation = memory
                .try_reserve(scratch_bytes)
                .map_err(|_| DiagnosticExecutionCause::Budget)?;
            #[cfg(test)]
            RECURSION_DOMINANCE_WALKS.with(|count| count.set(count.get() + 1));
            let dominance = flow.guard_arm_dominance_for_body_targets(procedure, &edges, &targets);
            if cancellation
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
            {
                return Err(DiagnosticExecutionCause::Cancelled);
            }
            match dominance {
                Some(answers) => {
                    for answer in answers {
                        if cancellation.is_some_and(|token| {
                            token.is_cancelled() || token.soft_deadline_passed()
                        }) {
                            return Err(DiagnosticExecutionCause::Cancelled);
                        }
                        match answer {
                            GuardDominanceAnswer::Proven => {}
                            GuardDominanceAnswer::ClosedNegative => slot_failed = true,
                            GuardDominanceAnswer::Open => slot_open = true,
                        }
                    }
                }
                None => slot_open = true,
            }
            if slot_failed {
                break;
            }
        }
        if !slot_failed && !slot_open {
            return Ok(SelfRecursionBound::Proven);
        }
        open |= !slot_failed && slot_open;
    }
    Ok(if open {
        SelfRecursionBound::Undecided
    } else {
        SelfRecursionBound::NotProven
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::{SemanticValueKind, ValueId};
    use brokk_bifrost_analysis::analyzer::languages::RecursionFormal;

    #[test]
    fn recursion_work_shares_the_existing_fact_and_reference_limit() {
        let limits = CodeQueryExecutionLimits {
            max_fact_nodes: 10,
            ..CodeQueryExecutionLimits::default()
        };
        let mut budget = CodeQueryExecutionBudget {
            fact_nodes: 4,
            examined_references: 3,
            ..CodeQueryExecutionBudget::default()
        };
        assert!(charge_recursion_work(&mut budget, limits, 3).is_ok());
        assert_eq!(budget.fact_nodes, 7);
        assert_eq!(
            charge_recursion_work(&mut budget, limits, 1),
            Err(DiagnosticExecutionCause::Budget)
        );
        assert_eq!(budget.fact_nodes, 7);
    }

    #[test]
    fn bound_arithmetic_handles_full_width_limits() {
        let mut formal = RecursionFormal {
            value: ValueId::new(0),
            ordinal: 0,
            signed: false,
            bits: 128,
        };
        assert!(bound_fits(
            &formal,
            &SemanticValueKind::UnsignedInteger(u128::MAX - 1),
            1
        ));
        assert!(!bound_fits(
            &formal,
            &SemanticValueKind::UnsignedInteger(u128::MAX),
            1
        ));
        assert!(!bound_fits(
            &formal,
            &SemanticValueKind::SignedInteger(-1),
            1
        ));
        formal.signed = true;
        assert!(bound_fits(
            &formal,
            &SemanticValueKind::SignedInteger(i128::MIN),
            1
        ));
        assert!(bound_fits(
            &formal,
            &SemanticValueKind::SignedInteger(i128::MAX - 1),
            1
        ));
        assert!(!bound_fits(
            &formal,
            &SemanticValueKind::SignedInteger(i128::MAX),
            1
        ));
        assert!(!bound_fits(
            &formal,
            &SemanticValueKind::SignedInteger(0),
            1u128 << 127
        ));
        formal.bits = 8;
        assert!(!bound_fits(
            &formal,
            &SemanticValueKind::SignedInteger(127),
            1
        ));
        assert!(!bound_fits(
            &formal,
            &SemanticValueKind::SignedInteger(-129),
            1
        ));
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct MemoKey {
    procedure: crate::analyzer::semantic::ExactProcedureIdentity,
    capture: Option<u64>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for MemoKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

struct MemoValue {
    verdict: SelfRecursionBound,
    incompleteness: Incompleteness,
    // None is an open syntax result for any independently verified self-call.
    self_calls: Option<HashSet<CallSiteId>>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for MemoValue {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::domain_memo::hash_table_allocation_bytes(
                self.self_calls.as_ref().map_or(0, HashSet::capacity),
                std::mem::size_of::<CallSiteId>(),
            )
    }
}

pub(super) struct RecursionMemo {
    entries: brokk_bifrost_core::request_memo::RequestMemo<MemoKey, MemoValue>,
}

impl RecursionMemo {
    pub(super) fn new(owner: &brokk_bifrost_core::retention_budget::RetentionBudget) -> Self {
        Self {
            entries: brokk_bifrost_core::request_memo::RequestMemo::new(
                owner,
                "rql.self_recursion",
            ),
        }
    }

    fn key(
        analyzer: &dyn IAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
    ) -> MemoKey {
        MemoKey {
            procedure: procedure.exact_identity(),
            capture: memo_attribution(analyzer)
                .capture_identity()
                .map(|identity| identity.0),
        }
    }
}

/// Evaluate one requested row using the same request memo for every caller.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate<'a>(
    analyzer: &'a dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    site: &CallSiteValue,
    call_cache: &mut CallTraversalCache,
    flow_cache: &mut FlowStateTraversalCache<'a>,
    semantic: &mut Option<semantic::SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    memory: &Arc<ExecutionMemoryBudget>,
) -> Result<(results::SelfRecursionBoundVerdict, Incompleteness), DiagnosticExecutionCause> {
    use super::super::flow_state::{FlowStateAxis, FlowStateAxisSet, FlowStateIncompleteReason};
    use results::SelfRecursionBoundVerdict as V;
    if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
        return Err(DiagnosticExecutionCause::Cancelled);
    }
    if !site.9
        || site.0.proof != UsageProof::Proven
        || stable_identity_candidate_for_unit(&site.0.caller).is_none()
    {
        return Ok((
            V::Unknown,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    let Some(target) = site.6.as_ref() else {
        return Ok((
            V::Unknown,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    };
    if target.reason.is_some() || target.is_unsettled() {
        return Ok((
            V::Unknown,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    if target.static_proof == Some(StaticCallProof::ExactExternalProcedure)
        && target.target_id.is_some()
        && target.target_fq_name.is_some()
    {
        return Ok((V::NotSelfCall, Incompleteness::Content));
    }
    if target.static_proof.is_none()
        || target.boundary_kind.is_some()
        || stable_identity_candidate_for_unit(&site.0.callee).is_none()
    {
        return Ok((
            V::Unknown,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    if site.0.caller != site.0.callee {
        return Ok((V::NotSelfCall, Incompleteness::Content));
    }
    if site.7.is_some() || !presentation::caller_revision_matches(analyzer, &site.0.file, site.8) {
        return Ok((
            V::Unknown,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_advisory_read(analyzer);
    let unknown = |budget: &mut CodeQueryExecutionBudget| -> Result<(V, Incompleteness), DiagnosticExecutionCause> {
        recursion_captured_incomplete(&scope, budget, limits, cancellation)?;
        Ok((V::Unknown, Incompleteness::Operational(DiagnosticExecutionCause::Provider)))
    };
    let Some(context) = semantic.as_mut() else {
        #[cfg(test)]
        RECURSION_CONTEXT_MISSES.with(|count| count.set(count.get() + 1));
        return unknown(budget);
    };
    let selected = selected_owner_call(
        analyzer,
        context,
        site,
        budget,
        limits,
        cancellation,
        memory,
    )?;
    let stopped = context.work().budget_exhausted;
    let local_diagnostics = context.take_diagnostics();
    let checked =
        recursion_diagnostics_incomplete(&local_diagnostics, budget, limits, cancellation);
    diagnostics.extend(local_diagnostics);
    let incomplete = checked?;
    if stopped {
        return Err(DiagnosticExecutionCause::Budget);
    }
    if incomplete {
        return unknown(budget);
    }
    let Some((declaration, procedure, selected_call)) = selected else {
        return unknown(budget);
    };
    // A CodeUnit may coarsen multiple declaration sites. Without an exact
    // unique target range it cannot establish this particular body as callee.
    let target_ranges = analyzer.ranges_of(&site.0.callee);
    let _target_ranges_memory = memory
        .try_reserve(brokk_bifrost_core::allocation_size::allocation_size(
            target_ranges
                .capacity()
                .saturating_mul(std::mem::size_of::<crate::analyzer::Range>()),
        ))
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    if target_ranges.len() != 1 || target_ranges[0] != declaration.range {
        return unknown(budget);
    }
    drop(target_ranges);
    drop(_target_ranges_memory);
    if recursion_captured_incomplete(&scope, budget, limits, cancellation)? {
        return Ok((
            V::Unknown,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    let key = RecursionMemo::key(analyzer, &procedure.handle);
    if let Some(answer) = context.recursion_memo.entries.get(&key) {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        if answer
            .self_calls
            .as_ref()
            .is_some_and(|calls| !calls.contains(&selected_call))
        {
            return unknown(budget);
        }
        return Ok((
            match answer.verdict {
                SelfRecursionBound::Proven => V::Proven,
                SelfRecursionBound::NotProven => V::NotProven,
                SelfRecursionBound::Undecided => V::Unknown,
            },
            answer.incompleteness,
        ));
    }
    let language = crate::analyzer::common::language_for_file(&site.0.file);
    let Some(support) =
        crate::analyzer::languages::language_support_for_hook(language, "self_recursion_syntax")
    else {
        return unknown(budget);
    };
    let Some(prepared) = support.request_prepared_syntax(analyzer, scope.token(), &site.0.file)
    else {
        return unknown(budget);
    };
    if analyzer.selected_parse_variant(&site.0.file) != Some(prepared.parse_variant())
        || prepared.source() != procedure.source_text()
        || !presentation::caller_revision_matches(analyzer, &site.0.file, site.8)
    {
        return unknown(budget);
    }
    let facts = procedure.handle.semantics();
    // The language hook may walk and temporarily retain syntax nodes. Its
    // returned certificates are reserved separately after it selects formals.
    let span = facts.locator().anchor().span();
    let Some(mut syntax_owner) = prepared
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start_byte() as usize, span.end_byte() as usize)
    else {
        return unknown(budget);
    };
    let mut syntax_function = (syntax_owner.kind() == "function_item").then_some(syntax_owner);
    while let Some(parent) = syntax_owner.parent() {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        if parent.start_byte() != syntax_owner.start_byte()
            || parent.end_byte() != syntax_owner.end_byte()
        {
            break;
        }
        syntax_owner = parent;
        if syntax_owner.kind() == "function_item" {
            syntax_function = Some(syntax_owner);
        }
    }
    let parameter_bytes = syntax_function
        .and_then(|owner| owner.child_by_field_name("parameters"))
        .map_or(0, |parameters| {
            parameters
                .end_byte()
                .saturating_sub(parameters.start_byte())
        });
    let syntax_bytes = syntax_owner
        .descendant_count()
        .saturating_mul(std::mem::size_of::<(tree_sitter::Node<'_>, bool, bool)>())
        .saturating_mul(4)
        .saturating_add(
            facts
                .call_sites()
                .len()
                .saturating_mul(std::mem::size_of::<bool>()),
        )
        .saturating_add(parameter_bytes.saturating_mul(3));
    let exclusion_scratch = memory
        .try_reserve(syntax_bytes)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let Some(context) = semantic.as_mut() else {
        return unknown(budget);
    };
    let mut exclusion_memory = memory
        .try_reserve(0)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let mut exclusion_refused = false;
    let mut exclusion_work_refused = false;
    let exclusion_result = {
        let mut reserve = |bytes| {
            if exclusion_memory.reserve(bytes).is_err() {
                exclusion_refused = true;
                false
            } else {
                true
            }
        };
        let mut admit = |entries| {
            if charge_recursion_work(budget, limits, entries).is_err() {
                exclusion_work_refused = true;
                false
            } else {
                true
            }
        };
        #[cfg(test)]
        RECURSION_EXCLUSION_SCANS.with(|count| count.set(count.get() + 1));
        context.recursion_call_exclusions(support, &prepared, &procedure, &mut reserve, &mut admit)
    };
    if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
        return Err(DiagnosticExecutionCause::Cancelled);
    }
    if exclusion_refused || exclusion_work_refused {
        return Err(DiagnosticExecutionCause::Budget);
    }
    let Some(exclusions) = exclusion_result? else {
        return unknown(budget);
    };
    drop(exclusion_scratch);
    if exclusions.self_value_open {
        if recursion_captured_incomplete(&scope, budget, limits, cancellation)? {
            return unknown(budget);
        }
        let Some(context) = semantic.as_mut() else {
            return unknown(budget);
        };
        let _entry = context.recursion_memo.entries.insert(
            key,
            MemoValue {
                verdict: SelfRecursionBound::Undecided,
                incompleteness: Incompleteness::Content,
                self_calls: None,
            },
        );
        return Ok((V::Unknown, Incompleteness::Content));
    }
    let Some(inventory) = inventory(
        analyzer,
        &declaration,
        &procedure,
        &exclusions.nonself_calls,
        call_cache,
        budget,
        memory,
        limits,
        cancellation,
        diagnostics,
        semantic,
    )?
    else {
        return unknown(budget);
    };
    drop(exclusions);
    drop(exclusion_memory);
    let inventory_bytes = inventory
        .self_calls
        .capacity()
        .saturating_add(inventory.dispatched.capacity().saturating_mul(4))
        .saturating_mul(std::mem::size_of::<CallSiteId>());
    let _inventory_memory = memory
        .try_reserve(inventory_bytes)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    if !contains_recursion_call(
        &inventory.self_calls,
        selected_call,
        budget,
        limits,
        cancellation,
    )? {
        return unknown(budget);
    }
    let Some(context) = semantic.as_mut() else {
        return unknown(budget);
    };
    let syntax_scratch = memory
        .try_reserve(syntax_bytes)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let mut syntax_memory = memory
        .try_reserve(0)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let mut refused = false;
    let mut work_refused = false;
    let syntax_result = {
        let mut reserve = |bytes| {
            if syntax_memory.reserve(bytes).is_err() {
                refused = true;
                false
            } else {
                true
            }
        };
        let mut admit = |entries| {
            if charge_recursion_work(budget, limits, entries).is_err() {
                work_refused = true;
                false
            } else {
                true
            }
        };
        context.recursion_syntax(
            support,
            &prepared,
            &procedure,
            &inventory.self_calls,
            &mut reserve,
            &mut admit,
        )
    };
    if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
        return Err(DiagnosticExecutionCause::Cancelled);
    }
    if refused || work_refused {
        return Err(DiagnosticExecutionCause::Budget);
    }
    let Some(syntax) = syntax_result? else {
        return unknown(budget);
    };
    drop(syntax_scratch);
    let Ok(native) = context.materialized_outcome(procedure.file()) else {
        if context.work().budget_exhausted {
            return Err(DiagnosticExecutionCause::Budget);
        }
        return unknown(budget);
    };
    let state = flow_cache.for_materialized_procedure_axes(
        workspace,
        procedure.file(),
        native,
        &procedure.handle,
        FlowStateAxisSet::of(&[FlowStateAxis::DominanceRelation]),
        cancellation,
    );
    let mut proof_incompleteness = Incompleteness::Content;
    for reason in state.completeness.reasons() {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        match reason {
            FlowStateIncompleteReason::Cancelled => {
                return Err(DiagnosticExecutionCause::Cancelled);
            }
            FlowStateIncompleteReason::BudgetExhausted { .. } => {
                return Err(DiagnosticExecutionCause::Budget);
            }
            _ => {
                proof_incompleteness =
                    Incompleteness::Operational(DiagnosticExecutionCause::Provider);
            }
        }
    }
    let mut selected_derivation = None;
    for row in &state.procedures {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        if row.procedure == procedure.handle.id() {
            selected_derivation = Some(row);
            break;
        }
    }
    let Some(derivation) = selected_derivation else {
        return unknown(budget);
    };
    for reason in derivation.completeness.reasons() {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        match reason {
            FlowStateIncompleteReason::Cancelled => {
                return Err(DiagnosticExecutionCause::Cancelled);
            }
            FlowStateIncompleteReason::BudgetExhausted { .. } => {
                return Err(DiagnosticExecutionCause::Budget);
            }
            _ => {
                proof_incompleteness =
                    Incompleteness::Operational(DiagnosticExecutionCause::Provider);
            }
        }
    }
    let verdict = prove(
        &procedure.handle,
        derivation,
        &inventory,
        &syntax,
        budget,
        limits,
        memory,
        cancellation,
    )?;
    if recursion_captured_incomplete(&scope, budget, limits, cancellation)? {
        return Ok((
            V::Unknown,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    let result = match verdict {
        SelfRecursionBound::Proven => V::Proven,
        SelfRecursionBound::NotProven => V::NotProven,
        SelfRecursionBound::Undecided => V::Unknown,
    };
    let memo_bytes = brokk_bifrost_core::domain_memo::hash_table_allocation_bytes(
        inventory
            .self_calls
            .len()
            .saturating_mul(2)
            .saturating_add(1),
        std::mem::size_of::<CallSiteId>(),
    );
    let _memo_scratch = memory
        .try_reserve(memo_bytes)
        .map_err(|_| DiagnosticExecutionCause::Budget)?;
    let mut memo_calls =
        HashSet::with_capacity_and_hasher(inventory.self_calls.len(), Default::default());
    for &call in &inventory.self_calls {
        if cancellation.is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed()) {
            return Err(DiagnosticExecutionCause::Cancelled);
        }
        charge_recursion_work(budget, limits, 1)?;
        assert!(
            memo_calls.insert(call),
            "recursive call inventory is unique"
        );
    }
    let _entry = context.recursion_memo.entries.insert(
        key,
        MemoValue {
            verdict,
            incompleteness: proof_incompleteness,
            self_calls: Some(memo_calls),
        },
    );
    Ok((result, proof_incompleteness))
}

/// Populate a demanded native call row through the shared evaluator.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare<'a>(
    analyzer: &'a dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    site: &mut CallSiteValue,
    call_cache: &mut CallTraversalCache,
    flow_cache: &mut FlowStateTraversalCache<'a>,
    semantic: &mut Option<semantic::SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    memory: &Arc<ExecutionMemoryBudget>,
) -> Result<(), DiagnosticExecutionCause> {
    if site.10.is_none() {
        #[cfg(test)]
        let mut unavailable = None;
        #[cfg(test)]
        let semantic = if RECURSION_CONTEXT_UNAVAILABLE.with(|flag| flag.get()) {
            &mut unavailable
        } else {
            semantic
        };
        site.10 = Some(evaluate(
            analyzer,
            workspace,
            site,
            call_cache,
            flow_cache,
            semantic,
            budget,
            limits,
            cancellation,
            diagnostics,
            memory,
        )?);
    }
    Ok(())
}
