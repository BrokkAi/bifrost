//! Bounded exact local-copy origins over the production procedure CFG.
//!
//! Only the qualified Java adapter participates. Its callable, allocation and
//! invocation results have non-copy value kinds or AST shapes and never enter
//! the allowed set. Parentheses and conditional arms are followed through
//! exact Local edges, so a supported wrapper cannot hide an unsupported child.
//! Heap carriers must have a local-variable declaration mapping, excluding
//! Java's implicit-field carriers even when their uses look like identifiers.

use crate::CancellationToken;
use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, GenKillFacts, forward_reachability,
    reaching_definitions,
};
use crate::analyzer::semantic::type_flow::validate_prepared_syntax_source_for_procedure;
use crate::analyzer::semantic::{
    CallSiteId, EvidenceCompleteness, ProcedureHandle, ProgramPointId, ProofStatus, SemanticEffect,
    SemanticGapImpact, SemanticGapSubject, SemanticValueKind, SourceMappingKind, ValueFlowKind,
    ValueId,
};
use crate::analyzer::structural::provider::StructuralSyntaxLimitedOutcome;
use crate::analyzer::{Language, LanguageDialect, ProjectFile, WorkspaceAnalyzer};
use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
pub use brokk_bifrost_semantic::analyzer::semantic::local_value_origins::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy)]
enum OriginQuery {
    Constant,
    Constructed,
}

impl OriginQuery {
    fn is_constructed(self) -> bool {
        matches!(self, Self::Constructed)
    }
}

// Constant tokens borrow from the validated syntax source as before. A
// constructed query instead holds at most one allocation-result identity.
enum OriginRoots<'a> {
    Constants(HashMap<&'a str, ValueId>),
    Constructed(Option<ValueId>),
}

impl<'a> OriginRoots<'a> {
    fn new(query: OriginQuery) -> Self {
        match query {
            OriginQuery::Constant => Self::Constants(HashMap::new()),
            OriginQuery::Constructed => Self::Constructed(None),
        }
    }

    fn record_constant(&mut self, token: &'a str, value: ValueId, limit: usize) -> bool {
        let Self::Constants(roots) = self else {
            return false;
        };
        roots.entry(token).or_insert(value);
        roots.len() <= limit
    }

    fn record_construction(&mut self, value: ValueId) -> bool {
        let Self::Constructed(root) = self else {
            return false;
        };
        match root {
            Some(existing) => *existing == value,
            None => {
                *root = Some(value);
                true
            }
        }
    }

    fn into_values(self) -> Vec<ValueId> {
        match self {
            Self::Constants(roots) => roots.into_values().collect(),
            Self::Constructed(root) => root.into_iter().collect(),
        }
    }
}
/// Bounded proof outcome, including work spent on a refused proof.
pub(crate) struct ExactLocalConstructedOrigin {
    pub allocation: Option<crate::analyzer::semantic::AllocationId>,
    pub work: usize,
    pub source_bytes: usize,
    pub reuse: ReuseVerdict,
    pub budget_exhausted: bool,
    pub cancelled: bool,
    pub exceeded: Option<crate::analyzer::semantic::SemanticBudgetExceeded>,
}

// Record performed origin work while releasing its temporary residency. A
// concurrent budget refusal must not discard work that already happened.
fn account_origin_work(
    budget: &mut crate::analyzer::semantic::SemanticBudget,
    work: crate::analyzer::semantic::SemanticWork,
) -> Option<crate::analyzer::semantic::SemanticBudgetExceeded> {
    match budget.admit(work) {
        Ok(()) => {
            budget.release_admission(work);
            None
        }
        Err(exceeded) => {
            budget.charge_work(work);
            Some(exceeded)
        }
    }
}

/// Prove that every reaching definition of a Java receiver at this call is the
/// reference from the same ordinary object construction. Java fixes that
/// object's runtime class at construction, even if the reference escapes or
/// its contents mutate. This does not prove heap isolation, constructor
/// identity, or method dispatch; the caller must establish the latter two.
/// Unsupported definitions and exhausted limits return no allocation.
pub(crate) fn exact_local_constructed_origin(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    value: ValueId,
    call: CallSiteId,
    limits: LocalConstantOriginLimits,
    request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
) -> ExactLocalConstructedOrigin {
    use crate::analyzer::semantic::SemanticWork;
    let remaining = request.budget.remaining();
    let mut bounded = limits;
    bounded.max_work = bounded.max_work.min(remaining.nested_entries);
    bounded.max_source_bytes = bounded.max_source_bytes.min(remaining.source_bytes);
    // Check the complete temporary grant before source preparation or CFG
    // scanning. The helper cannot consume more than these per-dimension caps.
    let grant = SemanticWork {
        nested_entries: bounded.max_work.max(1),
        source_bytes: bounded.max_source_bytes.max(1),
        ..SemanticWork::default()
    };
    if let Err(exceeded) = request.budget.check_admission(grant) {
        return ExactLocalConstructedOrigin {
            allocation: None,
            work: 0,
            source_bytes: 0,
            reuse: ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
            budget_exhausted: true,
            cancelled: false,
            exceeded: Some(exceeded),
        };
    }
    let mut source_minimum = None;
    let mut allocation = None;
    let result = derive_local_origins(
        workspace,
        procedure,
        value,
        call,
        bounded,
        request.cancellation,
        OriginQuery::Constructed,
        &mut source_minimum,
        &mut allocation,
    );
    let measured = SemanticWork {
        nested_entries: result.work,
        source_bytes: result.source_bytes,
        ..SemanticWork::default()
    };
    // Admissions are scratch: retain their cumulative work and peak, but do
    // not leave source/CFG residency behind after the helper returns.
    let mut exceeded = account_origin_work(request.budget, measured);
    if exceeded.is_none() && result.budget_exhausted {
        let refusal = if let Some(minimum) = source_minimum {
            (bounded.max_source_bytes < limits.max_source_bytes).then_some(SemanticWork {
                source_bytes: minimum,
                ..SemanticWork::default()
            })
        } else {
            (bounded.max_work < limits.max_work).then_some(SemanticWork {
                nested_entries: bounded.max_work.saturating_add(1),
                ..SemanticWork::default()
            })
        };
        if let Some(refusal) = refusal {
            exceeded = request.budget.check_admission(refusal).err();
        }
    }
    // A local cap, cancellation, or deadline is an execution-dependent
    // refusal even when the generic solver has no ambient budget receipt.
    let mut reuse = if result.cancelled || (result.budget_exhausted && result.reuse.is_content()) {
        result
            .reuse
            .join(crate::analyzer::i_analyzer::execution_dependent(
                workspace.analyzer(),
            ))
    } else {
        result.reuse
    };
    if exceeded.is_some() {
        reuse = reuse.join(ReuseVerdict::ExecutionDependent(
            ExecutionCause::BudgetRefusal,
        ));
    }
    ExactLocalConstructedOrigin {
        allocation,
        work: result.work,
        source_bytes: result.source_bytes,
        reuse,
        budget_exhausted: result.budget_exhausted,
        cancelled: result.cancelled,
        exceeded,
    }
}

pub fn derive_local_constant_origins(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    value: ValueId,
    call: CallSiteId,
    limits: LocalConstantOriginLimits,
    cancellation: &CancellationToken,
) -> LocalConstantOrigins {
    derive_local_origins(
        workspace,
        procedure,
        value,
        call,
        limits,
        cancellation,
        OriginQuery::Constant,
        &mut None,
        &mut None,
    )
}

#[allow(clippy::too_many_arguments)]
fn derive_local_origins(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    value: ValueId,
    call: CallSiteId,
    limits: LocalConstantOriginLimits,
    cancellation: &CancellationToken,
    query: OriginQuery,
    source_minimum: &mut Option<usize>,
    constructed_allocation: &mut Option<crate::analyzer::semantic::AllocationId>,
) -> LocalConstantOrigins {
    let mut result = LocalConstantOrigins {
        roots: None,
        work: 0,
        source_bytes: 0,
        budget_exhausted: false,
        cancelled: cancellation.is_cancelled(),
        reuse: ReuseVerdict::Content,
    };
    if result.cancelled {
        return result;
    }
    let mut charge = |amount: usize| {
        if amount > limits.max_work.saturating_sub(result.work) {
            result.budget_exhausted = true;
            false
        } else {
            result.work += amount;
            result.cancelled = cancellation.is_cancelled();
            !result.cancelled
        }
    };
    // Java's local declaration and copy shapes are qualified here. Other
    // adapters retain their existing conservative key join.
    if procedure.artifact().key().language() != LanguageDialect::Standard(Language::Java) {
        return result;
    }
    let file = ProjectFile::new(
        workspace.analyzer().project().root().to_path_buf(),
        procedure.artifact().key().path().as_path(),
    );
    let syntax = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Java)
        .map(|provider| {
            provider.structural_syntax_limited(&file, limits.max_source_bytes, Some(cancellation))
        });
    let syntax = match syntax {
        Some(StructuralSyntaxLimitedOutcome::Available(syntax)) => syntax,
        Some(StructuralSyntaxLimitedOutcome::Exceeded {
            minimum_source_bytes,
        }) => {
            *source_minimum = Some(minimum_source_bytes);
            result.budget_exhausted = true;
            return result;
        }
        Some(StructuralSyntaxLimitedOutcome::Stopped(stop)) => {
            use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
            match stop.cause() {
                DerivationExecutionCause::Budget => result.budget_exhausted = true,
                DerivationExecutionCause::Cancelled => result.cancelled = true,
                DerivationExecutionCause::Provider | DerivationExecutionCause::Snapshot => {
                    result.reuse = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
                }
            }
            return result;
        }
        Some(StructuralSyntaxLimitedOutcome::Cancelled) => {
            result.cancelled = true;
            return result;
        }
        Some(StructuralSyntaxLimitedOutcome::Unavailable) | None => return result,
    };
    if query.is_constructed() {
        result.source_bytes = syntax.prepared().source().len();
    }
    let Ok(syntax) = validate_prepared_syntax_source_for_procedure(
        workspace,
        procedure,
        &file,
        syntax.into_inner(),
    ) else {
        return result;
    };
    result.source_bytes = syntax.source().len();
    let semantics = procedure.semantics();
    let Some(call_row) = semantics.call_site(call) else {
        return result;
    };
    if query.is_constructed()
        && (call_row.receiver != Some(value)
            || !semantics.evidence_row(call_row.evidence).is_some_and(|e| {
                e.proof == ProofStatus::Proven && e.completeness == EvidenceCompleteness::Complete
            }))
    {
        return result;
    }
    let point = call_row.point;
    let exact_node = |source| {
        let mapping = semantics.source_mapping(source)?;
        if mapping.kind != SourceMappingKind::Exact {
            return None;
        }
        let span = mapping.locator.anchor().span();
        let node = syntax.tree().root_node().named_descendant_for_byte_range(
            span.start_byte() as usize,
            span.end_byte() as usize,
        )?;
        (node.start_byte() == span.start_byte() as usize
            && node.end_byte() == span.end_byte() as usize
            && !node.has_error())
        .then_some(node)
    };
    let evidence_ok = |id| {
        semantics.evidence_row(id).is_some_and(|e| {
            e.proof == ProofStatus::Proven && e.completeness == EvidenceCompleteness::Complete
        })
    };
    let plain_assignment = |node: tree_sitter::Node<'_>| {
        node.kind() != "assignment_expression"
            || node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "=")
    };
    if !charge(
        semantics
            .points()
            .len()
            .saturating_add(semantics.values().len()),
    ) {
        return result;
    }
    let mut allowed = HashSet::new();
    let mut constants = HashSet::new();
    for row in semantics.values() {
        if !evidence_ok(row.evidence) {
            continue;
        }
        let Some(node) = exact_node(row.source) else {
            continue;
        };
        let valid = match row.kind {
            SemanticValueKind::Constant | SemanticValueKind::ConstantString(_) => {
                if node.kind() == "string_literal" {
                    constants.insert(row.id);
                    true
                } else {
                    false
                }
            }
            SemanticValueKind::Local => {
                node.kind() == "identifier"
                    && node.parent().is_some_and(|parent| {
                        parent.kind() == "variable_declarator"
                            && parent.parent().is_some_and(|declaration| {
                                declaration.kind() == "local_variable_declaration"
                            })
                    })
            }
            SemanticValueKind::Temporary => {
                matches!(
                    node.kind(),
                    "identifier" | "parenthesized_expression" | "ternary_expression"
                ) || (node.kind() == "assignment_expression" && plain_assignment(node))
            }
            _ => false,
        };
        if valid {
            allowed.insert(row.id);
        }
    }
    // A fresh root must be an ordinary `new` with an exact, complete
    // allocation and one matching constructor. Constructor execution is
    // recorded below as its definition, so bypassing it on a CFG path is
    // represented by the undefined entry fact.
    let mut construction_roots = HashMap::new();
    if query.is_constructed() {
        if !charge(
            semantics.allocations().len().saturating_mul(
                semantics
                    .call_sites()
                    .len()
                    .saturating_add(semantics.allocations().len()),
            ),
        ) {
            return result;
        }
        for allocation in semantics.allocations() {
            if !charge(1) {
                return result;
            }
            if allocation.kind != crate::analyzer::semantic::AllocationKind::Object
                || !evidence_ok(allocation.evidence)
                || !semantics
                    .value(allocation.result)
                    .is_some_and(|row| evidence_ok(row.evidence))
                || !exact_node(allocation.source).is_some_and(|node| {
                    let mut cursor = node.walk();
                    let anonymous = node
                        .named_children(&mut cursor)
                        .any(|child| child.kind() == "class_body");
                    node.kind() == "object_creation_expression" && !anonymous
                })
            {
                continue;
            }
            let mut constructors = semantics
                .call_sites()
                .iter()
                .filter(|call| call.receiver.is_none() && call.result == Some(allocation.result));
            if constructors.next().is_some_and(|call| {
                evidence_ok(call.evidence)
                    && exact_node(call.source)
                        .is_some_and(|node| node.kind() == "object_creation_expression")
            }) && constructors.next().is_none()
                && semantics
                    .allocations()
                    .iter()
                    .filter(|other| other.result == allocation.result)
                    .count()
                    == 1
            {
                construction_roots.insert(allocation.result, allocation.id);
                allowed.insert(allocation.result);
            }
        }
    }
    // Java's lexical receiver write-back is an additive value-flow edge,
    // not an assignment to the local reference. Recognize only the exact
    // structured pattern emitted for a local identifier receiver: a proven
    // Local read from that declaration into the call receiver, followed by
    // the reverse LanguageDefined edge at this call's normal continuation.
    // In particular, field carriers, arbitrary LanguageDefined expressions,
    // and other targets remain unknown definitions.
    let mut receiver_writebacks = HashSet::new();
    if query.is_constructed() {
        let mut lexical_reads = HashMap::<ValueId, Vec<ValueId>>::new();
        for point in semantics.points() {
            if !evidence_ok(point.evidence) {
                return result;
            }
            for event in &point.events {
                if !charge(1) {
                    return result;
                }
                if let SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source,
                    target,
                } = event.effect
                    && evidence_ok(event.evidence)
                    && allowed.contains(&source)
                    && semantics
                        .value(source)
                        .is_some_and(|row| row.kind == SemanticValueKind::Local)
                {
                    lexical_reads.entry(target).or_default().push(source);
                }
            }
        }
        for call in semantics.call_sites() {
            if !charge(1) {
                return result;
            }
            let (Some(receiver), Some(normal)) = (call.receiver, call.normal_continuation.target())
            else {
                continue;
            };
            if !evidence_ok(call.evidence) {
                continue;
            }
            let Some(receiver_node) = semantics.value(receiver).and_then(|row| {
                evidence_ok(row.evidence)
                    .then(|| exact_node(row.source))
                    .flatten()
            }) else {
                continue;
            };
            let Some(call_node) = exact_node(call.source) else {
                continue;
            };
            if call_node.kind() != "method_invocation"
                || receiver_node.kind() != "identifier"
                || !call_node
                    .child_by_field_name("object")
                    .is_some_and(|object| object == receiver_node)
            {
                continue;
            }
            for binding in lexical_reads.get(&receiver).into_iter().flatten() {
                if !charge(1) {
                    return result;
                }
                receiver_writebacks.insert((normal, receiver, *binding));
            }
        }
    }
    let mut construction_definitions = HashMap::new();
    let mut definitions = Vec::new();
    let mut by_target = HashMap::<ValueId, Vec<usize>>::new();
    let mut by_point = vec![Vec::new(); semantics.points().len()];
    // Undefined entry facts are essential: one initialized branch cannot
    // certify a variable whose other branch reaches the call uninitialized.
    for row in semantics.values() {
        let index = definitions.len();
        definitions.push(Definition {
            target: row.id,
            source: None,
            point: semantics.entry_point(),
            event: 0,
        });
        by_target.entry(row.id).or_default().push(index);
        by_point[semantics.entry_point().index()].push(index);
    }
    for p in semantics.points() {
        if !evidence_ok(p.evidence) {
            return result;
        }
        for (index, event) in p.events.iter().enumerate() {
            if !charge(1) {
                return result;
            }
            let pair = match event.effect {
                SemanticEffect::Assignment { target, value } => Some((target, Some(value))),
                SemanticEffect::ValueFlow {
                    target,
                    source,
                    kind: ValueFlowKind::Local | ValueFlowKind::AddressOf,
                } if !query.is_constructed()
                    || matches!(
                        event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            ..
                        }
                    ) =>
                {
                    // The second row repeats the assignment's dependence. It
                    // must not become a second, independently exact producer.
                    if index > 0
                        && matches!(p.events[index-1].effect, SemanticEffect::Assignment { target: t, value: v } if t == target && v == source)
                    {
                        continue;
                    }
                    Some((target, Some(source)))
                }
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target,
                } if query.is_constructed()
                    && evidence_ok(event.evidence)
                    && receiver_writebacks.contains(&(p.id, source, target)) =>
                {
                    continue;
                }
                SemanticEffect::ValueFlow { target, .. } => Some((target, None)),
                SemanticEffect::Invoke { call_site } if query.is_constructed() => {
                    let Some(call) = semantics.call_site(call_site) else {
                        return result;
                    };
                    if !call.normal_results.is_empty() {
                        return result;
                    }
                    call.result.map(|target| (target, None))
                }
                SemanticEffect::MemoryLoad { result, .. } => Some((result, None)),
                SemanticEffect::CallableCreation { result, .. }
                | SemanticEffect::CallableReference { result, .. }
                    if query.is_constructed() =>
                {
                    Some((result, None))
                }
                SemanticEffect::AsyncResume {
                    result: Some(result),
                    ..
                } if query.is_constructed() => Some((result, None)),
                SemanticEffect::AggregateInitializer { aggregate, .. }
                    if query.is_constructed() =>
                {
                    Some((aggregate, None))
                }
                SemanticEffect::Gap { gap } => {
                    let gap = semantics.gap(gap).expect("validated gap");
                    if gap.impacts.contains(SemanticGapImpact::CallEvaluation)
                        || matches!(
                            gap.subject,
                            SemanticGapSubject::Procedure | SemanticGapSubject::Point
                        )
                    {
                        return result;
                    }
                    if let SemanticGapSubject::Value(value) = gap.subject {
                        allowed.remove(&value);
                    }
                    None
                }
                _ => None,
            };
            if let Some((target, mut source)) = pair {
                if !evidence_ok(event.evidence)
                    || !exact_node(event.source).is_some_and(plain_assignment)
                    || (matches!(event.effect, SemanticEffect::Assignment { .. })
                        && p.assignment_has_transfer_marker(index))
                {
                    source = None;
                }
                let id = definitions.len();
                if query.is_constructed()
                    && construction_roots.contains_key(&target)
                    && matches!(event.effect, SemanticEffect::Invoke { call_site } if semantics.call_site(call_site).is_some_and(|call| call.receiver.is_none() && call.result == Some(target)))
                    && evidence_ok(event.evidence)
                {
                    construction_definitions.insert(id, target);
                }
                definitions.push(Definition {
                    target,
                    source,
                    point: p.id,
                    event: index,
                });
                by_target.entry(target).or_default().push(id);
                by_point[p.id.index()].push(id);
            }
        }
    }
    // A bounded dense product also bounds the gen/kill and reaching bitsets.
    if !charge(
        semantics
            .points()
            .len()
            .saturating_mul(definitions.len().div_ceil(64)),
    ) {
        return result;
    }
    let mut facts = GenKillFacts::new(semantics.points().len(), definitions.len());
    for (point_index, ids) in by_point.iter().enumerate() {
        let mut last = HashMap::new();
        for id in ids {
            last.insert(definitions[*id].target, *id);
        }
        for (target, id) in last {
            for killed in &by_target[&target] {
                if !charge(1) {
                    return result;
                }
                facts.record_killed(point_index, *killed);
            }
            facts.record_generated(point_index, id);
        }
    }
    for edge in semantics.control_edges() {
        if !charge(1) || !evidence_ok(edge.evidence) {
            return result;
        }
    }
    let remaining = limits.max_work.saturating_sub(result.work) / 2;
    let mut budget = CfgAlgorithmBudget::uniform(remaining);
    let mut request = CfgAlgorithmRequest::new(&mut budget, cancellation);
    let reachable = forward_reachability(semantics, semantics.entry_point(), &mut request);
    let reaching = reaching_definitions(semantics, semantics.entry_point(), &facts, &mut request);
    let work = budget.used();
    result.work += work.node_visits.saturating_add(work.edge_visits);
    let (reachable, reaching) = match (reachable, reaching) {
        (Ok(reachable), Ok(reaching)) => (reachable, reaching),
        (left, right) => {
            for failure in [left.err(), right.err()].into_iter().flatten() {
                match failure {
                    CfgAlgorithmError::Cancelled { .. } => result.cancelled = true,
                    CfgAlgorithmError::ExceededBudget(_) => {
                        // The refused charge recorded its refusal; carry its verdict.
                        result.budget_exhausted = true;
                        result.reuse =
                            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
                    }
                    CfgAlgorithmError::InvalidNode(node) => {
                        panic!("validated procedure CFG contains invalid node {node:?}")
                    }
                }
            }
            return result;
        }
    };
    if !reachable.contains(semantics, point) {
        return result;
    }
    let query_point = semantics.point(point).expect("validated query point");
    let Some(event_limit) = query_point.events.iter().position(
        |event| matches!(event.effect, SemanticEffect::Invoke { call_site } if call_site == call),
    ) else {
        return result;
    };
    #[derive(Clone, Copy, Hash, PartialEq, Eq)]
    struct State {
        value: ValueId,
        point: ProgramPointId,
        event: usize,
    }
    enum Visit {
        Enter(State, usize),
        Leave(State),
    }
    let mut stack = vec![Visit::Enter(
        State {
            value,
            point,
            event: event_limit,
        },
        0,
    )];
    let mut active = HashSet::new();
    let mut complete = HashSet::new();
    let mut roots = OriginRoots::new(query);
    while let Some(visit) = stack.pop() {
        if cancellation.is_cancelled() {
            result.cancelled = true;
            return result;
        }
        if result.work >= limits.max_work {
            result.budget_exhausted = true;
            return result;
        }
        result.work += 1;
        let (state, depth) = match visit {
            Visit::Leave(state) => {
                active.remove(&state);
                complete.insert(state);
                continue;
            }
            Visit::Enter(state, depth) => (state, depth),
        };
        if depth > limits.max_depth {
            result.budget_exhausted = true;
            return result;
        }
        if !allowed.contains(&state.value) {
            return result;
        }
        if matches!(query, OriginQuery::Constant) && constants.contains(&state.value) {
            let row = semantics.value(state.value).expect("validated constant");
            let node = exact_node(row.source).expect("qualified constant source");
            let token = &syntax.source()[node.byte_range()];
            if !roots.record_constant(token, state.value, limits.max_roots) {
                result.budget_exhausted = true;
                return result;
            }
            continue;
        }
        if complete.contains(&state) {
            continue;
        }
        if !active.insert(state) {
            return result;
        }
        stack.push(Visit::Leave(state));
        let search_work = by_point[state.point.index()]
            .len()
            .saturating_add(by_target.get(&state.value).map_or(0, Vec::len));
        if search_work > limits.max_work.saturating_sub(result.work) {
            result.budget_exhausted = true;
            return result;
        }
        result.work += search_work;
        let local = by_point[state.point.index()]
            .iter()
            .rev()
            .find(|id| {
                let d = definitions[**id];
                d.target == state.value
                    && d.event < state.event
                    && d.point != semantics.entry_point()
            })
            .copied();
        let candidates: Vec<_> = if let Some(id) = local {
            vec![id]
        } else {
            by_target
                .get(&state.value)
                .into_iter()
                .flatten()
                .copied()
                .filter(|id| reaching.reaches_in(state.point.index(), *id))
                .collect()
        };
        if candidates.is_empty() {
            return result;
        }
        for id in candidates {
            if let Some(root) = construction_definitions.get(&id) {
                if !roots.record_construction(*root) {
                    return result;
                }
                continue;
            }
            let d = definitions[id];
            let Some(source) = d.source else {
                return result;
            };
            stack.push(Visit::Enter(
                State {
                    value: source,
                    point: d.point,
                    event: d.event,
                },
                depth + 1,
            ));
        }
    }
    let mut roots = roots.into_values();
    if !roots.is_empty() {
        roots.sort_unstable();
        if let (OriginQuery::Constructed, [root]) = (query, roots.as_slice()) {
            *constructed_allocation = construction_roots.get(root).copied();
        }
        result.roots = Some(roots);
    }
    result
}

#[cfg(test)]
mod origin_root_tests {
    use super::{OriginQuery, OriginRoots};
    use crate::analyzer::semantic::ValueId;

    #[test]
    fn origin_work_releases_residency_and_keeps_failed_work() {
        use super::account_origin_work;
        use crate::analyzer::semantic::{SemanticBudget, SemanticWork};
        let mut budget = SemanticBudget::uniform(10).unwrap();
        let work = SemanticWork {
            source_bytes: 7,
            nested_entries: 4,
            ..SemanticWork::default()
        };
        assert!(account_origin_work(&mut budget, work).is_none());
        assert!(account_origin_work(&mut budget, work).is_none());
        assert_eq!(budget.resident(), SemanticWork::default());
        assert_eq!(budget.used().source_bytes, 14);
        let too_large = SemanticWork {
            source_bytes: 11,
            ..SemanticWork::default()
        };
        assert!(account_origin_work(&mut budget, too_large).is_some());
        assert_eq!(budget.resident(), SemanticWork::default());
        assert_eq!(budget.used().source_bytes, 25);
    }

    #[test]
    fn constant_roots_deduplicate_by_value_and_enforce_limit() {
        let mut roots = OriginRoots::new(OriginQuery::Constant);
        assert!(roots.record_constant("same", ValueId::new(1), 1));
        assert!(roots.record_constant("same", ValueId::new(2), 1));
        assert!(!roots.record_constant("different", ValueId::new(3), 1));
    }

    #[test]
    fn construction_roots_refuse_distinct_allocations() {
        let mut roots = OriginRoots::new(OriginQuery::Constructed);
        assert!(roots.record_construction(ValueId::new(1)));
        assert!(roots.record_construction(ValueId::new(1)));
        assert!(!roots.record_construction(ValueId::new(2)));
    }
}
