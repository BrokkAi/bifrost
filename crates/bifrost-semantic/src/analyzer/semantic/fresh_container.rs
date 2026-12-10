//! Fresh exact container reads.
//!
//! A read of one exact element cell of a container that this procedure created
//! as a builtin literal, and never let escape, cannot observe any other entry.
//! [`FreshExactContainers`] proves that fact once per procedure build from the
//! existing semantics, and answers per access without rescanning the events.
//!
//! The proof is use-based. It resolves every value's single definition chain to
//! an in-procedure `Object`/`Array` allocation that is not a call result, then
//! requires every use of every value in that allocation's copy component,
//! anywhere in the procedure, to be the base of an exact keyed cell access. A
//! plain local copy that stays in the component (a lowering's per-occurrence
//! base temporary) is not an alias. Anything else disqualifies the component: a
//! dynamic key, a copy out of the component, a call receiver or argument, a
//! capture, a return, a throw, a value store, a non-per-access gap on a cell, an
//! unsupported operation in an access block, and a store that recomputes its
//! own cell.
//!
//! The language hook `fresh_exact_container_reads_carry_no_container_flow`
//! decides whether a language's builtin container literals have this exact
//! cell model at all. The proof itself is language-neutral.

use std::collections::{HashMap, HashSet};

use crate::analyzer::semantic::ids::{AllocationId, BlockId, MemoryLocationId, ValueId};
use crate::analyzer::semantic::ir::{
    AllocationKind, CaptureSource, GuardPredicate, MemoryAccessKind, MemoryLocationKind,
    ProcedureHandle, SemanticEffect, ValueFlowKind,
};
use crate::analyzer::semantic::{
    SemanticCapability, SemanticGap, SemanticGapDischarge, SemanticGapSubject, SemanticWork,
};

/// Procedure-local answer to "does this exact read name one cell of a fresh
/// local container?".
///
/// One build walks the procedure once. The result is bound to that procedure
/// build and is never a cross-request cache. The build also reports the work
/// it performed so the projection charges it to the semantic ledger.
#[derive(Default, Clone)]
pub(crate) struct FreshExactContainers {
    components: HashMap<ValueId, AllocationId>,
    allowed: HashMap<AllocationId, bool>,
}

impl FreshExactContainers {
    pub(crate) fn new(procedure: &ProcedureHandle) -> (Self, SemanticWork) {
        if !crate::analyzer::semantic::languages::language_knowledge(
            procedure.artifact().key().language().language(),
        )
        .is_some_and(|support| support.fresh_exact_container_reads_carry_no_container_flow())
        {
            return (Self::default(), SemanticWork::default());
        }
        Self::build(procedure)
    }

    /// Whether an exact element read at `location` names one cell of a fresh
    /// container. A dynamic subscript is never fresh.
    pub(crate) fn read_is_fresh(
        &self,
        procedure: &ProcedureHandle,
        location: MemoryLocationId,
    ) -> bool {
        let Some(row) = procedure.semantics().memory_location(location) else {
            return false;
        };
        let base = match row.kind {
            MemoryLocationKind::Property { base, .. } => base,
            MemoryLocationKind::Index {
                base,
                constant_index: Some(_),
                ..
            } => base,
            _ => return false,
        };
        self.components
            .get(&base)
            .is_some_and(|allocation| self.allowed.get(allocation).copied().unwrap_or(false))
    }

    fn build(procedure: &ProcedureHandle) -> (Self, SemanticWork) {
        let semantics = procedure.semantics();
        let mut work = SemanticWork::default();
        let mut definitions: HashMap<ValueId, Definitions> = HashMap::new();
        // Cheap structural gate: a procedure with no Object/Array allocation,
        // or with only call-result/gap-subject allocations, cannot contribute
        // a component. Check only the allocation rows first; call sites and
        // gaps are needed only when an allocation is a candidate. The event
        // scan is the expensive part and stays behind this gate.
        let mut object_or_array_allocations: Vec<(AllocationId, ValueId)> = Vec::new();
        for allocation in semantics.allocations() {
            work.allocations += 1;
            if matches!(
                allocation.kind,
                AllocationKind::Object | AllocationKind::Array
            ) {
                object_or_array_allocations.push((allocation.id, allocation.result));
            }
        }
        if object_or_array_allocations.is_empty() {
            return (Self::default(), work);
        }
        let mut call_results: HashSet<ValueId> = HashSet::new();
        for call in semantics.call_sites() {
            work.call_sites += 1;
            for result in call
                .result
                .into_iter()
                .chain(call.thrown)
                .chain(call.normal_results.iter().copied())
            {
                call_results.insert(result);
                definitions.entry(result).or_default().other = true;
            }
        }
        // A result that is the subject of any gap is never fresh, whatever
        // stores the IR recorded for it. This is what lets the Python adapter
        // skip the whole-value marker for comprehension and generator results,
        // whose element-identity gap sits on the result value.
        let mut gap_subject_values: HashSet<ValueId> = HashSet::default();
        for gap in semantics.gaps() {
            work.gaps += 1;
            if let SemanticGapSubject::Value(value) = gap.subject {
                gap_subject_values.insert(value);
            }
        }
        let candidate_allocations: Vec<AllocationId> = object_or_array_allocations
            .into_iter()
            .filter(|(_, result)| {
                !call_results.contains(result) && !gap_subject_values.contains(result)
            })
            .map(|(allocation, _)| allocation)
            .collect();
        if candidate_allocations.is_empty() {
            return (Self::default(), work);
        }
        let mut event_visits = 0usize;
        let mut value_visits = 0usize;
        let mut flow_sources: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
        for point in semantics.points() {
            for event in point.events.iter() {
                event_visits += 1;
                match &event.effect {
                    SemanticEffect::Assignment { target, value } => {
                        definitions.entry(*target).or_default().add_copy(*value);
                        flow_sources.entry(*target).or_default().push(*value);
                    }
                    SemanticEffect::Allocation { allocation } => {
                        if let Some(row) = semantics.allocation(*allocation) {
                            definitions
                                .entry(row.result)
                                .or_default()
                                .allocations
                                .push(*allocation);
                        }
                    }
                    SemanticEffect::ValueFlow {
                        kind,
                        source,
                        target,
                    } => {
                        flow_sources.entry(*target).or_default().push(*source);
                        match kind {
                            ValueFlowKind::Local | ValueFlowKind::AddressOf => {
                                definitions.entry(*target).or_default().add_copy(*source);
                            }
                            _ => definitions.entry(*target).or_default().other = true,
                        }
                    }
                    SemanticEffect::MemoryLoad { result, .. } => {
                        definitions.entry(*result).or_default().other = true;
                    }
                    SemanticEffect::CallableCreation { result, .. }
                    | SemanticEffect::CallableReference { result, .. } => {
                        definitions.entry(*result).or_default().other = true;
                    }
                    SemanticEffect::AsyncResume {
                        result: Some(result),
                        ..
                    } => {
                        definitions.entry(*result).or_default().other = true;
                    }
                    _ => {}
                }
            }
        }
        let candidates: HashMap<AllocationId, bool> = candidate_allocations
            .into_iter()
            .map(|allocation| (allocation, true))
            .collect();
        let mut root_memo: HashMap<ValueId, Option<AllocationId>> = HashMap::new();
        let mut components: HashMap<ValueId, AllocationId> = HashMap::new();
        for value in definitions.keys().copied().collect::<Vec<_>>() {
            if let Some(allocation) = resolved_root(value, &definitions, &mut root_memo)
                && candidates.contains_key(&allocation)
            {
                components.insert(value, allocation);
            }
        }
        let mut allowed = candidates;

        let mut component_blocks: HashMap<BlockId, HashSet<AllocationId>> = HashMap::new();
        let mut load_cells: HashMap<ValueId, (AllocationId, CellKey)> = HashMap::new();
        let mut stores: Vec<(ValueId, AllocationId, CellKey)> = Vec::new();
        for point in semantics.points() {
            for event in point.events.iter() {
                event_visits += 1;
                match &event.effect {
                    SemanticEffect::Assignment { target, value } => {
                        if let Some(component) = components.get(value).copied()
                            && components.get(target) != Some(&component)
                        {
                            allowed.insert(component, false);
                        }
                    }
                    SemanticEffect::ValueFlow {
                        kind,
                        source,
                        target,
                    } => {
                        if let Some(component) = components.get(source).copied() {
                            let copy =
                                matches!(kind, ValueFlowKind::Local | ValueFlowKind::AddressOf);
                            if !copy || components.get(target) != Some(&component) {
                                allowed.insert(component, false);
                            }
                        }
                    }
                    SemanticEffect::MemoryLoad {
                        kind,
                        location,
                        result,
                    } => {
                        let Some(row) = semantics.memory_location(*location) else {
                            continue;
                        };
                        disqualify_location_operands(&row.kind, &components, &mut allowed);
                        let Some(base) = location_base(&row.kind) else {
                            continue;
                        };
                        let Some(component) = components.get(&base).copied() else {
                            continue;
                        };
                        if !is_exact_element_access(*kind, &row.kind) {
                            allowed.insert(component, false);
                            continue;
                        }
                        component_blocks
                            .entry(point.block)
                            .or_default()
                            .insert(component);
                        if let Some(key) = cell_key(&row.kind) {
                            load_cells.insert(*result, (component, key));
                        }
                    }
                    SemanticEffect::MemoryStore {
                        kind,
                        location,
                        value,
                    } => {
                        if components.contains_key(value) {
                            disqualify_value(*value, &components, &mut allowed);
                        }
                        let Some(row) = semantics.memory_location(*location) else {
                            continue;
                        };
                        disqualify_location_operands(&row.kind, &components, &mut allowed);
                        let Some(base) = location_base(&row.kind) else {
                            continue;
                        };
                        let Some(component) = components.get(&base).copied() else {
                            continue;
                        };
                        if !is_exact_element_access(*kind, &row.kind) {
                            allowed.insert(component, false);
                            continue;
                        }
                        component_blocks
                            .entry(point.block)
                            .or_default()
                            .insert(component);
                        if let Some(key) = cell_key(&row.kind) {
                            stores.push((*value, component, key));
                        }
                    }
                    SemanticEffect::Invoke { call_site } => {
                        if let Some(call) = semantics.call_site(*call_site) {
                            for value in std::iter::once(call.callee)
                                .chain(call.receiver)
                                .chain(call.arguments.iter().map(|argument| argument.value))
                            {
                                disqualify_value(value, &components, &mut allowed);
                            }
                        }
                    }
                    SemanticEffect::CaptureBind { capture } => {
                        if let Some(row) = semantics.capture(*capture) {
                            disqualify_captured(
                                &row.captured,
                                semantics,
                                &components,
                                &mut allowed,
                            );
                        }
                    }
                    SemanticEffect::ProcedureReturn { value: Some(value) }
                    | SemanticEffect::Throw { value: Some(value) }
                    | SemanticEffect::ValueUse { value, .. }
                    | SemanticEffect::Synchronization { subject: value, .. }
                    | SemanticEffect::AsyncSuspend {
                        awaited: Some(value),
                        ..
                    } => disqualify_value(*value, &components, &mut allowed),
                    SemanticEffect::AggregateInitializer {
                        aggregate, value, ..
                    } => {
                        disqualify_value(*aggregate, &components, &mut allowed);
                        disqualify_value(*value, &components, &mut allowed);
                    }
                    _ => {}
                }
            }
        }

        for gap in semantics.gaps() {
            match &gap.subject {
                SemanticGapSubject::Value(value) => {
                    disqualify_value(*value, &components, &mut allowed);
                }
                SemanticGapSubject::MemoryLocation(location) => {
                    let Some(row) = semantics.memory_location(*location) else {
                        continue;
                    };
                    disqualify_location_operands(&row.kind, &components, &mut allowed);
                    let Some(base) = location_base(&row.kind) else {
                        continue;
                    };
                    let Some(component) = components.get(&base).copied() else {
                        continue;
                    };
                    if !is_exact_element_kind(&row.kind) || !is_per_access_claim(gap) {
                        allowed.insert(component, false);
                    }
                }
                SemanticGapSubject::Point => {
                    if gap.capability == SemanticCapability::ExceptionalControlFlow
                        && let Some(point) = semantics.point(gap.point)
                        && let Some(components) = component_blocks.remove(&point.block)
                    {
                        for component in components {
                            allowed.insert(component, false);
                        }
                    }
                }
                SemanticGapSubject::Capture(capture) => {
                    if let Some(row) = semantics.capture(*capture) {
                        disqualify_captured(&row.captured, semantics, &components, &mut allowed);
                    }
                }
                SemanticGapSubject::CallSite(call) => {
                    disqualify_call(*call, semantics, &components, &mut allowed);
                }
                SemanticGapSubject::CallContinuation { call_site, .. } => {
                    disqualify_call(*call_site, semantics, &components, &mut allowed);
                }
                _ => {}
            }
        }

        for fact in semantics.guard_facts() {
            if !matches!(
                fact.predicate,
                GuardPredicate::ConstantBoolean { .. } | GuardPredicate::NullComparison { .. }
            ) {
                disqualify_optional(fact.subject, &components, &mut allowed);
            }
            match &fact.predicate {
                GuardPredicate::ConstantEquality { constant, .. }
                | GuardPredicate::OrderedIntegerComparison { constant, .. }
                | GuardPredicate::OrderedFloatComparison { constant, .. } => {
                    disqualify_value(*constant, &components, &mut allowed);
                }
                GuardPredicate::InstanceOf { value, classes }
                | GuardPredicate::ExactClass { value, classes, .. } => {
                    disqualify_value(*value, &components, &mut allowed);
                    disqualify_value(*classes, &components, &mut allowed);
                }
                GuardPredicate::HasMember { value, member } => {
                    disqualify_value(*value, &components, &mut allowed);
                    disqualify_value(*member, &components, &mut allowed);
                }
                GuardPredicate::Truthy { value } => {
                    disqualify_value(*value, &components, &mut allowed);
                }
                _ => {}
            }
        }

        let summaries = load_cell_summaries(&flow_sources, &load_cells, &mut value_visits);
        for (value, component, key) in stores {
            if allowed.get(&component) != Some(&true) {
                continue;
            }
            // A store whose value can read this cell, directly or through a
            // chain, is a read-modify-write. `Many` is treated as
            // self-dependent on purpose: it may include this cell, and the
            // conservative answer is to keep the container's relations.
            let self_dependent = match summaries.get(&value) {
                Some(LoadCells::Many) => true,
                Some(LoadCells::One(loaded, loaded_key)) => {
                    *loaded == component && *loaded_key == key
                }
                _ => false,
            };
            if self_dependent {
                allowed.insert(component, false);
            }
        }

        work.events = event_visits;
        work.values = value_visits;
        (
            Self {
                components,
                allowed,
            },
            work,
        )
    }
}

#[derive(Default)]
struct Definitions {
    /// The one value this value was copied from, when every copy agrees.
    /// An `Assignment` and its companion `ValueFlow { kind: Local }` name the
    /// same definition.
    copy: Option<ValueId>,
    /// A second, different copy source was recorded.
    multiple_copies: bool,
    allocations: Vec<AllocationId>,
    /// Defined by anything other than a plain local copy.
    other: bool,
}

impl Definitions {
    fn add_copy(&mut self, source: ValueId) {
        match self.copy {
            None => self.copy = Some(source),
            Some(existing) if existing == source => {}
            Some(_) => self.multiple_copies = true,
        }
    }
}

/// The unique definition chain from `start` to one allocation, or `None` when
/// the value is a parameter, a load, a call result, a merge or a cycle.
fn resolved_root(
    start: ValueId,
    definitions: &HashMap<ValueId, Definitions>,
    memo: &mut HashMap<ValueId, Option<AllocationId>>,
) -> Option<AllocationId> {
    let mut path = Vec::new();
    let mut current = start;
    let mut visited = HashSet::new();
    let result = loop {
        if let Some(cached) = memo.get(&current) {
            break *cached;
        }
        if !visited.insert(current) {
            break None;
        }
        path.push(current);
        let Some(definitions) = definitions.get(&current) else {
            break None;
        };
        if definitions.other || definitions.multiple_copies {
            break None;
        }
        match (definitions.allocations.as_slice(), definitions.copy) {
            ([allocation], None) => break Some(*allocation),
            ([], Some(source)) => current = source,
            _ => break None,
        }
    };
    for value in path {
        memo.insert(value, result);
    }
    result
}

/// A location's index operand is passed to the container's keyed access.
/// A fresh container used there can be kept or changed by user
/// `__getitem__`/`__setitem__`/`__delitem__` code, so it is a use.
fn disqualify_location_operands(
    kind: &MemoryLocationKind,
    components: &HashMap<ValueId, AllocationId>,
    allowed: &mut HashMap<AllocationId, bool>,
) {
    if let MemoryLocationKind::Index {
        index: Some(value), ..
    } = kind
    {
        disqualify_value(*value, components, allowed);
    }
}

fn disqualify_optional(
    value: Option<ValueId>,
    components: &HashMap<ValueId, AllocationId>,
    allowed: &mut HashMap<AllocationId, bool>,
) {
    if let Some(value) = value {
        disqualify_value(value, components, allowed);
    }
}

fn disqualify_value(
    value: ValueId,
    components: &HashMap<ValueId, AllocationId>,
    allowed: &mut HashMap<AllocationId, bool>,
) {
    if let Some(component) = components.get(&value) {
        allowed.insert(*component, false);
    }
}

fn disqualify_captured(
    captured: &CaptureSource,
    semantics: &crate::analyzer::semantic::ir::ProcedureSemantics,
    components: &HashMap<ValueId, AllocationId>,
    allowed: &mut HashMap<AllocationId, bool>,
) {
    match captured {
        CaptureSource::Value(value) => disqualify_value(*value, components, allowed),
        CaptureSource::Location(location) => {
            if let Some(base) = semantics
                .memory_location(*location)
                .and_then(|row| location_base(&row.kind))
            {
                disqualify_value(base, components, allowed);
            }
        }
    }
}

fn disqualify_call(
    call: crate::analyzer::semantic::ids::CallSiteId,
    semantics: &crate::analyzer::semantic::ir::ProcedureSemantics,
    components: &HashMap<ValueId, AllocationId>,
    allowed: &mut HashMap<AllocationId, bool>,
) {
    let Some(row) = semantics.call_site(call) else {
        return;
    };
    for value in std::iter::once(row.callee)
        .chain(row.receiver)
        .chain(row.arguments.iter().map(|argument| argument.value))
    {
        disqualify_value(value, components, allowed);
    }
}

fn location_base(kind: &MemoryLocationKind) -> Option<ValueId> {
    match kind {
        MemoryLocationKind::Field { base, .. }
        | MemoryLocationKind::Property { base, .. }
        | MemoryLocationKind::Index { base, .. }
        | MemoryLocationKind::Dereference { address: base } => Some(*base),
        MemoryLocationKind::LexicalCell { binding } => Some(*binding),
        MemoryLocationKind::Capture { binding, .. } => *binding,
        MemoryLocationKind::Static { .. } => None,
    }
}

fn is_exact_element_access(kind: MemoryAccessKind, row: &MemoryLocationKind) -> bool {
    matches!(
        (kind, row),
        (
            MemoryAccessKind::Property,
            MemoryLocationKind::Property { .. }
        ) | (
            MemoryAccessKind::Index,
            MemoryLocationKind::Index {
                constant_index: Some(_),
                ..
            },
        )
    )
}

fn is_exact_element_kind(row: &MemoryLocationKind) -> bool {
    matches!(
        row,
        MemoryLocationKind::Property { .. }
            | MemoryLocationKind::Index {
                constant_index: Some(_),
                ..
            }
    )
}

/// A cell identity within one component. Two accesses on the same base
/// component with the same key name the same cell even when the lowering gave
/// them different memory-location rows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CellKey {
    Property(Box<str>),
    ConstantIndex(u128),
}

/// The load cells a value's provenance can reach: one known cell, or more.
/// Joining two different cells gives `Many`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LoadCells {
    None,
    One(AllocationId, CellKey),
    Many,
}

impl LoadCells {
    fn join(&mut self, other: &Self) {
        let next = match (&*self, other) {
            (Self::Many, _) | (_, Self::None) => return,
            (Self::None, Self::One(component, key)) => Self::One(*component, key.clone()),
            (Self::None, Self::Many) | (Self::One(..), Self::Many) => Self::Many,
            (Self::One(component, key), Self::One(other_component, other_key))
                if component == other_component && key == other_key =>
            {
                return;
            }
            (Self::One(..), Self::One(..)) => Self::Many,
        };
        *self = next;
    }
}

/// The join of every value's own load cell and its sources' summaries.
///
/// Push-based: initialize each value with its own cell, then when a summary
/// rises, join it into every forward successor. A successor already at `Many`
/// absorbs further joins without being enqueued, and each value rises at most
/// twice, so each edge is processed at most twice. Pops and edge visits are
/// both charged to the work counter.
fn load_cell_summaries(
    flow_sources: &HashMap<ValueId, Vec<ValueId>>,
    load_cells: &HashMap<ValueId, (AllocationId, CellKey)>,
    visits: &mut usize,
) -> HashMap<ValueId, LoadCells> {
    let mut summaries: HashMap<ValueId, LoadCells> = HashMap::new();
    let mut successors: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
    for (value, sources) in flow_sources {
        summaries.entry(*value).or_insert(LoadCells::None);
        for source in sources {
            successors.entry(*source).or_default().push(*value);
        }
    }
    for value in load_cells.keys() {
        summaries.entry(*value).or_insert(LoadCells::None);
    }
    let mut queue = Vec::new();
    let mut queued = HashSet::new();
    for value in summaries.keys().copied().collect::<Vec<_>>() {
        if let Some((component, key)) = load_cells.get(&value) {
            summaries.insert(value, LoadCells::One(*component, key.clone()));
            if queued.insert(value) {
                queue.push(value);
            }
        }
    }
    while let Some(value) = queue.pop() {
        *visits += 1;
        queued.remove(&value);
        let summary = summaries.get(&value).cloned().unwrap_or(LoadCells::None);
        if summary == LoadCells::None {
            continue;
        }
        let Some(dependents) = successors.get(&value) else {
            continue;
        };
        for dependent in dependents {
            *visits += 1;
            let Some(current) = summaries.get_mut(dependent) else {
                continue;
            };
            let before = current.clone();
            current.join(&summary);
            if *current != before && queued.insert(*dependent) {
                queue.push(*dependent);
            }
        }
    }
    summaries
}

fn cell_key(row: &MemoryLocationKind) -> Option<CellKey> {
    match row {
        MemoryLocationKind::Property { key, .. } => Some(CellKey::Property(key.as_str().into())),
        MemoryLocationKind::Index {
            constant_index: Some(index),
            ..
        } => Some(CellKey::ConstantIndex(*index)),
        _ => None,
    }
}

/// The per-access claims a builtin container access is allowed to leave open.
fn is_per_access_claim(gap: &SemanticGap) -> bool {
    match gap.capability {
        SemanticCapability::Calls => true,
        SemanticCapability::FieldMemory => {
            gap.discharge == SemanticGapDischarge::RuntimeReadBehavior
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{CellKey, LoadCells, load_cell_summaries};
    use crate::analyzer::semantic::ids::{AllocationId, ValueId};

    fn cell(index: u128) -> (AllocationId, CellKey) {
        (AllocationId::new(0), CellKey::ConstantIndex(index))
    }

    #[test]
    // Review case for #16963: A value merging a direct and an indirect cell read dropped the
    // indirect path.
    fn load_cell_summaries_join_paths_cells_and_cycles() {
        // `s` reads `a` directly and through `b`, and `b` reads `a`; the
        // worklist must join both paths regardless of traversal order.
        let a = ValueId::new(0);
        let b = ValueId::new(1);
        let s = ValueId::new(2);
        let mut flow_sources = HashMap::new();
        flow_sources.insert(a, Vec::new());
        flow_sources.insert(b, vec![a]);
        flow_sources.insert(s, vec![a, b]);
        let mut load_cells = HashMap::new();
        load_cells.insert(a, cell(0));
        let mut visits = 0;
        let summaries = load_cell_summaries(&flow_sources, &load_cells, &mut visits);
        assert_eq!(
            summaries[&s],
            LoadCells::One(AllocationId::new(0), CellKey::ConstantIndex(0))
        );
        assert_eq!(summaries[&b], summaries[&s]);
        assert!(visits >= 3);

        // Distinct cells join to `Many`, and a cycle still terminates.
        let c = ValueId::new(3);
        let mut flow_sources = HashMap::new();
        flow_sources.insert(a, vec![b]);
        flow_sources.insert(b, vec![a, c]);
        flow_sources.insert(c, vec![b]);
        let mut load_cells = HashMap::new();
        load_cells.insert(a, cell(0));
        load_cells.insert(c, cell(1));
        let summaries = load_cell_summaries(&flow_sources, &load_cells, &mut visits);
        assert_eq!(summaries[&a], LoadCells::Many);
        assert_eq!(summaries[&b], LoadCells::Many);
        assert_eq!(summaries[&c], LoadCells::Many);
    }
}
