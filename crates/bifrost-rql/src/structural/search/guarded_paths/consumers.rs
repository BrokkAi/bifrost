//! Exhaustive classifications used by the local forward value walk.
//!
//! These classify effects, not absence: callers must also inspect the effect's
//! operands, the location table, calls, guards and reaching definitions.

use crate::analyzer::semantic::{MemoryLocationKind, SemanticEffect, ValueFlowKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EffectClass {
    Irrelevant,
    Propagate,
    Consume,
    Memory,
    Call,
    Barrier,
}

/// Every effect must receive a deliberate classification when the IR grows.
pub(super) fn effect_class(effect: &SemanticEffect) -> EffectClass {
    match effect {
        SemanticEffect::Entry | SemanticEffect::NormalExit | SemanticEffect::ExceptionalExit => {
            EffectClass::Irrelevant
        }
        SemanticEffect::Assignment { .. } | SemanticEffect::AggregateInitializer { .. } => {
            EffectClass::Propagate
        }
        SemanticEffect::ValueFlow { kind, .. } => flow_class(*kind),
        SemanticEffect::ValueUse { .. }
        | SemanticEffect::ProcedureReturn { .. }
        | SemanticEffect::Throw { .. }
        | SemanticEffect::AsyncSuspend { .. } => EffectClass::Consume,
        SemanticEffect::MemoryLoad { .. } | SemanticEffect::MemoryStore { .. } => {
            EffectClass::Memory
        }
        SemanticEffect::Invoke { .. } => EffectClass::Call,
        SemanticEffect::CaptureBind { .. }
        | SemanticEffect::CallableCreation { .. }
        | SemanticEffect::CallableReference { .. }
        | SemanticEffect::Synchronization { .. }
        | SemanticEffect::Gap { .. }
        | SemanticEffect::MemoryInterference => EffectClass::Barrier,
        SemanticEffect::Allocation { .. }
        | SemanticEffect::CallContinuation { .. }
        | SemanticEffect::AsyncResume { .. } => EffectClass::Irrelevant,
    }
}

fn flow_class(kind: ValueFlowKind) -> EffectClass {
    match kind {
        ValueFlowKind::Local
        | ValueFlowKind::Parameter
        | ValueFlowKind::Receiver
        | ValueFlowKind::Return
        | ValueFlowKind::IndexedReturn { .. } => EffectClass::Propagate,
        ValueFlowKind::Transfer(transfer) => {
            if transfer.preserves_runtime_class() {
                EffectClass::Propagate
            } else {
                EffectClass::Barrier
            }
        }
        ValueFlowKind::OwnershipUnknown
        | ValueFlowKind::BackingStore { .. }
        | ValueFlowKind::IntegerOffset { .. }
        | ValueFlowKind::BackingStoreAlternative { .. }
        | ValueFlowKind::ReferenceBoxing
        | ValueFlowKind::ReferenceUnboxing
        | ValueFlowKind::LanguageDefined
        | ValueFlowKind::ByValueCapture
        | ValueFlowKind::AddressOf
        | ValueFlowKind::MemoryLoad { .. } => EffectClass::Barrier,
    }
}

/// Only structurally exact projections may participate in a must-alias proof.
pub(super) fn exact_location(kind: &MemoryLocationKind) -> bool {
    match kind {
        MemoryLocationKind::Field { .. } | MemoryLocationKind::Property { .. } => true,
        MemoryLocationKind::Index {
            constant_index,
            identity,
            ..
        } => {
            constant_index.is_some()
                && match identity {
                    crate::analyzer::semantic::IndexedLocationIdentity::Element => true,
                    crate::analyzer::semantic::IndexedLocationIdentity::Aggregate => false,
                }
        }
        MemoryLocationKind::Static { .. }
        | MemoryLocationKind::Dereference { .. }
        | MemoryLocationKind::LexicalCell { .. }
        | MemoryLocationKind::Capture { .. } => false,
    }
}

fn syntactic_binding(
    analysis: &super::analysis::ProcedureAnalysis<'_>,
    mut value: crate::analyzer::semantic::ValueId,
) -> Option<crate::analyzer::semantic::ValueId> {
    for _ in 0..64 {
        if analysis.sem.value(value)?.kind.is_binding() {
            return Some(value);
        }
        if analysis.ambiguous_flow.contains(&value) {
            return None;
        }
        let [(source, kind)] = analysis.flow_sources.get(&value)?.as_slice() else {
            return None;
        };
        if !matches!(
            kind,
            ValueFlowKind::Local | ValueFlowKind::Parameter | ValueFlowKind::Receiver
        ) {
            return None;
        }
        value = *source;
    }
    None
}

#[derive(Clone, PartialEq, Eq)]
enum HeapSegment {
    Field {
        member: crate::analyzer::semantic::SemanticLocator,
        name: String,
        named: bool,
    },
    Property(String),
    Index(u128),
}

#[derive(Clone, PartialEq, Eq)]
struct HeapPath {
    binding: crate::analyzer::semantic::ValueId,
    segments: Vec<HeapSegment>,
}

type HeapPaths =
    std::collections::HashMap<crate::analyzer::semantic::MemoryLocationId, Option<HeapPath>>;
type LoadOrigins = std::collections::HashMap<
    crate::analyzer::semantic::ValueId,
    Option<crate::analyzer::semantic::MemoryLocationId>,
>;

/// Derive exact paths from unique structured loads and local value flows. No
/// name text or alias inference is used, and paths over the contract cap stay
/// unrepresentable.
fn heap_paths(
    analysis: &super::analysis::ProcedureAnalysis<'_>,
    cancel: &super::CancellationToken,
) -> Option<(HeapPaths, LoadOrigins)> {
    use crate::analyzer::semantic::{IndexedLocationIdentity, SemanticEffect};
    let sem = analysis.sem;
    let mut loads = std::collections::HashMap::new();
    let mut other_producers = std::collections::HashSet::new();
    let mut location_sources = std::collections::HashMap::new();
    for point in sem.points() {
        if cancel.is_cancelled() {
            return None;
        }
        for event in &point.events {
            match &event.effect {
                SemanticEffect::MemoryLoad {
                    result, location, ..
                } => {
                    location_sources.entry(*location).or_insert(event.source);
                    loads
                        .entry(*result)
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some(*location));
                }
                SemanticEffect::Assignment { target, .. } => {
                    other_producers.insert(*target);
                }
                SemanticEffect::AggregateInitializer { aggregate, .. } => {
                    other_producers.insert(*aggregate);
                }
                SemanticEffect::CallableCreation { result, .. }
                | SemanticEffect::CallableReference { result, .. } => {
                    other_producers.insert(*result);
                }
                SemanticEffect::Allocation { allocation } => {
                    if let Some(allocation) = sem.allocation(*allocation) {
                        other_producers.insert(allocation.result);
                    }
                }
                SemanticEffect::Invoke { call_site } => {
                    if let Some(call) = sem.call_site(*call_site) {
                        other_producers.extend(call.normal_result_values());
                    }
                }
                SemanticEffect::AsyncResume {
                    result: Some(result),
                    ..
                } => {
                    other_producers.insert(*result);
                }
                SemanticEffect::MemoryStore { location, .. } => {
                    location_sources.entry(*location).or_insert(event.source);
                }
                SemanticEffect::Entry
                | SemanticEffect::NormalExit
                | SemanticEffect::ExceptionalExit
                | SemanticEffect::ValueFlow { .. }
                | SemanticEffect::ValueUse { .. }
                | SemanticEffect::Synchronization { .. }
                | SemanticEffect::CaptureBind { .. }
                | SemanticEffect::CallContinuation { .. }
                | SemanticEffect::ProcedureReturn { .. }
                | SemanticEffect::Throw { .. }
                | SemanticEffect::AsyncSuspend { .. }
                | SemanticEffect::AsyncResume { result: None, .. }
                | SemanticEffect::Gap { .. }
                | SemanticEffect::MemoryInterference => {}
            }
        }
    }
    let mut paths = std::collections::HashMap::new();
    for location in sem.memory_locations() {
        if cancel.is_cancelled() {
            return None;
        }
        let mut current = location;
        let mut segments = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let result = 'path: loop {
            if !exact_location(&current.kind) {
                break None;
            }
            let base = match &current.kind {
                MemoryLocationKind::Field { base, member } => {
                    let mut mappings = vec![current.source];
                    mappings.extend(location_sources.get(&current.id).copied());
                    let Some(name) = super::state_effects::field_name(analysis, &mappings) else {
                        break None;
                    };
                    let named = analysis.syntax.as_ref().is_some_and(|syntax| {
                        mappings.iter().any(|mapping| {
                            super::events::exact_chain(syntax.tree(), &analysis.span_of(*mapping))
                                .into_iter()
                                .find_map(|node| {
                                    let field = if node.kind() == "field_expression" {
                                        node
                                    } else {
                                        node.child_by_field_name("left")
                                            .filter(|left| left.kind() == "field_expression")?
                                    };
                                    field.child_by_field_name("field")
                                })
                                .is_some_and(|field| {
                                    matches!(field.kind(), "field_identifier" | "identifier")
                                })
                        })
                    });
                    segments.push(HeapSegment::Field {
                        member: member.clone(),
                        name,
                        named,
                    });
                    *base
                }
                MemoryLocationKind::Property { base, key } => {
                    segments.push(HeapSegment::Property(key.clone()));
                    *base
                }
                MemoryLocationKind::Index {
                    base,
                    constant_index: Some(index),
                    identity: IndexedLocationIdentity::Element,
                    ..
                } => {
                    segments.push(HeapSegment::Index(*index));
                    *base
                }
                MemoryLocationKind::Index { .. }
                | MemoryLocationKind::Static { .. }
                | MemoryLocationKind::Dereference { .. }
                | MemoryLocationKind::LexicalCell { .. }
                | MemoryLocationKind::Capture { .. } => break None,
            };
            if segments.len() > brokk_bifrost_rql_api::structural::results::CONTRACT_PLACE_PATH_CAP
            {
                break None;
            }
            let mut value = base;
            loop {
                if cancel.is_cancelled() {
                    return None;
                }
                if seen.len() >= 64 || !seen.insert(value) {
                    break 'path None;
                }
                if sem
                    .value(value)
                    .is_some_and(|value| value.kind.is_binding())
                {
                    segments.reverse();
                    break 'path Some(HeapPath {
                        binding: value,
                        segments,
                    });
                }
                if other_producers.contains(&value) {
                    break 'path None;
                }
                if analysis.ambiguous_flow.contains(&value) {
                    break 'path None;
                }
                let flows = analysis
                    .flow_sources
                    .get(&value)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                match (loads.get(&value), flows) {
                    (Some(Some(id)), []) => {
                        let Some(location) = sem.memory_location(*id) else {
                            break 'path None;
                        };
                        current = location;
                        break;
                    }
                    (Some(Some(id)), [(_, ValueFlowKind::MemoryLoad { location })])
                        if id == location =>
                    {
                        let Some(location) = sem.memory_location(*id) else {
                            break 'path None;
                        };
                        current = location;
                        break;
                    }
                    (
                        None,
                        [
                            (
                                source,
                                ValueFlowKind::Local
                                | ValueFlowKind::Parameter
                                | ValueFlowKind::Receiver,
                            ),
                        ],
                    ) => value = *source,
                    _ => break 'path None,
                }
            }
        };
        paths.insert(location.id, result);
    }
    for (value, location) in &mut loads {
        if other_producers.contains(value) {
            *location = None;
        }
    }
    Some((paths, loads))
}

fn value_heap_path<'a>(
    analysis: &super::analysis::ProcedureAnalysis<'_>,
    index: &'a ConsumerIndex,
    mut value: crate::analyzer::semantic::ValueId,
) -> Option<&'a HeapPath> {
    let mut seen = std::collections::HashSet::new();
    while seen.insert(value) {
        if let Some(location) = index.loads.get(&value) {
            return index.heap_paths.get(&(*location)?)?.as_ref();
        }
        if analysis.sem.value(value)?.kind.is_binding() || analysis.ambiguous_flow.contains(&value)
        {
            return None;
        }
        let [(source, ValueFlowKind::Local | ValueFlowKind::Parameter | ValueFlowKind::Receiver)] =
            analysis.flow_sources.get(&value)?.as_slice()
        else {
            return None;
        };
        value = *source;
    }
    None
}

fn path_is_prefix(left: &HeapPath, right: &HeapPath) -> bool {
    left.binding == right.binding && right.segments.starts_with(&left.segments)
}

/// An occurrence is an index into the producer's point and effect arrays. The
/// index keeps all occurrences, in producer order, including duplicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Occurrence {
    pub(super) point: crate::analyzer::semantic::ProgramPointId,
    pub(super) effect: usize,
}

/// A source selected before walking any route. A write is not active until
/// its exact effect has executed on that route.
#[derive(Clone, Copy)]
pub(super) enum Source {
    Input {
        value: crate::analyzer::semantic::ValueId,
    },
    LocalWrite {
        occurrence: Occurrence,
        binding: crate::analyzer::semantic::ValueId,
        value: crate::analyzer::semantic::ValueId,
        ambiguous_pattern: bool,
    },
    MemoryWrite {
        occurrence: Occurrence,
        location: crate::analyzer::semantic::MemoryLocationId,
        value: crate::analyzer::semantic::ValueId,
    },
}

/// Effects that can make a heap source escape before its selected store.
/// The fold blocker uses the same predicate as the execution-order tracer.
pub(super) fn heap_prior_escape_effect(effect: &crate::analyzer::semantic::SemanticEffect) -> bool {
    use crate::analyzer::semantic::{SemanticEffect as Effect, ValueFlowKind};
    matches!(
        effect,
        Effect::Invoke { .. }
            | Effect::Gap { .. }
            | Effect::CaptureBind { .. }
            | Effect::ValueFlow {
                kind: ValueFlowKind::AddressOf,
                ..
            }
    )
}

/// One propagation in execution order. Sites are projected only after a
/// family is admitted, while its procedure analysis is still resident.
#[derive(Clone, Copy)]
pub(super) struct TraceStep {
    pub(super) occurrence: Occurrence,
    pub(super) tag: brokk_bifrost_rql_api::structural::results::ValueTransferTag,
}

#[derive(Clone, Copy)]
pub(super) enum TraceTarget {
    Effect(Occurrence),
    AfterSource(Occurrence),
    Argument {
        occurrence: Occurrence,
        ordinal: Option<u32>,
    },
    Guard(crate::analyzer::semantic::GuardId),
    Switch(crate::analyzer::semantic::ProgramPointId),
    Lifetime(crate::analyzer::semantic::ProgramPointId),
    Recurrence(crate::analyzer::semantic::ProgramPointId),
}

/// The first consumer or uncertainty encountered on the represented prefix.
/// A source whose trace never reaches the selected target has no stop.
pub(super) enum TraceStop {
    Reached {
        steps: Vec<TraceStep>,
        kind: brokk_bifrost_rql_api::structural::results::ValueTransferEndpointKind,
    },
    Open {
        steps: Vec<TraceStep>,
        reason: &'static str,
    },
    Recurrence {
        steps: Vec<TraceStep>,
    },
    Budget {
        steps: Vec<TraceStep>,
    },
}

pub(super) enum FamilyTrace {
    Cancelled,
    /// The shared work allowance ran out before the pass completed.
    Cut,
    /// The stops at the selected target, ordered by source index.
    Done(Vec<(usize, TraceStop)>),
}

/// The selected sources, indexed so a family can rule out the writes it
/// bypasses before any work. `sources[i]` is `None` for a source the caller
/// reports without a trace.
pub(super) struct SourceSet {
    sources: Vec<Option<Source>>,
    by_point: std::collections::HashMap<crate::analyzer::semantic::ProgramPointId, Vec<usize>>,
    /// The writes each effect activates, so an effect visits only those.
    by_occurrence: std::collections::HashMap<Occurrence, Vec<usize>>,
    mem_by_binding: std::collections::HashMap<crate::analyzer::semantic::ValueId, Vec<usize>>,
    inputs: Vec<usize>,
}

impl SourceSet {
    pub(super) fn new(sources: Vec<Option<Source>>, index: &ConsumerIndex) -> Self {
        let mut by_point: std::collections::HashMap<_, Vec<usize>> =
            std::collections::HashMap::new();
        let mut by_occurrence: std::collections::HashMap<_, Vec<usize>> =
            std::collections::HashMap::new();
        let mut mem_by_binding: std::collections::HashMap<_, Vec<usize>> =
            std::collections::HashMap::new();
        let mut inputs = Vec::new();
        for (i, source) in sources.iter().enumerate() {
            match source {
                None => {}
                Some(Source::Input { .. }) => inputs.push(i),
                Some(Source::LocalWrite { occurrence, .. }) => {
                    by_point.entry(occurrence.point).or_default().push(i);
                    by_occurrence.entry(*occurrence).or_default().push(i);
                }
                Some(Source::MemoryWrite {
                    occurrence,
                    location,
                    ..
                }) => {
                    by_point.entry(occurrence.point).or_default().push(i);
                    by_occurrence.entry(*occurrence).or_default().push(i);
                    if let Some(heap) = index.heap_paths.get(location).and_then(Option::as_ref) {
                        mem_by_binding.entry(heap.binding).or_default().push(i);
                    }
                }
            }
        }
        Self {
            sources,
            by_point,
            by_occurrence,
            mem_by_binding,
            inputs,
        }
    }

    /// Whether some traced source can lie on a path that reaches the target.
    pub(super) fn can_reach(
        &self,
        reaches: impl Fn(crate::analyzer::semantic::ProgramPointId) -> bool,
    ) -> bool {
        !self.inputs.is_empty() || self.by_point.keys().any(|point| reaches(*point))
    }

    /// The points holding a selected write; scanning them costs this much.
    pub(super) fn write_points(&self) -> usize {
        self.by_point.len()
    }

    /// Whether a family can hold any traced source: an input, or a write
    /// whose point the path contains.
    pub(super) fn on_path(&self, path: &[crate::analyzer::semantic::ProgramPointId]) -> bool {
        !self.inputs.is_empty() || path.iter().any(|point| self.by_point.contains_key(point))
    }
}

fn finish(
    lives: &mut std::collections::HashMap<usize, Live<'_>>,
    remaining: &mut usize,
    out: &mut Vec<(usize, TraceStop)>,
    i: usize,
    stop: Option<TraceStop>,
) {
    let live = lives.get_mut(&i).expect("live source");
    if !live.done {
        live.done = true;
        *remaining -= 1;
    }
    if let Some(stop) = stop {
        out.push((i, stop));
    }
}

/// The sources tracing each value, and the steps their traces have retained
/// since the last charge: every state holds its own copy of its steps.
#[derive(Default)]
struct Watchers {
    by_value: std::collections::HashMap<crate::analyzer::semantic::ValueId, Vec<usize>>,
    retained_steps: usize,
}

enum Step {
    Continue,
    /// The source is finished. `None` means it never reaches the target.
    Stop(Option<TraceStop>),
}

#[cfg(test)]
thread_local! {
    /// The work every family replay charged to its meter.
    pub(super) static REPLAY_WORK_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The one work meter of a family replay. Every scan a replay makes - events,
/// facts, loop members, watcher lists - charges the items it visits here, so no
/// helper iterates outside the allowance; the replay stops once it is spent.
pub(super) struct Meter {
    spent: std::cell::Cell<usize>,
    limit: usize,
}

impl Meter {
    fn new(spent: usize, limit: usize) -> Self {
        Self {
            spent: std::cell::Cell::new(spent),
            limit,
        }
    }

    /// Charge `items`; false once the allowance is spent.
    fn step(&self, items: usize) -> bool {
        self.spent.set(self.spent.get().saturating_add(items));
        !self.exhausted()
    }

    fn exhausted(&self) -> bool {
        self.spent.get() > self.limit
    }
}

struct Cx<'a, 'b> {
    analysis: &'a super::analysis::ProcedureAnalysis<'b>,
    index: &'a ConsumerIndex,
    target: TraceTarget,
    cap: usize,
    meter: &'a Meter,
}

/// The one place the transfer cap stops a trace, at any step kind: the trace
/// ends at the step that would exceed the cap, and the truncated row (budget
/// open at the cut end, `Operational(Budget)` diagnostic) is that step's
/// AfterSource target. Every other family just ends, so no later consumer is
/// dropped without that row.
fn cut(cx: &Cx<'_, '_>, occurrence: Occurrence, steps: Vec<TraceStep>) -> Step {
    Step::Stop(
        matches!(cx.target, TraceTarget::AfterSource(selected) if selected == occurrence)
            .then_some(TraceStop::Budget { steps }),
    )
}

/// One source's trace state while a family is replayed.
struct Live<'a> {
    source: Source,
    values: std::collections::HashMap<crate::analyzer::semantic::ValueId, Vec<TraceStep>>,
    slot: Option<(&'a HeapPath, Vec<TraceStep>)>,
    active: bool,
    done: bool,
    preescaped: bool,
    /// Something other than a copy has used a traced value: it is no longer
    /// unused when it is overwritten or its procedure ends.
    consumed: bool,
}

impl<'a> Live<'a> {
    fn new(source: Source) -> Self {
        Self {
            source,
            values: std::collections::HashMap::new(),
            slot: None,
            active: false,
            done: false,
            preescaped: false,
            consumed: false,
        }
    }

    /// Trace `value`, and register this source as watching it.
    fn bind(
        &mut self,
        i: usize,
        watchers: &mut Watchers,
        value: crate::analyzer::semantic::ValueId,
        steps: Vec<TraceStep>,
    ) {
        watchers.retained_steps = watchers.retained_steps.saturating_add(steps.len());
        if self.values.insert(value, steps).is_none() {
            let watching = watchers.by_value.entry(value).or_default();
            if !watching.contains(&i) {
                watching.push(i);
            }
        }
    }

    /// Stop tracing `value` (overwritten, moved out or unbound) and stop
    /// watching it, so a later use of the value is not a use of this trace.
    fn kill(
        &mut self,
        i: usize,
        watchers: &mut Watchers,
        value: crate::analyzer::semantic::ValueId,
    ) -> Option<Vec<TraceStep>> {
        let steps = self.values.remove(&value)?;
        if let Some(watching) = watchers.by_value.get_mut(&value) {
            watching.retain(|watcher| *watcher != i);
        }
        Some(steps)
    }

    /// The steps of the lowest-numbered traced value, or of the heap slot.
    fn first_steps(&self, meter: &Meter) -> Option<Vec<TraceStep>> {
        meter.step(self.values.len());
        self.values
            .iter()
            .min_by_key(|(value, _)| value.index())
            .map(|(_, steps)| steps.clone())
            .or_else(|| self.slot.as_ref().map(|(_, steps)| steps.clone()))
    }

    /// The steps of the lowest-numbered traced value among `operands`, which
    /// are sorted by value index.
    fn steps_among(
        &self,
        meter: &Meter,
        operands: &[crate::analyzer::semantic::ValueId],
    ) -> Option<Vec<TraceStep>> {
        meter.step(operands.len());
        operands
            .iter()
            .find_map(|value| self.values.get(value))
            .cloned()
    }

    fn step_event(
        &mut self,
        i: usize,
        cx: &Cx<'_, '_>,
        watchers: &mut Watchers,
        occurrence: Occurrence,
        events: &[crate::analyzer::semantic::SemanticEvent],
    ) -> Step {
        use crate::analyzer::semantic::{SemanticEffect as Effect, ValueUseKind};
        use brokk_bifrost_rql_api::structural::results::{
            ValueTransferEndpointKind as Endpoint, ValueTransferTag as Tag,
        };
        let analysis = cx.analysis;
        let index = cx.index;
        let cap = cx.cap;
        let effect = occurrence.effect;
        let event = &events[effect];
        let at_effect_target =
            matches!(cx.target, TraceTarget::Effect(point) if point == occurrence);
        let at_target = at_effect_target
            || matches!(cx.target, TraceTarget::Argument { occurrence: point, .. } if point == occurrence);
        let reached =
            |steps, kind| Step::Stop(at_target.then_some(TraceStop::Reached { steps, kind }));
        let opened =
            |steps, reason| Step::Stop(at_target.then_some(TraceStop::Open { steps, reason }));
        if index.omitted.contains(&occurrence)
            && let Some(steps) = self.first_steps(cx.meter)
        {
            return Step::Stop(at_effect_target.then_some(TraceStop::Open {
                steps,
                reason: "macro_expansion_unmodeled",
            }));
        }
        if !matches!(
            event.effect,
            Effect::Assignment { .. } | Effect::ValueFlow { .. }
        ) && index
            .operands
            .get(&occurrence)
            .is_some_and(|operands| operands.iter().any(|value| self.values.contains_key(value)))
        {
            self.consumed = true;
        }
        match &event.effect {
            Effect::Assignment {
                target: binding,
                value,
            } => {
                if let Some((selected, steps)) = &self.slot {
                    let base = Some(selected.binding);
                    if base == Some(*binding)
                        || base.is_some_and(|base| {
                            (syntactic_binding(analysis, *value) == Some(base)
                                || value_heap_path(analysis, index, *value)
                                    .is_some_and(|path| path_is_prefix(path, selected)))
                                && analysis
                                    .sem
                                    .value(*binding)
                                    .is_some_and(|value| value.kind.is_binding())
                        })
                    {
                        return opened(steps.clone(), "heap_binding_rebound_or_escaped");
                    }
                }
                if let Some(mut steps) = self.values.get(value).cloned() {
                    if at_target {
                        return reached(steps, Endpoint::Assigned);
                    }
                    if super::analysis::mapping_is_synthetic(analysis.sem, event.source) {
                        return opened(steps, "transfer_location_missing");
                    }
                    if steps.len() >= cap {
                        return cut(cx, occurrence, steps);
                    }
                    steps.push(TraceStep {
                        occurrence,
                        tag: Tag::Bind,
                    });
                    self.bind(i, watchers, *binding, steps);
                } else if let Some(steps) = self.kill(i, watchers, *binding) {
                    // The binding held the last copy and is overwritten with
                    // nothing having used it: the same kill the tracer applies.
                    if self.values.is_empty() && self.slot.is_none() && !self.consumed {
                        return reached(steps, Endpoint::Killed);
                    }
                }
            }
            Effect::ValueFlow {
                source,
                target: binding,
                kind,
            } => {
                if matches!(kind, ValueFlowKind::AddressOf)
                    && let Some((_, steps)) = &self.slot
                {
                    return opened(steps.clone(), "heap_address_escape");
                }
                if let Some(mut steps) = self.values.get(source).cloned() {
                    let witnessed_assignment = effect
                        .checked_sub(1)
                        .and_then(|previous| events.get(previous))
                        .is_some_and(|event| {
                            matches!(event.effect, Effect::Assignment { target, value } if target == *binding && value == *source)
                        });
                    if !witnessed_assignment
                        && analysis.flow_sources.get(binding).is_some_and(|sources| {
                            sources.iter().any(|(candidate, _)| candidate != source)
                        })
                    {
                        return opened(steps, "ambiguous_value_flow");
                    }
                    if matches!(
                        kind,
                        ValueFlowKind::Transfer(crate::analyzer::semantic::ValueTransfer {
                            kind: crate::analyzer::semantic::TransferKind::Move {
                                invalidation: crate::analyzer::semantic::MoveInvalidation::Unknown
                            },
                            ..
                        })
                    ) {
                        return opened(steps, "move_invalidation_unknown");
                    }
                    if effect_class(&event.effect) != EffectClass::Propagate {
                        return opened(steps, "unsupported_transform");
                    }
                    if super::analysis::mapping_is_synthetic(analysis.sem, event.source) {
                        return opened(steps, "transfer_location_missing");
                    }
                    if steps.len() >= cap {
                        return cut(cx, occurrence, steps);
                    }
                    steps.push(TraceStep {
                        occurrence,
                        tag: Tag::Bind,
                    });
                    self.bind(i, watchers, *binding, steps);
                    if source != binding
                        && matches!(
                            kind,
                            ValueFlowKind::Transfer(crate::analyzer::semantic::ValueTransfer {
                                kind: crate::analyzer::semantic::TransferKind::Move {
                                    invalidation:
                                        crate::analyzer::semantic::MoveInvalidation::Invalidated
                                },
                                ..
                            })
                        )
                    {
                        self.kill(i, watchers, *source);
                    }
                }
            }
            Effect::ValueUse { kind, value } => {
                if let Some(steps) = self.values.get(value).cloned() {
                    match kind {
                        ValueUseKind::Dereference => {
                            if at_target {
                                return reached(steps, Endpoint::Read);
                            }
                        }
                        ValueUseKind::Unbind => {
                            self.kill(i, watchers, *value);
                        }
                    }
                }
            }
            Effect::ProcedureReturn { value: Some(value) } => {
                if let Some(steps) = self.values.get(value).cloned()
                    && at_target
                {
                    return reached(steps, Endpoint::Returned);
                }
            }
            Effect::MemoryStore {
                value, location, ..
            } => {
                if let Some((selected, steps)) = &self.slot {
                    let same =
                        index.heap_paths.get(location).and_then(Option::as_ref) == Some(*selected);
                    if same {
                        let overwritten = steps.clone();
                        self.slot = None;
                        // An exact store to the same slot (same base binding,
                        // same exact path) with no use in between overwrites
                        // the traced write: the heap counterpart of a binding
                        // overwrite.
                        if self.values.is_empty() && !self.consumed {
                            return reached(overwritten, Endpoint::Killed);
                        }
                    } else {
                        return opened(steps.clone(), "ambiguous_heap_write");
                    }
                }
                if let Some(steps) = self.values.get(value).cloned()
                    && at_target
                {
                    return reached(steps, Endpoint::Stored);
                }
                // A traced value that is the base of the written location is
                // consumed as the place the store goes through.
                if at_target
                    && let Some(steps) = index
                        .operands
                        .get(&occurrence)
                        .into_iter()
                        .flatten()
                        .filter(|operand| *operand != value)
                        .find_map(|operand| self.values.get(operand))
                        .cloned()
                {
                    return reached(steps, Endpoint::Stored);
                }
            }
            Effect::Invoke { call_site } => {
                if let Some(call) = analysis.sem.call_site(*call_site) {
                    if let TraceTarget::Argument {
                        occurrence: selected,
                        ordinal,
                    } = cx.target
                        && selected == occurrence
                    {
                        let value = match ordinal {
                            None => call.receiver,
                            Some(index) => call.arguments.get(index as usize).map(|arg| arg.value),
                        };
                        if let Some(steps) =
                            value.and_then(|value| self.values.get(&value).cloned())
                        {
                            return reached(steps, Endpoint::Argument);
                        }
                    }
                    if let Some(steps) = self.values.get(&call.callee).cloned() {
                        return Step::Stop(at_effect_target.then_some(TraceStop::Open {
                            steps,
                            reason: "callable_value_unsupported",
                        }));
                    }
                }
                if let Some((_, steps)) = &self.slot {
                    return Step::Stop(at_effect_target.then(|| TraceStop::Open {
                        steps: steps.clone(),
                        reason: "opaque_call_heap_escape",
                    }));
                }
            }
            Effect::MemoryLoad {
                location, result, ..
            } => {
                if let Some((selected, steps)) = &self.slot {
                    let same =
                        index.heap_paths.get(location).and_then(Option::as_ref) == Some(*selected);
                    let prefix = index
                        .heap_paths
                        .get(location)
                        .and_then(Option::as_ref)
                        .is_some_and(|path| {
                            path.binding == selected.binding
                                && selected.segments.starts_with(&path.segments)
                                && path.segments.len() < selected.segments.len()
                        });
                    if prefix {
                        return Step::Continue;
                    }
                    if !same {
                        return opened(steps.clone(), "ambiguous_heap_read");
                    }
                    // The slot is read: its write is used.
                    self.consumed = true;
                    if at_target {
                        return reached(steps.clone(), Endpoint::Read);
                    }
                    if super::analysis::mapping_is_synthetic(analysis.sem, event.source) {
                        return opened(steps.clone(), "transfer_location_missing");
                    }
                    if steps.len() >= cap {
                        return cut(cx, occurrence, steps.clone());
                    }
                    let mut steps = steps.clone();
                    steps.push(TraceStep {
                        occurrence,
                        tag: Tag::Read,
                    });
                    let result = *result;
                    self.bind(i, watchers, result, steps);
                } else if let Some(steps) = index
                    .operands
                    .get(&occurrence)
                    .and_then(|operands| self.steps_among(cx.meter, operands))
                    && at_target
                {
                    return reached(steps, Endpoint::Read);
                }
            }
            Effect::MemoryInterference => {
                if let Some((_, steps)) = &self.slot {
                    return opened(steps.clone(), "heap_interference");
                }
            }
            Effect::Gap { gap } => {
                if let Some((_, steps)) = &self.slot {
                    return opened(steps.clone(), "unmodeled_effect");
                }
                let steps = match index.gaps.get(gap) {
                    Some(scope) if !scope.global => self.steps_among(cx.meter, &scope.values),
                    _ => self.first_steps(cx.meter),
                };
                if let Some(steps) = steps {
                    return opened(steps, "unmodeled_effect");
                }
            }
            Effect::AggregateInitializer { .. }
            | Effect::Synchronization { .. }
            | Effect::CallableCreation { .. }
            | Effect::CallableReference { .. }
            | Effect::CaptureBind { .. }
            | Effect::Throw { .. }
            | Effect::AsyncSuspend { .. } => {
                if let Some((_, steps)) = &self.slot {
                    return opened(steps.clone(), "heap_escape_or_unmodeled_effect");
                }
                if let Some(steps) = index
                    .operands
                    .get(&occurrence)
                    .and_then(|operands| self.steps_among(cx.meter, operands))
                {
                    return opened(steps, "unsupported_transform");
                }
            }
            // The procedure ends with a traced value never used: its scope is
            // over and nothing consumed it.
            Effect::NormalExit | Effect::ExceptionalExit => {
                if self.slot.is_none()
                    && !self.consumed
                    && let Some(steps) = self.first_steps(cx.meter)
                {
                    return reached(steps, Endpoint::Killed);
                }
            }
            Effect::Entry
            | Effect::Allocation { .. }
            | Effect::CallContinuation { .. }
            | Effect::ProcedureReturn { value: None }
            | Effect::AsyncResume { .. } => {}
        }
        Step::Continue
    }

    /// Facts attached to a point's end, in the order the single-source tracer
    /// applied them. `next` is the path's following point, if any.
    fn step_point(
        &mut self,
        cx: &Cx<'_, '_>,
        cancel: &super::CancellationToken,
        point: crate::analyzer::semantic::ProgramPointId,
        next: Option<crate::analyzer::semantic::ProgramPointId>,
    ) -> Option<Step> {
        use brokk_bifrost_rql_api::structural::results::ValueTransferEndpointKind as Endpoint;
        let analysis = cx.analysis;
        let index = cx.index;
        if let Some(&guard) = index.opaque_guard_at.get(&point)
            && let Some(steps) = self.first_steps(cx.meter)
        {
            return Some(Step::Stop(
                matches!(cx.target, TraceTarget::Guard(selected) if selected == guard).then_some(
                    TraceStop::Open {
                        steps,
                        reason: "opaque_guard",
                    },
                ),
            ));
        }
        if let TraceTarget::Guard(guard) = cx.target
            && analysis
                .sem
                .guard_fact(guard)
                .is_some_and(|guard| guard.point == point)
            && let Some(steps) = index
                .guard_operands
                .get(&guard)
                .and_then(|operands| self.steps_among(cx.meter, operands))
        {
            return Some(Step::Stop(Some(TraceStop::Reached {
                steps,
                kind: Endpoint::BranchTest,
            })));
        }
        if index.opaque_switches.contains(&point)
            && let Some(steps) = self.first_steps(cx.meter)
        {
            return Some(Step::Stop(
                matches!(cx.target, TraceTarget::Switch(selected) if selected == point).then_some(
                    TraceStop::Open {
                        steps,
                        reason: "opaque_switch",
                    },
                ),
            ));
        }
        if let TraceTarget::Switch(selected) = cx.target
            && selected == point
            && let Some(steps) = index
                .switch_operands
                .get(&point)
                .and_then(|operands| self.steps_among(cx.meter, operands))
        {
            return Some(Step::Stop(Some(TraceStop::Reached {
                steps,
                kind: Endpoint::BranchTest,
            })));
        }
        if let Some(steps) = self.lifetime_steps(cx.meter, index, point, next, cx.target) {
            return Some(Step::Stop(
                matches!(cx.target, TraceTarget::Lifetime(selected) if selected == point)
                    .then_some(TraceStop::Open {
                        steps,
                        reason: "lifetime_change_unmodeled",
                    }),
            ));
        }
        if matches!(cx.target, TraceTarget::Recurrence(selected) if selected == point) {
            if let Some(steps) = self
                .values
                .iter()
                .filter(|(value, _)| {
                    analysis
                        .sem
                        .value(**value)
                        .is_some_and(|value| value.kind.is_binding())
                        && recurrence_preserves_binding(
                            analysis, index, cx.meter, point, **value, cancel,
                        )
                })
                .min_by_key(|(value, _)| value.index())
                .map(|(_, steps)| steps.clone())
            {
                return Some(Step::Stop(Some(TraceStop::Recurrence { steps })));
            }
            if cancel.is_cancelled() {
                return None;
            }
            cx.meter.step(self.values.len());
            if let Some(steps) = self
                .values
                .iter()
                .filter(|(value, _)| {
                    analysis
                        .sem
                        .value(**value)
                        .is_some_and(|value| value.kind.is_binding())
                })
                .min_by_key(|(value, _)| value.index())
                .map(|(_, steps)| steps.clone())
            {
                return Some(Step::Stop(Some(TraceStop::Open {
                    steps,
                    reason: "loop_recurrence_unproven",
                })));
            }
        }
        None
    }

    /// The steps of the traced value a lifetime fact at this point can affect.
    /// Facts about other places leave this trace intact. An edge fact applies
    /// only when the path takes that edge, or ends here at its own target.
    fn lifetime_steps(
        &self,
        meter: &Meter,
        index: &ConsumerIndex,
        point: crate::analyzer::semantic::ProgramPointId,
        next: Option<crate::analyzer::semantic::ProgramPointId>,
        target: TraceTarget,
    ) -> Option<Vec<TraceStep>> {
        let facts = index.lifetime_at.get(&point)?;
        meter.step(facts.len());
        for fact in facts {
            if let Some(edge_to) = fact.edge_to {
                let traversed = match next {
                    Some(next) => next == edge_to,
                    None => matches!(target, TraceTarget::Lifetime(selected) if selected == point),
                };
                if !traversed {
                    continue;
                }
            }
            if fact.global {
                if let Some(steps) = self.first_steps(meter) {
                    return Some(steps);
                }
                continue;
            }
            if let Some(steps) = self.steps_among(meter, &fact.values) {
                return Some(steps);
            }
            if let Some((selected, steps)) = &self.slot
                && (fact.memory || fact.values.contains(&selected.binding))
            {
                return Some(steps.clone());
            }
        }
        None
    }
}

/// Replay one family's ordered skeleton once for every source it can hold.
/// Work is the path plus one unit per source an event or point fact can
/// affect, never a replay per source. A source stopped before the target
/// yields nothing: its earlier uncertainty is witnessed by that target's own
/// family, so the row never inherits guards after its open endpoint.
#[allow(clippy::too_many_arguments)]
pub(super) fn trace_family(
    analysis: &super::analysis::ProcedureAnalysis<'_>,
    index: &ConsumerIndex,
    set: &SourceSet,
    path: &[crate::analyzer::semantic::ProgramPointId],
    target: TraceTarget,
    cap: usize,
    cancel: &super::CancellationToken,
    work: &mut usize,
    limit: usize,
) -> FamilyTrace {
    let meter = Meter::new(*work, limit);
    let trace = replay_family(analysis, index, set, path, target, cap, cancel, &meter);
    #[cfg(test)]
    REPLAY_WORK_FOR_TEST.with(|total| total.set(total.get() + meter.spent.get() - *work));
    *work = meter.spent.get();
    trace
}

#[allow(clippy::too_many_arguments)]
fn replay_family(
    analysis: &super::analysis::ProcedureAnalysis<'_>,
    index: &ConsumerIndex,
    set: &SourceSet,
    path: &[crate::analyzer::semantic::ProgramPointId],
    target: TraceTarget,
    cap: usize,
    cancel: &super::CancellationToken,
    meter: &Meter,
) -> FamilyTrace {
    use crate::analyzer::semantic::SemanticEffect as Effect;
    let cx = Cx {
        analysis,
        index,
        target,
        cap,
        meter,
    };
    let entry = analysis.control.entry_point();
    let mut out: Vec<(usize, TraceStop)> = Vec::new();
    let mut lives: std::collections::HashMap<usize, Live<'_>> = std::collections::HashMap::new();
    let mut watchers = Watchers::default();
    for &i in &set.inputs {
        let Some(Source::Input { value }) = set.sources[i] else {
            unreachable!("input index names an input source")
        };
        let mut live = Live::new(Source::Input { value });
        live.active = true;
        live.bind(i, &mut watchers, value, Vec::new());
        lives.insert(i, live);
    }
    for point in path {
        for &i in set.by_point.get(point).into_iter().flatten() {
            lives
                .entry(i)
                .or_insert_with(|| Live::new(set.sources[i].expect("indexed source")));
        }
    }
    meter.step(path.len() + lives.len());
    if meter.exhausted() {
        return FamilyTrace::Cut;
    }
    if analysis.reaching.is_none() {
        // Without reaching definitions nothing is proved absent: the
        // selected source itself reports the refusal.
        for (i, live) in &lives {
            let selected = match live.source {
                Source::Input { .. } => {
                    matches!(target, TraceTarget::Lifetime(point) if point == entry)
                }
                Source::LocalWrite { occurrence, .. } | Source::MemoryWrite { occurrence, .. } => {
                    matches!(target, TraceTarget::AfterSource(point) if point == occurrence)
                }
            };
            if selected {
                out.push((
                    *i,
                    TraceStop::Open {
                        steps: Vec::new(),
                        reason: "reaching_definitions_refused",
                    },
                ));
            }
        }
        out.sort_by_key(|(i, _)| *i);
        return FamilyTrace::Done(out);
    }
    let mut remaining = lives.len();
    let mut slot_list: Vec<usize> = Vec::new();
    let mut escape_seen = false;
    let mut affected: Vec<usize> = Vec::new();
    for (position, &point) in path.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        if cancel.is_cancelled() {
            return FamilyTrace::Cancelled;
        }
        let Some(row) = analysis.sem.point(point) else {
            break;
        };
        for (effect, event) in row.events.iter().enumerate() {
            if effect % 256 == 255 && cancel.is_cancelled() {
                return FamilyTrace::Cancelled;
            }
            let occurrence = Occurrence { point, effect };
            // Writes the path has not reached yet only learn whether a heap
            // slot was shared or escaped before their selected store.
            if heap_prior_escape_effect(&event.effect) {
                escape_seen = true;
            }
            if let Effect::Assignment {
                target: binding,
                value,
            } = event.effect
                && !set.mem_by_binding.is_empty()
            {
                let bound = syntactic_binding(analysis, value);
                let path_value = value_heap_path(analysis, index, value);
                for key in [bound, path_value.map(|path| path.binding)]
                    .into_iter()
                    .flatten()
                {
                    meter.step(set.mem_by_binding.get(&key).map_or(0, Vec::len));
                    for i in set.mem_by_binding.get(&key).into_iter().flatten() {
                        let Some(live) = lives.get_mut(i) else {
                            continue;
                        };
                        let Source::MemoryWrite { location, .. } = live.source else {
                            continue;
                        };
                        if live.active || live.done {
                            continue;
                        }
                        let Some(heap) = index.heap_paths.get(&location).and_then(Option::as_ref)
                        else {
                            continue;
                        };
                        if binding != heap.binding
                            && analysis
                                .sem
                                .value(binding)
                                .is_some_and(|value| value.kind.is_binding())
                            && (bound == Some(heap.binding)
                                || path_value.is_some_and(|path| path_is_prefix(path, heap)))
                        {
                            live.preescaped = true;
                        }
                    }
                }
            }
            affected.clear();
            let omitted = index.omitted.contains(&occurrence);
            let unscoped_gap = matches!(event.effect, Effect::Gap { gap }
                if index.gaps.get(&gap).is_none_or(|scope| scope.global));
            if omitted
                || unscoped_gap
                || matches!(event.effect, Effect::NormalExit | Effect::ExceptionalExit)
            {
                meter.step(lives.len());
                affected.extend(
                    lives
                        .iter()
                        .filter(|(_, live)| live.active && !live.done)
                        .map(|(i, _)| *i),
                );
            } else {
                for value in index.operands.get(&occurrence).into_iter().flatten() {
                    affected.extend(watchers.by_value.get(value).into_iter().flatten().copied());
                }
                if let Effect::Assignment { target, .. } | Effect::ValueFlow { target, .. } =
                    event.effect
                {
                    affected.extend(
                        watchers
                            .by_value
                            .get(&target)
                            .into_iter()
                            .flatten()
                            .copied(),
                    );
                }
                if let Effect::Gap { gap } = event.effect
                    && let Some(scope) = index.gaps.get(&gap)
                {
                    for value in &scope.values {
                        affected
                            .extend(watchers.by_value.get(value).into_iter().flatten().copied());
                    }
                }
                if matches!(
                    event.effect,
                    Effect::Gap { .. }
                        | Effect::Assignment { .. }
                        | Effect::ValueFlow {
                            kind: ValueFlowKind::AddressOf,
                            ..
                        }
                        | Effect::MemoryStore { .. }
                        | Effect::MemoryLoad { .. }
                        | Effect::Invoke { .. }
                        | Effect::MemoryInterference
                        | Effect::AggregateInitializer { .. }
                        | Effect::Synchronization { .. }
                        | Effect::CallableCreation { .. }
                        | Effect::CallableReference { .. }
                        | Effect::CaptureBind { .. }
                        | Effect::Throw { .. }
                        | Effect::AsyncSuspend { .. }
                ) {
                    slot_list.retain(|i| {
                        lives
                            .get(i)
                            .is_some_and(|live| !live.done && live.slot.is_some())
                    });
                    affected.extend(slot_list.iter().copied());
                }
            }
            meter.step(affected.len() + slot_list.len());
            affected.sort_unstable();
            affected.dedup();
            if meter.exhausted() {
                return FamilyTrace::Cut;
            }
            for &i in &affected {
                let live = lives.get_mut(&i).expect("watched source");
                if !live.active || live.done {
                    continue;
                }
                let step = live.step_event(i, &cx, &mut watchers, occurrence, &row.events);
                if meter.exhausted() {
                    return FamilyTrace::Cut;
                }
                match step {
                    Step::Continue => {
                        if live.values.is_empty() && live.slot.is_none() {
                            finish(&mut lives, &mut remaining, &mut out, i, None);
                        }
                    }
                    Step::Stop(stop) => finish(&mut lives, &mut remaining, &mut out, i, stop),
                }
            }
            meter.step(std::mem::take(&mut watchers.retained_steps));
            if meter.exhausted() {
                return FamilyTrace::Cut;
            }
            // Activation: the selected write has now executed on this route.
            let activated = set
                .by_occurrence
                .get(&occurrence)
                .map_or(&[][..], Vec::as_slice);
            meter.step(activated.len());
            for &i in activated {
                let outcome = 'activate: {
                    let Some(live) = lives.get_mut(&i) else {
                        break 'activate None;
                    };
                    if live.active || live.done {
                        break 'activate None;
                    }
                    let (selected, binding, ambiguous, heap_location) = match live.source {
                        Source::LocalWrite {
                            occurrence: selected,
                            binding,
                            ambiguous_pattern,
                            ..
                        } => (selected, Some(binding), ambiguous_pattern, None),
                        Source::MemoryWrite {
                            occurrence: selected,
                            location,
                            ..
                        } => (selected, None, false, Some(location)),
                        Source::Input { .. } => break 'activate None,
                    };
                    if selected != occurrence {
                        break 'activate None;
                    }
                    let after_source =
                        matches!(target, TraceTarget::AfterSource(point) if point == selected);
                    if ambiguous {
                        break 'activate Some(after_source.then_some(TraceStop::Open {
                            steps: Vec::new(),
                            reason: "pattern_binding",
                        }));
                    }
                    if let Some(location) = heap_location {
                        let heap = index.heap_paths.get(&location).and_then(Option::as_ref);
                        let escaped = live.preescaped || escape_seen;
                        let Some(heap) = heap.filter(|_| !escaped) else {
                            break 'activate Some(after_source.then_some(TraceStop::Open {
                                steps: Vec::new(),
                                reason: if escaped {
                                    "heap_prior_escape"
                                } else {
                                    "heap_place_unrepresentable"
                                },
                            }));
                        };
                        live.slot = Some((heap, Vec::new()));
                        slot_list.push(i);
                    }
                    live.active = true;
                    if let Some(binding) = binding {
                        live.bind(i, &mut watchers, binding, Vec::new());
                    }
                    if after_source
                        && analysis
                            .region_of
                            .get(point.index())
                            .copied()
                            .flatten()
                            .is_some()
                    {
                        break 'activate Some(Some(TraceStop::Open {
                            steps: Vec::new(),
                            reason: "loop_carried_unmodeled",
                        }));
                    }
                    None
                };
                if let Some(stop) = outcome {
                    finish(&mut lives, &mut remaining, &mut out, i, stop);
                }
            }
        }
        // A branch test or switch on a traced value uses it.
        for guard in index.guards_at.get(&point).into_iter().flatten() {
            for value in index.guard_operands.get(guard).into_iter().flatten() {
                meter.step(1 + watchers.by_value.get(value).map_or(0, Vec::len));
                for i in watchers.by_value.get(value).into_iter().flatten() {
                    if let Some(live) = lives.get_mut(i) {
                        live.consumed = true;
                    }
                }
            }
        }
        for value in index.switch_operands.get(&point).into_iter().flatten() {
            meter.step(1 + watchers.by_value.get(value).map_or(0, Vec::len));
            for i in watchers.by_value.get(value).into_iter().flatten() {
                if let Some(live) = lives.get_mut(i) {
                    live.consumed = true;
                }
            }
        }
        // Point-level facts: sources they can affect are found by value, and a
        // global fact visits every live source.
        let next = path.get(position + 1).copied();
        let mut candidates: Vec<usize> = Vec::new();
        let every = index.opaque_guard_at.contains_key(&point)
            || index.opaque_switches.contains(&point)
            || matches!(target, TraceTarget::Recurrence(selected) if selected == point)
            || index
                .lifetime_at
                .get(&point)
                .is_some_and(|facts| facts.iter().any(|fact| fact.global));
        if every {
            meter.step(lives.len());
            candidates.extend(
                lives
                    .iter()
                    .filter(|(_, live)| live.active && !live.done)
                    .map(|(i, _)| *i),
            );
        } else {
            let mut by_values = |operands: &[crate::analyzer::semantic::ValueId]| {
                for value in operands {
                    meter.step(1 + watchers.by_value.get(value).map_or(0, Vec::len));
                    candidates.extend(watchers.by_value.get(value).into_iter().flatten().copied());
                }
            };
            if let TraceTarget::Guard(guard) = target
                && analysis
                    .sem
                    .guard_fact(guard)
                    .is_some_and(|guard| guard.point == point)
                && let Some(operands) = index.guard_operands.get(&guard)
            {
                by_values(operands);
            }
            if matches!(target, TraceTarget::Switch(selected) if selected == point)
                && let Some(operands) = index.switch_operands.get(&point)
            {
                by_values(operands);
            }
            for fact in index.lifetime_at.get(&point).into_iter().flatten() {
                by_values(&fact.values);
            }
            if index.lifetime_at.contains_key(&point) {
                slot_list.retain(|i| {
                    lives
                        .get(i)
                        .is_some_and(|live| !live.done && live.slot.is_some())
                });
                candidates.extend(slot_list.iter().copied());
            }
        }
        meter.step(candidates.len());
        candidates.sort_unstable();
        candidates.dedup();
        if meter.exhausted() {
            return FamilyTrace::Cut;
        }
        for i in candidates {
            let live = lives.get_mut(&i).expect("candidate source");
            if !live.active || live.done {
                continue;
            }
            let step = live.step_point(&cx, cancel, point, next);
            if meter.exhausted() {
                return FamilyTrace::Cut;
            }
            if let Some(step) = step {
                if let Step::Stop(stop) = step {
                    finish(&mut lives, &mut remaining, &mut out, i, stop);
                }
            } else if cancel.is_cancelled() {
                return FamilyTrace::Cancelled;
            }
        }
    }
    out.sort_by_key(|(i, _)| *i);
    FamilyTrace::Done(out)
}

/// A cyclic SCC is a loop fact, not another enumerated route. Only a binding
/// that survives every modeled effect in the SCC can recur at its entry.
fn recurrence_preserves_binding(
    analysis: &super::analysis::ProcedureAnalysis<'_>,
    index: &ConsumerIndex,
    meter: &Meter,
    point: crate::analyzer::semantic::ProgramPointId,
    binding: crate::analyzer::semantic::ValueId,
    cancel: &super::CancellationToken,
) -> bool {
    use crate::analyzer::semantic::{SemanticEffect as Effect, TransferKind, ValueUseKind};
    let Some(region_index) = analysis.region_of.get(point.index()).copied().flatten() else {
        return false;
    };
    let region = &analysis.regions.regions[region_index];
    // The lifetime facts of each loop are indexed once per procedure; only the
    // loop's own members are scanned here, and every one is charged.
    if (region.back_edges.is_empty() && !region.has_self_loop)
        || index.region_lifetime_blocked[region_index]
        || index.region_moves.contains(&(binding, region_index))
    {
        return false;
    }
    for member in &region.members {
        if cancel.is_cancelled() {
            return false;
        }
        let Some(row) = analysis.sem.point(*member) else {
            return false;
        };
        if !meter.step(1 + row.events.len()) {
            return false;
        }
        for event in &row.events {
            match &event.effect {
                Effect::Assignment { target, .. } if *target == binding => return false,
                Effect::ValueFlow { target, .. } if *target == binding => return false,
                Effect::ValueFlow {
                    source,
                    kind: ValueFlowKind::AddressOf,
                    ..
                } if *source == binding => return false,
                Effect::ValueFlow {
                    source,
                    kind: ValueFlowKind::Transfer(transfer),
                    ..
                } if *source == binding
                    && !matches!(
                        transfer.kind,
                        TransferKind::Copy | TransferKind::AggregateCopy
                    ) =>
                {
                    return false;
                }
                Effect::ValueUse {
                    kind: ValueUseKind::Unbind,
                    value,
                } if *value == binding => return false,
                Effect::Invoke { .. }
                | Effect::CaptureBind { .. }
                | Effect::CallableCreation { .. }
                | Effect::CallableReference { .. }
                | Effect::MemoryStore { .. }
                | Effect::Synchronization { .. }
                | Effect::Gap { .. }
                | Effect::MemoryInterference
                | Effect::AsyncSuspend { .. } => return false,
                _ => {}
            }
        }
    }
    true
}

/// The write ports of the procedure: its classified write events, which for
/// the `write` port already include the `let` writes and exclude the stores
/// that only expand an aggregate copy (the summary shapes them with
/// `events::shape_write_port_events`).
pub(super) fn write_sources(
    analysis: &super::analysis::ProcedureAnalysis<'_>,
    cancel: &super::CancellationToken,
) -> Option<Vec<Source>> {
    use crate::analyzer::semantic::SemanticEffect as Effect;
    let mut sources = Vec::new();
    for event in &analysis.events {
        if cancel.is_cancelled() {
            return None;
        }
        // A write on no live route has no route to witness it.
        if event.kind != super::GuardedPathEventKind::Write || !analysis.control.live(event.point) {
            continue;
        }
        let occurrence = Occurrence {
            point: event.point,
            effect: event.index,
        };
        let effect = &analysis
            .sem
            .point(event.point)
            .expect("classified event point")
            .events[event.index]
            .effect;
        // A destructuring or by-reference binder is an open port.
        let ambiguous_pattern = event
            .opens
            .iter()
            .any(|(_, detail)| detail.starts_with(super::events::PATTERN_BINDING));
        let local = |binding, value| Source::LocalWrite {
            occurrence,
            binding,
            value,
            ambiguous_pattern,
        };
        sources.push(match effect {
            Effect::Assignment { target, value } => local(*target, *value),
            Effect::ValueFlow { source, target, .. } => local(*target, *source),
            Effect::MemoryLoad { result, .. }
            | Effect::CallableCreation { result, .. }
            | Effect::CallableReference { result, .. }
            | Effect::AsyncResume {
                result: Some(result),
                ..
            } => local(*result, *result),
            Effect::MemoryStore {
                location, value, ..
            } => Source::MemoryWrite {
                occurrence,
                location: *location,
                value: *value,
            },
            Effect::AsyncResume { result: None, .. }
            | Effect::Entry
            | Effect::NormalExit
            | Effect::ExceptionalExit
            | Effect::AggregateInitializer { .. }
            | Effect::ValueUse { .. }
            | Effect::Allocation { .. }
            | Effect::Synchronization { .. }
            | Effect::CaptureBind { .. }
            | Effect::Invoke { .. }
            | Effect::CallContinuation { .. }
            | Effect::ProcedureReturn { .. }
            | Effect::Throw { .. }
            | Effect::AsyncSuspend { .. }
            | Effect::Gap { .. }
            | Effect::MemoryInterference => {
                unreachable!("a write event has a write effect")
            }
        });
    }
    Some(sources)
}

/// The source a call's one normal result is. It exists once the call's normal
/// continuation has executed, so a trace of it never follows the exceptional
/// path, where no result was made. `Err` says why the result cannot be traced.
pub(super) fn call_result_source(
    sem: &crate::analyzer::semantic::ProcedureSemantics,
    call: crate::analyzer::semantic::CallSiteId,
) -> Result<Source, &'static str> {
    use crate::analyzer::semantic::{CallContinuationKind, CallInvocationMode, SemanticEffect};
    let call = sem
        .call_site(call)
        .ok_or("the call site is not in the procedure")?;
    if call.invocation_mode != CallInvocationMode::Ordinary {
        return Err("the call is detached, so it has no result at its site");
    }
    if !call.normal_results.is_empty() {
        return Err("the call has several results");
    }
    let result = call.result.ok_or("the call has no result value")?;
    let point = call
        .normal_continuation
        .target()
        .ok_or("the call has no normal continuation")?;
    let effect = sem
        .point(point)
        .and_then(|row| {
            row.events.iter().position(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::CallContinuation {
                        call_site,
                        kind: CallContinuationKind::Normal,
                    } if call_site == call.id
                )
            })
        })
        .ok_or("the normal continuation does not record the call")?;
    Ok(Source::LocalWrite {
        occurrence: Occurrence { point, effect },
        binding: result,
        value: result,
        ambiguous_pattern: false,
    })
}

/// The exact value operands of each effect, indexed independently of the
/// purpose-limited uses and reads indexes. Global barriers are inspected from
/// the ordered skeleton even when they name no current value.
pub(super) struct ConsumerIndex {
    pub(super) values:
        std::collections::HashMap<crate::analyzer::semantic::ValueId, Vec<Occurrence>>,
    pub(super) guards: std::collections::HashMap<
        crate::analyzer::semantic::ValueId,
        Vec<crate::analyzer::semantic::GuardId>,
    >,
    pub(super) opaque_guards: Vec<crate::analyzer::semantic::GuardId>,
    pub(super) switches: std::collections::HashMap<
        crate::analyzer::semantic::ValueId,
        Vec<crate::analyzer::semantic::ProgramPointId>,
    >,
    pub(super) opaque_switches:
        std::collections::HashSet<crate::analyzer::semantic::ProgramPointId>,
    /// Every point a lifetime fact names, sorted, including both ends of an
    /// edge fact. It fixes target ordinals, not which facts matter.
    pub(super) lifetime_points: Vec<crate::analyzer::semantic::ProgramPointId>,
    /// Lifetime and move facts can change a place without a SemanticEffect.
    /// Each is keyed by the values it can affect and applies at the point where
    /// a trace stops: an edge fact at the edge's source.
    lifetime_at:
        std::collections::HashMap<crate::analyzer::semantic::ProgramPointId, Vec<LifetimeFact>>,
    /// The value operands of each effect, sorted by value index.
    pub(super) operands:
        std::collections::HashMap<Occurrence, Vec<crate::analyzer::semantic::ValueId>>,
    /// The guards decided at each point.
    guards_at: std::collections::HashMap<
        crate::analyzer::semantic::ProgramPointId,
        Vec<crate::analyzer::semantic::GuardId>,
    >,
    pub(super) guard_operands: std::collections::HashMap<
        crate::analyzer::semantic::GuardId,
        Vec<crate::analyzer::semantic::ValueId>,
    >,
    pub(super) switch_operands: std::collections::HashMap<
        crate::analyzer::semantic::ProgramPointId,
        Vec<crate::analyzer::semantic::ValueId>,
    >,
    /// The first opaque guard at each point.
    opaque_guard_at: std::collections::HashMap<
        crate::analyzer::semantic::ProgramPointId,
        crate::analyzer::semantic::GuardId,
    >,
    /// Per loop (SCC): a drop, incomplete or scope-end fact lies in it.
    region_lifetime_blocked: Vec<bool>,
    /// A move out of a value inside a loop.
    region_moves: std::collections::HashSet<(crate::analyzer::semantic::ValueId, usize)>,
    /// Effects the producer reports inside an expansion it did not model.
    omitted: std::collections::HashSet<Occurrence>,
    /// The values each gap is about. A gap with no entry, or without a bound
    /// on its inputs, may affect any trace.
    gaps: std::collections::HashMap<crate::analyzer::semantic::SemanticGapId, GapScope>,
    heap_paths:
        std::collections::HashMap<crate::analyzer::semantic::MemoryLocationId, Option<HeapPath>>,
    loads: std::collections::HashMap<
        crate::analyzer::semantic::ValueId,
        Option<crate::analyzer::semantic::MemoryLocationId>,
    >,
}

/// The values one gap is known to be about, expanded to its cleanup owners.
struct GapScope {
    values: Vec<crate::analyzer::semantic::ValueId>,
    /// The gap may affect any trace.
    global: bool,
}

/// One storage-lifetime fact and the traced values it can affect. A fact
/// about a place that resolves to no binding, or about the whole procedure,
/// is global: it may affect any trace.
struct LifetimeFact {
    values: Vec<crate::analyzer::semantic::ValueId>,
    global: bool,
    /// A projected location can also affect a heap slot trace.
    memory: bool,
    edge_to: Option<crate::analyzer::semantic::ProgramPointId>,
}

impl ConsumerIndex {
    /// The points at which a lifetime fact can affect a trace of the `seen`
    /// values or of a heap slot based at `heap_bindings`, and the points a
    /// fold must keep distinct so those facts stay witnessed.
    pub(super) fn relevant_lifetime<S: std::hash::BuildHasher>(
        &self,
        seen: &std::collections::HashSet<crate::analyzer::semantic::ValueId, S>,
        heap_bindings: &std::collections::HashSet<crate::analyzer::semantic::ValueId, S>,
        heap_source: bool,
    ) -> (
        Vec<crate::analyzer::semantic::ProgramPointId>,
        Vec<crate::analyzer::semantic::ProgramPointId>,
    ) {
        let mut targets = Vec::new();
        let mut blockers = Vec::new();
        for (point, facts) in &self.lifetime_at {
            for fact in facts {
                let relevant = fact.global
                    || fact.values.iter().any(|value| seen.contains(value))
                    || (heap_source
                        && (fact.memory
                            || fact
                                .values
                                .iter()
                                .any(|value| heap_bindings.contains(value))));
                if relevant {
                    targets.push(*point);
                    blockers.push(*point);
                    blockers.extend(fact.edge_to);
                }
            }
        }
        targets.sort_by_key(|point| point.index());
        targets.dedup();
        blockers.sort_by_key(|point| point.index());
        blockers.dedup();
        (targets, blockers)
    }

    /// Whether a gap can stop a trace of the `seen` values, or of a heap slot.
    pub(super) fn gap_relevant<S: std::hash::BuildHasher>(
        &self,
        gap: crate::analyzer::semantic::SemanticGapId,
        seen: &std::collections::HashSet<crate::analyzer::semantic::ValueId, S>,
        heap_source: bool,
    ) -> bool {
        heap_source
            || self
                .gaps
                .get(&gap)
                .is_none_or(|scope| scope.global || scope.values.iter().any(|v| seen.contains(v)))
    }

    /// The binding a selected heap write's slot is based at.
    pub(super) fn heap_binding(
        &self,
        location: crate::analyzer::semantic::MemoryLocationId,
    ) -> Option<crate::analyzer::semantic::ValueId> {
        self.heap_paths
            .get(&location)
            .and_then(Option::as_ref)
            .map(|path| path.binding)
    }

    pub(super) fn named_field_path(
        &self,
        location: crate::analyzer::semantic::MemoryLocationId,
    ) -> bool {
        self.heap_paths
            .get(&location)
            .and_then(Option::as_ref)
            .is_some_and(|path| {
                path.segments
                    .iter()
                    .all(|segment| matches!(segment, HeapSegment::Field { named: true, .. }))
            })
    }

    pub(super) fn field_path(
        &self,
        location: crate::analyzer::semantic::MemoryLocationId,
    ) -> Option<Vec<String>> {
        let path = self.heap_paths.get(&location)?.as_ref()?;
        path.segments
            .iter()
            .map(|segment| match segment {
                HeapSegment::Field { name, .. } | HeapSegment::Property(name) => Some(name.clone()),
                HeapSegment::Index(_) => None,
            })
            .collect()
    }

    pub(super) fn build(
        analysis: &super::analysis::ProcedureAnalysis<'_>,
        cancel: &super::CancellationToken,
    ) -> Option<Self> {
        use crate::analyzer::semantic::SemanticEffect;
        let sem = analysis.sem;
        let mut values: std::collections::HashMap<_, Vec<_>> = std::collections::HashMap::new();
        for point in sem.points() {
            if cancel.is_cancelled() {
                return None;
            }
            for (effect_index, event) in point.events.iter().enumerate() {
                let occurrence = Occurrence {
                    point: point.id,
                    effect: effect_index,
                };
                let mut add = |value| values.entry(value).or_default().push(occurrence);
                match &event.effect {
                    SemanticEffect::Assignment { value, .. }
                    | SemanticEffect::AggregateInitializer { value, .. }
                    | SemanticEffect::ValueUse { value, .. }
                    | SemanticEffect::MemoryStore { value, .. }
                    | SemanticEffect::ValueFlow { source: value, .. } => add(*value),
                    SemanticEffect::ProcedureReturn { value }
                    | SemanticEffect::Throw { value }
                    | SemanticEffect::AsyncSuspend { awaited: value, .. } => {
                        if let Some(value) = value {
                            add(*value);
                        }
                    }
                    SemanticEffect::Synchronization {
                        subject, payload, ..
                    } => {
                        add(*subject);
                        match payload {
                            Some(crate::analyzer::semantic::SynchronizationPayload::Send {
                                value,
                                ..
                            }) => add(*value),
                            Some(crate::analyzer::semantic::SynchronizationPayload::Receive {
                                ..
                            })
                            | None => {}
                        }
                    }
                    SemanticEffect::Invoke { call_site } => {
                        if let Some(call) = sem.call_site(*call_site) {
                            add(call.callee);
                            if let Some(receiver) = call.receiver {
                                add(receiver);
                            }
                            for argument in call.arguments.iter() {
                                add(argument.value);
                            }
                        }
                    }
                    SemanticEffect::CaptureBind { capture } => {
                        if let Some(capture) = sem.capture(*capture) {
                            match capture.captured {
                                crate::analyzer::semantic::CaptureSource::Value(value) => {
                                    add(value)
                                }
                                crate::analyzer::semantic::CaptureSource::Location(location) => {
                                    if let Some(location) = sem.memory_location(location) {
                                        for value in location.kind.used_values() {
                                            add(value);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    SemanticEffect::CallableCreation { callable, .. }
                    | SemanticEffect::CallableReference { callable, .. } => {
                        if let Some(receiver) = callable.bound_receiver {
                            add(receiver);
                        }
                    }
                    SemanticEffect::Entry
                    | SemanticEffect::NormalExit
                    | SemanticEffect::ExceptionalExit
                    | SemanticEffect::Allocation { .. }
                    | SemanticEffect::MemoryLoad { .. }
                    | SemanticEffect::CallContinuation { .. }
                    | SemanticEffect::AsyncResume { .. }
                    | SemanticEffect::Gap { .. }
                    | SemanticEffect::MemoryInterference => {}
                }
                match &event.effect {
                    SemanticEffect::MemoryLoad { location, .. }
                    | SemanticEffect::MemoryStore { location, .. } => {
                        if let Some(location) = sem.memory_location(*location) {
                            for value in location.kind.used_values() {
                                add(value);
                            }
                        }
                    }
                    SemanticEffect::Entry
                    | SemanticEffect::NormalExit
                    | SemanticEffect::ExceptionalExit
                    | SemanticEffect::Assignment { .. }
                    | SemanticEffect::AggregateInitializer { .. }
                    | SemanticEffect::ValueFlow { .. }
                    | SemanticEffect::ValueUse { .. }
                    | SemanticEffect::Allocation { .. }
                    | SemanticEffect::Synchronization { .. }
                    | SemanticEffect::CallableCreation { .. }
                    | SemanticEffect::CallableReference { .. }
                    | SemanticEffect::CaptureBind { .. }
                    | SemanticEffect::Invoke { .. }
                    | SemanticEffect::CallContinuation { .. }
                    | SemanticEffect::ProcedureReturn { .. }
                    | SemanticEffect::Throw { .. }
                    | SemanticEffect::AsyncSuspend { .. }
                    | SemanticEffect::AsyncResume { .. }
                    | SemanticEffect::Gap { .. }
                    | SemanticEffect::MemoryInterference => {}
                }
            }
        }
        use crate::analyzer::semantic::GuardPredicate;
        let mut guards: std::collections::HashMap<_, Vec<_>> = std::collections::HashMap::new();
        let mut opaque_guards = Vec::new();
        for guard in sem.guard_facts() {
            if cancel.is_cancelled() {
                return None;
            }
            let mut add = |value| guards.entry(value).or_default().push(guard.id);
            if let Some(subject) = guard.subject {
                add(subject);
            }
            match guard.predicate {
                GuardPredicate::ConstantBoolean { .. }
                | GuardPredicate::NullComparison { .. }
                | GuardPredicate::NanComparison { .. } => {}
                GuardPredicate::ConstantEquality { constant, .. }
                | GuardPredicate::OrderedIntegerComparison { constant, .. }
                | GuardPredicate::OrderedFloatComparison { constant, .. } => add(constant),
                GuardPredicate::InstanceOf { value, classes }
                | GuardPredicate::ExactClass { value, classes, .. } => {
                    add(value);
                    add(classes);
                }
                GuardPredicate::HasMember { value, member } => {
                    add(value);
                    add(member);
                }
                GuardPredicate::Truthy { value } => add(value),
                GuardPredicate::Opaque { .. } => opaque_guards.push(guard.id),
                GuardPredicate::ValueEquality { left, right, .. }
                | GuardPredicate::ValueOrdering { left, right, .. } => {
                    add(left);
                    add(right);
                }
            }
        }
        let mut switches: std::collections::HashMap<_, Vec<_>> = std::collections::HashMap::new();
        let mut opaque_switches = std::collections::HashSet::new();
        let mut switch_points = std::collections::HashSet::new();
        for switch in sem.switch_facts() {
            if cancel.is_cancelled() {
                return None;
            }
            if !switch_points.insert(switch.point) {
                opaque_switches.insert(switch.point);
            }
            match switch.kind {
                crate::analyzer::semantic::SwitchFactKind::Expression
                | crate::analyzer::semantic::SwitchFactKind::Type
                    if switch.selector.is_none() =>
                {
                    opaque_switches.insert(switch.point);
                }
                crate::analyzer::semantic::SwitchFactKind::Expression
                | crate::analyzer::semantic::SwitchFactKind::Type
                | crate::analyzer::semantic::SwitchFactKind::Expressionless => {}
            }
            if let Some(selector) = switch.selector {
                switches.entry(selector).or_default().push(switch.point);
            }
            for case in &switch.cases {
                switches.entry(case.value).or_default().push(
                    sem.control_edge(case.edge)
                        .expect("switch case edge")
                        .source_point,
                );
            }
        }
        let mut bindings: std::collections::HashMap<(usize, usize), Vec<_>> =
            std::collections::HashMap::new();
        for value in sem.values() {
            if value.kind.is_binding() {
                let span = analysis.span_of(value.source);
                bindings
                    .entry((span.start, span.end))
                    .or_default()
                    .push(value.id);
            }
        }
        use crate::analyzer::semantic::SemanticPlace;
        let resolve = |place: &SemanticPlace| -> LifetimeFact {
            match place {
                SemanticPlace::LocalBinding(locator) => {
                    let span = locator.anchor().span();
                    let key = (span.start_byte() as usize, span.end_byte() as usize);
                    match bindings.get(&key) {
                        Some(values) => LifetimeFact {
                            values: values.clone(),
                            global: false,
                            memory: false,
                            edge_to: None,
                        },
                        None => LifetimeFact {
                            values: Vec::new(),
                            global: true,
                            memory: false,
                            edge_to: None,
                        },
                    }
                }
                SemanticPlace::MemoryLocation(id) => {
                    let mut values = Vec::new();
                    let known = sem.memory_location(*id);
                    for value in known
                        .iter()
                        .flat_map(|location| location.kind.used_values())
                    {
                        values.push(value);
                        values.extend(syntactic_binding(analysis, value));
                    }
                    LifetimeFact {
                        values,
                        global: known.is_none(),
                        memory: true,
                        edge_to: None,
                    }
                }
            }
        };
        let mut lifetime_at: std::collections::HashMap<_, Vec<LifetimeFact>> =
            std::collections::HashMap::new();
        let mut lifetime_points = Vec::new();
        let mut add = |point, edge_to, mut fact: LifetimeFact| {
            fact.edge_to = edge_to;
            fact.values.sort_by_key(|value| value.index());
            fact.values.dedup();
            lifetime_points.push(point);
            lifetime_points.extend(edge_to);
            lifetime_at.entry(point).or_default().push(fact);
        };
        for fact in sem.logical_drops() {
            add(fact.point, None, resolve(fact.place));
        }
        for fact in sem.move_outs() {
            let mut affected = resolve(&fact.place);
            // The fact names the moved value and its destination exactly.
            affected.global = false;
            affected.values.push(fact.source_value);
            affected.values.push(fact.target_value);
            add(fact.point, None, affected);
        }
        for fact in sem.logical_incomplete_facts() {
            use crate::analyzer::semantic::LogicalIncompleteSubject as Subject;
            let affected = match fact.subject {
                Subject::Place(place) => resolve(place),
                Subject::Value(value) => LifetimeFact {
                    values: vec![value],
                    global: false,
                    memory: false,
                    edge_to: None,
                },
                Subject::Procedure | Subject::PointerOrigin(_) => LifetimeFact {
                    values: Vec::new(),
                    global: true,
                    memory: false,
                    edge_to: None,
                },
            };
            add(fact.point, None, affected);
        }
        for fact in sem.logical_scope_ends() {
            let affected = resolve(fact.place);
            match fact.at {
                crate::analyzer::semantic::ScopeEndAt::Point(point) => add(point, None, affected),
                crate::analyzer::semantic::ScopeEndAt::Edge {
                    source_point,
                    target_point,
                    ..
                } => add(source_point, Some(target_point), affected),
            }
        }
        lifetime_points.sort_by_key(|point| point.index());
        lifetime_points.dedup();
        let mut operands: std::collections::HashMap<Occurrence, Vec<_>> =
            std::collections::HashMap::new();
        for (&value, uses) in &values {
            for &occurrence in uses {
                operands.entry(occurrence).or_default().push(value);
            }
        }
        for list in operands.values_mut() {
            list.sort_by_key(|value| value.index());
            list.dedup();
        }
        let mut guard_operands: std::collections::HashMap<_, Vec<_>> =
            std::collections::HashMap::new();
        for (&value, ids) in &guards {
            for &guard in ids {
                guard_operands.entry(guard).or_default().push(value);
            }
        }
        for list in guard_operands.values_mut() {
            list.sort_by_key(|value| value.index());
            list.dedup();
        }
        let mut switch_operands: std::collections::HashMap<_, Vec<_>> =
            std::collections::HashMap::new();
        for (&value, points) in &switches {
            for &point in points {
                switch_operands.entry(point).or_default().push(value);
            }
        }
        for list in switch_operands.values_mut() {
            list.sort_by_key(|value| value.index());
            list.dedup();
        }
        let mut guards_at: std::collections::HashMap<_, Vec<_>> = std::collections::HashMap::new();
        for guard in sem.guard_facts() {
            guards_at.entry(guard.point).or_default().push(guard.id);
        }
        let mut opaque_guard_at = std::collections::HashMap::new();
        for guard in &opaque_guards {
            if let Some(fact) = sem.guard_fact(*guard) {
                opaque_guard_at.entry(fact.point).or_insert(*guard);
            }
        }
        let mut gaps: std::collections::HashMap<_, GapScope> = std::collections::HashMap::new();
        // A gap the shared rule counts may hide something from any trace; an
        // omitted destructor ends the traces of its owners and a pure call-site
        // refinement is already a consumer of its operands.
        let every: Vec<_> = sem.gaps().iter().collect();
        let counted: std::collections::HashSet<_> = super::events::counted_gaps(sem, &every)
            .into_iter()
            .map(|gap| gap.id)
            .collect();
        for gap in sem.gaps() {
            use crate::analyzer::semantic::SemanticGapSubject as Subject;
            let scope = if counted.contains(&gap.id) {
                GapScope {
                    values: Vec::new(),
                    global: true,
                }
            } else {
                let mut values: Vec<_> = match gap.subject {
                    Subject::Value(value) => vec![value],
                    Subject::CleanupOwners(_) => sem
                        .logical_gaps_of(gap)
                        .filter_map(|logical| match logical.subject() {
                            Subject::Value(owner) => Some(owner),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                values.sort_by_key(|value| value.index());
                values.dedup();
                GapScope {
                    values,
                    global: false,
                }
            };
            gaps.insert(gap.id, scope);
        }
        let region_of = |point: crate::analyzer::semantic::ProgramPointId| {
            analysis.region_of.get(point.index()).copied().flatten()
        };
        let mut region_lifetime_blocked = vec![false; analysis.regions.regions.len()];
        let mut region_moves = std::collections::HashSet::new();
        for point in sem
            .logical_drops()
            .map(|fact| fact.point)
            .chain(sem.logical_incomplete_facts().map(|fact| fact.point))
        {
            if let Some(region) = region_of(point) {
                region_lifetime_blocked[region] = true;
            }
        }
        for fact in sem.logical_scope_ends() {
            let points = match fact.at {
                crate::analyzer::semantic::ScopeEndAt::Point(point) => [Some(point), None],
                crate::analyzer::semantic::ScopeEndAt::Edge {
                    source_point,
                    target_point,
                    ..
                } => [Some(source_point), Some(target_point)],
            };
            for region in points.into_iter().flatten().filter_map(region_of) {
                region_lifetime_blocked[region] = true;
            }
        }
        for fact in sem.move_outs() {
            if let Some(region) = region_of(fact.point) {
                region_moves.insert((fact.source_value, region));
            }
        }
        let omitted = analysis
            .events
            .iter()
            .filter(|event| event.omitted_expansion)
            .map(|event| Occurrence {
                point: event.point,
                effect: event.index,
            })
            .collect();
        let (heap_paths, loads) = heap_paths(analysis, cancel)?;
        Some(Self {
            values,
            guards,
            opaque_guards,
            switches,
            opaque_switches,
            lifetime_points,
            lifetime_at,
            operands,
            guard_operands,
            switch_operands,
            opaque_guard_at,
            guards_at,
            region_lifetime_blocked,
            region_moves,
            omitted,
            gaps,
            heap_paths,
            loads,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::inline_project::InlineTestProject;
    use super::super::*;
    use super::*;
    use crate::analyzer::AnalyzerConfig;

    #[test]
    fn refused_reaching_table_opens_the_real_trace_and_a_kill_unwatches() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"downstream_reaching\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("src/lib.rs", "fn f(value: i32) -> i32 { let copy = value; copy }")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let artifact = semantic
            .materialized_outcome(&project.file("src/lib.rs"))
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        let selected = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("f"))
            .unwrap();
        let handle = artifact.procedure_handle(selected.id()).unwrap();
        let procedure = semantic.procedure_value_of_handle(&handle).unwrap();
        let account =
            super::super::super::semantic::GuardedPathsResidentAccount::new(&mut semantic);
        let cancel = CancellationToken::new();
        let mut analysis = {
            let mut semantic = account.semantic.borrow_mut();
            analysis::analyze_procedure(
                workspace.analyzer(),
                scope.token(),
                &procedure,
                &std::cell::RefCell::new(super::super::calls::CallNameCache::default()),
                &cancel,
                None,
                &mut |_, bytes| account.admit_using(&mut semantic, bytes),
            )
            .unwrap()
        };
        assert!(
            analysis.reaching.is_some(),
            "fixture must exercise a real reaching table first"
        );
        analysis.reaching = None;
        analysis.reaching_skipped = Some(1);
        let index = ConsumerIndex::build(&analysis, &cancel).unwrap();
        let source = Source::Input {
            value: analysis
                .sem
                .values()
                .iter()
                .find(|value| {
                    matches!(
                        value.kind,
                        crate::analyzer::semantic::SemanticValueKind::Parameter { .. }
                    )
                })
                .expect("fixture formal")
                .id,
        };
        let entry = analysis.control.entry_point();
        let set = SourceSet::new(vec![Some(source)], &index);
        let trace = trace_family(
            &analysis,
            &index,
            &set,
            &[entry],
            TraceTarget::Lifetime(entry),
            64,
            &cancel,
            &mut 0,
            usize::MAX,
        );
        assert!(
            matches!(
                &trace,
                FamilyTrace::Done(stops) if matches!(
                    stops.as_slice(),
                    [(0, TraceStop::Open { reason: "reaching_definitions_refused", .. })]
                )
            ),
            "refused reaching must open the production trace"
        );
        // Overwriting a traced binding stops watching it, so a later use of the
        // overwritten value is not a use of this trace.
        let (original, copy) = (analysis.sem.values()[0].id, analysis.sem.values()[1].id);
        let mut watchers = Watchers::default();
        let mut live = Live::new(source);
        live.bind(7, &mut watchers, original, Vec::new());
        live.bind(7, &mut watchers, copy, Vec::new());
        assert!(live.kill(7, &mut watchers, original).is_some());
        assert!(watchers.by_value[&original].is_empty());
        assert_eq!(watchers.by_value[&copy], vec![7]);
        assert!(live.values.contains_key(&copy) && !live.values.contains_key(&original));
    }
}
