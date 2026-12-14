//! Receiver and formal state a contract case's route was observed to read
//! and write.
//!
//! A place is a root (the receiver or a formal) and a bounded field path. A
//! root is proven from semantic memory locations and value producers; field
//! names come from the syntax node the location maps to, never from text
//! splitting. A root that cannot be proven is an opaque place.
//!
//! Everything here is a lower bound. Contract cases do not enter callees, and
//! the model leaves loops, macros, aliases and nested folded decisions
//! partly open, so a list proves what was seen and never that nothing else was
//! read or written. Nothing here claims an absence.

use super::analysis::{Event, ProcedureAnalysis};
use super::payload::{PayloadContext, field_chain};
use super::*;
use crate::analyzer::semantic::{
    MemoryLocationId, MemoryLocationKind, ProgramPointId, SemanticEffect, SemanticValueKind,
    SourceMappingId, ValueId,
};
use brokk_bifrost_rql_api::structural::results::{
    CONTRACT_PLACE_CAP, CONTRACT_PLACE_PATH_CAP, ContractDependency, ContractDependencyRole,
    ContractPlace, ContractPort, ContractStateWrite, ContractWriteOccurrence,
};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Root {
    Receiver,
    Formal(u32),
}

/// A receiver or formal state place. Two equal places are the same state.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Place {
    pub(super) root: Root,
    pub(super) path: Vec<String>,
}

impl Place {
    pub(super) fn wire(&self) -> ContractPlace {
        ContractPlace {
            port: match self.root {
                Root::Receiver => ContractPort::Receiver,
                Root::Formal(index) => ContractPort::Formal { index },
            },
            path: self.path.clone(),
        }
    }
}

pub(super) fn opaque_place(site: Option<GuardedPathSiteRef>) -> ContractPlace {
    ContractPlace {
        port: ContractPort::Opaque { site },
        path: Vec::new(),
    }
}

/// What a value contributes to a case's dependencies.
#[derive(Clone, Debug)]
pub(super) enum PlaceOutcome {
    Place(Place),
    /// A literal or a constructed value: no receiver or formal state.
    Constant,
    /// The source cannot be named.
    Opaque,
}

/// A list of at most `CONTRACT_PLACE_CAP` distinct entries, built while it is
/// collected. It owns the dedup, the cap and the `truncated` flag, so no
/// caller counts.
///
/// Dedup compares the new entry with the kept ones directly. The list never
/// holds more than the cap, because the cap is enforced before an insert, so
/// that is at most `CONTRACT_PLACE_CAP` comparisons and needs no keyed index.
///
/// `truncated` is set the instant a distinct entry that is not in the list
/// arrives with the list full; a duplicate of a kept entry never sets it, so
/// exactly the cap of distinct entries (and any duplicates) is not truncated.
/// Every walk that feeds a list stops when `push` returns `Full` or when
/// `is_truncated()` is true. The list is scratch: the row that keeps it is
/// charged once, with everything else it owns.
#[derive(Clone)]
pub(super) struct Bounded<T> {
    pub(super) items: Vec<T>,
    pub(super) truncated: bool,
}

/// What `Bounded::push` did with an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Push {
    Added,
    Duplicate,
    /// A distinct entry past the cap: the list is flagged truncated.
    Full,
}

impl<T> Default for Bounded<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            truncated: false,
        }
    }
}

impl<T> Bounded<T> {
    pub(super) fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// The kept entries, shrunk to what they hold: the vector grows
    /// geometrically while it is collected, and the spare capacity would be
    /// retained uncharged.
    pub(super) fn into_vec(mut self) -> Vec<T> {
        self.items.shrink_to_fit();
        self.items
    }

    /// Add `item` unless `same` finds it among the kept entries.
    pub(super) fn push(&mut self, item: T, same: impl Fn(&T, &T) -> bool) -> Push {
        if self.truncated {
            return Push::Full;
        }
        if self.items.iter().any(|kept| same(kept, &item)) {
            return Push::Duplicate;
        }
        if self.items.len() >= CONTRACT_PLACE_CAP {
            self.truncated = true;
            return Push::Full;
        }
        self.items.push(item);
        Push::Added
    }
}

/// One dependency before it is given its wire form.
#[derive(Clone, Debug)]
pub(super) struct DependencyDraft {
    pub(super) role: ContractDependencyRole,
    pub(super) outcome: PlaceOutcome,
    pub(super) site: Option<GuardedPathSiteRef>,
    pub(super) via: u32,
}

impl DependencyDraft {
    /// The wire dependency, or `None` for a constant, which reads no state.
    pub(super) fn wire(&self) -> Option<ContractDependency> {
        let place = match &self.outcome {
            PlaceOutcome::Place(place) => place.wire(),
            PlaceOutcome::Constant => return None,
            PlaceOutcome::Opaque => opaque_place(self.site.clone()),
        };
        Some(ContractDependency {
            role: self.role,
            place,
            site: self.site.clone(),
            via: self.via,
        })
    }

    /// What the draft owns on the heap, beyond its own struct: path
    /// segments and the site.
    pub(super) fn owned_heap(&self) -> usize {
        site_heap(&self.site)
            + match &self.outcome {
                PlaceOutcome::Place(place) => strings_heap(&place.path),
                PlaceOutcome::Constant | PlaceOutcome::Opaque => 0,
            }
    }

    /// Whether two dependencies are the same entry. A named place is one
    /// dependency per role however many guards or operands read it (the first
    /// reader's index and site are kept). An opaque source has no identity,
    /// so its index and source range tell two apart.
    pub(super) fn same(&self, other: &Self) -> bool {
        self.role == other.role
            && match (&self.outcome, &other.outcome) {
                (PlaceOutcome::Place(left), PlaceOutcome::Place(right)) => left == right,
                (PlaceOutcome::Opaque, PlaceOutcome::Opaque) => {
                    self.via == other.via
                        && self.site.as_ref().map(|site| site.range)
                            == other.site.as_ref().map(|site| site.range)
                }
                _ => false,
            }
    }
}

/// The name of the field a field location reads or writes, from the
/// `field_expression` its syntax maps to.
pub(super) fn field_name(
    analysis: &ProcedureAnalysis<'_>,
    mappings: &[SourceMappingId],
) -> Option<String> {
    let syntax = analysis.syntax.as_ref()?;
    mappings.iter().find_map(|mapping| {
        super::events::exact_chain(syntax.tree(), &analysis.span_of(*mapping))
            .into_iter()
            .find_map(|node| {
                let target = if node.kind() == "field_expression" {
                    node
                } else {
                    // A store may map to the whole assignment; its target is
                    // the `left` field of the mutation node.
                    node.child_by_field_name("left")
                        .filter(|left| left.kind() == "field_expression")?
                };
                target.child_by_field_name("field")
            })
            .map(|field| {
                // `r#status` and `status` name the same field.
                brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                    super::events::node_text(analysis.procedure.source_text(), field),
                )
                .to_owned()
            })
    })
}

/// Whether the receiver binding itself can be reassigned: `mut self`,
/// `mut self: &Self` and `mut self: &mut Self`, but not `&mut self`, whose
/// `mut` is the borrow. The receiver is a `self_parameter` or, when typed, a
/// `parameter` whose pattern is `self`; anything else is treated as rebindable.
pub(super) fn receiver_is_rebindable(analysis: &ProcedureAnalysis<'_>, receiver: ValueId) -> bool {
    let (Some(syntax), Some(row)) = (&analysis.syntax, analysis.sem.value(receiver)) else {
        return true;
    };
    let span = analysis.span_of(row.source);
    let Some(mut node) = syntax
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start, span.end)
    else {
        return true;
    };
    while !matches!(node.kind(), "self_parameter" | "parameter") {
        match node.parent() {
            Some(parent) if parent.kind() != "parameters" => node = parent,
            _ => return true,
        }
    }
    if node.kind() == "parameter"
        && !node
            .child_by_field_name("pattern")
            .is_some_and(|pattern| pattern.kind() == "self" || pattern.kind() == "mut_pattern")
    {
        return true;
    }
    let mut cursor = node.walk();
    let mut borrowed = false;
    for child in node.children(&mut cursor) {
        match child.kind() {
            "&" => borrowed = true,
            "mutable_specifier" | "mut_pattern" if !borrowed => return true,
            _ => {}
        }
    }
    // A typed receiver's `&mut` is in its type, never a direct child.
    node.child_by_field_name("pattern")
        .is_some_and(|pattern| pattern.kind() == "mut_pattern")
}

/// The assignment operator and right operand of a store, from the assignment
/// node its source maps to: `=` for a plain assignment, the compound operator
/// (`+=`) otherwise. The value is the right operand, not the whole
/// expression. Neither is known when the source is not an assignment.
fn assignment_parts(
    analysis: &ProcedureAnalysis<'_>,
    event: &Event,
) -> (Option<String>, Option<String>) {
    let Some(syntax) = &analysis.syntax else {
        return (None, None);
    };
    let source = analysis.procedure.source_text();
    super::events::exact_chain(syntax.tree(), &analysis.span_of(event.source))
        .into_iter()
        .find_map(|node| {
            let operator = match node.kind() {
                "assignment_expression" => "=".to_owned(),
                "compound_assignment_expr" => {
                    super::events::node_text(source, node.child_by_field_name("operator")?)
                        .to_owned()
                }
                _ => return None,
            };
            let right = node.child_by_field_name("right")?;
            Some((
                Some(operator),
                Some(super::traverse::clip(super::events::node_text(
                    source, right,
                ))),
            ))
        })
        .unwrap_or((None, None))
}

/// Why a field place is refused: a local root names no receiver or formal
/// state, and a path past the cap is not representable.
pub(super) const LOCAL_ROOT: &str = "the field is rooted in a local binding, which may alias state";
pub(super) const PATH_CAP: &str = "the field path is longer than the path cap";

/// The place of a field location rooted at the receiver or a formal.
///
/// `fallback` is another mapping of the same field, tried when the location's
/// own mapping names no field (a store maps to its assignment).
///
/// `point` is where the field is loaded or stored. A place evaluated where
/// Rust lowering recorded a possible custom `Deref`, `DerefMut` or `Index`
/// has no place, for a load as for a store.
pub(super) fn place_of_field(
    analysis: &ProcedureAnalysis<'_>,
    context: &PayloadContext,
    location_id: MemoryLocationId,
    fallback: Option<SourceMappingId>,
    point: ProgramPointId,
) -> Result<Place, &'static str> {
    if custom_place_dispatch_at(context, point) {
        return Err("the place may be reached through a custom Deref or DerefMut");
    }
    let sem = analysis.sem;
    let location = sem
        .memory_location(location_id)
        .ok_or("the field location is missing")?;
    let MemoryLocationKind::Field { base, .. } = &location.kind else {
        return Err("the location is not a field");
    };
    let (root, loads, load_points) = field_chain(analysis, context, *base)
        .ok_or("the field base is not proven to be one binding")?;
    if load_points
        .iter()
        .any(|point| custom_place_dispatch_at(context, *point))
    {
        return Err("an intermediate place may be reached through a custom Deref");
    }
    // A path over the cap is refused before any name is read.
    if loads.len() + 1 > CONTRACT_PLACE_PATH_CAP {
        return Err(PATH_CAP);
    }
    // Loads are outermost first; the path runs from the root.
    let mut path = Vec::with_capacity(loads.len() + 1);
    for id in loads.iter().rev().copied() {
        let source = sem
            .memory_location(id)
            .ok_or("an intermediate field location is missing")?
            .source;
        path.push(field_name(analysis, &[source]).ok_or("an intermediate field has no name")?);
    }
    let mut mappings = vec![location.source];
    mappings.extend(fallback);
    path.push(field_name(analysis, &mappings).ok_or("the field has no name in the syntax")?);
    if path.len() > CONTRACT_PLACE_PATH_CAP {
        return Err(PATH_CAP);
    }
    // Only a path the place can represent names a root: a local root's store
    // is exact only when its whole path is.
    let root = match sem.value(root).map(|value| &value.kind) {
        Some(SemanticValueKind::Receiver { .. }) => {
            if receiver_is_rebindable(analysis, root) {
                return Err("the receiver binding is mutable and may be rebound");
            }
            Root::Receiver
        }
        Some(SemanticValueKind::Parameter { ordinal, .. }) => {
            if !analysis.binding_is_immutable(root) {
                return Err("the formal binding is mutable and may be rebound");
            }
            Root::Formal(*ordinal)
        }
        _ => return Err(LOCAL_ROOT),
    };
    Ok(Place { root, path })
}

enum WriteOutcome {
    Place(Place),
    NotState,
    Opaque,
}

/// The state a write event stores to. A binding assignment rebinds a local or
/// a formal and is not state; a store through anything but a field of the
/// receiver or a formal has no place.
/// Whether Rust lowering recorded, at `point`, that evaluating a place may
/// invoke custom `Deref`, `DerefMut` or `Index` behavior it cannot resolve: a
/// Calls or FieldMemory gap there. The access may then reach a dereferenced
/// target and not the named root. A plain `&self` or `&mut self` field access
/// has no such gap. The one check serves loads and stores.
pub(super) fn custom_place_dispatch_at(context: &PayloadContext, point: ProgramPointId) -> bool {
    context.index.custom_dispatch_points.contains(&point)
}

fn write_outcome(
    analysis: &ProcedureAnalysis<'_>,
    context: &PayloadContext,
    event: &Event,
) -> WriteOutcome {
    let Some(effect) = analysis
        .sem
        .point(event.point)
        .and_then(|point| point.events.get(event.index))
    else {
        return WriteOutcome::Opaque;
    };
    match &effect.effect {
        SemanticEffect::Assignment { .. } => WriteOutcome::NotState,
        SemanticEffect::MemoryStore { location, .. } => {
            match analysis.sem.memory_location(*location).map(|l| &l.kind) {
                Some(MemoryLocationKind::Static { .. }) => WriteOutcome::NotState,
                Some(MemoryLocationKind::Field { .. }) => {
                    match place_of_field(
                        analysis,
                        context,
                        *location,
                        Some(effect.source),
                        event.point,
                    ) {
                        Ok(place) => WriteOutcome::Place(place),
                        Err(_) => WriteOutcome::Opaque,
                    }
                }
                _ => WriteOutcome::Opaque,
            }
        }
        _ => WriteOutcome::Opaque,
    }
}

/// Per loop region, whether some point of it calls a callee body, in time
/// linear in the procedure's points and events. `None` when cancelled.
pub(super) fn loops_with_calls(
    analysis: &ProcedureAnalysis<'_>,
    context: &PayloadContext,
    cancellation: &CancellationToken,
) -> Option<Vec<bool>> {
    let mut has_call = Vec::with_capacity(analysis.regions.regions.len());
    for region in analysis.regions.regions.iter() {
        if cancellation.is_cancelled() {
            return None;
        }
        has_call.push(region.members.iter().any(|member| {
            analysis.point_events[member.index()].iter().any(|index| {
                let event = &analysis.events[*index];
                event.kind == GuardedPathEventKind::Call
                    && event
                        .call_site
                        .is_some_and(|site| has_callee_body(analysis, context, site))
            })
        }));
    }
    Some(has_call)
}

/// Whether a call has a callee body that depth above zero would enter: it is
/// neither a macro invocation nor a standard variant constructor.
pub(super) fn has_callee_body(
    analysis: &ProcedureAnalysis<'_>,
    context: &PayloadContext,
    site: crate::analyzer::semantic::CallSiteId,
) -> bool {
    let Some(call) = analysis.sem.call_site(site) else {
        return false;
    };
    let is_macro = analysis.syntax.as_ref().is_some_and(|syntax| {
        super::events::exact_chain(syntax.tree(), &analysis.span_of(call.source))
            .iter()
            .any(|node| node.kind() == "macro_invocation")
    });
    !is_macro && super::payload::std_constructor_of_call(analysis, context, call).is_none()
}

/// What a route was observed to read and write.
#[derive(Default)]
pub(super) struct RouteEffects {
    pub(super) writes: Vec<ContractStateWrite>,
    /// A distinct write past the cap was met and dropped.
    pub(super) writes_truncated: bool,
    /// A call (not a macro) ran or may have run on the route. At depth above
    /// zero its callee is not substituted.
    pub(super) has_call: bool,
    /// Value transfers only: some point on the route may write, borrow, capture
    /// or call into state a field read later could see, so a field of a formal
    /// is not the value the formal had at entry.
    pub(super) may_modify_state: bool,
}

/// The heap bytes of a list of strings: the vector's capacity and each
/// string's capacity.
pub(super) fn strings_heap(strings: &Vec<String>) -> usize {
    strings.capacity() * std::mem::size_of::<String>()
        + strings.iter().map(String::capacity).sum::<usize>()
}

/// The heap bytes a place owns: its path strings and an opaque site.
pub(super) fn place_heap(place: &ContractPlace) -> usize {
    strings_heap(&place.path)
        + match &place.port {
            ContractPort::Opaque { site } => site_heap(site),
            ContractPort::Receiver | ContractPort::Formal { .. } => 0,
        }
}

/// The heap bytes a site reference owns, its boxed value included.
pub(super) fn site_heap(site: &Option<GuardedPathSiteRef>) -> usize {
    site.as_ref().map_or(0, |site| {
        let optional = |text: &Option<String>| text.as_ref().map_or(0, String::capacity);
        site.file.capacity()
            + optional(&site.call_site_id)
            + optional(&site.ast_id)
            + optional(&site.snippet)
    })
}

/// The heap bytes a transfer step owns beyond its struct.
pub(super) fn step_heap(
    step: &brokk_bifrost_rql_api::structural::results::ValueTransferStep,
) -> usize {
    site_heap(&step.site) + strings_heap(&step.path)
}

/// The heap bytes a write owns beyond its struct.
pub(super) fn write_heap(write: &ContractStateWrite) -> usize {
    place_heap(&write.place)
        + site_heap(&write.site)
        + write.operator.as_ref().map_or(0, String::capacity)
        + write.value.as_ref().map_or(0, String::capacity)
}

/// The one estimate of a retained list: its allocated capacity at the entry
/// size, plus what each entry owns. A list is shrunk (`Bounded::into_vec`)
/// before it is retained, so the capacity is the length.
#[allow(clippy::ptr_arg)]
pub(super) fn list_heap<T>(list: &Vec<T>, owned: impl Fn(&T) -> usize) -> usize {
    list.capacity() * std::mem::size_of::<T>() + list.iter().map(owned).sum::<usize>()
}

impl RouteEffects {
    /// An absent derivation, such as a budget anchor: nothing was observed.
    pub(super) fn unknown() -> Self {
        Self::default()
    }

    pub(super) fn retained_bytes(&self) -> usize {
        256 + list_heap(&self.writes, write_heap)
    }
}

/// Whether any point of the route before its last (the event itself) carries an
/// effect that may write, borrow, capture or call into state. Every effect is
/// decided here, so a new one must be classified.
fn route_may_modify_state(
    analysis: &ProcedureAnalysis<'_>,
    path: &super::traverse::LocalPath<'_>,
) -> bool {
    use crate::analyzer::semantic::{SemanticEffect, ValueFlowKind};
    let Some((_, before)) = path.points.split_last() else {
        return false;
    };
    before.iter().any(|point| {
        analysis.sem.point(*point).is_some_and(|row| {
            row.events.iter().any(|event| match &event.effect {
                SemanticEffect::MemoryStore { .. }
                | SemanticEffect::Synchronization { .. }
                | SemanticEffect::MemoryInterference
                | SemanticEffect::CaptureBind { .. }
                | SemanticEffect::CallableCreation { .. }
                | SemanticEffect::CallableReference { .. }
                | SemanticEffect::Invoke { .. }
                | SemanticEffect::CallContinuation { .. }
                | SemanticEffect::AsyncSuspend { .. }
                | SemanticEffect::AsyncResume { .. }
                | SemanticEffect::Gap { .. } => true,
                // A reference or address of a value: an alias that can write.
                SemanticEffect::ValueFlow { kind, .. } => {
                    matches!(kind, ValueFlowKind::AddressOf)
                }
                SemanticEffect::Entry
                | SemanticEffect::NormalExit
                | SemanticEffect::ExceptionalExit
                | SemanticEffect::Assignment { .. }
                | SemanticEffect::AggregateInitializer { .. }
                | SemanticEffect::ValueUse { .. }
                | SemanticEffect::Allocation { .. }
                | SemanticEffect::MemoryLoad { .. }
                | SemanticEffect::ProcedureReturn { .. }
                | SemanticEffect::Throw { .. } => false,
            })
        })
    })
}

impl<'a, 'p> super::traverse::RowBuilder<'a, 'p> {
    /// The writes observed on the route to one event, and whether a call ran.
    ///
    /// `prior` are the events on the represented route in execution order, and
    /// `may` the events that ran on only some routes: calls inside collapsed
    /// hammocks and every event inside folded alternatives. `loops` are the loop
    /// regions that can reach the event.
    pub(super) fn route_effects(
        &self,
        context: &PayloadContext,
        path: &super::traverse::LocalPath<'_>,
        prior: &[usize],
        may: &[usize],
    ) -> RouteEffects {
        let analysis = self.analysis;
        let mut out = RouteEffects::default();
        // Each write event is its own entry, so nothing is a duplicate.
        let mut writes: Bounded<ContractStateWrite> = Bounded::default();
        let ordered = prior
            .iter()
            .map(|index| (*index, ContractWriteOccurrence::Must))
            .chain(
                may.iter()
                    .map(|index| (*index, ContractWriteOccurrence::May)),
            );
        for (index, occurrence) in ordered {
            if self.cancelled() {
                break;
            }
            let event = &analysis.events[index];
            let in_loop = analysis.region_of[event.point.index()].is_some();
            match event.kind {
                GuardedPathEventKind::Write => {
                    // Once the list is truncated no further place is resolved.
                    if writes.is_truncated() {
                        continue;
                    }
                    let place = match write_outcome(analysis, context, event) {
                        WriteOutcome::Place(place) => place.wire(),
                        WriteOutcome::NotState => continue,
                        WriteOutcome::Opaque => opaque_place(None),
                    };
                    let (operator, value) = assignment_parts(analysis, event);
                    // `must` only for a plain `=` store on the represented
                    // route outside a loop. A compound assignment (`+=`) may
                    // be an overloaded operator that does anything, and a
                    // store in a loop runs any number of times.
                    let occurrence = if in_loop || operator.as_deref() != Some("=") {
                        ContractWriteOccurrence::May
                    } else {
                        occurrence
                    };
                    writes.push(
                        ContractStateWrite {
                            place,
                            site: Some(self.site_ref(event.source, None)),
                            occurrence,
                            operator,
                            value,
                        },
                        |_, _| false,
                    );
                }
                GuardedPathEventKind::Call => {
                    let site = event.call_site.expect("a call event owns its call site");
                    out.has_call |= has_callee_body(analysis, context, site);
                }
                // An exit or a raise before the exit writes no state itself.
                GuardedPathEventKind::Return | GuardedPathEventKind::Raise => {}
            }
        }
        // A call in an earlier iteration of a loop the route passes through is
        // on the route too, for callee substitution at depth above zero. The
        // table is built only then, so this costs nothing at depth zero, and
        // one lookup per route point otherwise. Fold regions and collapsed
        // hammocks are loop-free.
        if let Some(loop_has_call) = &context.loop_has_call
            && !out.has_call
        {
            out.has_call = path.points.iter().any(|point| {
                analysis.region_of[point.index()].is_some_and(|region| loop_has_call[region])
            });
        }
        out.writes_truncated = writes.is_truncated();
        out.writes = writes.into_vec();
        if context.record_transfers {
            out.may_modify_state = !out.writes.is_empty()
                || out.writes_truncated
                || out.has_call
                || route_may_modify_state(analysis, path);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The one cap rule behind the dependency and the write lists.
    #[test]
    fn the_bounded_list_truncates_only_on_a_distinct_entry_past_the_cap() {
        let same = |left: &usize, right: &usize| left == right;
        let mut list = Bounded::default();
        for value in 0..CONTRACT_PLACE_CAP {
            assert_eq!(list.push(value, same), Push::Added);
        }
        // Duplicates of kept entries never truncate: exactly the cap is whole.
        assert_eq!(list.push(0, same), Push::Duplicate);
        assert_eq!(list.push(CONTRACT_PLACE_CAP - 1, same), Push::Duplicate);
        assert!(!list.is_truncated());
        // The first distinct entry past the cap flags the list and is dropped.
        assert_eq!(list.push(CONTRACT_PLACE_CAP, same), Push::Full);
        assert!(list.is_truncated());
        assert_eq!(list.items.len(), CONTRACT_PLACE_CAP);
        assert_eq!(list.push(0, same), Push::Full);
    }
}

/// What a write event stores, for value transfers: the kind of port, the place
/// when it is a named field of the receiver or a formal, and why the port is
/// open when the place is not trusted.
#[derive(Clone)]
pub(super) struct WritePort {
    pub(super) kind: brokk_bifrost_rql_api::structural::results::ValueTransferSelectedPortKind,
    pub(super) place: Option<ContractPlace>,
    pub(super) open: Option<String>,
    /// The written value the transfers trace upstream from.
    pub(super) value: Option<ValueId>,
    /// The identifier a destructuring `let` binds, when the pattern names it:
    /// the port sits there and not at the whole declaration.
    pub(super) binder: Option<GuardedPathSiteRef>,
    pub(super) binder_span: Option<std::ops::Range<usize>>,
    /// The written place as the mutation's own syntax spells it, where it
    /// differs from the declaration text of the local it rebinds.
    pub(super) target: Option<String>,
}

pub(super) fn write_port(
    analysis: &ProcedureAnalysis<'_>,
    context: &PayloadContext,
    event: &Event,
) -> WritePort {
    use brokk_bifrost_rql_api::structural::results::ValueTransferSelectedPortKind as Kind;
    let port = |kind, place, open: Option<String>, value| WritePort {
        kind,
        place,
        open,
        value,
        binder: None,
        binder_span: None,
        target: None,
    };
    // A local a destructuring `let` binds is a write port, but an open one.
    let pattern_open = event
        .opens
        .iter()
        .find(|(_, detail)| detail.starts_with(super::events::PATTERN_BINDING))
        .map(|(_, detail)| detail.clone());
    let Some(effect) = analysis
        .sem
        .point(event.point)
        .and_then(|point| point.events.get(event.index))
    else {
        return port(
            Kind::WriteLocal,
            None,
            Some("write_unlocated: the write effect is missing".to_owned()),
            None,
        );
    };
    match &effect.effect {
        SemanticEffect::Assignment { value, .. } => {
            port(Kind::WriteLocal, None, pattern_open, Some(*value))
        }
        SemanticEffect::MemoryStore {
            location, value, ..
        } => match analysis.sem.memory_location(*location).map(|l| &l.kind) {
            Some(MemoryLocationKind::Field { .. }) => {
                match place_of_field(
                    analysis,
                    context,
                    *location,
                    Some(effect.source),
                    event.point,
                ) {
                    Ok(place) => port(Kind::WriteField, Some(place.wire()), None, Some(*value)),
                    // A local root names no receiver or formal place, but the
                    // field write itself is exact.
                    Err(LOCAL_ROOT) => port(Kind::WriteField, None, None, Some(*value)),
                    Err(PATH_CAP) => port(
                        Kind::WriteField,
                        None,
                        Some("place_path_cap: the written field path is over the cap".to_owned()),
                        Some(*value),
                    ),
                    Err(reason) => port(
                        Kind::WriteField,
                        None,
                        Some(format!("unproven_place: {reason}")),
                        Some(*value),
                    ),
                }
            }
            Some(MemoryLocationKind::Index { .. }) => port(
                Kind::WriteIndex,
                None,
                custom_place_dispatch_at(context, event.point).then(|| {
                    "unproven_place: the place may be reached through a custom IndexMut".to_owned()
                }),
                Some(*value),
            ),
            _ => port(
                Kind::WriteField,
                None,
                Some("unproven_place: the store is not to a named field or index".to_owned()),
                Some(*value),
            ),
        },
        // A flow or another effect that binds a `let` local: open, as
        // `add_declaration_writes` marked it.
        SemanticEffect::ValueFlow { source, .. } if pattern_open.is_some() => {
            port(Kind::WriteLocal, None, pattern_open, Some(*source))
        }
        _ => port(
            Kind::WriteLocal,
            None,
            pattern_open.or(Some(
                "write_unlocated: the write is not an assignment or a store".to_owned(),
            )),
            None,
        ),
    }
}
