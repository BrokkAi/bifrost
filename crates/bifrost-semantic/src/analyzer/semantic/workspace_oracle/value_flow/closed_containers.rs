//! Key- and position-precise container cells for closed local containers
//! (#10989).
//!
//! A container created in this procedure by an argument-free constructor,
//! whose every other use is the receiver of a call with a complete pack
//! collection-flow contract, is fully described by those contracts. Each
//! contract transfer that names one entry of the container then becomes a
//! store into, or a load from, a cell on the container's allocation,
//! published at the call's normal continuation. The plan then drops the
//! call's summary transfers into and out of the receiver there, which would
//! collapse every entry back onto the container object.
//!
//! A Keyed container (a map) names an entry by a constant key, and each key
//! is its own `Property` cell. A Sequence container (a list) names an element
//! by position, and insertions and removals shift later positions. Its calls
//! are simulated in program order: every inserted or replacing element gets a
//! fresh insertion ordinal, which is its `Index` cell, and the simulation keeps the
//! ordinal at each position. Ordinals are never reused, so no store needs to
//! kill another.
//!
//! The proof fails closed: any other reference to the container, a call
//! without a contract, a contract with a callback, a used result the contract
//! does not write, a transfer this binder does not understand, a key or
//! position that is not a constant, or a sequence whose contents differ
//! between the paths that reach one of its calls leaves every call on that
//! container to its summary.

use super::*;

use brokk_bifrost_core::hash::HashSet;

use crate::analyzer::semantic::ir::AllocationKind;
use crate::analyzer::semantic::ir::CallContinuationKind;
use crate::analyzer::semantic::{CallSiteHandle, CallSiteId, ProgramPointId, SemanticCallSite};
use crate::analyzer::semantic::{CollectionCellBinding, CollectionCellTransfer};
use brokk_bifrost_semantic_api::analyzer::semantic_model::CollectionFlowContract;
use brokk_bifrost_semantic_api::analyzer::semantic_model::csmi::{
    CsmiCollectionFlowBoundaryRoot, CsmiCollectionFlowIndex, CsmiCollectionFlowSequenceEffect,
    CsmiCollectionFlowShape, CsmiCollectionFlowTransfer, CsmiInputBoundaryRoot,
    CsmiOutputBoundaryRoot, CsmiProjection, CsmiProjectionStep,
};

/// Bind every closed local container of `procedure` whose calls all carry a
/// complete Keyed or Sequence contract. Calls on other containers are left
/// alone.
pub(super) fn closed_container_cells(
    host: &dyn RelationProjectionHost,
    procedure: &ProcedureHandle,
    limits: crate::analyzer::semantic::OracleLimits,
    request: &mut SemanticRequest<'_>,
) -> Result<Vec<CollectionCellBinding>, SemanticProviderError> {
    // The proof exists to bind complete collection-flow contracts. Without
    // one there is nothing to bind, and resolving every allocation's calls
    // merely to discover that would charge work that cannot change the answer
    // (#11092).
    if !host.may_have_complete_collection_flow_contracts() {
        return Ok(Vec::new());
    }
    let semantics = procedure.semantics();
    let language = procedure.artifact().key().language().language();
    let Some(knowledge) = crate::analyzer::semantic::languages::language_knowledge(language) else {
        return Ok(Vec::new());
    };
    let mut bindings = Vec::new();
    'allocations: for allocation in semantics.allocations() {
        if allocation.kind != AllocationKind::Object {
            continue;
        }
        // The allocation's own constructor fixes the receiver's exact runtime
        // class, which is what lets one member be selected below. Only an
        // argument-free constructor is admitted: any argument could seed
        // entries the cells would not hold.
        let constructors = semantics
            .call_sites()
            .iter()
            .filter(|call| call.receiver.is_none() && call.result == Some(allocation.result))
            .collect::<Vec<_>>();
        let [constructor] = constructors.as_slice() else {
            continue;
        };
        if !constructor.arguments.is_empty() {
            continue;
        }
        let aliases = local_aliases(semantics, allocation.result);
        let receiver_calls = semantics
            .call_sites()
            .iter()
            .filter(|call| {
                call.receiver
                    .is_some_and(|receiver| aliases.contains(&receiver))
            })
            .collect::<Vec<_>>();
        if escapes(semantics, &aliases, constructor.id, &receiver_calls) {
            continue;
        }
        let constructor_id = constructor.id;
        let constructor = procedure
            .call_site_handle(constructor.id)
            .expect("a projected call exists");
        let Some(class) = host.constructed_class(&constructor, request)? else {
            continue;
        };
        let mut contracts = Vec::with_capacity(receiver_calls.len());
        for call in receiver_calls {
            let handle = procedure
                .call_site_handle(call.id)
                .expect("a projected call exists");
            let Some(contract) = host.collection_flow_contract(&handle, &class, request)? else {
                continue 'allocations;
            };
            contracts.push((call, handle, contract));
        }
        // Every contract must describe the same kind of container. A
        // contract that names neither shape for its receiver describes
        // something this binder does not model.
        let Some(kind) = container_kind(contracts.iter().map(|(_, _, contract)| &**contract))
        else {
            continue;
        };
        let cells = match kind {
            ContainerKind::Keyed => {
                // The cells hold entry values only. An entry's key is
                // observable only through a contract that reads `entry-key`
                // (a key view, an entry iteration), so writes to it may be
                // dropped exactly when no call on this container reads one.
                if contracts
                    .iter()
                    .any(|(_, _, contract)| reads_entry_keys(contract))
                {
                    continue;
                }
                CellResolver::Keyed { knowledge }
            }
            ContainerKind::Sequence => {
                let Some(positions) = simulate_sequence(semantics, constructor_id, &contracts)
                else {
                    continue;
                };
                CellResolver::Sequence { positions }
            }
        };
        let mut calls = Vec::with_capacity(contracts.len());
        for (call, handle, contract) in contracts {
            let Some(transfers) =
                bind_transfers(procedure, call, allocation.id, &contract, &cells, limits)?
            else {
                continue 'allocations;
            };
            calls.push(CollectionCellBinding::new(handle, transfers));
        }
        bindings.extend(calls);
    }
    Ok(bindings)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerKind {
    Keyed,
    Sequence,
}

/// The kind every contract's input receiver root declares, or `None` when
/// one declares no receiver shape, another shape, or a different kind.
fn container_kind<'a>(
    contracts: impl Iterator<Item = &'a CollectionFlowContract>,
) -> Option<ContainerKind> {
    let mut kinds = contracts.map(|contract| {
        let receiver = contract.payload.roots.iter().find(|root| {
            matches!(
                root.root,
                CsmiCollectionFlowBoundaryRoot::Input(CsmiInputBoundaryRoot::Receiver(_))
            )
        })?;
        match receiver.shape {
            CsmiCollectionFlowShape::Keyed { .. } if contract.payload.sequence_effect.is_none() => {
                Some(ContainerKind::Keyed)
            }
            CsmiCollectionFlowShape::Sequence { .. } => Some(ContainerKind::Sequence),
            _ => None,
        }
    });
    let first = kinds.next()??;
    kinds.all(|kind| kind == Some(first)).then_some(first)
}

/// The most modeled calls one closed sequence container may have and still be
/// simulated position by position.
const MAX_SEQUENCE_CALLS: usize = 64;

/// The positions of a sequence container as each of its calls sees them: for
/// each call, the insertion ordinals at positions 0, 1, ... before the call,
/// and after it. `None` when any call's positions are not one fixed list.
///
/// The simulation is a forward data-flow pass over the procedure's control
/// flow. Every point holds the list that reaches it, and two different lists
/// meeting at a join, as a loop that inserts would make them, are unknown.
/// The allocation must not be in a cycle, so one invocation of the procedure
/// creates at most one object at this site and every alias holds that object.
///
/// Every point retains its own list, so a container with more than
/// [`MAX_SEQUENCE_CALLS`] modeled calls is not simulated: each call adds at
/// most one position, which bounds the retained state by the point count
/// times that limit.
fn simulate_sequence(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    constructor: CallSiteId,
    contracts: &[(
        &SemanticCallSite,
        CallSiteHandle,
        Arc<CollectionFlowContract>,
    )],
) -> Option<HashMap<CallSiteId, SequencePositions>> {
    #[derive(Clone, PartialEq, Eq)]
    enum Contents {
        /// No path to this point has run the constructor.
        Absent,
        Known(Vec<u32>),
        Unknown,
    }
    fn join(left: &Contents, right: &Contents) -> Contents {
        match (left, right) {
            // Every alias has no other definition, so a path that has not
            // run the constructor reaches no call on the object.
            (Contents::Absent, other) | (other, Contents::Absent) => other.clone(),
            (Contents::Known(left), Contents::Known(right)) if left == right => {
                Contents::Known(left.clone())
            }
            _ => Contents::Unknown,
        }
    }
    if contracts.len() > MAX_SEQUENCE_CALLS {
        return None;
    }
    let constructor_point = semantics.call_site(constructor)?.point;
    if reaches(semantics, constructor_point, constructor_point) {
        return None;
    }
    // Each call that inserts or replaces gets its own ordinal: its index among the
    // container's calls. A call reached twice with different contents is
    // unknown, so no ordinal is inserted twice.
    let calls = contracts
        .iter()
        .enumerate()
        .map(|(ordinal, (call, _, contract))| {
            let ordinal = u32::try_from(ordinal).expect("a call ordinal fits u32");
            (call.id, (*call, ordinal, contract.payload.sequence_effect))
        })
        .collect::<HashMap<_, _>>();
    let mut before: HashMap<CallSiteId, Contents> = HashMap::new();
    let mut reaching: HashMap<ProgramPointId, Contents> =
        HashMap::from_iter([(semantics.entry_point(), Contents::Absent)]);
    let mut worklist = VecDeque::from([semantics.entry_point()]);
    while let Some(point_id) = worklist.pop_front() {
        let mut contents = reaching[&point_id].clone();
        let point = semantics.point(point_id)?;
        for event in &point.events {
            let SemanticEffect::CallContinuation { call_site, kind } = &event.effect else {
                continue;
            };
            match (calls.get(call_site), kind) {
                (None, CallContinuationKind::Normal) if *call_site == constructor => {
                    contents = Contents::Known(Vec::new());
                }
                (Some((call, ordinal, effect)), CallContinuationKind::Normal) => {
                    let seen = before.entry(*call_site).or_insert(Contents::Absent);
                    *seen = join(seen, &contents);
                    contents = match &contents {
                        Contents::Known(positions) => {
                            match apply_sequence_effect(
                                semantics, call, *ordinal, *effect, positions,
                            ) {
                                Some(after) => Contents::Known(after),
                                None => Contents::Unknown,
                            }
                        }
                        _ => Contents::Unknown,
                    };
                }
                // A call that failed may have changed the list or not.
                (Some(_), _) => contents = Contents::Unknown,
                _ => {}
            }
        }
        for (_, edge) in semantics.successor_edges(point_id) {
            let previous = reaching.get(&edge.target_point);
            let joined =
                previous.map_or_else(|| contents.clone(), |previous| join(previous, &contents));
            if previous != Some(&joined) {
                reaching.insert(edge.target_point, joined);
                worklist.push_back(edge.target_point);
            }
        }
    }
    let mut positions = HashMap::with_capacity(calls.len());
    for (call_site, (call, ordinal, effect)) in &calls {
        let Some(Contents::Known(before)) = before.get(call_site) else {
            return None;
        };
        let after = apply_sequence_effect(semantics, call, *ordinal, *effect, before)?;
        positions.insert(
            *call_site,
            SequencePositions {
                before: before.clone(),
                after,
            },
        );
    }
    Some(positions)
}

/// The insertion ordinals at each position before and after one call.
struct SequencePositions {
    before: Vec<u32>,
    after: Vec<u32>,
}

/// The positions after `call` applies `effect` to `before`, or `None` when
/// a position is not a constant or is out of range, where the call throws.
fn apply_sequence_effect(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: &SemanticCallSite,
    ordinal: u32,
    effect: Option<CsmiCollectionFlowSequenceEffect>,
    before: &[u32],
) -> Option<Vec<u32>> {
    let mut after = before.to_vec();
    match effect {
        None => {}
        Some(CsmiCollectionFlowSequenceEffect::Insert {
            index: CsmiCollectionFlowIndex::Last,
        }) => after.push(ordinal),
        Some(CsmiCollectionFlowSequenceEffect::Insert {
            index: CsmiCollectionFlowIndex::Parameter { position },
        }) => {
            let index = constant_position(semantics, call, position)?;
            if index > after.len() {
                return None;
            }
            after.insert(index, ordinal);
        }
        Some(CsmiCollectionFlowSequenceEffect::Remove {
            index: CsmiCollectionFlowIndex::Parameter { position },
        }) => {
            let index = constant_position(semantics, call, position)?;
            if index >= after.len() {
                return None;
            }
            after.remove(index);
        }
        Some(CsmiCollectionFlowSequenceEffect::Replace {
            index: CsmiCollectionFlowIndex::Parameter { position },
        }) => {
            // The new element gets its own ordinal, so the old element's
            // contents stay behind in its cell without a kill.
            let index = constant_position(semantics, call, position)?;
            *after.get_mut(index)? = ordinal;
        }
        // Validation refuses every other effect.
        Some(_) => return None,
    }
    Some(after)
}

/// Whether `target` is reachable from `start` along one or more edges.
fn reaches(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    start: ProgramPointId,
    target: ProgramPointId,
) -> bool {
    let mut seen = HashSet::default();
    let mut stack = semantics
        .successor_edges(start)
        .map(|(_, edge)| edge.target_point)
        .collect::<Vec<_>>();
    while let Some(point) = stack.pop() {
        if point == target {
            return true;
        }
        if seen.insert(point) {
            stack.extend(
                semantics
                    .successor_edges(point)
                    .map(|(_, edge)| edge.target_point),
            );
        }
    }
    false
}

/// The value of the integer argument at `position` of `call`.
fn constant_position(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: &SemanticCallSite,
    position: u32,
) -> Option<usize> {
    let crate::analyzer::semantic::RuntimeArgument::Bound { argument, .. } = call.runtime_argument(
        position as usize,
        crate::analyzer::semantic::default_positional_width,
    ) else {
        return None;
    };
    match semantics.value(argument.value)?.kind {
        SemanticValueKind::UnsignedInteger(value) => usize::try_from(value).ok(),
        _ => None,
    }
}

/// How a container's projections name its cells.
enum CellResolver<'a> {
    /// Each constant key of `entry{key: parameter n} . entry-value` is a
    /// `Property` cell.
    Keyed {
        knowledge: &'a dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge,
    },
    /// Each insertion ordinal is an `Index` cell, found through the positions
    /// each call sees.
    Sequence {
        positions: HashMap<CallSiteId, SequencePositions>,
    },
}

impl CellResolver<'_> {
    /// The cells a receiver projection of `call` names, or `None` when the
    /// projection is not one this binder understands or its key or position
    /// is not a constant. `output` selects the receiver after the call.
    fn cells(
        &self,
        semantics: &crate::analyzer::semantic::ProcedureSemantics,
        call: &SemanticCallSite,
        projection: &CsmiProjection,
        output: bool,
    ) -> Option<Vec<AccessSelectorDraft>> {
        match self {
            Self::Keyed { knowledge } => {
                let key_position = entry_value_key(projection)?;
                let crate::analyzer::semantic::RuntimeArgument::Bound { argument, .. } = call
                    .runtime_argument(
                        key_position as usize,
                        crate::analyzer::semantic::default_positional_width,
                    )
                else {
                    return None;
                };
                let key = constant_string(semantics, argument.value, *knowledge)?;
                Some(vec![AccessSelectorDraft::Property(key)])
            }
            Self::Sequence { positions } => {
                let [step] = projection.steps.as_slice() else {
                    return None;
                };
                if step.kind != "element" {
                    return None;
                }
                let positions = positions.get(&call.id)?;
                let positions = if output {
                    &positions.after
                } else {
                    &positions.before
                };
                let ordinals = match step.index_selector()? {
                    CsmiCollectionFlowIndex::All => positions.clone(),
                    CsmiCollectionFlowIndex::Parameter { position } => {
                        vec![*positions.get(constant_position(semantics, call, position)?)?]
                    }
                    CsmiCollectionFlowIndex::Last if output => vec![*positions.last()?],
                    CsmiCollectionFlowIndex::Last => return None,
                };
                Some(
                    ordinals
                        .into_iter()
                        .map(|ordinal| AccessSelectorDraft::Index {
                            value: None,
                            constant: Some(u128::from(ordinal)),
                            identity: crate::analyzer::semantic::IndexedLocationIdentity::Element,
                        })
                        .collect(),
                )
            }
        }
    }
}

/// The values that hold the allocation: its result and every value an
/// ordinary local copy or a receiver write-back derives from one of them.
fn local_aliases(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    root: ValueId,
) -> HashSet<ValueId> {
    let mut aliases = HashSet::from_iter([root]);
    loop {
        let before = aliases.len();
        for point in semantics.points() {
            for event in &point.events {
                if let Some((source, target)) = alias_flow(&event.effect)
                    && aliases.contains(&source)
                {
                    aliases.insert(target);
                }
            }
        }
        if aliases.len() == before {
            return aliases;
        }
    }
}

/// A flow that copies a reference without creating a new object.
fn alias_flow(effect: &SemanticEffect) -> Option<(ValueId, ValueId)> {
    match effect {
        SemanticEffect::Assignment { target, value } => Some((*value, *target)),
        SemanticEffect::ValueFlow {
            kind:
                ValueFlowKind::Local
                | ValueFlowKind::AddressOf
                | ValueFlowKind::MemoryLoad { .. }
                | ValueFlowKind::LanguageDefined,
            source,
            target,
        } => Some((*source, *target)),
        _ => None,
    }
}

/// Whether any reference to the aliases is something other than a local copy
/// among themselves, the allocation's constructor call, the receiver of a call
/// on them, or the bound-method selection that produces such a call's callee.
///
/// This is an allow-list: every other event that names an alias, as
/// `heap::effect_names_any` sees it, is an escape. That predicate matches
/// every effect kind exhaustively, so a new kind cannot be missed here.
fn escapes(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    aliases: &HashSet<ValueId>,
    constructor: crate::analyzer::semantic::CallSiteId,
    receiver_calls: &[&crate::analyzer::semantic::SemanticCallSite],
) -> bool {
    // A receiver call may name the aliases only as its receiver.
    if receiver_calls.iter().any(|call| {
        aliases.contains(&call.callee)
            || call
                .arguments
                .iter()
                .any(|argument| aliases.contains(&argument.value))
    }) {
        return true;
    }
    // Java selects `map.put` as a bound method of the map, producing the
    // call's callee. That callee must reach nothing but its own call, or the
    // bound method (and the map with it) is published like `map::get`.
    let callees = receiver_calls
        .iter()
        .map(|call| call.callee)
        .collect::<HashSet<_>>();
    let allowed_call = |call_site: crate::analyzer::semantic::CallSiteId| {
        call_site == constructor || receiver_calls.iter().any(|call| call.id == call_site)
    };
    semantics.points().iter().any(|point| {
        point.events.iter().any(|event| match &event.effect {
            effect if alias_flow(effect).is_some() => {
                // The closure put every copy target from an alias into the
                // set, so a copy into an alias from outside it means the
                // local may hold another object.
                let (source, target) = alias_flow(effect).expect("matched an alias flow");
                (aliases.contains(&target) && !aliases.contains(&source))
                    || callees.contains(&source)
                    || callees.contains(&target)
            }
            SemanticEffect::CallableReference { result, callable }
                if callees.contains(result)
                    && callable
                        .bound_receiver
                        .is_some_and(|receiver| aliases.contains(&receiver)) =>
            {
                false
            }
            SemanticEffect::Invoke { call_site }
            | SemanticEffect::CallContinuation { call_site, .. }
                if allowed_call(*call_site) =>
            {
                false
            }
            effect => {
                super::super::heap::effect_names_any(semantics, effect, aliases)
                    || super::super::heap::effect_names_any(semantics, effect, &callees)
            }
        })
    })
}

/// Whether anything other than `call`'s own events reads `value`.
fn value_is_used(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: crate::analyzer::semantic::CallSiteId,
    value: ValueId,
) -> bool {
    let names = HashSet::from_iter([value]);
    semantics.points().iter().any(|point| {
        point.events.iter().any(|event| match &event.effect {
            SemanticEffect::Invoke { call_site }
            | SemanticEffect::CallContinuation { call_site, .. }
                if *call_site == call =>
            {
                false
            }
            effect => super::super::heap::effect_names_any(semantics, effect, &names),
        })
    })
}

/// The cell stores and loads one call's contract describes, or `None` when
/// any transfer names something other than cells `cells` resolves.
fn bind_transfers(
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
    allocation: crate::analyzer::semantic::AllocationId,
    contract: &CollectionFlowContract,
    cells: &CellResolver<'_>,
    limits: crate::analyzer::semantic::OracleLimits,
) -> Result<Option<Vec<CollectionCellTransfer>>, SemanticProviderError> {
    // The plan drops the summary's receiver transfers for a bound call, so
    // the contract must describe everything the call does: no callback, and
    // a result that is either unused or written by the contract.
    if !contract.payload.invocations.is_empty() || !call.normal_results.is_empty() {
        return Ok(None);
    }
    let writes_result = contract
        .payload
        .transfers
        .iter()
        .any(|transfer| matches!(transfer.destination.root, CsmiOutputBoundaryRoot::Result(_)));
    if !writes_result
        && call
            .result
            .is_some_and(|result| value_is_used(procedure.semantics(), call.id, result))
    {
        return Ok(None);
    }
    let Some(normal) = call.normal_continuation.target() else {
        return Ok(None);
    };
    let point = procedure
        .point_handle(normal)
        .expect("a normal continuation exists");
    let event_index = procedure
        .semantics()
        .point(normal)
        .expect("a normal continuation exists")
        .events
        .iter()
        .position(|event| {
            matches!(event.effect, SemanticEffect::CallContinuation {
                call_site,
                kind: CallContinuationKind::Normal,
            } if call_site == call.id)
        });
    let Some(event_index) = event_index else {
        return Ok(None);
    };
    let event_index = u32::try_from(event_index).expect("an event index fits u32");
    let locations = |projection: &CsmiProjection,
                     output: bool|
     -> Result<Option<Vec<ValueFlowEndpoint>>, SemanticProviderError> {
        let Some(selectors) = cells.cells(procedure.semantics(), call, projection, output) else {
            return Ok(None);
        };
        let mut locations = Vec::with_capacity(selectors.len());
        for selector in selectors {
            let (location, summary) = materialize_abstract_location(
                procedure,
                AccessPathDraft {
                    original_cell: None,
                    root: AccessPathRootDraft::Allocation(allocation),
                    selectors: vec![selector],
                    tail: AccessPathTail::Exact,
                    opaque_prefix: false,
                },
                limits,
            )?;
            assert!(!summary, "a one-selector allocation path is exact");
            locations.push(ValueFlowEndpoint::Location(Box::new(location)));
        }
        Ok(Some(locations))
    };
    let mut transfers = Vec::new();
    for transfer in &contract.payload.transfers {
        if writes_entry_key(transfer) {
            // The container proof checked that no call reads entry keys.
            continue;
        }
        match (
            &transfer.source.root,
            transfer.source.projection.as_ref(),
            &transfer.destination.root,
            transfer.destination.projection.as_ref(),
        ) {
            // value -> receiver . <cell>
            (
                CsmiInputBoundaryRoot::Parameter(parameter),
                None,
                CsmiOutputBoundaryRoot::Receiver(_),
                Some(projection),
            ) => {
                let crate::analyzer::semantic::RuntimeArgument::Bound {
                    argument: value, ..
                } = call.runtime_argument(
                    parameter.position as usize,
                    crate::analyzer::semantic::default_positional_width,
                )
                else {
                    return Ok(None);
                };
                let Some(targets) = locations(projection, true)? else {
                    return Ok(None);
                };
                let source = ValueFlowEndpoint::for_value(value_handle(procedure, value.value)?);
                transfers.extend(targets.into_iter().map(|target| CollectionCellTransfer {
                    point: point.clone(),
                    event_index,
                    source: source.clone(),
                    target,
                }));
            }
            // receiver . <cell> -> result
            (
                CsmiInputBoundaryRoot::Receiver(_),
                Some(projection),
                CsmiOutputBoundaryRoot::Result(result),
                None,
            ) if result.position == 0 => {
                let Some(value) = call.result else {
                    return Ok(None);
                };
                let Some(sources) = locations(projection, false)? else {
                    return Ok(None);
                };
                let target = ValueFlowEndpoint::for_value(value_handle(procedure, value)?);
                transfers.extend(sources.into_iter().map(|source| CollectionCellTransfer {
                    point: point.clone(),
                    event_index,
                    source,
                    target: target.clone(),
                }));
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(transfers))
}

/// Whether any transfer of `contract` reads an entry's key.
fn reads_entry_keys(contract: &CollectionFlowContract) -> bool {
    contract.payload.transfers.iter().any(|transfer| {
        transfer
            .source
            .projection
            .as_ref()
            .is_some_and(|projection| projection.steps.iter().any(|step| step.kind == "entry-key"))
    })
}

/// Whether `transfer` is `parameter n -> receiver.entry{key: parameter n}.entry-key`:
/// the key argument written as its own entry's key.
fn writes_entry_key(transfer: &CsmiCollectionFlowTransfer) -> bool {
    let (CsmiInputBoundaryRoot::Parameter(parameter), None, CsmiOutputBoundaryRoot::Receiver(_)) = (
        &transfer.source.root,
        transfer.source.projection.as_ref(),
        &transfer.destination.root,
    ) else {
        return false;
    };
    let Some([entry, component]) = transfer
        .destination
        .projection
        .as_ref()
        .map(|projection| projection.steps.as_slice())
    else {
        return false;
    };
    entry.kind == "entry"
        && component.kind == "entry-key"
        && parameter_key_position(entry) == Some(parameter.position)
}

/// The parameter position of `entry{key: parameter n} . entry-value`.
fn entry_value_key(projection: &CsmiProjection) -> Option<u32> {
    let [entry, component] = projection.steps.as_slice() else {
        return None;
    };
    if entry.kind != "entry" || component.kind != "entry-value" {
        return None;
    }
    parameter_key_position(entry)
}

/// The parameter position `n` of an `entry{key: parameter n}` step.
fn parameter_key_position(entry: &CsmiProjectionStep) -> Option<u32> {
    let key = entry.key_selector()?;
    if key.get("kind")?.as_str()? != "parameter" {
        return None;
    }
    u32::try_from(key.get("position")?.as_u64()?).ok()
}

/// The decoded value of a compile-time string constant.
fn constant_string(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    value: ValueId,
    knowledge: &dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge,
) -> Option<String> {
    match &semantics.value(value)?.kind {
        SemanticValueKind::ConstantString(payload) => {
            knowledge.semantic_string_constant_value(payload)
        }
        _ => None,
    }
}
