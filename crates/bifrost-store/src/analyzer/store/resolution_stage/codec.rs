//! Integer JSON codecs for one private stage path, completion or request.
//!
//! The body has twelve positions in the current layout, with the final
//! owner-continuation bit optional in older persisted rows:
//! `[start_symbols, start_symbol_tail, start_scopes, start_scope_tail,
//! end_symbols, end_symbol_tail, end_scopes, end_scope_tail, precedence,
//! witness, completion, owner_continued]`. Identity cells have different
//! authority here: non-shared cells retain the full tagged runtime integer,
//! and negative semantic cells are minus a request SharedNameId. The
//! universal root keeps its full Reserved integer. Nothing consults a durable
//! identity catalog.
//!
//! Completion is null for Complete or an array of reason arrays for Incomplete.
//! This preserves even raw empty, repeated or ordered incomplete reasons.
//! Symbol-attached stacks contain nodes, not further symbols, so the structural
//! walks below have fixed nesting depth. All variable numbering is per value.

use brokk_bifrost_core::analyzer::structural::resolution::{
    ALL_BOUNDARY_STATUSES, ALL_PRECEDENCE_TIERS, ALL_REJECTION_REASONS, CandidateOutcome,
};
use brokk_bifrost_store_api::resolution::{
    RustOpenBoundaryKind, RustOpenBoundaryProvenance, RustStandardCrate,
};
use serde_json::{Value, json};

use crate::CancellationToken;
use crate::analyzer::resolution::{
    BatchCandidateRequest, BindingFragmentId, BindingNodeId, EndpointSignature,
    LexicalChoiceRecord, PartialPath, PartialPathId, PartialScopedSymbol, PrecedenceStep,
    ResolutionCompletion, ResolutionIncompleteReason, SemanticId, SharedNameId, StackPattern,
    StackVariableId, WitnessStep,
};
use crate::analyzer::store::StoreError;
use crate::analyzer::store::resolution_prepare::resolution_rows::{
    RootKeyBuilder, candidate_outcome_code, code, from_code, lexical_choice_reason,
};
use crate::analyzer::store::resolution_prepare::stored_integer as integer;
use crate::hash::HashMap;

// The existing runtime model's layout. Decoding reconstructs through its
// validated constructors; it never manufactures an ID from unchecked bits.
const KIND_SHIFT: u32 = 61;
const PAYLOAD_MASK: u64 = (1 << KIND_SHIFT) - 1;
const CONTEXT_BASE: u64 = 1 << 60;

fn runtime_parts(cell: i64) -> (u64, u64) {
    let value = u64::try_from(cell).expect("a stage runtime coordinate is nonnegative");
    (value >> KIND_SHIFT, value & PAYLOAD_MASK)
}

fn local_parts(payload: u64) -> (u32, u32) {
    let ordinal = u32::try_from(payload >> 32).expect("a runtime mount ordinal fits u32");
    assert!(
        ordinal < BindingFragmentId::unmounted().ordinal(),
        "a stage coordinate belongs to a mounted fragment: {ordinal}"
    );
    let key = u32::try_from(payload & u64::from(u32::MAX)).expect("a runtime local key fits u32");
    (ordinal, key)
}

#[doc(hidden)]
pub fn encode_semantic(semantic: SemanticId) -> i64 {
    let cell = if let Some(shared) = semantic.shared_name_id() {
        assert!(shared.get() > 0, "a signed stage shared name is positive");
        -i64::from(shared.get())
    } else {
        i64::try_from(semantic.get()).expect("a runtime semantic fits a SQLite integer")
    };
    assert_eq!(decode_semantic(cell), semantic);
    cell
}

#[doc(hidden)]
pub fn decode_semantic(cell: i64) -> SemanticId {
    if cell < 0 {
        let shared = u32::try_from(cell.unsigned_abs())
            .expect("a stage shared name fits the request SharedNameId domain");
        let shared = if shared < SharedNameId::PER_REQUEST_BASE {
            SharedNameId::interned(i64::from(shared))
        } else {
            SharedNameId::per_request(shared - SharedNameId::PER_REQUEST_BASE)
        };
        return SemanticId::shared_name(shared);
    }
    let (kind, payload) = runtime_parts(cell);
    match kind {
        0 => {
            let (ordinal, key) = local_parts(payload);
            SemanticId::local(ordinal, key)
        }
        2 if payload < CONTEXT_BASE => SemanticId::operation_local(payload),
        2 => SemanticId::context_local(payload - CONTEXT_BASE),
        other => panic!("a non-shared stage semantic has Local or Operation kind: {other}"),
    }
}

#[doc(hidden)]
pub fn encode_node(node: BindingNodeId) -> i64 {
    let cell = i64::try_from(node.get()).expect("a runtime node fits a SQLite integer");
    assert_eq!(decode_node(cell), node);
    cell
}

#[doc(hidden)]
pub fn decode_node(cell: i64) -> BindingNodeId {
    let (kind, payload) = runtime_parts(cell);
    match kind {
        0 => {
            let (ordinal, key) = local_parts(payload);
            BindingNodeId::local(ordinal, key)
        }
        2 if payload < CONTEXT_BASE => BindingNodeId::operation_local(payload),
        2 => BindingNodeId::context_local(payload - CONTEXT_BASE),
        3 if payload == 0 => BindingNodeId::universal_root(),
        other => panic!(
            "a stage node has Local, Operation or universal-root coordinates: {other}, {payload}"
        ),
    }
}

#[doc(hidden)]
pub fn encode_path_id(path: PartialPathId) -> i64 {
    let cell = i64::try_from(path.get()).expect("a runtime path fits a SQLite integer");
    assert_eq!(decode_path_id(cell), path);
    cell
}

pub(in crate::analyzer::store) fn decode_path_id(cell: i64) -> PartialPathId {
    let (kind, payload) = runtime_parts(cell);
    match kind {
        0 => {
            let (ordinal, key) = local_parts(payload);
            PartialPathId::local(ordinal, key)
        }
        2 if payload < CONTEXT_BASE => PartialPathId::operation_local(payload),
        2 => PartialPathId::context_local(payload - CONTEXT_BASE),
        other => panic!("a stage path has Local or Operation kind: {other}"),
    }
}

fn array<'a>(value: &'a Value, what: &str) -> crate::analyzer::store::Result<&'a [Value]> {
    super::super::resolution_prepare::require_array(value, |value| {
        format!("stage {what} is an array: {value}")
    })
}
fn arity<'a>(
    value: &'a Value,
    what: &str,
    n: usize,
) -> crate::analyzer::store::Result<&'a [Value]> {
    let cells = array(value, what)?;
    if cells.len() != n {
        return Err(StoreError::corrupt(format!(
            "invalid stage {what} arity: {}",
            cells.len()
        )));
    }
    Ok(cells)
}
fn u32_cell(value: &Value, what: &str) -> crate::analyzer::store::Result<u32> {
    let n = integer(value, what)?;
    u32::try_from(n).map_err(|_| StoreError::corrupt(format!("invalid stage {what}: {n}")))
}
fn checked_node(cell: i64) -> crate::analyzer::store::Result<BindingNodeId> {
    if cell < 0 {
        return Err(StoreError::corrupt(format!("negative stage node: {cell}")));
    }
    let (kind, payload) = runtime_parts(cell);
    if (kind == 0 && payload >> 32 < u64::from(BindingFragmentId::unmounted().ordinal()))
        || kind == 2
        || (kind == 3 && payload == 0)
    {
        Ok(decode_node(cell))
    } else {
        Err(StoreError::corrupt(format!("invalid stage node: {cell}")))
    }
}

fn variable_cell(
    variables: &mut HashMap<StackVariableId, i64>,
    variable: Option<StackVariableId>,
) -> Value {
    variable.map_or(Value::Null, |variable| {
        let next = i64::try_from(variables.len()).expect("one path's variables fit an integer");
        Value::from(*variables.entry(variable).or_insert(next))
    })
}

fn decode_variable(cell: &Value) -> crate::analyzer::store::Result<Option<StackVariableId>> {
    if cell.is_null() {
        return Ok(None);
    }
    let n = integer(cell, "stack variable")?;
    let n = u64::try_from(n)
        .ok()
        .filter(|n| *n < CONTEXT_BASE)
        .ok_or_else(|| StoreError::corrupt(format!("invalid stage variable: {n}")))?;
    Ok(Some(StackVariableId::operation_local(n)))
}

fn endpoint_cells(
    endpoint: &EndpointSignature,
    variables: &mut HashMap<StackVariableId, i64>,
) -> Vec<Value> {
    // The endpoint node lives in a keyed column rather than these four cells.
    encode_node(endpoint.node());
    let symbols = endpoint
        .symbols()
        .fixed()
        .iter()
        .map(|symbol| {
            let semantic = encode_semantic(symbol.symbol());
            match symbol.scopes() {
                None => Value::from(semantic),
                Some(scopes) => json!([
                    semantic,
                    scopes
                        .fixed()
                        .iter()
                        .copied()
                        .map(encode_node)
                        .collect::<Vec<_>>(),
                    variable_cell(variables, scopes.tail()),
                ]),
            }
        })
        .collect::<Vec<_>>();
    vec![
        Value::Array(symbols),
        variable_cell(variables, endpoint.symbols().tail()),
        json!(
            endpoint
                .scopes()
                .fixed()
                .iter()
                .copied()
                .map(encode_node)
                .collect::<Vec<_>>()
        ),
        variable_cell(variables, endpoint.scopes().tail()),
    ]
}

pub(in crate::analyzer::store) fn decode_endpoint(
    node: i64,
    cells: &str,
) -> crate::analyzer::store::Result<EndpointSignature> {
    let document: Value = serde_json::from_str(cells)
        .map_err(|e| StoreError::corrupt(format!("invalid stage endpoint JSON: {e}")))?;
    endpoint_from_cells(checked_node(node)?, arity(&document, "endpoint", 4)?)
}

#[cfg(test)]
pub(in crate::analyzer::store) fn encode_endpoint(endpoint: &EndpointSignature) -> String {
    serde_json::to_string(&endpoint_cells(endpoint, &mut HashMap::default()))
        .expect("a structured stage endpoint serializes to JSON")
}

fn endpoint_from_cells(
    node: BindingNodeId,
    cells: &[Value],
) -> crate::analyzer::store::Result<EndpointSignature> {
    if cells.len() != 4 {
        return Err(StoreError::corrupt("invalid stage endpoint arity"));
    }
    let symbols = array(&cells[0], "symbols")?
        .iter()
        .map(|symbol| {
            if let Some(value) = symbol.as_i64() {
                return Ok(PartialScopedSymbol::unscoped(completion_semantic_cell(
                    value,
                )?));
            }
            let symbol = arity(symbol, "scoped symbol", 3)?;
            let scopes = array(&symbol[1], "attached scopes")?
                .iter()
                .map(|scope| checked_node(integer(scope, "attached scope")?))
                .collect::<crate::analyzer::store::Result<Vec<_>>>()?;
            Ok(PartialScopedSymbol::scoped(
                completion_semantic_cell(integer(&symbol[0], "symbol semantic")?)?,
                StackPattern::new(scopes, decode_variable(&symbol[2])?),
            ))
        })
        .collect::<crate::analyzer::store::Result<Vec<_>>>()?;
    let scopes = array(&cells[2], "scopes")?
        .iter()
        .map(|scope| checked_node(integer(scope, "scope")?))
        .collect::<crate::analyzer::store::Result<Vec<_>>>()?;
    Ok(EndpointSignature::new_scoped(
        node,
        StackPattern::new(symbols, decode_variable(&cells[1])?),
        StackPattern::new(scopes, decode_variable(&cells[3])?),
    ))
}

#[doc(hidden)]
pub fn encode_path(path: &PartialPath) -> crate::analyzer::store::Result<String> {
    reject_unclassified_completion(path.completion())?;
    for record in path.lexical_choices() {
        reject_unclassified_reason(&record.reason)?;
    }
    let mut variables = HashMap::default();
    let mut cells = endpoint_cells(path.start(), &mut variables);
    cells.extend(endpoint_cells(path.end(), &mut variables));
    cells.push(json!(
        path.precedence()
            .iter()
            .map(|step| (
                code(ALL_PRECEDENCE_TIERS, step.tier),
                step.ordinal,
                encode_semantic(step.semantic),
            ))
            .collect::<Vec<_>>()
    ));
    cells.push(Value::Array(
        path.witness()
            .iter()
            .map(|step| match step {
                WitnessStep::Node(node) => Value::from(encode_node(*node)),
                WitnessStep::Candidate { semantic, outcome } => json!([
                    1,
                    encode_semantic(*semantic),
                    candidate_outcome_code(*outcome),
                ]),
                WitnessStep::Boundary { semantic, status } => json!([
                    2,
                    encode_semantic(*semantic),
                    code(ALL_BOUNDARY_STATUSES, *status),
                ]),
            })
            .collect(),
    ));
    cells.push(completion_cell(path.completion()));
    cells.push(json!(i64::from(path.owner_continued())));
    cells.push(json!(path.root_import_activation()));
    cells.push(json!([
        path.lexical_choices()
            .iter()
            .map(|record| json!([
                record.source_fragment.ordinal(),
                encode_path_id(record.source_path),
                encode_node(record.owner),
                record.segment_position,
                record
                    .precedence
                    .iter()
                    .map(|step| json!([
                        code(ALL_PRECEDENCE_TIERS, step.tier),
                        step.ordinal,
                        encode_semantic(step.semantic),
                    ]))
                    .collect::<Vec<_>>(),
                completion_cell(&ResolutionCompletion::incomplete([record.reason])),
            ]))
            .collect::<Vec<_>>(),
        path.addressed_lexical_choice(),
        path.segment_count(),
    ]));
    cells.push(
        path.rust_route_topology
            .map(|topology| json!(topology.encoded()))
            .unwrap_or(Value::Null),
    );
    cells.push(json!(path.rust_lexical_shadowability().map(i64::from)));
    Ok(serde_json::to_string(&cells).expect("a structured stage path serializes to JSON"))
}

#[doc(hidden)]
pub fn decode_path(
    start: i64,
    end: i64,
    body: &str,
) -> crate::analyzer::store::Result<PartialPath> {
    let document: Value = serde_json::from_str(body)
        .map_err(|e| StoreError::corrupt(format!("invalid stage path JSON: {e}")))?;
    let cells = array(&document, "path")?;
    if !matches!(cells.len(), 11..=16) {
        return Err(StoreError::corrupt("invalid stage path arity"));
    }
    let precedence = stage_precedence(&cells[8])?;
    let witness = array(&cells[9], "witness")?
        .iter()
        .map(|step| {
            if let Some(node) = step.as_i64() {
                return Ok(WitnessStep::Node(checked_node(node)?));
            }
            let step = arity(step, "witness", 3)?;
            let semantic = completion_semantic_cell(integer(&step[1], "witness semantic")?)?;
            let payload = integer(&step[2], "witness payload")?;
            match integer(&step[0], "witness tag")? {
                1 => {
                    if payload < 0 {
                        return Err(StoreError::corrupt("negative candidate outcome"));
                    }
                    Ok(WitnessStep::Candidate {
                        semantic,
                        outcome: if payload == 0 {
                            CandidateOutcome::Selected
                        } else {
                            CandidateOutcome::Rejected(from_code(
                                ALL_REJECTION_REASONS,
                                payload - 1,
                                "rejection reason",
                            )?)
                        },
                    })
                }
                2 => Ok(WitnessStep::Boundary {
                    semantic,
                    status: from_code(ALL_BOUNDARY_STATUSES, payload, "boundary status")?,
                }),
                tag => Err(StoreError::corrupt(format!(
                    "invalid stage witness tag: {tag}"
                ))),
            }
        })
        .collect::<crate::analyzer::store::Result<Vec<_>>>()?;
    let owner_continued = match cells
        .get(11)
        .map(|v| integer(v, "owner continuation"))
        .transpose()?
    {
        None | Some(0) => false,
        Some(1) => true,
        Some(n) => {
            return Err(StoreError::corrupt(format!(
                "invalid owner continuation: {n}"
            )));
        }
    };
    let activation = cells
        .get(12)
        .filter(|v| !v.is_null())
        .map(|v| u32_cell(v, "root activation"))
        .transpose()?;
    let mut path = PartialPath::new(
        endpoint_from_cells(checked_node(start)?, &cells[..4])?,
        endpoint_from_cells(checked_node(end)?, &cells[4..8])?,
        precedence,
        witness,
        completion_from_cell(&cells[10])?,
    )
    .with_root_import_activation(activation);
    if let Some(topology) = cells.get(14).filter(|v| !v.is_null()) {
        let topology = integer(topology, "Rust route topology")?;
        if topology <= 0 && topology != i64::MIN {
            return Err(StoreError::corrupt("invalid Rust route topology"));
        }
        path.rust_route_topology =
            Some(crate::analyzer::resolution::model::RustRouteTopology::from_encoded(topology));
    }
    let shadowable = match cells
        .get(15)
        .filter(|v| !v.is_null())
        .map(|v| integer(v, "Rust lexical shadowability"))
        .transpose()?
    {
        None => None,
        Some(0) => Some(false),
        Some(1) => Some(true),
        Some(value) => {
            return Err(StoreError::corrupt(format!(
                "invalid Rust lexical shadowability: {value}"
            )));
        }
    };
    path = path.with_rust_lexical_shadowability(shadowable);
    if let Some(metadata) = cells.get(13) {
        let metadata = arity(metadata, "lexical metadata", 3)?;
        let records = array(&metadata[0], "lexical records")?
            .iter()
            .map(|record| {
                let record = arity(record, "lexical record", 6)?;
                let fragment = u32_cell(&record[0], "source fragment")?;
                if fragment >= BindingFragmentId::unmounted().ordinal() {
                    return Err(StoreError::corrupt("invalid source fragment"));
                }
                Ok(LexicalChoiceRecord {
                    source_fragment: BindingFragmentId::at_ordinal(fragment),
                    source_path: completion_path_cell(integer(&record[1], "source path")?)?,
                    owner: checked_node(integer(&record[2], "owner")?)?,
                    segment_position: u32_cell(&record[3], "segment position")?,
                    precedence: stage_precedence(&record[4])?.into_boxed_slice(),
                    reason: lexical_choice_reason(&record[5], completion_from_cell)?,
                })
            })
            .collect::<crate::analyzer::store::Result<Vec<_>>>()?
            .into_boxed_slice();
        let addressed = if metadata[1].is_null() {
            None
        } else {
            let n = integer(&metadata[1], "address")?;
            Some(usize::try_from(n).map_err(|_| StoreError::corrupt("invalid lexical address"))?)
        };
        let count = u32_cell(&metadata[2], "segment count")?;
        if count == 0 || addressed.is_some_and(|index| index >= records.len()) {
            return Err(StoreError::corrupt("invalid lexical metadata"));
        }
        path = path.with_lexical_metadata(records, addressed, count);
    }
    Ok(if owner_continued {
        path.with_owner_continued()
    } else {
        path
    })
}

fn stage_precedence(cell: &Value) -> crate::analyzer::store::Result<Vec<PrecedenceStep>> {
    array(cell, "precedence")?
        .iter()
        .map(|step| {
            let step = arity(step, "precedence step", 3)?;
            Ok(PrecedenceStep {
                tier: from_code(ALL_PRECEDENCE_TIERS, integer(&step[0], "tier")?, "tier")?,
                ordinal: u32_cell(&step[1], "ordinal")?,
                semantic: completion_semantic_cell(integer(&step[2], "semantic")?)?,
            })
        })
        .collect()
}

// Tags 0..=3 retain the durable reason vocabulary's order. The additional
// tags are private stage vocabulary, not new durable completion kinds. Tags are
// appended and never renumbered; the decoder rejects an unknown tag.
fn reject_unclassified_reason(
    reason: &ResolutionIncompleteReason,
) -> crate::analyzer::store::Result<()> {
    // A stored-gap origin is attached only where reasons leave the store, so
    // a staged completion never carries one.
    debug_assert!(
        !matches!(reason, ResolutionIncompleteReason::StoredGap { .. }),
        "a staged completion is built from bare reasons: {reason:?}"
    );
    if matches!(
        reason,
        ResolutionIncompleteReason::Unclassified(_)
            | ResolutionIncompleteReason::ProviderPublicationChanged(_)
            | ResolutionIncompleteReason::OverlayFrontierUnknown(_)
            | ResolutionIncompleteReason::InactiveCfgTarget(_)
            | ResolutionIncompleteReason::RustUnownedReverseCaller(_)
    ) {
        return Err(crate::analyzer::store::StoreError::new(
            "reader-local Unclassified completion cannot be staged",
        ));
    }
    Ok(())
}

fn reject_unclassified_completion(
    completion: &ResolutionCompletion,
) -> crate::analyzer::store::Result<()> {
    if let ResolutionCompletion::Incomplete(reasons) = completion {
        for reason in reasons.iter() {
            reject_unclassified_reason(reason)?;
        }
    }
    Ok(())
}

fn completion_cell(completion: &ResolutionCompletion) -> Value {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Value::Null;
    };
    Value::Array(
        reasons
            .iter()
            .map(|reason| match reason {
                ResolutionIncompleteReason::StoredGap { .. } => {
                    unreachable!("a stored-gap origin is never staged")
                }
                ResolutionIncompleteReason::Unclassified(_)
                | ResolutionIncompleteReason::ProviderPublicationChanged(_)
                | ResolutionIncompleteReason::OverlayFrontierUnknown(_)
                | ResolutionIncompleteReason::InactiveCfgTarget(_)
                | ResolutionIncompleteReason::RustUnownedReverseCaller(_) => {
                    unreachable!("Unclassified is rejected before stage encoding")
                }
                ResolutionIncompleteReason::Cancelled => json!([8, 0]),
                ResolutionIncompleteReason::CyclicExpansion(path) => {
                    json!([0, encode_path_id(*path)])
                }
                ResolutionIncompleteReason::InconsistentPrecedence(semantic) => {
                    json!([1, encode_semantic(*semantic)])
                }
                ResolutionIncompleteReason::OpenBoundary {
                    semantic,
                    status,
                    provenance,
                } => json!([
                    2,
                    encode_semantic(*semantic),
                    code(ALL_BOUNDARY_STATUSES, *status),
                    provenance.map(|p| [
                        match p.kind {
                            RustOpenBoundaryKind::StdPrelude => 0,
                            RustOpenBoundaryKind::ExternPrelude => 1,
                            RustOpenBoundaryKind::AbsoluteStandard => 2,
                        },
                        match p.krate {
                            RustStandardCrate::Std => 0,
                            RustStandardCrate::Core => 1,
                            RustStandardCrate::Alloc => 2,
                        }
                    ])
                ]),
                ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                    json!([3, encode_semantic(*semantic)])
                }
                ResolutionIncompleteReason::CyclicPrefixDependency(semantic) => {
                    json!([4, encode_semantic(*semantic)])
                }
                ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic) => {
                    json!([5, encode_semantic(*semantic)])
                }
                ResolutionIncompleteReason::TimeBudgetExceeded(semantic) => {
                    json!([9, encode_semantic(*semantic)])
                }
                ResolutionIncompleteReason::UnmountedFile { fragment } => {
                    assert!(
                        fragment.ordinal() < BindingFragmentId::unmounted().ordinal(),
                        "an unmounted-file reason identifies a selected fragment"
                    );
                    json!([6, fragment.ordinal()])
                }
                ResolutionIncompleteReason::ReceiverSubclassObligation(semantic) => {
                    json!([7, encode_semantic(*semantic)])
                }
            })
            .collect(),
    )
}

/// A completion payload naming a path: the runtime path coordinate is
/// nonnegative and has Local or Operation kind.
fn completion_path_cell(payload: i64) -> crate::analyzer::store::Result<PartialPathId> {
    if payload < 0 {
        return Err(StoreError::corrupt(format!(
            "a stage completion path coordinate is nonnegative: {payload}"
        )));
    }
    let (kind, _) = runtime_parts(payload);
    if kind != 0 && kind != 2 {
        return Err(StoreError::corrupt(format!(
            "a stage completion path coordinate has Local or Operation kind: {kind}"
        )));
    }
    if kind == 0 && (payload >> 32) as u64 >= u64::from(BindingFragmentId::unmounted().ordinal()) {
        return Err(StoreError::corrupt(format!(
            "a stage completion local coordinate has a mounted fragment: {payload}"
        )));
    }
    Ok(decode_path_id(payload))
}

/// A completion payload naming a semantic: a negative cell is minus a request
/// SharedNameId; a nonnegative cell has Local or Operation kind.
pub(super) fn completion_semantic_cell(payload: i64) -> crate::analyzer::store::Result<SemanticId> {
    if payload < 0 {
        if payload.unsigned_abs() > u64::from(u32::MAX) {
            return Err(StoreError::corrupt(format!(
                "a stage completion shared name fits the request SharedNameId domain: {payload}"
            )));
        }
        return Ok(decode_semantic(payload));
    }
    let (kind, _) = runtime_parts(payload);
    if kind != 0 && kind != 2 {
        return Err(StoreError::corrupt(format!(
            "a stage completion semantic has Local or Operation kind: {kind}"
        )));
    }
    if kind == 0 && (payload >> 32) as u64 >= u64::from(BindingFragmentId::unmounted().ordinal()) {
        return Err(StoreError::corrupt(format!(
            "a stage completion local coordinate has a mounted fragment: {payload}"
        )));
    }
    Ok(decode_semantic(payload))
}

fn decode_rust_boundary_provenance(
    value: Option<&Value>,
) -> crate::analyzer::store::Result<Option<RustOpenBoundaryProvenance>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let cells = value
        .as_array()
        .filter(|cells| cells.len() == 2)
        .ok_or_else(|| StoreError::corrupt("invalid Rust open boundary provenance"))?;
    let kind = match cells[0].as_i64() {
        Some(0) => RustOpenBoundaryKind::StdPrelude,
        Some(1) => RustOpenBoundaryKind::ExternPrelude,
        Some(2) => RustOpenBoundaryKind::AbsoluteStandard,
        _ => return Err(StoreError::corrupt("invalid Rust open boundary kind")),
    };
    let krate = match cells[1].as_i64() {
        Some(0) => RustStandardCrate::Std,
        Some(1) => RustStandardCrate::Core,
        Some(2) => RustStandardCrate::Alloc,
        _ => return Err(StoreError::corrupt("invalid Rust open boundary crate")),
    };
    Ok(Some(RustOpenBoundaryProvenance { kind, krate }))
}

fn completion_from_cell(cell: &Value) -> crate::analyzer::store::Result<ResolutionCompletion> {
    if cell.is_null() {
        return Ok(ResolutionCompletion::Complete);
    }
    let items = cell.as_array().ok_or_else(|| {
        StoreError::corrupt(format!("a stage completion is a JSON array: {cell}"))
    })?;
    if items.is_empty() {
        return Err(StoreError::corrupt(
            "a stage incomplete completion requires a reason",
        ));
    }
    let mut reasons = Vec::new();
    for reason in items {
        let reason = reason.as_array().ok_or_else(|| {
            StoreError::corrupt(format!(
                "a stage completion reason is a JSON array: {reason}"
            ))
        })?;
        if reason.is_empty() {
            return Err(StoreError::corrupt("a stage completion reason has a tag"));
        }
        let tag = reason[0].as_i64().ok_or_else(|| {
            StoreError::corrupt(format!(
                "a stage completion reason tag is an integer: {}",
                reason[0]
            ))
        })?;
        let expected = if tag == 2 { 3 } else { 2 };
        if reason.len() != expected && !(tag == 2 && reason.len() == 4) {
            return Err(StoreError::corrupt(format!(
                "a stage completion reason has its tag's payload shape: tag {tag}, {} positions",
                reason.len()
            )));
        }
        let payload = reason[1].as_i64().ok_or_else(|| {
            StoreError::corrupt(format!(
                "a stage completion payload is an integer: {}",
                reason[1]
            ))
        })?;
        reasons.push(match tag {
            0 => ResolutionIncompleteReason::CyclicExpansion(completion_path_cell(payload)?),
            1 => ResolutionIncompleteReason::InconsistentPrecedence(completion_semantic_cell(
                payload,
            )?),
            2 => ResolutionIncompleteReason::OpenBoundary {
                semantic: completion_semantic_cell(payload)?,
                status: from_code(
                    ALL_BOUNDARY_STATUSES,
                    reason[2].as_i64().ok_or_else(|| {
                        StoreError::corrupt(format!(
                            "a stage open boundary status is an integer: {}",
                            reason[2]
                        ))
                    })?,
                    "boundary status",
                )?,
                provenance: decode_rust_boundary_provenance(reason.get(3))?,
            },
            3 => {
                ResolutionIncompleteReason::UnsupportedSemantic(completion_semantic_cell(payload)?)
            }
            4 => ResolutionIncompleteReason::CyclicPrefixDependency(completion_semantic_cell(
                payload,
            )?),
            5 => ResolutionIncompleteReason::ReceiverBudgetExhausted(completion_semantic_cell(
                payload,
            )?),
            6 => {
                let ordinal = u32::try_from(payload).map_err(|_| {
                    StoreError::corrupt(format!(
                        "a stage completion fragment ordinal fits u32: {payload}"
                    ))
                })?;
                if ordinal >= BindingFragmentId::unmounted().ordinal() {
                    return Err(StoreError::corrupt(format!(
                        "an unmounted-file reason identifies a selected fragment: {ordinal}"
                    )));
                }
                ResolutionIncompleteReason::UnmountedFile {
                    fragment: BindingFragmentId::at_ordinal(ordinal),
                }
            }
            7 => ResolutionIncompleteReason::ReceiverSubclassObligation(completion_semantic_cell(
                payload,
            )?),
            8 if payload == 0 => ResolutionIncompleteReason::Cancelled,
            9 => ResolutionIncompleteReason::TimeBudgetExceeded(completion_semantic_cell(payload)?),
            other => {
                return Err(StoreError::corrupt(format!(
                    "unknown stage completion tag: {other}"
                )));
            }
        });
    }
    Ok(ResolutionCompletion::Incomplete(reasons.into()))
}

pub(in crate::analyzer::store) fn encode_completion(
    completion: &ResolutionCompletion,
) -> crate::analyzer::store::Result<Option<String>> {
    reject_unclassified_completion(completion)?;
    let cell = completion_cell(completion);
    if cell.is_null() {
        return Ok(None);
    }
    Ok(Some(serde_json::to_string(&cell).expect(
        "a structured stage completion serializes to JSON",
    )))
}

pub(in crate::analyzer::store) fn decode_completion(
    body: Option<&str>,
) -> crate::analyzer::store::Result<ResolutionCompletion> {
    let Some(body) = body else {
        return Ok(ResolutionCompletion::Complete);
    };
    let cell: Value = serde_json::from_str(body).map_err(|error| {
        StoreError::corrupt(format!("a stage completion is valid JSON: {error}"))
    })?;
    if !cell.is_array() {
        return Err(StoreError::corrupt(format!(
            "a nonnull stage completion column contains a reason array: {cell}"
        )));
    }
    completion_from_cell(&cell)
}

/// Every valid stage symbol is representable, including foreign mounted and
/// operation/context symbols. Boundaries include only proper prefixes, exactly
/// as for a fully represented ordinary request. SQL keeps the tail predicate.
pub(in crate::analyzer::store) fn root_candidate_request(
    ordinal: usize,
    request: &BatchCandidateRequest,
    cancellation: &CancellationToken,
) -> Option<String> {
    let mut key = RootKeyBuilder::default();
    for symbol in request.endpoint().symbols().fixed() {
        if cancellation.is_cancelled() {
            return None;
        }
        let semantic = encode_semantic(symbol.symbol());
        if semantic < 0 {
            key.push(None, Some(-semantic), symbol.scopes().is_some());
        } else {
            key.push(Some(semantic), None, symbol.scopes().is_some());
        }
    }
    if cancellation.is_cancelled() {
        return None;
    }
    let (key, mut boundaries) = key.finish();
    boundaries
        .pop()
        .expect("every root key has its final boundary");
    Some(
        serde_json::to_string(&(
            ordinal,
            key,
            i64::from(request.endpoint().symbols().tail().is_some()),
            1,
            boundaries,
        ))
        .expect("a structured stage root request serializes to JSON"),
    )
}

/// Decode the checked structured node tag shared by ordinary and stage rows.
pub(in crate::analyzer::store) fn decode_node_kind(
    kind: i64,
    semantic: Option<SemanticId>,
    target: Option<BindingNodeId>,
) -> crate::analyzer::resolution::BindingNodeKind {
    use crate::analyzer::resolution::BindingNodeKind;
    match kind {
        0 => BindingNodeKind::Root,
        1 => BindingNodeKind::Scope,
        2 => BindingNodeKind::PushSymbol(semantic.expect("push node semantic")),
        3 => BindingNodeKind::PopSymbol(semantic.expect("pop node semantic")),
        4 => BindingNodeKind::PushScopedSymbol(semantic.expect("scoped push node semantic")),
        5 => BindingNodeKind::PopScopedSymbol(semantic.expect("scoped pop node semantic")),
        6 => BindingNodeKind::DropScopes,
        7 => BindingNodeKind::JumpToScope(target.expect("jump node target")),
        8 => BindingNodeKind::Reference(semantic.expect("reference node semantic")),
        9 => BindingNodeKind::Definition(semantic.expect("definition node semantic")),
        kind => panic!("invalid checked node kind: {kind}"),
    }
}

#[cfg(test)]
#[path = "codec_tests.rs"]
mod tests;
