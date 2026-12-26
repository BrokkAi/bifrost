//! Stored procedures back to lowered procedures.
//!
//! The rows were written by this module's encoder, grouped by `stored.rs`,
//! and sealed with a digest, but they are persisted input all the same: a
//! tag outside its enum, a missing field, a malformed JSONB value or a row
//! that contradicts its neighbours is corruption, and every such failure is
//! a typed [`StoreError`] naming the table, the blob, the row's key and the
//! column. Nothing here panics on stored data.

use rusqlite::{Connection, OptionalExtension};
use serde_json::Value as Json;
use std::sync::Arc;

use super::codes::{
    AllocationKindTag, ArgumentDomainTag, BackingStoreOffsetTag, CallableReferenceKindTag,
    CallableTargetTag, CaptureModeTag, CaptureSourceTag, CompletenessTag, ContinuationTag,
    DropBehaviorTag, EffectTag, ExpansionTag, GapSubjectTag, GuardPredicateTag,
    IncompleteReasonTag, IncompleteSubjectTag, MemoryLocationKindTag, MemoryValueCopyTag,
    MultiplicityTag, OutcomeTag, PartialPortTag, PlaceTag, PointerAccessWidthTag,
    PointerByteOffsetTag, PointerInvalidationTargetTag, PointerOriginKindTag, ProofTag, RowCode,
    ScopeEndAtTag, SynchronizationPayloadCopyTag, SynchronizationPayloadTag, TargetResolutionTag,
    TransferKindTag, TransferOperationTag, ValueFlowKindTag, ValueKindTag,
};
use super::stored::{
    BlobImage, Cell, IdentityJson, Place, ProcedureImage, RowRef, parse_digest, stream_rows,
};
use super::{
    SemanticIrMountScope, SemanticIrPublicationOutcome, StoreError, StoredFootprintCoverage,
    StoredFootprintRefusal, Table,
};
use crate::analyzer::semantic::CallTargetDispatch;
use crate::analyzer::semantic::partial_flow::fixpoint::{
    PartialFlow, PartialFlowOutcome, ProcedurePartialFlows,
};
use crate::analyzer::semantic::partial_flow::ports::{
    CallSlotPhase, HeapSelector, PartialFlowPort, PortId,
};
use crate::analyzer::semantic::{
    AccessPathTail, AllocationId, AllocationKind, AllocationSite, ArgumentDomain,
    ArtifactCallableTarget, BackingStoreOffset, BasicBlock, BlockId, CallArgumentExpansion,
    CallReceiverTypeFact, CallSiteId, CallableReferenceKind, CallableTarget,
    CallableTargetResolution, CallableValue, CaptureBinding, CaptureId, CaptureMode, CaptureSource,
    CertifiedIndexedWrite, ClosedCallBuiltin, ClosedCallTransfer, ClosedCallTransferForm,
    ControlContinuation, ControlEdge, DeclarationLocator, DeclarationSegment,
    DeclarationSegmentKind, DeferredMemberSelection, DropBehavior, DropFact, Evidence,
    EvidenceCompleteness, EvidenceId, FormalMultiplicity, GoPredeclaredBuiltin, GuardArm,
    GuardConditionDigest, GuardFactParts, GuardId, GuardPredicate, GuardedPatternProjection,
    LoopSite, MemoryLocation, MemoryLocationId, MemoryLocationKind, MemoryValueCopy, MoveOutFact,
    PatternProjectionStatus, PatternProjectionStep, PointerAccess, PointerAccessWidth,
    PointerAlias, PointerByteOffset, PointerInvalidation, PointerInvalidationTarget, PointerOrigin,
    PointerOriginId, PointerOriginKind, ProcedureId, ProcedureProperties, ProcedureSemanticsParts,
    ProgramPoint, ProgramPointId, ProgramPointSourceSite, ProofStatus, ScopeEndAt, ScopeEndFact,
    SemanticBudgetExceeded, SemanticCallArgument, SemanticCallSite, SemanticCapability,
    SemanticEffect, SemanticEvent, SemanticGap, SemanticGapId, SemanticGapImpact,
    SemanticGapImpacts, SemanticGapSubject, SemanticIncompleteFact, SemanticIncompleteReason,
    SemanticIncompleteSubject, SemanticLocator, SemanticPlace, SemanticValue, SemanticValueKind,
    SignedIntegerMagnitude, SourceAnchor, SourceMapping, SourceMappingId, SourcePosition,
    SourceSpan, StableDigest, StatementEntrySite, StructuralNodeIdentity, SwitchCaseFactParts,
    SwitchEdgeParts, SwitchFactId, SwitchFactParts, SynchronizationPayload,
    SynchronizationPayloadCopy, TransferKind, TransferOperation, ValueFlowKind, ValueId,
    ValueTransfer, WorkspaceRelativePath,
};
use crate::analyzer::semantic::{
    CallTargetObligation, ContentIdentity, FOOTPRINT_COVERAGE_CONTRACT_VERSION, FootprintClass,
    FootprintDisposition, FootprintRefusal,
};
use crate::analyzer::store::Result;
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_core::gitblob::BlobKey;

/// Which side of the store a decoder reads: the ordinary tables, or the
/// isolated candidate-macro tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Layout {
    Ordinary,
    Candidate,
}

impl Layout {
    /// The logical table, named for error messages.
    fn spec(self, table: Table) -> super::TableSpec {
        match self {
            Layout::Ordinary => table.spec(),
            Layout::Candidate => table.candidate_spec(),
        }
    }

    /// The publication relation, then the procedure relation.
    fn relations(self) -> (&'static str, &'static str) {
        match self {
            Layout::Ordinary => ("semantic_ir_publications", "semantic_ir_procedures"),
            Layout::Candidate => (
                "candidate_macro_semantic_ir_publications",
                "candidate_macro_semantic_ir_procedures",
            ),
        }
    }
}

/// The procedure-local id types a row column can hold.
trait LocalId: Copy {
    fn from_raw(raw: u32) -> Self;
}

macro_rules! local_ids {
    ($($id:ident),+ $(,)?) => {
        $(impl LocalId for $id {
            fn from_raw(raw: u32) -> Self {
                $id::new(raw)
            }
        })+
    };
}

local_ids! {
    ProcedureId, BlockId, ProgramPointId, ValueId, AllocationId, CallSiteId, MemoryLocationId,
    CaptureId, SourceMappingId, EvidenceId, SemanticGapId, GuardId, SwitchFactId,
    PointerOriginId,
}

/// Sequential access to one row's columns, in the table's column order. The
/// leading `procedure` of a per-procedure table is column 0 as it was when
/// each table was a SQL table.
struct Cells<'r> {
    row: RowRef<'r>,
    table: Table,
    layout: Layout,
    blob_id: i64,
    next: usize,
    key: [i64; 4],
    key_len: usize,
}

impl<'r> Cells<'r> {
    fn fail(&self, column: usize, problem: &str) -> StoreError {
        let spec = self.layout.spec(self.table);
        StoreError::corrupt(format!(
            "{} row of blob {} with key {:?} does not decode: column {} {problem}",
            spec.name,
            self.blob_id,
            &self.key[..self.key_len],
            spec.columns.get(column).copied().unwrap_or("<none>"),
        ))
    }

    /// A failure of the row as a whole, not of one column.
    fn fail_row(&self, problem: &str) -> StoreError {
        StoreError::corrupt(format!(
            "{} row of blob {} with key {:?} does not decode: {problem}",
            self.layout.spec(self.table).name,
            self.blob_id,
            &self.key[..self.key_len],
        ))
    }

    fn fail_at(&self, column: &str, problem: &str) -> StoreError {
        let index = self
            .layout
            .spec(self.table)
            .columns
            .iter()
            .position(|candidate| *candidate == column)
            .unwrap_or(usize::MAX);
        self.fail(index, problem)
    }

    fn take(&mut self) -> Result<(usize, &'r Cell)> {
        let column = self.next;
        self.next += 1;
        let cell = self
            .row
            .cell(column)
            .ok_or_else(|| self.fail(column, "is missing"))?;
        Ok((column, cell))
    }

    /// One key column; it is reported in every later failure of this row.
    fn key(&mut self) -> Result<i64> {
        let value = self.int()?;
        assert!(
            self.key_len < self.key.len(),
            "a key has at most four columns"
        );
        self.key[self.key_len] = value;
        self.key_len += 1;
        Ok(value)
    }

    fn key_u32(&mut self) -> Result<u32> {
        let column = self.next;
        let value = self.key()?;
        u32::try_from(value).map_err(|_| self.fail(column, "is not a u32"))
    }

    fn opt(&mut self) -> Result<Option<i64>> {
        let (column, cell) = self.take()?;
        match cell {
            Cell::Null => Ok(None),
            other => other
                .as_i64()
                .map(Some)
                .ok_or_else(|| self.fail(column, "is not an integer")),
        }
    }

    fn int(&mut self) -> Result<i64> {
        let column = self.next;
        self.opt()?.ok_or_else(|| self.fail(column, "is NULL"))
    }

    fn opt_u32(&mut self) -> Result<Option<u32>> {
        let column = self.next;
        self.opt()?
            .map(|value| u32::try_from(value).map_err(|_| self.fail(column, "is not a u32")))
            .transpose()
    }

    fn u32(&mut self) -> Result<u32> {
        let column = self.next;
        self.opt_u32()?.ok_or_else(|| self.fail(column, "is NULL"))
    }

    fn opt_id<T: LocalId>(&mut self) -> Result<Option<T>> {
        Ok(self.opt_u32()?.map(T::from_raw))
    }

    fn id<T: LocalId>(&mut self) -> Result<T> {
        Ok(T::from_raw(self.u32()?))
    }

    fn opt_code<T: RowCode>(&mut self) -> Result<Option<T>> {
        let column = self.next;
        self.opt()?
            .map(|code| {
                T::try_from_code(code).ok_or_else(|| {
                    self.fail(
                        column,
                        &format!("holds {code}, not a {}", std::any::type_name::<T>()),
                    )
                })
            })
            .transpose()
    }

    fn code<T: RowCode>(&mut self) -> Result<T> {
        let column = self.next;
        self.opt_code()?.ok_or_else(|| self.fail(column, "is NULL"))
    }

    fn opt_flag(&mut self) -> Result<Option<bool>> {
        let column = self.next;
        self.opt()?
            .map(|value| match value {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(self.fail(column, "is not a Boolean")),
            })
            .transpose()
    }

    fn flag(&mut self) -> Result<bool> {
        let column = self.next;
        self.opt_flag()?.ok_or_else(|| self.fail(column, "is NULL"))
    }

    fn opt_text_ref(&mut self) -> Result<Option<&'r str>> {
        let (column, cell) = self.take()?;
        match cell {
            Cell::Null => Ok(None),
            Cell::Str(text) => Ok(Some(text)),
            _ => Err(self.fail(column, "is not text")),
        }
    }

    fn opt_text(&mut self) -> Result<Option<String>> {
        Ok(self.opt_text_ref()?.map(str::to_owned))
    }

    fn opt_u128(&mut self) -> Result<Option<u128>> {
        let column = self.next;
        self.opt_text()?
            .map(|text| {
                text.parse()
                    .map_err(|_| self.fail(column, "is not a u128 magnitude"))
            })
            .transpose()
    }

    fn opt_i128(&mut self) -> Result<Option<i128>> {
        let column = self.next;
        self.opt_text()?
            .map(|text| {
                text.parse()
                    .map_err(|_| self.fail(column, "is not an i128 magnitude"))
            })
            .transpose()
    }

    fn opt_digest(&mut self) -> Result<Option<StableDigest>> {
        let column = self.next;
        self.opt_text()?
            .map(|text| {
                parse_digest(&text)
                    .map(StableDigest::from_array)
                    .ok_or_else(|| self.fail(column, "is not 32 bytes of hexadecimal"))
            })
            .transpose()
    }

    /// An embedded JSON value, not yet interpreted.
    fn opt_json(&mut self) -> Result<Option<&'r Json>> {
        let (_, cell) = self.take()?;
        match cell {
            Cell::Null => Ok(None),
            Cell::Nested(json) => Ok(Some(json)),
            _ => Err(self.fail(self.next - 1, "is not embedded JSON")),
        }
    }

    fn opt_json_ids(&mut self) -> Result<Option<Vec<i64>>> {
        let column = self.next;
        self.opt_json()?
            .map(|json| {
                json.as_array()
                    .and_then(|ids| ids.iter().map(Json::as_i64).collect::<Option<Vec<_>>>())
                    .ok_or_else(|| self.fail(column, "is not an id array"))
            })
            .transpose()
    }

    fn opt_local_ids<T: LocalId>(&mut self) -> Result<Option<Vec<T>>> {
        let column = self.next;
        self.opt_json_ids()?
            .map(|ids| {
                ids.into_iter()
                    .map(|id| {
                        u32::try_from(id)
                            .map(T::from_raw)
                            .map_err(|_| self.fail(column, "holds a non-u32 id"))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()
    }

    fn local_ids<T: LocalId>(&mut self) -> Result<Vec<T>> {
        let column = self.next;
        self.opt_local_ids()?
            .ok_or_else(|| self.fail(column, "is NULL"))
    }

    /// A value a column must hold for this row's variant.
    fn need<T>(&self, value: Option<T>, column: &str) -> Result<T> {
        value.ok_or_else(|| self.fail_at(column, "is NULL but the row's variant requires it"))
    }

    fn anchor(&mut self) -> Result<SourceAnchor> {
        let start = SourcePosition::new(self.u32()?, self.u32()?, self.u32()?);
        let end = SourcePosition::new(self.u32()?, self.u32()?, self.u32()?);
        let column = self.next;
        let occurrence = self.u32()?;
        let span = SourceSpan::new(start, end)
            .map_err(|error| self.fail(column, &format!("ends an invalid span: {error}")))?;
        Ok(SourceAnchor::new(span, occurrence))
    }
}

fn each_row(
    image: &BlobImage,
    layout: Layout,
    blob_id: i64,
    table: Table,
    decode: impl FnMut(&mut Cells<'_>) -> Result<()>,
) -> Result<()> {
    each_scoped_row(image, layout, blob_id, None, table, decode)
}

/// The rows of one procedure, for a table with a `procedure` column.
fn each_procedure_row(
    image: &BlobImage,
    layout: Layout,
    blob_id: i64,
    procedure: u32,
    table: Table,
    decode: impl FnMut(&mut Cells<'_>) -> Result<()>,
) -> Result<()> {
    each_scoped_row(image, layout, blob_id, Some(procedure), table, decode)
}

fn each_scoped_row(
    image: &BlobImage,
    layout: Layout,
    blob_id: i64,
    procedure: Option<u32>,
    table: Table,
    mut decode: impl FnMut(&mut Cells<'_>) -> Result<()>,
) -> Result<()> {
    let spec = layout.spec(table);
    for row in image.rows(table, procedure) {
        let mut cells = Cells {
            row,
            table,
            layout,
            blob_id,
            next: 0,
            key: [0; 4],
            key_len: 0,
        };
        decode(&mut cells)?;
        assert_eq!(
            cells.next,
            spec.columns.len(),
            "{} decoder read {} of its columns {:?}",
            spec.name,
            cells.next,
            spec.columns
        );
    }
    Ok(())
}

/// The blob-wide rows of one identity table, streamed from its stored JSON
/// without a slab of every row.
fn each_identity_row(
    text: &str,
    what: &str,
    layout: Layout,
    blob_id: i64,
    table: Table,
    mut decode: impl FnMut(&mut Cells<'_>) -> Result<()>,
) -> Result<()> {
    let spec = layout.spec(table);
    stream_rows(text, what, table, |row| {
        let mut cells = identity_cells(row, layout, blob_id, table);
        decode(&mut cells)?;
        assert_eq!(
            cells.next,
            spec.columns.len(),
            "{} decoder read {} of its columns {:?}",
            spec.name,
            cells.next,
            spec.columns
        );
        Ok(())
    })
}

fn identity_cells(row: &[Cell], layout: Layout, blob_id: i64, table: Table) -> Cells<'_> {
    Cells {
        row: RowRef {
            procedure: None,
            cells: row,
        },
        table,
        layout,
        blob_id,
        next: 0,
        key: [0; 4],
        key_len: 0,
    }
}

/// Check that a dense table's row carries the next id.
fn dense(cells: &Cells<'_>, id: usize, expected: usize) -> Result<()> {
    if id != expected {
        return Err(cells.fail(
            cells.key_len.saturating_sub(1),
            &format!("is {id}; expected the dense id {expected}"),
        ));
    }
    Ok(())
}

#[derive(Default)]
struct DecodedIdentities {
    texts: Vec<Arc<str>>,
    locators: Vec<SemanticLocator>,
}

impl DecodedIdentities {
    fn swap(&mut self, decoder: &mut Decoder<'_>) {
        std::mem::swap(&mut self.texts, &mut decoder.texts);
        std::mem::swap(&mut self.locators, &mut decoder.locators);
    }
}

type EventKey = (u32, u32, u32);

struct Decoder<'a> {
    blob_id: i64,
    layout: Layout,
    image: &'a BlobImage,
    scope: &'a SemanticIrMountScope,
    selected_procedure: Option<u32>,
    /// The procedure count of an ordinary blob's head, when only a selected
    /// procedure's header is read; otherwise the number of headers read.
    procedure_count: Option<usize>,
    texts: Vec<Arc<str>>,
    declarations: Vec<Vec<DeclarationSegment>>,
    locators: Vec<SemanticLocator>,
    parts: Vec<ProcedureSemanticsParts>,
    procedure_slots: HashMap<u32, usize>,
    /// Callable target groups per procedure; each is taken by its one owner.
    groups: Vec<Vec<Vec<CallableTarget>>>,
    /// Call arguments per procedure and call site.
    arguments: Vec<Vec<Vec<SemanticCallArgument>>>,
    /// Events per procedure and point.
    events: Vec<Vec<Vec<SemanticEvent>>>,
    transfers: HashMap<EventKey, ValueTransfer>,
    offsets: HashMap<EventKey, OffsetRow>,
    callables: HashMap<EventKey, (CallableTargetResolution, EvidenceId)>,
    synchronizations: HashMap<EventKey, SynchronizationPayload>,
    suspends: HashMap<EventKey, (ControlContinuation, ControlContinuation)>,
}

impl<'a> Decoder<'a> {
    fn new(
        blob_id: i64,
        scope: &'a SemanticIrMountScope,
        image: &'a BlobImage,
        layout: Layout,
    ) -> Self {
        Self {
            blob_id,
            layout,
            image,
            scope,
            selected_procedure: None,
            procedure_count: None,
            texts: Vec::new(),
            declarations: Vec::new(),
            locators: Vec::new(),
            parts: Vec::new(),
            procedure_slots: HashMap::default(),
            groups: Vec::new(),
            arguments: Vec::new(),
            events: Vec::new(),
            transfers: HashMap::default(),
            offsets: HashMap::default(),
            callables: HashMap::default(),
            synchronizations: HashMap::default(),
            suspends: HashMap::default(),
        }
    }
}

struct OffsetRow {
    kind: Option<BackingStoreOffsetTag>,
    magnitude: Option<u128>,
    value: Option<ValueId>,
    negative: Option<bool>,
    allocation: Option<AllocationId>,
    return_ordinal: Option<u32>,
}

pub(super) fn corrupt(blob_id: i64, problem: impl std::fmt::Display) -> StoreError {
    StoreError::corrupt(format!("semantic IR blob {blob_id}: {problem}"))
}

/// Read both admission fields in the publication snapshot, without JSONB.
pub(super) fn read_construction_metadata(tx: &Connection, blob_id: i64) -> Result<(u64, usize)> {
    let (peak, bytes): (Option<i64>, Option<i64>) = tx.query_row(
        "SELECT construction_peak, decoded_reservation_bytes FROM semantic_ir_publications WHERE blob_id = ?1",
        [blob_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let peak = peak.ok_or_else(|| corrupt(blob_id, "missing construction peak"))?;
    let peak = u64::try_from(peak).map_err(|_| corrupt(blob_id, "negative construction peak"))?;
    let bytes = bytes.ok_or_else(|| corrupt(blob_id, "missing decoded reservation size"))?;
    let bytes =
        u64::try_from(bytes).map_err(|_| corrupt(blob_id, "negative decoded reservation size"))?;
    let bytes = usize::try_from(bytes)
        .map_err(|_| corrupt(blob_id, "decoded reservation size exceeds usize"))?;
    Ok((peak, bytes))
}

/// Read the summary only after the whole-publication reservation and row decode.
pub(super) fn read_exceeded_partial_flow_procedures(
    tx: &Connection,
    blob_id: i64,
    procedure_count: usize,
) -> Result<Box<[u32]>> {
    let (present, summary): (bool, Option<String>) = tx.query_row(
        "SELECT exceeded_partial_flow_procedures IS NOT NULL, CASE WHEN exceeded_partial_flow_procedures IS NULL THEN NULL WHEN json_valid(exceeded_partial_flow_procedures, 8) THEN json(exceeded_partial_flow_procedures) ELSE NULL END FROM semantic_ir_publications WHERE blob_id=?1",
        [blob_id], |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if !present {
        return Ok(Box::default());
    }
    let summary =
        summary.ok_or_else(|| corrupt(blob_id, "invalid exceeded partial flow summary JSONB"))?;
    let indices: Vec<u32> = serde_json::from_str(&summary).map_err(|error| {
        corrupt(
            blob_id,
            format!("invalid exceeded partial flow summary: {error}"),
        )
    })?;
    if indices.is_empty()
        || indices.windows(2).any(|pair| pair[0] >= pair[1])
        || indices
            .iter()
            .any(|&index| index as usize >= procedure_count)
    {
        return Err(corrupt(blob_id, "invalid exceeded partial flow indices"));
    }
    Ok(indices.into_boxed_slice())
}

use brokk_bifrost_core::allocation_size::{conservative_heap_bytes as heap, hash_table_heap_bytes};

const NAME_ALLOWANCE: usize = 256;

pub(super) fn mounted_bytes(base: usize, path: &WorkspaceRelativePath) -> Option<usize> {
    let name = path.as_path().file_name()?.to_str()?;
    let prepaid = heap(NAME_ALLOWANCE);
    // The identity phase includes one allowance per distinct File declaration.
    let extra = heap(name.len()).saturating_sub(prepaid);
    sum([
        base,
        (base / prepaid).checked_mul(extra)?,
        heap(path.as_str().len()).checked_mul(2)?,
    ])
}

fn sum<const N: usize>(terms: [usize; N]) -> Option<usize> {
    terms.into_iter().try_fold(0, usize::checked_add)
}

/// Backing after repeated pushes. Account for the old backing separately
/// during growth, but never across successive procedure reads.
fn pushed<T>(len: usize) -> Option<usize> {
    if len == 0 {
        return Some(0);
    }
    let minimum = if size_of::<T>() == 1 { 8 } else { 4 };
    Some(heap(
        len.checked_next_power_of_two()?
            .max(minimum)
            .checked_mul(size_of::<T>())?,
    ))
}

fn growing_map<T>(len: usize) -> Option<usize> {
    let capacity = len.checked_mul(2)?;
    capacity.checked_add(1)?.checked_next_power_of_two()?;
    hash_table_heap_bytes(capacity, size_of::<T>())
        .checked_add(hash_table_heap_bytes(len, size_of::<T>()))
}

#[derive(Debug, PartialEq)]
pub(super) struct PartBound {
    decoded: usize,
    exact: usize,
    scratch: usize,
}

impl PartBound {
    // Keep the shared weigher's nested strings, boxes and shared allocations.
    // Replace writer vector capacities with decoder push bounds. Only the
    // length-sized backings are subtracted from the cold peak later.
    fn lane<T>(&mut self, rows: &[T], capacity: usize) -> Option<()> {
        self.exact = self.exact.checked_add(heap(size_of_val(rows)))?;
        self.decoded = self
            .decoded
            .checked_sub(heap(capacity.checked_mul(size_of::<T>())?))?
            .checked_add(pushed::<T>(rows.len())?)?;
        Some(())
    }

    pub(super) fn new(p: &ProcedureSemanticsParts) -> Option<Self> {
        use brokk_bifrost_semantic::analyzer::semantic::procedure_parts_retained_bytes;
        let mut bound = Self {
            decoded: procedure_parts_retained_bytes(p)
                .checked_sub(size_of::<ProcedureSemanticsParts>())?,
            exact: 0,
            scratch: 0,
        };
        macro_rules! lanes {
            ($($field:ident),+ $(,)?) => {
                $(bound.lane(&p.$field, p.$field.capacity())?;)+
            };
        }
        lanes!(
            source_range_holes,
            values,
            allocations,
            memory_locations,
            captures,
            call_sites,
            source_mappings,
            statement_entries,
            program_point_sources,
            loop_sites,
            evidence_rows,
            gaps,
            blocks,
            points,
            control_edges,
            guard_facts,
            switch_facts,
            drops,
            move_outs,
            scope_ends,
            pointer_origins,
            pointer_aliases,
            pointer_accesses,
            pointer_invalidations,
            incomplete_facts,
            receiver_type_facts,
            guarded_pattern_projections,
            go_predeclared_builtin_assumptions,
        );
        for fact in &p.switch_facts {
            bound.lane(&fact.cases, fact.cases.capacity())?;
        }
        bound.lane(
            &p.footprint_coverage.call_target_obligations,
            p.footprint_coverage.call_target_obligations.capacity(),
        )?;
        bound.lane(
            &p.footprint_coverage.residual_conversions,
            p.footprint_coverage.residual_conversions.capacity(),
        )?;
        bound.lane(
            &p.call_control_coverage.branches,
            p.call_control_coverage.branches.capacity(),
        )?;
        bound.lane(
            &p.call_control_coverage.call_target_obligations,
            p.call_control_coverage.call_target_obligations.capacity(),
        )?;
        bound.lane(
            &p.call_control_coverage.residual_conversions,
            p.call_control_coverage.residual_conversions.capacity(),
        )?;
        if let Some(metadata) = p.occurrence_metadata() {
            let (calls, writes) = metadata.allocation_capacities();
            bound.lane(p.certified_calls(), calls)?;
            bound.lane(p.certified_indexed_writes(), writes)?;
        }
        let events = p
            .points
            .iter()
            .try_fold(0usize, |n, point| n.checked_add(point.events.len()))?;
        // One slot plus temporary event joins, receiver uniqueness, unboxed
        // target/argument/event groups and their conversion to boxed slices.
        let groups = sum([events, p.call_sites.len(), p.points.len()])?;
        bound.scratch = sum([
            pushed::<ProcedureSemanticsParts>(1)?,
            growing_map::<(u32, usize)>(1)?,
            growing_map::<(EventKey, ValueTransfer)>(events)?,
            growing_map::<(EventKey, OffsetRow)>(events)?,
            growing_map::<(EventKey, (CallableTargetResolution, EvidenceId))>(events)?,
            growing_map::<(EventKey, SynchronizationPayload)>(events)?,
            growing_map::<(EventKey, (ControlContinuation, ControlContinuation))>(events)?,
            growing_map::<(u32, u32)>(p.receiver_type_facts.len())?,
            growing_map::<(u32, u32)>(p.gaps.len())?,
            pushed::<Vec<usize>>(groups.checked_add(3)?)?.checked_mul(4)?,
            bound.decoded.checked_mul(4)?,
        ])?;
        Some(bound)
    }
}

#[derive(Debug, PartialEq, Default)]
pub(super) struct DecodeCensus {
    build: usize,
    live: usize,
    parts: usize,
    exact: usize,
    head: usize,
    summary: usize,
    union: usize,
    /// Resident prefix plus transient bytes, excluding SQLite JSONB lengths.
    rows: Vec<usize>,
}

fn builtin_scratch(count: usize) -> Option<usize> {
    sum([
        pushed::<String>(count)?.checked_mul(2)?,
        count.checked_mul(heap(1))?,
        pushed::<GoPredeclaredBuiltin>(count)?,
    ])
}

impl DecodeCensus {
    pub(super) fn new(
        encoded: &super::encode::EncodedRows,
        stored: &super::StoredIr,
        parts: Option<Vec<PartBound>>,
        builtins: &str,
        summary: Option<&str>,
    ) -> Option<Self> {
        use super::stored::json_node_count;
        let parts = parts?;
        assert_eq!(parts.len(), stored.procedures.len());
        let entries = |json: &str| json_node_count(json).ok()?.checked_sub(1);
        let mut census = Self::default();
        let shared = census.identities(encoded)?;
        census.head = sum([heap(32), heap(16), builtin_scratch(entries(builtins)?)?])?;
        if let Some(summary) = summary {
            let count = entries(summary)?;
            census.summary = sum([
                pushed::<u32>(count)?.checked_mul(2)?,
                heap(count.checked_mul(size_of::<u32>())?),
                heap(1),
            ])?;
        }
        let element = size_of::<Cell>()
            .max(size_of::<Json>())
            .max(size_of::<(String, Json)>());
        let per_node = heap(element.checked_mul(4)?).checked_add(heap(1))?;
        let mut union = 0usize;
        for (index, (row, part)) in stored.procedures.iter().zip(parts).enumerate() {
            let mut nodes = json_node_count(&row.body).ok()?;
            let mut names = 0;
            if let Some(text) = &row.go_predeclared_builtins {
                let count = json_node_count(text).ok()?;
                nodes = nodes.checked_add(count)?;
                names = count.checked_sub(1)?;
                union = union.checked_add(names)?;
            }
            census.parts = census.parts.checked_add(part.decoded)?;
            census.exact = census.exact.checked_add(part.exact)?;
            // Only one procedure image is live. Include cleanup cell vectors
            // and a nested JSON clone while converting an artifact identity.
            census.rows.push(sum([
                census.parts,
                pushed::<ProcedureSemanticsParts>(index.checked_add(1)?)?.checked_mul(2)?,
                part.scratch,
                heap(size_of::<ProcedureImage>()),
                nodes.checked_mul(per_node)?.checked_mul(2)?,
                builtin_scratch(names)?,
            ])?);
        }
        // The arenas drop before the union, but their shared declarations
        // and paths survive in mounted parts, including replacement names.
        census.parts = census.parts.checked_add(shared)?.checked_add(pushed::<
            ProcedureSemanticsParts,
        >(
            census.rows.len()
        )?)?;
        census.union = pushed::<GoPredeclaredBuiltin>(union)?.checked_mul(2)?;
        Some(census)
    }

    fn identities(&mut self, rows: &super::encode::EncodedRows) -> Option<usize> {
        use rusqlite::types::Value;
        type Slot = (DeclarationLocator, Option<DeclarationLocator>);
        let arc = size_of::<[usize; 2]>();
        let texts = super::stored::identity_rows(rows, Table::Texts);
        let name_bytes = |cell: &Value| {
            let Value::Integer(id) = cell else {
                return None;
            };
            let Value::Text(text) = &texts.clone().nth(usize::try_from(*id).ok()?)?[1] else {
                return None;
            };
            Some(text.len())
        };
        let mut live = pushed::<Arc<str>>(texts.len())?;
        let mut scratch = live;
        let mut longest = 0;
        for row in texts.clone() {
            let Value::Text(text) = &row[1] else {
                return None;
            };
            live = live.checked_add(heap(arc.checked_add(text.len())?))?;
            longest = longest.max(text.len());
        }
        let text_arena = live;
        let mut declarations = 0usize;
        let mut segments =
            super::stored::identity_rows(rows, Table::DeclarationSegments).peekable();
        while let Some(first) = segments.peek() {
            let file = first[2] == Value::Integer(DeclarationSegmentKind::File.code());
            let mut len = 0usize;
            while let Some(row) = segments.next() {
                let name = if row[3] == Value::Null {
                    0
                } else {
                    heap(name_bytes(&row[3])?)
                };
                live = live.checked_add(name)?;
                if file {
                    live = live.checked_add(if len == 0 { heap(NAME_ALLOWANCE) } else { name })?;
                }
                len = len.checked_add(1)?;
                if segments
                    .peek()
                    .is_none_or(|next| next[1] == Value::Integer(0))
                {
                    break;
                }
            }
            declarations = declarations.checked_add(1)?;
            let bytes = len.checked_mul(size_of::<DeclarationSegment>())?;
            let backing = heap(arc.checked_add(bytes)?);
            live = live.checked_add(backing)?;
            scratch = scratch.checked_add(pushed::<DeclarationSegment>(len)?.checked_mul(2)?)?;
            if file {
                live = live.checked_add(backing)?;
                scratch = scratch.checked_add(heap(bytes))?;
            }
        }
        let locators = super::stored::identity_rows(rows, Table::Locators);
        let slots = pushed::<SemanticLocator>(locators.len())?;
        live = live.checked_add(slots)?;
        let mut paths = HashSet::default();
        for row in locators {
            let id = match &row[1] {
                Value::Integer(id) => Some(*id),
                Value::Null => None,
                _ => return None,
            };
            if paths.insert(id) {
                live =
                    live.checked_add(heap(arc.checked_add(size_of::<WorkspaceRelativePath>())?))?;
                if id.is_some() {
                    live = live.checked_add(heap(name_bytes(&row[1])?))?;
                }
            }
        }
        self.live = live;
        self.build = sum([
            live,
            scratch,
            slots,
            pushed::<Vec<DeclarationSegment>>(declarations)?.checked_mul(2)?,
            pushed::<Slot>(declarations)?.checked_mul(2)?,
            growing_map::<(Option<i64>, usize)>(paths.len())?,
            heap(longest.checked_mul(4)?),
            pushed::<Cell>(16)?.checked_mul(2)?,
        ])?;
        live.checked_sub(text_arena)?.checked_sub(slots)
    }

    pub(super) fn decoded_reservation_bytes(
        &self,
        peak: u64,
        head: usize,
        identity: usize,
        summary: usize,
        lengths: &[usize],
    ) -> Option<usize> {
        if lengths.len() != self.rows.len() {
            return None;
        }
        // A stored byte may expand to six escaped bytes in the returned
        // text. Allow both the text and its decoded copy.
        let json = |bytes: usize| bytes.checked_mul(12);
        let head = self.head.checked_add(json(head)?)?;
        let build = sum([head, self.build, json(identity)?])?;
        let mut cursor = 0;
        for (&row, &bytes) in self.rows.iter().zip(lengths) {
            cursor = cursor.max(sum([head, self.live, row, json(bytes)?])?);
        }
        let union = sum([head, self.parts, self.union])?;
        // The cold construction peak already covers length-sized parts
        // plus validation and freeze. Charge only the excess backing.
        let cold = usize::try_from(peak)
            .ok()?
            .checked_add(self.parts.saturating_sub(self.exact))?;
        sum([
            self.summary,
            json(summary)?,
            cold.max(build).max(cursor).max(union),
        ])
    }
}

/// The head columns every row reader checks before it decodes a child.
struct Head {
    outcome: i64,
    state: String,
    procedure_count: i64,
    builtins: String,
    digest: Vec<u8>,
}

fn read_head(tx: &Connection, blob_id: i64) -> Result<Option<Head>> {
    Ok(tx
        .prepare_cached(
            "SELECT outcome, publication_state, procedure_count, json(go_predeclared_builtins),
                    content_digest
             FROM semantic_ir_publications WHERE blob_id = ?1",
        )?
        .query_row([blob_id], |row| {
            Ok(Head {
                outcome: row.get(0)?,
                state: row.get(1)?,
                procedure_count: row.get(2)?,
                builtins: row.get(3)?,
                digest: row.get(4)?,
            })
        })
        .optional()?)
}

/// Rows are decoded only under a complete head of the content the caller
/// observed.
fn check_head(head: &Head, blob_id: i64, scope: &SemanticIrMountScope) -> Result<()> {
    if head.outcome != 0 || head.state != "complete" {
        return Err(corrupt(
            blob_id,
            format!(
                "rows are read but the head has outcome {} in state {}",
                head.outcome, head.state
            ),
        ));
    }
    if head.digest.as_slice() != scope.content.as_bytes() {
        return Err(corrupt(blob_id, "rows are read for another content"));
    }
    Ok(())
}

/// Parse a canonical stored builtin list.
fn parse_builtins(blob_id: i64, text: &str) -> Result<Vec<GoPredeclaredBuiltin>> {
    let names: Vec<String> = serde_json::from_str(text)
        .map_err(|error| corrupt(blob_id, format!("go_predeclared_builtins: {error}")))?;
    if names.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(corrupt(
            blob_id,
            "go_predeclared_builtins are not canonical",
        ));
    }
    names
        .iter()
        .map(|name| {
            GoPredeclaredBuiltin::from_name(name)
                .ok_or_else(|| corrupt(blob_id, format!("stores unknown Go builtin {name:?}")))
        })
        .collect()
}

fn restore_procedure_builtins(
    blob_id: i64,
    image: &BlobImage,
    parts: &mut [ProcedureSemanticsParts],
) -> Result<()> {
    if image.procedures.len() != parts.len() {
        return Err(corrupt(blob_id, "procedure builtin row count mismatch"));
    }
    for (part, row) in parts.iter_mut().zip(&image.procedures) {
        if row.procedure != part.id.get() {
            return Err(corrupt(blob_id, "procedure builtin row order mismatch"));
        }
        if let Some(text) = &row.go_predeclared_builtins {
            part.go_predeclared_builtin_assumptions = parse_builtins(blob_id, text)?;
        }
    }
    Ok(())
}

/// Parse a blob's procedures with their `body` from the procedure relation
/// of `layout`. A selected procedure is the only one read; its density was
/// checked by [`has_dense_procedures`].
fn load_image(
    tx: &Connection,
    layout: Layout,
    blob_id: i64,
    selected: Option<u32>,
) -> Result<BlobImage> {
    let mut image = BlobImage::default();
    visit_procedures(tx, layout, blob_id, selected, |row| {
        image.procedures.push(row);
        Ok(())
    })?;
    Ok(image)
}

fn visit_procedures(
    tx: &Connection,
    layout: Layout,
    blob_id: i64,
    selected: Option<u32>,
    mut visit: impl FnMut(ProcedureImage) -> Result<()>,
) -> Result<()> {
    let (_, procedures) = layout.relations();
    let width = super::PROCEDURE_HEADER_COLUMNS.split(", ").count();
    let builtin_columns = match layout {
        Layout::Ordinary => {
            "CASE WHEN go_predeclared_builtins IS NULL THEN NULL WHEN json_valid(go_predeclared_builtins, 8) THEN json(go_predeclared_builtins) ELSE NULL END, go_predeclared_builtins IS NOT NULL AND NOT json_valid(go_predeclared_builtins, 8)"
        }
        Layout::Candidate => "NULL, 0",
    };
    let mut collect = |mut rows: rusqlite::Rows<'_>| -> Result<()> {
        while let Some(row) = rows.next()? {
            let mut procedure = ProcedureImage::with_row(row)?;
            if row.get::<_, bool>(width + 2)? {
                return Err(corrupt(blob_id, "invalid go_predeclared_builtins JSONB"));
            }
            procedure.go_predeclared_builtins = row.get(width + 1)?;
            if let Some(body) = row.get::<_, Option<String>>(width)? {
                procedure = procedure.with_place(Place::Body, &body)?;
            }
            visit(procedure)?;
        }
        Ok(())
    };
    match selected {
        Some(id) => {
            let mut statement = tx.prepare_cached(&format!(
                "SELECT {}, json(body), {builtin_columns}
                   FROM {procedures} WHERE blob_id = ?1 AND procedure = ?2",
                super::PROCEDURE_HEADER_COLUMNS
            ))?;
            let rows = statement.query(rusqlite::params![blob_id, id])?;
            collect(rows)
        }
        None => {
            let mut statement = tx.prepare_cached(&format!(
                "SELECT {}, json(body), {builtin_columns}
                   FROM {procedures} WHERE blob_id = ?1 ORDER BY procedure",
                super::PROCEDURE_HEADER_COLUMNS
            ))?;
            let rows = statement.query([blob_id])?;
            collect(rows)
        }
    }
}

/// The blob-wide arenas of `layout`, as stored. A blob without a
/// candidate-macro publication row has empty arenas.
fn fetch_identity(tx: &Connection, layout: Layout, blob_id: i64) -> Result<IdentityJson> {
    let (publications, _) = layout.relations();
    Ok(tx
        .prepare_cached(&format!(
            "SELECT json(texts), json(declaration_segments), json(locators)
               FROM {publications} WHERE blob_id = ?1"
        ))?
        .query_row([blob_id], |row| {
            Ok(IdentityJson {
                texts: row.get(0)?,
                segments: row.get(1)?,
                locators: row.get(2)?,
            })
        })
        .optional()?
        .unwrap_or_else(IdentityJson::empty))
}

/// Add the procedures that stored partial flows (every one, or `selected`).
fn load_partial_flows(
    tx: &Connection,
    image: &mut BlobImage,
    blob_id: i64,
    selected: Option<u32>,
) -> Result<()> {
    // Two fixed statements rather than one `(?2 IS NULL OR procedure = ?2)`
    // predicate: the selected read must seek the (blob_id, procedure) key, and
    // the optional term would stop SQLite from using `procedure` to seek.
    let mut statement = match selected {
        Some(_) => tx.prepare_cached(
            "SELECT procedure, json(partial_flows) FROM semantic_ir_procedures
              WHERE blob_id = ?1 AND procedure = ?2 AND partial_flows IS NOT NULL",
        )?,
        None => tx.prepare_cached(
            "SELECT procedure, json(partial_flows) FROM semantic_ir_procedures
              WHERE blob_id = ?1 AND partial_flows IS NOT NULL
              ORDER BY procedure",
        )?,
    };
    let mut rows = match selected {
        Some(procedure) => statement.query(rusqlite::params![blob_id, procedure])?,
        None => statement.query([blob_id])?,
    };
    while let Some(row) = rows.next()? {
        image.procedures.push(
            ProcedureImage::new(row.get(0)?)
                .with_place(Place::PartialFlows, &row.get::<_, String>(1)?)?,
        );
    }
    Ok(())
}

/// Read and decode every row of one blob inside `tx`, or `None` when the
/// blob has no head.
pub(super) fn read_and_decode(
    tx: &Connection,
    blob_id: i64,
    scope: &SemanticIrMountScope,
) -> Result<Option<Vec<ProcedureSemanticsParts>>> {
    let Some(head) = read_head(tx, blob_id)? else {
        return Ok(None);
    };
    check_head(&head, blob_id, scope)?;
    read_construction_metadata(tx, blob_id)?;
    decode_checked_head(tx, blob_id, scope, head)
}

/// Decode after admission has already validated this snapshot's metadata.
pub(super) fn read_and_decode_admitted(
    tx: &Connection,
    blob_id: i64,
    scope: &SemanticIrMountScope,
) -> Result<Option<Vec<ProcedureSemanticsParts>>> {
    let Some(head) = read_head(tx, blob_id)? else {
        return Ok(None);
    };
    check_head(&head, blob_id, scope)?;
    decode_checked_head(tx, blob_id, scope, head)
}

fn decode_checked_head(
    tx: &Connection,
    blob_id: i64,
    scope: &SemanticIrMountScope,
    head: Head,
) -> Result<Option<Vec<ProcedureSemanticsParts>>> {
    let count = usize::try_from(head.procedure_count)
        .map_err(|_| corrupt(blob_id, "invalid procedure count"))?;
    let mut identities = DecodedIdentities::default();
    {
        let empty = BlobImage::default();
        let mut decoder = Decoder::new(blob_id, scope, &empty, Layout::Ordinary);
        decoder.read_identities(&fetch_identity(tx, Layout::Ordinary, blob_id)?)?;
        identities.swap(&mut decoder);
    }
    let mut parts = Vec::new();
    visit_procedures(tx, Layout::Ordinary, blob_id, None, |row| {
        let id = row.procedure;
        let image = BlobImage {
            procedures: vec![row],
        };
        let mut decoder = Decoder::new(blob_id, scope, &image, Layout::Ordinary);
        decoder.selected_procedure = Some(id);
        decoder.procedure_count = Some(count);
        identities.swap(&mut decoder);
        decoder.read_procedures(Some(parts.len()))?;
        identities.swap(&mut decoder);
        let mut decoded = decoder.finish()?;
        restore_procedure_builtins(blob_id, &image, &mut decoded)?;
        // The builtin check above also verifies one matching header per row.
        parts.push(decoded.pop().expect("one procedure image"));
        Ok(())
    })?;
    drop(identities);
    if i64::try_from(parts.len()).ok() != Some(head.procedure_count) {
        return Err(corrupt(
            blob_id,
            format!(
                "head counts {} procedures, found {}",
                head.procedure_count,
                parts.len()
            ),
        ));
    }
    let head_builtins = parse_builtins(blob_id, &head.builtins)?;
    let mut union: Vec<_> = parts
        .iter()
        .flat_map(|p| p.go_predeclared_builtin_assumptions.iter().copied())
        .collect();
    union.sort_unstable_by_key(|builtin| builtin.name());
    union.dedup();
    if union != head_builtins {
        return Err(corrupt(
            blob_id,
            "procedure builtin union differs from head",
        ));
    }
    Ok(Some(parts))
}

/// Every logical row of `table` over every published blob, as the cells the
/// logical table had before the rows were grouped into procedure rows: the
/// blob id, then the cells in column order, `procedure` first for a
/// per-procedure table. A test-support reader of what is stored; no answer
/// path uses it.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn logical_rows(
    conn: &Connection,
    layout: Layout,
    table: Table,
) -> Result<Vec<(i64, Vec<Json>)>> {
    let (publications, procedures) = layout.relations();
    let blob_ids = conn
        .prepare(&format!(
            "SELECT blob_id FROM {publications} ORDER BY blob_id"
        ))?
        .query_map([], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let extra = match layout {
        Layout::Ordinary => "json(partial_flows), json(coverage)",
        Layout::Candidate => "NULL, NULL",
    };
    let width = super::PROCEDURE_HEADER_COLUMNS.split(", ").count();
    let mut rows = Vec::new();
    for blob_id in blob_ids {
        if table.place() == Place::Identity {
            let identity = fetch_identity(conn, layout, blob_id)?;
            let text = match table {
                Table::Texts => &identity.texts,
                Table::DeclarationSegments => &identity.segments,
                _ => &identity.locators,
            };
            stream_rows(text, "semantic IR identity", table, |row| {
                rows.push((blob_id, row.iter().map(Cell::to_json).collect()));
                Ok(())
            })?;
            continue;
        }
        let mut image = BlobImage::default();
        let mut statement = conn.prepare_cached(&format!(
            "SELECT {}, json(body), {extra} FROM {procedures} WHERE blob_id = ?1 ORDER BY procedure",
            super::PROCEDURE_HEADER_COLUMNS
        ))?;
        let mut stored = statement.query([blob_id])?;
        while let Some(row) = stored.next()? {
            let mut procedure = ProcedureImage::with_row(row)?;
            for (offset, place) in Place::PER_PROCEDURE.into_iter().enumerate() {
                if let Some(text) = row.get::<_, Option<String>>(width + offset)? {
                    procedure = procedure.with_place(place, &text)?;
                }
            }
            image.procedures.push(procedure);
        }
        let columns = layout.spec(table).columns.len();
        rows.extend(image.rows(table, None).map(|row| {
            (
                blob_id,
                (0..columns)
                    .map(|column| row.cell(column).map_or(Json::Null, Cell::to_json))
                    .collect(),
            )
        }));
    }
    Ok(rows)
}

pub use brokk_bifrost_store_api::semantic_ir::GuardedProcedure;

/// The sole guarded-row decoder. Procedure IDs retain their original sparse
/// identities, including references to procedures outside the alternate set.
pub(super) fn read_guarded(
    tx: &Connection,
    blob_id: i64,
    scope: &SemanticIrMountScope,
) -> Result<Vec<GuardedProcedure>> {
    let head = read_head(tx, blob_id)?
        .ok_or_else(|| corrupt(blob_id, "guarded rows are read without a head"))?;
    if head.outcome != 0
        || head.state != "complete"
        || head.digest.as_slice() != scope.content.as_bytes()
    {
        return Err(corrupt(blob_id, "guarded head or content mismatch"));
    }
    let image = load_image(tx, Layout::Candidate, blob_id, None)?;
    let identity = fetch_identity(tx, Layout::Candidate, blob_id)?;
    let mut decoder = Decoder::new(blob_id, scope, &image, Layout::Candidate);
    decoder.read(&identity)?;
    let mut records = Vec::new();
    for parts in &decoder.parts {
        let procedure = parts.id.get();
        let candidates = tx.prepare_cached(
            "SELECT anchor_start, anchor_end, base_call, realization, alternate_call FROM candidate_macro_semantic_ir_candidates WHERE blob_id = ?1 AND procedure = ?2 ORDER BY base_call, anchor_start, anchor_end",
        )?.query_map(rusqlite::params![blob_id, procedure], |row| {
            use crate::analyzer::semantic::CandidateAnchor;
            Ok((
                CandidateAnchor { start_byte: row.get(0)?, end_byte: row.get(1)? },
                CallSiteId::new(row.get(2)?),
                row.get::<_, String>(3)?,
                row.get::<_, Option<u32>>(4)?,
            ))
        })?.collect::<rusqlite::Result<Vec<_>>>()?;
        let candidates = candidates
            .into_iter()
            .map(|(anchor, base_call, realization, alternate_call)| {
                use crate::analyzer::semantic::{CandidateRealization, CandidateRecord};
                let realization = match (realization.as_str(), alternate_call) {
                    ("call", Some(call)) => CandidateRealization::RuntimeCall(CallSiteId::new(call)),
                    ("intrinsic", None) => CandidateRealization::Intrinsic,
                    ("lexical_no_items_introduced", None) => {
                        CandidateRealization::LexicalNoItemsIntroduced
                    }
                    other => {
                        return Err(corrupt(
                            blob_id,
                            format!("candidate realization {other:?} of procedure {procedure} is invalid"),
                        ));
                    }
                };
                Ok(CandidateRecord { anchor, base_call, realization })
            })
            .collect::<Result<Vec<_>>>()?;
        if candidates.is_empty() {
            return Err(corrupt(
                blob_id,
                format!("guarded procedure {procedure} has no candidates"),
            ));
        }
        records.push(candidates);
    }
    decoder
        .finish()?
        .into_iter()
        .zip(records)
        .map(|(parts, candidates)| {
            // `base_call` names a call of the base procedure, which is not
            // loaded here; the artifact validates it against the base.
            for record in &candidates {
                if let crate::analyzer::semantic::CandidateRealization::RuntimeCall(call) =
                    record.realization
                    && call.index() >= parts.call_sites.len()
                {
                    return Err(corrupt(
                        blob_id,
                        format!(
                            "guarded procedure {} realizes a candidate with missing call site {} of {}",
                            parts.id,
                            call.get(),
                            parts.call_sites.len()
                        ),
                    ));
                }
            }
            Ok(GuardedProcedure { parts, candidates })
        })
        .collect()
}

/// Read one procedure's rows. Only the selected procedure's header and body
/// are read; the stored ids are checked dense in one index-only scan, and
/// every procedure id the rows name is checked against the head count.
/// The blob-wide arenas are read in full.
/// The caller records the same blob read key as the full reader; read-key
/// narrowing belongs to Milestone 5.
pub(super) fn read_one_procedure(
    tx: &Connection,
    blob_id: i64,
    scope: &SemanticIrMountScope,
    procedure: u32,
) -> Result<Option<ProcedureSemanticsParts>> {
    let Some(head) = read_head(tx, blob_id)? else {
        return Ok(None);
    };
    check_head(&head, blob_id, scope)?;
    read_construction_metadata(tx, blob_id)?;
    if i64::from(procedure) >= head.procedure_count {
        return Err(corrupt(
            blob_id,
            format!(
                "procedure {procedure} exceeds the head count {}",
                head.procedure_count
            ),
        ));
    }
    if !has_dense_procedures(tx, blob_id, head.procedure_count)? {
        // The full reader names the first sparse or missing id.
        read_and_decode(tx, blob_id, scope)?;
        return Err(corrupt(
            blob_id,
            "stored procedure ids are not dense within the head count",
        ));
    }
    let image = load_image(tx, Layout::Ordinary, blob_id, Some(procedure))?;
    let identity = fetch_identity(tx, Layout::Ordinary, blob_id)?;
    let mut decoder = Decoder::new(blob_id, scope, &image, Layout::Ordinary);
    decoder.selected_procedure = Some(procedure);
    decoder.procedure_count = usize::try_from(head.procedure_count).ok();
    decoder.read(&identity)?;
    let mut parts = decoder.finish()?;
    let (Some(mut selected), None) = (parts.pop(), parts.first()) else {
        return Err(corrupt(
            blob_id,
            format!("procedure {procedure} has no stored header"),
        ));
    };
    assert_eq!(
        selected.id.get(),
        procedure,
        "a selected read decodes only the selected header"
    );
    restore_procedure_builtins(blob_id, &image, std::slice::from_mut(&mut selected))?;
    Ok(Some(selected))
}

/// Whether a blob's stored procedure ids are exactly `0..count`, from the
/// primary-key index alone.
fn has_dense_procedures(tx: &Connection, blob_id: i64, count: i64) -> Result<bool> {
    let (rows, min, max): (i64, Option<i64>, Option<i64>) = tx
        .prepare_cached(
            "SELECT COUNT(*), MIN(procedure), MAX(procedure)
               FROM semantic_ir_procedures WHERE blob_id = ?1",
        )?
        .query_row([blob_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    // The primary key makes the ids distinct, so a full range is dense.
    Ok(rows == count && (rows == 0 || (min == Some(0) && max == Some(rows - 1))))
}

/// The stored head of one procedure's partial flows: outcome, detail text id,
/// open, relations complete, port count, flow count and discharged gaps.
type PartialFlowHead = (i64, Option<i64>, i64, i64, i64, i64, Vec<u32>);

/// A column of a stored row as an integer, or `None` when it is NULL.
fn row_opt(row: &RowRef<'_>, column: usize, what: &str) -> Result<Option<i64>> {
    match row.cell(column) {
        Some(Cell::Null) => Ok(None),
        Some(cell) => cell.as_i64().map(Some).ok_or_else(|| {
            StoreError::corrupt(format!("{what} column {column} is not an integer"))
        }),
        None => Err(StoreError::corrupt(format!(
            "{what} has no column {column}"
        ))),
    }
}

fn row_int(row: &RowRef<'_>, column: usize, what: &str) -> Result<i64> {
    row_opt(row, column, what)?
        .ok_or_else(|| StoreError::corrupt(format!("{what} column {column} is NULL")))
}

fn partial_flow_head(row: &RowRef<'_>) -> Result<PartialFlowHead> {
    const WHAT: &str = "semantic IR partial-flow head";
    let gaps = row
        .cell(7)
        .and_then(Cell::as_array)
        .and_then(|gaps| {
            gaps.iter()
                .map(|gap| gap.as_u64().and_then(|gap| u32::try_from(gap).ok()))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| StoreError::corrupt(format!("{WHAT} discharged_gaps is not an id array")))?;
    Ok((
        row_int(row, 1, WHAT)?,
        row_opt(row, 2, WHAT)?,
        row_int(row, 3, WHAT)?,
        row_int(row, 4, WHAT)?,
        row_int(row, 5, WHAT)?,
        row_int(row, 6, WHAT)?,
        gaps,
    ))
}

fn impacts_of(bits: i64) -> Option<SemanticGapImpacts> {
    let mut impacts = SemanticGapImpacts::NONE;
    let mut rebuilt = 0_i64;
    for impact in SemanticGapImpact::ALL {
        let bit = 1_i64 << (impact as u8);
        if bits & bit != 0 {
            impacts = impacts.with(impact);
            rebuilt |= bit;
        }
    }
    (rebuilt == bits).then_some(impacts)
}

/// The coverage rows of one procedure of a complete publication of `content`
/// under the active producer epoch, or `None` when there is no such
/// publication or the procedure stored no coverage.
type CoverageImage = (BlobImage, usize, Option<(usize, usize)>);
type CoverageStoredRow = (
    Option<String>,
    Option<String>,
    i64,
    i64,
    Option<i64>,
    Option<i64>,
    Option<i64>,
);

fn coverage_image(
    tx: &Connection,
    key: &BlobKey,
    content: ContentIdentity,
    procedure: ProcedureId,
) -> Result<Option<CoverageImage>> {
    let stored: Option<CoverageStoredRow> = tx
        .prepare_cached(
            "SELECT json(stored.coverage), json(stored.body), p.source_bytes, stored.locator,
                   json_extract(p.locators, '$[' || stored.locator || '][0]'),
                   json_extract(p.locators, '$[' || stored.locator || '][4]'),
                   json_extract(p.locators, '$[' || stored.locator || '][7]')
             FROM blobs AS b
             JOIN semantic_ir_publications AS p ON p.blob_id = b.id
             JOIN semantic_ir_producer_epochs AS e ON e.lang = p.lang
             JOIN semantic_ir_procedures AS stored
               ON stored.blob_id = p.blob_id AND stored.procedure = ?5
             WHERE b.blob_oid = ?1 AND b.lang = ?2 AND b.parse_variant = ?3
               AND p.publication_state = 'complete' AND p.producer_epoch = e.producer_epoch
               AND p.outcome = 0 AND p.content_digest = ?4",
        )?
        .query_row(
            rusqlite::params![
                key.oid.to_string(),
                key.lang,
                key.variant,
                content.as_bytes().as_slice(),
                procedure.get()
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((Some(text), body, source_bytes, locator, locator_id, start, end)) = stored else {
        return Ok(None);
    };
    let mut image = BlobImage::default();
    let mut stored = ProcedureImage::new(procedure.get()).with_place(Place::Coverage, &text)?;
    image.procedures.push(stored);
    if image
        .rows(Table::FootprintCallTargetObligations, None)
        .next()
        .is_some()
        || image
            .rows(Table::CallControlObligations, None)
            .next()
            .is_some()
    {
        let body = body.ok_or_else(|| StoreError::corrupt("coverage obligations without body"))?;
        stored = image.procedures.pop().expect("coverage procedure");
        image
            .procedures
            .push(stored.with_place(Place::Body, &body)?);
    }
    let source_bytes =
        usize::try_from(source_bytes).map_err(|_| StoreError::corrupt("negative source size"))?;
    let bounds = locator_id.filter(|id| *id == locator).and_then(|_| {
        let start = usize::try_from(start?).ok()?;
        let end = usize::try_from(end?).ok()?;
        (start < end && end <= source_bytes).then_some((start, end))
    });
    Ok(Some((image, source_bytes, bounds)))
}

/// Indexed call sites and gaps of one procedure body, built once per
/// coverage read so obligation verification is linear rather than quadratic.
struct BodyObligationIndex {
    /// Call site id -> `true` if unique, `false` if duplicated in `body`.
    calls: std::collections::HashMap<i64, bool>,
    /// Gap id -> `Some((impacts, subject, subject_a))` if unique, `None` if duplicated.
    gaps: std::collections::HashMap<i64, Option<(i64, i64, Option<i64>)>>,
}

impl BodyObligationIndex {
    // RowRef includes the procedure at column 0. Body keys are column 1;
    // gap subject, subject_a and impacts are columns 3, 4 and 7.
    fn build(image: &BlobImage) -> Result<Self> {
        const WHAT: &str = "semantic IR coverage obligation body";
        let mut calls = std::collections::HashMap::new();
        for row in image.rows(Table::CallSites, None) {
            let id = row_int(&row, 1, WHAT)?;
            calls
                .entry(id)
                .and_modify(|unique| *unique = false)
                .or_insert(true);
        }
        let mut gaps = std::collections::HashMap::new();
        for row in image.rows(Table::Gaps, None) {
            let id = row_int(&row, 1, WHAT)?;
            let facts = (
                row_int(&row, 7, WHAT)?,
                row_int(&row, 3, WHAT)?,
                row_opt(&row, 4, WHAT)?,
            );
            gaps.entry(id)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(facts));
        }
        Ok(Self { calls, gaps })
    }

    fn matches(&self, call: u32, gap: u32, bits: i64) -> bool {
        self.calls.get(&i64::from(call)) == Some(&true)
            && self.gaps.get(&i64::from(gap)) == Some(&Some((bits, 5, Some(i64::from(call)))))
    }
}

/// Read the sole row of a singleton header table, failing closed if more than
/// one row is present (defense-in-depth alongside `ProcedureImage::with_place`).
fn singleton_row<'a>(
    image: &'a BlobImage,
    table: Table,
    selected: Option<u32>,
    what: &str,
) -> Result<Option<RowRef<'a>>> {
    let mut rows = image.rows(table, selected);
    let first = rows.next();
    if rows.next().is_some() {
        return Err(StoreError::corrupt(format!(
            "{what} has duplicate {} header rows",
            table.spec().name
        )));
    }
    Ok(first)
}

fn residual_sites(
    row: &RowRef<'_>,
    column: usize,
    source_bytes: usize,
    bounds: Option<(usize, usize)>,
    deferred: bool,
    calls: bool,
) -> Result<Vec<crate::analyzer::semantic::ResidualConversionSite>> {
    use crate::analyzer::semantic::{ResidualConversionKind, ResidualConversionSite};
    let bad = || StoreError::corrupt("invalid residual conversion sites");
    let rows = row.cell(column).and_then(Cell::as_array).ok_or_else(bad)?;
    if deferred && bounds.is_none() {
        return Err(bad());
    }
    let mut sites: Vec<ResidualConversionSite> = Vec::with_capacity(rows.len());
    for row in rows {
        let fields = row
            .as_array()
            .filter(|row| row.len() == 3)
            .ok_or_else(bad)?;
        let start = fields[0]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(bad)?;
        let end = fields[1]
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(bad)?;
        let kind = match fields[2].as_u64() {
            Some(1) => ResidualConversionKind::Write,
            Some(2) if calls => ResidualConversionKind::Call,
            _ => return Err(bad()),
        };
        let site = ResidualConversionSite { start, end, kind };
        if start >= end
            || end > source_bytes
            || bounds.is_some_and(|(lower, upper)| start < lower || end > upper)
            || sites.last().is_some_and(|previous| {
                *previous >= site || (previous.start == start && previous.end == end)
            })
        {
            return Err(bad());
        }
        sites.push(site);
    }
    if deferred == sites.is_empty()
        || (deferred
            && !sites
                .iter()
                .any(|site| site.kind == ResidualConversionKind::Write))
        || (deferred
            && calls
            && !sites
                .iter()
                .any(|site| site.kind == ResidualConversionKind::Call))
    {
        return Err(bad());
    }
    Ok(sites)
}

pub(super) fn read_footprint_coverage(
    tx: &Connection,
    key: &BlobKey,
    content: ContentIdentity,
    procedure: ProcedureId,
) -> Result<StoredFootprintCoverage> {
    use StoredFootprintCoverage::{Admitted, DeferredCallResultConversion, Refused};
    use StoredFootprintRefusal as Reason;
    const WHAT: &str = "semantic IR footprint coverage";

    let Some((image, source_bytes, bounds)) = coverage_image(tx, key, content, procedure)? else {
        return Ok(Refused(Reason::CoverageUnavailable));
    };
    let Some(head) = singleton_row(&image, Table::FootprintCoverage, None, WHAT)? else {
        return Ok(Refused(Reason::CoverageUnavailable));
    };
    let (Some(contract), Some(boundary)) = (row_opt(&head, 1, WHAT)?, row_opt(&head, 2, WHAT)?)
    else {
        return Ok(Refused(Reason::CoverageUnavailable));
    };
    let boundary_reason = row_opt(&head, 3, WHAT)?;
    if contract != i64::from(FOOTPRINT_COVERAGE_CONTRACT_VERSION) {
        return Ok(Refused(Reason::OldContract));
    }
    // A deferrable call-result conversion stores the typed refusal instead of
    // an ordinary refused boundary. It is still a refusal for every consumer
    // but one that can run the language's query-time proof (#14261).
    let deferred = boundary == 3
        && boundary_reason == Some(FootprintRefusal::DeferredCallResultConversion.code());
    let residual_conversions = residual_sites(&head, 4, source_bytes, bounds, deferred, true)?;
    if !deferred && (boundary != 1 || boundary_reason.is_some()) {
        return Ok(Refused(Reason::RefusedCoverage));
    }

    let mut seen = [false; 15];
    let mut call_target_excluded = false;
    let mut conversion_deferred = false;
    for row in image.rows(Table::FootprintCoverageClasses, None) {
        let class_code = row_int(&row, 1, WHAT)?;
        let disposition_code = row_int(&row, 2, WHAT)?;
        let reason_code = row_opt(&row, 3, WHAT)?;
        let Some(class) = FootprintClass::from_code(class_code) else {
            return Ok(Refused(Reason::UnknownCode));
        };
        let slot = (class.code() - 1) as usize;
        if seen[slot] {
            return Ok(Refused(Reason::DuplicateClass));
        }
        seen[slot] = true;
        match FootprintDisposition::from_code(disposition_code, reason_code) {
            Some(FootprintDisposition::Represented) => {}
            Some(FootprintDisposition::Excluded(_)) => {
                if class == FootprintClass::CallTarget {
                    call_target_excluded = true;
                }
            }
            // The adapter names the same deferrable conversion its boundary
            // keeps open; any other class refusal stays fail-closed.
            Some(FootprintDisposition::Refused(FootprintRefusal::DeferredCallResultConversion))
                if deferred && class == FootprintClass::ConversionInitialization =>
            {
                conversion_deferred = true;
            }
            Some(FootprintDisposition::Refused(_)) => return Ok(Refused(Reason::RefusedCoverage)),
            None => return Ok(Refused(Reason::UnknownCode)),
        }
    }
    if seen.iter().any(|present| !present) {
        return Ok(Refused(Reason::MissingClass));
    }
    if deferred != conversion_deferred {
        return Ok(Refused(Reason::RefusedCoverage));
    }

    let mut body_index: Option<BodyObligationIndex> = None;
    let mut call_target_obligations = Vec::new();
    // The relational table keyed obligations by (call site, gap); a repeated
    // pair in the JSONB would shadow a real obligation, so it fails closed.
    let mut obligation_keys = HashSet::<(u32, u32)>::default();
    for row in image.rows(Table::FootprintCallTargetObligations, None) {
        if call_target_excluded {
            return Ok(Refused(Reason::RefusedCoverage));
        }
        let call = u32::try_from(row_int(&row, 1, WHAT)?)
            .map_err(|_| StoreError::corrupt(format!("{WHAT} call site is not a u32")))?;
        let gap = u32::try_from(row_int(&row, 2, WHAT)?)
            .map_err(|_| StoreError::corrupt(format!("{WHAT} gap is not a u32")))?;
        if !obligation_keys.insert((call, gap)) {
            return Err(StoreError::corrupt(format!(
                "{WHAT} procedure {} repeats call site {call} and gap {gap}",
                procedure.get()
            )));
        }
        let bits = row_int(&row, 3, WHAT)?;
        let gap_bits = row_int(&row, 4, WHAT)?;
        let subject = row_int(&row, 5, WHAT)?;
        let subject_call = row_opt(&row, 6, WHAT)?;
        let Some(impacts) = impacts_of(bits) else {
            return Ok(Refused(Reason::UnknownCode));
        };
        let index = match &body_index {
            Some(index) => index,
            None => body_index.insert(BodyObligationIndex::build(&image)?),
        };
        if bits != gap_bits
            || subject != 5
            || subject_call != Some(i64::from(call))
            || !index.matches(call, gap, bits)
        {
            return Ok(Refused(Reason::RefusedCoverage));
        }
        call_target_obligations.push(CallTargetObligation {
            call: CallSiteId::new(call),
            gap: SemanticGapId::new(gap),
            impacts,
        });
    }
    if deferred {
        Ok(DeferredCallResultConversion {
            call_target_obligations,
            residual_conversions,
        })
    } else {
        Ok(Admitted {
            call_target_obligations,
        })
    }
}

pub(super) fn read_call_control_coverage(
    tx: &Connection,
    key: &BlobKey,
    content: ContentIdentity,
    procedure: ProcedureId,
) -> Result<StoredFootprintCoverage> {
    use StoredFootprintCoverage::{Admitted, DeferredCallResultConversion, Refused};
    use StoredFootprintRefusal as Reason;
    const WHAT: &str = "semantic IR call-control coverage";

    let Some((image, source_bytes, bounds)) = coverage_image(tx, key, content, procedure)? else {
        return Ok(Refused(Reason::CoverageUnavailable));
    };
    let Some(head) = singleton_row(&image, Table::CallControlCoverage, None, WHAT)? else {
        return Ok(Refused(Reason::CoverageUnavailable));
    };
    let (Some(contract), Some(boundary), Some(admission), Some(obligation_count)) = (
        row_opt(&head, 1, WHAT)?,
        row_opt(&head, 2, WHAT)?,
        row_opt(&head, 4, WHAT)?,
        row_opt(&head, 6, WHAT)?,
    ) else {
        return Ok(Refused(Reason::CoverageUnavailable));
    };
    let boundary_reason = row_opt(&head, 3, WHAT)?;
    let admission_reason = row_opt(&head, 5, WHAT)?;
    if contract != 1 {
        return Ok(Refused(Reason::OldContract));
    }
    // The source boundary stays admitted; only the admission carries the
    // deferrable call-result conversion, and its gaps are still decoded below.
    let deferred = admission == 3
        && admission_reason == Some(FootprintRefusal::DeferredCallResultConversion.code());
    let residual_conversions = residual_sites(&head, 7, source_bytes, bounds, deferred, true)?;
    if boundary != 1
        || boundary_reason.is_some()
        || (!deferred && (admission != 1 || admission_reason.is_some()))
    {
        return Ok(Refused(Reason::RefusedCoverage));
    }
    let mut seen = [false; 8];
    for row in image.rows(Table::CallControlClasses, None) {
        let class = row_int(&row, 1, WHAT)?;
        let disposition = row_int(&row, 2, WHAT)?;
        let reason = row_opt(&row, 3, WHAT)?;
        if !(1..=8).contains(&class) {
            return Ok(Refused(Reason::UnknownCode));
        }
        let slot = (class - 1) as usize;
        if seen[slot] {
            return Ok(Refused(Reason::DuplicateClass));
        }
        seen[slot] = true;
        match (disposition, reason) {
            (1, None) | (2, Some(1..=3)) => {}
            (3, Some(reason)) if (1..=6).contains(&reason) => {
                return Ok(Refused(Reason::RefusedCoverage));
            }
            _ => return Ok(Refused(Reason::UnknownCode)),
        }
    }
    if seen.iter().any(|present| !present) {
        return Ok(Refused(Reason::MissingClass));
    }
    let mut body_index: Option<BodyObligationIndex> = None;
    let mut call_target_obligations = Vec::new();
    // The relational table keyed obligations by (call site, gap); a repeated
    // pair in the JSONB would shadow a real obligation, so it fails closed.
    let mut obligation_keys = HashSet::<(u32, u32)>::default();
    for row in image.rows(Table::CallControlObligations, None) {
        let call = u32::try_from(row_int(&row, 1, WHAT)?)
            .map_err(|_| StoreError::corrupt(format!("{WHAT} call site is not a u32")))?;
        let gap = u32::try_from(row_int(&row, 2, WHAT)?)
            .map_err(|_| StoreError::corrupt(format!("{WHAT} gap is not a u32")))?;
        if !obligation_keys.insert((call, gap)) {
            return Err(StoreError::corrupt(format!(
                "{WHAT} procedure {} repeats call site {call} and gap {gap}",
                procedure.get()
            )));
        }
        let bits = row_int(&row, 3, WHAT)?;
        let gap_bits = row_int(&row, 4, WHAT)?;
        let subject = row_int(&row, 5, WHAT)?;
        let subject_call = row_opt(&row, 6, WHAT)?;
        let call_present = row_int(&row, 7, WHAT)?;
        let Some(impacts) = impacts_of(bits) else {
            return Ok(Refused(Reason::UnknownCode));
        };
        let index = match &body_index {
            Some(index) => index,
            None => body_index.insert(BodyObligationIndex::build(&image)?),
        };
        if bits != gap_bits
            || subject != 5
            || subject_call != Some(i64::from(call))
            || call_present != 1
            || !index.matches(call, gap, bits)
        {
            return Ok(Refused(Reason::RefusedCoverage));
        }
        call_target_obligations.push(CallTargetObligation {
            call: CallSiteId::new(call),
            gap: SemanticGapId::new(gap),
            impacts,
        });
    }
    if call_target_obligations.len() as i64 != obligation_count {
        return Ok(Refused(Reason::RefusedCoverage));
    }
    if deferred {
        Ok(DeferredCallResultConversion {
            call_target_obligations,
            residual_conversions,
        })
    } else {
        Ok(Admitted {
            call_target_obligations,
        })
    }
}

pub(super) fn read_partial_flows(
    tx: &Connection,
    blob_id: i64,
    scope: &SemanticIrMountScope,
    procedure: u32,
) -> Result<Option<ProcedurePartialFlows>> {
    let mut image = BlobImage::default();
    load_partial_flows(tx, &mut image, blob_id, Some(procedure))?;
    let Some(head) = singleton_row(
        &image,
        Table::PartialFlowHeads,
        Some(procedure),
        "semantic IR partial-flow head",
    )?
    else {
        // No stored payload is a miss. A stored payload without a head is
        // corrupt, exactly as the blob-wide reader treats it.
        if image.procedures.is_empty() {
            return Ok(None);
        }
        return Err(corrupt(
            blob_id,
            format!("procedure {procedure} stored flows without a head"),
        ));
    };
    let head = partial_flow_head(&head)?;
    let identity = fetch_identity(tx, Layout::Ordinary, blob_id)?;
    let mut decoder = Decoder::new(blob_id, scope, &image, Layout::Ordinary);
    decoder.read_identities(&identity)?;
    decode_partial_flows(&decoder, procedure, head).map(Some)
}

/// Every procedure's partial flows in procedure order. The blob's identities
/// are decoded once, not once per procedure as [`read_partial_flows`] must.
pub(super) fn read_blob_partial_flows(
    tx: &Connection,
    blob_id: i64,
    scope: &SemanticIrMountScope,
) -> Result<Vec<(u32, ProcedurePartialFlows)>> {
    let mut image = BlobImage::default();
    load_partial_flows(tx, &mut image, blob_id, None)?;
    let identity = fetch_identity(tx, Layout::Ordinary, blob_id)?;
    let mut decoder = Decoder::new(blob_id, scope, &image, Layout::Ordinary);
    decoder.read_identities(&identity)?;
    let mut flows = Vec::new();
    for procedure in &image.procedures {
        let id = procedure.procedure;
        let head = singleton_row(
            &image,
            Table::PartialFlowHeads,
            Some(id),
            "semantic IR partial-flow head",
        )?
        .ok_or_else(|| {
            corrupt(
                blob_id,
                format!("procedure {id} stored flows without a head"),
            )
        })?;
        flows.push((
            id,
            decode_partial_flows(&decoder, id, partial_flow_head(&head)?)?,
        ));
    }
    Ok(flows)
}

fn decode_partial_flows(
    decoder: &Decoder<'_>,
    procedure: u32,
    head: PartialFlowHead,
) -> Result<ProcedurePartialFlows> {
    let blob_id = decoder.blob_id;
    let at = format!("semantic IR partial-flow head of blob {blob_id} procedure {procedure}");
    let (outcome, detail, open, relations_complete, port_count, flow_count, gaps) = head;
    let outcome = PartialFlowOutcome::try_from_code(outcome)
        .ok_or_else(|| StoreError::corrupt(format!("{at} has outcome {outcome}")))?;
    let flag = |value: i64, name: &str| match value {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(StoreError::corrupt(format!("{at} has {name} {other}"))),
    };
    let open = flag(open, "open")?;
    let relations_complete = flag(relations_complete, "relations_complete")?;
    let detail = detail
        .map(|id| {
            usize::try_from(id)
                .ok()
                .and_then(|index| decoder.texts.get(index))
                .map(|text| text.to_string())
                .ok_or_else(|| StoreError::corrupt(format!("{at} names missing text {id}")))
        })
        .transpose()?;
    // An error head carries its message; a complete head carries the label of
    // a projection outcome that was not complete, and only that.
    match outcome {
        PartialFlowOutcome::Error if detail.is_none() => {
            return Err(StoreError::corrupt(format!(
                "{at} is an error without a message"
            )));
        }
        PartialFlowOutcome::Truncated | PartialFlowOutcome::ExceededBudget if detail.is_some() => {
            return Err(StoreError::corrupt(format!(
                "{at} carries text it cannot have"
            )));
        }
        _ => {}
    }
    let mut ports = Vec::<PartialFlowPort>::new();
    each_procedure_row(
        decoder.image,
        decoder.layout,
        blob_id,
        procedure,
        Table::PartialPorts,
        |cells| {
            cells.key()?;
            let port = cells.key_u32()?;
            dense(cells, port as usize, ports.len())?;
            let kind = cells.code::<PartialPortTag>()?;
            let a = cells.opt()?;
            let b = cells.opt()?;
            let root = cells.opt()?;
            let selectors = cells.opt_json()?;
            let tail = cells.opt()?;
            let decoded = match kind {
                PartialPortTag::Receiver => PartialFlowPort::Receiver,
                PartialPortTag::Parameter => PartialFlowPort::Parameter {
                    ordinal: required_u32(cells, a, "ordinal")?,
                },
                PartialPortTag::NormalReturn => PartialFlowPort::NormalReturn,
                PartialPortTag::IndexedNormalReturn => PartialFlowPort::IndexedNormalReturn {
                    ordinal: required_u32(cells, a, "ordinal")?,
                },
                PartialPortTag::ExceptionalReturn => PartialFlowPort::ExceptionalReturn,
                PartialPortTag::CallReceiver => PartialFlowPort::CallReceiver {
                    call: CallSiteId::new(required_u32(cells, a, "call site")?),
                },
                PartialPortTag::CallArgument => PartialFlowPort::CallArgument {
                    call: CallSiteId::new(required_u32(cells, a, "call site")?),
                    ordinal: required_u32(cells, b, "argument ordinal")?,
                },
                PartialPortTag::CallResult => PartialFlowPort::CallResult {
                    call: CallSiteId::new(required_u32(cells, a, "call site")?),
                    ordinal: b
                        .map(|ordinal| {
                            u32::try_from(ordinal)
                                .map_err(|_| cells.fail_row("has a negative result ordinal"))
                        })
                        .transpose()?,
                },
                PartialPortTag::CallThrown => PartialFlowPort::CallThrown {
                    call: CallSiteId::new(required_u32(cells, a, "call site")?),
                },
                PartialPortTag::CallReceiverSlot => {
                    if selectors.is_some() || tail.is_some() {
                        return Err(cells.fail_row(
                            "is a call receiver slot with unexpected selectors or tail",
                        ));
                    }
                    let phase = match root {
                        Some(0) => CallSlotPhase::Before,
                        Some(1) => CallSlotPhase::After,
                        _ => {
                            return Err(
                                cells.fail_row("is a call receiver slot without a valid phase")
                            );
                        }
                    };
                    let slot = required_u32(cells, b, "slot")?;
                    if slot >= crate::analyzer::semantic::MAX_CLOSED_CALL_SLOTS {
                        return Err(
                            cells.fail_row("is a call receiver slot outside the supported bound")
                        );
                    }
                    PartialFlowPort::CallReceiverSlot {
                        call: CallSiteId::new(required_u32(cells, a, "call site")?),
                        slot,
                        phase,
                    }
                }
                PartialPortTag::Capture => PartialFlowPort::Capture {
                    slot: MemoryLocationId::new(required_u32(cells, a, "capture slot")?),
                },
                PartialPortTag::CaptureOut => PartialFlowPort::CaptureOut {
                    target: ProcedureId::new(required_u32(cells, a, "target procedure")?),
                    destination: MemoryLocationId::new(required_u32(
                        cells,
                        b,
                        "destination location",
                    )?),
                },
                PartialPortTag::Heap => {
                    let root = usize::try_from(root.unwrap_or(-1))
                        .ok()
                        .filter(|root| *root < ports.len())
                        .ok_or_else(|| {
                            cells.fail_row("is a heap port whose root is not an earlier port")
                        })?;
                    if !matches!(
                        ports[root],
                        PartialFlowPort::Receiver
                            | PartialFlowPort::Parameter { .. }
                            | PartialFlowPort::Capture { .. }
                            | PartialFlowPort::CallReceiver { .. }
                            | PartialFlowPort::CallArgument { .. }
                            | PartialFlowPort::NormalReturn
                            | PartialFlowPort::IndexedNormalReturn { .. }
                            | PartialFlowPort::CallResult { .. }
                    ) {
                        return Err(cells.fail_row("is a heap port with an invalid root kind"));
                    }
                    let tokens = selectors
                        .ok_or_else(|| cells.fail_row("is a heap port without selectors"))?;
                    let tail = match tail {
                        Some(0) => AccessPathTail::Exact,
                        Some(1) => AccessPathTail::Summary,
                        _ => return Err(cells.fail_row("is a heap port without a valid tail")),
                    };
                    PartialFlowPort::Heap {
                        root: Box::new(ports[root].clone()),
                        selectors: heap_selectors(cells, decoder, tokens)?,
                        tail,
                    }
                }
            };
            ports.push(decoded);
            Ok(())
        },
    )?;
    let mut flows = Vec::<PartialFlow>::new();
    // The relational table keyed flows by their endpoint pair. A repeated pair
    // in the JSONB would shadow a real flow, so it fails closed.
    let mut endpoints = HashSet::<(u32, u32)>::default();
    each_procedure_row(
        decoder.image,
        decoder.layout,
        blob_id,
        procedure,
        Table::PartialFlows,
        |cells| {
            cells.key()?;
            let from = cells.key_u32()?;
            let to = cells.key_u32()?;
            let uncertain = cells.flag()?;
            let crossed = cells
                .opt_json()?
                .ok_or_else(|| cells.fail_row("has no crossed calls"))?;
            let crossed: Vec<Vec<u32>> =
                serde_json::from_value(crossed.clone()).map_err(|error| {
                    cells.fail_row(&format!("has malformed crossed calls: {error}"))
                })?;
            for port in [from, to] {
                if port as usize >= ports.len() {
                    return Err(cells.fail_row(&format!("names missing port {port}")));
                }
            }
            if !endpoints.insert((from, to)) {
                return Err(
                    cells.fail_row(&format!("repeats the flow from port {from} to port {to}"))
                );
            }
            flows.push(PartialFlow {
                from: PortId::new(from),
                to: PortId::new(to),
                uncertain,
                crossed: crossed
                    .into_iter()
                    .map(|set| set.into_iter().map(CallSiteId::new).collect())
                    .collect(),
            });
            Ok(())
        },
    )?;
    if i64::try_from(ports.len()).ok() != Some(port_count) {
        return Err(StoreError::corrupt(format!(
            "{at} counts {port_count} ports, found {}",
            ports.len()
        )));
    }
    if i64::try_from(flows.len()).ok() != Some(flow_count) {
        return Err(StoreError::corrupt(format!(
            "{at} counts {flow_count} flows, found {}",
            flows.len()
        )));
    }
    Ok(ProcedurePartialFlows::new(
        outcome,
        detail,
        ports,
        flows,
        open,
        relations_complete,
        gaps.into_iter()
            .map(|id| crate::analyzer::semantic::GapKey::Gap(SemanticGapId::new(id)))
            .collect(),
    ))
}

fn required_u32(cells: &Cells<'_>, value: Option<i64>, name: &str) -> Result<u32> {
    value
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| cells.fail_row(&format!("has no valid {name}")))
}

/// The selector tokens of a heap port: `[kind, operand]` pairs in order.
fn heap_selectors(
    cells: &Cells<'_>,
    decoder: &Decoder<'_>,
    tokens: &Json,
) -> Result<Box<[HeapSelector]>> {
    let tokens: Vec<(i64, Option<i64>)> = serde_json::from_value(tokens.clone())
        .map_err(|error| cells.fail_row(&format!("has malformed selectors: {error}")))?;
    tokens
        .into_iter()
        .map(|token| {
            Ok(match token {
                (0, Some(locator)) => HeapSelector::Field(decoder.locator(cells, locator)?),
                (1, Some(text)) => HeapSelector::Property(decoder.boxed_text(cells, text)?),
                (2, Some(text)) => HeapSelector::ConstantIndex(decoder.boxed_text(cells, text)?),
                (3, Some(value)) => HeapSelector::ExactIndex(ValueId::from_raw(
                    u32::try_from(value).map_err(|_| cells.fail_row("has a negative index"))?,
                )),
                (4, None) => HeapSelector::AnyIndex,
                other => {
                    return Err(cells.fail_row(&format!("has the selector token {other:?}")));
                }
            })
        })
        .collect()
}

pub(super) fn publication_outcome(
    blob_id: i64,
    outcome: i64,
    detail: Option<String>,
    budget: (Option<i64>, Option<i64>, Option<i64>),
) -> Result<SemanticIrPublicationOutcome> {
    let at = format!("semantic_ir_publications blob {blob_id}: outcome {outcome}");
    let tag = OutcomeTag::try_from_code(outcome)
        .ok_or_else(|| StoreError::corrupt(format!("{at} is unknown")))?;
    let detail = || {
        detail
            .clone()
            .ok_or_else(|| StoreError::corrupt(format!("{at} has no detail")))
    };
    Ok(match tag {
        OutcomeTag::Complete => SemanticIrPublicationOutcome::Complete,
        OutcomeTag::ExceededBudget => {
            let (Some(dimension), Some(limit), Some(attempted)) = budget else {
                return Err(StoreError::corrupt(format!(
                    "{at} has the budget {budget:?}"
                )));
            };
            SemanticIrPublicationOutcome::ExceededBudget(budget_exceeded(
                blob_id, dimension, limit, attempted,
            )?)
        }
        OutcomeTag::Unsupported => {
            let label = detail()?;
            let capability = SemanticCapability::ALL
                .into_iter()
                .find(|capability| capability.label() == label)
                .ok_or_else(|| {
                    StoreError::corrupt(format!("{at} has unknown capability {label:?}"))
                })?;
            SemanticIrPublicationOutcome::Unsupported(capability)
        }
        OutcomeTag::Incomplete => SemanticIrPublicationOutcome::Incomplete(detail()?),
        OutcomeTag::Error => SemanticIrPublicationOutcome::Error(detail()?),
    })
}

fn budget_exceeded(
    blob_id: i64,
    dimension: i64,
    limit: i64,
    attempted: i64,
) -> Result<SemanticBudgetExceeded> {
    let decoded = (
        RowCode::try_from_code(dimension),
        usize::try_from(limit).ok(),
        usize::try_from(attempted).ok(),
    );
    let (Some(dimension), Some(limit), Some(attempted)) = decoded else {
        return Err(corrupt(
            blob_id,
            format!("invalid budget ({dimension}, {limit}, {attempted})"),
        ));
    };
    Ok(SemanticBudgetExceeded::new(dimension, limit, attempted))
}

/// Candidates of one resolution, checked against its variant.
fn resolution(
    cells: &Cells<'_>,
    tag: TargetResolutionTag,
    mut candidates: Vec<CallableTarget>,
) -> Result<CallableTargetResolution> {
    Ok(match tag {
        TargetResolutionTag::Proven => {
            if candidates.len() != 1 {
                return Err(cells.fail_row(&format!("proves {} targets", candidates.len())));
            }
            CallableTargetResolution::Proven(candidates.remove(0))
        }
        TargetResolutionTag::Ambiguous => CallableTargetResolution::Ambiguous(candidates.into()),
        TargetResolutionTag::Unknown | TargetResolutionTag::Unsupported => {
            if !candidates.is_empty() {
                return Err(cells.fail_row("carries candidates for a resolution without any"));
            }
            if tag == TargetResolutionTag::Unknown {
                CallableTargetResolution::Unknown
            } else {
                CallableTargetResolution::Unsupported
            }
        }
        TargetResolutionTag::Unproven => CallableTargetResolution::Unproven(candidates.into()),
        TargetResolutionTag::ExceededBudget => {
            CallableTargetResolution::ExceededBudget(candidates.into())
        }
    })
}

fn continuation(
    cells: &Cells<'_>,
    tag: ContinuationTag,
    target: Option<ProgramPointId>,
    column: &str,
) -> Result<ControlContinuation> {
    // The relational schema required a target exactly when the tag is Target.
    // A target on any other tag is a malformed payload, not a dropped edge.
    if tag != ContinuationTag::Target && target.is_some() {
        return Err(cells.fail_at(column, "has a target its continuation tag does not allow"));
    }
    Ok(match tag {
        ContinuationTag::Target => ControlContinuation::Target(cells.need(target, column)?),
        ContinuationTag::Absent => ControlContinuation::Absent,
        ContinuationTag::Unknown => ControlContinuation::Unknown,
        ContinuationTag::Unsupported => ControlContinuation::Unsupported,
        ContinuationTag::Unproven => ControlContinuation::Unproven,
        ContinuationTag::ExceededBudget => ControlContinuation::ExceededBudget,
    })
}

impl Decoder<'_> {
    fn text(&self, cells: &Cells<'_>, id: i64) -> Result<&str> {
        usize::try_from(id)
            .ok()
            .and_then(|index| self.texts.get(index))
            .map(|text| &**text)
            .ok_or_else(|| cells.fail_row(&format!("names missing text {id}")))
    }

    fn boxed_text(&self, cells: &Cells<'_>, id: i64) -> Result<Box<str>> {
        Ok(self.text(cells, id)?.into())
    }

    fn locator(&self, cells: &Cells<'_>, id: i64) -> Result<SemanticLocator> {
        usize::try_from(id)
            .ok()
            .and_then(|index| self.locators.get(index))
            .cloned()
            .ok_or_else(|| cells.fail_row(&format!("names missing locator {id}")))
    }

    /// The slot of a procedure in `parts`.
    fn slot(&self, cells: &Cells<'_>, procedure: u32) -> Result<usize> {
        self.procedure_slots
            .get(&procedure)
            .copied()
            .ok_or_else(|| {
                cells.fail_row(&format!(
                    "names procedure {procedure} of {}",
                    self.parts.len()
                ))
            })
    }

    fn procedure(
        &mut self,
        cells: &Cells<'_>,
        procedure: u32,
    ) -> Result<&mut ProcedureSemanticsParts> {
        let slot = self.slot(cells, procedure)?;
        Ok(&mut self.parts[slot])
    }

    fn group(
        &mut self,
        cells: &Cells<'_>,
        procedure: u32,
        group: Option<i64>,
    ) -> Result<Vec<CallableTarget>> {
        let Some(group) = group else {
            return Ok(Vec::new());
        };
        let slot = self.slot(cells, procedure)?;
        let taken = usize::try_from(group)
            .ok()
            .and_then(|group| self.groups[slot].get_mut(group))
            .map(std::mem::take)
            .ok_or_else(|| cells.fail_row(&format!("names missing target group {group}")))?;
        if taken.is_empty() {
            return Err(cells.fail_row(&format!("takes target group {group} a second time")));
        }
        Ok(taken)
    }

    fn argument_domain(
        &self,
        cells: &Cells<'_>,
        tag: ArgumentDomainTag,
        text: Option<i64>,
        column: &str,
    ) -> Result<ArgumentDomain> {
        Ok(match tag {
            ArgumentDomainTag::Positional => ArgumentDomain::Positional,
            ArgumentDomainTag::Keyword => ArgumentDomain::Keyword,
            ArgumentDomainTag::PositionalOrKeyword => ArgumentDomain::PositionalOrKeyword,
            ArgumentDomainTag::LanguageDefined => {
                ArgumentDomain::LanguageDefined(self.boxed_text(cells, cells.need(text, column)?)?)
            }
        })
    }

    fn place(
        &self,
        cells: &Cells<'_>,
        kind: Option<PlaceTag>,
        locator: Option<i64>,
        location: Option<MemoryLocationId>,
    ) -> Result<SemanticPlace> {
        Ok(match cells.need(kind, "place_kind")? {
            PlaceTag::LocalBinding => SemanticPlace::LocalBinding(
                self.locator(cells, cells.need(locator, "place_locator")?)?,
            ),
            PlaceTag::MemoryLocation => {
                SemanticPlace::MemoryLocation(cells.need(location, "place_location")?)
            }
        })
    }

    fn read(&mut self, identity: &IdentityJson) -> Result<()> {
        self.read_identities(identity)?;
        self.read_procedures(None)
    }

    /// The texts, declarations and locators the rows name. A partial-flow
    /// read needs only these, so they are a unit of their own.
    fn read_identities(&mut self, identity: &IdentityJson) -> Result<()> {
        let blob_id = self.blob_id;
        let layout = self.layout;
        let texts = &mut self.texts;
        // The text of a row is moved out of the reused row buffer, not cloned.
        stream_rows(&identity.texts, "semantic IR texts", Table::Texts, |row| {
            {
                let mut cells = identity_cells(row, layout, blob_id, Table::Texts);
                let id = cells.key()?;
                dense(&cells, id as usize, texts.len())?;
                let column = cells.next;
                cells
                    .opt_text_ref()?
                    .ok_or_else(|| cells.fail(column, "is NULL"))?;
            }
            let Cell::Str(text) = std::mem::replace(&mut row[1], Cell::Null) else {
                unreachable!("the text column was just checked");
            };
            texts.push(text.into());
            Ok(())
        })?;
        each_identity_row(
            &identity.segments,
            "semantic IR declaration segments",
            layout,
            blob_id,
            Table::DeclarationSegments,
            |cells| {
                let declaration = cells.key()? as usize;
                let ordinal = cells.key()? as usize;
                if ordinal == 0 {
                    dense(cells, declaration, self.declarations.len())?;
                    self.declarations.push(Vec::new());
                } else if self.declarations.len().checked_sub(1) != Some(declaration) {
                    return Err(cells.fail_at(
                        "ordinal",
                        "continues a declaration that is not the current one",
                    ));
                }
                let kind = cells.code()?;
                let name = cells.opt()?;
                let anchor = cells.anchor()?;
                let sibling = cells.u32()?;
                let segment = match name {
                    Some(name) => {
                        DeclarationSegment::named(kind, self.text(cells, name)?, anchor, sibling)
                            .map_err(|error| cells.fail_at("name", &error.to_string()))?
                    }
                    None => DeclarationSegment::anonymous(kind, anchor, sibling),
                };
                let segments = self
                    .declarations
                    .last_mut()
                    .ok_or_else(|| cells.fail_row("continues no declaration"))?;
                dense(cells, ordinal, segments.len())?;
                segments.push(segment);
                Ok(())
            },
        )?;
        let mut declarations = std::mem::take(&mut self.declarations)
            .into_iter()
            .map(|segments| {
                DeclarationLocator::new(segments)
                    .map(|original| (original, None))
                    .map_err(|error| {
                        corrupt(blob_id, format!("stores an invalid declaration: {error}"))
                    })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut paths: HashMap<Option<i64>, usize> = HashMap::default();
        each_identity_row(
            &identity.locators,
            "semantic IR locators",
            layout,
            blob_id,
            Table::Locators,
            |cells| {
                let id = cells.key()? as usize;
                dense(cells, id, self.locators.len())?;
                let path = cells.opt()?;
                let declaration = cells.int()?;
                let role = cells.code()?;
                let anchor = cells.anchor()?;
                let (original, remounted) = usize::try_from(declaration)
                    .ok()
                    .and_then(|index| declarations.get_mut(index))
                    .ok_or_else(|| cells.fail_at("declaration", "names a missing declaration"))?;
                // Only the null path follows the reading placement. Foreign
                // references to this same declaration always keep the original.
                let file = &original.segments()[0];
                let declaration = if path.is_none() && file.kind() == DeclarationSegmentKind::File {
                    let name = self
                        .scope
                        .path
                        .as_path()
                        .file_name()
                        .and_then(|s| s.to_str())
                        .expect("a workspace-relative path has a UTF-8 file name");
                    if file.name() == Some(name) {
                        original.clone()
                    } else {
                        remounted
                            .get_or_insert_with(|| {
                                let mut segments = Vec::with_capacity(original.segments().len());
                                segments.push(
                                    DeclarationSegment::named(
                                        DeclarationSegmentKind::File,
                                        name,
                                        file.anchor(),
                                        file.sibling_ordinal(),
                                    )
                                    .expect("a workspace-relative file name is nonempty"),
                                );
                                segments.extend_from_slice(&original.segments()[1..]);
                                DeclarationLocator::new(segments).expect("nonempty declaration")
                            })
                            .clone()
                    }
                } else {
                    original.clone()
                };
                let locator = if let Some(&index) = paths.get(&path) {
                    self.locators[index].with_declaration_role_anchor(declaration, role, anchor)
                } else {
                    let relative = match path {
                        None => self.scope.path.clone(),
                        Some(path) => WorkspaceRelativePath::new(self.text(cells, path)?)
                            .map_err(|error| cells.fail_at("path", &error.to_string()))?,
                    };
                    paths.insert(path, self.locators.len());
                    SemanticLocator::new(
                        self.scope.mount,
                        relative,
                        self.scope.language,
                        declaration,
                        role,
                        anchor,
                    )
                };
                self.locators.push(locator);
                Ok(())
            },
        )?;
        Ok(())
    }

    fn read_procedures(&mut self, expected_id: Option<usize>) -> Result<()> {
        let blob_id = self.blob_id;
        let selected_procedure = self.selected_procedure;
        each_row(
            self.image,
            self.layout,
            blob_id,
            Table::Procedures,
            |cells| {
                let id = cells.key_u32()?;
                // A full cursor checks global order. A point lookup checked
                // density separately, and guarded headers can be sparse.
                if self.layout == Layout::Ordinary {
                    if let Some(expected) = expected_id {
                        dense(cells, id as usize, expected)?;
                    } else if selected_procedure.is_none() {
                        dense(cells, id as usize, self.parts.len())?;
                    }
                }
                if self.procedure_slots.insert(id, self.parts.len()).is_some() {
                    return Err(cells.fail_row("repeats a procedure"));
                }
                let locator = cells.int()?;
                let locator = self.locator(cells, locator)?;
                let lexical_parent = cells.opt_id()?;
                let kind = cells.code()?;
                let properties = ProcedureProperties {
                    is_async: cells.flag()?,
                    is_generator: cells.flag()?,
                    is_static: cells.flag()?,
                    is_synthetic: cells.flag()?,
                    invocation: cells.code()?,
                    dispatch_extensibility: cells.code()?,
                    call_boundary: cells.code()?,
                    receiver_binding: cells.code()?,
                    construction_return: cells.code()?,
                };
                let source = cells.id()?;
                let evidence = cells.id()?;
                let mut parts = ProcedureSemanticsParts::new(
                    ProcedureId::new(id),
                    locator,
                    kind,
                    source,
                    evidence,
                    properties,
                );
                parts.lexical_parent = lexical_parent;
                parts.properties = properties;
                parts.declared_result_classes = cells.flag()?.then(|| Box::new([]) as Box<[_]>);
                self.parts.push(parts);
                self.groups.push(Vec::new());
                self.arguments.push(Vec::new());
                self.events.push(Vec::new());

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::CallableTargets,
            |cells| {
                let procedure = cells.key_u32()?;
                let group = cells.key()? as usize;
                let ordinal = cells.key()? as usize;
                self.procedure(cells, procedure)?;
                let kind: CallableTargetTag = cells.code()?;
                let local = cells.opt_id::<ProcedureId>()?;
                let locator = cells.opt()?;
                let artifact = cells.opt_json()?;
                let target = match kind {
                    CallableTargetTag::Local => {
                        CallableTarget::Local(cells.need(local, "local_procedure")?)
                    }
                    CallableTargetTag::Unmaterialized => CallableTarget::Unmaterialized(
                        self.locator(cells, cells.need(locator, "locator")?)?,
                    ),
                    CallableTargetTag::External => CallableTarget::External(
                        self.locator(cells, cells.need(locator, "locator")?)?,
                    ),
                    CallableTargetTag::Artifact => {
                        let json = cells.need(artifact, "artifact_identity")?;
                        CallableTarget::Artifact(ArtifactCallableTarget::from_bound_identity(
                            serde_json::from_value(json.clone()).map_err(|error| {
                                cells.fail_at("artifact_identity", &error.to_string())
                            })?,
                        ))
                    }
                };
                let slot = self.slot(cells, procedure)?;
                let groups = &mut self.groups[slot];
                if ordinal == 0 {
                    dense(cells, group, groups.len())?;
                    groups.push(Vec::new());
                } else if groups.len().checked_sub(1) != Some(group) {
                    return Err(
                        cells.fail_at("targets", "continues a group that is not the current one")
                    );
                }
                let candidates = groups
                    .last_mut()
                    .ok_or_else(|| cells.fail_row("continues no group"))?;
                dense(cells, ordinal, candidates.len())?;
                candidates.push(target);

                Ok(())
            },
        )?;
        self.read_values_and_memory()?;
        self.read_calls()?;
        self.read_mappings_and_evidence()?;
        self.read_points()?;
        self.read_edges_and_decisions()?;
        self.read_lifecycle_and_pointers()?;
        self.read_cleanup_chains()?;
        self.read_guarded_pattern_projections()?;
        Ok(())
    }

    fn read_guarded_pattern_projections(&mut self) -> Result<()> {
        let blob_id = self.blob_id;
        let selected_procedure = self.selected_procedure;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::GuardedPatternProjections,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key_u32()?;
                let expected = self
                    .procedure(cells, procedure)?
                    .guarded_pattern_projections
                    .len();
                dense(cells, ordinal as usize, expected)?;
                let point = cells.id()?;
                let whole_value = cells.id()?;
                let binder = cells.id()?;
                let pattern_source = cells.id()?;
                let binder_source = cells.id()?;
                let declared_path_len = cells.u32()?;
                if !(1..=16).contains(&declared_path_len) {
                    return Err(cells.fail_at("path_len", "is outside the bounded candidate path"));
                }
                if cells.int()? != 0 {
                    return Err(cells.fail_at("status", "is not unevaluated"));
                }
                self.parts[self.procedure_slots[&procedure]]
                    .guarded_pattern_projections
                    .push(GuardedPatternProjection {
                        ordinal,
                        point,
                        whole_value,
                        binder,
                        pattern_source,
                        binder_source,
                        gap: cells.opt_id()?,
                        declared_path_len: declared_path_len as u8,
                        path: Box::default(),
                        status: PatternProjectionStatus::Unevaluated,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::GuardedPatternSteps,
            |cells| {
                let procedure = cells.key_u32()?;
                let candidate_index = cells.key_u32()?;
                let step_index = cells.key_u32()?;
                let kind = cells.int()?;
                let tuple_ordinal = cells.opt_u32()?;
                let named_text = cells.opt()?;
                let step = match (kind, tuple_ordinal, named_text) {
                    (0, Some(ordinal), None) => PatternProjectionStep::Tuple(ordinal),
                    (1, None, Some(text)) => {
                        PatternProjectionStep::Named(self.boxed_text(cells, text)?)
                    }
                    _ => return Err(cells.fail_row("has inconsistent pattern step columns")),
                };
                let candidates = &mut self
                    .procedure(cells, procedure)?
                    .guarded_pattern_projections;
                let candidate = candidates
                    .get_mut(candidate_index as usize)
                    .ok_or_else(|| cells.fail_row("names a missing guarded candidate"))?;
                dense(cells, step_index as usize, candidate.path.len())?;
                let mut path = std::mem::take(&mut candidate.path).into_vec();
                path.push(step);
                candidate.path = path.into_boxed_slice();

                Ok(())
            },
        )?;
        for procedure in &self.parts {
            // One exact gap authorizes at most one candidate. The schema used
            // a unique index; the decoder is now the only check.
            let mut linked = std::collections::HashSet::new();
            for candidate in &procedure.guarded_pattern_projections {
                if let Some(gap) = candidate.gap
                    && !linked.insert(u32::from(gap))
                {
                    return Err(corrupt(
                        blob_id,
                        format!(
                            "semantic_ir_guarded_pattern_projections procedure {} links gap {} twice",
                            procedure.id,
                            u32::from(gap)
                        ),
                    ));
                }
                if candidate.path.len() != candidate.declared_path_len as usize {
                    return Err(corrupt(
                        blob_id,
                        format!(
                            "semantic_ir_guarded_pattern_steps procedure {} candidate {} is incomplete",
                            procedure.id, candidate.ordinal
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn read_values_and_memory(&mut self) -> Result<()> {
        let blob_id = self.blob_id;
        let selected_procedure = self.selected_procedure;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::ResultTypeClasses,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key_u32()?;
                let class = static_type_class(cells)?;
                let parts = self.procedure(cells, procedure)?;
                let classes = parts
                    .declared_result_classes
                    .as_mut()
                    .ok_or_else(|| cells.fail_at("class", "signature unavailable"))?;
                dense(cells, ordinal as usize, classes.len())?;
                let mut results = classes.to_vec();
                results.push(class);
                *classes = results.into_boxed_slice();

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Values,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.values.len();
                dense(cells, id as usize, expected)?;
                let tag: ValueKindTag = cells.code()?;
                let ordinal = cells.opt_u32()?;
                let multiplicity: Option<MultiplicityTag> = cells.opt_code()?;
                let rest_domain: Option<ArgumentDomainTag> = cells.opt_code()?;
                let rest_domain_text = cells.opt()?;
                let name = cells.opt()?;
                let passing_mode = cells.opt_code()?;
                let value_flag = cells.opt_flag()?;
                let magnitude = cells.opt_text()?;
                let float_bits = cells.opt()?;
                let text = cells.opt()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let static_type_class = static_type_class(cells)?;
                let origin_call = cells.opt_id()?;
                let origin_ordinal = cells.opt_u32()?;
                let actual_borrow = match cells.u32()? {
                    0 => crate::analyzer::semantic::ActualBorrowKind::Unknown,
                    1 => crate::analyzer::semantic::ActualBorrowKind::Shared,
                    2 => crate::analyzer::semantic::ActualBorrowKind::Mutable,
                    3 => crate::analyzer::semantic::ActualBorrowKind::Raw,
                    _ => return Err(cells.fail_at("actual_borrow", "invalid actual borrow kind")),
                };
                let static_type_origin = match (origin_call, origin_ordinal) {
                    (None, None) => None,
                    (Some(call), Some(ordinal)) => {
                        Some(crate::analyzer::semantic::StaticTypeOrigin::CallResult {
                            call,
                            ordinal,
                        })
                    }
                    _ => {
                        return Err(cells.fail_at("static_origin_call", "incomplete static origin"));
                    }
                };
                let kind =
                    match tag {
                        ValueKindTag::Local => SemanticValueKind::Local,
                        ValueKindTag::Parameter => SemanticValueKind::Parameter {
                            ordinal: cells.need(ordinal, "ordinal")?,
                            multiplicity: match cells.need(multiplicity, "multiplicity")? {
                                MultiplicityTag::One => FormalMultiplicity::One,
                                MultiplicityTag::Rest => {
                                    FormalMultiplicity::Rest(self.argument_domain(
                                        cells,
                                        cells.need(rest_domain, "rest_domain")?,
                                        rest_domain_text,
                                        "rest_domain_text",
                                    )?)
                                }
                            },
                            name: name.map(|name| self.boxed_text(cells, name)).transpose()?,
                            passing_mode: cells.need(passing_mode, "passing_mode")?,
                        },
                        ValueKindTag::DefaultArgument => SemanticValueKind::DefaultArgument {
                            ordinal: cells.need(ordinal, "ordinal")?,
                        },
                        ValueKindTag::Receiver => SemanticValueKind::Receiver {
                            dispatch: cells.need(value_flag, "flag")?,
                            mode: match cells.need(ordinal, "receiver mode")? {
                                0 => crate::analyzer::semantic::ReceiverMode::Unknown,
                                1 => crate::analyzer::semantic::ReceiverMode::SharedBorrow,
                                2 => crate::analyzer::semantic::ReceiverMode::MutableBorrow,
                                3 => crate::analyzer::semantic::ReceiverMode::Owned,
                                _ => return Err(cells.fail_at("ordinal", "invalid receiver mode")),
                            },
                        },
                        ValueKindTag::Return => SemanticValueKind::Return,
                        ValueKindTag::Temporary => SemanticValueKind::Temporary,
                        ValueKindTag::Address => SemanticValueKind::Address,
                        ValueKindTag::Null => SemanticValueKind::Null,
                        ValueKindTag::Boolean => {
                            SemanticValueKind::Boolean(cells.need(value_flag, "flag")?)
                        }
                        ValueKindTag::UnsignedInteger => SemanticValueKind::UnsignedInteger(
                            cells.need(magnitude, "magnitude")?.parse().map_err(|_| {
                                cells.fail_at("magnitude", "is not a u128 magnitude")
                            })?,
                        ),
                        ValueKindTag::SignedInteger => SemanticValueKind::SignedInteger(
                            cells.need(magnitude, "magnitude")?.parse().map_err(|_| {
                                cells.fail_at("magnitude", "is not an i128 magnitude")
                            })?,
                        ),
                        ValueKindTag::FloatingPoint => SemanticValueKind::FloatingPoint {
                            bits: u64::from_ne_bytes(
                                cells.need(float_bits, "float_bits")?.to_ne_bytes(),
                            ),
                        },
                        ValueKindTag::Constant => SemanticValueKind::Constant,
                        ValueKindTag::ConstantString => SemanticValueKind::ConstantString(
                            self.boxed_text(cells, cells.need(text, "text")?)?,
                        ),
                        ValueKindTag::Exception => SemanticValueKind::Exception,
                        ValueKindTag::Callable => SemanticValueKind::Callable,
                        ValueKindTag::AwaitResult => SemanticValueKind::AwaitResult,
                        ValueKindTag::LanguageDefined => SemanticValueKind::LanguageDefined(
                            self.boxed_text(cells, cells.need(text, "text")?)?,
                        ),
                    };
                self.parts[self.procedure_slots[&procedure]]
                    .values
                    .push(SemanticValue {
                        actual_borrow,
                        static_type_origin,
                        static_type_class,
                        id: ValueId::new(id),
                        kind,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Allocations,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.allocations.len();
                dense(cells, id as usize, expected)?;
                let point = cells.id()?;
                let result = cells.id()?;
                let tag: AllocationKindTag = cells.code()?;
                let kind_text = cells.opt()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let kind = match tag {
                    AllocationKindTag::Object => AllocationKind::Object,
                    AllocationKindTag::Array => AllocationKind::Array,
                    AllocationKindTag::Slice => AllocationKind::Slice,
                    AllocationKindTag::Callable => AllocationKind::Callable,
                    AllocationKindTag::ClosureEnvironment => AllocationKind::ClosureEnvironment,
                    AllocationKindTag::SharedCell => AllocationKind::SharedCell,
                    AllocationKindTag::LanguageDefined => AllocationKind::LanguageDefined(
                        self.boxed_text(cells, cells.need(kind_text, "kind_text")?)?,
                    ),
                };
                self.parts[self.procedure_slots[&procedure]]
                    .allocations
                    .push(AllocationSite {
                        id: AllocationId::new(id),
                        point,
                        result,
                        kind,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::MemoryLocations,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.memory_locations.len();
                dense(cells, id as usize, expected)?;
                let tag: MemoryLocationKindTag = cells.code()?;
                let base = cells.opt_id::<ValueId>()?;
                let member = cells.opt()?;
                let property_key = cells.opt()?;
                let index_value = cells.opt_id()?;
                let constant_index = cells.opt_u128()?;
                let index_identity = cells.opt_code()?;
                let lexical_parent = cells.opt_id()?;
                let binding = cells.opt_id()?;
                let copy_tag: MemoryValueCopyTag = cells.code()?;
                let copy_identity = cells.opt_code()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let kind = match tag {
                    MemoryLocationKindTag::Field => MemoryLocationKind::Field {
                        base: cells.need(base, "base")?,
                        member: self.locator(cells, cells.need(member, "member")?)?,
                    },
                    MemoryLocationKindTag::Property => MemoryLocationKind::Property {
                        base: cells.need(base, "base")?,
                        key: self
                            .text(cells, cells.need(property_key, "property_key")?)?
                            .to_owned(),
                    },
                    MemoryLocationKindTag::Static => MemoryLocationKind::Static {
                        member: self.locator(cells, cells.need(member, "member")?)?,
                    },
                    MemoryLocationKindTag::Index => MemoryLocationKind::Index {
                        base: cells.need(base, "base")?,
                        index: index_value,
                        constant_index,
                        identity: cells.need(index_identity, "index_identity")?,
                    },
                    MemoryLocationKindTag::Dereference => MemoryLocationKind::Dereference {
                        address: cells.need(base, "base")?,
                    },
                    MemoryLocationKindTag::LexicalCell => MemoryLocationKind::LexicalCell {
                        binding: cells.need(binding, "binding")?,
                    },
                    MemoryLocationKindTag::Capture => MemoryLocationKind::Capture {
                        lexical_parent: cells.need(lexical_parent, "lexical_parent")?,
                        binding,
                    },
                };
                let value_copy = match copy_tag {
                    MemoryValueCopyTag::Unknown => MemoryValueCopy::Unknown,
                    MemoryValueCopyTag::Value => MemoryValueCopy::Value,
                    MemoryValueCopyTag::Reference => MemoryValueCopy::Reference,
                    MemoryValueCopyTag::BackingStore => MemoryValueCopy::BackingStore {
                        identity: cells.need(copy_identity, "value_copy_identity")?,
                    },
                };
                self.parts[self.procedure_slots[&procedure]]
                    .memory_locations
                    .push(MemoryLocation {
                        id: MemoryLocationId::new(id),
                        kind,
                        value_copy,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Captures,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.captures.len();
                dense(cells, id as usize, expected)?;
                let point = cells.id()?;
                let callable = cells.id()?;
                let target = cells.id()?;
                let environment = cells.id()?;
                let captured_kind: CaptureSourceTag = cells.code()?;
                let captured = cells.u32()?;
                let destination = cells.id()?;
                let mode_tag: CaptureModeTag = cells.code()?;
                let mode_text = cells.opt()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let captured = match captured_kind {
                    CaptureSourceTag::Value => CaptureSource::Value(ValueId::new(captured)),
                    CaptureSourceTag::Location => {
                        CaptureSource::Location(MemoryLocationId::new(captured))
                    }
                };
                let mode = match mode_tag {
                    CaptureModeTag::Value => CaptureMode::Value,
                    CaptureModeTag::Move => CaptureMode::Move,
                    CaptureModeTag::SharedCell => CaptureMode::SharedCell,
                    CaptureModeTag::MutableCell => CaptureMode::MutableCell,
                    CaptureModeTag::Receiver => CaptureMode::Receiver,
                    CaptureModeTag::LanguageDefined => CaptureMode::LanguageDefined(
                        self.boxed_text(cells, cells.need(mode_text, "mode_text")?)?,
                    ),
                    CaptureModeTag::Unknown => CaptureMode::Unknown,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .captures
                    .push(CaptureBinding {
                        id: CaptureId::new(id),
                        point,
                        callable,
                        target,
                        environment,
                        captured,
                        destination,
                        mode,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        Ok(())
    }

    fn read_calls(&mut self) -> Result<()> {
        let blob_id = self.blob_id;
        let selected_procedure = self.selected_procedure;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::CallSites,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.call_sites.len();
                dense(cells, id as usize, expected)?;
                let point = cells.id()?;
                let invocation_mode = cells.code()?;
                let execution_timing = cells.code()?;
                let callee = cells.id()?;
                let receiver = cells.opt_id()?;
                let result = cells.opt_id()?;
                let thrown = cells.opt_id()?;
                let normal_results = cells.opt_local_ids::<ValueId>()?.unwrap_or_default();
                let resolution_tag = cells.code()?;
                let targets = cells.opt()?;
                let target_evidence = cells.id()?;
                let normal_tag = cells.code()?;
                let normal_target = cells.opt_id()?;
                let exceptional_tag = cells.code()?;
                let exceptional_target = cells.opt_id()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let member = cells.opt()?;
                let place_kind = cells.opt_code::<PlaceTag>()?;
                let place_locator = cells.opt()?;
                let place_location = cells.opt_id()?;
                let receiver_pointer_depth = cells.opt_u32()?;
                let member_selection = member
                    .map(|member| -> Result<_> {
                        Ok(Box::new(DeferredMemberSelection {
                            member: self.boxed_text(cells, member)?,
                            receiver_place: place_kind
                                .map(|_| {
                                    self.place(cells, place_kind, place_locator, place_location)
                                })
                                .transpose()?,
                            receiver_pointer_depth,
                        }))
                    })
                    .transpose()?;
                let candidates = self.group(cells, procedure, targets)?;
                self.parts[self.procedure_slots[&procedure]]
                    .call_sites
                    .push(SemanticCallSite {
                        id: CallSiteId::new(id),
                        point,
                        invocation_mode,
                        execution_timing,
                        callee,
                        receiver,
                        member_selection,
                        arguments: Box::new([]),
                        normal_results: normal_results.into(),
                        result,
                        thrown,
                        declared_targets: resolution(cells, resolution_tag, candidates)?,
                        target_evidence,
                        normal_continuation: continuation(
                            cells,
                            normal_tag,
                            normal_target,
                            "normal_target",
                        )?,
                        exceptional_continuation: continuation(
                            cells,
                            exceptional_tag,
                            exceptional_target,
                            "exceptional_target",
                        )?,
                        source,
                        evidence,
                    });
                self.arguments[self.procedure_slots[&procedure]].push(Vec::new());

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::CallArguments,
            |cells| {
                let procedure = cells.key_u32()?;
                let call_site = cells.key()? as usize;
                let ordinal = cells.key()? as usize;
                self.procedure(cells, procedure)?;
                let value = cells.id()?;
                let expansion: ExpansionTag = cells.code()?;
                let domain = cells.opt_code()?;
                let domain_text = cells.opt()?;
                let keyword = cells.opt()?;
                let expansion = match expansion {
                    ExpansionTag::Unclassified => CallArgumentExpansion::Unclassified,
                    ExpansionTag::LastFormal => CallArgumentExpansion::LastFormal,
                    ExpansionTag::Direct => CallArgumentExpansion::Direct(self.argument_domain(
                        cells,
                        cells.need(domain, "domain")?,
                        domain_text,
                        "domain_text",
                    )?),
                    ExpansionTag::Spread => CallArgumentExpansion::Spread(self.argument_domain(
                        cells,
                        cells.need(domain, "domain")?,
                        domain_text,
                        "domain_text",
                    )?),
                };
                let keyword = keyword
                    .map(|keyword| self.boxed_text(cells, keyword))
                    .transpose()?;
                let slot = self.slot(cells, procedure)?;
                let arguments = self.arguments[slot]
                    .get_mut(call_site)
                    .ok_or_else(|| cells.fail_at("call_site", "names a missing call site"))?;
                dense(cells, ordinal, arguments.len())?;
                arguments.push(SemanticCallArgument {
                    value,
                    expansion,
                    keyword,
                });

                Ok(())
            },
        )?;
        Ok(())
    }

    fn read_mappings_and_evidence(&mut self) -> Result<()> {
        let blob_id = self.blob_id;
        let selected_procedure = self.selected_procedure;
        let content = self.scope.content;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::SourceMappings,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.source_mappings.len();
                dense(cells, id as usize, expected)?;
                let locator = cells.int()?;
                let locator = self.locator(cells, locator)?;
                let kind = cells.code()?;
                let ast_node = cells.opt_u32()?;
                self.parts[self.procedure_slots[&procedure]]
                    .source_mappings
                    .push(SourceMapping {
                        id: SourceMappingId::new(id),
                        locator,
                        kind,
                        ast_identity: ast_node
                            .map(|node| StructuralNodeIdentity::new(content, node)),
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::StatementEntries,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.statement_entries.len();
                dense(cells, ordinal, expected)?;
                let entry = StatementEntrySite {
                    source: cells.id()?,
                    evidence: cells.id()?,
                    point: cells.id()?,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .statement_entries
                    .push(entry);

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::ProgramPointSources,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self
                    .procedure(cells, procedure)?
                    .program_point_sources
                    .len();
                dense(cells, ordinal, expected)?;
                let site = ProgramPointSourceSite {
                    source: cells.id()?,
                    evidence: cells.id()?,
                    point: cells.id()?,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .program_point_sources
                    .push(site);

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::LoopSites,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.loop_sites.len();
                dense(cells, ordinal, expected)?;
                let site = LoopSite {
                    source: cells.id()?,
                    evidence: cells.id()?,
                    header: cells.id()?,
                    body: cells.id()?,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .loop_sites
                    .push(site);

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Evidence,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.evidence_rows.len();
                dense(cells, id as usize, expected)?;
                let proof: ProofTag = cells.code()?;
                let proof_reason = cells.opt()?;
                let completeness: CompletenessTag = cells.code()?;
                let completeness_reason = cells.opt()?;
                let sources = cells.local_ids::<SourceMappingId>()?;
                let proof = match proof {
                    ProofTag::Proven => ProofStatus::Proven,
                    ProofTag::Unproven => ProofStatus::Unproven(
                        self.boxed_text(cells, cells.need(proof_reason, "proof_reason")?)?,
                    ),
                };
                let completeness = match completeness {
                    CompletenessTag::Complete => EvidenceCompleteness::Complete,
                    CompletenessTag::Partial => EvidenceCompleteness::Partial(self.boxed_text(
                        cells,
                        cells.need(completeness_reason, "completeness_reason")?,
                    )?),
                };
                self.parts[self.procedure_slots[&procedure]]
                    .evidence_rows
                    .push(Evidence {
                        id: EvidenceId::new(id),
                        proof,
                        completeness,
                        sources: sources.into(),
                    });

                Ok(())
            },
        )?;
        self.validate_gap_rows()?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Gaps,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.gaps.len();
                dense(cells, id as usize, expected)?;
                let point = cells.id()?;
                let subject: GapSubjectTag = cells.code()?;
                let subject_a = cells.opt_u32()?;
                let subject_b = cells.opt()?;
                let capability = cells.code()?;
                let bits = cells.int()?;
                let kind = cells.code()?;
                let budget_dimension = cells.opt()?;
                let budget_limit = cells.opt()?;
                let budget_attempted = cells.opt()?;
                let discharge = cells.code()?;
                let detail = cells.int()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let segment_head = cells.opt_u32()?;
                let segment_stop = cells.opt_u32()?;
                let dispatch = if subject == GapSubjectTag::CallSite
                    && capability == crate::analyzer::semantic::SemanticCapability::Calls
                {
                    match subject_b {
                        None => CallTargetDispatch::Unspecified,
                        Some(value) => RowCode::try_from_code(value)
                            .ok_or_else(|| cells.fail_at("subject_b", "is not a dispatch kind"))?,
                    }
                } else {
                    CallTargetDispatch::Unspecified
                };
                let subject_a = |cells: &Cells<'_>| cells.need(subject_a, "subject_a");
                let subject_b = |cells: &Cells<'_>| cells.need(subject_b, "subject_b");
                let subject = match subject {
                    GapSubjectTag::CleanupOwners => SemanticGapSubject::CleanupOwners(
                        crate::analyzer::semantic::CleanupSegment {
                            head: segment_head
                                .map(crate::analyzer::semantic::CleanupChainNodeId::new),
                            stop: segment_stop
                                .map(crate::analyzer::semantic::CleanupChainNodeId::new),
                        },
                    ),
                    GapSubjectTag::Procedure => SemanticGapSubject::Procedure,
                    GapSubjectTag::FutureConstruction => SemanticGapSubject::FutureConstruction,
                    GapSubjectTag::FutureActivation => SemanticGapSubject::FutureActivation,
                    GapSubjectTag::Point => SemanticGapSubject::Point,
                    GapSubjectTag::Value => {
                        SemanticGapSubject::Value(ValueId::new(subject_a(cells)?))
                    }
                    GapSubjectTag::MemoryLocation => {
                        SemanticGapSubject::MemoryLocation(MemoryLocationId::new(subject_a(cells)?))
                    }
                    GapSubjectTag::Capture => {
                        SemanticGapSubject::Capture(CaptureId::new(subject_a(cells)?))
                    }
                    GapSubjectTag::CallSite => {
                        SemanticGapSubject::CallSite(CallSiteId::new(subject_a(cells)?))
                    }
                    GapSubjectTag::CallContinuation => SemanticGapSubject::CallContinuation {
                        call_site: CallSiteId::new(subject_a(cells)?),
                        kind: RowCode::try_from_code(subject_b(cells)?).ok_or_else(|| {
                            cells.fail_at("subject_b", "is not a continuation kind")
                        })?,
                    },
                    GapSubjectTag::AsyncContinuation => SemanticGapSubject::AsyncContinuation {
                        suspend: ProgramPointId::new(subject_a(cells)?),
                        kind: RowCode::try_from_code(subject_b(cells)?)
                            .ok_or_else(|| cells.fail_at("subject_b", "is not a resume kind"))?,
                    },
                };
                let mut impacts = SemanticGapImpacts::NONE;
                let mut rebuilt = 0_i64;
                for impact in SemanticGapImpact::ALL {
                    let bit = 1_i64 << (impact as u8);
                    if bits & bit != 0 {
                        impacts = impacts.with(impact);
                        rebuilt |= bit;
                    }
                }
                if rebuilt != bits {
                    return Err(
                        cells.fail_at("impacts", &format!("holds unknown impact bits {bits:#b}"))
                    );
                }
                let budget = match (budget_dimension, budget_limit, budget_attempted) {
                    (None, None, None) => None,
                    (Some(dimension), Some(limit), Some(attempted)) => {
                        Some(budget_exceeded(blob_id, dimension, limit, attempted)?)
                    }
                    _ => return Err(cells.fail_at("budget_dimension", "holds a partial budget")),
                };
                let detail = usize::try_from(detail)
                    .ok()
                    .and_then(|index| self.texts.get(index))
                    .cloned()
                    .ok_or_else(|| cells.fail_at("detail", "names missing text"))?;
                self.parts[self.procedure_slots[&procedure]]
                    .gaps
                    .push(SemanticGap {
                        id: SemanticGapId::new(id),
                        point,
                        subject,
                        capability,
                        impacts,
                        kind,
                        budget,
                        discharge,
                        dispatch,
                        detail,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        Ok(())
    }

    fn read_points(&mut self) -> Result<()> {
        let blob_id = self.blob_id;
        let selected_procedure = self.selected_procedure;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Blocks,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.blocks.len();
                dense(cells, id as usize, expected)?;
                let points = cells.local_ids::<ProgramPointId>()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                self.parts[self.procedure_slots[&procedure]]
                    .blocks
                    .push(BasicBlock {
                        id: BlockId::new(id),
                        points: points.into(),
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Points,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.points.len();
                dense(cells, id as usize, expected)?;
                let block = cells.id()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                self.parts[self.procedure_slots[&procedure]]
                    .points
                    .push(ProgramPoint {
                        id: ProgramPointId::new(id),
                        block,
                        events: Box::new([]),
                        source,
                        evidence,
                    });
                self.events[self.procedure_slots[&procedure]].push(Vec::new());

                Ok(())
            },
        )?;
        // The relational event side tables were keyed by (point, ordinal).
        // Their rows are joined to an event through a map here, so a repeated
        // key in the JSONB would silently replace the first row; fail closed.
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::EventTransfers,
            |cells| {
                let key = (cells.key_u32()?, cells.key_u32()?, cells.key_u32()?);
                let kind: TransferKindTag = cells.code()?;
                let detail = cells.opt()?;
                let operation: TransferOperationTag = cells.code()?;
                let call_site = cells.opt_id()?;
                let digest = cells.opt_digest()?;
                let detail = |cells: &Cells<'_>| cells.need(detail, "transfer_detail");
                let kind = match kind {
                    TransferKindTag::Copy => TransferKind::Copy,
                    TransferKindTag::AggregateCopy => TransferKind::AggregateCopy,
                    TransferKindTag::Move => TransferKind::Move {
                        invalidation: RowCode::try_from_code(detail(cells)?).ok_or_else(|| {
                            cells.fail_at("transfer_detail", "is not a move invalidation")
                        })?,
                    },
                    TransferKindTag::Conversion => TransferKind::Conversion {
                        preservation: RowCode::try_from_code(detail(cells)?).ok_or_else(|| {
                            cells.fail_at("transfer_detail", "is not a value preservation")
                        })?,
                    },
                    TransferKindTag::Boxing => TransferKind::Boxing,
                    TransferKindTag::Unboxing => TransferKind::Unboxing,
                };
                let operation = match operation {
                    TransferOperationTag::None => TransferOperation::None,
                    TransferOperationTag::CallSite => {
                        TransferOperation::CallSite(cells.need(call_site, "call_site")?)
                    }
                    TransferOperationTag::CallArgumentConversion => {
                        TransferOperation::CallArgumentConversion(cells.need(digest, "digest")?)
                    }
                    TransferOperationTag::ValueCarrierAdaptation => {
                        TransferOperation::ValueCarrierAdaptation(cells.need(digest, "digest")?)
                    }
                    TransferOperationTag::Unknown => TransferOperation::Unknown,
                };
                if self
                    .transfers
                    .insert(key, ValueTransfer { kind, operation })
                    .is_some()
                {
                    return Err(cells.fail_row(&format!(
                        "repeats the transfer for point {} ordinal {}",
                        key.1, key.2
                    )));
                }

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::EventOffsets,
            |cells| {
                let key = (cells.key_u32()?, cells.key_u32()?, cells.key_u32()?);
                let row = OffsetRow {
                    kind: cells.opt_code()?,
                    magnitude: cells.opt_u128()?,
                    value: cells.opt_id()?,
                    negative: cells.opt_flag()?,
                    allocation: cells.opt_id()?,
                    return_ordinal: cells.opt_u32()?,
                };
                if self.offsets.insert(key, row).is_some() {
                    return Err(cells.fail_row(&format!(
                        "repeats the offset for point {} ordinal {}",
                        key.1, key.2
                    )));
                }

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::EventCallables,
            |cells| {
                let key = (cells.key_u32()?, cells.key_u32()?, cells.key_u32()?);
                self.procedure(cells, key.0)?;
                let tag = cells.code()?;
                let group = cells.opt()?;
                let evidence = cells.id()?;
                let candidates = self.group(cells, key.0, group)?;
                let callable = (resolution(cells, tag, candidates)?, evidence);
                if self.callables.insert(key, callable).is_some() {
                    return Err(cells.fail_row(&format!(
                        "repeats the callable row for point {} ordinal {}",
                        key.1, key.2
                    )));
                }

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::EventSynchronizations,
            |cells| {
                let key = (cells.key_u32()?, cells.key_u32()?, cells.key_u32()?);
                let kind: SynchronizationPayloadTag = cells.code()?;
                let value = cells.id()?;
                let copy_kind: Option<SynchronizationPayloadCopyTag> = cells.opt_code()?;
                let copy_identity = cells.opt_code()?;
                let payload = match kind {
                    SynchronizationPayloadTag::Send => SynchronizationPayload::Send {
                        value,
                        copy: match cells.need(copy_kind, "copy_kind")? {
                            SynchronizationPayloadCopyTag::Unknown => {
                                SynchronizationPayloadCopy::Unknown
                            }
                            SynchronizationPayloadCopyTag::Reference => {
                                SynchronizationPayloadCopy::Reference
                            }
                            SynchronizationPayloadCopyTag::BackingStore => {
                                SynchronizationPayloadCopy::BackingStore {
                                    identity: cells.need(copy_identity, "copy_identity")?,
                                }
                            }
                        },
                    },
                    SynchronizationPayloadTag::Receive => {
                        SynchronizationPayload::Receive { result: value }
                    }
                };
                if self.synchronizations.insert(key, payload).is_some() {
                    return Err(cells.fail_row(&format!(
                        "repeats the synchronization for point {} ordinal {}",
                        key.1, key.2
                    )));
                }

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::EventAsyncSuspends,
            |cells| {
                let key = (cells.key_u32()?, cells.key_u32()?, cells.key_u32()?);
                let normal = cells.code()?;
                let normal_target = cells.opt_id()?;
                let exceptional = cells.code()?;
                let exceptional_target = cells.opt_id()?;
                let suspends = (
                    continuation(cells, normal, normal_target, "normal_target")?,
                    continuation(cells, exceptional, exceptional_target, "exceptional_target")?,
                );
                if self.suspends.insert(key, suspends).is_some() {
                    return Err(cells.fail_row(&format!(
                        "repeats the async suspend for point {} ordinal {}",
                        key.1, key.2
                    )));
                }

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Events,
            |cells| {
                let procedure = cells.key_u32()?;
                let point = cells.key_u32()?;
                let ordinal = cells.key_u32()?;
                self.procedure(cells, procedure)?;
                let effect: EffectTag = cells.code()?;
                let sub_kind = cells.opt()?;
                let value_a = cells.opt_id::<ValueId>()?;
                let value_b = cells.opt_id::<ValueId>()?;
                let value_c = cells.opt_id::<ValueId>()?;
                let location: Option<MemoryLocationId> = cells.opt_id()?;
                let allocation: Option<AllocationId> = cells.opt_id()?;
                let call_site = cells.opt_id()?;
                let capture = cells.opt_id()?;
                let gap = cells.opt_id()?;
                let locator = cells.opt()?;
                let suspend_point = cells.opt_id()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let key = (procedure, point, ordinal);
                let sub_kind_code = |cells: &Cells<'_>| cells.need(sub_kind, "sub_kind");
                fn sub<T: RowCode>(cells: &Cells<'_>, code: i64) -> Result<T> {
                    T::try_from_code(code).ok_or_else(|| {
                        cells.fail_at(
                            "sub_kind",
                            &format!("holds {code}, not a {}", std::any::type_name::<T>()),
                        )
                    })
                }
                let effect = match effect {
                    EffectTag::Entry => SemanticEffect::Entry,
                    EffectTag::NormalExit => SemanticEffect::NormalExit,
                    EffectTag::ExceptionalExit => SemanticEffect::ExceptionalExit,
                    EffectTag::Assignment => SemanticEffect::Assignment {
                        target: cells.need(value_a, "value_a")?,
                        value: cells.need(value_b, "value_b")?,
                    },
                    EffectTag::AggregateInitializer => SemanticEffect::AggregateInitializer {
                        aggregate: cells.need(value_a, "value_a")?,
                        selector: self.locator(cells, cells.need(locator, "locator")?)?,
                        value: cells.need(value_b, "value_b")?,
                    },
                    EffectTag::ValueFlow => {
                        let tag: ValueFlowKindTag = sub(cells, sub_kind_code(cells)?)?;
                        let kind = self.value_flow_kind(cells, key, tag, location)?;
                        SemanticEffect::ValueFlow {
                            kind,
                            source: cells.need(value_a, "value_a")?,
                            target: cells.need(value_b, "value_b")?,
                        }
                    }
                    EffectTag::ValueUse => SemanticEffect::ValueUse {
                        kind: sub(cells, sub_kind_code(cells)?)?,
                        value: cells.need(value_a, "value_a")?,
                    },
                    EffectTag::Allocation => SemanticEffect::Allocation {
                        allocation: cells.need(allocation, "allocation")?,
                    },
                    EffectTag::MemoryLoad => SemanticEffect::MemoryLoad {
                        kind: sub(cells, sub_kind_code(cells)?)?,
                        location: cells.need(location, "location")?,
                        result: cells.need(value_a, "value_a")?,
                    },
                    EffectTag::MemoryStore => SemanticEffect::MemoryStore {
                        kind: sub(cells, sub_kind_code(cells)?)?,
                        location: cells.need(location, "location")?,
                        value: cells.need(value_a, "value_a")?,
                    },
                    EffectTag::Synchronization => SemanticEffect::Synchronization {
                        operation: sub(cells, sub_kind_code(cells)?)?,
                        subject: cells.need(value_a, "value_a")?,
                        payload: self.synchronizations.remove(&key),
                    },
                    EffectTag::CallableCreation | EffectTag::CallableReference => {
                        let tag: CallableReferenceKindTag = sub(cells, sub_kind_code(cells)?)?;
                        let kind = match tag {
                            CallableReferenceKindTag::Lambda => CallableReferenceKind::Lambda,
                            CallableReferenceKindTag::Function => CallableReferenceKind::Function,
                            CallableReferenceKindTag::BoundMethod => {
                                CallableReferenceKind::BoundMethod
                            }
                            CallableReferenceKindTag::UnboundMethod => {
                                CallableReferenceKind::UnboundMethod
                            }
                            CallableReferenceKindTag::ModuleQualified => {
                                CallableReferenceKind::ModuleQualified {
                                    qualifier: cells.need(value_b, "value_b")?,
                                }
                            }
                            CallableReferenceKindTag::TypeQualifiedMethod => {
                                CallableReferenceKind::TypeQualifiedMethod {
                                    qualifier: cells.need(value_b, "value_b")?,
                                }
                            }
                            CallableReferenceKindTag::StaticMethod => {
                                CallableReferenceKind::StaticMethod
                            }
                            CallableReferenceKindTag::Constructor => {
                                CallableReferenceKind::Constructor
                            }
                        };
                        let (targets, target_evidence) = self
                            .callables
                            .remove(&key)
                            .ok_or_else(|| cells.fail_row("has no callable target row"))?;
                        let callable = CallableValue {
                            kind,
                            targets,
                            target_evidence,
                            bound_receiver: value_c,
                            environment: allocation,
                        };
                        let result = cells.need(value_a, "value_a")?;
                        if effect == EffectTag::CallableCreation {
                            SemanticEffect::CallableCreation { result, callable }
                        } else {
                            SemanticEffect::CallableReference { result, callable }
                        }
                    }
                    EffectTag::CaptureBind => SemanticEffect::CaptureBind {
                        capture: cells.need(capture, "capture")?,
                    },
                    EffectTag::Invoke => SemanticEffect::Invoke {
                        call_site: cells.need(call_site, "call_site")?,
                    },
                    EffectTag::CallContinuation => SemanticEffect::CallContinuation {
                        call_site: cells.need(call_site, "call_site")?,
                        kind: sub(cells, sub_kind_code(cells)?)?,
                    },
                    EffectTag::ProcedureReturn => {
                        SemanticEffect::ProcedureReturn { value: value_a }
                    }
                    EffectTag::Throw => SemanticEffect::Throw { value: value_a },
                    EffectTag::AsyncSuspend => {
                        let (normal_resume, exceptional_resume) = self
                            .suspends
                            .remove(&key)
                            .ok_or_else(|| cells.fail_row("has no async suspend row"))?;
                        SemanticEffect::AsyncSuspend {
                            awaited: value_a,
                            normal_resume,
                            exceptional_resume,
                        }
                    }
                    EffectTag::AsyncResume => SemanticEffect::AsyncResume {
                        suspend: cells.need(suspend_point, "suspend_point")?,
                        kind: sub(cells, sub_kind_code(cells)?)?,
                        result: value_a,
                    },
                    EffectTag::MemoryInterference => SemanticEffect::MemoryInterference,
                    EffectTag::Gap => SemanticEffect::Gap {
                        gap: cells.need(gap, "gap")?,
                    },
                };
                let events = self.events[self.procedure_slots[&procedure]]
                    .get_mut(point as usize)
                    .ok_or_else(|| cells.fail_at("point", "names a missing point"))?;
                dense(cells, ordinal as usize, events.len())?;
                events.push(SemanticEvent::new(effect, source, evidence));

                Ok(())
            },
        )?;
        for (table, unclaimed) in [
            ("semantic_ir_event_transfers", self.transfers.len()),
            ("semantic_ir_event_offsets", self.offsets.len()),
            ("semantic_ir_event_callables", self.callables.len()),
            (
                "semantic_ir_event_synchronizations",
                self.synchronizations.len(),
            ),
            ("semantic_ir_event_async_suspends", self.suspends.len()),
        ] {
            if unclaimed != 0 {
                return Err(corrupt(
                    blob_id,
                    format!("{table} has rows for no matching event ({unclaimed})"),
                ));
            }
        }
        Ok(())
    }

    fn value_flow_kind(
        &mut self,
        cells: &Cells<'_>,
        key: EventKey,
        tag: ValueFlowKindTag,
        location: Option<MemoryLocationId>,
    ) -> Result<ValueFlowKind> {
        let mut offset = || -> Result<OffsetRow> {
            self.offsets
                .remove(&key)
                .ok_or_else(|| cells.fail_row("has no offset row"))
        };
        let backing_store_offset = |row: &OffsetRow| -> Result<BackingStoreOffset> {
            Ok(match cells.need(row.kind, "offset_kind")? {
                BackingStoreOffsetTag::Zero => BackingStoreOffset::Zero,
                BackingStoreOffsetTag::Constant => {
                    BackingStoreOffset::Constant(cells.need(row.magnitude, "magnitude")?)
                }
                BackingStoreOffsetTag::Value => {
                    BackingStoreOffset::Value(cells.need(row.value, "offset_value")?)
                }
            })
        };
        Ok(match tag {
            ValueFlowKindTag::Local => ValueFlowKind::Local,
            ValueFlowKindTag::AddressOf => ValueFlowKind::AddressOf,
            ValueFlowKindTag::MemoryLoad => ValueFlowKind::MemoryLoad {
                location: cells.need(location, "location")?,
            },
            ValueFlowKindTag::OwnershipUnknown => ValueFlowKind::OwnershipUnknown,
            ValueFlowKindTag::Transfer => ValueFlowKind::Transfer(
                self.transfers
                    .remove(&key)
                    .ok_or_else(|| cells.fail_row("has no transfer row"))?,
            ),
            ValueFlowKindTag::BackingStore => {
                let row = offset()?;
                ValueFlowKind::BackingStore {
                    offset: backing_store_offset(&row)?,
                }
            }
            ValueFlowKindTag::IntegerOffset => {
                let row = offset()?;
                ValueFlowKind::IntegerOffset {
                    offset: SignedIntegerMagnitude::new(
                        cells.need(row.negative, "negative")?,
                        cells.need(row.magnitude, "magnitude")?,
                    ),
                }
            }
            ValueFlowKindTag::BackingStoreAlternative => {
                let row = offset()?;
                ValueFlowKind::BackingStoreAlternative {
                    offset: backing_store_offset(&row)?,
                    allocation: cells.need(row.allocation, "allocation")?,
                }
            }
            ValueFlowKindTag::Parameter => ValueFlowKind::Parameter,
            ValueFlowKindTag::Receiver => ValueFlowKind::Receiver,
            ValueFlowKindTag::Return => ValueFlowKind::Return,
            ValueFlowKindTag::IndexedReturn => {
                let row = offset()?;
                ValueFlowKind::IndexedReturn {
                    ordinal: cells.need(row.return_ordinal, "return_ordinal")?,
                }
            }
            ValueFlowKindTag::ReferenceBoxing => ValueFlowKind::ReferenceBoxing,
            ValueFlowKindTag::ReferenceUnboxing => ValueFlowKind::ReferenceUnboxing,
            ValueFlowKindTag::LanguageDefined => ValueFlowKind::LanguageDefined,
            ValueFlowKindTag::ByValueCapture => ValueFlowKind::ByValueCapture,
        })
    }

    fn read_edges_and_decisions(&mut self) -> Result<()> {
        let blob_id = self.blob_id;
        let selected_procedure = self.selected_procedure;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::ControlEdges,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.control_edges.len();
                dense(cells, ordinal, expected)?;
                let edge = ControlEdge {
                    source_point: cells.id()?,
                    target_point: cells.id()?,
                    kind: cells.code()?,
                    source: cells.id()?,
                    evidence: cells.id()?,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .control_edges
                    .push(edge);

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::GuardFacts,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.guard_facts.len();
                dense(cells, id as usize, expected)?;
                let point = cells.id()?;
                let subject = cells.opt_id()?;
                let predicate: GuardPredicateTag = cells.code()?;
                let guard_flag = cells.opt_flag()?;
                let relation = cells.opt_code()?;
                let constant = cells.opt_id::<ValueId>()?;
                let operand_a = cells.opt_id::<ValueId>()?;
                let operand_b = cells.opt_id::<ValueId>()?;
                let digest = cells.opt()?;
                let true_target = cells.opt_id()?;
                let true_kind = cells.opt_code()?;
                let false_target = cells.opt_id()?;
                let false_kind = cells.opt_code()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let flag = |cells: &Cells<'_>| cells.need(guard_flag, "flag");
                let predicate = match predicate {
                    GuardPredicateTag::ConstantBoolean => GuardPredicate::ConstantBoolean {
                        value: flag(cells)?,
                    },
                    GuardPredicateTag::NullComparison => GuardPredicate::NullComparison {
                        null_on_true: flag(cells)?,
                    },
                    GuardPredicateTag::ConstantEquality => GuardPredicate::ConstantEquality {
                        negated: flag(cells)?,
                        constant: cells.need(constant, "constant")?,
                    },
                    GuardPredicateTag::OrderedIntegerComparison => {
                        GuardPredicate::OrderedIntegerComparison {
                            relation: cells.need(relation, "relation")?,
                            constant: cells.need(constant, "constant")?,
                        }
                    }
                    GuardPredicateTag::OrderedFloatComparison => {
                        GuardPredicate::OrderedFloatComparison {
                            relation: cells.need(relation, "relation")?,
                            constant: cells.need(constant, "constant")?,
                        }
                    }
                    GuardPredicateTag::NanComparison => GuardPredicate::NanComparison {
                        nan_on_true: flag(cells)?,
                    },
                    GuardPredicateTag::InstanceOf => GuardPredicate::InstanceOf {
                        value: cells.need(operand_a, "operand_a")?,
                        classes: cells.need(operand_b, "operand_b")?,
                    },
                    GuardPredicateTag::ExactClass => GuardPredicate::ExactClass {
                        value: cells.need(operand_a, "operand_a")?,
                        classes: cells.need(operand_b, "operand_b")?,
                        exact_on_true: flag(cells)?,
                    },
                    GuardPredicateTag::HasMember => GuardPredicate::HasMember {
                        value: cells.need(operand_a, "operand_a")?,
                        member: cells.need(operand_b, "operand_b")?,
                    },
                    GuardPredicateTag::ValueEquality => GuardPredicate::ValueEquality {
                        left: cells.need(operand_a, "operand_a")?,
                        right: cells.need(operand_b, "operand_b")?,
                        negated: flag(cells)?,
                    },
                    GuardPredicateTag::ValueOrdering => GuardPredicate::ValueOrdering {
                        left: cells.need(operand_a, "operand_a")?,
                        right: cells.need(operand_b, "operand_b")?,
                        relation: cells.need(relation, "relation")?,
                    },
                    GuardPredicateTag::Truthy => GuardPredicate::Truthy {
                        value: cells.need(operand_a, "operand_a")?,
                    },
                    GuardPredicateTag::Opaque => GuardPredicate::Opaque {
                        digest: GuardConditionDigest::from_bits(u64::from_ne_bytes(
                            cells.need(digest, "digest")?.to_ne_bytes(),
                        )),
                    },
                };
                let arm = |target: Option<ProgramPointId>, kind| -> Result<Option<GuardArm>> {
                    match (target, kind) {
                        (Some(target_point), Some(kind)) => {
                            Ok(Some(GuardArm { target_point, kind }))
                        }
                        (None, None) => Ok(None),
                        _ => Err(cells.fail_at("true_target", "holds half of a guard arm")),
                    }
                };
                let guard = GuardFactParts {
                    id: GuardId::new(id),
                    point,
                    subject,
                    predicate,
                    true_arm: arm(true_target, true_kind)?,
                    false_arm: arm(false_target, false_kind)?,
                    source,
                    evidence,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .guard_facts
                    .push(guard);

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::SwitchFacts,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.switch_facts.len();
                dense(cells, id as usize, expected)?;
                let kind = cells.code()?;
                let point = cells.id()?;
                let selector = cells.opt_id()?;
                let selector_domain = cells.code()?;
                let default_present = cells.flag()?;
                let default_source = cells.opt_id()?;
                let default_target = cells.opt_id()?;
                let default_kind = cells.opt_code()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let default_edge = match (default_source, default_target, default_kind) {
                    (Some(source_point), Some(target_point), Some(kind)) => Some(SwitchEdgeParts {
                        source_point,
                        arm: GuardArm { target_point, kind },
                    }),
                    (None, None, None) => None,
                    _ => {
                        return Err(
                            cells.fail_at("default_source_point", "holds part of a default edge")
                        );
                    }
                };
                self.parts[self.procedure_slots[&procedure]]
                    .switch_facts
                    .push(SwitchFactParts {
                        id: SwitchFactId::new(id),
                        kind,
                        point,
                        selector,
                        selector_domain,
                        cases: Vec::new(),
                        default_edge,
                        default_present,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::SwitchCases,
            |cells| {
                let procedure = cells.key_u32()?;
                let switch = cells.key()? as usize;
                let ordinal = cells.key()? as usize;
                self.procedure(cells, procedure)?;
                let case = SwitchCaseFactParts {
                    value: cells.id()?,
                    edge: SwitchEdgeParts {
                        source_point: cells.id()?,
                        arm: GuardArm {
                            target_point: cells.id()?,
                            kind: cells.code()?,
                        },
                    },
                };
                let slot = self.slot(cells, procedure)?;
                let cases = &mut self.parts[slot]
                    .switch_facts
                    .get_mut(switch)
                    .ok_or_else(|| cells.fail_at("switch", "names a missing switch"))?
                    .cases;
                dense(cells, ordinal, cases.len())?;
                cases.push(case);

                Ok(())
            },
        )?;
        Ok(())
    }

    fn read_lifecycle_and_pointers(&mut self) -> Result<()> {
        let blob_id = self.blob_id;
        let selected_procedure = self.selected_procedure;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::Drops,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.drops.len();
                dense(cells, ordinal, expected)?;
                let place_kind = cells.opt_code()?;
                let place_locator = cells.opt()?;
                let place_location = cells.opt_id()?;
                let point = cells.id()?;
                let behavior: DropBehaviorTag = cells.code()?;
                let resolution_tag = cells.opt_code()?;
                let targets = cells.opt()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let place = self.place(cells, place_kind, place_locator, place_location)?;
                let behavior = match behavior {
                    DropBehaviorTag::Trivial => DropBehavior::Trivial,
                    DropBehaviorTag::Destructor => {
                        let candidates = self.group(cells, procedure, targets)?;
                        DropBehavior::Destructor(resolution(
                            cells,
                            cells.need(resolution_tag, "destructor_resolution")?,
                            candidates,
                        )?)
                    }
                };
                self.parts[self.procedure_slots[&procedure]]
                    .drops
                    .push(DropFact {
                        place,
                        point,
                        behavior,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::MoveOuts,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.move_outs.len();
                dense(cells, ordinal, expected)?;
                let place_kind = cells.opt_code()?;
                let place_locator = cells.opt()?;
                let place_location = cells.opt_id()?;
                let fact = MoveOutFact {
                    place: self.place(cells, place_kind, place_locator, place_location)?,
                    point: cells.id()?,
                    source_value: cells.id()?,
                    target_value: cells.id()?,
                    state_after: cells.code()?,
                    source: cells.id()?,
                    evidence: cells.id()?,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .move_outs
                    .push(fact);

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::ScopeEnds,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.scope_ends.len();
                dense(cells, ordinal, expected)?;
                let place_kind = cells.opt_code()?;
                let place_locator = cells.opt()?;
                let place_location = cells.opt_id()?;
                let at_kind: ScopeEndAtTag = cells.code()?;
                let at_point = cells.opt_id()?;
                let edge_source = cells.opt_id()?;
                let edge_target = cells.opt_id()?;
                let edge_kind = cells.opt_code()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let at = match at_kind {
                    ScopeEndAtTag::Point => ScopeEndAt::Point(cells.need(at_point, "at_point")?),
                    ScopeEndAtTag::Edge => ScopeEndAt::Edge {
                        source_point: cells.need(edge_source, "edge_source")?,
                        target_point: cells.need(edge_target, "edge_target")?,
                        kind: cells.need(edge_kind, "edge_kind")?,
                    },
                };
                let fact = ScopeEndFact {
                    place: self.place(cells, place_kind, place_locator, place_location)?,
                    at,
                    source,
                    evidence,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .scope_ends
                    .push(fact);

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::PointerOrigins,
            |cells| {
                let procedure = cells.key_u32()?;
                let id = cells.key_u32()?;
                let expected = self.procedure(cells, procedure)?.pointer_origins.len();
                dense(cells, id as usize, expected)?;
                let point = cells.id()?;
                let kind: PointerOriginKindTag = cells.code()?;
                let place_kind = cells.opt_code()?;
                let place_locator = cells.opt()?;
                let place_location = cells.opt_id()?;
                let allocation = cells.opt_id()?;
                let byte_extent = cells.opt_u128()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let kind = match kind {
                    PointerOriginKindTag::StackPlace => PointerOriginKind::StackPlace {
                        place: self.place(cells, place_kind, place_locator, place_location)?,
                    },
                    PointerOriginKindTag::Allocation => PointerOriginKind::Allocation {
                        allocation: cells.need(allocation, "allocation")?,
                    },
                };
                self.parts[self.procedure_slots[&procedure]]
                    .pointer_origins
                    .push(PointerOrigin {
                        id: PointerOriginId::new(id),
                        point,
                        kind,
                        byte_extent,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::PointerAliases,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.pointer_aliases.len();
                dense(cells, ordinal, expected)?;
                let point = cells.id()?;
                let pointer = cells.id()?;
                let origin = cells.id()?;
                let offset_kind: PointerByteOffsetTag = cells.code()?;
                let exact = cells.opt_i128()?;
                let value = cells.opt_id()?;
                let minimum = cells.opt_i128()?;
                let maximum = cells.opt_i128()?;
                let strength = cells.code()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let byte_offset = match offset_kind {
                    PointerByteOffsetTag::Exact => {
                        PointerByteOffset::Exact(cells.need(exact, "offset_exact")?)
                    }
                    PointerByteOffsetTag::Value => {
                        PointerByteOffset::Value(cells.need(value, "offset_value")?)
                    }
                    PointerByteOffsetTag::Range => PointerByteOffset::Range {
                        minimum: cells.need(minimum, "offset_min")?,
                        maximum: cells.need(maximum, "offset_max")?,
                    },
                    PointerByteOffsetTag::Unknown => PointerByteOffset::Unknown,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .pointer_aliases
                    .push(PointerAlias {
                        point,
                        pointer,
                        origin,
                        byte_offset,
                        strength,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::PointerAccesses,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.pointer_accesses.len();
                dense(cells, ordinal, expected)?;
                let point = cells.id()?;
                let pointer = cells.id()?;
                let kind = cells.code()?;
                let width_kind: PointerAccessWidthTag = cells.code()?;
                let exact = cells.opt_u128()?;
                let value = cells.opt_id()?;
                let multiplier = cells.opt_u128()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let width = match width_kind {
                    PointerAccessWidthTag::Exact => {
                        PointerAccessWidth::Exact(cells.need(exact, "width_exact")?)
                    }
                    PointerAccessWidthTag::ValueTimes => PointerAccessWidth::ValueTimes {
                        value: cells.need(value, "width_value")?,
                        multiplier: cells.need(multiplier, "width_multiplier")?,
                    },
                    PointerAccessWidthTag::Unknown => PointerAccessWidth::Unknown,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .pointer_accesses
                    .push(PointerAccess {
                        point,
                        pointer,
                        kind,
                        width,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::PointerInvalidations,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self
                    .procedure(cells, procedure)?
                    .pointer_invalidations
                    .len();
                dense(cells, ordinal, expected)?;
                let point = cells.id()?;
                let target_kind: PointerInvalidationTargetTag = cells.code()?;
                let target_value = cells.opt_id()?;
                let target_origin = cells.opt_id()?;
                let cause = cells.code()?;
                let strength = cells.code()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let target = match target_kind {
                    PointerInvalidationTargetTag::Pointer => PointerInvalidationTarget::Pointer(
                        cells.need(target_value, "target_value")?,
                    ),
                    PointerInvalidationTargetTag::Origin => PointerInvalidationTarget::Origin(
                        cells.need(target_origin, "target_origin")?,
                    ),
                };
                self.parts[self.procedure_slots[&procedure]]
                    .pointer_invalidations
                    .push(PointerInvalidation {
                        point,
                        target,
                        cause,
                        strength,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::IncompleteFacts,
            |cells| {
                let procedure = cells.key_u32()?;
                let ordinal = cells.key()? as usize;
                let expected = self.procedure(cells, procedure)?.incomplete_facts.len();
                dense(cells, ordinal, expected)?;
                let point = cells.id()?;
                let subject: IncompleteSubjectTag = cells.code()?;
                let place_kind = cells.opt_code()?;
                let place_locator = cells.opt()?;
                let place_location = cells.opt_id()?;
                let value = cells.opt_id()?;
                let origin = cells.opt_id()?;
                let reason_domain: IncompleteReasonTag = cells.code()?;
                let reason = cells.int()?;
                let source = cells.id()?;
                let evidence = cells.id()?;
                let subject =
                    match subject {
                        IncompleteSubjectTag::Procedure => SemanticIncompleteSubject::Procedure,
                        IncompleteSubjectTag::Place => SemanticIncompleteSubject::Place(
                            self.place(cells, place_kind, place_locator, place_location)?,
                        ),
                        IncompleteSubjectTag::Value => {
                            SemanticIncompleteSubject::Value(cells.need(value, "value")?)
                        }
                        IncompleteSubjectTag::PointerOrigin => {
                            SemanticIncompleteSubject::PointerOrigin(cells.need(origin, "origin")?)
                        }
                    };
                let reason = match reason_domain {
                    IncompleteReasonTag::Lifecycle => SemanticIncompleteReason::Lifecycle(
                        RowCode::try_from_code(reason)
                            .ok_or_else(|| cells.fail_at("reason", "is not a lifecycle reason"))?,
                    ),
                    IncompleteReasonTag::Pointer => SemanticIncompleteReason::Pointer(
                        RowCode::try_from_code(reason)
                            .ok_or_else(|| cells.fail_at("reason", "is not a pointer reason"))?,
                    ),
                };
                self.parts[self.procedure_slots[&procedure]]
                    .incomplete_facts
                    .push(SemanticIncompleteFact {
                        point,
                        subject,
                        reason,
                        source,
                        evidence,
                    });

                Ok(())
            },
        )?;
        // The relational table keyed receiver type facts by call site; a
        // repeated call site in the JSONB would shadow a real fact.
        let mut receiver_call_sites = HashSet::<(u32, u32)>::default();
        each_scoped_row(
            self.image,
            self.layout,
            blob_id,
            selected_procedure,
            Table::ReceiverTypeFacts,
            |cells| {
                let procedure = cells.key_u32()?;
                let call_site = cells.key_u32()?;
                if !receiver_call_sites.insert((procedure, call_site)) {
                    return Err(cells.fail_row(&format!(
                        "repeats the receiver type fact of call site {call_site}"
                    )));
                }
                self.procedure(cells, procedure)?;
                let member = cells.int()?;
                let column = cells.next;
                let segments = cells
                    .opt_json_ids()?
                    .ok_or_else(|| cells.fail(column, "is NULL"))?;
                let fact = CallReceiverTypeFact {
                    call_site: CallSiteId::new(call_site),
                    receiver_type: segments
                        .into_iter()
                        .map(|segment| self.boxed_text(cells, segment))
                        .collect::<Result<_>>()?,
                    member: self.boxed_text(cells, member)?,
                };
                self.parts[self.procedure_slots[&procedure]]
                    .receiver_type_facts
                    .push(fact);

                Ok(())
            },
        )?;
        Ok(())
    }

    /// Move the grouped rows into their owners and check that every target
    /// group was claimed.
    fn finish(self) -> Result<Vec<ProcedureSemanticsParts>> {
        let Decoder {
            blob_id,
            layout,
            selected_procedure,
            procedure_count,
            image,
            procedure_slots,
            mut parts,
            groups,
            arguments,
            events,
            ..
        } = self;
        for (slot, groups) in groups.iter().enumerate() {
            if !groups.iter().all(Vec::is_empty) {
                return Err(corrupt(
                    blob_id,
                    format!("procedure {} has unclaimed target groups", parts[slot].id),
                ));
            }
        }
        // Sparse ids of a candidate-macro alternate name base-blob procedures.
        let procedures =
            (layout == Layout::Ordinary).then(|| procedure_count.unwrap_or(parts.len()));
        for ((parts, arguments), events) in parts.iter_mut().zip(arguments).zip(events) {
            for (call, arguments) in parts.call_sites.iter_mut().zip(arguments) {
                call.arguments = arguments.into();
            }
            for (point, events) in parts.points.iter_mut().zip(events) {
                point.events = events.into();
            }
        }
        // Only certified procedures carry a sparse extension. Resolve its IDs
        // after calls, arguments, allocations, locations and events are loaded.
        for procedure in &image.procedures {
            if procedure.certificates.is_empty() {
                continue;
            }
            let slot = *procedure_slots.get(&procedure.procedure).ok_or_else(|| {
                corrupt(blob_id, "certificate extension names a missing procedure")
            })?;
            let parts = &mut parts[slot];
            let procedure_id = parts.id;
            for row in &procedure.certificates {
                let invalid = |message: &str| {
                    corrupt(
                        blob_id,
                        format!("procedure {procedure_id} certificate: {message}"),
                    )
                };
                match row.as_slice() {
                    [tag @ (0 | 1), call_id, slot, rest @ ..] => {
                        let (form, allocation, builtin) = match (*tag, rest) {
                            (0, [allocation, builtin]) => (
                                ClosedCallTransferForm::StoreArgument { slot: *slot },
                                *allocation,
                                *builtin,
                            ),
                            (1, [len, allocation, builtin]) => (
                                ClosedCallTransferForm::RemoveSlot {
                                    slot: *slot,
                                    len: *len,
                                },
                                *allocation,
                                *builtin,
                            ),
                            _ => return Err(invalid("invalid call form")),
                        };
                        let builtin = match builtin {
                            0 => ClosedCallBuiltin::PythonListAppend,
                            1 => ClosedCallBuiltin::PythonListPop,
                            _ => return Err(invalid("unknown builtin")),
                        };
                        let call = parts
                            .call_sites
                            .get(*call_id as usize)
                            .filter(|call| call.id.get() == *call_id)
                            .ok_or_else(|| invalid("missing call"))?;
                        let certificate = ClosedCallTransfer::try_new(
                            form,
                            AllocationId::new(allocation),
                            builtin,
                            call,
                        )
                        .map_err(invalid)?;
                        parts
                            .insert_certified_call(CallSiteId::new(*call_id), certificate)
                            .map_err(invalid)?;
                    }
                    [2, location, index, allocation] => {
                        let location_row = parts
                            .memory_locations
                            .get(*location as usize)
                            .filter(|row| row.id.get() == *location)
                            .ok_or_else(|| invalid("missing indexed-write location"))?;
                        let allocation_row = parts
                            .allocations
                            .get(*allocation as usize)
                            .filter(|row| row.id.get() == *allocation)
                            .ok_or_else(|| invalid("missing indexed-write allocation"))?;
                        let certificate =
                            CertifiedIndexedWrite::try_new(location_row, allocation_row, *index)
                                .map_err(invalid)?;
                        parts
                            .insert_certified_indexed_write(certificate)
                            .map_err(invalid)?;
                    }
                    _ => return Err(invalid("invalid sparse record")),
                }
            }
        }
        for parts in &mut parts {
            // A selected read decodes one procedure's rows; the others are
            // header-only shells whose ids name rows that were not read.
            if selected_procedure.is_none_or(|selected| selected == parts.id.get()) {
                super::references::check_procedure(blob_id, parts, procedures)?;
                crate::analyzer::semantic::validate_certified_indexed_writes(parts).map_err(
                    |error| {
                        corrupt(
                            blob_id,
                            format!(
                                "{} procedure {} has invalid indexed-write certificate: {error}",
                                layout.spec(Table::Events).name,
                                parts.id
                            ),
                        )
                    },
                )?;
                crate::analyzer::semantic::validate_call_dispositions(parts).map_err(|error| {
                    corrupt(
                        blob_id,
                        format!(
                            "{} procedure {} has invalid certificate: {error}",
                            layout.spec(Table::CallSites).name,
                            parts.id
                        ),
                    )
                })?;
            }
            crate::analyzer::semantic::validate_guarded_pattern_projections(parts).map_err(
                |error| {
                    corrupt(
                        blob_id,
                        format!(
                            "semantic_ir_guarded_pattern_projections procedure {}: {error}",
                            parts.id
                        ),
                    )
                },
            )?;
        }
        Ok(parts)
    }
}

fn static_type_class(cells: &mut Cells<'_>) -> Result<crate::analyzer::semantic::StaticTypeClass> {
    use crate::analyzer::semantic::StaticTypeClass;
    Ok(match cells.int()? {
        0 => StaticTypeClass::Unknown,
        1 => StaticTypeClass::Interface,
        2 => StaticTypeClass::Pointer,
        3 => StaticTypeClass::Reference,
        4 => StaticTypeClass::Value,
        _ => return Err(cells.fail_at("static_type_class", "invalid static type class")),
    })
}

// Cleanup rows are untrusted persisted input. Unlike the legacy Cells reader,
// every failure here returns a typed corruption error before arena construction.
struct CleanupCells {
    values: std::vec::IntoIter<Option<i64>>,
}
impl CleanupCells {
    fn opt(&mut self) -> Result<Option<u32>> {
        self.values
            .next()
            .ok_or_else(|| super::StoreError::corrupt("short cleanup row"))?
            .map(|value| {
                u32::try_from(value)
                    .map_err(|_| super::StoreError::corrupt("cleanup integer outside u32"))
            })
            .transpose()
    }
    fn int(&mut self) -> Result<u32> {
        self.opt()?
            .ok_or_else(|| super::StoreError::corrupt("NULL cleanup integer"))
    }
    fn code<T: super::codes::RowCode>(&mut self) -> Result<T> {
        let value = self.int()?;
        T::try_from_code(i64::from(value))
            .ok_or_else(|| super::StoreError::corrupt(format!("unknown cleanup code {value}")))
    }
}

impl Decoder<'_> {
    fn cleanup_rows(&self, table: Table) -> Result<Vec<CleanupCells>> {
        let spec = self.layout.spec(table);
        self.image
            .rows(table, self.selected_procedure)
            .map(|row| {
                (0..spec.columns.len())
                    .map(|column| match row.cell(column) {
                        Some(Cell::Null) => Ok(None),
                        Some(cell) => cell.as_i64().map(Some).ok_or_else(|| {
                            super::StoreError::corrupt(format!(
                                "{} column {column} is not an integer",
                                spec.name
                            ))
                        }),
                        None => Err(super::StoreError::corrupt(format!(
                            "{} has no column {column}",
                            spec.name
                        ))),
                    })
                    .collect::<Result<Vec<_>>>()
                    .map(|values| CleanupCells {
                        values: values.into_iter(),
                    })
            })
            .collect()
    }

    fn validate_gap_rows(&self) -> Result<()> {
        for row in self.cleanup_rows(Table::Gaps)? {
            let values: Vec<_> = row.values.collect();
            let tag = values[3]
                .and_then(GapSubjectTag::try_from_code)
                .ok_or_else(|| super::StoreError::corrupt("unknown gap subject"))?;
            if values[16..]
                .iter()
                .flatten()
                .any(|value| u32::try_from(*value).is_err())
                || (tag != GapSubjectTag::CleanupOwners
                    && (values[16].is_some() || values[17].is_some()))
                || (values[17].is_some() && values[16].is_none())
                || (tag == GapSubjectTag::CleanupOwners
                    && (values[4].is_some() || values[5].is_some()))
            {
                return Err(super::StoreError::corrupt("invalid cleanup gap payload"));
            }
        }
        Ok(())
    }

    fn read_cleanup_chains(&mut self) -> Result<()> {
        use crate::analyzer::semantic::cfg::{CleanupRegionId, ScopeCleanupAction};
        use crate::analyzer::semantic::{
            CleanupActionEntry, CleanupActionIncomplete, CleanupAnchor, CleanupChainNode,
            CleanupChainNodeId, CleanupChains, CleanupOwnerEntry, CleanupOwnerInvalidation,
            CleanupProjectionId, CleanupSegment,
        };
        fn check(ok: bool, detail: &str) -> Result<()> {
            if ok {
                Ok(())
            } else {
                Err(super::StoreError::corrupt(format!(
                    "cleanup rows: {detail}"
                )))
            }
        }
        let mut nodes: Vec<Vec<CleanupChainNode>> = vec![Vec::new(); self.parts.len()];
        let mut anchors = vec![Vec::new(); self.parts.len()];
        let mut projections: Vec<Vec<Vec<(u32, u32)>>> = vec![Vec::new(); self.parts.len()];
        let slot = |procedure: u32| {
            self.procedure_slots
                .get(&procedure)
                .copied()
                .ok_or_else(|| {
                    super::StoreError::corrupt(format!(
                        "cleanup names missing procedure {procedure}"
                    ))
                })
        };
        for mut row in self.cleanup_rows(Table::CleanupNodes)? {
            let s = slot(row.int()?)?;
            let index = row.int()? as usize;
            check(index == nodes[s].len(), "non-dense node IDs")?;
            let parent = row.opt()?;
            check(
                parent.is_none_or(|p| (p as usize) < index),
                "parent does not precede child",
            )?;
            nodes[s].push(CleanupChainNode {
                parent: parent.map(CleanupChainNodeId::new),
                region: row.opt()?.map(CleanupRegionId::new),
                actions: Box::default(),
                owners: Box::default(),
            });
        }
        let mut action_rows: Vec<Vec<Vec<CleanupActionEntry>>> = nodes
            .iter()
            .map(|nodes| vec![Vec::new(); nodes.len()])
            .collect();
        let mut owner_rows: Vec<Vec<Vec<CleanupOwnerEntry>>> = nodes
            .iter()
            .map(|nodes| vec![Vec::new(); nodes.len()])
            .collect();
        for mut row in self.cleanup_rows(Table::CleanupActions)? {
            let procedure = row.int()?;
            let s = slot(procedure)?;
            let n = row.int()? as usize;
            let ordinal = row.int()? as usize;
            let actions = action_rows[s]
                .get_mut(n)
                .ok_or_else(|| super::StoreError::corrupt("action names missing node"))?;
            check(ordinal == actions.len(), "non-dense action ordinals")?;
            let kind = row.int()?;
            let place = self.cleanup_place(&mut row, s)?;
            let behavior = row.opt()?;
            let resolution = row.opt()?;
            let group = row.opt()?;
            let source = row.int()?;
            let evidence = row.int()?;
            self.cleanup_source_evidence(s, source, evidence)?;
            let domain = row.opt()?;
            let reason = row.opt()?;
            let ie = row.opt()?;
            check(
                domain.is_some() == reason.is_some()
                    && reason.is_some() == ie.is_some()
                    && domain.is_none_or(|d| d == 0),
                "incomplete payload shape",
            )?;
            let incomplete = match (reason, ie) {
                (Some(reason), Some(evidence)) => {
                    check(
                        (evidence as usize) < self.parts[s].evidence_rows.len(),
                        "missing incomplete evidence",
                    )?;
                    Some(CleanupActionIncomplete {
                        reason:
                            crate::analyzer::semantic::LifecycleIncompleteReason::try_from_code(
                                i64::from(reason),
                            )
                            .ok_or_else(|| {
                                super::StoreError::corrupt("unknown incomplete reason")
                            })?,
                        evidence: EvidenceId::new(evidence),
                    })
                }
                _ => None,
            };
            let action = match kind {
                0 => {
                    let behavior = match behavior {
                        Some(0) => {
                            check(
                                resolution.is_none() && group.is_none(),
                                "trivial destructor payload",
                            )?;
                            DropBehavior::Trivial
                        }
                        Some(1) => {
                            let tag = resolution
                                .and_then(|r| TargetResolutionTag::try_from_code(i64::from(r)))
                                .ok_or_else(|| {
                                    super::StoreError::corrupt("unknown destructor resolution")
                                })?;
                            let candidates = match group {
                                None => Vec::new(),
                                Some(g) => {
                                    let candidates =
                                        self.groups[s].get_mut(g as usize).ok_or_else(|| {
                                            super::StoreError::corrupt(
                                                "missing destructor target group",
                                            )
                                        })?;
                                    check(
                                        !candidates.is_empty(),
                                        "reused destructor target group",
                                    )?;
                                    std::mem::take(candidates)
                                }
                            };
                            let resolution = match tag {
                                TargetResolutionTag::Proven => {
                                    check(
                                        candidates.len() == 1,
                                        "proven destructor target cardinality",
                                    )?;
                                    CallableTargetResolution::Proven(
                                        candidates.into_iter().next().ok_or_else(|| {
                                            super::StoreError::corrupt(
                                                "proven destructor target cardinality",
                                            )
                                        })?,
                                    )
                                }
                                TargetResolutionTag::Ambiguous => {
                                    CallableTargetResolution::Ambiguous(candidates.into())
                                }
                                TargetResolutionTag::Unproven => {
                                    CallableTargetResolution::Unproven(candidates.into())
                                }
                                TargetResolutionTag::ExceededBudget => {
                                    CallableTargetResolution::ExceededBudget(candidates.into())
                                }
                                TargetResolutionTag::Unknown => {
                                    check(candidates.is_empty(), "unknown destructor has targets")?;
                                    CallableTargetResolution::Unknown
                                }
                                TargetResolutionTag::Unsupported => {
                                    check(
                                        candidates.is_empty(),
                                        "unsupported destructor has targets",
                                    )?;
                                    CallableTargetResolution::Unsupported
                                }
                            };
                            DropBehavior::Destructor(resolution)
                        }
                        _ => {
                            return Err(super::StoreError::corrupt(
                                "unknown cleanup drop behavior",
                            ));
                        }
                    };
                    ScopeCleanupAction::Drop {
                        place,
                        behavior,
                        source: SourceMappingId::new(source),
                        evidence: EvidenceId::new(evidence),
                    }
                }
                1 => {
                    check(
                        behavior.is_none() && resolution.is_none() && group.is_none(),
                        "scope end destructor payload",
                    )?;
                    ScopeCleanupAction::ScopeEnd {
                        place,
                        source: SourceMappingId::new(source),
                        evidence: EvidenceId::new(evidence),
                    }
                }
                _ => return Err(super::StoreError::corrupt("unknown cleanup action kind")),
            };
            actions.push(CleanupActionEntry { action, incomplete });
        }
        for mut row in self.cleanup_rows(Table::CleanupOwners)? {
            let s = slot(row.int()?)?;
            let n = row.int()? as usize;
            let ordinal = row.int()? as usize;
            let owners = owner_rows[s]
                .get_mut(n)
                .ok_or_else(|| super::StoreError::corrupt("owner names missing node"))?;
            check(ordinal == owners.len(), "non-dense owner ordinals")?;
            let value = row.int()?;
            check(
                (value as usize) < self.parts[s].values.len(),
                "missing owner value",
            )?;
            let place = self.cleanup_place(&mut row, s)?;
            let lifecycle = row.code()?;
            let kind = row.opt()?;
            let target_value = row.opt()?;
            let target_origin = row.opt()?;
            let cause = row.opt()?;
            let strength = row.opt()?;
            let invalidation = match kind {
                None => {
                    check(
                        target_value.is_none()
                            && target_origin.is_none()
                            && cause.is_none()
                            && strength.is_none(),
                        "partial invalidation",
                    )?;
                    None
                }
                Some(kind) => {
                    let target = match (kind, target_value, target_origin) {
                        (0, Some(value), None) if (value as usize) < self.parts[s].values.len() => {
                            PointerInvalidationTarget::Pointer(ValueId::new(value))
                        }
                        (1, None, Some(origin))
                            if (origin as usize) < self.parts[s].pointer_origins.len() =>
                        {
                            PointerInvalidationTarget::Origin(PointerOriginId::new(origin))
                        }
                        _ => {
                            return Err(super::StoreError::corrupt(
                                "invalid cleanup invalidation target",
                            ));
                        }
                    };
                    Some(CleanupOwnerInvalidation {
                        target,
                        cause: cause
                            .and_then(|c| {
                                crate::analyzer::semantic::PointerInvalidationCause::try_from_code(
                                    i64::from(c),
                                )
                            })
                            .ok_or_else(|| {
                                super::StoreError::corrupt("invalid invalidation cause")
                            })?,
                        strength: strength
                            .and_then(|c| {
                                crate::analyzer::semantic::PointerRelationStrength::try_from_code(
                                    i64::from(c),
                                )
                            })
                            .ok_or_else(|| {
                                super::StoreError::corrupt("invalid invalidation strength")
                            })?,
                    })
                }
            };
            let source = row.int()?;
            let evidence = row.int()?;
            self.cleanup_source_evidence(s, source, evidence)?;
            owners.push(CleanupOwnerEntry {
                value: ValueId::new(value),
                place,
                lifecycle,
                invalidation,
                source: SourceMappingId::new(source),
                evidence: EvidenceId::new(evidence),
            });
        }
        for ((nodes, actions), owners) in nodes.iter_mut().zip(action_rows).zip(owner_rows) {
            for ((node, actions), owners) in nodes.iter_mut().zip(actions).zip(owners) {
                node.actions = actions.into_boxed_slice();
                node.owners = owners.into_boxed_slice();
            }
        }
        for mut row in self.cleanup_rows(Table::CleanupProjections)? {
            let s = slot(row.int()?)?;
            check(
                row.int()? as usize == projections[s].len(),
                "non-dense projection IDs",
            )?;
            projections[s].push(Vec::new());
        }
        for mut row in self.cleanup_rows(Table::CleanupProjectionMembers)? {
            let s = slot(row.int()?)?;
            let p = row.int()? as usize;
            let members = projections[s]
                .get_mut(p)
                .ok_or_else(|| super::StoreError::corrupt("missing projection"))?;
            check(
                row.int()? as usize == members.len(),
                "non-dense projection members",
            )?;
            let n = row.int()?;
            let a = row.int()?;
            check(
                nodes[s]
                    .get(n as usize)
                    .is_some_and(|node| (a as usize) < node.actions.len()),
                "dangling projection action",
            )?;
            members.push((n, a));
        }
        for mut row in self.cleanup_rows(Table::CleanupAnchors)? {
            let s = slot(row.int()?)?;
            check(row.int()? as usize == anchors[s].len(), "non-dense anchors")?;
            let point = row.int()?;
            let head = row.opt()?;
            let stop = row.opt()?;
            let destination = row.int()?;
            check(
                (point as usize) < self.parts[s].points.len()
                    && (destination as usize) < self.parts[s].points.len(),
                "missing anchor point",
            )?;
            check(
                head.is_none_or(|n| (n as usize) < nodes[s].len())
                    && stop.is_none_or(|n| (n as usize) < nodes[s].len()),
                "missing anchor node",
            )?;
            let destination_kind = row.code()?;
            let edge_kind = row.code()?;
            let drop_offset = row.int()?;
            let scope_end_offset = row.int()?;
            let incomplete_offset = row.int()?;
            let pointer_invalidation_offset = row.int()?;
            check(
                drop_offset as usize <= self.parts[s].drops.len()
                    && scope_end_offset as usize <= self.parts[s].scope_ends.len()
                    && incomplete_offset as usize <= self.parts[s].incomplete_facts.len()
                    && pointer_invalidation_offset as usize
                        <= self.parts[s].pointer_invalidations.len(),
                "anchor offset outside direct rows",
            )?;
            let projection = row.opt()?;
            check(
                projection.is_none_or(|p| (p as usize) < projections[s].len()),
                "missing anchor projection",
            )?;
            anchors[s].push(CleanupAnchor {
                point: ProgramPointId::new(point),
                segment: CleanupSegment {
                    head: head.map(CleanupChainNodeId::new),
                    stop: stop.map(CleanupChainNodeId::new),
                },
                destination: ProgramPointId::new(destination),
                destination_kind,
                edge_kind,
                purpose: row.code()?,
                projection: projection.map(CleanupProjectionId::new),
                drop_offset,
                scope_end_offset,
                incomplete_offset,
                pointer_invalidation_offset,
            });
        }
        for (s, ((nodes, anchors), projections)) in
            nodes.into_iter().zip(anchors).zip(projections).enumerate()
        {
            let projections = projections
                .into_iter()
                .map(|members| {
                    members
                        .into_iter()
                        .map(|(n, a)| (CleanupChainNodeId::new(n), a))
                        .collect()
                })
                .collect();
            let arena = CleanupChains::hydrate(nodes, anchors, projections)
                .map_err(|error| super::StoreError::corrupt(format!("cleanup arena: {error:?}")))?;
            for gap in &self.parts[s].gaps {
                if let SemanticGapSubject::CleanupOwners(segment) = gap.subject {
                    arena.validate_segment(segment).map_err(|error| {
                        super::StoreError::corrupt(format!("cleanup gap: {error:?}"))
                    })?;
                }
            }
            self.parts[s].cleanup_chains = arena;
        }
        Ok(())
    }
    fn cleanup_source_evidence(&self, s: usize, source: u32, evidence: u32) -> Result<()> {
        if (source as usize) < self.parts[s].source_mappings.len()
            && (evidence as usize) < self.parts[s].evidence_rows.len()
        {
            Ok(())
        } else {
            Err(super::StoreError::corrupt(
                "missing cleanup source/evidence",
            ))
        }
    }
    fn cleanup_place(&self, row: &mut CleanupCells, s: usize) -> Result<SemanticPlace> {
        let kind = row.int()?;
        let locator = row.opt()?;
        let location = row.opt()?;
        match (kind, locator, location) {
            (0, Some(l), None) => self
                .locators
                .get(l as usize)
                .cloned()
                .map(SemanticPlace::LocalBinding)
                .ok_or_else(|| super::StoreError::corrupt("missing cleanup place locator")),
            (1, None, Some(l)) if (l as usize) < self.parts[s].memory_locations.len() => {
                Ok(SemanticPlace::MemoryLocation(MemoryLocationId::new(l)))
            }
            _ => Err(super::StoreError::corrupt("invalid cleanup place")),
        }
    }
}
