//! Lowered procedures to row vectors, one vector of cells per table.

use std::borrow::Cow;

use crate::analyzer::semantic::CallTargetDispatch;
use std::collections::BTreeMap;

use brokk_bifrost_core::cancellation::{CancellationToken, is_cancelled_at_checkpoint};
use rusqlite::types::{Value, ValueRef};

use super::Table;
use super::codes::{
    AllocationKindTag, ArgumentDomainTag, BackingStoreOffsetTag, CallableReferenceKindTag,
    CallableTargetTag, CaptureModeTag, CaptureSourceTag, CompletenessTag, ContinuationTag,
    DropBehaviorTag, EffectTag, ExpansionTag, GapSubjectTag, GuardPredicateTag, HeapSelectorTag,
    IncompleteReasonTag, IncompleteSubjectTag, MemoryLocationKindTag, MemoryValueCopyTag,
    MultiplicityTag, PartialPortTag, PlaceTag, PointerAccessWidthTag, PointerByteOffsetTag,
    PointerInvalidationTargetTag, PointerOriginKindTag, ProofTag, RowCode, ScopeEndAtTag,
    SynchronizationPayloadCopyTag, SynchronizationPayloadTag, TargetResolutionTag, TransferKindTag,
    TransferOperationTag, ValueFlowKindTag, ValueKindTag,
};
use crate::analyzer::semantic::partial_flow::fixpoint::ProcedurePartialFlows;
use crate::analyzer::semantic::partial_flow::ports::{
    CallSlotPhase, HeapSelector, PartialFlowPort,
};
use crate::analyzer::semantic::{
    AllocationKind, ArgumentDomain, BackingStoreOffset, CallArgumentExpansion,
    CallControlDisposition, CallControlKind, CallableReferenceKind, CallableTarget,
    CallableTargetResolution, CaptureMode, CaptureSource, ClosedCallBuiltin,
    ClosedCallTransferForm, ContentIdentity, ControlContinuation, DeclarationLocator,
    DeclarationSegmentKind, DropBehavior, EvidenceCompleteness, FootprintClass,
    FootprintDisposition, FormalMultiplicity, GuardArm, GuardPredicate, LengthDelimitedDigest,
    MemoryLocationKind, MemoryValueCopy, PatternProjectionStatus, PatternProjectionStep,
    PointerAccessWidth, PointerByteOffset, PointerInvalidationTarget, PointerOriginKind,
    ProcedureSemanticsParts, ProofStatus, ScopeEndAt, SemanticEffect, SemanticGapImpact,
    SemanticGapSubject, SemanticIncompleteReason, SemanticIncompleteSubject, SemanticLanguage,
    SemanticLocator, SemanticPlace, SemanticRole, SemanticValueKind, SourceAnchor, StableDigest,
    SwitchEdgeParts, SynchronizationPayload, SynchronizationPayloadCopy, TransferKind,
    TransferOperation, ValueFlowKind, WorkspaceMountId, WorkspaceRelativePath,
};
use crate::hash::HashMap;

/// The cells of every child table, row-major, in each table's column order.
#[derive(Debug, PartialEq)]
pub(super) struct EncodedRows {
    cells: [Vec<Value>; Table::COUNT],
    /// The payload estimate per table.
    payload_bytes: [usize; Table::COUNT],
    /// Sparse certificate rows, present only for certified procedures.
    pub(super) certificates: BTreeMap<u32, Vec<Vec<u32>>>,
    pub(super) go_builtins: BTreeMap<u32, String>,
    /// Counts of compacted rows, retained for the test census.
    #[cfg(any(test, feature = "test-support"))]
    released_rows: [usize; Table::COUNT],
}

impl Default for EncodedRows {
    fn default() -> Self {
        Self {
            cells: std::array::from_fn(|_| Vec::new()),
            payload_bytes: [0; Table::COUNT],
            certificates: BTreeMap::new(),
            go_builtins: BTreeMap::new(),
            #[cfg(any(test, feature = "test-support"))]
            released_rows: [0; Table::COUNT],
        }
    }
}

impl EncodedRows {
    fn push(&mut self, table: Table, row: Vec<Value>) {
        let spec = table.spec();
        assert_eq!(
            row.len(),
            spec.columns.len(),
            "{} row has {} cells for columns {:?}",
            spec.name,
            row.len(),
            spec.columns
        );
        self.payload_bytes[table as usize] += row
            .iter()
            .map(|cell| match cell {
                Value::Null => 0,
                Value::Integer(_) | Value::Real(_) => 4,
                Value::Text(text) => text.len(),
                Value::Blob(bytes) => bytes.len(),
            })
            .sum::<usize>();
        self.cells[table as usize].extend(row);
    }

    pub(super) fn cells(&self, table: Table) -> &[Value] {
        &self.cells[table as usize]
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn rows(&self, table: Table) -> usize {
        self.released_rows[table as usize]
            + self.cells[table as usize].len() / table.spec().columns.len()
    }

    /// Release the backing allocation after a place has been compacted.
    pub(super) fn release(&mut self, table: Table) {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.released_rows[table as usize] +=
                self.cells[table as usize].len() / table.spec().columns.len();
        }
        self.cells[table as usize] = Vec::new();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn table_payload_bytes(&self, table: Table) -> usize {
        self.payload_bytes[table as usize]
    }
}

enum RowSink<'a> {
    Rows(Box<EncodedRows>),
    Staging {
        rows: Box<EncodedRows>,
        cancellation: &'a CancellationToken,
        steps_until_poll: u16,
        cancelled: bool,
    },
    FlowInputs {
        file_anchor: SourceAnchor,
        complete: bool,
        digest: LengthDelimitedDigest,
        scratch: Vec<u8>,
        cancellation: &'a CancellationToken,
        steps_until_poll: u16,
        cancelled: bool,
    },
}

impl RowSink<'_> {
    fn push(&mut self, table: Table, row: Vec<Value>) {
        if self.should_stop() {
            return;
        }
        match self {
            Self::Rows(rows) | Self::Staging { rows, .. } => rows.push(table, row),
            Self::FlowInputs {
                digest, scratch, ..
            } => {
                scratch.clear();
                scratch.extend_from_slice(&(table as u32).to_le_bytes());
                for cell in &row {
                    super::append_fingerprint_cell(scratch, ValueRef::from(cell));
                }
                digest.push(scratch);
            }
        }
    }

    fn certificate(&mut self, procedure: u32, words: Vec<u32>) {
        if self.should_stop() {
            return;
        }
        match self {
            Self::Rows(rows) | Self::Staging { rows, .. } => {
                rows.certificates.entry(procedure).or_default().push(words)
            }
            Self::FlowInputs {
                digest, scratch, ..
            } => {
                scratch.clear();
                scratch.extend_from_slice(b"sparse-certificate-v1");
                for word in words {
                    scratch.extend_from_slice(&word.to_le_bytes());
                }
                digest.push(scratch);
            }
        }
    }

    // Poll both row emission and traversal. A row family can visit many
    // candidates without emitting a row, for example call-control coverage.
    fn should_stop(&mut self) -> bool {
        let (cancellation, steps_until_poll, cancelled) = match self {
            Self::Rows(_) => return false,
            Self::Staging {
                cancellation,
                steps_until_poll,
                cancelled,
                ..
            }
            | Self::FlowInputs {
                cancellation,
                steps_until_poll,
                cancelled,
                ..
            } => (cancellation, steps_until_poll, cancelled),
        };
        if !*cancelled {
            if *steps_until_poll == 0 {
                *cancelled = cancellation.is_cancelled();
                *steps_until_poll = 256;
            }
            *steps_until_poll -= 1;
        }
        *cancelled
    }

    fn into_rows(self) -> EncodedRows {
        let Self::Rows(rows) = self else {
            unreachable!("this encoder retained rows")
        };
        *rows
    }
}

/// The same typed base IR the decoder materializes, with its common file-root
/// declaration extent replaced by a reference to the selected file. A value
/// shape that does not admit that normalization cannot seed a flow hit.
pub(in crate::analyzer::store) fn flow_input_digest(
    procedure: &ProcedureSemanticsParts,
    content: ContentIdentity,
    file_anchor: SourceAnchor,
    cancellation: &CancellationToken,
) -> Option<StableDigest> {
    if !procedure.source_range_holes.is_empty() {
        return None;
    }
    let locator = &procedure.locator;
    let mut encoder = Encoder {
        rows: RowSink::FlowInputs {
            file_anchor,
            complete: true,
            digest: LengthDelimitedDigest::new(b"bifrost-rust-parse-flow-input-rows-v1"),
            scratch: Vec::new(),
            cancellation,
            steps_until_poll: 0,
            cancelled: false,
        },
        texts: HashMap::default(),
        declarations: HashMap::default(),
        locators: HashMap::default(),
        scope: Some((
            locator.mount(),
            Cow::Borrowed(locator.path()),
            locator.language(),
        )),
        content,
        next_group: 0,
        refuse_contradictions: false,
    };
    encoder.procedure(procedure);
    let RowSink::FlowInputs {
        complete,
        digest,
        cancelled,
        ..
    } = encoder.rows
    else {
        unreachable!("this encoder fingerprinted rows")
    };
    (complete && !cancelled && !cancellation.is_cancelled()).then(|| digest.finish())
}

pub(super) struct Encoded {
    pub(super) rows: EncodedRows,
    /// JSON array of the artifact's Go builtin names, sorted, without
    /// duplicates.
    pub(super) go_predeclared_builtins: String,
}

/// Encode validated procedures. `content` is the blob's content identity;
/// every structural node identity in the parts must carry it.
pub(super) fn encode<'a>(
    parts: &'a [ProcedureSemanticsParts],
    partial_flows: Option<&'a [ProcedurePartialFlows]>,
    content: ContentIdentity,
) -> Encoded {
    let mut encoder = Encoder {
        rows: RowSink::Rows(Box::default()),
        texts: HashMap::default(),
        declarations: HashMap::default(),
        locators: HashMap::default(),
        scope: parts.first().map(|procedure| {
            let locator = &procedure.locator;
            (
                locator.mount(),
                Cow::Borrowed(locator.path()),
                locator.language(),
            )
        }),
        content,
        next_group: 0,
        refuse_contradictions: false,
    };
    encode_procedures(&mut encoder, parts);
    if let Some(flows) = partial_flows {
        assert_eq!(
            flows.len(),
            parts.len(),
            "partial flows are given for every procedure"
        );
        for (index, procedure_flows) in flows.iter().enumerate() {
            encoder.partial_flows(
                u32::try_from(index).expect("a procedure index fits u32"),
                procedure_flows,
                &parts[index].gaps,
            );
        }
    }
    let builtins = parts
        .iter()
        .flat_map(|procedure| procedure.go_predeclared_builtin_assumptions.iter());
    Encoded {
        rows: encoder.rows.into_rows(),
        go_predeclared_builtins: super::builtin_names(builtins),
    }
}

fn encode_procedures<'a>(encoder: &mut Encoder<'a>, parts: &'a [ProcedureSemanticsParts]) {
    for (index, procedure) in parts.iter().enumerate() {
        if encoder.rows.should_stop() {
            return;
        }
        assert_eq!(
            procedure.id.index(),
            index,
            "semantic IR procedure {index} carries id {}",
            procedure.id
        );
        assert!(
            procedure.source_range_holes.is_empty(),
            "query-time source ownership holes cannot be persisted as IR rows: {:?}",
            procedure.source_range_holes,
        );
        encoder.procedure(procedure);
    }
}

/// Row encoder retained between base IR emission and partial-flow emission.
pub(super) struct StagedRows {
    encoder: Encoder<'static>,
    base: super::stored::CompactedBase,
}

pub(super) fn stage_rows(
    parts: &[ProcedureSemanticsParts],
    content: ContentIdentity,
    cancellation: &CancellationToken,
) -> Option<StagedRows> {
    let mut encoder = Encoder {
        rows: RowSink::Staging {
            rows: Box::default(),
            cancellation,
            steps_until_poll: 0,
            cancelled: false,
        },
        texts: HashMap::default(),
        declarations: HashMap::default(),
        locators: HashMap::default(),
        scope: parts.first().map(|p| {
            (
                p.locator.mount(),
                Cow::Borrowed(p.locator.path()),
                p.locator.language(),
            )
        }),
        content,
        next_group: 0,
        refuse_contradictions: true,
    };
    for procedure in parts {
        if !super::validate_footprint_coverage(procedure, || encoder.rows.should_stop()) {
            return None;
        }
    }
    encode_procedures(&mut encoder, parts);
    if cancellation.is_cancelled() {
        return None;
    }
    let Encoder {
        rows,
        texts,
        declarations,
        locators,
        scope,
        content,
        next_group,
        refuse_contradictions,
    } = encoder;
    let RowSink::Staging { mut rows, .. } = rows else {
        unreachable!("staged encoder retains rows")
    };
    if cancellation.is_cancelled() {
        return None;
    }
    let base = super::stored::compact_base(&mut rows, cancellation)?;
    if cancellation.is_cancelled() {
        return None;
    }
    let mut owned_texts = HashMap::default();
    for (index, (key, id)) in texts.into_iter().enumerate() {
        if is_cancelled_at_checkpoint(Some(cancellation), index) {
            return None;
        }
        owned_texts.insert(Cow::Owned(key.into_owned()), id);
    }
    let mut owned_declarations = HashMap::default();
    for (index, ((key, flag), id)) in declarations.into_iter().enumerate() {
        if is_cancelled_at_checkpoint(Some(cancellation), index) {
            return None;
        }
        owned_declarations.insert((Cow::Owned(key.into_owned()), flag), id);
    }
    if cancellation.is_cancelled() {
        return None;
    }
    Some(StagedRows {
        encoder: Encoder {
            rows: RowSink::Rows(rows),
            texts: owned_texts,
            declarations: owned_declarations,
            locators,
            scope: scope
                .map(|(mount, path, language)| (mount, Cow::Owned(path.into_owned()), language)),
            content,
            next_group,
            refuse_contradictions,
        },
        base,
    })
}

impl StagedRows {
    pub(super) fn finish<'a>(
        self,
        artifact: &crate::analyzer::semantic::SemanticArtifact,
        flows: &'a [ProcedurePartialFlows],
    ) -> (EncodedRows, super::stored::CompactedBase) {
        assert_eq!(
            flows.len(),
            artifact.slot_count(),
            "partial flows are given for every procedure"
        );
        // The owned interning keys can be shortened to the flow borrow lifetime.
        let mut encoder: Encoder<'a> = self.encoder;
        for (index, procedure_flows) in flows.iter().enumerate() {
            encoder.partial_flows(
                u32::try_from(index).expect("a procedure index fits u32"),
                procedure_flows,
                artifact.procedures()[index].gaps(),
            );
        }
        (encoder.rows.into_rows(), self.base)
    }
}

/// Encode only candidate-bearing procedures using the shared typed codec.
pub(super) fn encode_candidates(
    parts: &[ProcedureSemanticsParts],
    content: ContentIdentity,
) -> (
    EncodedRows,
    Vec<(u32, crate::analyzer::semantic::CandidateRecord)>,
) {
    encode_candidates_inner(parts, content, None).expect("uncancelled candidate encoder")
}

pub(super) fn stage_candidates(
    parts: &[ProcedureSemanticsParts],
    content: ContentIdentity,
    cancellation: &CancellationToken,
) -> Option<(
    EncodedRows,
    Vec<(u32, crate::analyzer::semantic::CandidateRecord)>,
)> {
    encode_candidates_inner(parts, content, Some(cancellation))
}

fn encode_candidates_inner<'a>(
    parts: &'a [ProcedureSemanticsParts],
    content: ContentIdentity,
    cancellation: Option<&'a CancellationToken>,
) -> Option<(
    EncodedRows,
    Vec<(u32, crate::analyzer::semantic::CandidateRecord)>,
)> {
    let mut encoder = Encoder {
        rows: match cancellation {
            Some(cancellation) => RowSink::Staging {
                rows: Box::default(),
                cancellation,
                steps_until_poll: 0,
                cancelled: false,
            },
            None => RowSink::Rows(Box::default()),
        },
        texts: HashMap::default(),
        declarations: HashMap::default(),
        locators: HashMap::default(),
        scope: parts.first().map(|p| {
            (
                p.locator.mount(),
                Cow::Borrowed(p.locator.path()),
                p.locator.language(),
            )
        }),
        content,
        next_group: 0,
        refuse_contradictions: false,
    };
    let mut candidates = Vec::new();
    for procedure in parts {
        if encoder.rows.should_stop() {
            return None;
        }
        if let Some((alternate, records)) = procedure.candidate_macro_alternate_parts() {
            encoder.procedure(alternate);
            for record in records {
                if encoder.rows.should_stop() {
                    return None;
                }
                candidates.push((alternate.id.get(), *record));
            }
        }
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    let rows = match encoder.rows {
        RowSink::Rows(rows) | RowSink::Staging { rows, .. } => *rows,
        RowSink::FlowInputs { .. } => unreachable!("candidate encoder retains rows"),
    };
    Some((rows, candidates))
}

struct Encoder<'a> {
    rows: RowSink<'a>,
    texts: HashMap<Cow<'a, str>, i64>,
    declarations: HashMap<(Cow<'a, DeclarationLocator>, bool), i64>,
    locators: HashMap<(Option<i64>, i64, SemanticRole, SourceAnchor), i64>,
    /// The artifact's mount, path and language. Every stored locator shares
    /// the mount and language; a locator stores its path only when it is not
    /// this one.
    scope: Option<(
        WorkspaceMountId,
        Cow<'a, WorkspaceRelativePath>,
        SemanticLanguage,
    )>,
    content: ContentIdentity,
    /// The next callable target group of the current procedure.
    next_group: i64,
    /// Refuse contradictory ownership only in published base rows.
    refuse_contradictions: bool,
}

fn integer(value: impl Into<u32>) -> Value {
    Value::Integer(i64::from(value.into()))
}

fn optional<T: Into<u32>>(value: Option<T>) -> Value {
    value.map_or(Value::Null, integer)
}

fn code<T: RowCode>(value: T) -> Value {
    Value::Integer(value.code())
}

fn flag(value: bool) -> Value {
    Value::Integer(i64::from(value))
}

fn some(value: i64) -> Value {
    Value::Integer(value)
}

fn decimal(value: impl ToString) -> Value {
    Value::Text(value.to_string())
}

fn json_ids(ids: impl Iterator<Item = i64>) -> Value {
    Value::Text(serde_json::to_string(&ids.collect::<Vec<_>>()).expect("integer array serializes"))
}

fn residual_conversion_sites(sites: &[crate::analyzer::semantic::ResidualConversionSite]) -> Value {
    use crate::analyzer::semantic::ResidualConversionKind;
    let rows: Vec<_> = sites
        .iter()
        .map(|site| {
            [
                site.start,
                site.end,
                match site.kind {
                    ResidualConversionKind::Write => 1,
                    ResidualConversionKind::Call => 2,
                },
            ]
        })
        .collect();
    Value::Text(serde_json::to_string(&rows).expect("conversion sites serialize"))
}

fn anchor(anchor: SourceAnchor) -> [Value; 7] {
    let span = anchor.span();
    [
        integer(span.start().byte_offset()),
        integer(span.start().line()),
        integer(span.start().byte_column()),
        integer(span.end().byte_offset()),
        integer(span.end().line()),
        integer(span.end().byte_column()),
        integer(anchor.occurrence()),
    ]
}

fn continuation(value: ControlContinuation) -> [Value; 2] {
    [code(ContinuationTag::of(&value)), optional(value.target())]
}

fn arm(arm: Option<GuardArm>) -> [Value; 2] {
    match arm {
        Some(arm) => [integer(arm.target_point), code(arm.kind)],
        None => [Value::Null, Value::Null],
    }
}

/// Event columns after `effect`, in table order.
#[derive(Default)]
struct EventCells {
    sub_kind: Option<i64>,
    value_a: Option<u32>,
    value_b: Option<u32>,
    value_c: Option<u32>,
    location: Option<u32>,
    allocation: Option<u32>,
    call_site: Option<u32>,
    capture: Option<u32>,
    gap: Option<u32>,
    locator: Option<i64>,
    suspend_point: Option<u32>,
}

impl<'a> Encoder<'a> {
    fn text(&mut self, text: &'a str) -> i64 {
        if let Some(id) = self.texts.get(text) {
            return *id;
        }
        let id = i64::try_from(self.texts.len()).expect("text count fits i64");
        self.texts.insert(Cow::Borrowed(text), id);
        self.rows
            .push(Table::Texts, vec![some(id), Value::Text(text.to_owned())]);
        id
    }

    fn optional_text(&mut self, text: Option<&'a str>) -> Value {
        text.map_or(Value::Null, |text| some(self.text(text)))
    }

    fn declaration(&mut self, declaration: &'a DeclarationLocator, same_path: bool) -> i64 {
        let file_anchor = match &self.rows {
            RowSink::FlowInputs { file_anchor, .. } if same_path => Some(*file_anchor),
            _ => None,
        };
        let key = (Cow::Borrowed(declaration), file_anchor.is_some());
        if let Some(id) = self.declarations.get(&key) {
            return *id;
        }
        let id = i64::try_from(self.declarations.len()).expect("declaration count fits i64");
        self.declarations.insert(key, id);
        for (ordinal, segment) in declaration.segments().iter().enumerate() {
            if self.rows.should_stop() {
                return id;
            }
            let name = self.optional_text(segment.name());
            let mut row = vec![
                some(id),
                some(i64::try_from(ordinal).expect("segment ordinal fits i64")),
                code(segment.kind()),
                name,
            ];
            if let Some(expected) = file_anchor
                && ordinal == 0
                && segment.kind() == DeclarationSegmentKind::File
            {
                if segment.anchor() == expected {
                    // Coordinates are nonnegative, so the marker cannot
                    // collide with an authored declaration anchor.
                    row.extend(std::iter::repeat_n(some(-1), 7));
                } else {
                    let RowSink::FlowInputs { complete, .. } = &mut self.rows else {
                        unreachable!("only a flow fingerprint normalizes an anchor")
                    };
                    *complete = false;
                    row.extend(anchor(segment.anchor()));
                }
            } else {
                row.extend(anchor(segment.anchor()));
            }
            row.push(integer(segment.sibling_ordinal()));
            self.rows.push(Table::DeclarationSegments, row);
        }
        id
    }

    fn locator(&mut self, locator: &'a SemanticLocator) -> i64 {
        let (mount, path, language) = self
            .scope
            .as_ref()
            .expect("a locator belongs to a procedure, so the scope is known");
        assert!(
            locator.mount() == *mount && locator.language() == *language,
            "semantic IR rows store locators without mount or language, but {locator:?} \
             is outside the artifact's mount {mount} ({language:?})"
        );
        let different_path = locator.path() != path.as_ref();
        let locator_path = different_path.then(|| self.text(locator.path().as_str()));
        let declaration = self.declaration(locator.declaration(), locator_path.is_none());
        let key = (locator_path, declaration, locator.role(), locator.anchor());
        if let Some(id) = self.locators.get(&key) {
            return *id;
        }
        let id = i64::try_from(self.locators.len()).expect("locator count fits i64");
        self.locators.insert(key, id);
        let mut row = vec![
            some(id),
            locator_path.map_or(Value::Null, some),
            some(declaration),
            code(locator.role()),
        ];
        row.extend(anchor(locator.anchor()));
        self.rows.push(Table::Locators, row);
        id
    }

    /// Store a non-empty candidate list as the procedure's next target
    /// group, or `None` for an empty one.
    fn target_group(&mut self, procedure: u32, candidates: &'a [CallableTarget]) -> Value {
        if candidates.is_empty() {
            return Value::Null;
        }
        let group = self.next_group;
        self.next_group += 1;
        for (ordinal, target) in candidates.iter().enumerate() {
            if self.rows.should_stop() {
                return Value::Null;
            }
            let (local_procedure, locator, artifact_identity) = match target {
                CallableTarget::Local(local) => (integer(*local), Value::Null, Value::Null),
                CallableTarget::Unmaterialized(locator) | CallableTarget::External(locator) => {
                    (Value::Null, some(self.locator(locator)), Value::Null)
                }
                CallableTarget::Artifact(artifact) => (
                    Value::Null,
                    Value::Null,
                    Value::Text(
                        serde_json::to_string(artifact.identity())
                            .expect("anonymous callable identity serializes"),
                    ),
                ),
            };
            self.rows.push(
                Table::CallableTargets,
                vec![
                    integer(procedure),
                    some(group),
                    some(i64::try_from(ordinal).expect("target ordinal fits i64")),
                    code(CallableTargetTag::of(target)),
                    local_procedure,
                    locator,
                    artifact_identity,
                ],
            );
        }
        some(group)
    }

    fn resolution(
        &mut self,
        procedure: u32,
        resolution: &'a CallableTargetResolution,
    ) -> [Value; 2] {
        [
            code(TargetResolutionTag::of(resolution)),
            self.target_group(procedure, resolution.candidates()),
        ]
    }

    fn place(&mut self, place: &'a SemanticPlace) -> [Value; 3] {
        let tag = code(PlaceTag::of(place));
        match place {
            SemanticPlace::LocalBinding(locator) => [tag, some(self.locator(locator)), Value::Null],
            SemanticPlace::MemoryLocation(location) => [tag, Value::Null, integer(*location)],
        }
    }

    fn procedure(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        if !procedure.go_predeclared_builtin_assumptions.is_empty() {
            let names = super::builtin_names(&procedure.go_predeclared_builtin_assumptions);
            match &mut self.rows {
                RowSink::Rows(rows) | RowSink::Staging { rows, .. } => {
                    rows.go_builtins.insert(id, names);
                }
                RowSink::FlowInputs { digest, .. } => digest.push(names.as_bytes()),
            }
        }
        self.next_group = 0;
        let locator = self.locator(&procedure.locator);
        let properties = procedure.properties;
        self.rows.push(
            Table::Procedures,
            vec![
                integer(id),
                some(locator),
                optional(procedure.lexical_parent),
                code(procedure.kind),
                flag(properties.is_async),
                flag(properties.is_generator),
                flag(properties.is_static),
                flag(properties.is_synthetic),
                code(properties.invocation),
                code(properties.dispatch_extensibility),
                code(properties.call_boundary),
                code(properties.receiver_binding),
                code(properties.construction_return),
                integer(procedure.source),
                integer(procedure.evidence),
                flag(procedure.declared_result_classes.is_some()),
            ],
        );
        if let Some(classes) = &procedure.declared_result_classes {
            for (ordinal, class) in classes.iter().enumerate() {
                if self.rows.should_stop() {
                    return;
                }
                self.rows.push(
                    Table::ResultTypeClasses,
                    vec![integer(id), some(ordinal as i64), some(*class as i64)],
                );
            }
        }
        // Target groups are numbered over call sites, then events, then
        // drops. Keep the phase order identical for rows and fingerprints.
        macro_rules! emit_families {
            ($($family:ident),* $(,)?) => {
                $(
                    if self.rows.should_stop() {
                        return;
                    }
                    self.$family(procedure);
                )*
            };
        }
        // The ordinary procedure has no extension and visits no per-call
        // certificate slots. Calls precede indexed writes, each sorted by ID.
        for certified in procedure.certified_calls() {
            if self.rows.should_stop() {
                return;
            }
            let certificate = certified.transfer();
            let builtin = match certificate.builtin() {
                ClosedCallBuiltin::PythonListAppend => 0,
                ClosedCallBuiltin::PythonListPop => 1,
            };
            let words = match certificate.form() {
                ClosedCallTransferForm::StoreArgument { slot } => vec![
                    0,
                    certified.call().get(),
                    slot,
                    certificate.allocation().get(),
                    builtin,
                ],
                ClosedCallTransferForm::RemoveSlot { slot, len } => vec![
                    1,
                    certified.call().get(),
                    slot,
                    len,
                    certificate.allocation().get(),
                    builtin,
                ],
            };
            self.rows.certificate(id, words);
        }
        for certificate in procedure.certified_indexed_writes() {
            if self.rows.should_stop() {
                return;
            }
            self.rows.certificate(
                id,
                vec![
                    2,
                    certificate.location().get(),
                    certificate.index(),
                    certificate.allocation().get(),
                ],
            );
        }
        emit_families!(
            values,
            allocations,
            memory_locations,
            captures,
            call_sites,
            source_mappings,
            sites,
            evidence,
            gaps,
            blocks_and_points,
            control_edges,
            guard_facts,
            switch_facts,
            cleanup_chains,
            lifecycle,
            pointers,
            receiver_type_facts,
            guarded_pattern_projections,
            footprint_coverage,
            call_control_coverage,
        );
    }

    fn footprint_coverage(&mut self, procedure: &ProcedureSemanticsParts) {
        let coverage = &procedure.footprint_coverage;
        let boundary =
            if self.refuse_contradictions && super::has_contradictory_footprint_rows(procedure) {
                Err(crate::analyzer::semantic::FootprintRefusal::ContradictoryOwnership)
            } else {
                coverage.boundary
            };
        let (boundary_disposition, boundary_reason) = match boundary {
            Ok(()) => (1, Value::Null),
            Err(reason) => (3, some(reason.code())),
        };
        self.rows.push(
            Table::FootprintCoverage,
            vec![
                integer(procedure.id),
                some(i64::from(coverage.contract_version)),
                some(boundary_disposition),
                boundary_reason,
                residual_conversion_sites(if matches!(boundary, Err(crate::analyzer::semantic::FootprintRefusal::DeferredCallResultConversion)) {
                    &coverage.residual_conversions
                } else {
                    &[]
                }),
            ],
        );
        for class in FootprintClass::ALL {
            if self.rows.should_stop() {
                return;
            }
            let disposition = coverage.classes[(class.code() - 1) as usize];
            let reason = match disposition {
                FootprintDisposition::Represented => Value::Null,
                FootprintDisposition::Excluded(reason) => some(reason.code()),
                FootprintDisposition::Refused(reason) => some(reason.code()),
            };
            self.rows.push(
                Table::FootprintCoverageClasses,
                vec![
                    integer(procedure.id),
                    some(class.code()),
                    some(disposition.code()),
                    reason,
                ],
            );
        }
        for obligation in &coverage.call_target_obligations {
            if self.rows.should_stop() {
                return;
            }
            let impacts = SemanticGapImpact::ALL
                .into_iter()
                .filter(|impact| obligation.impacts.contains(*impact))
                .fold(0_i64, |bits, impact| bits | (1_i64 << (impact as u8)));
            self.rows.push(
                Table::FootprintCallTargetObligations,
                vec![
                    integer(procedure.id),
                    integer(obligation.call),
                    integer(obligation.gap),
                    some(impacts),
                ],
            );
        }
    }

    fn call_control_coverage(&mut self, procedure: &ProcedureSemanticsParts) {
        let coverage = &procedure.call_control_coverage;
        let (boundary, boundary_reason) = match coverage.source_boundary {
            Ok(()) => (1, Value::Null),
            Err(reason) => (3, some(reason.code())),
        };
        let (admission, admission_reason) = match coverage.admission {
            Ok(()) => (1, Value::Null),
            Err(reason) => (3, some(reason.code())),
        };
        self.rows.push(
            Table::CallControlCoverage,
            vec![
                integer(procedure.id),
                some(1_i64),
                some(boundary),
                boundary_reason,
                some(admission),
                admission_reason,
                some(coverage.call_target_obligations.len() as i64),
                residual_conversion_sites(&coverage.residual_conversions),
            ],
        );
        let kinds = [
            CallControlKind::Syntax,
            CallControlKind::ExplicitCall,
            CallControlKind::Control,
            CallControlKind::InitializationConversion,
            CallControlKind::Deferred,
            CallControlKind::Callback,
            CallControlKind::NestedCallable,
            CallControlKind::ImplicitAccess,
        ];
        for (index, kind) in kinds.into_iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            let mut disposition = 2;
            let mut reason = Some(3_i64); // No source branch of this class.
            for branch in &coverage.branches {
                if self.rows.should_stop() {
                    return;
                }
                if branch.kind != kind {
                    continue;
                }
                match branch.disposition {
                    CallControlDisposition::Refused(why) => {
                        disposition = 3;
                        reason = Some(why.code());
                        break;
                    }
                    CallControlDisposition::Represented => {
                        disposition = 1;
                        reason = None;
                    }
                    CallControlDisposition::AffirmativelyExcluded(why) if disposition != 1 => {
                        reason = Some(why.code());
                    }
                    CallControlDisposition::AffirmativelyExcluded(_) => {}
                }
            }
            self.rows.push(
                Table::CallControlClasses,
                vec![
                    integer(procedure.id),
                    some((index + 1) as i64),
                    some(disposition),
                    reason.map_or(Value::Null, some),
                ],
            );
        }
        for obligation in &coverage.call_target_obligations {
            if self.rows.should_stop() {
                return;
            }
            let impacts = SemanticGapImpact::ALL
                .into_iter()
                .filter(|impact| obligation.impacts.contains(*impact))
                .fold(0_i64, |bits, impact| bits | (1_i64 << (impact as u8)));
            self.rows.push(
                Table::CallControlObligations,
                vec![
                    integer(procedure.id),
                    integer(obligation.call),
                    integer(obligation.gap),
                    some(impacts),
                ],
            );
        }
    }

    fn values(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, value) in procedure.values.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(value.id.index(), index, "procedure {id} value {index}");
            let mut ordinal = Value::Null;
            let mut multiplicity = Value::Null;
            let mut rest_domain = Value::Null;
            let mut rest_domain_text = Value::Null;
            let mut name = Value::Null;
            let mut passing_mode = Value::Null;
            let mut value_flag = Value::Null;
            let mut magnitude = Value::Null;
            let mut float_bits = Value::Null;
            let mut text = Value::Null;
            match &value.kind {
                SemanticValueKind::Parameter {
                    ordinal: parameter_ordinal,
                    multiplicity: parameter_multiplicity,
                    name: parameter_name,
                    passing_mode: parameter_passing_mode,
                } => {
                    ordinal = integer(*parameter_ordinal);
                    multiplicity = code(MultiplicityTag::of(parameter_multiplicity));
                    if let FormalMultiplicity::Rest(domain) = parameter_multiplicity {
                        [rest_domain, rest_domain_text] = self.domain(domain);
                    }
                    name = self.optional_text(parameter_name.as_deref());
                    passing_mode = code(*parameter_passing_mode);
                }
                SemanticValueKind::DefaultArgument {
                    ordinal: default_ordinal,
                } => ordinal = integer(*default_ordinal),
                SemanticValueKind::Receiver { dispatch, mode } => {
                    value_flag = flag(*dispatch);
                    // Receiver rows reuse the otherwise empty ordinal cell.
                    ordinal = integer(match mode {
                        crate::analyzer::semantic::ReceiverMode::Unknown => 0_u32,
                        crate::analyzer::semantic::ReceiverMode::SharedBorrow => 1,
                        crate::analyzer::semantic::ReceiverMode::MutableBorrow => 2,
                        crate::analyzer::semantic::ReceiverMode::Owned => 3,
                    });
                }
                SemanticValueKind::Boolean(constant) => value_flag = flag(*constant),
                SemanticValueKind::UnsignedInteger(constant) => magnitude = decimal(constant),
                SemanticValueKind::SignedInteger(constant) => magnitude = decimal(constant),
                SemanticValueKind::FloatingPoint { bits } => {
                    float_bits = some(i64::from_ne_bytes(bits.to_ne_bytes()));
                }
                SemanticValueKind::ConstantString(constant)
                | SemanticValueKind::LanguageDefined(constant) => {
                    text = some(self.text(constant));
                }
                SemanticValueKind::Local
                | SemanticValueKind::Return
                | SemanticValueKind::Temporary
                | SemanticValueKind::Address
                | SemanticValueKind::Null
                | SemanticValueKind::Constant
                | SemanticValueKind::Exception
                | SemanticValueKind::Callable
                | SemanticValueKind::AwaitResult => {}
            }
            self.rows.push(
                Table::Values,
                vec![
                    integer(id),
                    integer(value.id),
                    code(ValueKindTag::of(&value.kind)),
                    ordinal,
                    multiplicity,
                    rest_domain,
                    rest_domain_text,
                    name,
                    passing_mode,
                    value_flag,
                    magnitude,
                    float_bits,
                    text,
                    integer(value.source),
                    integer(value.evidence),
                    some(value.static_type_class as i64),
                    value.static_type_origin.as_ref().map_or(
                        Value::Null,
                        |crate::analyzer::semantic::StaticTypeOrigin::CallResult {
                             call, ..
                         }| integer(*call),
                    ),
                    value.static_type_origin.as_ref().map_or(
                        Value::Null,
                        |crate::analyzer::semantic::StaticTypeOrigin::CallResult {
                             ordinal,
                             ..
                         }| integer(*ordinal),
                    ),
                    some(value.actual_borrow as i64),
                ],
            );
        }
    }

    /// An argument domain's code and, for a language-defined domain, its
    /// text id.
    fn domain(&mut self, domain: &'a ArgumentDomain) -> [Value; 2] {
        let text = match domain {
            ArgumentDomain::LanguageDefined(text) => some(self.text(text)),
            ArgumentDomain::Positional
            | ArgumentDomain::Keyword
            | ArgumentDomain::PositionalOrKeyword => Value::Null,
        };
        [code(ArgumentDomainTag::of(domain)), text]
    }

    fn allocations(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, allocation) in procedure.allocations.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(
                allocation.id.index(),
                index,
                "procedure {id} allocation {index}"
            );
            let kind_text = match &allocation.kind {
                AllocationKind::LanguageDefined(text) => some(self.text(text)),
                _ => Value::Null,
            };
            self.rows.push(
                Table::Allocations,
                vec![
                    integer(id),
                    integer(allocation.id),
                    integer(allocation.point),
                    integer(allocation.result),
                    code(AllocationKindTag::of(&allocation.kind)),
                    kind_text,
                    integer(allocation.source),
                    integer(allocation.evidence),
                ],
            );
        }
    }

    fn memory_locations(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, location) in procedure.memory_locations.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(
                location.id.index(),
                index,
                "procedure {id} memory location {index}"
            );
            let mut base = Value::Null;
            let mut member = Value::Null;
            let mut property_key = Value::Null;
            let mut index_value = Value::Null;
            let mut constant_index = Value::Null;
            let mut index_identity = Value::Null;
            let mut lexical_parent = Value::Null;
            let mut binding = Value::Null;
            match &location.kind {
                MemoryLocationKind::Field {
                    base: field_base,
                    member: field_member,
                } => {
                    base = integer(*field_base);
                    member = some(self.locator(field_member));
                }
                MemoryLocationKind::Property {
                    base: property_base,
                    key,
                } => {
                    base = integer(*property_base);
                    property_key = some(self.text(key));
                }
                MemoryLocationKind::Static {
                    member: static_member,
                } => member = some(self.locator(static_member)),
                MemoryLocationKind::Index {
                    base: index_base,
                    index,
                    constant_index: constant,
                    identity,
                } => {
                    base = integer(*index_base);
                    index_value = optional(*index);
                    constant_index = constant.map_or(Value::Null, decimal);
                    index_identity = code(*identity);
                }
                MemoryLocationKind::Dereference { address } => base = integer(*address),
                MemoryLocationKind::LexicalCell {
                    binding: cell_binding,
                } => binding = integer(*cell_binding),
                MemoryLocationKind::Capture {
                    lexical_parent: parent,
                    binding: capture_binding,
                } => {
                    lexical_parent = integer(*parent);
                    binding = optional(*capture_binding);
                }
            }
            let value_copy_identity = match location.value_copy {
                MemoryValueCopy::BackingStore { identity } => code(identity),
                MemoryValueCopy::Unknown | MemoryValueCopy::Value | MemoryValueCopy::Reference => {
                    Value::Null
                }
            };
            self.rows.push(
                Table::MemoryLocations,
                vec![
                    integer(id),
                    integer(location.id),
                    code(MemoryLocationKindTag::of(&location.kind)),
                    base,
                    member,
                    property_key,
                    index_value,
                    constant_index,
                    index_identity,
                    lexical_parent,
                    binding,
                    code(MemoryValueCopyTag::of(&location.value_copy)),
                    value_copy_identity,
                    integer(location.source),
                    integer(location.evidence),
                ],
            );
        }
    }

    fn captures(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, capture) in procedure.captures.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(capture.id.index(), index, "procedure {id} capture {index}");
            let captured = match capture.captured {
                CaptureSource::Value(value) => integer(value),
                CaptureSource::Location(location) => integer(location),
            };
            let mode_text = match &capture.mode {
                CaptureMode::LanguageDefined(text) => some(self.text(text)),
                _ => Value::Null,
            };
            self.rows.push(
                Table::Captures,
                vec![
                    integer(id),
                    integer(capture.id),
                    integer(capture.point),
                    integer(capture.callable),
                    integer(capture.target),
                    integer(capture.environment),
                    code(CaptureSourceTag::of(&capture.captured)),
                    captured,
                    integer(capture.destination),
                    code(CaptureModeTag::of(&capture.mode)),
                    mode_text,
                    integer(capture.source),
                    integer(capture.evidence),
                ],
            );
        }
    }

    fn call_sites(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, call) in procedure.call_sites.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(call.id.index(), index, "procedure {id} call site {index}");
            let normal_results = if call.normal_results.is_empty() {
                Value::Null
            } else {
                json_ids(
                    call.normal_results
                        .iter()
                        .map(|value| i64::from(value.get())),
                )
            };
            let [
                member,
                place_kind,
                place_locator,
                place_location,
                pointer_depth,
            ] = match &call.member_selection {
                Some(selection) => {
                    let [kind, locator, location] = selection
                        .receiver_place
                        .as_ref()
                        .map(|place| self.place(place))
                        .unwrap_or([Value::Null, Value::Null, Value::Null]);
                    [
                        some(self.text(&selection.member)),
                        kind,
                        locator,
                        location,
                        optional(selection.receiver_pointer_depth),
                    ]
                }
                None => [
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                ],
            };
            let [resolution, targets] = self.resolution(id, &call.declared_targets);
            let [normal, normal_target] = continuation(call.normal_continuation);
            let [exceptional, exceptional_target] = continuation(call.exceptional_continuation);
            self.rows.push(
                Table::CallSites,
                vec![
                    integer(id),
                    integer(call.id),
                    integer(call.point),
                    code(call.invocation_mode),
                    code(call.execution_timing),
                    integer(call.callee),
                    optional(call.receiver),
                    optional(call.result),
                    optional(call.thrown),
                    normal_results,
                    resolution,
                    targets,
                    integer(call.target_evidence),
                    normal,
                    normal_target,
                    exceptional,
                    exceptional_target,
                    integer(call.source),
                    integer(call.evidence),
                    member,
                    place_kind,
                    place_locator,
                    place_location,
                    pointer_depth,
                ],
            );
            for (ordinal, argument) in call.arguments.iter().enumerate() {
                if self.rows.should_stop() {
                    return;
                }
                let [domain, domain_text] = match &argument.expansion {
                    CallArgumentExpansion::Unclassified | CallArgumentExpansion::LastFormal => {
                        [Value::Null, Value::Null]
                    }
                    CallArgumentExpansion::Direct(domain)
                    | CallArgumentExpansion::Spread(domain) => self.domain(domain),
                };
                let keyword = self.optional_text(argument.keyword.as_deref());
                self.rows.push(
                    Table::CallArguments,
                    vec![
                        integer(id),
                        integer(call.id),
                        some(i64::try_from(ordinal).expect("argument ordinal fits i64")),
                        integer(argument.value),
                        code(ExpansionTag::of(&argument.expansion)),
                        domain,
                        domain_text,
                        keyword,
                    ],
                );
            }
        }
    }

    fn source_mappings(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, mapping) in procedure.source_mappings.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(
                mapping.id.index(),
                index,
                "procedure {id} source mapping {index}"
            );
            let ast_node = mapping.ast_identity.map_or(Value::Null, |identity| {
                assert_eq!(
                    identity.content(),
                    self.content,
                    "procedure {id} source mapping {index} names another file content"
                );
                integer(identity.normalized_node_id())
            });
            let locator = self.locator(&mapping.locator);
            self.rows.push(
                Table::SourceMappings,
                vec![
                    integer(id),
                    integer(mapping.id),
                    some(locator),
                    code(mapping.kind),
                    ast_node,
                ],
            );
        }
    }

    fn sites(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (ordinal, entry) in procedure.statement_entries.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            self.rows.push(
                Table::StatementEntries,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    integer(entry.source),
                    integer(entry.evidence),
                    integer(entry.point),
                ],
            );
        }
        for (ordinal, site) in procedure.program_point_sources.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            self.rows.push(
                Table::ProgramPointSources,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    integer(site.source),
                    integer(site.evidence),
                    integer(site.point),
                ],
            );
        }
        for (ordinal, site) in procedure.loop_sites.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            self.rows.push(
                Table::LoopSites,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    integer(site.source),
                    integer(site.evidence),
                    integer(site.header),
                    integer(site.body),
                ],
            );
        }
    }

    fn evidence(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, evidence) in procedure.evidence_rows.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(
                evidence.id.index(),
                index,
                "procedure {id} evidence {index}"
            );
            let proof_reason = match &evidence.proof {
                ProofStatus::Proven => Value::Null,
                ProofStatus::Unproven(reason) => some(self.text(reason)),
            };
            let completeness_reason = match &evidence.completeness {
                EvidenceCompleteness::Complete => Value::Null,
                EvidenceCompleteness::Partial(reason) => some(self.text(reason)),
            };
            self.rows.push(
                Table::Evidence,
                vec![
                    integer(id),
                    integer(evidence.id),
                    code(ProofTag::of(&evidence.proof)),
                    proof_reason,
                    code(CompletenessTag::of(&evidence.completeness)),
                    completeness_reason,
                    json_ids(
                        evidence
                            .sources
                            .iter()
                            .map(|source| i64::from(source.get())),
                    ),
                ],
            );
        }
    }

    fn gaps(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, gap) in procedure.gaps.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(gap.id.index(), index, "procedure {id} gap {index}");
            let (subject_a, subject_b) = match gap.subject {
                SemanticGapSubject::FutureConstruction
                | SemanticGapSubject::FutureActivation
                | SemanticGapSubject::Procedure
                | SemanticGapSubject::Point
                | SemanticGapSubject::CleanupOwners(_) => (Value::Null, Value::Null),
                SemanticGapSubject::Value(value) => (integer(value), Value::Null),
                SemanticGapSubject::MemoryLocation(location) => (integer(location), Value::Null),
                SemanticGapSubject::Capture(capture) => (integer(capture), Value::Null),
                SemanticGapSubject::CallSite(call) => (
                    integer(call),
                    match gap.dispatch {
                        CallTargetDispatch::Unspecified => Value::Null,
                        dispatch => code(dispatch),
                    },
                ),
                SemanticGapSubject::CallContinuation { call_site, kind } => {
                    (integer(call_site), code(kind))
                }
                SemanticGapSubject::AsyncContinuation { suspend, kind } => {
                    (integer(suspend), code(kind))
                }
            };
            let impacts = gap
                .impacts
                .iter()
                .fold(0_i64, |bits, impact| bits | (1_i64 << (impact as u8)));
            let detail = self.text(&gap.detail);
            self.rows.push(
                Table::Gaps,
                vec![
                    integer(id),
                    integer(gap.id),
                    integer(gap.point),
                    code(GapSubjectTag::of(&gap.subject)),
                    subject_a,
                    subject_b,
                    code(gap.capability),
                    some(impacts),
                    code(gap.kind),
                    gap.budget
                        .map_or(Value::Null, |budget| code(budget.dimension())),
                    gap.budget.map_or(Value::Null, |budget| {
                        some(i64::try_from(budget.limit()).expect("budget limit fits i64"))
                    }),
                    gap.budget.map_or(Value::Null, |budget| {
                        some(i64::try_from(budget.attempted()).expect("budget attempt fits i64"))
                    }),
                    code(gap.discharge),
                    some(detail),
                    integer(gap.source),
                    integer(gap.evidence),
                    match gap.subject {
                        SemanticGapSubject::CleanupOwners(segment) => {
                            segment.head.map_or(Value::Null, |node| {
                                some(i64::try_from(node.index()).expect("arena index fits i64"))
                            })
                        }
                        _ => Value::Null,
                    },
                    match gap.subject {
                        SemanticGapSubject::CleanupOwners(segment) => {
                            segment.stop.map_or(Value::Null, |node| {
                                some(i64::try_from(node.index()).expect("arena index fits i64"))
                            })
                        }
                        _ => Value::Null,
                    },
                ],
            );
        }
    }

    fn blocks_and_points(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, block) in procedure.blocks.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(block.id.index(), index, "procedure {id} block {index}");
            self.rows.push(
                Table::Blocks,
                vec![
                    integer(id),
                    integer(block.id),
                    json_ids(block.points.iter().map(|point| i64::from(point.get()))),
                    integer(block.source),
                    integer(block.evidence),
                ],
            );
        }
        for (index, point) in procedure.points.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(point.id.index(), index, "procedure {id} point {index}");
            self.rows.push(
                Table::Points,
                vec![
                    integer(id),
                    integer(point.id),
                    integer(point.block),
                    integer(point.source),
                    integer(point.evidence),
                ],
            );
            for (ordinal, event) in point.events.iter().enumerate() {
                if self.rows.should_stop() {
                    return;
                }
                let key = [
                    integer(id),
                    integer(point.id),
                    some(i64::try_from(ordinal).expect("event ordinal fits i64")),
                ];
                let cells = self.event(&key, &event.effect);
                self.rows.push(
                    Table::Events,
                    vec![
                        key[0].clone(),
                        key[1].clone(),
                        key[2].clone(),
                        code(EffectTag::of(&event.effect)),
                        cells.sub_kind.map_or(Value::Null, some),
                        optional(cells.value_a),
                        optional(cells.value_b),
                        optional(cells.value_c),
                        optional(cells.location),
                        optional(cells.allocation),
                        optional(cells.call_site),
                        optional(cells.capture),
                        optional(cells.gap),
                        cells.locator.map_or(Value::Null, some),
                        optional(cells.suspend_point),
                        integer(event.source),
                        integer(event.evidence),
                    ],
                );
            }
        }
    }

    /// The event's own columns; payload rows go to the side tables under
    /// `key` (procedure, point, ordinal).
    fn event(&mut self, key: &[Value; 3], effect: &'a SemanticEffect) -> EventCells {
        let procedure = match key[0] {
            Value::Integer(procedure) => u32::try_from(procedure).expect("procedure id fits u32"),
            _ => unreachable!("the event key starts with the procedure id"),
        };
        let side = |rest: Vec<Value>| {
            let mut row = key.to_vec();
            row.extend(rest);
            row
        };
        match effect {
            SemanticEffect::Entry
            | SemanticEffect::NormalExit
            | SemanticEffect::ExceptionalExit
            | SemanticEffect::MemoryInterference => EventCells::default(),
            SemanticEffect::Assignment { target, value } => EventCells {
                value_a: Some(target.get()),
                value_b: Some(value.get()),
                ..EventCells::default()
            },
            SemanticEffect::AggregateInitializer {
                aggregate,
                selector,
                value,
            } => EventCells {
                value_a: Some(aggregate.get()),
                value_b: Some(value.get()),
                locator: Some(self.locator(selector)),
                ..EventCells::default()
            },
            SemanticEffect::ValueFlow {
                kind,
                source,
                target,
            } => {
                match kind {
                    ValueFlowKind::Transfer(transfer) => {
                        let detail = match transfer.kind {
                            TransferKind::Move { invalidation } => code(invalidation),
                            TransferKind::Conversion { preservation } => code(preservation),
                            TransferKind::Copy
                            | TransferKind::AggregateCopy
                            | TransferKind::Boxing
                            | TransferKind::Unboxing => Value::Null,
                        };
                        let (call_site, digest) = match transfer.operation {
                            TransferOperation::CallSite(call) => (integer(call), Value::Null),
                            TransferOperation::CallArgumentConversion(digest)
                            | TransferOperation::ValueCarrierAdaptation(digest) => {
                                (Value::Null, Value::Blob(digest.as_bytes().to_vec()))
                            }
                            TransferOperation::None | TransferOperation::Unknown => {
                                (Value::Null, Value::Null)
                            }
                        };
                        self.rows.push(
                            Table::EventTransfers,
                            side(vec![
                                code(TransferKindTag::of(&transfer.kind)),
                                detail,
                                code(TransferOperationTag::of(&transfer.operation)),
                                call_site,
                                digest,
                            ]),
                        );
                    }
                    ValueFlowKind::BackingStore { offset } => {
                        let [offset_kind, magnitude, offset_value] = backing_store_offset(*offset);
                        self.rows.push(
                            Table::EventOffsets,
                            side(vec![
                                offset_kind,
                                magnitude,
                                offset_value,
                                Value::Null,
                                Value::Null,
                                Value::Null,
                            ]),
                        );
                    }
                    ValueFlowKind::BackingStoreAlternative { offset, allocation } => {
                        let [offset_kind, magnitude, offset_value] = backing_store_offset(*offset);
                        self.rows.push(
                            Table::EventOffsets,
                            side(vec![
                                offset_kind,
                                magnitude,
                                offset_value,
                                Value::Null,
                                integer(*allocation),
                                Value::Null,
                            ]),
                        );
                    }
                    ValueFlowKind::IntegerOffset { offset } => {
                        self.rows.push(
                            Table::EventOffsets,
                            side(vec![
                                Value::Null,
                                decimal(offset.magnitude()),
                                Value::Null,
                                flag(offset.negative()),
                                Value::Null,
                                Value::Null,
                            ]),
                        );
                    }
                    ValueFlowKind::IndexedReturn { ordinal } => {
                        self.rows.push(
                            Table::EventOffsets,
                            side(vec![
                                Value::Null,
                                Value::Null,
                                Value::Null,
                                Value::Null,
                                Value::Null,
                                integer(*ordinal),
                            ]),
                        );
                    }
                    ValueFlowKind::MemoryLoad { .. }
                    | ValueFlowKind::Local
                    | ValueFlowKind::AddressOf
                    | ValueFlowKind::OwnershipUnknown
                    | ValueFlowKind::Parameter
                    | ValueFlowKind::Receiver
                    | ValueFlowKind::Return
                    | ValueFlowKind::ReferenceBoxing
                    | ValueFlowKind::ReferenceUnboxing
                    | ValueFlowKind::LanguageDefined
                    | ValueFlowKind::ByValueCapture => {}
                }
                EventCells {
                    sub_kind: Some(ValueFlowKindTag::of(kind).code()),
                    location: if let ValueFlowKind::MemoryLoad { location } = kind {
                        Some(location.get())
                    } else {
                        None
                    },
                    value_a: Some(source.get()),
                    value_b: Some(target.get()),
                    ..EventCells::default()
                }
            }
            SemanticEffect::ValueUse { kind, value } => EventCells {
                sub_kind: Some(kind.code()),
                value_a: Some(value.get()),
                ..EventCells::default()
            },
            SemanticEffect::Allocation { allocation } => EventCells {
                allocation: Some(allocation.get()),
                ..EventCells::default()
            },
            SemanticEffect::MemoryLoad {
                kind,
                location,
                result,
            } => EventCells {
                sub_kind: Some(kind.code()),
                location: Some(location.get()),
                value_a: Some(result.get()),
                ..EventCells::default()
            },
            SemanticEffect::MemoryStore {
                kind,
                location,
                value,
            } => EventCells {
                sub_kind: Some(kind.code()),
                location: Some(location.get()),
                value_a: Some(value.get()),
                ..EventCells::default()
            },
            SemanticEffect::Synchronization {
                operation,
                subject,
                payload,
            } => {
                if let Some(payload) = payload {
                    let (value, copy_kind, copy_identity) = match payload {
                        SynchronizationPayload::Send { value, copy } => {
                            let identity = match copy {
                                SynchronizationPayloadCopy::BackingStore { identity } => {
                                    code(*identity)
                                }
                                SynchronizationPayloadCopy::Unknown
                                | SynchronizationPayloadCopy::Reference => Value::Null,
                            };
                            (
                                integer(*value),
                                code(SynchronizationPayloadCopyTag::of(copy)),
                                identity,
                            )
                        }
                        SynchronizationPayload::Receive { result } => {
                            (integer(*result), Value::Null, Value::Null)
                        }
                    };
                    self.rows.push(
                        Table::EventSynchronizations,
                        side(vec![
                            code(SynchronizationPayloadTag::of(payload)),
                            value,
                            copy_kind,
                            copy_identity,
                        ]),
                    );
                }
                EventCells {
                    sub_kind: Some(operation.code()),
                    value_a: Some(subject.get()),
                    ..EventCells::default()
                }
            }
            SemanticEffect::CallableCreation { result, callable }
            | SemanticEffect::CallableReference { result, callable } => {
                let [resolution, targets] = self.resolution(procedure, &callable.targets);
                self.rows.push(
                    Table::EventCallables,
                    side(vec![resolution, targets, integer(callable.target_evidence)]),
                );
                let qualifier = match callable.kind {
                    CallableReferenceKind::ModuleQualified { qualifier }
                    | CallableReferenceKind::TypeQualifiedMethod { qualifier } => {
                        Some(qualifier.get())
                    }
                    CallableReferenceKind::Lambda
                    | CallableReferenceKind::Function
                    | CallableReferenceKind::BoundMethod
                    | CallableReferenceKind::UnboundMethod
                    | CallableReferenceKind::StaticMethod
                    | CallableReferenceKind::Constructor => None,
                };
                EventCells {
                    sub_kind: Some(CallableReferenceKindTag::of(&callable.kind).code()),
                    value_a: Some(result.get()),
                    value_b: qualifier,
                    value_c: callable.bound_receiver.map(|value| value.get()),
                    allocation: callable.environment.map(|allocation| allocation.get()),
                    ..EventCells::default()
                }
            }
            SemanticEffect::CaptureBind { capture } => EventCells {
                capture: Some(capture.get()),
                ..EventCells::default()
            },
            SemanticEffect::Invoke { call_site } => EventCells {
                call_site: Some(call_site.get()),
                ..EventCells::default()
            },
            SemanticEffect::CallContinuation { call_site, kind } => EventCells {
                call_site: Some(call_site.get()),
                sub_kind: Some(kind.code()),
                ..EventCells::default()
            },
            SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value } => {
                EventCells {
                    value_a: value.map(|value| value.get()),
                    ..EventCells::default()
                }
            }
            SemanticEffect::AsyncSuspend {
                awaited,
                normal_resume,
                exceptional_resume,
            } => {
                let [normal, normal_target] = continuation(*normal_resume);
                let [exceptional, exceptional_target] = continuation(*exceptional_resume);
                self.rows.push(
                    Table::EventAsyncSuspends,
                    side(vec![normal, normal_target, exceptional, exceptional_target]),
                );
                EventCells {
                    value_a: awaited.map(|value| value.get()),
                    ..EventCells::default()
                }
            }
            SemanticEffect::AsyncResume {
                suspend,
                kind,
                result,
            } => EventCells {
                suspend_point: Some(suspend.get()),
                sub_kind: Some(kind.code()),
                value_a: result.map(|value| value.get()),
                ..EventCells::default()
            },
            SemanticEffect::Gap { gap } => EventCells {
                gap: Some(gap.get()),
                ..EventCells::default()
            },
        }
    }

    fn control_edges(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (ordinal, edge) in procedure.control_edges.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            self.rows.push(
                Table::ControlEdges,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("edge ordinal fits i64")),
                    integer(edge.source_point),
                    integer(edge.target_point),
                    code(edge.kind),
                    integer(edge.source),
                    integer(edge.evidence),
                ],
            );
        }
    }

    fn guard_facts(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, guard) in procedure.guard_facts.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(guard.id.index(), index, "procedure {id} guard {index}");
            let mut guard_flag = Value::Null;
            let mut relation = Value::Null;
            let mut constant = Value::Null;
            let mut operand_a = Value::Null;
            let mut operand_b = Value::Null;
            let mut digest = Value::Null;
            match guard.predicate {
                GuardPredicate::ConstantBoolean { value } => guard_flag = flag(value),
                GuardPredicate::NullComparison { null_on_true } => guard_flag = flag(null_on_true),
                GuardPredicate::ConstantEquality {
                    negated,
                    constant: equal,
                } => {
                    guard_flag = flag(negated);
                    constant = integer(equal);
                }
                GuardPredicate::OrderedIntegerComparison {
                    relation: ordering,
                    constant: bound,
                }
                | GuardPredicate::OrderedFloatComparison {
                    relation: ordering,
                    constant: bound,
                } => {
                    relation = code(ordering);
                    constant = integer(bound);
                }
                GuardPredicate::NanComparison { nan_on_true } => guard_flag = flag(nan_on_true),
                GuardPredicate::InstanceOf { value, classes } => {
                    operand_a = integer(value);
                    operand_b = integer(classes);
                }
                GuardPredicate::ExactClass {
                    value,
                    classes,
                    exact_on_true,
                } => {
                    operand_a = integer(value);
                    operand_b = integer(classes);
                    guard_flag = flag(exact_on_true);
                }
                GuardPredicate::HasMember { value, member } => {
                    operand_a = integer(value);
                    operand_b = integer(member);
                }
                GuardPredicate::Truthy { value } => operand_a = integer(value),
                GuardPredicate::ValueEquality {
                    left,
                    right,
                    negated,
                } => {
                    operand_a = integer(left);
                    operand_b = integer(right);
                    guard_flag = flag(negated);
                }
                GuardPredicate::ValueOrdering {
                    left,
                    right,
                    relation: ordering,
                } => {
                    operand_a = integer(left);
                    operand_b = integer(right);
                    relation = code(ordering);
                }
                GuardPredicate::Opaque { digest: condition } => {
                    digest = some(i64::from_ne_bytes(condition.get().to_ne_bytes()));
                }
            }
            let [true_target, true_kind] = arm(guard.true_arm);
            let [false_target, false_kind] = arm(guard.false_arm);
            self.rows.push(
                Table::GuardFacts,
                vec![
                    integer(id),
                    integer(guard.id),
                    integer(guard.point),
                    optional(guard.subject),
                    code(GuardPredicateTag::of(&guard.predicate)),
                    guard_flag,
                    relation,
                    constant,
                    operand_a,
                    operand_b,
                    digest,
                    true_target,
                    true_kind,
                    false_target,
                    false_kind,
                    integer(guard.source),
                    integer(guard.evidence),
                ],
            );
        }
    }

    fn switch_facts(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, switch) in procedure.switch_facts.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(switch.id.index(), index, "procedure {id} switch {index}");
            let [default_source, default_target, default_kind] = match switch.default_edge {
                Some(SwitchEdgeParts { source_point, arm }) => [
                    integer(source_point),
                    integer(arm.target_point),
                    code(arm.kind),
                ],
                None => [Value::Null, Value::Null, Value::Null],
            };
            self.rows.push(
                Table::SwitchFacts,
                vec![
                    integer(id),
                    integer(switch.id),
                    code(switch.kind),
                    integer(switch.point),
                    optional(switch.selector),
                    code(switch.selector_domain),
                    flag(switch.default_present),
                    default_source,
                    default_target,
                    default_kind,
                    integer(switch.source),
                    integer(switch.evidence),
                ],
            );
            for (ordinal, case) in switch.cases.iter().enumerate() {
                if self.rows.should_stop() {
                    return;
                }
                self.rows.push(
                    Table::SwitchCases,
                    vec![
                        integer(id),
                        integer(switch.id),
                        some(i64::try_from(ordinal).expect("case ordinal fits i64")),
                        integer(case.value),
                        integer(case.edge.source_point),
                        integer(case.edge.arm.target_point),
                        code(case.edge.arm.kind),
                    ],
                );
            }
        }
    }

    fn lifecycle(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (ordinal, drop) in procedure.drops.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            let [place_kind, place_locator, place_location] = self.place(&drop.place);
            let [resolution, targets] = match &drop.behavior {
                DropBehavior::Trivial => [Value::Null, Value::Null],
                DropBehavior::Destructor(resolution) => self.resolution(id, resolution),
            };
            self.rows.push(
                Table::Drops,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    place_kind,
                    place_locator,
                    place_location,
                    integer(drop.point),
                    code(DropBehaviorTag::of(&drop.behavior)),
                    resolution,
                    targets,
                    integer(drop.source),
                    integer(drop.evidence),
                ],
            );
        }
        for (ordinal, move_out) in procedure.move_outs.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            let [place_kind, place_locator, place_location] = self.place(&move_out.place);
            self.rows.push(
                Table::MoveOuts,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    place_kind,
                    place_locator,
                    place_location,
                    integer(move_out.point),
                    integer(move_out.source_value),
                    integer(move_out.target_value),
                    code(move_out.state_after),
                    integer(move_out.source),
                    integer(move_out.evidence),
                ],
            );
        }
        for (ordinal, end) in procedure.scope_ends.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            let [place_kind, place_locator, place_location] = self.place(&end.place);
            let [at_point, edge_source, edge_target, edge_kind] = match end.at {
                ScopeEndAt::Point(point) => [integer(point), Value::Null, Value::Null, Value::Null],
                ScopeEndAt::Edge {
                    source_point,
                    target_point,
                    kind,
                } => [
                    Value::Null,
                    integer(source_point),
                    integer(target_point),
                    code(kind),
                ],
            };
            self.rows.push(
                Table::ScopeEnds,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    place_kind,
                    place_locator,
                    place_location,
                    code(ScopeEndAtTag::of(&end.at)),
                    at_point,
                    edge_source,
                    edge_target,
                    edge_kind,
                    integer(end.source),
                    integer(end.evidence),
                ],
            );
        }
    }

    fn pointers(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for (index, origin) in procedure.pointer_origins.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            assert_eq!(
                origin.id.index(),
                index,
                "procedure {id} pointer origin {index}"
            );
            let [place_kind, place_locator, place_location, allocation] = match &origin.kind {
                PointerOriginKind::StackPlace { place } => {
                    let [kind, locator, location] = self.place(place);
                    [kind, locator, location, Value::Null]
                }
                PointerOriginKind::Allocation { allocation } => {
                    [Value::Null, Value::Null, Value::Null, integer(*allocation)]
                }
            };
            self.rows.push(
                Table::PointerOrigins,
                vec![
                    integer(id),
                    integer(origin.id),
                    integer(origin.point),
                    code(PointerOriginKindTag::of(&origin.kind)),
                    place_kind,
                    place_locator,
                    place_location,
                    allocation,
                    origin.byte_extent.map_or(Value::Null, decimal),
                    integer(origin.source),
                    integer(origin.evidence),
                ],
            );
        }
        for (ordinal, alias) in procedure.pointer_aliases.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            let [exact, value, minimum, maximum] = match alias.byte_offset {
                PointerByteOffset::Exact(offset) => {
                    [decimal(offset), Value::Null, Value::Null, Value::Null]
                }
                PointerByteOffset::Value(offset) => {
                    [Value::Null, integer(offset), Value::Null, Value::Null]
                }
                PointerByteOffset::Range { minimum, maximum } => {
                    [Value::Null, Value::Null, decimal(minimum), decimal(maximum)]
                }
                PointerByteOffset::Unknown => [Value::Null, Value::Null, Value::Null, Value::Null],
            };
            self.rows.push(
                Table::PointerAliases,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    integer(alias.point),
                    integer(alias.pointer),
                    integer(alias.origin),
                    code(PointerByteOffsetTag::of(&alias.byte_offset)),
                    exact,
                    value,
                    minimum,
                    maximum,
                    code(alias.strength),
                    integer(alias.source),
                    integer(alias.evidence),
                ],
            );
        }
        for (ordinal, access) in procedure.pointer_accesses.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            let [exact, value, multiplier] = match access.width {
                PointerAccessWidth::Exact(width) => [decimal(width), Value::Null, Value::Null],
                PointerAccessWidth::ValueTimes { value, multiplier } => {
                    [Value::Null, integer(value), decimal(multiplier)]
                }
                PointerAccessWidth::Unknown => [Value::Null, Value::Null, Value::Null],
            };
            self.rows.push(
                Table::PointerAccesses,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    integer(access.point),
                    integer(access.pointer),
                    code(access.kind),
                    code(PointerAccessWidthTag::of(&access.width)),
                    exact,
                    value,
                    multiplier,
                    integer(access.source),
                    integer(access.evidence),
                ],
            );
        }
        for (ordinal, invalidation) in procedure.pointer_invalidations.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            let [value, origin] = match invalidation.target {
                PointerInvalidationTarget::Pointer(value) => [integer(value), Value::Null],
                PointerInvalidationTarget::Origin(origin) => [Value::Null, integer(origin)],
            };
            self.rows.push(
                Table::PointerInvalidations,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    integer(invalidation.point),
                    code(PointerInvalidationTargetTag::of(&invalidation.target)),
                    value,
                    origin,
                    code(invalidation.cause),
                    code(invalidation.strength),
                    integer(invalidation.source),
                    integer(invalidation.evidence),
                ],
            );
        }
        for (ordinal, fact) in procedure.incomplete_facts.iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            let [place_kind, place_locator, place_location, value, origin] = match &fact.subject {
                SemanticIncompleteSubject::Procedure => [
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                ],
                SemanticIncompleteSubject::Place(place) => {
                    let [kind, locator, location] = self.place(place);
                    [kind, locator, location, Value::Null, Value::Null]
                }
                SemanticIncompleteSubject::Value(value) => [
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    integer(*value),
                    Value::Null,
                ],
                SemanticIncompleteSubject::PointerOrigin(origin) => [
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    integer(*origin),
                ],
            };
            let reason = match fact.reason {
                SemanticIncompleteReason::Lifecycle(reason) => code(reason),
                SemanticIncompleteReason::Pointer(reason) => code(reason),
            };
            self.rows.push(
                Table::IncompleteFacts,
                vec![
                    integer(id),
                    some(i64::try_from(ordinal).expect("ordinal fits i64")),
                    integer(fact.point),
                    code(IncompleteSubjectTag::of(&fact.subject)),
                    place_kind,
                    place_locator,
                    place_location,
                    value,
                    origin,
                    code(IncompleteReasonTag::of(&fact.reason)),
                    reason,
                    integer(fact.source),
                    integer(fact.evidence),
                ],
            );
        }
    }

    fn receiver_type_facts(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for fact in &procedure.receiver_type_facts {
            if self.rows.should_stop() {
                return;
            }
            let member = self.text(&fact.member);
            let segments = fact
                .receiver_type
                .iter()
                .map(|segment| self.text(segment))
                .collect::<Vec<_>>();
            self.rows.push(
                Table::ReceiverTypeFacts,
                vec![
                    integer(id),
                    integer(fact.call_site),
                    some(member),
                    json_ids(segments.into_iter()),
                ],
            );
        }
    }

    fn guarded_pattern_projections(&mut self, procedure: &'a ProcedureSemanticsParts) {
        let id = procedure.id.get();
        for candidate in &procedure.guarded_pattern_projections {
            if self.rows.should_stop() {
                return;
            }
            self.rows.push(
                Table::GuardedPatternProjections,
                vec![
                    integer(id),
                    integer(candidate.ordinal),
                    integer(candidate.point),
                    integer(candidate.whole_value),
                    integer(candidate.binder),
                    integer(candidate.pattern_source),
                    integer(candidate.binder_source),
                    some(i64::from(candidate.declared_path_len)),
                    some(match candidate.status {
                        PatternProjectionStatus::Unevaluated => 0_i64,
                    }),
                    candidate.gap.map_or(Value::Null, integer),
                ],
            );
            for (step_index, step) in candidate.path.iter().enumerate() {
                if self.rows.should_stop() {
                    return;
                }
                let (kind, tuple_ordinal, named_text) = match step {
                    PatternProjectionStep::Tuple(ordinal) => {
                        (0_i64, some(i64::from(*ordinal)), Value::Null)
                    }
                    PatternProjectionStep::Named(name) => {
                        (1_i64, Value::Null, some(self.text(name)))
                    }
                    PatternProjectionStep::Variant { .. } | PatternProjectionStep::Element => {
                        unreachable!(
                            "validated guarded-pattern IR cannot contain endpoint-only variant or element projections"
                        )
                    }
                };
                self.rows.push(
                    Table::GuardedPatternSteps,
                    vec![
                        integer(id),
                        integer(candidate.ordinal),
                        some(step_index as i64),
                        some(kind),
                        tuple_ordinal,
                        named_text,
                    ],
                );
            }
        }
    }
}

impl<'a> Encoder<'a> {
    /// One procedure's ports, flows and head. Ports come first in id order,
    /// so a heap port's root is always a row already written.
    fn partial_flows(
        &mut self,
        procedure: u32,
        flows: &'a ProcedurePartialFlows,
        rows: &[crate::analyzer::semantic::SemanticGap],
    ) {
        let port_ids = flows
            .ports
            .iter()
            .enumerate()
            .map(|(index, port)| (port, index))
            .collect::<HashMap<&PartialFlowPort, usize>>();
        for (index, port) in flows.ports.iter().enumerate() {
            let [a, b, root, selectors, tail] = self.port_cells(port, &port_ids, index);
            self.rows.push(
                Table::PartialPorts,
                vec![
                    integer(procedure),
                    some(i64::try_from(index).expect("port index fits i64")),
                    code(PartialPortTag::of(port)),
                    a,
                    b,
                    root,
                    selectors,
                    tail,
                ],
            );
        }
        let gaps = flows
            .discharged_gaps
            .iter()
            .map(|key| {
                // Owner-independent abort verdicts retain ordinary stored IDs.
                // Per-owner proof keys are query-time only, never persisted.
                let crate::analyzer::semantic::GapKey::Gap(gap) = key else {
                    panic!("member discharge cannot be persisted before #10879");
                };
                assert!(
                    rows.get(gap.get() as usize)
                        .is_some_and(|row| row.id == *gap
                            && (!matches!(row.subject, SemanticGapSubject::CleanupOwners(_))
                                || crate::analyzer::semantic::workspace_oracle::implicit_abort_gap_is_discharged(row, false))),
                    "persisted discharge must name an ordinary gap or uniform abort verdict"
                );
                i64::from(gap.get())
            })
            .collect::<Vec<_>>();
        let detail = self.optional_text(flows.detail.as_deref());
        self.rows.push(
            Table::PartialFlowHeads,
            vec![
                integer(procedure),
                code(flows.outcome),
                detail,
                flag(flows.has_undischarged_gap()),
                flag(flows.relations_proven()),
                some(i64::try_from(flows.ports.len()).expect("port count fits i64")),
                some(i64::try_from(flows.flows.len()).expect("flow count fits i64")),
                json_ids(gaps.into_iter()),
            ],
        );
        for flow in &flows.flows {
            let crossed = flow
                .crossed
                .iter()
                .map(|set| set.iter().map(|call| call.get()).collect::<Vec<_>>())
                .collect::<Vec<_>>();
            self.rows.push(
                Table::PartialFlows,
                vec![
                    integer(procedure),
                    some(i64::from(flow.from.get())),
                    some(i64::from(flow.to.get())),
                    flag(flow.uncertain),
                    Value::Text(serde_json::to_string(&crossed).expect("integer arrays serialize")),
                ],
            );
        }
    }

    /// The `a`, `b`, `root`, `selectors` and `tail` cells of one port.
    fn port_cells(
        &mut self,
        port: &'a PartialFlowPort,
        port_ids: &HashMap<&PartialFlowPort, usize>,
        index: usize,
    ) -> [Value; 5] {
        let nothing = || {
            [
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
            ]
        };
        match port {
            PartialFlowPort::Receiver
            | PartialFlowPort::NormalReturn
            | PartialFlowPort::ExceptionalReturn => nothing(),
            PartialFlowPort::Parameter { ordinal }
            | PartialFlowPort::IndexedNormalReturn { ordinal } => {
                let [_, b, root, selectors, tail] = nothing();
                [integer(*ordinal), b, root, selectors, tail]
            }
            PartialFlowPort::CallReceiver { call } | PartialFlowPort::CallThrown { call } => {
                let [_, b, root, selectors, tail] = nothing();
                [integer(call.get()), b, root, selectors, tail]
            }
            PartialFlowPort::CallReceiverSlot { call, slot, phase } => [
                integer(call.get()),
                integer(*slot),
                Value::Integer(match phase {
                    CallSlotPhase::Before => 0,
                    CallSlotPhase::After => 1,
                }),
                Value::Null,
                Value::Null,
            ],
            PartialFlowPort::CallArgument { call, ordinal } => {
                let [_, _, root, selectors, tail] = nothing();
                [
                    integer(call.get()),
                    integer(*ordinal),
                    root,
                    selectors,
                    tail,
                ]
            }
            PartialFlowPort::CallResult { call, ordinal } => {
                let [_, _, root, selectors, tail] = nothing();
                [
                    integer(call.get()),
                    optional(*ordinal),
                    root,
                    selectors,
                    tail,
                ]
            }
            PartialFlowPort::Capture { slot } => {
                let [_, b, root, selectors, tail] = nothing();
                [integer(slot.get()), b, root, selectors, tail]
            }
            PartialFlowPort::CaptureOut {
                target,
                destination,
            } => {
                let [_, _, root, selectors, tail] = nothing();
                [
                    integer(target.get()),
                    integer(destination.get()),
                    root,
                    selectors,
                    tail,
                ]
            }
            PartialFlowPort::Heap {
                root,
                selectors,
                tail,
            } => {
                let root_index = *port_ids
                    .get(root.as_ref())
                    .expect("a heap port's root is one of the procedure's ports");
                assert!(
                    root_index < index,
                    "a heap port's root is interned before the heap port"
                );
                let [a, b, _, _, _] = nothing();
                [
                    a,
                    b,
                    some(i64::try_from(root_index).expect("port index fits i64")),
                    self.heap_selectors(selectors),
                    code(*tail),
                ]
            }
        }
    }

    /// A JSONB array of `[kind, operand]` pairs in selector order.
    fn heap_selectors(&mut self, selectors: &'a [HeapSelector]) -> Value {
        let mut tokens = Vec::<(i64, Option<i64>)>::with_capacity(selectors.len());
        for selector in selectors {
            let kind = HeapSelectorTag::of(selector).code();
            let operand = match selector {
                HeapSelector::Field(locator) => Some(self.locator(locator)),
                HeapSelector::Property(text) | HeapSelector::ConstantIndex(text) => {
                    Some(self.text(text))
                }
                HeapSelector::ExactIndex(value) => Some(i64::from(value.get())),
                HeapSelector::AnyIndex => None,
            };
            tokens.push((kind, operand));
        }
        Value::Text(serde_json::to_string(&tokens).expect("selector tokens serialize"))
    }
}

fn backing_store_offset(offset: BackingStoreOffset) -> [Value; 3] {
    let tag = code(BackingStoreOffsetTag::of(&offset));
    match offset {
        BackingStoreOffset::Zero => [tag, Value::Null, Value::Null],
        BackingStoreOffset::Constant(magnitude) => [tag, decimal(magnitude), Value::Null],
        BackingStoreOffset::Value(value) => [tag, Value::Null, integer(value)],
    }
}

impl<'a> Encoder<'a> {
    fn cleanup_chains(&mut self, procedure: &'a ProcedureSemanticsParts) {
        use crate::analyzer::semantic::cfg::ScopeCleanupAction;
        let id = procedure.id.get();
        let index = |i: usize| some(i64::try_from(i).expect("arena index fits i64"));
        let node_id = |id: Option<crate::analyzer::semantic::CleanupChainNodeId>| {
            id.map_or(Value::Null, |id| index(id.index()))
        };
        let chains = &procedure.cleanup_chains;
        for (n, node) in chains.nodes().iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            self.rows.push(
                Table::CleanupNodes,
                vec![
                    integer(id),
                    index(n),
                    node_id(node.parent),
                    node.region.map_or(Value::Null, |r| index(r.index())),
                ],
            );
            for (ordinal, entry) in node.actions.iter().enumerate() {
                if self.rows.should_stop() {
                    return;
                }
                let (kind, place, behavior, source, evidence) = match &entry.action {
                    ScopeCleanupAction::Drop {
                        place,
                        behavior,
                        source,
                        evidence,
                    } => (0, place, Some(behavior), source, evidence),
                    ScopeCleanupAction::ScopeEnd {
                        place,
                        source,
                        evidence,
                    } => (1, place, None, source, evidence),
                };
                let [pk, pl, pm] = self.place(place);
                let [resolution, targets] = match behavior {
                    Some(DropBehavior::Destructor(resolution)) => self.resolution(id, resolution),
                    _ => [Value::Null, Value::Null],
                };
                let (domain, reason, incomplete_evidence) = entry.incomplete.as_ref().map_or(
                    (Value::Null, Value::Null, Value::Null),
                    |incomplete| {
                        (
                            some(0),
                            code(incomplete.reason),
                            integer(incomplete.evidence),
                        )
                    },
                );
                self.rows.push(
                    Table::CleanupActions,
                    vec![
                        integer(id),
                        index(n),
                        index(ordinal),
                        some(kind),
                        pk,
                        pl,
                        pm,
                        behavior.map_or(Value::Null, |b| code(DropBehaviorTag::of(b))),
                        resolution,
                        targets,
                        integer(*source),
                        integer(*evidence),
                        domain,
                        reason,
                        incomplete_evidence,
                    ],
                );
            }
            for (ordinal, owner) in node.owners.iter().enumerate() {
                if self.rows.should_stop() {
                    return;
                }
                let [pk, pl, pm] = self.place(&owner.place);
                let (target_kind, value, origin, cause, strength) = owner.invalidation.map_or(
                    (
                        Value::Null,
                        Value::Null,
                        Value::Null,
                        Value::Null,
                        Value::Null,
                    ),
                    |inv| {
                        let (value, origin) = match inv.target {
                            PointerInvalidationTarget::Pointer(value) => {
                                (integer(value), Value::Null)
                            }
                            PointerInvalidationTarget::Origin(origin) => {
                                (Value::Null, integer(origin))
                            }
                        };
                        (
                            code(PointerInvalidationTargetTag::of(&inv.target)),
                            value,
                            origin,
                            code(inv.cause),
                            code(inv.strength),
                        )
                    },
                );
                self.rows.push(
                    Table::CleanupOwners,
                    vec![
                        integer(id),
                        index(n),
                        index(ordinal),
                        integer(owner.value),
                        pk,
                        pl,
                        pm,
                        code(owner.lifecycle),
                        target_kind,
                        value,
                        origin,
                        cause,
                        strength,
                        integer(owner.source),
                        integer(owner.evidence),
                    ],
                );
            }
        }
        for (p, projection) in chains.projections().iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            self.rows
                .push(Table::CleanupProjections, vec![integer(id), index(p)]);
            for (ordinal, cursor) in projection.iter().enumerate() {
                if self.rows.should_stop() {
                    return;
                }
                self.rows.push(
                    Table::CleanupProjectionMembers,
                    vec![
                        integer(id),
                        index(p),
                        index(ordinal),
                        index(cursor.node().index()),
                        index(cursor.ordinal()),
                    ],
                );
            }
        }
        for (a, anchor) in chains.anchors().iter().enumerate() {
            if self.rows.should_stop() {
                return;
            }
            self.rows.push(
                Table::CleanupAnchors,
                vec![
                    integer(id),
                    index(a),
                    integer(anchor.point),
                    node_id(anchor.segment.head),
                    node_id(anchor.segment.stop),
                    integer(anchor.destination),
                    code(anchor.destination_kind),
                    code(anchor.edge_kind),
                    integer(anchor.drop_offset),
                    integer(anchor.scope_end_offset),
                    integer(anchor.incomplete_offset),
                    integer(anchor.pointer_invalidation_offset),
                    anchor.projection.map_or(Value::Null, |p| index(p.index())),
                    code(anchor.purpose),
                ],
            );
        }
    }
}
