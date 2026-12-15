use super::{
    ExtensionCompatibility, ExtensionLimitValues, ExtensionLimits, SourceSpan, StableDigest,
    WorkspaceGeneration,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    fmt,
    io::{BufRead, Write},
};

const SCHEMA: &str = "1.0";

fn omission_causes_empty(causes: &[SemanticRelationOmissionCause]) -> bool {
    causes.is_empty()
}

/// Maximum number of semantic-gap reasons retained in one boundary summary.
///
/// This is deliberately a fixed contract limit rather than a caller budget:
/// the same frontier produces the same bounded explanation at every request
/// limit. When more reasons exist, [`SemanticGapReasonSummary::omitted_count`]
/// reports the exact number that could not be retained.
pub const MAX_RETAINED_SEMANTIC_GAP_REASONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticRelationKind {
    ControlFlow,
    Call,
    Return,
    ControlDependence,
    ValueDependence,
}

/// Relation direction. Only `Both` is currently served; directional traversal is tracked in #21604.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticDirection {
    Outgoing,
    Incoming,
    Both,
}

/// Only `Procedure` is served by semantic relations; `File` and `BoundedCalls`
/// are unsupported until #21604.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticRelationScope {
    Procedure,
    File,
    BoundedCalls { max_call_depth: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticSeed {
    Source { span: SourceSpan },
    StableNode { id: StableDigest },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticRelationLimits {
    pub max_seed_matches: u32,
    pub max_call_depth: u16,
    pub max_nodes: u32,
    pub max_edges: u32,
    pub max_boundaries: u32,
    pub max_diagnostics: u32,
    pub max_output_bytes: u64,
    pub max_materialized_files: u32,
    pub max_traversal_steps: u64,
    pub max_source_bytes: u64,
    pub max_value_definitions: u32,
    pub max_value_uses: u32,
    pub max_value_dependence_edges: u32,
}
impl SemanticRelationLimits {
    pub fn validate(self) -> Result<(), RelationCodecError> {
        if self.max_seed_matches == 0
            || self.max_call_depth == 0
            || self.max_nodes == 0
            || self.max_edges == 0
            || self.max_boundaries == 0
            || self.max_diagnostics == 0
            || self.max_output_bytes == 0
            || self.max_materialized_files == 0
            || self.max_traversal_steps == 0
            || self.max_source_bytes == 0
            || self.max_value_definitions == 0
            || self.max_value_uses == 0
            || self.max_value_dependence_edges == 0
        {
            return Err(RelationCodecError::new(
                "every semantic relation limit must be positive",
            ));
        }
        Ok(())
    }
}
impl From<ExtensionLimitValues> for SemanticRelationLimits {
    fn from(v: ExtensionLimitValues) -> Self {
        Self {
            max_seed_matches: v.result_items,
            max_call_depth: v.call_depth,
            max_nodes: v.semantic_nodes,
            max_edges: v.semantic_edges,
            max_boundaries: v.diagnostics,
            max_diagnostics: v.diagnostics,
            max_output_bytes: v.result_bytes,
            max_materialized_files: v.semantic_files,
            max_traversal_steps: v.traversal_steps,
            max_source_bytes: v.source_bytes,
            max_value_definitions: v.semantic_nodes,
            max_value_uses: v.semantic_nodes,
            max_value_dependence_edges: v.semantic_edges,
        }
    }
}

/// A relation request. The current projection serves `Procedure` with `Both`
/// direction; other scopes and directions return unsupported (see #21604).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticRelationRequest {
    pub schema_version: Box<str>,
    pub compatibility: ExtensionCompatibility,
    pub expected_generation: WorkspaceGeneration,
    pub seeds: Box<[SemanticSeed]>,
    pub scope: SemanticRelationScope,
    pub relations: Box<[SemanticRelationKind]>,
    pub direction: SemanticDirection,
    pub limits: SemanticRelationLimits,
}
impl SemanticRelationRequest {
    pub fn new(
        expected_generation: WorkspaceGeneration,
        seeds: Vec<SemanticSeed>,
        scope: SemanticRelationScope,
        relations: Vec<SemanticRelationKind>,
        direction: SemanticDirection,
        limits: SemanticRelationLimits,
    ) -> Result<Self, RelationCodecError> {
        let request = Self {
            schema_version: SCHEMA.into(),
            compatibility: ExtensionCompatibility::default(),
            expected_generation,
            seeds: seeds.into_boxed_slice(),
            scope,
            relations: relations.into_boxed_slice(),
            direction,
            limits,
        };
        request.validate()?;
        Ok(request)
    }
    /// Requests the complete procedure graph in both directions.
    pub fn from_source(
        expected_generation: WorkspaceGeneration,
        span: SourceSpan,
        limits: ExtensionLimits,
    ) -> Result<Self, RelationCodecError> {
        Self::new(
            expected_generation,
            vec![SemanticSeed::Source { span }],
            SemanticRelationScope::Procedure,
            vec![SemanticRelationKind::ControlFlow],
            SemanticDirection::Both,
            limits.values().into(),
        )
    }
    pub fn validate(&self) -> Result<(), RelationCodecError> {
        if self.schema_version.as_ref() != SCHEMA {
            return Err(RelationCodecError::new(
                "unsupported semantic relation schema version",
            ));
        }
        if self.seeds.is_empty() || self.relations.is_empty() {
            return Err(RelationCodecError::new(
                "seeds and relations must be nonempty",
            ));
        }
        self.limits.validate()?;
        if matches!(
            self.scope,
            SemanticRelationScope::BoundedCalls { max_call_depth: 0 }
        ) {
            return Err(RelationCodecError::new(
                "bounded call depth must be positive",
            ));
        }
        for seed in &self.seeds {
            if let SemanticSeed::Source { span } = seed {
                span.validate().map_err(RelationCodecError::new)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticProof {
    Proven,
    Unproven { reason: Box<str> },
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticRelationCompleteness {
    Complete,
    Partial { reason: Box<str> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticEvidence {
    pub kind: Box<str>,
    pub mappings: Box<[SourceSpan]>,
    pub proof: SemanticProof,
    pub completeness: SemanticRelationCompleteness,
}

/// One source-backed explanation for a value-flow semantic frontier.
///
/// The labels are extension-owned strings so this public contract does not
/// expose analyzer arenas, handles, or storage identifiers. `span` is the
/// gap's direct source mapping; `evidence` carries its proof status,
/// completeness, and every additional source mapping available for the gap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticGapReason {
    pub capability: Box<str>,
    pub kind: Box<str>,
    pub impacts: Box<[Box<str>]>,
    pub subject: Box<str>,
    pub detail: Box<str>,
    pub span: SourceSpan,
    pub evidence: SemanticEvidence,
}
impl SemanticGapReason {
    pub fn validate(&self) -> Result<(), RelationCodecError> {
        for value in [
            &self.capability,
            &self.kind,
            &self.subject,
            &self.detail,
            &self.evidence.kind,
        ] {
            if value.is_empty() {
                return Err(RelationCodecError::new(
                    "semantic gap reason labels and detail must be nonempty",
                ));
            }
        }
        if self.impacts.is_empty() || self.impacts.iter().any(|impact| impact.is_empty()) {
            return Err(RelationCodecError::new(
                "semantic gap reason impacts must be nonempty",
            ));
        }
        self.span.validate().map_err(RelationCodecError::new)?;
        for mapping in &self.evidence.mappings {
            mapping.validate().map_err(RelationCodecError::new)?;
        }
        if let SemanticProof::Unproven { reason } = &self.evidence.proof
            && reason.is_empty()
        {
            return Err(RelationCodecError::new(
                "unproven semantic gap evidence requires a reason",
            ));
        }
        if let SemanticRelationCompleteness::Partial { reason } = &self.evidence.completeness
            && reason.is_empty()
        {
            return Err(RelationCodecError::new(
                "partial semantic gap evidence requires a reason",
            ));
        }
        Ok(())
    }
}

/// A deterministic, bounded collection of retained semantic-gap reasons.
///
/// `new` sorts the reasons using the canonical extension order and retains at
/// most [`MAX_RETAINED_SEMANTIC_GAP_REASONS`] entries. A summary must contain
/// at least one retained reason.
///
/// In an extension query response, this summary describes the selected
/// semantic frontier, independently of the caller's relation-traversal
/// budgets. For the same workspace generation, seed, relation set, and
/// direction, changing enforced limits such as `max_nodes`, `max_edges`, or
/// `max_traversal_steps` can change the snapshot's completion without changing
/// this summary. [`Self::truncated`] reports only
/// whether the fixed reason-retention limit omitted reasons; it does not report
/// whether relation traversal completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticGapReasonSummary {
    pub reasons: Box<[SemanticGapReason]>,
    /// Whether the fixed reason-retention limit omitted one or more semantic
    /// gap reasons.
    ///
    /// This flag is true exactly when [`Self::omitted_count`] is nonzero. It is
    /// independent of relation-traversal completion: inspect
    /// [`SemanticRelationSnapshot::status`] and budget boundary kinds to learn
    /// whether an enforced caller-supplied limit stopped the query.
    pub truncated: bool,
    pub omitted_count: u64,
}
impl SemanticGapReasonSummary {
    pub fn new(mut reasons: Vec<SemanticGapReason>) -> Result<Self, RelationCodecError> {
        reasons.sort_by(compare_gap_reasons);
        let omitted_count = reasons
            .len()
            .saturating_sub(MAX_RETAINED_SEMANTIC_GAP_REASONS);
        reasons.truncate(MAX_RETAINED_SEMANTIC_GAP_REASONS);
        let summary = Self {
            reasons: reasons.into_boxed_slice(),
            truncated: omitted_count != 0,
            omitted_count: omitted_count as u64,
        };
        summary.validate()?;
        Ok(summary)
    }

    pub fn validate(&self) -> Result<(), RelationCodecError> {
        if self.reasons.is_empty() {
            return Err(RelationCodecError::new(
                "semantic gap reason summary must retain at least one reason",
            ));
        }
        if self.reasons.len() > MAX_RETAINED_SEMANTIC_GAP_REASONS {
            return Err(RelationCodecError::new(
                "semantic gap reason summary exceeds the retention limit",
            ));
        }
        if self.truncated != (self.omitted_count != 0) {
            return Err(RelationCodecError::new(
                "semantic gap reason truncation does not match omitted count",
            ));
        }
        for reason in &self.reasons {
            reason.validate()?;
        }
        if self
            .reasons
            .windows(2)
            .any(|pair| compare_gap_reasons(&pair[0], &pair[1]) == Ordering::Greater)
        {
            return Err(RelationCodecError::new(
                "semantic gap reasons must be in canonical order",
            ));
        }
        Ok(())
    }
}

fn compare_gap_reasons(left: &SemanticGapReason, right: &SemanticGapReason) -> Ordering {
    left.capability
        .cmp(&right.capability)
        .then_with(|| left.kind.cmp(&right.kind))
        .then_with(|| left.impacts.cmp(&right.impacts))
        .then_with(|| left.subject.cmp(&right.subject))
        .then_with(|| compare_source_spans(&left.span, &right.span))
        .then_with(|| left.detail.cmp(&right.detail))
        .then_with(|| left.evidence.kind.cmp(&right.evidence.kind))
        .then_with(|| compare_source_span_slices(&left.evidence.mappings, &right.evidence.mappings))
        .then_with(|| left.evidence.proof.cmp(&right.evidence.proof))
        .then_with(|| left.evidence.completeness.cmp(&right.evidence.completeness))
}

fn compare_source_spans(left: &SourceSpan, right: &SourceSpan) -> Ordering {
    (&left.path, left.start_utf8_byte, left.end_utf8_byte).cmp(&(
        &right.path,
        right.start_utf8_byte,
        right.end_utf8_byte,
    ))
}

fn compare_source_span_slices(left: &[SourceSpan], right: &[SourceSpan]) -> Ordering {
    left.iter()
        .zip(right)
        .map(|(left, right)| compare_source_spans(left, right))
        .find(|ordering| *ordering != Ordering::Equal)
        .unwrap_or_else(|| left.len().cmp(&right.len()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticNodeOccurrence {
    /// Response-local dense index. Valid only inside this snapshot; never
    /// persist it and never join on it across responses.
    pub local_id: u32,
    /// Persistable identity of the node, anchored (like a policy finding id)
    /// on the workspace-relative path, the enclosing declaration's stable
    /// name, the hash of the exact source bytes the node denotes, and the
    /// node's occurrence ordinal among byte-identical siblings under the same
    /// owner. No workspace generation, no absolute byte offsets and no
    /// absolute path participate, so an edit elsewhere in the file, an edit to
    /// an unrelated file, or a relocated checkout leave the id unchanged.
    ///
    /// Editing the denoted bytes, renaming the enclosing declaration, or
    /// moving the file *does* change the id: an id that still matches is
    /// evidence the node still denotes the same text, never a silent alias for
    /// changed source. Ids are therefore safe to persist and join across
    /// revisions, but a disappeared id means "changed or gone", not "gone".
    pub stable_id: StableDigest,
    pub call_context: Box<[StableDigest]>,
    pub span: SourceSpan,
    pub role: Box<str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueOccurrenceRole {
    Definition,
    Use,
    Observation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueObservationPhase {
    BeforeEffects,
    AfterEffects,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StableValueCarrier {
    pub digest: StableDigest,
    pub projection: Box<str>,
}
impl StableValueCarrier {
    /// Build a carrier whose digest is bound to the exact projection text at
    /// the construction point, so a mismatched digest cannot be persisted.
    pub fn new(projection: &str) -> Result<Self, RelationCodecError> {
        Ok(Self {
            digest: value_carrier_digest(projection)?,
            projection: projection.into(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueOccurrence {
    pub node: u32,
    pub carrier: StableValueCarrier,
    pub role: ValueOccurrenceRole,
    pub phase: ValueObservationPhase,
    pub event_ordinal: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueDependenceSubtype {
    Assignment,
    OwnershipUnknown,
    Parameter,
    Receiver,
    NormalReturn,
    ExceptionalReturn,
    Allocation,
    FieldStore,
    FieldLoad,
    IndexStore,
    IndexLoad,
    StaticStore,
    StaticLoad,
    Capture,
    CallArgument,
    CallReceiver,
    CallResult,
    SummaryTransfer,
    Merge,
    LanguageDefined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueDependenceMayStatus {
    Proven,
    Unproven,
}

/// Why a value-dependence edge's transfer creates a distinct identity.
///
/// Every kind gives the target its own storage/object identity while the
/// edge itself still carries ordinary value dependence on the source. No
/// kind implies storage aliasing: access-path and heap walks must stop at a
/// transfer rather than read it as an alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValueTransferKind {
    /// The value is duplicated; the source is unaffected.
    Copy,
    /// A whole aggregate value is copied into independent element storage.
    /// The copied element contents are not carried by this edge.
    AggregateCopy,
    /// The value (and, where the language defines it, ownership) moves to
    /// the target and the source stops holding it.
    Move { invalidation: ValueMoveInvalidation },
    /// The target holds a converted form of the source's value.
    Conversion {
        preservation: ValueConversionPreservation,
    },
    /// The source value is wrapped into a distinct container object.
    Boxing,
    /// The contained value is extracted out of a container object.
    Unboxing,
}

/// What a move leaves behind in the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueMoveInvalidation {
    /// The source no longer holds the relevant value after the transfer.
    Invalidated,
    /// The producer cannot state what the source holds afterward. The edge's
    /// own proof and completeness must not claim proven, complete knowledge.
    Unknown,
}

/// Whether a conversion preserves the relevant value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueConversionPreservation {
    /// The target holds the identical value in an identical representation.
    Identity,
    /// The representation changes but the relevant value is preserved.
    Preserving,
    /// The relevant value is not preserved (narrowing, lossy,
    /// reinterpreting).
    Changing,
}

/// The exact operation shape the producer selected for a transfer.
///
/// The callable identity of a call-site operation is deliberately not
/// duplicated here: a stable digest names the exact call occurrence, its span
/// locates that occurrence in source, and dispatch facts for the occurrence
/// are their own query. There is no name-based or display-string form of
/// operation identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValueTransferOperation {
    /// No distinct operation runs (a trivial or bitwise transfer).
    None,
    /// The selected operation is the procedure invoked at this call site.
    CallSite {
        /// Durable identity of the exact call occurrence. The selected
        /// callable remains owned by the dispatch relation for this site.
        id: StableDigest,
        span: SourceSpan,
    },
    /// Resolver-proven conversion provenance for one actual/formal argument
    /// pair. This digest identifies the complete conversion witness and does
    /// not identify a callee invocation.
    CallArgumentConversion { id: StableDigest },
    /// Adapter-proven provenance for one adaptation between a declared value
    /// type and the runtime carrier the platform uses for it. The digest
    /// identifies the complete witness -- adapting declaration, carrying
    /// member, direction, and the boundary rule that forced the adaptation --
    /// and does not identify a callee invocation.
    ValueCarrierAdaptation { id: StableDigest },
    /// An operation runs but was not selected exactly. The edge's own proof
    /// and completeness must not claim proven, complete knowledge.
    Unknown,
}

/// The identity-separating transfer one value-dependence edge carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueTransfer {
    pub kind: ValueTransferKind,
    pub operation: ValueTransferOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticRelationDetail {
    Generic,
    ValueDependence {
        subtypes: Box<[ValueDependenceSubtype]>,
        source: ValueOccurrence,
        target: ValueOccurrence,
        may: ValueDependenceMayStatus,
        /// Exact transfer semantics when the edge was projected from an
        /// identity-separating by-value transfer. Ordinary dependencies
        /// carry `None`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transfer: Option<ValueTransfer>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticRelationEdge {
    pub source: u32,
    pub target: u32,
    pub kind: SemanticRelationKind,
    pub subtype: Option<Box<str>>,
    pub detail: SemanticRelationDetail,
    pub proof: SemanticProof,
    pub completeness: SemanticRelationCompleteness,
    pub evidence: Box<[SemanticEvidence]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticRelationBoundaryKind {
    DispatchGap,
    MissingSemantics,
    UnsupportedRelation,
    AmbiguousSeed,
    Cancelled,
    CallDepthLimit,
    NodeLimit,
    EdgeLimit,
    BoundaryLimit,
    DiagnosticLimit,
    OutputByteLimit,
    SemanticWorkLimit,
    MaterializedFileLimit,
    TraversalStepLimit,
    UnavailableContinuation,
    NonExitingRegion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticRelationOmissionCause {
    UntransportedReturnMember,
    RecapturedCaptureSlot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticRelationBoundary {
    pub kind: SemanticRelationBoundaryKind,
    pub at: Option<u32>,
    pub relations: Box<[SemanticRelationKind]>,
    pub message: Box<str>,
    pub evidence: Box<[SemanticEvidence]>,
    /// Known causes for relations omitted from this boundary's relation set.
    #[serde(default, skip_serializing_if = "omission_causes_empty")]
    pub omission_causes: Box<[SemanticRelationOmissionCause]>,
    /// Source-backed explanations are meaningful only for a missing-semantic
    /// frontier. Other boundary kinds leave this optional field absent.
    ///
    /// The summary is a property of the selected semantic frontier, not of how
    /// far the bounded relation traversal completed. For the same semantic
    /// generation, seed, scope, relation set, and direction, changing an
    /// enforced node, edge, or traversal-step limit can change the snapshot
    /// status and retained graph while leaving this value unchanged. A summary
    /// whose [`SemanticGapReasonSummary::truncated`] flag is set exceeded the
    /// fixed reason-retention limit; that flag never means the relation
    /// traversal itself was truncated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_summary: Option<SemanticGapReasonSummary>,
}

impl SemanticRelationBoundaryKind {
    /// Whether this boundary exists because a caller-supplied budget stopped
    /// the derivation, as opposed to analysis reaching a genuine edge of what
    /// it can know.
    ///
    /// The distinction is the whole of issue #2412: a budget boundary is an
    /// invitation to ask again with a larger limit, while a frontier boundary
    /// is the same answer at every budget. Callers that only want to know
    /// "would more budget help?" read this rather than matching every kind.
    pub const fn is_budget(self) -> bool {
        match self {
            Self::CallDepthLimit
            | Self::NodeLimit
            | Self::EdgeLimit
            | Self::BoundaryLimit
            | Self::DiagnosticLimit
            | Self::OutputByteLimit
            | Self::SemanticWorkLimit
            | Self::MaterializedFileLimit
            | Self::TraversalStepLimit => true,
            Self::DispatchGap
            | Self::MissingSemantics
            | Self::UnsupportedRelation
            | Self::AmbiguousSeed
            | Self::Cancelled
            | Self::UnavailableContinuation
            | Self::NonExitingRegion => false,
        }
    }
}

/// How far the derivation got, and — when it stopped short — *why* (#2412).
///
/// Frontier-bounded and budget-bounded are deliberately distinct states rather
/// than one `Partial`: conflating them made every procedure that reaches any
/// analysis frontier report as budget-truncated, so raising every budget
/// thirtyfold produced byte-identical output with the same truncation flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticRelationStatus {
    /// Every requested relation was derived, and no boundary of either kind
    /// was reached. The only status from which an empty edge set is an
    /// authoritative absence claim.
    Complete,
    /// Analysis reached a genuine edge of what it can know (a region with no
    /// path to a procedure exit, a dispatch gap, non-exhaustive value-flow
    /// candidate coverage, ...) while every caller budget still had room.
    /// Raising the budgets returns exactly this answer again.
    FrontierBounded,
    /// A caller-supplied budget stopped the derivation. The snapshot's
    /// boundaries name every exhausted dimension; asking again with a larger
    /// limit can return more.
    ///
    /// Takes precedence over [`Self::FrontierBounded`] when both occurred,
    /// because it is the actionable one — the frontier boundaries stay
    /// enumerable in `boundaries` either way.
    BudgetBounded,
    Unsupported,
    Cancelled,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum BoundaryStatusError {
    CompleteWithBoundaries,
    BudgetWithoutBudgetBoundary,
    FrontierWithoutAnalysisOnlyBoundaries,
}

pub(super) fn validate_completion_boundaries(
    status: SemanticRelationStatus,
    boundaries: impl Iterator<Item = bool>,
) -> Result<(), BoundaryStatusError> {
    let mut has_boundaries = false;
    let mut has_budget_boundary = false;
    for is_budget in boundaries {
        has_boundaries = true;
        has_budget_boundary |= is_budget;
    }
    match status {
        SemanticRelationStatus::Complete if has_boundaries => {
            Err(BoundaryStatusError::CompleteWithBoundaries)
        }
        SemanticRelationStatus::BudgetBounded if !has_budget_boundary => {
            Err(BoundaryStatusError::BudgetWithoutBudgetBoundary)
        }
        SemanticRelationStatus::FrontierBounded if has_budget_boundary || !has_boundaries => {
            Err(BoundaryStatusError::FrontierWithoutAnalysisOnlyBoundaries)
        }
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticRelationSnapshot {
    pub schema_version: Box<str>,
    pub generation: WorkspaceGeneration,
    pub request_digest: StableDigest,
    pub status: SemanticRelationStatus,
    pub nodes: Box<[SemanticNodeOccurrence]>,
    pub edges: Box<[SemanticRelationEdge]>,
    pub boundaries: Box<[SemanticRelationBoundary]>,
    pub snapshot_digest: StableDigest,
}
impl SemanticRelationSnapshot {
    pub fn try_new(
        generation: WorkspaceGeneration,
        request_digest: StableDigest,
        status: SemanticRelationStatus,
        mut nodes: Vec<SemanticNodeOccurrence>,
        mut edges: Vec<SemanticRelationEdge>,
        mut boundaries: Vec<SemanticRelationBoundary>,
    ) -> Result<Self, RelationCodecError> {
        let old_ids = nodes
            .iter()
            .map(|node| (node.local_id, node.stable_id.clone()))
            .collect::<std::collections::BTreeMap<_, _>>();
        if old_ids.len() != nodes.len() {
            return Err(RelationCodecError::new("duplicate input node local ID"));
        }
        nodes.sort_by(|a, b| {
            (&a.stable_id, &a.call_context, a.span.start_utf8_byte).cmp(&(
                &b.stable_id,
                &b.call_context,
                b.span.start_utf8_byte,
            ))
        });
        for (index, node) in nodes.iter_mut().enumerate() {
            node.local_id =
                u32::try_from(index).map_err(|_| RelationCodecError::new("too many nodes"))?;
        }
        let canonical_ids = nodes
            .iter()
            .map(|node| node.stable_id.clone())
            .enumerate()
            .map(|(index, stable_id)| (stable_id, index as u32))
            .collect::<std::collections::BTreeMap<_, _>>();
        for edge in &mut edges {
            edge.source = old_ids
                .get(&edge.source)
                .and_then(|id| canonical_ids.get(id))
                .copied()
                .ok_or_else(|| RelationCodecError::new("dangling input edge source"))?;
            edge.target = old_ids
                .get(&edge.target)
                .and_then(|id| canonical_ids.get(id))
                .copied()
                .ok_or_else(|| RelationCodecError::new("dangling input edge target"))?;
            if let SemanticRelationDetail::ValueDependence { source, target, .. } = &mut edge.detail
            {
                source.node = edge.source;
                target.node = edge.target;
            }
        }
        edges.sort_by(|a, b| {
            (a.kind, &a.subtype, a.source, a.target).cmp(&(b.kind, &b.subtype, b.source, b.target))
        });
        for boundary in &mut boundaries {
            let mut causes = std::mem::take(&mut boundary.omission_causes).into_vec();
            causes.sort_unstable();
            causes.dedup();
            boundary.omission_causes = causes.into_boxed_slice();
        }
        boundaries.sort_by_key(|b| (b.kind, b.at));
        let zero = StableDigest::parse("0".repeat(64)).expect("valid digest");
        let mut snapshot = Self {
            schema_version: SCHEMA.into(),
            generation,
            request_digest,
            status,
            nodes: nodes.into_boxed_slice(),
            edges: edges.into_boxed_slice(),
            boundaries: boundaries.into_boxed_slice(),
            snapshot_digest: zero,
        };
        snapshot.validate()?;
        snapshot.snapshot_digest = snapshot_digest(&snapshot)?;
        Ok(snapshot)
    }
    pub fn validate(&self) -> Result<(), RelationCodecError> {
        if self.schema_version.as_ref() != SCHEMA {
            return Err(RelationCodecError::new(
                "unsupported semantic relation schema version",
            ));
        }
        for (index, node) in self.nodes.iter().enumerate() {
            if node.local_id as usize != index {
                return Err(RelationCodecError::new("local IDs must be contiguous"));
            }
            node.span.validate().map_err(RelationCodecError::new)?;
        }
        for edge in &self.edges {
            if edge.source as usize >= self.nodes.len() || edge.target as usize >= self.nodes.len()
            {
                return Err(RelationCodecError::new("dangling edge endpoint"));
            }
            if edge.evidence.is_empty() {
                return Err(RelationCodecError::new("edge evidence must be nonempty"));
            }
            if let SemanticRelationDetail::ValueDependence {
                subtypes,
                source,
                target,
                transfer,
                ..
            } = &edge.detail
            {
                if edge.kind != SemanticRelationKind::ValueDependence || subtypes.is_empty() {
                    return Err(RelationCodecError::new(
                        "value dependence requires a nonempty subtype chain",
                    ));
                }
                if source.node != edge.source || target.node != edge.target {
                    return Err(RelationCodecError::new(
                        "value occurrence aliases must match edge endpoints",
                    ));
                }
                for carrier in [&source.carrier, &target.carrier] {
                    if carrier.digest != value_carrier_digest(&carrier.projection)? {
                        return Err(RelationCodecError::new("value carrier digest mismatch"));
                    }
                }
                if let Some(transfer) = transfer {
                    if subtypes.as_ref() != [ValueDependenceSubtype::Assignment] {
                        return Err(RelationCodecError::new(
                            "transfer metadata requires an assignment value dependence",
                        ));
                    }
                    if let ValueTransferOperation::CallSite { span, .. } = &transfer.operation {
                        span.validate().map_err(RelationCodecError::new)?;
                    }
                }
            } else if edge.kind == SemanticRelationKind::ValueDependence {
                return Err(RelationCodecError::new(
                    "value dependence edge requires value detail",
                ));
            }
        }
        for boundary in &self.boundaries {
            if boundary.reason_summary.is_some()
                && boundary.kind != SemanticRelationBoundaryKind::MissingSemantics
            {
                return Err(RelationCodecError::new(
                    "semantic gap reason summaries require a missing-semantics boundary",
                ));
            }
            if let Some(summary) = &boundary.reason_summary {
                summary.validate()?;
            }
        }
        validate_completion_boundaries(
            self.status,
            self.boundaries
                .iter()
                .map(|boundary| boundary.kind.is_budget()),
        )
        .map_err(|error| {
            RelationCodecError::new(match error {
                BoundaryStatusError::CompleteWithBoundaries => {
                    "complete snapshots cannot contain boundaries"
                }
                BoundaryStatusError::BudgetWithoutBudgetBoundary => {
                    "budget-bounded snapshots must name the exhausted dimension"
                }
                BoundaryStatusError::FrontierWithoutAnalysisOnlyBoundaries => {
                    "frontier-bounded snapshots must carry only analysis boundaries"
                }
            })
        })?;
        Ok(())
    }
    /// Whether an empty edge set is a claim that no such edge exists.
    ///
    /// Only [`SemanticRelationStatus::Complete`] qualifies: a snapshot that
    /// stopped at a frontier or ran out of budget has not looked everywhere,
    /// and neither bounded state may be read as proof of absence.
    pub fn authoritative_absence(&self) -> bool {
        self.status == SemanticRelationStatus::Complete && self.edges.is_empty()
    }
}

pub(crate) fn value_carrier_digest(projection: &str) -> Result<StableDigest, RelationCodecError> {
    let mut hasher = Sha256::new();
    hasher.update(b"brokk-bifrost-extension-value-carrier-v1\0");
    hasher.update(projection.as_bytes());
    StableDigest::parse(
        brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
            &hasher.finalize().into(),
        ),
    )
    .map_err(RelationCodecError::new)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationCodecError(Box<str>);
impl RelationCodecError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into().into_boxed_str())
    }
}
impl fmt::Display for RelationCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        super::fmt_text(&self.0, f)
    }
}
impl std::error::Error for RelationCodecError {}

pub fn encode_relation_request_json(
    value: &SemanticRelationRequest,
) -> Result<Vec<u8>, RelationCodecError> {
    value.validate()?;
    canonical_bytes(value)
}
pub fn decode_relation_request_json(
    bytes: &[u8],
) -> Result<SemanticRelationRequest, RelationCodecError> {
    let value: SemanticRelationRequest = decode(bytes)?;
    value.validate()?;
    Ok(value)
}
pub fn encode_relation_snapshot_json(
    value: &SemanticRelationSnapshot,
) -> Result<Vec<u8>, RelationCodecError> {
    value.validate()?;
    canonical_bytes(value)
}
pub fn decode_relation_snapshot_json(
    bytes: &[u8],
) -> Result<SemanticRelationSnapshot, RelationCodecError> {
    decode_snapshot_json(
        bytes,
        |value: &SemanticRelationSnapshot| value.validate().map_err(|error| error.to_string()),
        |value| snapshot_digest(value).map_err(|error| error.to_string()),
        |value, digest| value.snapshot_digest == *digest,
        "snapshot digest mismatch",
    )
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
enum Record {
    Header {
        schema_version: Box<str>,
        generation: WorkspaceGeneration,
        request_digest: StableDigest,
        status: SemanticRelationStatus,
    },
    Node {
        node: SemanticNodeOccurrence,
    },
    Edge {
        edge: SemanticRelationEdge,
    },
    Boundary {
        boundary: SemanticRelationBoundary,
    },
    Summary {
        nodes: u64,
        edges: u64,
        boundaries: u64,
        snapshot_digest: StableDigest,
    },
}
pub fn write_relation_snapshot_jsonl(
    value: &SemanticRelationSnapshot,
    mut writer: impl Write,
) -> Result<(), RelationCodecError> {
    value.validate()?;
    let mut records = vec![Record::Header {
        schema_version: value.schema_version.clone(),
        generation: value.generation.clone(),
        request_digest: value.request_digest.clone(),
        status: value.status,
    }];
    records.extend(
        value
            .nodes
            .iter()
            .cloned()
            .map(|node| Record::Node { node }),
    );
    records.extend(
        value
            .edges
            .iter()
            .cloned()
            .map(|edge| Record::Edge { edge }),
    );
    records.extend(
        value
            .boundaries
            .iter()
            .cloned()
            .map(|boundary| Record::Boundary { boundary }),
    );
    records.push(Record::Summary {
        nodes: value.nodes.len() as u64,
        edges: value.edges.len() as u64,
        boundaries: value.boundaries.len() as u64,
        snapshot_digest: value.snapshot_digest.clone(),
    });
    for record in records {
        writer
            .write_all(&canonical_bytes(&record)?)
            .map_err(|e| RelationCodecError::new(e.to_string()))?;
    }
    Ok(())
}
pub fn read_relation_snapshot_jsonl(
    reader: impl BufRead,
) -> Result<SemanticRelationSnapshot, RelationCodecError> {
    let mut header = None;
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut boundaries = Vec::new();
    let mut summary = None;
    for line in reader.lines() {
        match decode::<Record>(
            line.map_err(|e| RelationCodecError::new(e.to_string()))?
                .as_bytes(),
        )? {
            Record::Header {
                schema_version,
                generation,
                request_digest,
                status,
            } if header.is_none() => {
                header = Some((schema_version, generation, request_digest, status))
            }
            Record::Node { node } => nodes.push(node),
            Record::Edge { edge } => edges.push(edge),
            Record::Boundary { boundary } => boundaries.push(boundary),
            Record::Summary {
                nodes,
                edges,
                boundaries,
                snapshot_digest,
            } => summary = Some((nodes, edges, boundaries, snapshot_digest)),
            _ => return Err(RelationCodecError::new("invalid JSONL record order")),
        }
    }
    let (schema_version, generation, request_digest, status) =
        header.ok_or_else(|| RelationCodecError::new("missing JSONL header"))?;
    let (nc, ec, bc, snapshot_digest) =
        summary.ok_or_else(|| RelationCodecError::new("missing JSONL summary"))?;
    if (nc, ec, bc)
        != (
            nodes.len() as u64,
            edges.len() as u64,
            boundaries.len() as u64,
        )
    {
        return Err(RelationCodecError::new("JSONL count mismatch"));
    }
    let value = SemanticRelationSnapshot {
        schema_version,
        generation,
        request_digest,
        status,
        nodes: nodes.into_boxed_slice(),
        edges: edges.into_boxed_slice(),
        boundaries: boundaries.into_boxed_slice(),
        snapshot_digest,
    };
    decode_relation_snapshot_json(&encode_relation_snapshot_json(&value)?)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, RelationCodecError> {
    decode_json(bytes)
}
/// Strict JSON decode shared by every extension wire contract.
pub(crate) fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, RelationCodecError> {
    serde_json::from_slice(bytes).map_err(|e| RelationCodecError::new(e.to_string()))
}
pub(super) fn decode_snapshot_json<T: DeserializeOwned>(
    bytes: &[u8],
    validate: impl FnOnce(&T) -> Result<(), String>,
    digest: impl FnOnce(&T) -> Result<StableDigest, String>,
    digest_matches: impl FnOnce(&T, &StableDigest) -> bool,
    mismatch: &'static str,
) -> Result<T, RelationCodecError> {
    let value = decode_json(bytes)?;
    validate(&value).map_err(RelationCodecError::new)?;
    let digest = digest(&value).map_err(RelationCodecError::new)?;
    if !digest_matches(&value, &digest) {
        return Err(RelationCodecError::new(mismatch));
    }
    Ok(value)
}
/// Canonical (key-sorted, newline-terminated) JSON bytes, shared by every
/// extension wire contract so their digests are derived the same way.
pub(crate) fn canonical_bytes(value: &impl Serialize) -> Result<Vec<u8>, RelationCodecError> {
    super::codec::canonical_json_bytes(value)
        .map_err(|error| RelationCodecError::new(error.to_string()))
}
fn snapshot_digest(value: &SemanticRelationSnapshot) -> Result<StableDigest, RelationCodecError> {
    let mut json =
        serde_json::to_value(value).map_err(|e| RelationCodecError::new(e.to_string()))?;
    json.as_object_mut()
        .expect("object")
        .remove("snapshot_digest");
    Ok(StableDigest::sha256(&canonical_bytes(&json)?))
}
pub(crate) fn request_digest(
    value: &SemanticRelationRequest,
) -> Result<StableDigest, RelationCodecError> {
    Ok(StableDigest::sha256(&encode_relation_request_json(value)?))
}
