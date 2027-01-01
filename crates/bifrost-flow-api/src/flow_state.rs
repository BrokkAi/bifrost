//! Flow-state contract values: state events, flow relations, completeness
//! accounts, and proof answers.
//!
//! The derivation that produces them stays in `brokk-bifrost-flow`.
//!
//! The constrained-value vocabulary the rows carry -- [`StateEventClass`],
//! [`FlowSubjectKind`], [`FlowRelation`], [`FlowCertainty`], [`FlowStateAxis`]
//! -- is `brokk-bifrost-core`'s, because the RQL registries that spell those
//! same values live below this crate and must not own a second spelling table.

use brokk_bifrost_analysis::analyzer::semantic::{
    ControlEdgeId, LengthDelimitedDigest, ProcedureHandle, ProcedureId, ProcedureInterpretation,
    ProgramPointHandle, ProgramPointId, PropertyReachingIncompleteReason, SemanticCapability,
    SemanticGapId, SemanticGapKind, SemanticProcedureReference, SourceMappingId, SourceSpan,
    StableDigest, ValueId,
};
use brokk_bifrost_analysis::analyzer::{ProjectFile, Range};

pub use brokk_bifrost_core::analyzer::structural::flow_state::{
    ALL_FLOW_STATE_AXES as FLOW_STATE_AXES, FlowCertainty, FlowRelation, FlowStateAxis,
    FlowSubjectKind, StateEventClass, StateEventReadCause,
};

///
/// Mount-free by construction: the artifact contributes its public
/// fingerprint, never the `SemanticArtifactKey` that folds the workspace
/// mount, so the same content analyzed at two roots -- a head workspace and a
/// base revision exported to a temporary directory -- yields the same id. This
/// is the identity every rendered semantic row publishes, and it lives here,
/// below the RQL crate, because the concurrency engine names procedures in the
/// canonical locations it publishes and cannot reach a wire id defined above
/// it.
pub fn procedure_wire_id(handle: &ProcedureHandle) -> String {
    procedure_public_digest(handle).to_string()
}

/// Stable binary form of [`procedure_wire_id`].
///
/// Persisted result keys use the digest directly so they share the exact
/// mount-independent artifact and structured-locator identity used by public
/// semantic rows without decoding a rendered identifier.
pub fn procedure_public_digest(handle: &ProcedureHandle) -> StableDigest {
    let base = SemanticProcedureReference::public_digest_for(
        handle.artifact().key(),
        handle.semantics().locator(),
    );
    let alternate = |domain: &'static [u8]| {
        let mut digest = LengthDelimitedDigest::new(domain);
        digest.push(base.as_bytes());
        digest.finish()
    };
    match handle.interpretation() {
        ProcedureInterpretation::Base => base,
        ProcedureInterpretation::CandidateAlternate => {
            alternate(b"bifrost-code-query-procedure-candidate-alternate-v1")
        }
        ProcedureInterpretation::ExecutableAlternate => {
            alternate(b"bifrost-code-query-procedure-executable-v1")
        }
    }
}

/// Stable content-scoped identity for one semantic program point.
pub fn program_point_wire_id(handle: &ProgramPointHandle) -> String {
    let procedure = handle.procedure();
    let point = procedure
        .semantics()
        .point(handle.id())
        .expect("validated program-point handle resolves in its procedure");
    let mapping = procedure
        .semantics()
        .source_mapping(point.source)
        .expect("validated program point has a source mapping");
    let mut digest = LengthDelimitedDigest::new(b"bifrost-code-query-semantic-wire-id-v2");
    match procedure.interpretation() {
        ProcedureInterpretation::Base => {}
        ProcedureInterpretation::CandidateAlternate => {
            digest.push(b"candidate-alternate");
        }
        ProcedureInterpretation::ExecutableAlternate => {
            digest.push(b"executable-alternate");
        }
    }
    digest.push(procedure.artifact().key().public_fingerprint().as_bytes());
    digest.push(b"program_point");
    procedure
        .semantics()
        .locator()
        .push_stable_identity(&mut digest);
    digest.push(&handle.id().get().to_le_bytes());
    mapping.locator.push_stable_identity(&mut digest);
    let semantics = procedure.semantics();
    let boundary = if handle.id() == semantics.entry_point() {
        "entry"
    } else if handle.id() == semantics.normal_exit_point() {
        "normal_exit"
    } else if handle.id() == semantics.exceptional_exit_point() {
        "exceptional_exit"
    } else {
        "ordinary"
    };
    digest.push(boundary.as_bytes());
    digest.finish().to_string()
}

/// What a state event is about.
///
/// A binding is one lowered value of a binding kind (local, parameter, or
/// receiver): the semantic IR gives one value identity per lexical binding, so
/// two events naming the same binding carry the same [`ValueId`]. A property is
/// a field access whose base value the IR itself flows from a binding, plus the
/// member the field access names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FlowSubject {
    Binding {
        value: ValueId,
    },
    Property {
        /// A presentation binding for the field base when one is available.
        /// Property relation identity is the analysis-owned structured
        /// receiver/path/member key, not this display projection.
        base: ValueId,
        /// The source spelling retained for display and filtering only.
        member: Box<str>,
    },
}

impl FlowSubject {
    pub const fn axis(&self) -> FlowStateAxis {
        match self {
            Self::Binding { .. } => FlowStateAxis::BindingEvents,
            Self::Property { .. } => FlowStateAxis::PropertyEvents,
        }
    }

    /// The coarse constrained value a `:subject` filter names.
    pub const fn kind(&self) -> FlowSubjectKind {
        match self {
            Self::Binding { .. } => FlowSubjectKind::Binding,
            Self::Property { .. } => FlowSubjectKind::Property,
        }
    }

    /// The member a property subject names; `None` for a binding subject.
    pub fn member(&self) -> Option<&str> {
        match self {
            Self::Binding { .. } => None,
            Self::Property { member, .. } => Some(member),
        }
    }

    /// The lowered value this public subject presents: the binding itself, or
    /// the presentation base a property hangs off. Structured property
    /// relation identity is owned by analysis and is not reconstructed from
    /// this display value.
    pub const fn value(&self) -> ValueId {
        match self {
            Self::Binding { value } => *value,
            Self::Property { base, .. } => *base,
        }
    }
}

/// Where in the workspace a state event is spelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateEventSite {
    pub file: ProjectFile,
    pub range: Range,
    /// The content-scoped AST identity of the arena node covering the event's
    /// own source span, present exactly when the lowering's provenance lands on
    /// a facts-arena node. Never fabricated: `None` means the event is
    /// addressed by `file` plus byte range over the same analyzed content,
    /// which is exact, not heuristic.
    pub ast_id: Option<String>,
}

/// One establishment, kill, or read of one subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateEventRow {
    /// Dense identity inside this derivation; the join key both ends of a
    /// [`FlowRelationRow`] use.
    pub event: usize,
    pub procedure: ProcedureId,
    pub event_class: StateEventClass,
    /// Present on synthetic reads placed at a suspension point. Ordinary
    /// semantic events keep `None`.
    pub read_cause: Option<StateEventReadCause>,
    pub subject: FlowSubject,
    pub point: ProgramPointId,
    /// The wire identity of `point`: the same stable id a `program_point` row
    /// publishes, so an event joins to its point (and through it to a control
    /// relation) by id equality rather than by a dense index that means nothing
    /// outside this procedure (#2443).
    pub point_id: Box<str>,
    /// The value the event moves: the assigned value for `Establish`/`Kill`,
    /// the produced value for `Read`. This is what the `SameEvaluation`
    /// derivation follows through the IR's own value dependence.
    pub value: ValueId,
    pub site: StateEventSite,
    pub generation: u64,
}

/// One relation between two state events of one procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRelationRow {
    pub relation: FlowRelation,
    pub certainty: FlowCertainty,
    /// The establishment or kill end, by [`StateEventRow::event`].
    pub source_event: usize,
    /// The read end, by [`StateEventRow::event`].
    pub target_event: usize,
    pub procedure: ProcedureId,
    pub generation: u64,
}

/// Why a derivation's rows are less than the whole truth.
#[derive(Clone, PartialEq, Eq)]
pub enum FlowStateIncompleteReason {
    /// The adapter declares the capability this axis stands on unsupported, so
    /// the absence of rows for it says nothing.
    AxisUnsupported(FlowStateAxis),
    /// No semantic provider is registered for the file's language.
    NoSemanticProvider,
    /// The semantic provider returned a typed error.
    SemanticProviderFailed { detail: String },
    /// The lowering itself is partial (the `semantic_analysis_partial` shape):
    /// ambiguous, unknown, unproven, or budget-limited artifacts.
    SemanticAnalysisPartial { detail: String },
    /// The lowering was cancelled, or a CFG algorithm was.
    Cancelled,
    /// The analyzed content the artifact was lowered from is no longer the
    /// content the structural facts describe.
    SourceGenerationChanged,
    /// Rust's lexical environment or AST-to-CFG move-site projection could not
    /// answer scope-only future-frame liveness for one procedure.
    BindingScopeLivenessUnavailable { detail: String },
    /// A request-local control projection was minted for another semantic
    /// artifact or named a missing/non-normal edge. No requested edge is
    /// omitted when this reason is present.
    ControlProjectionRejected { detail: String },
    /// An active non-return model may apply to a structured call, but exact
    /// dispatch or the semantic call/edge join remained open. The source edge
    /// is retained and control-shaped proofs stay incomplete.
    ModeledControlProjectionIncomplete { detail: String },
    /// A Go panic terminator depends on an unproven package-scope builtin.
    GoPanicTerminatorUnproven,
    /// A Go predeclared identifier may denote a package declaration.
    GoPredeclaredBuiltinUnproven,
    /// The file's structural facts could not be acquired, so no event can
    /// carry an `ast_id` join. The producer treats this as an execution stop.
    NoStructuralFacts,
    /// The lowering published an explicit gap over a capability this
    /// derivation reads. The gap's own capability decides which axes it
    /// blocks; see `axes_blocked_by` in `brokk-bifrost-flow`.
    LoweringGap {
        /// Exact procedure-local gaps behind this reason, empty for synthetic reasons.
        gaps: Vec<SemanticGapId>,
        capability: SemanticCapability,
        kind: SemanticGapKind,
        detail: String,
    },
    /// A semantic or CFG algorithm ran out of its request budget. Truncation is never
    /// silent: the affected relation emits no rows at all.
    BudgetExhausted { axis: FlowStateAxis, detail: String },
    /// A field access whose base value the IR does not flow from any binding.
    /// Such an access has no stable property subject, so it contributes no
    /// event rather than an approximated one.
    PropertyBaseNotCanonical { accesses: usize },
    /// A scoped property proof retained a semantic endpoint that public
    /// event projection could not present. The exact join identity is kept.
    SelectedPropertyEndpointUnavailable {
        point: ProgramPointId,
        event_index: u32,
        source: SourceMappingId,
    },
    /// The lowering declares a local binding it never establishes, so reads of
    /// that binding have no establishment to reach them in this artifact and
    /// their absence is unknown, not proven.
    BindingWithoutEstablishment { bindings: usize },
    /// The selected local can be observed or changed through an address or a
    /// captured cell, outside the projected ordinary binding event sequence.
    BindingStateNotClosed { binding: ValueId },
    /// The structured property provider was not available for an artifact that
    /// advertises field memory. Property rows cannot be treated as complete.
    PropertyProviderUnavailable,
    /// Acquiring the property snapshot exhausted a semantic resident budget.
    /// Missing property rows block property axes, while a binding-only
    /// evaluation chain with no memory access remains independently provable.
    PropertySnapshotBudgetExhausted { detail: String },
    /// Acquiring the structured property snapshot returned a typed provider
    /// failure. Binding and control relations derived from the already
    /// materialized procedure remain independently answerable.
    PropertyProviderFailed { detail: String },
    /// The structured property snapshot was unavailable from a partial
    /// semantic-oracle outcome. This is scoped to property rows and relations.
    PropertyAnalysisPartial { detail: String },
    /// The structured property provider retained typed evidence, but one or
    /// more proof/completeness conditions remained open.
    PropertyReaching {
        reason: Box<PropertyReachingIncompleteReason>,
    },
    /// The request named no property axis, so the derivation skipped property
    /// reaching. Property events and relations were never computed: every
    /// property axis is uncovered, never complete. Nothing is wrong with the
    /// artifact, so this reason is not a capability gap and is not reported
    /// as an uncovered-axis diagnostic of a request that did not ask for it.
    PropertyAxesNotDerived,
}

// Procedure-local gap IDs are rendered as attributed sources, not allocation slots
// in reason prose. Keep the existing reason text stable for downstream reports.
impl std::fmt::Debug for FlowStateIncompleteReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AxisUnsupported(value) => f.debug_tuple("AxisUnsupported").field(value).finish(),
            Self::NoSemanticProvider => f.write_str("NoSemanticProvider"),
            Self::SemanticProviderFailed { detail } => f
                .debug_struct("SemanticProviderFailed")
                .field("detail", detail)
                .finish(),
            Self::SemanticAnalysisPartial { detail } => f
                .debug_struct("SemanticAnalysisPartial")
                .field("detail", detail)
                .finish(),
            Self::Cancelled => f.write_str("Cancelled"),
            Self::SourceGenerationChanged => f.write_str("SourceGenerationChanged"),
            Self::BindingScopeLivenessUnavailable { detail } => f
                .debug_struct("BindingScopeLivenessUnavailable")
                .field("detail", detail)
                .finish(),
            Self::ControlProjectionRejected { detail } => f
                .debug_struct("ControlProjectionRejected")
                .field("detail", detail)
                .finish(),
            Self::ModeledControlProjectionIncomplete { detail } => f
                .debug_struct("ModeledControlProjectionIncomplete")
                .field("detail", detail)
                .finish(),
            Self::GoPanicTerminatorUnproven => f.write_str("GoPanicTerminatorUnproven"),
            Self::GoPredeclaredBuiltinUnproven => f.write_str("GoPredeclaredBuiltinUnproven"),
            Self::NoStructuralFacts => f.write_str("NoStructuralFacts"),
            Self::LoweringGap {
                capability,
                kind,
                detail,
                ..
            } => f
                .debug_struct("LoweringGap")
                .field("capability", capability)
                .field("kind", kind)
                .field("detail", detail)
                .finish(),
            Self::BudgetExhausted { axis, detail } => f
                .debug_struct("BudgetExhausted")
                .field("axis", axis)
                .field("detail", detail)
                .finish(),
            Self::PropertyBaseNotCanonical { accesses } => f
                .debug_struct("PropertyBaseNotCanonical")
                .field("accesses", accesses)
                .finish(),
            Self::SelectedPropertyEndpointUnavailable {
                point,
                event_index,
                source,
            } => f
                .debug_struct("SelectedPropertyEndpointUnavailable")
                .field("point", point)
                .field("event_index", event_index)
                .field("source", source)
                .finish(),
            Self::BindingWithoutEstablishment { bindings } => f
                .debug_struct("BindingWithoutEstablishment")
                .field("bindings", bindings)
                .finish(),
            Self::BindingStateNotClosed { binding } => f
                .debug_struct("BindingStateNotClosed")
                .field("binding", binding)
                .finish(),
            Self::PropertySnapshotBudgetExhausted { detail } => f
                .debug_struct("BudgetExhausted")
                .field("detail", detail)
                .finish(),
            Self::PropertyProviderUnavailable => f.write_str("PropertyProviderUnavailable"),
            Self::PropertyAxesNotDerived => f.write_str("PropertyAxesNotDerived"),
            Self::PropertyProviderFailed { detail } => f
                .debug_struct("PropertyProviderFailed")
                .field("detail", detail)
                .finish(),
            Self::PropertyAnalysisPartial { detail } => f
                .debug_struct("PropertyAnalysisPartial")
                .field("detail", detail)
                .finish(),
            Self::PropertyReaching { reason } => f
                .debug_struct("PropertyReaching")
                .field("reason", reason)
                .finish(),
        }
    }
}

impl FlowStateIncompleteReason {
    /// Whether this one reason stops `axis` from being completely enumerated.
    ///
    /// Total over the reason vocabulary on purpose: a reason added later must
    /// be classified deliberately rather than defaulting into silence. A caller
    /// that publishes only some axes reads this to decide whether a reason is
    /// about the answer it is giving at all -- a hole in the same-evaluation
    /// relation says nothing about a set of binding events, and reporting it
    /// on a state-event query would contradict the `complete` those very rows
    /// carry in their own `completeness` field.
    pub fn blocks(&self, axis: FlowStateAxis) -> bool {
        use FlowStateIncompleteReason::*;
        match self {
            AxisUnsupported(blocked) => *blocked == axis,
            BudgetExhausted { axis: blocked, .. } => *blocked == axis,
            LoweringGap { capability, .. } => {
                capability_axes_blocked_by(*capability).contains(&axis)
            }
            PropertyBaseNotCanonical { .. } | SelectedPropertyEndpointUnavailable { .. } => {
                property_axes().contains(&axis)
            }
            BindingWithoutEstablishment { .. } => matches!(
                axis,
                FlowStateAxis::BindingEvents
                    | FlowStateAxis::ReachingRelation
                    | FlowStateAxis::SameEvaluationRelation
            ),
            BindingStateNotClosed { .. } => matches!(
                axis,
                FlowStateAxis::BindingEvents | FlowStateAxis::ReachingRelation
            ),
            PropertyProviderUnavailable
            | PropertyProviderFailed { .. }
            | PropertyAnalysisPartial { .. }
            | PropertySnapshotBudgetExhausted { .. }
            | PropertyAxesNotDerived => property_axes().contains(&axis),
            PropertyReaching { reason } => property_reason_blocks(reason, axis),
            ControlProjectionRejected { .. }
            | ModeledControlProjectionIncomplete { .. }
            | GoPanicTerminatorUnproven => {
                matches!(
                    axis,
                    FlowStateAxis::ReachingRelation
                        | FlowStateAxis::DominanceRelation
                        | FlowStateAxis::PropertyReachingRelation
                        | FlowStateAxis::PropertyDominanceRelation
                )
            }
            GoPredeclaredBuiltinUnproven
            | NoSemanticProvider
            | SemanticProviderFailed { .. }
            | SemanticAnalysisPartial { .. }
            | Cancelled
            | SourceGenerationChanged
            | NoStructuralFacts => true,
            BindingScopeLivenessUnavailable { .. } => axis == FlowStateAxis::BindingEvents,
        }
    }
}

/// Keep typed property gaps scoped to the relation family they affect. In
/// particular, an evaluation-endpoint shortfall must not make complete
/// property stores appear unavailable, while a missing property location must
/// not make binding state incomplete.
fn property_reason_blocks(reason: &PropertyReachingIncompleteReason, axis: FlowStateAxis) -> bool {
    use PropertyReachingIncompleteReason::*;
    match reason {
        EvaluationEndpointUnavailable { .. }
        | EvaluationEvidenceIncomplete { .. }
        | EvaluationSourceUnknown => false,
        Reachability(_)
        | ReachingDefinitions(_)
        | ReachingPairs(_)
        | ReachingPairBudgetExceeded { .. } => axis == FlowStateAxis::PropertyReachingRelation,
        Dominators(_) => matches!(
            axis,
            FlowStateAxis::PropertyReachingRelation | FlowStateAxis::PropertyDominanceRelation
        ),
        CandidateCoverage(_) | StoreEvidenceIncomplete { .. } | ReadEvidenceIncomplete { .. } => {
            matches!(
                axis,
                FlowStateAxis::PropertyReachingRelation
                    | FlowStateAxis::PropertyDominanceRelation
                    | FlowStateAxis::SameEvaluationRelation
            )
        }
        SelectedReadMissing { .. }
        | SelectedReadAmbiguous { .. }
        | SelectedRelationEndpointUnavailable { .. }
        | SelectedRuntimeAccess { .. }
        | SelectedAncestorStore { .. }
        | SelectedAliasClosureUnavailable { .. }
        | SelectedSemanticGap { .. }
        | SelectedCleanupMemberGap { .. }
        | InputRelationBudgetExceeded { .. }
        | Cancelled
        | UnsupportedLocation { .. }
        | DurableIdentityUnavailable { .. }
        | SourceMappingUnavailable { .. }
        | FieldMemoryEndpointUnavailable { .. } => matches!(
            axis,
            FlowStateAxis::PropertyEvents
                | FlowStateAxis::PropertyReachingRelation
                | FlowStateAxis::PropertyDominanceRelation
                | FlowStateAxis::SameEvaluationRelation
        ),
    }
}

pub const fn property_axes() -> &'static [FlowStateAxis] {
    &[
        FlowStateAxis::PropertyEvents,
        FlowStateAxis::PropertyReachingRelation,
        FlowStateAxis::PropertyDominanceRelation,
        FlowStateAxis::SameEvaluationRelation,
    ]
}

/// The axes one derivation request needs answered.
///
/// A derivation computes only what its requested axes need: property reaching
/// is skipped unless a property axis is requested. [`Self::ALL`] is the default
/// of every request, so a caller that reads rows or events without naming axes
/// keeps the complete derivation; only an explicit narrower set may skip work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowStateAxisSet(u8);

impl FlowStateAxisSet {
    pub const ALL: Self = Self::of(FLOW_STATE_AXES);

    pub const fn of(axes: &[FlowStateAxis]) -> Self {
        let mut bits = 0u8;
        let mut index = 0;
        while index < axes.len() {
            bits |= 1 << (axes[index] as u8);
            index += 1;
        }
        Self(bits)
    }

    pub const fn contains(self, axis: FlowStateAxis) -> bool {
        self.0 & (1 << (axis as u8)) != 0
    }

    /// Component axes required to publish a complete row of this family.
    /// Property bases come from bindings; property dominance also forwards
    /// property reaching origins.
    pub const fn requirements_for_row(axis: FlowStateAxis) -> Self {
        use FlowStateAxis::*;
        match axis {
            BindingEvents => Self::of(&[BindingEvents]),
            ReachingRelation => Self::of(&[BindingEvents, ReachingRelation]),
            DominanceRelation => Self::of(&[BindingEvents, DominanceRelation]),
            PropertyEvents => Self::of(&[BindingEvents, PropertyEvents]),
            PropertyReachingRelation => {
                Self::of(&[BindingEvents, PropertyEvents, PropertyReachingRelation])
            }
            PropertyDominanceRelation => Self::of(&[
                BindingEvents,
                PropertyEvents,
                PropertyReachingRelation,
                PropertyDominanceRelation,
            ]),
            SameEvaluationRelation => {
                Self::of(&[BindingEvents, PropertyEvents, SameEvaluationRelation])
            }
        }
    }

    /// The axes selected by a flow-state row producer. `None` selects events;
    /// an empty subject or relation list means all values in that selector.
    pub fn for_selectors(subjects: &[FlowSubjectKind], relations: Option<&[FlowRelation]>) -> Self {
        let binding = subjects.is_empty() || subjects.contains(&FlowSubjectKind::Binding);
        let property = subjects.is_empty() || subjects.contains(&FlowSubjectKind::Property);
        let mut bits = 0;
        let mut add = |axis| bits |= Self::requirements_for_row(axis).0;
        if binding {
            add(FlowStateAxis::BindingEvents);
        }
        if property {
            add(FlowStateAxis::PropertyEvents);
        }
        if let Some(relations) = relations {
            let has = |relation| relations.is_empty() || relations.contains(&relation);
            if has(FlowRelation::Reaching) {
                if binding {
                    add(FlowStateAxis::ReachingRelation);
                }
                if property {
                    add(FlowStateAxis::PropertyReachingRelation);
                }
            }
            if has(FlowRelation::Dominates) {
                if binding {
                    add(FlowStateAxis::DominanceRelation);
                }
                if property {
                    add(FlowStateAxis::PropertyDominanceRelation);
                }
            }
            if has(FlowRelation::SameEvaluation) {
                add(FlowStateAxis::SameEvaluationRelation);
            }
        }
        Self(bits)
    }

    /// Enumerate selected axes for coverage reporting.
    pub fn iter(self) -> impl Iterator<Item = FlowStateAxis> {
        FLOW_STATE_AXES
            .iter()
            .copied()
            .filter(move |axis| self.contains(*axis))
    }

    /// Whether any property axis is requested, so property reaching must run.
    pub const fn needs_property_reaching(self) -> bool {
        self.0 & Self::of(property_axes()).0 != 0
    }

    /// The set a derivation actually computes for this request: everything
    /// when property reaching runs, otherwise every non-property axis.
    pub const fn derived_for(self) -> Self {
        if self.needs_property_reaching() {
            Self::ALL
        } else {
            Self(Self::ALL.0 & !Self::of(property_axes()).0)
        }
    }
}

/// Which axes one gap capability blocks.
///
/// Total over the capability registry on purpose: a capability added later
/// must be classified deliberately, not defaulted into silence.
pub fn capability_axes_blocked_by(capability: SemanticCapability) -> &'static [FlowStateAxis] {
    use SemanticCapability::*;
    const CONTROL: &[FlowStateAxis] = &[
        FlowStateAxis::ReachingRelation,
        FlowStateAxis::DominanceRelation,
        FlowStateAxis::PropertyReachingRelation,
        FlowStateAxis::PropertyDominanceRelation,
    ];
    const BINDINGS: &[FlowStateAxis] = &[
        FlowStateAxis::BindingEvents,
        FlowStateAxis::SameEvaluationRelation,
    ];
    const PROPERTIES: &[FlowStateAxis] = &[
        FlowStateAxis::PropertyEvents,
        FlowStateAxis::PropertyReachingRelation,
        FlowStateAxis::PropertyDominanceRelation,
        FlowStateAxis::SameEvaluationRelation,
    ];
    const EVALUATION: &[FlowStateAxis] = &[FlowStateAxis::SameEvaluationRelation];
    // A published `GuardFacts` gap says a decision's condition was not
    // normalized, which is a statement about which successor executes, so it
    // leaves the two control-shaped axes open exactly as the other
    // control-flow capabilities do.
    match capability {
        GuardFacts
        | SwitchFacts
        | Procedures
        | BasicBlocks
        | ProgramPoints
        | EntryBoundary
        | NormalExitBoundary
        | ExceptionalExitBoundary
        | NormalControlFlow
        | ExceptionalControlFlow
        | CleanupControlFlow
        | NonLocalControl
        | NormalCallContinuation
        | ExceptionalCallContinuation
        | AsyncSuspendResume
        | GeneratorSuspension
        | DeferredExecution
        | ConcurrentSpawn
        | ResourceManagement => CONTROL,
        Assignments | Values | LocalFlow | ParameterFlow | ReceiverFlow | ReturnFlow
        | Allocations | Captures => BINDINGS,
        FieldMemory | StaticMemory | IndexMemory => PROPERTIES,
        Calls | DynamicDispatch | CallableReferences | Synchronization => EVALUATION,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowStateCompleteness {
    Complete,
    Incomplete {
        reasons: Vec<FlowStateIncompleteReason>,
    },
}

/// One target-local answer from an exact guard-edge dominance proof.
///
/// `ClosedNegative` means the retained control-flow graph already contains a
/// path to that target which bypasses every supplied guard edge. Adding an
/// omitted path cannot turn that negative into dominance. `Open` means the
/// retained graph has a dominating edge, but an undisclosed control path may
/// still bypass it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardDominanceAnswer {
    /// A supplied exact guard edge dominates the target with every relevant
    /// control gap discharged.
    Proven,
    /// The retained graph contains a target path which bypasses every supplied
    /// exact guard edge.
    ClosedNegative,
    /// A supplied edge dominates in the retained graph, but an undisclosed
    /// control path may still bypass it.
    Open,
}

impl FlowStateCompleteness {
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    pub fn reasons(&self) -> &[FlowStateIncompleteReason] {
        match self {
            Self::Complete => &[],
            Self::Incomplete { reasons } => reasons,
        }
    }

    /// Whether this component axis is directly covered, independent of row prerequisites.
    pub fn covers(&self, axis: FlowStateAxis) -> bool {
        !self.reasons().iter().any(|reason| reason.blocks(axis))
    }

    /// Whether all component axes required by a published row family are covered.
    pub fn covers_row(&self, axis: FlowStateAxis) -> bool {
        FlowStateAxisSet::requirements_for_row(axis)
            .iter()
            .all(|required| self.covers(required))
    }

    pub fn from_reasons(reasons: Vec<FlowStateIncompleteReason>) -> Self {
        if reasons.is_empty() {
            Self::Complete
        } else {
            Self::Incomplete { reasons }
        }
    }
}

/// A proof about a binding at one modeled read, independent of which write
/// supplied its value. A represented bypass path is not a proof of an actual
/// uninitialized read: guard feasibility may remain unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingInitializationAnswer {
    Proven,
    MayBeUninitialized,
    Unreachable,
    Open {
        reasons: Vec<FlowStateIncompleteReason>,
    },
}

/// Whether a read participates in one establishment's own evaluation, from
/// `FlowStateDerivation::read_feeds_establishment` in `brokk-bifrost-flow`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SameEvaluationAnswer {
    /// The read feeds the establishment and no open account can change that
    /// evaluation.
    Closed,
    /// The read does not feed this evaluation of the establishment.
    Outside,
    Open {
        reasons: Vec<FlowStateIncompleteReason>,
    },
}

/// Whether one ordinary local's established value is replaced on every
/// modeled continuation before any read of that value. This says nothing
/// about side effects of the establishment's right-hand side and grants no
/// permission to remove the assignment or its evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverwrittenUnreadAnswer {
    Proven {
        replacement_events: Vec<usize>,
    },
    ReadBeforeOverwrite {
        read_event: usize,
    },
    /// A path represented by the control graph exits or cycles without a
    /// replacement; feasibility of its guards is not asserted.
    PathWithoutOverwrite,
    Unreachable,
    Open {
        reasons: Vec<FlowStateIncompleteReason>,
    },
}

/// Source-level write liveness. `Dead` means no explicit access, move, borrow,
/// compound-assignment load, or capture can read this value on a modeled
/// continuation. Implicit drops are excluded. In particular this is not a
/// claim that the value has no observable effect: a destructor can observe it.
/// Consumers must never use `Dead` to delete or optimize a write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeadWriteAnswer {
    Dead,
    Live {
        read_event: usize,
    },
    Unreachable,
    Open {
        reasons: Vec<FlowStateIncompleteReason>,
    },
}

/// Exact syntax spans supplied from the same source snapshot as a semantic
/// procedure. The adapter supplies AST fields, not searched source text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopSourceSite {
    pub kind: LoopSourceKind,
    pub loop_span: SourceSpan,
    pub body_span: SourceSpan,
    pub condition_span: Option<SourceSpan>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopSourceKind {
    While,
    /// The condition's false arm enters the body and its true arm exits.
    Until,
    For,
    Do,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopRepeatIncompleteReason {
    Flow(FlowStateIncompleteReason),
    SourceJoin { stage: &'static str },
    GuardEvidence,
    ControlEvidence,
}

/// Whether a reachable execution of this exact source loop's body can take
/// its own repeat edge. `NoRepeat` is an all-path claim over modeled control;
/// an omitted continuation must be returned as `Open`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopRepeatAnswer {
    MayRepeat {
        edge: ControlEdgeId,
    },
    NoRepeat {
        intentional_constant_false_do: bool,
    },
    UnreachableBody,
    Open {
        reasons: Vec<LoopRepeatIncompleteReason>,
    },
}

#[cfg(test)]
mod selector_axes_21567_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon("#21571: capture gaps must cover row prerequisites without inventing control gaps")]
    fn capture_components_and_row_prerequisites() {
        use FlowStateAxis::*;
        assert_eq!(
            capability_axes_blocked_by(SemanticCapability::Captures),
            &[BindingEvents, SameEvaluationRelation]
        );
        assert_eq!(
            capability_axes_blocked_by(SemanticCapability::Calls),
            &[SameEvaluationRelation]
        );
        let completeness =
            FlowStateCompleteness::from_reasons(vec![FlowStateIncompleteReason::LoweringGap {
                gaps: vec![],
                capability: SemanticCapability::Captures,
                kind: SemanticGapKind::Unknown,
                detail: String::new(),
            }]);
        assert!(!completeness.covers(BindingEvents));
        assert!(completeness.covers(ReachingRelation));
        for axis in [
            BindingEvents,
            ReachingRelation,
            DominanceRelation,
            PropertyEvents,
        ] {
            assert!(!completeness.covers_row(axis));
        }
        for (subject, relation, axis) in [
            (FlowSubjectKind::Binding, None, BindingEvents),
            (FlowSubjectKind::Property, None, PropertyEvents),
            (
                FlowSubjectKind::Binding,
                Some(FlowRelation::Reaching),
                ReachingRelation,
            ),
            (
                FlowSubjectKind::Binding,
                Some(FlowRelation::Dominates),
                DominanceRelation,
            ),
            (
                FlowSubjectKind::Property,
                Some(FlowRelation::Reaching),
                PropertyReachingRelation,
            ),
            (
                FlowSubjectKind::Property,
                Some(FlowRelation::Dominates),
                PropertyDominanceRelation,
            ),
            (
                FlowSubjectKind::Binding,
                Some(FlowRelation::SameEvaluation),
                SameEvaluationRelation,
            ),
        ] {
            let relations = relation.map(|r| [r]);
            assert_eq!(
                FlowStateAxisSet::for_selectors(
                    &[subject],
                    relations.as_ref().map(|r| r.as_slice())
                ),
                FlowStateAxisSet::requirements_for_row(axis)
            );
        }
    }

    #[test]
    fn selectors_publish_required_axis_unions() {
        use FlowRelation::{Dominates, Reaching, SameEvaluation};
        use FlowStateAxis::*;
        use FlowSubjectKind::{Binding, Property};
        type Case = (
            &'static [FlowSubjectKind],
            Option<&'static [FlowRelation]>,
            &'static [FlowStateAxis],
        );
        let cases: &[Case] = &[
            (&[Binding], None, &[BindingEvents]),
            (&[Property], None, &[BindingEvents, PropertyEvents]),
            (&[], None, &[BindingEvents, PropertyEvents]),
            (
                &[Binding],
                Some(&[Reaching]),
                &[BindingEvents, ReachingRelation],
            ),
            (
                &[Property],
                Some(&[Reaching]),
                &[BindingEvents, PropertyEvents, PropertyReachingRelation],
            ),
            (
                &[Binding],
                Some(&[Dominates]),
                &[BindingEvents, DominanceRelation],
            ),
            (
                &[Property],
                Some(&[Dominates]),
                &[
                    BindingEvents,
                    PropertyEvents,
                    PropertyReachingRelation,
                    PropertyDominanceRelation,
                ],
            ),
            (
                &[Binding],
                Some(&[SameEvaluation]),
                &[BindingEvents, PropertyEvents, SameEvaluationRelation],
            ),
            (
                &[Property],
                Some(&[SameEvaluation]),
                &[BindingEvents, PropertyEvents, SameEvaluationRelation],
            ),
            (&[], Some(&[]), FLOW_STATE_AXES),
        ];
        for (subjects, relations, expected) in cases {
            assert_eq!(
                FlowStateAxisSet::for_selectors(subjects, *relations),
                FlowStateAxisSet::of(expected)
            );
        }
    }
}
