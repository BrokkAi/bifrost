//! Value-flow plan contract values: limits, discovered inputs, authored-model
//! closures, incomplete causes, plan errors, and caller-content rows. The plan
//! itself, its discovery, and its solver-facing indexes stay in
//! `brokk-bifrost-flow`.

use std::{error::Error, fmt, mem::size_of_val};

use super::model::{ValueFlowCarrier, ValueFlowModelError, ValueFlowSourceListId};
use crate::dataflow::input::SemanticInputStatus;
use crate::dataflow::reusable_summary::{CuratedCallModel, ExternalSummaryCallShape, SummaryPort};
use crate::dataflow::summary_key::ExternalSummaryOrigin;
use crate::taint::model::TaintClassSet;
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractLocation, CallSiteHandle, ControlEdgeKind, DeclarationSegmentKind,
    EvidenceCompleteness, LogicalGapHandle, MemoryLocationId, OracleCallContext, ProcedureHandle,
    ProgramPointHandle, ProgramPointId, ProofStatus, SemanticCapability, SemanticLocator,
};

pub const MAX_VALUE_FLOW_CARRIERS: usize = 262_144;

pub const MAX_VALUE_FLOW_RELATIONS: usize = 1_000_000;

pub const MAX_VALUE_FLOW_SOURCES: usize = 65_536;

pub const MAX_VALUE_FLOW_SINKS: usize = 65_536;

const DEFAULT_VALUE_FLOW_ACCESS_PATH: usize = 8;

/// Remove selected source facts from one carrier while traversing one exact
/// intraprocedural edge.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValueFlowEdgeKillSpec {
    /// Apply on a call-to-normal-continuation edge instead of an intraprocedural edge.
    pub call_to_return: bool,
    pub point: ProgramPointHandle,
    pub target: ProgramPointId,
    pub kind: ControlEdgeKind,
    pub carrier: ValueFlowCarrier,
    pub sources: ValueFlowSourceListId,
    /// Optional taint-label narrowing; None removes all labels of the selected sources.
    pub labels: Option<TaintClassSet>,
}

/// One policy-authored point-local carrier relation.
///
/// The relation is deliberately separate from the analyzer snapshot: policy
/// transforms add topology between two already-structured carriers, but do
/// not claim that the language adapter observed that topology in the body.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValueFlowLocalRuleSpec {
    point: ProgramPointHandle,
    source: ValueFlowCarrier,
    target: ValueFlowCarrier,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
}

impl ValueFlowLocalRuleSpec {
    pub const fn new(
        point: ProgramPointHandle,
        source: ValueFlowCarrier,
        target: ValueFlowCarrier,
        proof: ProofStatus,
        completeness: EvidenceCompleteness,
    ) -> Self {
        Self {
            point,
            source,
            target,
            proof,
            completeness,
        }
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn source(&self) -> &ValueFlowCarrier {
        &self.source
    }

    pub const fn target(&self) -> &ValueFlowCarrier {
        &self.target
    }

    pub const fn proof(&self) -> &ProofStatus {
        &self.proof
    }

    pub const fn completeness(&self) -> &EvidenceCompleteness {
        &self.completeness
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueFlowPlanLimits {
    max_carriers: usize,
    max_relations: usize,
    max_sources: usize,
    max_sinks: usize,
    max_access_path: usize,
}

impl ValueFlowPlanLimits {
    /// The most carriers one plan retains.
    pub const fn max_carriers(&self) -> usize {
        self.max_carriers
    }

    /// The most relations one plan retains.
    pub const fn max_relations(&self) -> usize {
        self.max_relations
    }

    /// The most sources one plan observes.
    pub const fn max_sources(&self) -> usize {
        self.max_sources
    }

    /// Maximum retained component path depth.
    pub const fn max_access_path(&self) -> usize {
        self.max_access_path
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn with_max_carriers_for_test(mut self, maximum: usize) -> Self {
        self.max_carriers = maximum;
        self
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn with_max_relations_for_test(mut self, maximum: usize) -> Self {
        self.max_relations = maximum;
        self
    }

    /// The most sinks one plan observes.
    pub const fn max_sinks(&self) -> usize {
        self.max_sinks
    }
}

impl Default for ValueFlowPlanLimits {
    fn default() -> Self {
        Self {
            max_carriers: MAX_VALUE_FLOW_CARRIERS,
            max_relations: MAX_VALUE_FLOW_RELATIONS,
            max_sources: MAX_VALUE_FLOW_SOURCES,
            max_sinks: MAX_VALUE_FLOW_SINKS,
            max_access_path: DEFAULT_VALUE_FLOW_ACCESS_PATH,
        }
    }
}

/// One discovered oracle payload and the semantic outcome that produced it.
#[derive(Debug, Clone)]
pub struct ValueFlowInput<T> {
    value: T,
    status: SemanticInputStatus,
}

impl<T> ValueFlowInput<T> {
    pub const fn new(value: T, status: SemanticInputStatus) -> Self {
        Self { value, status }
    }

    pub const fn value(&self) -> &T {
        &self.value
    }

    pub const fn status(&self) -> SemanticInputStatus {
        self.status
    }

    pub fn into_parts(self) -> (T, SemanticInputStatus) {
        (self.value, self.status)
    }

    /// Merge a later observation's status into this input (restored from the
    /// #15452 closure-discovery work that the batch move dropped).
    #[doc(hidden)]
    pub fn merge_status(&mut self, other: SemanticInputStatus) {
        self.status = self.status.merge(other);
    }
}

/// One dispatch boundary closed by an authored-complete external summary
/// (#2342).
///
/// A run that concludes `ProvenBySummary` because of such a closure is trusting
/// an authored claim to model an external target. When the dispatch result also
/// retained a residual arm, the claim describes that target's whole target set,
/// not only its behavior. The run records which claim it was in both cases: the
/// call whose boundary was closed, the exact target the summary was selected by,
/// and the summary's authored origin -- model id, content hash, and contract
/// version. A consumer rendering the run can state what proved the closure
/// instead of reporting an unexplained conclusion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoredArmClosure {
    call: CallSiteHandle,
    context: OracleCallContext,
    target: SemanticLocator,
    origin: ExternalSummaryOrigin,
}

impl AuthoredArmClosure {
    #[doc(hidden)]
    pub const fn new(
        call: CallSiteHandle,
        context: OracleCallContext,
        target: SemanticLocator,
        origin: ExternalSummaryOrigin,
    ) -> Self {
        Self {
            call,
            context,
            target,
            origin,
        }
    }

    /// Exact caller context whose boundary the authored claim discharged.
    pub const fn call_context(&self) -> &OracleCallContext {
        &self.context
    }

    /// The call whose dispatch boundary this closure discharged.
    pub const fn call(&self) -> &CallSiteHandle {
        &self.call
    }

    /// The exact target the discharging summary was selected by.
    pub const fn target(&self) -> &SemanticLocator {
        &self.target
    }

    /// The authored identity of the discharging summary.
    pub const fn origin(&self) -> &ExternalSummaryOrigin {
        &self.origin
    }

    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        super::model::semantic_locator_heap_bytes(&self.target)
            .saturating_add(self.origin.model().as_str().len())
            .saturating_add(size_of_val(self.context.calls()))
    }
}

/// One proven returned-callable association: a call whose result is exactly
/// one local closure, and the environment slots that closure captured.
///
/// The producing call returned the callable, and the closure's creation in the
/// producing procedure bound each listed slot. The slots are the closure's own
/// memory locations -- the same identities its body reads and writes through
/// its capture ports -- so a consumer knows that this callable's closed-over
/// storage stays live for as long as the callable itself does. Because the
/// callable escapes through the producing call's result, that storage also
/// survives the call's normal return: a plan can connect each capture port
/// across that return edge without re-deriving which callable the result
/// names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowReturnedCallable {
    producer: CallSiteHandle,
    producer_callee: ProcedureHandle,
    closure: ProcedureHandle,
    captures: Box<[MemoryLocationId]>,
}

impl ValueFlowReturnedCallable {
    pub fn new(
        producer: CallSiteHandle,
        producer_callee: ProcedureHandle,
        closure: ProcedureHandle,
        captures: Vec<MemoryLocationId>,
    ) -> Self {
        Self {
            producer,
            producer_callee,
            closure,
            captures: captures.into_boxed_slice(),
        }
    }

    /// The call whose result supplied the callable value.
    pub const fn producer(&self) -> &CallSiteHandle {
        &self.producer
    }

    /// The procedure the producing call resolved to.
    pub const fn producer_callee(&self) -> &ProcedureHandle {
        &self.producer_callee
    }

    /// The local callable body the returned value names.
    pub const fn closure(&self) -> &ProcedureHandle {
        &self.closure
    }

    /// The closure's own memory locations that its creation bound.
    pub fn captures(&self) -> &[MemoryLocationId] {
        &self.captures
    }
}

/// A discovery input that prevented `discovery_complete` (#1952). The plan
/// retains the first cause separately in deterministic input order (sorted
/// snapshots, then sorted bindings, then sources, then sinks), alongside its
/// canonical inventory of encountered relevant causes.
///
/// The cause keeps the typed `SemanticInputStatus`, so a downstream client can
/// distinguish a missing capability from an unproven or budget-limited input
/// instead of collapsing every incomplete run into one generic reason.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ValueFlowIncompleteCause {
    Snapshot {
        procedure: ProcedureHandle,
        status: SemanticInputStatus,
    },
    SnapshotCoverage {
        procedure: ProcedureHandle,
    },
    /// The snapshot retained usable local relations, but one exact producer
    /// gap still blocks a complete verdict. Keeping the gap handle and its
    /// capability prevents access-path, control-flow, and other semantic
    /// blockers from being flattened into an "unknown snapshot" diagnosis.
    SemanticGap {
        gap: LogicalGapHandle,
        capability: SemanticCapability,
        status: SemanticInputStatus,
    },
    /// The snapshot's local relations are usable, but one call-target
    /// refinement gap has no complete binding in this plan. The execution
    /// layer may still close this boundary with a complete model; until then
    /// the run remains typed incomplete.
    CallResolution {
        call: CallSiteHandle,
        status: SemanticInputStatus,
    },
    CallBinding {
        call: CallSiteHandle,
        callee: ProcedureHandle,
        status: SemanticInputStatus,
    },
    CallBindingCoverage {
        call: CallSiteHandle,
        callee: ProcedureHandle,
    },
    /// A caller result port has incomplete binding evidence.
    CallBindingPort {
        call: CallSiteHandle,
        callee: ProcedureHandle,
        reason: &'static str,
    },
    /// A reached modeled output has no proof of write-back to caller storage.
    OutputWritebackUnproven {
        call: CallSiteHandle,
        port: SummaryPort,
    },
    /// A source or sink was observed in a procedure this plan mounts but the
    /// solve cannot enter (#2640).
    UnenteredProcedure {
        procedure: ProcedureHandle,
    },
    SourceEvidence {
        point: ProgramPointHandle,
    },
    SinkEvidence {
        point: ProgramPointHandle,
    },
    /// A policy-local relation was structurally bound, but its selector or
    /// port evidence was not both proven and complete.
    LocalRuleEvidence {
        point: ProgramPointHandle,
    },
}

impl ValueFlowIncompleteCause {
    pub const fn status(&self) -> Option<SemanticInputStatus> {
        match self {
            Self::Snapshot { status, .. }
            | Self::SemanticGap { status, .. }
            | Self::CallResolution { status, .. }
            | Self::CallBinding { status, .. } => Some(*status),
            Self::SnapshotCoverage { .. }
            | Self::CallBindingCoverage { .. }
            | Self::CallBindingPort { .. }
            | Self::OutputWritebackUnproven { .. }
            | Self::UnenteredProcedure { .. }
            | Self::SourceEvidence { .. }
            | Self::SinkEvidence { .. }
            | Self::LocalRuleEvidence { .. } => None,
        }
    }

    pub fn procedure(&self) -> &ProcedureHandle {
        match self {
            Self::Snapshot { procedure, .. }
            | Self::SnapshotCoverage { procedure }
            | Self::UnenteredProcedure { procedure } => procedure,
            Self::SemanticGap { gap, .. } => gap.procedure(),
            Self::CallResolution { call, .. } | Self::OutputWritebackUnproven { call, .. } => {
                call.procedure()
            }
            Self::CallBinding { callee, .. }
            | Self::CallBindingCoverage { callee, .. }
            | Self::CallBindingPort { callee, .. } => callee,
            Self::SourceEvidence { point }
            | Self::SinkEvidence { point }
            | Self::LocalRuleEvidence { point } => point.procedure(),
        }
    }

    pub const fn label(&self) -> &'static str {
        match self {
            Self::Snapshot { .. } => "procedure value-flow snapshot",
            Self::SnapshotCoverage { .. } => "procedure value-flow coverage",
            Self::SemanticGap { capability, .. } => match capability {
                SemanticCapability::FieldMemory | SemanticCapability::IndexMemory => {
                    "access-path resolution"
                }
                _ => "procedure semantics",
            },
            Self::CallResolution { .. } => "call resolution",
            Self::CallBinding { .. } => "call binding",
            Self::CallBindingCoverage { .. } => "call binding coverage",
            Self::CallBindingPort { reason, .. } => reason,
            Self::OutputWritebackUnproven { .. } => "modeled output write-back",
            Self::UnenteredProcedure { .. } => "procedure entry",
            Self::SourceEvidence { .. } => "source evidence",
            Self::SinkEvidence { .. } => "sink evidence",
            Self::LocalRuleEvidence { .. } => "policy-local flow-rule evidence",
        }
    }
}

/// A plan feature whose ICFG semantics the unit-label composition client
/// cannot yet reproduce. Selection records this reason and uses ICFG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueFlowCompositionExclusion {
    MissingEndpoint,
    ConditionalSource,
    EndpointDispatchObligation,
    CuratedModel,
    ExternalSummary,
    SummaryLocation,
    EdgeKill,
    LocationCarrier,
    AuthoredLocalRule,
    ReturnedCallableCapture,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueFlowPlanError {
    InvalidLimits,
    LimitExceeded,
    ForeignWorkspace,
    InvalidEventCarrier,
    ContextSensitiveInputUnsupported,
    InvalidCallArgumentLocation,
    DuplicateEventKey,
    DuplicateLocalRule,
    InvalidEdgeKill,
    InvalidSourceActivation,
    DuplicateCallModel,
    StaleCallModel,
    StaleExternalCallResolution,
    StaleReturnedCallable,
    InvalidSummaryLocationPort,
    DuplicateSummaryLocationBinding,
    IncompatibleExternalSummary,
    ProjectedSummaryRequiresAdmission,
    WriteSummaryRequiresBoundaryReceipts,
    IncompatibleObservationUnion,
    StableCarrierCollision,
    CarrierIdOverflow,
    SourceIdOverflow,
    SinkIdOverflow,
    MissingCarrier,
    Model(ValueFlowModelError),
}

impl fmt::Display for ValueFlowPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid value-flow plan limits"),
            Self::LimitExceeded => formatter.write_str("value-flow plan limit exceeded"),
            Self::ForeignWorkspace => {
                formatter.write_str("value-flow input belongs to another workspace mount")
            }
            Self::InvalidEventCarrier => {
                formatter.write_str("value-flow event carrier belongs to another procedure")
            }
            Self::ContextSensitiveInputUnsupported => formatter.write_str(
                "context-sensitive oracle input cannot be flattened into a value-flow plan",
            ),
            Self::InvalidCallArgumentLocation => {
                formatter.write_str("call argument contains an invalid abstract location")
            }
            Self::DuplicateEventKey => formatter.write_str("duplicate value-flow event key"),
            Self::DuplicateLocalRule => {
                formatter.write_str("duplicate policy-local value-flow rule")
            }
            Self::InvalidEdgeKill => {
                formatter.write_str("value-flow edge kill names an absent edge, source, or carrier")
            }
            Self::InvalidSourceActivation => formatter
                .write_str("value-flow source activation names an empty or absent trigger source"),
            Self::DuplicateCallModel => {
                formatter.write_str("multiple curated call models target the same call site")
            }
            Self::StaleCallModel => formatter.write_str("curated call model targets a stale call"),
            Self::StaleExternalCallResolution => {
                formatter.write_str("resolved external call targets a stale call")
            }
            Self::StaleReturnedCallable => {
                formatter.write_str("returned callable provenance names a stale producing call")
            }
            Self::InvalidSummaryLocationPort => {
                formatter.write_str("summary location binding requires a heap or capture port")
            }
            Self::DuplicateSummaryLocationBinding => formatter
                .write_str("multiple summary location bindings target the same call and port"),
            Self::ProjectedSummaryRequiresAdmission => {
                formatter.write_str("projected summaries must be supplied before carrier admission")
            }
            Self::WriteSummaryRequiresBoundaryReceipts => {
                formatter.write_str("external write summaries require call-boundary receipts")
            }
            Self::IncompatibleExternalSummary => formatter
                .write_str("external summaries are incompatible with the active analysis contract"),
            Self::IncompatibleObservationUnion => {
                formatter.write_str("value-flow observations have different propagation semantics")
            }
            Self::StableCarrierCollision => {
                formatter.write_str("distinct value-flow carriers share one stable key")
            }
            Self::CarrierIdOverflow => formatter.write_str("value-flow carrier ID overflow"),
            Self::SourceIdOverflow => formatter.write_str("value-flow source ID overflow"),
            Self::SinkIdOverflow => formatter.write_str("value-flow sink ID overflow"),
            Self::MissingCarrier => formatter.write_str("value-flow plan carrier is missing"),
            Self::Model(error) => error.fmt(formatter),
        }
    }
}

impl Error for ValueFlowPlanError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Model(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ValueFlowModelError> for ValueFlowPlanError {
    fn from(error: ValueFlowModelError) -> Self {
        Self::Model(error)
    }
}

/// One caller location whose contents a formal bound to an actual starts out
/// holding. `proven_complete` is whether the walk that found it crossed only
/// proven and complete relations.
#[derive(Debug, Clone)]
pub struct CallerContentLocation {
    pub location: AbstractLocation,
    pub proven_complete: bool,
}

/// The caller locations whose contents a formal bound to the value `actual`
/// starts out holding, found by the walk the call-location rules of this plan
/// use (`caller_content_origins`). `complete` is false when the walk could not
/// account for every backing location of the actual.
#[derive(Debug, Clone)]
pub struct CallerContentLocations {
    pub locations: Vec<CallerContentLocation>,
    pub complete: bool,
    /// Materialized descendants in this same snapshot; no recursive expansion
    /// of aggregates stored inside a component is performed.
    pub components: Vec<CallerContentLocation>,
    /// All encountered native components were proven and retained. Empty
    /// observations still need independent membership proof from a complete
    /// modeled producer; they do not establish an empty aggregate.
    pub components_complete: bool,
}

/// Target-directed binding of an external summary's formal ports to one call.
#[derive(Clone, Copy, Default)]
pub struct SummaryCallBinding<'a> {
    shape: ExternalSummaryCallShape<'a>,
    has_receiver: bool,
    receiver_adjustment: bool,
}

/// The caller-side actual one summary formal binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SummaryCallActual {
    /// The call's receiver, which a reduced-form extension call passes as the
    /// static method's formal 0.
    Receiver,
    /// The call's written argument at this index.
    Argument(usize),
}

impl<'a> SummaryCallBinding<'a> {
    pub fn new(target: &SemanticLocator, shape: ExternalSummaryCallShape<'a>) -> Self {
        Self {
            receiver_adjustment: false,
            shape,
            has_receiver: target
                .declaration()
                .segments()
                .last()
                .is_some_and(|segment| segment.kind() == DeclarationSegmentKind::Method),
        }
    }

    /// Bind an admitted Identity receiver call to the original owned version.
    /// The transfer itself is still applied by the ordinary summary interpreter.
    pub fn receiver_adjustment() -> Self {
        Self {
            shape: ExternalSummaryCallShape::default(),
            has_receiver: true,
            receiver_adjustment: true,
        }
    }

    pub fn is_receiver_adjustment(self) -> bool {
        self.receiver_adjustment
    }

    pub fn is_possible_runtime_target(self) -> bool {
        self.shape.authority
            == crate::dataflow::reusable_summary::ExternalSummaryShapeAuthority::PossibleRuntimeTarget
    }

    /// A possible target cannot establish a proven summary transfer.
    pub fn transfer_is_proven(self, proven: bool) -> bool {
        proven && !self.is_possible_runtime_target()
    }

    /// A possible implementation cannot establish a label-removing effect.
    pub fn admits_taint_effect(
        self,
        effect: &crate::dataflow::reusable_summary::SummaryEffect,
    ) -> bool {
        use crate::dataflow::reusable_summary::SummaryEffectKey;
        match effect.key() {
            SummaryEffectKey::Sanitize { .. } => !self.is_possible_runtime_target(),
            SummaryEffectKey::Allocation { .. }
            | SummaryEffectKey::Call { .. }
            | SummaryEffectKey::Escape { .. }
            | SummaryEffectKey::UnknownCall { .. }
            | SummaryEffectKey::UnknownCallBoundary { .. }
            | SummaryEffectKey::AmbiguousCall { .. }
            | SummaryEffectKey::Concurrency(_) => true,
        }
    }

    /// The call actual that binds `formal`, or `None` when no actual does.
    pub fn parameter_actual(self, call: &CallSiteHandle, formal: u32) -> Option<SummaryCallActual> {
        if self.shape.receiver_binds_first_formal && formal == 0 {
            return Some(SummaryCallActual::Receiver);
        }
        if self.shape.actual_to_formal.is_none()
            && call.procedure().semantics().call_site(call.id()).is_some_and(|row| {
                row.arguments.iter().any(|argument| matches!(argument.expansion, brokk_bifrost_analysis::analyzer::semantic::CallArgumentExpansion::LastFormal))
            })
        {
            return None;
        }
        if self.is_possible_runtime_target() {
            let row = call.procedure().semantics().call_site(call.id())?;
            for position in 0..=formal as usize {
                let index = call.target_argument_index(self.has_receiver, position)?;
                let argument = row.arguments.get(index)?;
                if argument.keyword.is_some()
                    || argument.expansion
                        != brokk_bifrost_analysis::analyzer::semantic::CallArgumentExpansion::Direct(
                            brokk_bifrost_analysis::analyzer::semantic::ArgumentDomain::Positional,
                        )
                {
                    return None;
                }
            }
        }
        actual_argument_index_for_formal(formal, self.shape.actual_to_formal)
            .and_then(|actual| call.target_argument_index(self.has_receiver, actual))
            .map(SummaryCallActual::Argument)
    }

    /// The caller value that binds `formal`.
    pub fn parameter_value(
        self,
        call: &CallSiteHandle,
        formal: u32,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ValueId> {
        let row = call.procedure().semantics().call_site(call.id())?;
        match self.parameter_actual(call, formal)? {
            SummaryCallActual::Receiver => row.receiver,
            SummaryCallActual::Argument(index) => row.arguments.get(index).map(|arg| arg.value),
        }
    }

    /// Whether a mapped call leaves `formal` without an actual, as a call that
    /// omits a defaulted parameter does.
    pub fn omits_formal(self, call: &CallSiteHandle, formal: u32) -> bool {
        self.shape.actual_to_formal.is_some() && self.parameter_actual(call, formal).is_none()
    }

    pub fn receiver_value(
        self,
        call: &CallSiteHandle,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ValueId> {
        call.target_receiver_value(self.has_receiver)
    }
}

/// One curated transfer model after its selector has been bound to a live
/// semantic call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowCuratedCallModel {
    call: CallSiteHandle,
    model: CuratedCallModel,
}

/// Structured binding from a summary heap/capture port to one live bounded
/// value-flow carrier at a call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowSummaryLocationBinding {
    call: CallSiteHandle,
    port: SummaryPort,
    carrier: ValueFlowCarrier,
}

impl ValueFlowSummaryLocationBinding {
    pub fn new(call: CallSiteHandle, port: SummaryPort, carrier: ValueFlowCarrier) -> Self {
        Self {
            call,
            port,
            carrier,
        }
    }

    pub const fn call(&self) -> &CallSiteHandle {
        &self.call
    }

    pub const fn port(&self) -> &SummaryPort {
        &self.port
    }

    pub const fn carrier(&self) -> &ValueFlowCarrier {
        &self.carrier
    }
}

impl ValueFlowCuratedCallModel {
    pub fn new(call: CallSiteHandle, model: CuratedCallModel) -> Self {
        Self { call, model }
    }

    pub const fn call(&self) -> &CallSiteHandle {
        &self.call
    }

    pub const fn model(&self) -> &CuratedCallModel {
        &self.model
    }
}

/// The caller-side argument index a callee formal binds, through the summary's
/// actual-to-formal mapping when it has one.
pub fn actual_argument_index_for_formal(
    formal: u32,
    actual_to_formal: Option<&[u32]>,
) -> Option<usize> {
    match actual_to_formal {
        Some(mapping) => mapping
            .iter()
            .position(|mapped_formal| *mapped_formal == formal),
        None => usize::try_from(formal).ok(),
    }
}
