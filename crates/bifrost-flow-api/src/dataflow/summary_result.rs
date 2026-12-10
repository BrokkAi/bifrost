//! Deterministic public results for in-memory summary tabulation.

use brokk_bifrost_analysis::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::{
    cmp::Ordering,
    error::Error,
    fmt,
    hash::{Hash, Hasher},
    mem::{size_of, size_of_val},
    sync::Arc,
};

use crate::ordering::{
    compare_boundary_evidence, compare_call_contexts, compare_call_sites, compare_completeness,
    compare_continuations, compare_optional_call_sites, compare_points, compare_proof,
    compare_summary_entries as compare_entries, return_kind_ordinal,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    CallContinuationKind, CallSiteHandle, ControlContinuation, DispatchBoundary,
    DispatchBoundaryKind, EvidenceCompleteness, IcfgBoundaryKind, IcfgEdgeKind, IcfgExitProfile,
    IcfgLimitKind, OracleCallContext, OracleRelationHandle, ProcedureHandle, ProcedureIcfgBoundary,
    ProcedureIcfgEdge, ProgramPointHandle, ProofStatus, ReturnTransferKind, SemanticLocator,
    SemanticProviderError, SemanticWork,
};

use super::budget::{SolverTermination, SolverWork};
use super::input::SemanticInputStatus;
use super::problem::FactId;
use super::quality::{PathQuality, PathQualityFrontier};
use super::witness::{
    SummaryWitness, SummaryWitnessError, WitnessAlternatives, WitnessArena, WitnessEvidenceId,
    WitnessReconstructionLimits, WitnessRetentionLimits, WitnessStore, WitnessTarget,
};
use brokk_bifrost_analysis::analyzer::ReadKey;
use brokk_bifrost_core::analyzer::memo_attribution::ReadChannels;

/// Member reads attributed to one summarized procedure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberReadReceipt {
    pub keys: HashSet<ReadKey>,
    pub channels: ReadChannels,
}

fn debug_assert_point_procedure(
    procedure: &ProcedureHandle,
    point: &ProgramPointHandle,
    message: &str,
) {
    debug_assert_eq!(procedure, point.procedure(), "{message}");
}

fn retained_derivation_count(
    path_qualities: PathQualityFrontier,
    witnesses: &WitnessAlternatives,
    quality: PathQuality,
) -> usize {
    path_qualities
        .dominating_quality(quality)
        .map_or(0, |quality| witnesses.ids(quality).len())
}

fn retained_context_bytes(context: &OracleCallContext) -> usize {
    size_of_val(context.calls())
}

/// One procedure entry and fact whose relative path edges share an end-summary
/// relation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryEntry {
    call_context: OracleCallContext,
    procedure: ProcedureHandle,
    entry_point: ProgramPointHandle,
    entry_fact: FactId,
}

impl SummaryEntry {
    pub fn new(
        procedure: ProcedureHandle,
        entry_point: ProgramPointHandle,
        entry_fact: FactId,
    ) -> Self {
        debug_assert_point_procedure(
            &procedure,
            &entry_point,
            "summary entry point must belong to its procedure",
        );
        Self {
            call_context: OracleCallContext::empty(),
            procedure,
            entry_point,
            entry_fact,
        }
    }

    fn retained_context_bytes(&self) -> usize {
        retained_context_bytes(&self.call_context)
    }

    pub fn with_call_context(mut self, context: OracleCallContext) -> Self {
        self.call_context = context;
        self
    }

    /// Exact bounded caller suffix that selected this relative entry.
    pub const fn call_context(&self) -> &OracleCallContext {
        &self.call_context
    }

    pub const fn procedure(&self) -> &ProcedureHandle {
        &self.procedure
    }

    pub const fn entry_point(&self) -> &ProgramPointHandle {
        &self.entry_point
    }

    pub const fn entry_fact(&self) -> FactId {
        self.entry_fact
    }
}

/// One deterministically ordered relative `(entry, point, fact)` path edge.
#[derive(Debug, Clone)]
pub struct SummaryReachedFact {
    entry: SummaryEntry,
    point: ProgramPointHandle,
    fact: FactId,
    path_qualities: PathQualityFrontier,
    witnesses: WitnessAlternatives,
    witness_owner: Option<Arc<()>>,
}

impl PartialEq for SummaryReachedFact {
    fn eq(&self, other: &Self) -> bool {
        self.entry == other.entry
            && self.point == other.point
            && self.fact == other.fact
            && self.path_qualities == other.path_qualities
    }
}

impl Eq for SummaryReachedFact {}

impl Hash for SummaryReachedFact {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.entry.hash(state);
        self.point.hash(state);
        self.fact.hash(state);
        self.path_qualities.hash(state);
    }
}

impl SummaryReachedFact {
    pub fn new(
        entry: SummaryEntry,
        point: ProgramPointHandle,
        fact: FactId,
        path_qualities: PathQualityFrontier,
        witnesses: WitnessAlternatives,
        witness_owner: Option<Arc<()>>,
    ) -> Self {
        debug_assert_point_procedure(
            entry.procedure(),
            &point,
            "summary path point must belong to its entry procedure",
        );
        Self {
            entry,
            point,
            fact,
            path_qualities,
            witnesses,
            witness_owner,
        }
    }

    pub const fn entry(&self) -> &SummaryEntry {
        &self.entry
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn fact(&self) -> FactId {
        self.fact
    }

    pub const fn path_qualities(&self) -> PathQualityFrontier {
        self.path_qualities
    }

    /// How many distinct derivations of this reached fact the solve retained
    /// for `quality`.
    ///
    /// One reached fact is routinely produced along several paths, and two
    /// paths can generate it from different sources, so a client that must name
    /// every contributing source reconstructs all of them. A client that only
    /// needs one concrete example path takes derivation zero. Zero means
    /// nothing was retained for the quality: reconstructing derivation zero
    /// then reports whether retention was disabled or the quality was dropped.
    pub fn retained_derivations(&self, quality: PathQuality) -> usize {
        retained_derivation_count(self.path_qualities, &self.witnesses, quality)
    }

    fn retained_bytes(&self) -> usize {
        self.witnesses
            .retained_bytes()
            .saturating_add(self.entry.retained_context_bytes())
    }
}

/// One call that produced a callee entry fact, with the caller-relative path
/// that reached the call.
///
/// A callee-relative path edge is only realizable in a caller context, and the
/// entry fact alone does not say where the value came from. Without this row a
/// client observing a fact inside a callee -- a taint sink in a helper, say --
/// can see *that* the entry was tainted but has no evidence of *what* tainted
/// it, because the callee's own witness begins at its entry seed. The retained
/// call witness ends at that seed and begins at the caller's own entry, so
/// composing the two yields the exact realizable path (#2546).
#[derive(Debug, Clone)]
pub struct SummaryIncomingCall {
    callee: SummaryEntry,
    caller: SummaryEntry,
    call_point: ProgramPointHandle,
    call_fact: FactId,
    origin: CallSiteHandle,
    path_qualities: PathQualityFrontier,
    witnesses: WitnessAlternatives,
    witness_owner: Option<Arc<()>>,
}

/// One witness-independent transfer from a caller entry to an exact callee entry.
///
/// Unlike [`SummaryIncomingCall`], this row is retained even when witness
/// retention is disabled. It is result topology rather than evidence: clients
/// can use it to relate callee-relative observations back to the caller entry
/// whose call produced the callee fact without paying for witness storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryEntryTransfer {
    source: SummaryEntry,
    target: SummaryEntry,
    call_point: ProgramPointHandle,
    call_fact: FactId,
    origin: CallSiteHandle,
    path_qualities: PathQualityFrontier,
}

impl SummaryEntryTransfer {
    pub fn new(
        source: SummaryEntry,
        target: SummaryEntry,
        call_point: ProgramPointHandle,
        call_fact: FactId,
        origin: CallSiteHandle,
        path_qualities: PathQualityFrontier,
    ) -> Self {
        debug_assert_point_procedure(
            source.procedure(),
            &call_point,
            "an entry transfer call point must belong to its source procedure",
        );
        Self {
            source,
            target,
            call_point,
            call_fact,
            origin,
            path_qualities,
        }
    }

    pub const fn source(&self) -> &SummaryEntry {
        &self.source
    }

    pub const fn target(&self) -> &SummaryEntry {
        &self.target
    }

    pub const fn call_point(&self) -> &ProgramPointHandle {
        &self.call_point
    }

    pub const fn call_fact(&self) -> FactId {
        self.call_fact
    }

    pub const fn origin(&self) -> &CallSiteHandle {
        &self.origin
    }

    pub const fn path_qualities(&self) -> PathQualityFrontier {
        self.path_qualities
    }
}

impl PartialEq for SummaryIncomingCall {
    fn eq(&self, other: &Self) -> bool {
        self.callee == other.callee
            && self.caller == other.caller
            && self.call_point == other.call_point
            && self.call_fact == other.call_fact
            && self.origin == other.origin
            && self.path_qualities == other.path_qualities
    }
}

impl Eq for SummaryIncomingCall {}

impl SummaryIncomingCall {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        callee: SummaryEntry,
        caller: SummaryEntry,
        call_point: ProgramPointHandle,
        call_fact: FactId,
        origin: CallSiteHandle,
        path_qualities: PathQualityFrontier,
        witnesses: WitnessAlternatives,
        witness_owner: Option<Arc<()>>,
    ) -> Self {
        debug_assert_point_procedure(
            caller.procedure(),
            &call_point,
            "an incoming call site must belong to its caller entry procedure",
        );
        Self {
            callee,
            caller,
            call_point,
            call_fact,
            origin,
            path_qualities,
            witnesses,
            witness_owner,
        }
    }

    pub const fn callee(&self) -> &SummaryEntry {
        &self.callee
    }

    pub const fn caller(&self) -> &SummaryEntry {
        &self.caller
    }

    pub const fn call_point(&self) -> &ProgramPointHandle {
        &self.call_point
    }

    pub const fn call_fact(&self) -> FactId {
        self.call_fact
    }

    pub const fn origin(&self) -> &CallSiteHandle {
        &self.origin
    }

    pub const fn path_qualities(&self) -> PathQualityFrontier {
        self.path_qualities
    }

    /// How many distinct caller-relative derivations of this call the solve
    /// retained for `quality`. See [`SummaryReachedFact::retained_derivations`].
    pub fn retained_derivations(&self, quality: PathQuality) -> usize {
        retained_derivation_count(self.path_qualities, &self.witnesses, quality)
    }

    fn retained_bytes(&self) -> usize {
        self.witnesses
            .retained_bytes()
            .saturating_add(self.callee.retained_context_bytes())
            .saturating_add(self.caller.retained_context_bytes())
    }
}

/// One query-local entry-to-exit summary used for matched-return replay.
///
/// This is correctness-critical tabulation state, not a persisted semantic,
/// taint, typestate, or protocol summary.
#[derive(Debug, Clone)]
pub struct TabulationEndSummary {
    entry: SummaryEntry,
    exit: Arc<IcfgExitProfile>,
    exit_fact: FactId,
    path_qualities: PathQualityFrontier,
    witnesses: WitnessAlternatives,
    witness_owner: Option<Arc<()>>,
}

impl PartialEq for TabulationEndSummary {
    fn eq(&self, other: &Self) -> bool {
        self.entry == other.entry
            && self.exit == other.exit
            && self.exit_fact == other.exit_fact
            && self.path_qualities == other.path_qualities
    }
}

impl Eq for TabulationEndSummary {}

impl TabulationEndSummary {
    pub fn new(
        entry: SummaryEntry,
        exit: Arc<IcfgExitProfile>,
        exit_fact: FactId,
        path_qualities: PathQualityFrontier,
        witnesses: WitnessAlternatives,
        witness_owner: Option<Arc<()>>,
    ) -> Self {
        debug_assert_point_procedure(
            entry.procedure(),
            exit.callee_exit(),
            "summary exit must belong to its entry procedure",
        );
        debug_assert_eq!(
            entry.entry_point(),
            exit.callee_entry(),
            "summary exit evidence must start at its exact entry"
        );
        Self {
            entry,
            exit,
            exit_fact,
            path_qualities,
            witnesses,
            witness_owner,
        }
    }

    pub const fn entry(&self) -> &SummaryEntry {
        &self.entry
    }

    pub fn exit(&self) -> &IcfgExitProfile {
        self.exit.as_ref()
    }

    pub fn exit_point(&self) -> &ProgramPointHandle {
        self.exit.callee_exit()
    }

    pub fn exit_kind(&self) -> ReturnTransferKind {
        self.exit.kind()
    }

    pub const fn exit_fact(&self) -> FactId {
        self.exit_fact
    }

    pub const fn path_qualities(&self) -> PathQualityFrontier {
        self.path_qualities
    }

    fn retained_bytes(&self) -> usize {
        self.witnesses
            .retained_bytes()
            .saturating_add(self.entry.retained_context_bytes())
    }
}

/// One reachable semantic transfer whose evidence is unproven or incomplete.
///
/// Unlike bounded tabulation, a summary result has no backing `IcfgSnapshot`
/// from which a client could recover the evidence. The owned row therefore
/// retains exact proof and completeness details as well as topology.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryEdge {
    call_context: OracleCallContext,
    kind: IcfgEdgeKind,
    origin: Option<CallSiteHandle>,
    source: ProgramPointHandle,
    target: ProgramPointHandle,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
    implicit_abort_only: bool,
}

impl SummaryEdge {
    pub fn from_procedure_edge(edge: &ProcedureIcfgEdge, call_context: &OracleCallContext) -> Self {
        Self {
            call_context: call_context.clone(),
            kind: edge.kind,
            origin: edge.origin.clone(),
            source: edge.source.clone(),
            target: edge.target.clone(),
            proof: edge.proof.clone(),
            completeness: edge.completeness.clone(),
            implicit_abort_only: false,
        }
    }

    pub fn from_owned_procedure_edge(
        edge: ProcedureIcfgEdge,
        call_context: &OracleCallContext,
    ) -> Self {
        Self {
            call_context: call_context.clone(),
            kind: edge.kind,
            origin: edge.origin,
            source: edge.source,
            target: edge.target,
            proof: edge.proof,
            completeness: edge.completeness,
            implicit_abort_only: false,
        }
    }

    pub fn from_matched_return(
        edge: ProcedureIcfgEdge,
        implicit_abort_only: bool,
        call_context: &OracleCallContext,
    ) -> Self {
        debug_assert!(
            !implicit_abort_only || edge.kind == IcfgEdgeKind::ExceptionalReturn,
            "only an exceptional return can carry an implicit-abort-only weakening"
        );
        let mut result = Self::from_owned_procedure_edge(edge, call_context);
        result.implicit_abort_only = implicit_abort_only;
        result
    }

    pub const fn kind(&self) -> IcfgEdgeKind {
        self.kind
    }

    /// Exact bounded caller suffix under which this edge was observed.
    pub const fn call_context(&self) -> &OracleCallContext {
        &self.call_context
    }

    pub const fn origin(&self) -> Option<&CallSiteHandle> {
        self.origin.as_ref()
    }

    pub const fn source(&self) -> &ProgramPointHandle {
        &self.source
    }

    pub const fn target(&self) -> &ProgramPointHandle {
        &self.target
    }

    pub const fn proof(&self) -> &ProofStatus {
        &self.proof
    }

    pub const fn completeness(&self) -> &EvidenceCompleteness {
        &self.completeness
    }

    pub const fn implicit_abort_only(&self) -> bool {
        self.implicit_abort_only
    }

    fn retained_heap_bytes(&self) -> usize {
        retained_context_bytes(&self.call_context).saturating_add(super::retained_evidence_bytes(
            Some(&self.proof),
            Some(&self.completeness),
        ))
    }
}

/// Summary-solve terminology for the shared semantic input status.
pub type SummarySemanticStatus = SemanticInputStatus;

/// Why a reachable summary point does not have complete ICFG coverage.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SummaryBoundaryKind {
    /// A non-complete provider envelope at this query point.
    Semantic(SummarySemanticStatus),
    Dispatch(DispatchBoundaryKind),
    Limit(IcfgLimitKind),
    Continuation {
        kind: CallContinuationKind,
        state: ControlContinuation,
    },
}

impl From<IcfgBoundaryKind> for SummaryBoundaryKind {
    fn from(kind: IcfgBoundaryKind) -> Self {
        match kind {
            IcfgBoundaryKind::Dispatch(kind) => Self::Dispatch(kind),
            IcfgBoundaryKind::Limit(kind) => Self::Limit(kind),
            IcfgBoundaryKind::Continuation { kind, state } => Self::Continuation { kind, state },
        }
    }
}

/// One incomplete boundary keyed by a semantic program point rather than a
/// bounded-snapshot node ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryBoundary {
    call_context: OracleCallContext,
    at: ProgramPointHandle,
    origin: Option<CallSiteHandle>,
    kind: SummaryBoundaryKind,
    executed_target: Option<SemanticLocator>,
    proof: Option<ProofStatus>,
    completeness: Option<EvidenceCompleteness>,
    provenance: Box<[OracleRelationHandle]>,
}

impl SummaryBoundary {
    pub fn new(
        at: ProgramPointHandle,
        origin: Option<CallSiteHandle>,
        kind: SummaryBoundaryKind,
        call_context: &OracleCallContext,
    ) -> Self {
        Self {
            call_context: call_context.clone(),
            at,
            origin,
            kind,
            executed_target: None,
            proof: None,
            completeness: None,
            provenance: Box::new([]),
        }
    }

    pub fn from_dispatch(
        at: ProgramPointHandle,
        origin: CallSiteHandle,
        dispatch: &DispatchBoundary,
        call_context: &OracleCallContext,
    ) -> Self {
        Self {
            call_context: call_context.clone(),
            at,
            origin: Some(origin),
            kind: SummaryBoundaryKind::Dispatch(dispatch.kind.clone()),
            executed_target: dispatch
                .executed_external_target()
                .map(|target| target.locator().clone()),
            proof: Some(dispatch.proof.clone()),
            completeness: Some(dispatch.completeness.clone()),
            provenance: dispatch.provenance.clone(),
        }
    }

    pub fn from_procedure_boundary(
        boundary: ProcedureIcfgBoundary,
        call_context: &OracleCallContext,
    ) -> Self {
        Self::new(
            boundary.at,
            boundary.origin,
            boundary.kind.into(),
            call_context,
        )
    }

    /// Exact bounded caller suffix under which this boundary was observed.
    pub const fn call_context(&self) -> &OracleCallContext {
        &self.call_context
    }

    pub const fn at(&self) -> &ProgramPointHandle {
        &self.at
    }

    pub const fn origin(&self) -> Option<&CallSiteHandle> {
        self.origin.as_ref()
    }

    pub const fn kind(&self) -> &SummaryBoundaryKind {
        &self.kind
    }

    /// The separately proved implementation's summary locator, if present.
    pub fn executed_target(&self) -> Option<&SemanticLocator> {
        self.executed_target.as_ref()
    }

    /// Exact boundary proof when the originating semantic relation supplied
    /// one. Continuation and request-status boundaries have no edge proof.
    pub const fn proof(&self) -> Option<&ProofStatus> {
        self.proof.as_ref()
    }

    /// Exact boundary completeness when supplied by dispatch.
    pub const fn completeness(&self) -> Option<&EvidenceCompleteness> {
        self.completeness.as_ref()
    }

    /// Structured dispatch provenance retained by the semantic oracle.
    pub fn provenance(&self) -> &[OracleRelationHandle] {
        &self.provenance
    }

    fn retained_heap_bytes(&self) -> usize {
        retained_context_bytes(&self.call_context)
            .saturating_add(super::retained_evidence_bytes(
                self.proof.as_ref(),
                self.completeness.as_ref(),
            ))
            .saturating_add(size_of_val(self.provenance()))
            .saturating_add(summary_boundary_kind_heap_bytes(&self.kind))
            .saturating_add(
                self.executed_target
                    .as_ref()
                    .map_or(0, SemanticLocator::retained_heap_bytes),
            )
    }
}

fn summary_boundary_kind_heap_bytes(kind: &SummaryBoundaryKind) -> usize {
    let locator = match kind {
        SummaryBoundaryKind::Dispatch(DispatchBoundaryKind::External(locator)) => locator.as_ref(),
        SummaryBoundaryKind::Dispatch(DispatchBoundaryKind::Unmaterialized(locator))
        | SummaryBoundaryKind::Dispatch(DispatchBoundaryKind::Deferred {
            target: locator, ..
        }) => Some(locator),
        SummaryBoundaryKind::Semantic(_)
        | SummaryBoundaryKind::Dispatch(
            DispatchBoundaryKind::Unresolved
            | DispatchBoundaryKind::HierarchyUnenumerated
            | DispatchBoundaryKind::Truncated,
        )
        | SummaryBoundaryKind::Limit(_)
        | SummaryBoundaryKind::Continuation { .. } => None,
    };
    locator.map_or(0, |locator| locator.retained_heap_bytes())
}

/// Global semantic and reachable-edge coverage observed by a summary solve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryCoverage {
    semantic_status: SummarySemanticStatus,
    unproven_edges: Box<[SummaryEdge]>,
    partial_edges: Box<[SummaryEdge]>,
    boundaries: Box<[SummaryBoundary]>,
}

impl SummaryCoverage {
    pub fn from_parts(
        mut unproven_edges: Vec<SummaryEdge>,
        mut partial_edges: Vec<SummaryEdge>,
        mut boundaries: Vec<SummaryBoundary>,
    ) -> Self {
        // Complete provider envelopes are not boundaries and retaining them
        // would make an otherwise complete result appear incomplete.
        boundaries.retain(|boundary| {
            !matches!(
                boundary.kind(),
                SummaryBoundaryKind::Semantic(SummarySemanticStatus::Complete)
            )
        });
        let semantic_status = boundaries
            .iter()
            .filter_map(|boundary| match boundary.kind() {
                SummaryBoundaryKind::Semantic(status) => Some(*status),
                SummaryBoundaryKind::Dispatch(_)
                | SummaryBoundaryKind::Limit(_)
                | SummaryBoundaryKind::Continuation { .. } => None,
            })
            .fold(SummarySemanticStatus::Complete, |current, incoming| {
                current.merge(incoming)
            });

        unproven_edges.sort_by(compare_summary_edges);
        unproven_edges.dedup();
        partial_edges.sort_by(compare_summary_edges);
        partial_edges.dedup();
        boundaries.sort_by(compare_summary_boundaries);
        boundaries.dedup();

        Self {
            semantic_status,
            unproven_edges: unproven_edges.into_boxed_slice(),
            partial_edges: partial_edges.into_boxed_slice(),
            boundaries: boundaries.into_boxed_slice(),
        }
    }

    pub const fn semantic_status(&self) -> SummarySemanticStatus {
        self.semantic_status
    }

    pub fn unproven_edges(&self) -> &[SummaryEdge] {
        &self.unproven_edges
    }

    pub fn partial_edges(&self) -> &[SummaryEdge] {
        &self.partial_edges
    }

    pub fn boundaries(&self) -> &[SummaryBoundary] {
        &self.boundaries
    }

    pub fn is_complete(&self) -> bool {
        self.semantic_status.is_complete()
            && self.unproven_edges.is_empty()
            && self.partial_edges.is_empty()
            && self.boundaries.is_empty()
    }
}

/// Deterministic cache and reuse counters for one summary solve.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SummaryMetrics {
    /// Call-transfer and exit-profile provider cache misses.
    pub provider_materializations: usize,
    pub provider_cache_hits: usize,
    /// Incoming qualities that found at least one already available summary.
    pub summary_hits: usize,
    /// Incoming qualities that had to wait for a later end summary.
    pub summary_misses: usize,
    /// Matched-return projections whose no-op/boundary handling or transfer
    /// callback completed without cancellation or a work-budget failure.
    pub summary_applications: usize,
    /// Incoming relations that reused an existing callee entry context.
    pub reused_entry_contexts: usize,
    /// Exact callee entry contexts served by a cross-query reusable artifact.
    pub reusable_summary_hits: usize,
    /// Reusable summary hits that replaced the solve root's exact Zero-entry
    /// relation rather than a callee entry.
    pub reusable_root_summary_hits: usize,
    /// Callee entry contexts for which the cross-query oracle had no artifact.
    pub reusable_summary_misses: usize,
    /// Reusable artifacts refused because the summarized callee sits in a call
    /// cycle, so replaying it could elide a call back into the solve root
    /// (#2285). Each refusal falls back to solving the callee body.
    pub reusable_summary_cycle_refusals: usize,
    /// Reusable artifacts refused because the provider could not state that the
    /// summary's validity contract covers every analyzed procedure the
    /// summarized body calls (#2296). Replaying such a summary would skip a
    /// subtree whose state the summary's own construction never recorded, so
    /// the run could report a completeness a fresh solve would not. Each
    /// refusal falls back to solving the callee body.
    pub reusable_summary_called_procedure_refusals: usize,
    /// Query-visible internal observations restored from reusable artifacts.
    pub reusable_observations: usize,
}

/// Deterministic typed result of one query-local summary solve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryDataflowResult<Fact> {
    caller_conversions: HashSet<CallSiteHandle>,
    closed_call_eligible: HashSet<(CallSiteHandle, OracleCallContext)>,
    closed_call_evaluation_refused: HashSet<(CallSiteHandle, OracleCallContext)>,
    member_receipts: Option<HashMap<ProcedureHandle, MemberReadReceipt>>,
    facts: Arc<Box<[Fact]>>,
    reached: Box<[SummaryReachedFact]>,
    end_summaries: Box<[TabulationEndSummary]>,
    entry_transfers: Box<[SummaryEntryTransfer]>,
    incoming_calls: Box<[SummaryIncomingCall]>,
    coverage: SummaryCoverage,
    termination: SolverTermination,
    work: SolverWork,
    semantic_work: SemanticWork,
    metrics: SummaryMetrics,
    witness_store: WitnessStore,
    witness_retention_truncated: bool,
    // Execution dependence of the solve's own witness limits. The
    // termination's budget refusal joins it in `reuse_verdict`.
    reuse: ReuseVerdict,
}

impl<Fact> CarriesReuseVerdict for SummaryDataflowResult<Fact> {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse.join(self.termination.budget_verdict())
    }
}

impl<Fact> SummaryDataflowResult<Fact> {
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        member_receipts: Option<HashMap<ProcedureHandle, MemberReadReceipt>>,
        facts: Vec<Fact>,
        mut reached: Vec<SummaryReachedFact>,
        mut end_summaries: Vec<TabulationEndSummary>,
        mut entry_transfers: Vec<SummaryEntryTransfer>,
        mut incoming_calls: Vec<SummaryIncomingCall>,
        coverage: SummaryCoverage,
        termination: SolverTermination,
        work: SolverWork,
        semantic_work: SemanticWork,
        metrics: SummaryMetrics,
        witness_store: WitnessStore,
        witness_retention_truncated: bool,
        reuse: ReuseVerdict,
    ) -> Self {
        reached.sort_by(compare_reached_facts);
        reached.dedup();
        end_summaries.sort_by(compare_end_summaries);
        end_summaries.dedup();
        entry_transfers.sort_by(compare_entry_transfers);
        entry_transfers.dedup();
        incoming_calls.sort_by(compare_incoming_calls);
        incoming_calls.dedup();

        Self {
            caller_conversions: HashSet::default(),
            closed_call_eligible: HashSet::default(),
            closed_call_evaluation_refused: HashSet::default(),
            member_receipts,
            facts: Arc::new(facts.into_boxed_slice()),
            reached: reached.into_boxed_slice(),
            end_summaries: end_summaries.into_boxed_slice(),
            entry_transfers: entry_transfers.into_boxed_slice(),
            incoming_calls: incoming_calls.into_boxed_slice(),
            coverage,
            termination,
            work,
            semantic_work,
            metrics,
            witness_store,
            witness_retention_truncated,
            reuse,
        }
    }

    /// Share the immutable fact namespace without retaining solved rows or proofs.
    pub fn facts_only(&self, termination: SolverTermination) -> Self {
        Self {
            caller_conversions: HashSet::default(),
            closed_call_eligible: HashSet::default(),
            closed_call_evaluation_refused: HashSet::default(),
            member_receipts: None,
            facts: Arc::clone(&self.facts),
            reached: Box::default(),
            end_summaries: Box::default(),
            entry_transfers: Box::default(),
            incoming_calls: Box::default(),
            coverage: SummaryCoverage::from_parts(Vec::new(), Vec::new(), Vec::new()),
            termination,
            work: SolverWork::default(),
            semantic_work: SemanticWork::default(),
            metrics: SummaryMetrics::default(),
            witness_store: WitnessArena::new(WitnessRetentionLimits::disabled()).into_store(),
            witness_retention_truncated: false,
            reuse: self.reuse,
        }
    }

    /// Keep the verdict of a solve whose findings are already projected: its
    /// facts, coverage, termination and work. The solved rows and the proof
    /// graph are retired, because witnesses were reconstructed into the
    /// findings and no reader of a projected report walks the rows again.
    pub fn into_verdict(self) -> Self {
        Self {
            caller_conversions: HashSet::default(),
            closed_call_eligible: HashSet::default(),
            closed_call_evaluation_refused: HashSet::default(),
            member_receipts: None,
            facts: self.facts,
            reached: Box::default(),
            end_summaries: Box::default(),
            entry_transfers: Box::default(),
            incoming_calls: Box::default(),
            coverage: self.coverage,
            termination: self.termination,
            work: self.work,
            semantic_work: self.semantic_work,
            metrics: self.metrics,
            witness_store: WitnessArena::new(WitnessRetentionLimits::disabled()).into_store(),
            witness_retention_truncated: self.witness_retention_truncated,
            reuse: self.reuse,
        }
    }

    /// A client refinement publishes its own witnesses. Keep discovery coverage
    /// and facts, but retire the superseded proof graph so callers cannot
    /// reconstruct an unfiltered witness from the refined report.
    pub fn without_witnesses(mut self) -> Self {
        for row in &mut self.reached {
            row.witnesses = WitnessAlternatives::default();
            row.witness_owner = None;
        }
        for row in &mut self.end_summaries {
            row.witnesses = WitnessAlternatives::default();
            row.witness_owner = None;
        }
        self.incoming_calls = Box::default();
        self.witness_store = WitnessArena::new(WitnessRetentionLimits::disabled()).into_store();
        self
    }

    pub fn with_caller_conversions(mut self, calls: HashSet<CallSiteHandle>) -> Self {
        self.caller_conversions = calls;
        self
    }

    pub fn caller_conversions(&self) -> &HashSet<CallSiteHandle> {
        &self.caller_conversions
    }

    pub fn with_closed_call_eligible(
        mut self,
        calls: HashSet<(CallSiteHandle, OracleCallContext)>,
    ) -> Self {
        self.closed_call_eligible = calls;
        self
    }

    pub fn closed_call_eligible(&self) -> &HashSet<(CallSiteHandle, OracleCallContext)> {
        &self.closed_call_eligible
    }

    #[doc(hidden)]
    pub fn with_closed_call_evaluation_refused(
        mut self,
        calls: HashSet<(CallSiteHandle, OracleCallContext)>,
    ) -> Self {
        self.closed_call_evaluation_refused = calls;
        self
    }

    #[doc(hidden)]
    pub fn closed_call_evaluation_refused(&self) -> &HashSet<(CallSiteHandle, OracleCallContext)> {
        &self.closed_call_evaluation_refused
    }

    pub fn facts(&self) -> &[Fact] {
        &self.facts
    }

    pub fn member_receipts(&self) -> Option<&HashMap<ProcedureHandle, MemberReadReceipt>> {
        self.member_receipts.as_ref()
    }

    pub fn fact(&self, id: FactId) -> Option<&Fact> {
        super::fact_by_id(&self.facts, id)
    }

    pub fn reached(&self) -> &[SummaryReachedFact] {
        &self.reached
    }

    pub fn end_summaries(&self) -> &[TabulationEndSummary] {
        &self.end_summaries
    }

    /// Every exact caller-entry to callee-entry transfer, in deterministic order.
    ///
    /// These rows are retained independently of witnesses. A witness-disabled
    /// solve therefore exposes call topology here while continuing to expose no
    /// [`SummaryIncomingCall`] rows.
    pub fn entry_transfers(&self) -> &[SummaryEntryTransfer] {
        &self.entry_transfers
    }

    /// Every call that produced a callee entry fact, in deterministic order.
    ///
    /// A solve that retained no witnesses publishes none of these rows: their
    /// content is the retained call witness, and without one the row answers
    /// nothing a client can use.
    pub fn incoming_calls(&self) -> &[SummaryIncomingCall] {
        &self.incoming_calls
    }

    /// Every call that produced `entry`'s entry fact from a caller context.
    pub fn incoming_calls_for<'result>(
        &'result self,
        entry: &'result SummaryEntry,
    ) -> impl Iterator<Item = &'result SummaryIncomingCall> + 'result {
        self.incoming_calls
            .iter()
            .filter(move |incoming| incoming.callee() == entry)
    }

    pub const fn coverage(&self) -> &SummaryCoverage {
        &self.coverage
    }

    pub const fn termination(&self) -> SolverTermination {
        self.termination
    }

    pub fn set_query_work(&mut self, work: SolverWork) {
        self.work = work;
    }

    pub const fn work(&self) -> SolverWork {
        self.work
    }

    #[doc(hidden)]
    pub fn witness_node_count(&self) -> usize {
        self.witness_store.node_count()
    }

    pub const fn semantic_work(&self) -> SemanticWork {
        self.semantic_work
    }

    pub const fn metrics(&self) -> SummaryMetrics {
        self.metrics
    }

    pub const fn witness_retention_truncated(&self) -> bool {
        self.witness_retention_truncated
    }

    /// The shared owner allocation and its exclusively owned fact slice.
    pub fn fact_storage_retained_bytes(&self) -> usize {
        size_of::<Box<[Fact]>>()
            .saturating_add(2 * size_of::<usize>())
            .saturating_add(size_of_val(self.facts()))
    }

    pub fn retained_facts_heap(&self, heap: &mut RetainedHeap) {
        heap.arc(&self.facts, |boxed, heap| heap.slice(boxed));
    }

    /// Conservative bytes retained by this immutable result snapshot.
    /// Includes shared fact storage once for this snapshot. Shared semantic
    /// artifacts behind handles and other `Arc`s are intentionally excluded.
    pub fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            .saturating_add(
                self.caller_conversions
                    .capacity()
                    .saturating_mul(size_of::<CallSiteHandle>()),
            )
            .saturating_add(
                self.closed_call_eligible
                    .capacity()
                    .saturating_mul(size_of::<(CallSiteHandle, OracleCallContext)>()),
            )
            .saturating_add(
                self.closed_call_eligible
                    .iter()
                    .map(|(_, context)| size_of_val(context.calls()))
                    .sum::<usize>(),
            )
            .saturating_add(
                self.closed_call_evaluation_refused
                    .capacity()
                    .saturating_mul(size_of::<(CallSiteHandle, OracleCallContext)>()),
            )
            .saturating_add(
                self.closed_call_evaluation_refused
                    .iter()
                    .map(|(_, context)| size_of_val(context.calls()))
                    .sum::<usize>(),
            )
            .saturating_add(self.fact_storage_retained_bytes())
            .saturating_add(size_of_val(self.reached()))
            .saturating_add(size_of_val(self.end_summaries()))
            .saturating_add(size_of_val(self.entry_transfers()))
            .saturating_add(size_of_val(self.coverage.unproven_edges()))
            .saturating_add(size_of_val(self.coverage.partial_edges()))
            .saturating_add(size_of_val(self.coverage.boundaries()))
            .saturating_add(
                self.coverage
                    .unproven_edges()
                    .iter()
                    .chain(self.coverage.partial_edges())
                    .map(SummaryEdge::retained_heap_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(
                self.coverage
                    .boundaries()
                    .iter()
                    .map(SummaryBoundary::retained_heap_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(
                self.reached
                    .iter()
                    .map(SummaryReachedFact::retained_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(
                self.end_summaries
                    .iter()
                    .map(TabulationEndSummary::retained_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(
                self.entry_transfers
                    .iter()
                    .map(|row| {
                        row.source
                            .retained_context_bytes()
                            .saturating_add(row.target.retained_context_bytes())
                    })
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(self.incoming_calls()))
            .saturating_add(
                self.incoming_calls
                    .iter()
                    .map(SummaryIncomingCall::retained_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(self.witness_store.retained_bytes())
    }

    pub fn is_complete(&self) -> bool {
        self.termination.is_fixed_point() && self.coverage.is_complete()
    }

    pub fn reached_at<'result>(
        &'result self,
        point: &'result ProgramPointHandle,
    ) -> impl Iterator<Item = &'result SummaryReachedFact> + 'result {
        self.reached
            .iter()
            .filter(move |reached| reached.point() == point)
    }

    pub fn summaries_for<'result>(
        &'result self,
        entry: &'result SummaryEntry,
    ) -> impl Iterator<Item = &'result TabulationEndSummary> + 'result {
        self.end_summaries
            .iter()
            .filter(move |summary| summary.entry() == entry)
    }

    /// One concrete path that reached `reached` at `quality`.
    ///
    /// This is derivation zero of possibly several. Use
    /// [`SummaryReachedFact::retained_derivations`] with
    /// [`Self::witness_for_reached_derivation`] when the answer is a union over
    /// paths rather than one example of them.
    pub fn witness_for_reached(
        &self,
        reached: &SummaryReachedFact,
        quality: PathQuality,
        limits: WitnessReconstructionLimits,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        self.witness_for_reached_derivation(reached, quality, 0, limits)
    }

    /// The `derivation`-th retained path that reached `reached` at `quality`.
    pub fn witness_for_reached_derivation(
        &self,
        reached: &SummaryReachedFact,
        quality: PathQuality,
        derivation: usize,
        limits: WitnessReconstructionLimits,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        let reached_index = self
            .reached
            .iter()
            .position(|candidate| {
                candidate == reached
                    && witness_owners_match(
                        candidate.witness_owner.as_ref(),
                        reached.witness_owner.as_ref(),
                    )
            })
            .ok_or(SummaryWitnessError::TargetNotInResult)?;
        self.witness_for_reached_index(reached_index, quality, derivation, limits)
    }

    pub fn witness_for_reached_index(
        &self,
        reached_index: usize,
        quality: PathQuality,
        derivation: usize,
        limits: WitnessReconstructionLimits,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        let reached = self
            .reached
            .get(reached_index)
            .ok_or(SummaryWitnessError::TargetNotInResult)?;
        // A finding's point value conjoins this row's local quality with its
        // entry-context prefix, which can only degrade it, so the caller may
        // ask for a quality the row holds only in a dominating form. The
        // dominating quality's concrete path witnesses the weaker claim
        // (#1917).
        self.reconstruct_witness(
            reached.path_qualities,
            quality,
            limits,
            WitnessTarget::Reached {
                entry_point: reached.entry.entry_point(),
                entry_fact: reached.entry.entry_fact(),
                point: reached.point(),
                fact: reached.fact(),
            },
            |quality| {
                let derivations = reached.witnesses.ids(quality);
                debug_assert!(
                    derivation == 0 || derivation < derivations.len(),
                    "a derivation index past the retained alternatives is a caller error"
                );
                derivations.get(derivation).copied()
            },
            |quality| reached.witnesses.is_truncated(quality),
        )
    }

    /// The caller-relative witness that reached `incoming`'s call and produced
    /// its callee entry fact.
    ///
    /// The reconstructed path begins at the caller entry's seed and ends at the
    /// call edge whose target is the callee entry point, so its last step's
    /// output fact is exactly `incoming.callee().entry_fact()`.
    pub fn witness_for_incoming_call(
        &self,
        incoming: &SummaryIncomingCall,
        quality: PathQuality,
        limits: WitnessReconstructionLimits,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        self.witness_for_incoming_call_derivation(incoming, quality, 0, limits)
    }

    /// The `derivation`-th retained caller-relative path for `incoming`.
    pub fn witness_for_incoming_call_derivation(
        &self,
        incoming: &SummaryIncomingCall,
        quality: PathQuality,
        derivation: usize,
        limits: WitnessReconstructionLimits,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        let incoming = self
            .incoming_calls
            .iter()
            .find(|candidate| {
                *candidate == incoming
                    && witness_owners_match(
                        candidate.witness_owner.as_ref(),
                        incoming.witness_owner.as_ref(),
                    )
            })
            .ok_or(SummaryWitnessError::TargetNotInResult)?;
        // Same dominance rule as `witness_for_reached_index` (#1917).
        self.reconstruct_witness(
            incoming.path_qualities,
            quality,
            limits,
            WitnessTarget::Reached {
                entry_point: incoming.caller.entry_point(),
                entry_fact: incoming.caller.entry_fact(),
                point: incoming.callee.entry_point(),
                fact: incoming.callee.entry_fact(),
            },
            |quality| {
                let derivations = incoming.witnesses.ids(quality);
                debug_assert!(
                    derivation == 0 || derivation < derivations.len(),
                    "a derivation index past the retained alternatives is a caller error"
                );
                derivations.get(derivation).copied()
            },
            |quality| incoming.witnesses.is_truncated(quality),
        )
    }

    pub fn witness_for_end_summary(
        &self,
        summary: &TabulationEndSummary,
        quality: PathQuality,
        limits: WitnessReconstructionLimits,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        let summary = self
            .end_summaries
            .iter()
            .find(|candidate| {
                *candidate == summary
                    && witness_owners_match(
                        candidate.witness_owner.as_ref(),
                        summary.witness_owner.as_ref(),
                    )
            })
            .ok_or(SummaryWitnessError::TargetNotInResult)?;
        // Same dominance rule as `witness_for_reached_index` (#1917): a
        // caller's conjoined quality may be weaker than any locally retained
        // one, and a dominating retained path witnesses the weaker claim.
        self.reconstruct_witness(
            summary.path_qualities,
            quality,
            limits,
            WitnessTarget::EndSummary {
                entry_point: summary.entry.entry_point(),
                entry_fact: summary.entry.entry_fact(),
                exit: summary.exit(),
                exit_fact: summary.exit_fact(),
            },
            |quality| summary.witnesses.first(quality),
            |quality| summary.witnesses.is_truncated(quality),
        )
    }

    fn reconstruct_witness(
        &self,
        path_qualities: PathQualityFrontier,
        requested_quality: PathQuality,
        limits: WitnessReconstructionLimits,
        target: WitnessTarget<'_>,
        evidence_for: impl FnOnce(PathQuality) -> Option<WitnessEvidenceId>,
        truncated_for: impl FnOnce(PathQuality) -> bool,
    ) -> Result<SummaryWitness, SummaryWitnessError> {
        let Some(quality) = path_qualities.dominating_quality(requested_quality) else {
            return Err(SummaryWitnessError::QualityNotRetained(requested_quality));
        };
        let Some(evidence) = evidence_for(quality) else {
            return if self.witness_retention_truncated {
                Ok(SummaryWitness::retention_truncated_marker(
                    quality, self.reuse,
                ))
            } else {
                Err(SummaryWitnessError::RetentionDisabled)
            };
        };
        self.witness_store
            .reconstruct(evidence, quality, truncated_for(quality), limits, target)
    }
}

fn witness_owners_match(left: Option<&Arc<()>>, right: Option<&Arc<()>>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
        (None, None) => true,
        _ => false,
    }
}

/// Stable malformed-input/provider errors for summary tabulation.
///
/// Cancellation and both solver and semantic budget exhaustion remain normal
/// typed results rather than operational errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SummaryDataflowError {
    FactIdOverflow {
        index: usize,
    },
    WitnessEvidenceIdOverflow {
        index: usize,
    },
    WitnessInvariant(&'static str),
    PointSeedOutsideRoot,
    /// A speculative discovery plan omitted this summarized procedure's
    /// descendants, but the exact entry relation could not be reused. The
    /// client must discard this plan and rebuild without this summary cut.
    MandatorySummaryCutMiss {
        procedure: ProcedureHandle,
    },
    SemanticProvider(SemanticProviderError),
}

impl fmt::Display for SummaryDataflowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FactIdOverflow { index } => {
                write!(formatter, "data-flow fact index {index} exceeds u32")
            }
            Self::WitnessEvidenceIdOverflow { index } => {
                write!(formatter, "witness evidence index {index} exceeds u32")
            }
            Self::WitnessInvariant(reason) => {
                write!(formatter, "summary witness invariant failed: {reason}")
            }
            Self::PointSeedOutsideRoot => formatter
                .write_str("summary point seed belongs to a procedure outside the solve root"),
            Self::MandatorySummaryCutMiss { procedure } => write!(
                formatter,
                "mandatory reusable summary was unavailable for {procedure:?}; rebuild without that cut"
            ),
            Self::SemanticProvider(error) => error.fmt(formatter),
        }
    }
}

impl Error for SummaryDataflowError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FactIdOverflow { .. }
            | Self::WitnessEvidenceIdOverflow { .. }
            | Self::WitnessInvariant(_)
            | Self::PointSeedOutsideRoot
            | Self::MandatorySummaryCutMiss { .. } => None,
            Self::SemanticProvider(error) => Some(error),
        }
    }
}

impl From<SemanticProviderError> for SummaryDataflowError {
    fn from(error: SemanticProviderError) -> Self {
        Self::SemanticProvider(error)
    }
}

fn compare_reached_facts(left: &SummaryReachedFact, right: &SummaryReachedFact) -> Ordering {
    compare_entries(left.entry(), right.entry())
        .then_with(|| left.point().id().cmp(&right.point().id()))
        .then_with(|| left.fact().cmp(&right.fact()))
}

fn compare_end_summaries(left: &TabulationEndSummary, right: &TabulationEndSummary) -> Ordering {
    compare_entries(left.entry(), right.entry())
        .then_with(|| {
            return_kind_ordinal(left.exit_kind()).cmp(&return_kind_ordinal(right.exit_kind()))
        })
        .then_with(|| left.exit_point().id().cmp(&right.exit_point().id()))
        .then_with(|| left.exit_fact().cmp(&right.exit_fact()))
}

fn compare_incoming_calls(left: &SummaryIncomingCall, right: &SummaryIncomingCall) -> Ordering {
    compare_entries(left.callee(), right.callee())
        .then_with(|| compare_entries(left.caller(), right.caller()))
        .then_with(|| left.call_point().id().cmp(&right.call_point().id()))
        .then_with(|| left.call_fact().cmp(&right.call_fact()))
        .then_with(|| compare_call_sites(left.origin(), right.origin()))
}

fn compare_entry_transfers(left: &SummaryEntryTransfer, right: &SummaryEntryTransfer) -> Ordering {
    compare_entries(left.target(), right.target())
        .then_with(|| compare_entries(left.source(), right.source()))
        .then_with(|| left.call_point().id().cmp(&right.call_point().id()))
        .then_with(|| left.call_fact().cmp(&right.call_fact()))
        .then_with(|| compare_call_sites(left.origin(), right.origin()))
        .then_with(|| {
            PathQuality::ALL
                .into_iter()
                .map(|quality| {
                    left.path_qualities()
                        .contains(quality)
                        .cmp(&right.path_qualities().contains(quality))
                })
                .find(|ordering| *ordering != Ordering::Equal)
                .unwrap_or(Ordering::Equal)
        })
}

fn compare_summary_edges(left: &SummaryEdge, right: &SummaryEdge) -> Ordering {
    compare_points(left.source(), right.source())
        .then_with(|| compare_points(left.target(), right.target()))
        .then_with(|| left.kind().sort_key().cmp(&right.kind().sort_key()))
        .then_with(|| compare_optional_call_sites(left.origin(), right.origin()))
        .then_with(|| compare_call_contexts(left.call_context(), right.call_context()))
        .then_with(|| compare_proof(left.proof(), right.proof()))
        .then_with(|| compare_completeness(left.completeness(), right.completeness()))
        .then_with(|| left.implicit_abort_only().cmp(&right.implicit_abort_only()))
}

fn compare_summary_boundaries(left: &SummaryBoundary, right: &SummaryBoundary) -> Ordering {
    compare_points(left.at(), right.at())
        .then_with(|| compare_optional_call_sites(left.origin(), right.origin()))
        .then_with(|| compare_boundary_kinds(left.kind(), right.kind()))
        .then_with(|| left.executed_target.cmp(&right.executed_target))
        .then_with(|| compare_call_contexts(left.call_context(), right.call_context()))
        .then_with(|| {
            compare_boundary_evidence(
                left.proof(),
                left.completeness(),
                left.provenance(),
                right.proof(),
                right.completeness(),
                right.provenance(),
            )
        })
}

fn compare_boundary_kinds(left: &SummaryBoundaryKind, right: &SummaryBoundaryKind) -> Ordering {
    let rank = |kind: &SummaryBoundaryKind| match kind {
        SummaryBoundaryKind::Semantic(_) => 0,
        SummaryBoundaryKind::Dispatch(_) => 1,
        SummaryBoundaryKind::Limit(_) => 2,
        SummaryBoundaryKind::Continuation { .. } => 3,
    };
    rank(left)
        .cmp(&rank(right))
        .then_with(|| match (left, right) {
            (SummaryBoundaryKind::Semantic(left), SummaryBoundaryKind::Semantic(right)) => {
                compare_semantic_status(*left, *right)
            }
            (SummaryBoundaryKind::Dispatch(left), SummaryBoundaryKind::Dispatch(right)) => {
                compare_dispatch_boundaries(left, right)
            }
            (SummaryBoundaryKind::Limit(left), SummaryBoundaryKind::Limit(right)) => {
                limit_kind_rank(*left).cmp(&limit_kind_rank(*right))
            }
            (
                SummaryBoundaryKind::Continuation {
                    kind: left_kind,
                    state: left_state,
                },
                SummaryBoundaryKind::Continuation {
                    kind: right_kind,
                    state: right_state,
                },
            ) => continuation_kind_rank(*left_kind)
                .cmp(&continuation_kind_rank(*right_kind))
                .then_with(|| compare_continuations(*left_state, *right_state)),
            _ => Ordering::Equal,
        })
}

fn compare_semantic_status(left: SummarySemanticStatus, right: SummarySemanticStatus) -> Ordering {
    left.cmp(&right)
}

fn compare_dispatch_boundaries(
    left: &DispatchBoundaryKind,
    right: &DispatchBoundaryKind,
) -> Ordering {
    let rank = |kind: &DispatchBoundaryKind| match kind {
        DispatchBoundaryKind::External(_) => 0,
        DispatchBoundaryKind::Unmaterialized(_) => 1,
        DispatchBoundaryKind::Deferred { .. } => 2,
        DispatchBoundaryKind::Unresolved => 3,
        DispatchBoundaryKind::Truncated => 4,
        DispatchBoundaryKind::HierarchyUnenumerated => 5,
    };
    rank(left)
        .cmp(&rank(right))
        .then_with(|| match (left, right) {
            (DispatchBoundaryKind::External(left), DispatchBoundaryKind::External(right)) => {
                left.cmp(right)
            }
            (
                DispatchBoundaryKind::Unmaterialized(left),
                DispatchBoundaryKind::Unmaterialized(right),
            ) => left.cmp(right),
            (
                DispatchBoundaryKind::Deferred {
                    target: left_target,
                    kind: left_kind,
                },
                DispatchBoundaryKind::Deferred {
                    target: right_target,
                    kind: right_kind,
                },
            ) => left_target
                .cmp(right_target)
                .then_with(|| left_kind.label().cmp(right_kind.label())),
            _ => Ordering::Equal,
        })
}

fn limit_kind_rank(kind: IcfgLimitKind) -> u8 {
    match kind {
        IcfgLimitKind::CallDepth => 0,
        IcfgLimitKind::Nodes => 1,
        IcfgLimitKind::Edges => 2,
    }
}

fn continuation_kind_rank(kind: CallContinuationKind) -> u8 {
    match kind {
        CallContinuationKind::Normal => 0,
        CallContinuationKind::Exceptional => 1,
    }
}
