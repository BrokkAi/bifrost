//! Demand-driven in-memory summary tabulation.

use crate::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use crate::analyzer::{IAnalyzer, ReadLedger, capture_query_reads};
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::sync::Arc;

use crate::analyzer::semantic::{
    CallBoundary, CallSiteHandle, CallTransfer, CallTransferSet, ControlEdgeId,
    EvidenceCompleteness, IcfgEdgeKind, IcfgExitProfile, IcfgProvider, MatchedReturnProjection,
    OracleCallContext, OracleLimits, ProcedureHandle, ProcedureIcfgBoundary, ProcedureIcfgEdge,
    ProgramPointHandle, ProgramPointId, ProofStatus, SemanticBudget, SemanticOutcome,
    SemanticProviderError, SemanticRequest, SemanticWork,
};
use crate::hash::{HashMap, HashSet};
use crate::ordering::{
    compare_boundary_evidence, compare_call_contexts, compare_call_sites, compare_completeness,
    compare_continuations, compare_optional_call_sites, compare_points, compare_procedures,
    compare_proof,
};

use super::transfer::{TransferEvaluation, TransferScratch, evaluate_transfer};
use super::witness::{
    WitnessAdmission, WitnessAlternatives, WitnessArena, WitnessCandidateBudget, WitnessEvidenceId,
    WitnessEvidenceNode, WitnessStaging,
};
use super::{
    DataflowEdge, DataflowRequest, DistributiveDataflowProblem, FactId, MemberReadReceipt,
    PathQuality, PathQualityFrontier, SolverTermination, SolverWork, SummaryBoundary,
    SummaryBoundaryKind, SummaryCallCycle, SummaryCoverage, SummaryDataflowError,
    SummaryDataflowResult, SummaryEdge, SummaryEntry, SummaryEntryTransfer, SummaryIncomingCall,
    SummaryMetrics, SummaryReachedFact, SummarySemanticStatus, TabulationEndSummary,
    WitnessRetentionLimits, call_observation_edge,
};

const ZERO_FACT_ID: FactId = FactId::new(0);

#[cfg(test)]
thread_local! {
    static CANCEL_NEXT_REUSABLE_ENTRY_BEFORE_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LAST_REUSABLE_ENTRY_RESERVATION: std::cell::Cell<Option<SolverWork>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn cancel_next_reusable_entry_before_commit() {
    CANCEL_NEXT_REUSABLE_ENTRY_BEFORE_COMMIT.with(|armed| armed.set(true));
}

#[cfg(test)]
pub(crate) fn take_last_reusable_entry_reservation() -> Option<SolverWork> {
    LAST_REUSABLE_ENTRY_RESERVATION.with(std::cell::Cell::take)
}

type CachedCallOutcome = Arc<SemanticOutcome<CallTransferSet>>;
type CachedExitOutcome = Arc<SemanticOutcome<Arc<IcfgExitProfile>>>;
type ExitCacheKey = (ProcedureHandle, ProgramPointId, ProgramPointId);
type ProviderCacheLookup<T> = Result<(T, bool), SolverTermination>;

/// Repeated absorption inflates counts; consumers use only whether evidence exists.
fn absorb_reads(receipt: &mut MemberReadReceipt, reads: &ReadLedger) {
    receipt.keys.extend(reads.keys());
    let channels = reads.channels();
    receipt.channels.unattributed_reads |= usize::from(channels.unattributed_reads != 0);
    receipt.channels.reuse_refused |= channels.reuse_refused;
    receipt.channels.store_failed |= channels.store_failed;
    receipt.channels.join_execution_evidence(&channels);
}

#[cfg(test)]
mod verdict_aggregation_tests {
    use super::*;
    use crate::analyzer::reuse_verdict::ExecutionCause;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17818: member receipt aggregation dropped verdict-only evidence"
    )]
    fn absorb_reads_preserves_verdict_and_causes_without_counts() {
        let ledger = ReadLedger::new();
        let verdict = ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap);
        ledger.join_verdict(verdict);
        let mut receipt = MemberReadReceipt::default();
        absorb_reads(&mut receipt, &ledger);
        assert_eq!(receipt.channels.explicit_verdict, verdict);
        assert_ne!(receipt.channels.verdict_causes & verdict.cause_bit(), 0);
        assert_eq!(receipt.channels.execution_dependences, 0);
        assert!(!receipt.channels.reuse_refused);
    }
}

fn edge_needs_coverage(
    request: &DataflowRequest<'_>,
    proof: &ProofStatus,
    completeness: &EvidenceCompleteness,
) -> Result<bool, SolverTermination> {
    if request.cancellation.is_cancelled() {
        return Err(SolverTermination::Cancelled);
    }
    Ok(!matches!(proof, ProofStatus::Proven)
        || !matches!(completeness, EvidenceCompleteness::Complete))
}

/// One validated reusable entry-to-exit relation remapped into live facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReusableEndSummary<Fact> {
    pub exit_kind: crate::analyzer::semantic::ReturnTransferKind,
    pub exit_fact: Fact,
    pub qualities: Box<[PathQuality]>,
    pub evidence: Option<Box<[QualityEvidence<Fact>]>>,
}

/// A complete, live witness for one quality in a reusable row.
///
/// Under strict witness retention every row of a served entry carries one of
/// these for each quality in its `qualities`, paired by quality, never by
/// position. The solver validates and stages them before it installs the
/// entry; any row without matching evidence makes the lookup a miss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityEvidence<Fact> {
    pub quality: PathQuality,
    pub fragment: WitnessFragment<Fact>,
}

/// A callee-relative path from its entry fact to a row's fact: a seed at the
/// callee entry, then edges, as a body solve's reconstruction emits them.
/// A truncated, gap-bearing or omitted path is never a fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessFragment<Fact> {
    pub steps: Box<[super::ReusableWitnessStep<Fact>]>,
}

/// One query-visible internal observation retained by a reusable summary.
///
/// `point` must lie in the summarized procedure itself. The solver rejects any
/// row that names another procedure, which is what keeps a summary relative and
/// replayable. The consequence is that a summary carries no row for anything
/// the summarized procedure calls, so replaying one for a non-leaf callee
/// leaves the transitive callees' rows out of the solve entirely (#2291). A
/// provider that needs those observations to survive must fold them into rows
/// of its own procedure before returning them, the way the taint route does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReusableReachedFact<Fact> {
    pub point: ProgramPointHandle,
    pub fact: Fact,
    pub qualities: Box<[PathQuality]>,
    pub evidence: Option<Box<[QualityEvidence<Fact>]>>,
}

/// Whether a reusable summary's validity contract covers every analyzed
/// procedure the summarized body calls (#2296).
///
/// Replaying a summary skips the summarized body, and with it every call that
/// body makes, so nothing below the summarized callee is entered (#2291). That
/// omission is safe for a completeness verdict only because the summary was
/// itself built by a solve that did walk the subtree and reported itself
/// complete, and because the summary is looked up under a key that pins the
/// analysis inputs of the whole subtree. Both of those rest on one condition:
/// the summary's validity contract has to name every analyzed procedure the
/// summarized body can call. If it does not, the summary can be replayed into
/// a query whose own inputs leave a construct in that subtree unmodeled, and
/// the reuse-backed run would report a completeness the fresh solve refuses.
///
/// A provider states this per summary. Stating it wrongly costs a false
/// completeness claim; refusing costs recomputation, so a provider that cannot
/// tell must report [`SummaryCalledProcedures::MayEscapeContract`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryCalledProcedures {
    /// Every analyzed procedure the summarized body can call is inside the
    /// summary's validity contract, so the summary's construction already
    /// recorded that subtree's state.
    CoveredByContract,
    /// The summarized body can call an analyzed procedure the contract does not
    /// name, or the provider cannot tell. Its summary is not replayable.
    MayEscapeContract,
}

/// Complete reusable relation for one exact callee entry fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReusableProcedureSummary<Fact> {
    pub exits: Box<[ReusableEndSummary<Fact>]>,
    pub reached: Box<[ReusableReachedFact<Fact>]>,
    /// How the summarized procedure's call cycle relates to the solve root.
    /// There is no default: every provider must state this, because stating it
    /// wrongly is the one way to lose the root's own recursive rows (#2285).
    pub call_cycle: SummaryCallCycle,
    /// Whether the summary's validity contract covers what the summarized body
    /// calls. There is no default: stating it wrongly is the one way to claim a
    /// completeness the fresh solve refuses (#2296).
    pub called_procedures: SummaryCalledProcedures,
}

/// Optional cross-query summary oracle used by the query-local tabulator.
///
/// A provider must reserve the callback/output work needed to materialize a
/// returned summary through `request` before allocating its returned rows.
/// Cancellation, exhausted work, or invalid cache state must fail closed. The
/// returned relation must be context-independent for the exact procedure and
/// entry fact: query-local tabulation intentionally deduplicates entries by
/// that identity. Context-sensitive clients must decline reuse until their
/// context is represented in a future solver-level entry key.
///
/// `root` is the procedure this solve is rooted at, supplied by the solver so a
/// provider judges the exact query it is answering rather than a root it was
/// built with. A provider must report [`SummaryCallCycle::IncludesRoot`]
/// whenever the summarized procedure and `root` sit in one call cycle, and
/// whenever it cannot tell (#2285). The solver refuses those summaries and
/// solves the body instead. The cost of refusing reuse is recomputation; the
/// cost of claiming [`SummaryCallCycle::ExcludesRoot`] wrongly is a missing
/// fact.
///
/// A returned summary describes only the summarized procedure. Every reached
/// row must name that procedure, and binding the summary replaces the whole
/// body, so a replay never enters anything the procedure calls. Reuse for a
/// non-leaf procedure therefore omits its transitive callees' rows from the
/// solve (#2291). A provider whose consumer reads reached rows rather than only
/// the root's verdict must fold the subtree's observations into rows of the
/// summarized procedure, as `flatten_taint_observations` in
/// `crate::taint::summary` does.
///
/// A provider must also report [`SummaryCalledProcedures`] for the same reason
/// in the completeness dimension (#2296): the skipped subtree contributes no
/// reached rows and no coverage rows, so a consumer that reads completeness as
/// a universally quantified property of those rows would find the quantifier
/// easier to satisfy after a replay. That is sound only while the summary's own
/// validity contract covers the subtree, which is what the provider states
/// here.
///
/// The opt-in root-reuse entry point additionally calls this method with
/// `procedure == root` and the problem's distinguished zero fact. Only a
/// provider whose consumer has an independent completeness rule for omitted
/// root-body rows may answer that lookup. Ordinary reusable-callee solves never
/// request it. The solver still refuses root rows for strict witness retention,
/// explicit entry facts, point seeds, root cycles, and escaping call contracts.
pub trait ReusableSummaryProvider<Fact> {
    fn summary_for(
        &mut self,
        procedure: &ProcedureHandle,
        root: &ProcedureHandle,
        entry_fact: Fact,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<ReusableProcedureSummary<Fact>>, ReusableSummaryError>;

    /// Probe the solve root's Zero-entry relation. Providers that stage
    /// publications transactionally can override this method to distinguish
    /// the solver's one speculative root lookup from an ordinary recursive
    /// call back into the root procedure.
    fn root_summary_for(
        &mut self,
        root: &ProcedureHandle,
        entry_fact: Fact,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<ReusableProcedureSummary<Fact>>, ReusableSummaryError> {
        self.summary_for(root, root, entry_fact, request)
    }

    /// Commit provider-owned cache publications staged while answering an
    /// accepted root lookup. Root lookup is speculative until the solver has
    /// validated the returned relation and reserved all replay work, so a
    /// provider must not make those publications visible before this hook.
    /// An error must leave no partial publication: implementations check
    /// cancellation before their first mutation and, once commit begins,
    /// finish cooperatively and return success.
    fn commit_root_summary(
        &mut self,
        _root: &ProcedureHandle,
        _cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<(), SolverTermination> {
        Ok(())
    }

    /// Discard provider-owned publications staged for a root relation that the
    /// solver refused after lookup.
    fn discard_root_summary(&mut self, _root: &ProcedureHandle) {}
}

/// A reusable-summary lookup either stopped the whole solve or proved that a
/// speculative discovery cut cannot be honored by this plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReusableSummaryError {
    Terminated(SolverTermination),
    MandatoryCutMiss,
}

impl From<SolverTermination> for ReusableSummaryError {
    fn from(termination: SolverTermination) -> Self {
        Self::Terminated(termination)
    }
}

pub(crate) struct NoReusableSummaries;

impl<Fact> ReusableSummaryProvider<Fact> for NoReusableSummaries {
    fn summary_for(
        &mut self,
        _procedure: &ProcedureHandle,
        _root: &ProcedureHandle,
        _entry_fact: Fact,
        _request: &mut DataflowRequest<'_>,
    ) -> Result<Option<ReusableProcedureSummary<Fact>>, ReusableSummaryError> {
        Ok(None)
    }
}

/// One explicit fact seed at a program point in the solve root.
///
/// Point seeds use the distinguished zero fact as their relative root-entry
/// relation. This preserves the summary solver's entry-to-point relation while
/// allowing clients to begin propagation at source observations that occur
/// after procedure entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryPointSeed<Fact> {
    point: ProgramPointHandle,
    fact: Fact,
}

impl<Fact> SummaryPointSeed<Fact> {
    pub const fn new(point: ProgramPointHandle, fact: Fact) -> Self {
        Self { point, fact }
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn fact(&self) -> &Fact {
        &self.fact
    }
}

/// One root procedure and its explicit entry and point facts for a summary solve.
///
/// The root's declared entry point is implicit. The distinguished zero fact is
/// always added as its own relative entry relation.
#[derive(Clone, Copy)]
pub struct SummarySolveInput<'input, Fact> {
    root: &'input ProcedureHandle,
    entry_facts: &'input [Fact],
    point_seeds: &'input [SummaryPointSeed<Fact>],
    witness_retention: WitnessRetentionLimits,
    call_context_limits: Option<OracleLimits>,
    member_read_analyzer: Option<&'input dyn IAnalyzer>,
}

impl<Fact: std::fmt::Debug> std::fmt::Debug for SummarySolveInput<'_, Fact> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SummarySolveInput")
            .field("root", &self.root)
            .field("entry_facts", &self.entry_facts)
            .field("point_seeds", &self.point_seeds)
            .field("witness_retention", &self.witness_retention)
            .field("call_context_limits", &self.call_context_limits)
            .field("member_read_receipts", &self.member_read_analyzer.is_some())
            .finish()
    }
}

impl<'input, Fact> SummarySolveInput<'input, Fact> {
    pub const fn new(root: &'input ProcedureHandle, entry_facts: &'input [Fact]) -> Self {
        Self {
            root,
            entry_facts,
            point_seeds: &[],
            witness_retention: WitnessRetentionLimits::disabled(),
            call_context_limits: None,
            member_read_analyzer: None,
        }
    }

    /// Keep bounded caller identity in query-local summary entries and dispatch.
    /// Reusable context-independent summaries are refused in this mode.
    pub const fn with_call_context(mut self, limits: OracleLimits) -> Self {
        self.call_context_limits = Some(limits);
        self
    }

    /// Accumulate the analyzer reads made while processing each member.
    pub const fn with_member_read_receipts(mut self, analyzer: &'input dyn IAnalyzer) -> Self {
        self.member_read_analyzer = Some(analyzer);
        self
    }

    pub const fn root(self) -> &'input ProcedureHandle {
        self.root
    }

    pub const fn entry_facts(self) -> &'input [Fact] {
        self.entry_facts
    }

    pub const fn with_point_seeds(mut self, point_seeds: &'input [SummaryPointSeed<Fact>]) -> Self {
        self.point_seeds = point_seeds;
        self
    }

    pub const fn point_seeds(self) -> &'input [SummaryPointSeed<Fact>] {
        self.point_seeds
    }

    pub const fn with_witness_retention(
        mut self,
        witness_retention: WitnessRetentionLimits,
    ) -> Self {
        self.witness_retention = witness_retention;
        self
    }

    pub const fn witness_retention(self) -> WitnessRetentionLimits {
        self.witness_retention
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct EntryKey {
    context: usize,
    procedure: usize,
    entry_point: ProgramPointId,
    entry_fact: FactId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct PathEdgeKey {
    entry: EntryKey,
    point: ProgramPointId,
    fact: FactId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueuedPath {
    key: PathEdgeKey,
    quality: PathQuality,
    evidence: Option<WitnessEvidenceId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct EndSummaryKey {
    entry: EntryKey,
    exit_point: ProgramPointId,
    exit_fact: FactId,
}

#[derive(Debug, Clone)]
struct EndSummaryRow {
    key: EndSummaryKey,
    exit: Arc<IcfgExitProfile>,
    qualities: PathQualityFrontier,
    witnesses: WitnessAlternatives,
}

/// Whether `evidence` is complete, valid witness evidence for one reusable row.
///
/// There must be exactly one fragment for each quality in `qualities`, and
/// each fragment must be the path a body solve would have retained for that
/// quality: a seed at the callee entry with the entry fact, then edges with
/// point and fact continuity, ending at the row's point with the row's fact,
/// within the default reconstruction step limit, and degrading to exactly
/// the quality it serves. Gap, omitted and receiver steps are never part of an
/// admitted fragment: a body solve's Step nodes never carry them.
fn reusable_row_evidence_admits<Fact: Eq>(
    evidence: Option<&[QualityEvidence<Fact>]>,
    qualities: &[PathQuality],
    entry_point: &ProgramPointHandle,
    entry_fact: &Fact,
    end_point: &ProgramPointHandle,
    end_fact: &Fact,
) -> bool {
    let Some(evidence) = evidence else {
        return false;
    };
    let served = qualities.iter().copied().collect::<HashSet<_>>();
    let carried = evidence
        .iter()
        .map(|evidence| evidence.quality)
        .collect::<HashSet<_>>();
    if served != carried || carried.len() != evidence.len() {
        return false;
    }
    evidence.iter().all(|evidence| {
        fragment_quality(
            &evidence.fragment.steps,
            entry_point,
            entry_fact,
            end_point,
            end_fact,
        ) == Some(evidence.quality)
    })
}

/// The quality of a structurally valid fragment, or `None` when it is not one.
fn fragment_quality<Fact: Eq>(
    steps: &[super::ReusableWitnessStep<Fact>],
    entry_point: &ProgramPointHandle,
    entry_fact: &Fact,
    end_point: &ProgramPointHandle,
    end_fact: &Fact,
) -> Option<PathQuality> {
    let (seed, edges) = steps.split_first()?;
    if steps.len() > super::WitnessReconstructionLimits::default().max_steps()
        || seed.kind != super::SummaryWitnessStepKind::Seed
        || &seed.source != entry_point
        || seed.target.is_some()
        || seed.origin.is_some()
        || seed.boundary.is_some()
        || seed.receiver_operand.is_some()
        || !matches!(seed.proof, ProofStatus::Proven)
        || !matches!(seed.completeness, EvidenceCompleteness::Complete)
        || &seed.input_fact != entry_fact
        || &seed.output_fact != entry_fact
    {
        return None;
    }
    let mut quality = PathQuality::PROVEN_COMPLETE;
    let mut previous = seed;
    for step in edges {
        if !matches!(step.kind, super::SummaryWitnessStepKind::Edge(_))
            || step.target.is_none()
            || step.receiver_operand.is_some()
            || &step.source != previous.output_point()
            || step.input_fact != previous.output_fact
        {
            return None;
        }
        quality = quality.through_evidence(&step.proof, &step.completeness);
        previous = step;
    }
    (previous.output_point() == end_point && &previous.output_fact == end_fact).then_some(quality)
}

/// Stage an admitted fragment as a chain of Step nodes and return the last
/// node with its quality. A cap refusal leaves the staged nodes uncommitted.
fn stage_fragment_chain<Fact: Copy + Eq + std::hash::Hash>(
    arena: &WitnessArena,
    steps: &[super::ReusableWitnessStep<Fact>],
    fact_ids: &HashMap<Fact, FactId>,
    remaining_relations: Option<usize>,
    staged_nodes: &mut Vec<(WitnessEvidenceId, WitnessEvidenceNode)>,
    staged_bytes: &mut usize,
) -> Result<Option<(WitnessEvidenceId, PathQuality)>, SummaryDataflowError> {
    let mut predecessor = None;
    for step in steps {
        let node = WitnessEvidenceNode::fragment_step(
            predecessor,
            step.bind(fact_ids[&step.input_fact], fact_ids[&step.output_fact]),
        );
        let quality = node.quality();
        let id = arena
            .stage_fragment_node(
                node,
                remaining_relations,
                WitnessStaging::new(staged_nodes, staged_bytes),
            )
            .map_err(|index| SummaryDataflowError::WitnessEvidenceIdOverflow { index })?;
        let Some(id) = id else {
            return Ok(None);
        };
        predecessor = Some((id, quality));
    }
    Ok(Some(predecessor.expect("admitted fragments are not empty")))
}

// A reusable entry is prepared in full before any of its rows enter the solver.
struct PreparedReusableExit {
    key: EndSummaryKey,
    exit: Arc<IcfgExitProfile>,
    quality: PathQuality,
    frontier_changed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct IncomingKey {
    callee: EntryKey,
    caller: EntryKey,
    call_point: ProgramPointId,
    call_fact: FactId,
    transfer_index: usize,
}

#[derive(Debug, Clone)]
struct IncomingCall {
    key: IncomingKey,
    origin: CallSiteHandle,
    qualities: PathQualityFrontier,
    witnesses: WitnessAlternatives,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MatchedReturnCacheKey {
    context: usize,
    origin: CallSiteHandle,
    transfer_index: usize,
    callee_entry: ProgramPointHandle,
    callee_exit: ProgramPointHandle,
}

#[derive(Debug)]
enum CachedMatchedReturnProjection {
    Edge(Arc<SummaryEdge>),
    Absent,
    Boundary(ProcedureIcfgBoundary),
}

struct StagedFacts<Fact> {
    new_facts: Vec<(Fact, FactId)>,
    ids: Vec<FactId>,
}

enum PathWitnessSource<'edge> {
    PointSeed {
        point: &'edge ProgramPointHandle,
        quality: PathQuality,
    },
    Edge {
        predecessor: WitnessEvidenceId,
        predecessor_quality: PathQuality,
        edge: &'edge ProcedureIcfgEdge,
        input_fact: FactId,
    },
    SummaryApplication {
        incoming: WitnessEvidenceId,
        incoming_quality: PathQuality,
        summary: WitnessEvidenceId,
        summary_quality: PathQuality,
        return_edge: &'edge SummaryEdge,
        input_fact: FactId,
    },
    ReusableSummaryApplication {
        incoming: WitnessEvidenceId,
        incoming_quality: PathQuality,
        summary_quality: PathQuality,
        return_edge: &'edge SummaryEdge,
        input_fact: FactId,
    },
}

impl PathWitnessSource<'_> {
    fn quality(&self) -> PathQuality {
        match self {
            Self::PointSeed { quality, .. } => *quality,
            Self::Edge {
                predecessor_quality,
                edge,
                ..
            } => predecessor_quality.through_evidence(&edge.proof, &edge.completeness),
            Self::SummaryApplication {
                incoming_quality,
                summary_quality,
                return_edge,
                ..
            }
            | Self::ReusableSummaryApplication {
                incoming_quality,
                summary_quality,
                return_edge,
                ..
            } => incoming_quality
                .conjoin(*summary_quality)
                .through_evidence(return_edge.proof(), return_edge.completeness()),
        }
    }

    fn retained_bytes(&self) -> usize {
        match self {
            Self::PointSeed { .. } => WitnessEvidenceNode::seed_retained_bytes(),
            Self::Edge { edge, .. } => WitnessEvidenceNode::edge_retained_bytes(edge),
            Self::SummaryApplication { return_edge, .. } => {
                WitnessEvidenceNode::summary_application_retained_bytes(return_edge)
            }
            Self::ReusableSummaryApplication { return_edge, .. } => {
                WitnessEvidenceNode::summary_application_retained_bytes(return_edge)
            }
        }
    }

    fn evidence_for(&self, output_fact: FactId) -> WitnessEvidenceNode {
        match self {
            Self::PointSeed { point, .. } => {
                WitnessEvidenceNode::seed((*point).clone(), output_fact)
            }
            Self::Edge {
                predecessor,
                predecessor_quality,
                edge,
                input_fact,
            } => WitnessEvidenceNode::edge(
                *predecessor,
                *predecessor_quality,
                edge,
                *input_fact,
                output_fact,
            ),
            Self::SummaryApplication {
                incoming,
                incoming_quality,
                summary,
                summary_quality,
                return_edge,
                input_fact,
            } => WitnessEvidenceNode::summary_application(
                *incoming,
                *incoming_quality,
                *summary,
                *summary_quality,
                return_edge,
                *input_fact,
                output_fact,
            ),
            Self::ReusableSummaryApplication {
                incoming,
                incoming_quality,
                summary_quality,
                return_edge,
                input_fact,
            } => WitnessEvidenceNode::reusable_summary_application(
                *incoming,
                *incoming_quality,
                *summary_quality,
                return_edge,
                *input_fact,
                output_fact,
            ),
        }
    }

    fn matches_derivation(&self, output_fact: FactId, existing: &WitnessEvidenceNode) -> bool {
        match self {
            Self::PointSeed { point, .. } => existing.matches_seed_derivation(point, output_fact),
            Self::Edge {
                predecessor,
                predecessor_quality,
                edge,
                input_fact,
            } => existing.matches_edge_derivation(
                *predecessor,
                *predecessor_quality,
                edge,
                *input_fact,
                output_fact,
            ),
            Self::SummaryApplication {
                incoming,
                incoming_quality,
                summary,
                summary_quality,
                return_edge,
                input_fact,
            } => existing.matches_summary_application_derivation(
                *incoming,
                *incoming_quality,
                *summary,
                *summary_quality,
                return_edge,
                *input_fact,
                output_fact,
            ),
            Self::ReusableSummaryApplication {
                incoming,
                incoming_quality,
                summary_quality,
                return_edge,
                input_fact,
            } => existing.matches_reusable_summary_application_derivation(
                *incoming,
                *incoming_quality,
                *summary_quality,
                return_edge,
                *input_fact,
                output_fact,
            ),
        }
    }
}

struct StagedPathPublication {
    key: PathEdgeKey,
    frontier: PathQualityFrontier,
    frontier_changed: bool,
    witnesses: WitnessAlternatives,
    witnesses_changed: bool,
    queued_evidence: Option<WitnessEvidenceId>,
}

struct StagedIncomingPublication {
    key: IncomingKey,
    existing: Option<usize>,
    frontier: PathQualityFrontier,
    witnesses: WitnessAlternatives,
    frontier_changed: bool,
    witnesses_changed: bool,
    reused_entry: bool,
    activated_evidence: Option<WitnessEvidenceId>,
}

struct SummaryState<'a, Fact> {
    zero_fact: Fact,
    facts: Vec<Fact>,
    fact_ids: HashMap<Fact, FactId>,
    /// The procedure this solve is rooted at, as an index into `procedures`.
    /// `initialize` interns the root first, so this is always zero; it is a
    /// field rather than a literal so the reusable-summary guard names what it
    /// means (#2285).
    root: usize,
    contexts: Vec<OracleCallContext>,
    context_ids: HashMap<OracleCallContext, usize>,
    call_context_limits: Option<OracleLimits>,
    procedures: Vec<ProcedureHandle>,
    procedure_ids: HashMap<ProcedureHandle, usize>,
    point_seeds: HashMap<(usize, ProgramPointId), Vec<Fact>>,
    reached: HashMap<PathEdgeKey, PathQualityFrontier>,
    path_witnesses: HashMap<PathEdgeKey, WitnessAlternatives>,
    worklist: VecDeque<QueuedPath>,
    summaries: Vec<EndSummaryRow>,
    summary_ids: HashMap<EndSummaryKey, usize>,
    summaries_by_entry: HashMap<EntryKey, Vec<usize>>,
    incoming: Vec<IncomingCall>,
    incoming_ids: HashMap<IncomingKey, usize>,
    incoming_by_entry: HashMap<EntryKey, Vec<usize>>,
    reusable_entries: HashSet<EntryKey>,
    /// Reusable entries installed without witness evidence, which happens only
    /// under best-effort retention. Only these may apply a summary without
    /// active summary evidence.
    evidence_free_entries: HashSet<EntryKey>,
    caller_conversions: HashSet<CallSiteHandle>,
    closed_call_eligible: HashSet<(CallSiteHandle, usize)>,
    closed_call_evaluation_refused: HashSet<(CallSiteHandle, usize)>,
    /// Calls whose transfers are the analyzed arms of a sealed family.
    analyzed_family_calls: HashSet<CallSiteHandle>,
    call_cache: HashMap<(CallSiteHandle, usize), CachedCallOutcome>,
    exit_cache: HashMap<ExitCacheKey, CachedExitOutcome>,
    call_to_return_cache: HashMap<(CallSiteHandle, usize), Arc<[ProcedureIcfgEdge]>>,
    /// The provider's infeasible local control edges of each procedure this
    /// solve has entered, by index into `procedures`.
    infeasible_edges: HashMap<usize, Arc<[ControlEdgeId]>>,
    guard_feasibility:
        HashMap<usize, Arc<crate::analyzer::semantic::cfg_algorithms::ProcedureFeasibility>>,
    matched_return_cache: HashMap<MatchedReturnCacheKey, Arc<CachedMatchedReturnProjection>>,
    member_read_analyzer: Option<&'a dyn IAnalyzer>,
    member_receipts: Option<HashMap<ProcedureHandle, MemberReadReceipt>>,
    active_member: Option<ProcedureHandle>,
    call_receipts: HashMap<(CallSiteHandle, usize), Arc<ReadLedger>>,
    exit_receipts: HashMap<ExitCacheKey, Arc<ReadLedger>>,
    call_to_return_receipts: HashMap<(CallSiteHandle, usize), Vec<Arc<ReadLedger>>>,
    matched_return_receipts: HashMap<MatchedReturnCacheKey, Vec<Arc<ReadLedger>>>,
    transfer_scratch: TransferScratch<Fact>,
    unproven_edges: HashSet<Arc<SummaryEdge>>,
    partial_edges: HashSet<Arc<SummaryEdge>>,
    boundaries: HashSet<SummaryBoundary>,
    metrics: SummaryMetrics,
    witness_arena: WitnessArena,
    best_effort_witness_retention: bool,
    complete_reusable_evidence: bool,
    witness_retention_truncated: bool,
    // Execution dependence of the solve's own limits, such as a refused
    // best-effort witness retention limit.
    reuse: ReuseVerdict,
}

impl<'a, Fact> SummaryState<'a, Fact>
where
    Fact: Copy + Eq + std::hash::Hash + Ord,
{
    fn capture_member<T>(
        &mut self,
        member: ProcedureHandle,
        work: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let Some(analyzer) = self.member_read_analyzer else {
            return work(self);
        };
        let previous = self.active_member.replace(member.clone());
        // The solve joins its verdict into the captures open when it returns,
        // after this member's capture has closed. Join here what this member's
        // own limits refused, while its capture still sees it.
        let before = std::mem::replace(&mut self.reuse, ReuseVerdict::Content);
        let (result, reads) = capture_query_reads(analyzer, || {
            let result = work(self);
            if !self.reuse.is_content() {
                analyzer.join_reuse_verdict(self.reuse);
            }
            result
        });
        self.reuse = before.join(self.reuse);
        self.active_member = previous;
        absorb_reads(
            self.member_receipts
                .as_mut()
                .expect("enabled receipts")
                .entry(member)
                .or_default(),
            &reads,
        );
        result
    }

    fn absorb_cached_reads(&mut self, reads: &ReadLedger) {
        if let Some(member) = &self.active_member {
            absorb_reads(
                self.member_receipts
                    .as_mut()
                    .expect("enabled receipts")
                    .entry(member.clone())
                    .or_default(),
                reads,
            );
        }
    }

    fn new(
        zero_fact: Fact,
        witness_retention: WitnessRetentionLimits,
        member_read_analyzer: Option<&'a dyn IAnalyzer>,
    ) -> Self {
        let best_effort_witness_retention = witness_retention.is_best_effort();
        Self {
            zero_fact,
            root: 0,
            contexts: vec![OracleCallContext::empty()],
            context_ids: HashMap::from_iter([(OracleCallContext::empty(), 0)]),
            call_context_limits: None,
            facts: Vec::new(),
            fact_ids: HashMap::default(),
            procedures: Vec::new(),
            procedure_ids: HashMap::default(),
            point_seeds: HashMap::default(),
            reached: HashMap::default(),
            path_witnesses: HashMap::default(),
            worklist: VecDeque::new(),
            summaries: Vec::new(),
            summary_ids: HashMap::default(),
            summaries_by_entry: HashMap::default(),
            incoming: Vec::new(),
            incoming_ids: HashMap::default(),
            incoming_by_entry: HashMap::default(),
            reusable_entries: HashSet::default(),
            evidence_free_entries: HashSet::default(),
            caller_conversions: HashSet::default(),
            closed_call_eligible: HashSet::default(),
            closed_call_evaluation_refused: HashSet::default(),
            analyzed_family_calls: HashSet::default(),
            call_cache: HashMap::default(),
            exit_cache: HashMap::default(),
            call_to_return_cache: HashMap::default(),
            infeasible_edges: HashMap::default(),
            guard_feasibility: HashMap::default(),
            matched_return_cache: HashMap::default(),
            member_read_analyzer,
            member_receipts: member_read_analyzer.map(|_| HashMap::default()),
            active_member: None,
            call_receipts: HashMap::default(),
            exit_receipts: HashMap::default(),
            call_to_return_receipts: HashMap::default(),
            matched_return_receipts: HashMap::default(),
            transfer_scratch: TransferScratch::new(),
            unproven_edges: HashSet::default(),
            partial_edges: HashSet::default(),
            boundaries: HashSet::default(),
            metrics: SummaryMetrics::default(),
            witness_arena: WitnessArena::new(witness_retention),
            best_effort_witness_retention,
            complete_reusable_evidence: witness_retention.requires_complete_reusable_evidence(),
            witness_retention_truncated: false,
            reuse: ReuseVerdict::Content,
        }
    }

    fn abandon_best_effort_witnesses(&mut self) {
        debug_assert!(self.best_effort_witness_retention);
        self.witness_retention_truncated = true;
        self.witness_arena = WitnessArena::new(WitnessRetentionLimits::disabled());
        self.path_witnesses.clear();
        for queued in &mut self.worklist {
            queued.evidence = None;
        }
        for incoming in &mut self.incoming {
            incoming.witnesses = WitnessAlternatives::default();
        }
        for summary in &mut self.summaries {
            summary.witnesses = WitnessAlternatives::default();
        }
    }

    fn mark_reusable_witnesses_omitted(&mut self) {
        debug_assert!(self.best_effort_witness_retention);
        self.witness_retention_truncated = true;
    }

    /// Reserve solver work. A refusal's ambient mark reaches the captures
    /// open now, which may be a member's capture that closes before the solve
    /// returns its termination, so its verdict joins this state's here.
    fn reserve(
        &mut self,
        work: SolverWork,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        let termination = request.reserve(work);
        if let Some(termination) = termination {
            self.reuse.join_in(termination.budget_verdict());
        }
        termination
    }

    fn reserve_summary_application(
        &mut self,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        self.reserve(
            SolverWork {
                summary_applications: 1,
                ..SolverWork::default()
            },
            request,
        )
    }

    fn reserve_coverage_rows(
        &mut self,
        rows: usize,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        self.reserve(
            SolverWork {
                coverage_rows: rows,
                ..SolverWork::default()
            },
            request,
        )
    }

    fn reserve_publication(
        &mut self,
        mut required: SolverWork,
        witness_relations: usize,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        debug_assert_eq!(required.witness_relations, 0);
        if witness_relations == 0 || !self.witness_arena.is_enabled() {
            return self.reserve(required, request);
        }
        if self.best_effort_witness_retention {
            return match request.reserve_optional_witness_relations(required, witness_relations) {
                Ok(Ok(())) => None,
                Ok(Err(refused)) => {
                    self.reuse.join_in(refused.reuse_verdict());
                    self.abandon_best_effort_witnesses();
                    None
                }
                Err(termination) => {
                    self.reuse.join_in(termination.budget_verdict());
                    Some(termination)
                }
            };
        }
        required.witness_relations = witness_relations;
        self.reserve(required, request)
    }

    fn request_witness_staging_capacity(&self, request: &DataflowRequest<'_>) -> Option<usize> {
        self.best_effort_witness_retention
            .then(|| request.remaining_witness_relations())
    }

    fn initialize(
        &mut self,
        input: SummarySolveInput<'_, Fact>,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError> {
        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }

        self.call_context_limits = input.call_context_limits;
        let root = self.intern_procedure(input.root().clone());
        self.root = root;
        let entry_point = input
            .root()
            .point_handle(input.root().semantics().entry_point())
            .ok_or_else(|| {
                SemanticProviderError::internal("summary root procedure has no entry point")
            })?;

        let mut unique_facts = HashSet::default();
        unique_facts.insert(self.zero_fact);
        let mut initial_paths = HashSet::default();
        initial_paths.insert((self.zero_fact, entry_point.id(), self.zero_fact));
        let mut callback_rows = 0usize;
        if let Err(exceeded) = request.budget.check(SolverWork {
            interned_facts: 1,
            reached_states: 1,
            ..SolverWork::default()
        }) {
            return Ok(Some(SolverTermination::ExceededBudget(exceeded)));
        }
        for &seed in input.entry_facts() {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            callback_rows = callback_rows.saturating_add(1);
            let prospective_facts = unique_facts.len() + usize::from(!unique_facts.contains(&seed));
            let prospective_states = initial_paths.len()
                + usize::from(!initial_paths.contains(&(seed, entry_point.id(), seed)));
            if let Err(exceeded) = request.budget.check(SolverWork {
                interned_facts: prospective_facts,
                reached_states: prospective_states,
                callback_rows,
                ..SolverWork::default()
            }) {
                return Ok(Some(SolverTermination::ExceededBudget(exceeded)));
            }
            unique_facts.insert(seed);
            initial_paths.insert((seed, entry_point.id(), seed));
        }

        for seed in input.point_seeds() {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            if seed.point().procedure() != input.root() {
                return Err(SummaryDataflowError::PointSeedOutsideRoot);
            }
            let fact = *seed.fact();
            let prospective_facts = unique_facts.len() + usize::from(!unique_facts.contains(&fact));
            if let Err(exceeded) = request.budget.check(SolverWork {
                interned_facts: prospective_facts,
                reached_states: initial_paths.len(),
                callback_rows,
                ..SolverWork::default()
            }) {
                return Ok(Some(SolverTermination::ExceededBudget(exceeded)));
            }
            unique_facts.insert(fact);
            self.point_seeds
                .entry((root, seed.point().id()))
                .or_default()
                .push(fact);
        }
        for facts in self.point_seeds.values_mut() {
            facts.sort_unstable();
            facts.dedup();
        }

        unique_facts.remove(&self.zero_fact);
        let mut explicit = unique_facts.into_iter().collect::<Vec<_>>();
        explicit.sort_unstable();

        let mut staged_facts = Vec::with_capacity(explicit.len().saturating_add(1));
        let mut staged_fact_ids = HashMap::default();
        staged_facts.push(self.zero_fact);
        staged_fact_ids.insert(self.zero_fact, ZERO_FACT_ID);
        for seed in explicit {
            let index = staged_facts.len();
            let id = FactId::try_from_index(index)
                .map_err(|_| SummaryDataflowError::FactIdOverflow { index })?;
            staged_facts.push(seed);
            staged_fact_ids.insert(seed, id);
        }

        let mut initial_paths = initial_paths.into_iter().collect::<Vec<_>>();
        initial_paths.sort_unstable();
        let staged_states = initial_paths
            .into_iter()
            .map(|(relative_entry_fact, point, fact)| {
                let relative_entry_fact = staged_fact_ids[&relative_entry_fact];
                let fact = staged_fact_ids[&fact];
                let point_handle = input
                    .root()
                    .point_handle(point)
                    .expect("validated point seed remains in its root procedure");
                (
                    PathEdgeKey {
                        entry: EntryKey {
                            context: 0,
                            procedure: root,
                            entry_point: entry_point.id(),
                            entry_fact: relative_entry_fact,
                        },
                        point,
                        fact,
                    },
                    point_handle,
                )
            })
            .collect::<Vec<_>>();
        let mut staged_witness_nodes = Vec::new();
        let mut staged_witness_bytes = 0usize;
        let mut staged_witnesses = Vec::with_capacity(staged_states.len());
        let mut witness_exhausted = false;
        for (key, seed_point) in &staged_states {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            if self.witness_arena.is_enabled() {
                let mut alternatives = WitnessAlternatives::default();
                let admission = self
                    .witness_arena
                    .stage_candidate(
                        &mut alternatives,
                        PathQuality::PROVEN_COMPLETE,
                        WitnessCandidateBudget::new(
                            WitnessEvidenceNode::seed_retained_bytes(),
                            self.request_witness_staging_capacity(request),
                        ),
                        |existing| existing.matches_seed_derivation(seed_point, key.fact),
                        || WitnessEvidenceNode::seed(seed_point.clone(), key.fact),
                        WitnessStaging::new(&mut staged_witness_nodes, &mut staged_witness_bytes),
                    )
                    .map_err(|index| SummaryDataflowError::WitnessEvidenceIdOverflow { index })?;
                match admission {
                    WitnessAdmission::Retained(id) => {
                        debug_assert_eq!(
                            alternatives.first(PathQuality::PROVEN_COMPLETE),
                            Some(id)
                        );
                        staged_witnesses.push(Some(alternatives));
                    }
                    WitnessAdmission::Exhausted(refused) if self.best_effort_witness_retention => {
                        self.reuse.join_in(refused.reuse_verdict());
                        witness_exhausted = true;
                        break;
                    }
                    WitnessAdmission::Duplicate
                    | WitnessAdmission::Truncated
                    | WitnessAdmission::Exhausted(_) => {
                        return Err(SummaryDataflowError::WitnessInvariant(
                            "new root seed did not retain witness evidence",
                        ));
                    }
                }
            } else {
                staged_witnesses.push(None);
            }
        }
        if witness_exhausted {
            self.abandon_best_effort_witnesses();
            staged_witness_nodes.clear();
            staged_witnesses.clear();
            staged_witnesses.resize_with(staged_states.len(), || None);
        }

        if let Some(termination) = self.reserve_publication(
            SolverWork {
                interned_facts: staged_facts.len(),
                reached_states: staged_states.len(),
                callback_rows,
                ..SolverWork::default()
            },
            staged_witness_nodes.len(),
            request,
        ) {
            return Ok(Some(termination));
        }

        self.facts = staged_facts;
        self.fact_ids = staged_fact_ids;
        if self.witness_arena.is_enabled() {
            for (id, node) in staged_witness_nodes {
                self.witness_arena.commit(id, node);
            }
        }
        for ((key, _), witnesses) in staged_states.into_iter().zip(staged_witnesses) {
            let quality = PathQuality::PROVEN_COMPLETE;
            self.reached
                .insert(key, PathQualityFrontier::singleton(quality));
            let witnesses = self
                .witness_arena
                .is_enabled()
                .then_some(witnesses)
                .flatten();
            let evidence = witnesses
                .as_ref()
                .and_then(|alternatives| alternatives.first(quality));
            if let Some(witnesses) = witnesses {
                self.path_witnesses.insert(key, witnesses);
            }
            self.worklist.push_back(QueuedPath {
                key,
                quality,
                evidence,
            });
        }
        Ok(None)
    }

    fn activate_point_seeds<P: DistributiveDataflowProblem<Fact = Fact>>(
        &mut self,
        problem: &P,
        point: &ProgramPointHandle,
        entry: EntryKey,
        quality: PathQuality,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError> {
        let Some(seeds) = self
            .point_seeds
            .get(&(entry.procedure, point.id()))
            .cloned()
        else {
            return Ok(None);
        };
        for fact in seeds {
            if let Some(termination) = self.publish_path_outputs(
                problem,
                entry,
                point.id(),
                quality,
                &[fact],
                Some(PathWitnessSource::PointSeed { point, quality }),
                request,
            )? {
                return Ok(Some(termination));
            }
        }
        Ok(None)
    }

    fn intern_procedure(&mut self, procedure: ProcedureHandle) -> usize {
        if let Some(index) = self.procedure_ids.get(&procedure).copied() {
            return index;
        }
        let index = self.procedures.len();
        self.procedures.push(procedure.clone());
        self.procedure_ids.insert(procedure, index);
        index
    }

    fn stage_facts(
        &self,
        outputs: &[Fact],
        request: &DataflowRequest<'_>,
    ) -> Result<Option<StagedFacts<Fact>>, SummaryDataflowError> {
        if request.cancellation.is_cancelled() {
            return Ok(None);
        }
        let mut new_facts = Vec::new();
        let mut ids = Vec::with_capacity(outputs.len());
        for &output in outputs {
            if request.cancellation.is_cancelled() {
                return Ok(None);
            }
            if let Some(id) = self.fact_ids.get(&output).copied() {
                ids.push(id);
                continue;
            }
            let index = self.facts.len().saturating_add(new_facts.len());
            let id = FactId::try_from_index(index)
                .map_err(|_| SummaryDataflowError::FactIdOverflow { index })?;
            new_facts.push((output, id));
            ids.push(id);
        }
        Ok(Some(StagedFacts { new_facts, ids }))
    }

    fn commit_facts(&mut self, staged: Vec<(Fact, FactId)>) {
        for (fact, id) in staged {
            let expected = FactId::try_from_index(self.facts.len())
                .expect("prevalidated fact index remains representable");
            debug_assert_eq!(id, expected);
            let replaced = self.fact_ids.insert(fact, id);
            debug_assert!(replaced.is_none(), "staged facts are unique");
            self.facts.push(fact);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_path_outputs<P: DistributiveDataflowProblem<Fact = Fact>>(
        &mut self,
        problem: &P,
        entry: EntryKey,
        target: ProgramPointId,
        quality: PathQuality,
        outputs: &[Fact],
        witness_source: Option<PathWitnessSource<'_>>,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError> {
        let Some(staged) = self.stage_facts(outputs, request)? else {
            return Ok(Some(SolverTermination::Cancelled));
        };
        let mut staged_states = Vec::new();
        let mut staged_witness_nodes = Vec::new();
        let mut staged_witness_bytes = 0usize;
        let mut new_reached_states = 0;
        let mut witness_exhausted = false;

        for (&fact, output) in staged.ids.iter().zip(outputs) {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            let key = PathEdgeKey {
                entry,
                point: target,
                fact,
            };
            let existing = self.reached.get(&key).copied();
            let mut prospective = existing.unwrap_or_default();
            let frontier_changed = prospective.insert(quality);
            let mut witnesses = self.path_witnesses.get(&key).cloned().unwrap_or_default();
            let before_witnesses = witnesses.clone();
            if frontier_changed {
                witnesses.retain_frontier(prospective);
            }

            let mut queued_evidence = None;
            let terminal = problem.is_terminal_observation_without_witness(output);
            if self.witness_arena.is_enabled() && !terminal && prospective.contains(quality) {
                let source =
                    witness_source
                        .as_ref()
                        .ok_or(SummaryDataflowError::WitnessInvariant(
                            "enabled witness publication has no derivation",
                        ))?;
                if source.quality() != quality {
                    return Err(SummaryDataflowError::WitnessInvariant(
                        "candidate witness quality does not match path publication",
                    ));
                }
                let admission = self
                    .witness_arena
                    .stage_candidate(
                        &mut witnesses,
                        quality,
                        WitnessCandidateBudget::new(
                            source.retained_bytes(),
                            self.request_witness_staging_capacity(request),
                        ),
                        |existing| source.matches_derivation(fact, existing),
                        || source.evidence_for(fact),
                        WitnessStaging::new(&mut staged_witness_nodes, &mut staged_witness_bytes),
                    )
                    .map_err(|index| SummaryDataflowError::WitnessEvidenceIdOverflow { index })?;
                match admission {
                    WitnessAdmission::Retained(id) => queued_evidence = Some(id),
                    WitnessAdmission::Exhausted(refused) if self.best_effort_witness_retention => {
                        self.reuse.join_in(refused.reuse_verdict());
                        witness_exhausted = true;
                    }
                    WitnessAdmission::Duplicate | WitnessAdmission::Truncated => {}
                    WitnessAdmission::Exhausted(_) => {
                        return Err(SummaryDataflowError::WitnessInvariant(
                            "strict witness retention exhausted without a solver budget",
                        ));
                    }
                }
            }

            if frontier_changed && existing.is_none() {
                new_reached_states += 1;
            }
            if frontier_changed
                && self.witness_arena.is_enabled()
                && !terminal
                && queued_evidence.is_none()
                && !witness_exhausted
            {
                return Err(SummaryDataflowError::WitnessInvariant(
                    "new path quality did not retain witness evidence",
                ));
            }
            let witnesses_changed = witnesses != before_witnesses;
            if frontier_changed || witnesses_changed {
                staged_states.push(StagedPathPublication {
                    key,
                    frontier: prospective,
                    frontier_changed,
                    witnesses,
                    witnesses_changed,
                    queued_evidence,
                });
            }
        }

        if witness_exhausted {
            self.abandon_best_effort_witnesses();
            staged_witness_nodes.clear();
        }
        if let Some(termination) = self.reserve_publication(
            SolverWork {
                interned_facts: staged.new_facts.len(),
                reached_states: new_reached_states,
                callback_rows: outputs.len(),
                propagated_outputs: outputs.len(),
                ..SolverWork::default()
            },
            staged_witness_nodes.len(),
            request,
        ) {
            return Ok(Some(termination));
        }

        self.commit_facts(staged.new_facts);
        if self.witness_arena.is_enabled() {
            for (id, node) in staged_witness_nodes {
                self.witness_arena.commit(id, node);
            }
        }
        for publication in staged_states {
            if self.witness_arena.is_enabled() {
                self.witness_arena
                    .mark_alternatives_truncated(&publication.witnesses);
            }
            if publication.frontier_changed {
                self.reached.insert(publication.key, publication.frontier);
            }
            if self.witness_arena.is_enabled() && publication.witnesses_changed {
                self.path_witnesses
                    .insert(publication.key, publication.witnesses);
            }
            if problem
                .is_terminal_observation_without_witness(&self.facts[publication.key.fact.index()])
            {
                continue;
            }
            let evidence = self
                .witness_arena
                .is_enabled()
                .then_some(publication.queued_evidence)
                .flatten();
            if publication.frontier_changed && !self.witness_arena.is_enabled()
                || evidence.is_some()
            {
                self.worklist.push_back(QueuedPath {
                    key: publication.key,
                    quality,
                    evidence,
                });
            }
        }
        Ok(None)
    }

    fn observe_edge(
        &mut self,
        edge: &ProcedureIcfgEdge,
        context: usize,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        let needs_coverage = match edge_needs_coverage(request, &edge.proof, &edge.completeness) {
            Ok(needs_coverage) => needs_coverage,
            Err(termination) => return Some(termination),
        };
        if !needs_coverage {
            return None;
        }
        let row = Arc::new(SummaryEdge::from_procedure_edge(
            edge,
            &self.contexts[context],
        ));
        self.observe_summary_edge(row, request)
    }

    fn observe_summary_edge(
        &mut self,
        row: Arc<SummaryEdge>,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        let needs_coverage = match edge_needs_coverage(request, row.proof(), row.completeness()) {
            Ok(needs_coverage) => needs_coverage,
            Err(termination) => return Some(termination),
        };
        if !needs_coverage {
            return None;
        }
        // An analyzed family arm is a may-target by construction; every arm is
        // covered, so its selection-only proof is not a coverage gap (#11296).
        let retain_unproven = !matches!(row.proof(), ProofStatus::Proven)
            && !row
                .origin()
                .is_some_and(|call| self.analyzed_family_calls.contains(call))
            && !self.unproven_edges.contains(row.as_ref());
        let retain_partial = !matches!(row.completeness(), EvidenceCompleteness::Complete)
            && !self.partial_edges.contains(row.as_ref());
        let new_rows = usize::from(retain_unproven) + usize::from(retain_partial);
        if let Some(termination) = self.reserve_coverage_rows(new_rows, request) {
            return Some(termination);
        }
        if retain_unproven {
            self.unproven_edges.insert(Arc::clone(&row));
        }
        if retain_partial {
            self.partial_edges.insert(row);
        }
        None
    }

    fn observe_boundary(
        &mut self,
        boundary: ProcedureIcfgBoundary,
        context: usize,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        let row = SummaryBoundary::from_procedure_boundary(boundary, &self.contexts[context]);
        self.retain_boundary(row, request)
    }

    fn retain_boundary(
        &mut self,
        boundary: SummaryBoundary,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        if request.cancellation.is_cancelled() {
            return Some(SolverTermination::Cancelled);
        }
        if self.boundaries.contains(&boundary) {
            return None;
        }
        if let Some(termination) = self.reserve_coverage_rows(1, request) {
            return Some(termination);
        }
        self.boundaries.insert(boundary);
        None
    }

    fn observe_semantic_outcome<T>(
        &mut self,
        at: &ProgramPointHandle,
        origin: Option<CallSiteHandle>,
        context: usize,
        outcome: &SemanticOutcome<T>,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        let status = SummarySemanticStatus::from_outcome(outcome);
        if !status.is_complete() {
            let row = SummaryBoundary::new(
                at.clone(),
                origin,
                SummaryBoundaryKind::Semantic(status),
                &self.contexts[context],
            );
            return self.retain_boundary(row, request);
        }
        None
    }

    fn reserve_provider_materialization(
        &mut self,
        request: &mut DataflowRequest<'_>,
    ) -> Option<SolverTermination> {
        if let Some(termination) = self.reserve(
            SolverWork {
                provider_materializations: 1,
                ..SolverWork::default()
            },
            request,
        ) {
            return Some(termination);
        }
        self.metrics.provider_materializations =
            self.metrics.provider_materializations.saturating_add(1);
        None
    }

    fn cached_call_transfers<Provider>(
        &mut self,
        provider: &Provider,
        point: &ProgramPointHandle,
        call: crate::analyzer::semantic::CallSiteId,
        context: usize,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<ProviderCacheLookup<CachedCallOutcome>, SummaryDataflowError>
    where
        Provider: IcfgProvider + ?Sized,
    {
        if request.cancellation.is_cancelled() {
            return Ok(Err(SolverTermination::Cancelled));
        }
        let origin = point
            .procedure()
            .call_site_handle(call)
            .ok_or_else(|| SemanticProviderError::internal("failed to scope summary call"))?;
        if let Some(cached) = self.call_cache.get(&(origin.clone(), context)).cloned() {
            if let Some(reads) = self.call_receipts.get(&(origin.clone(), context)).cloned() {
                self.absorb_cached_reads(&reads);
            }
            self.metrics.provider_cache_hits = self.metrics.provider_cache_hits.saturating_add(1);
            return Ok(Ok((cached, false)));
        }
        if let Some(termination) = self.reserve_provider_materialization(request) {
            return Ok(Err(termination));
        }
        let mut semantic_request = SemanticRequest::new(semantic_budget, request.cancellation);
        let mut build = || {
            provider.call_transfers_in_context(
                point.procedure(),
                call,
                &self.contexts[context],
                &mut semantic_request,
            )
        };
        let (outcome, reads) = if let Some(analyzer) = self.member_read_analyzer {
            let (outcome, reads) = capture_query_reads(analyzer, build);
            (outcome?, Some(reads))
        } else {
            (build()?, None)
        };
        let outcome = outcome.map(canonicalize_call_transfer_set);
        if let Some(transfers) = outcome.available_value() {
            if transfers.caller_conversion_may_run_user_code {
                self.caller_conversions.insert(origin.clone());
            }
            let semantic_call = point
                .procedure()
                .semantics()
                .call_site(call)
                .ok_or_else(|| {
                    SemanticProviderError::internal("summary invoke event has no call row")
                })?;
            crate::analyzer::semantic::icfg::validate_call_transfer_set(
                point.procedure(),
                semantic_call,
                transfers,
            )?;
        }
        let outcome = Arc::new(outcome);
        self.call_cache
            .insert((origin.clone(), context), Arc::clone(&outcome));
        if let Some(reads) = reads {
            self.call_receipts.insert((origin, context), reads);
        }
        Ok(Ok((outcome, true)))
    }

    fn cached_exit_profile<Provider>(
        &mut self,
        provider: &Provider,
        entry: &ProgramPointHandle,
        point: &ProgramPointHandle,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<ProviderCacheLookup<CachedExitOutcome>, SummaryDataflowError>
    where
        Provider: IcfgProvider + ?Sized,
    {
        if request.cancellation.is_cancelled() {
            return Ok(Err(SolverTermination::Cancelled));
        }
        let cache_key = (point.procedure().clone(), entry.id(), point.id());
        if let Some(cached) = self.exit_cache.get(&cache_key).cloned() {
            if let Some(reads) = self.exit_receipts.get(&cache_key).cloned() {
                self.absorb_cached_reads(&reads);
            }
            self.metrics.provider_cache_hits = self.metrics.provider_cache_hits.saturating_add(1);
            return Ok(Ok((cached, false)));
        }
        if let Some(termination) = self.reserve_provider_materialization(request) {
            return Ok(Err(termination));
        }
        let mut semantic_request = SemanticRequest::new(semantic_budget, request.cancellation);
        let mut build = || provider.exit_profile(entry, point, &mut semantic_request);
        let (outcome, reads) = if let Some(analyzer) = self.member_read_analyzer {
            let (outcome, reads) = capture_query_reads(analyzer, build);
            (outcome?, Some(reads))
        } else {
            (build()?, None)
        };
        if let Some(profile) = outcome.available_value() {
            crate::analyzer::semantic::icfg::validate_exit_profile(entry, point, profile)?;
        }
        let outcome = Arc::new(outcome.map(Arc::new));
        self.exit_cache
            .insert(cache_key.clone(), Arc::clone(&outcome));
        if let Some(reads) = reads {
            self.exit_receipts.insert(cache_key, reads);
        }
        Ok(Ok((outcome, true)))
    }

    fn process_queued<P, Provider, Reusable>(
        &mut self,
        queued: QueuedPath,
        provider: &Provider,
        reusable: &mut Reusable,
        problem: &P,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
        Provider: IcfgProvider + ?Sized,
        Reusable: ReusableSummaryProvider<Fact> + ?Sized,
    {
        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }
        if queued.key.point == queued.key.entry.entry_point
            && self.reusable_entries.contains(&queued.key.entry)
        {
            return Ok(None);
        }
        let frontier = *self
            .reached
            .get(&queued.key)
            .expect("queued summary paths remain in the reached table");
        if !frontier.contains(queued.quality) {
            return Ok(None);
        }
        match (self.witness_arena.is_enabled(), queued.evidence) {
            (true, Some(evidence))
                if self
                    .path_witnesses
                    .get(&queued.key)
                    .is_some_and(|witnesses| witnesses.contains(queued.quality, evidence)) => {}
            (true, _) => {
                return Err(SummaryDataflowError::WitnessInvariant(
                    "queued path does not have active witness evidence",
                ));
            }
            (false, Some(_)) => {
                return Err(SummaryDataflowError::WitnessInvariant(
                    "disabled witness retention queued an evidence ID",
                ));
            }
            (false, None) => {}
        }

        let procedure = self.procedures[queued.key.entry.procedure].clone();
        let point = procedure
            .point_handle(queued.key.point)
            .ok_or_else(|| SemanticProviderError::internal("summary worklist point is stale"))?;
        self.guard_feasibility
            .entry(queued.key.entry.procedure)
            .or_insert_with(|| {
                Arc::new(
                    crate::analyzer::semantic::cfg_algorithms::ProcedureFeasibility::new(
                        procedure.semantics(),
                    ),
                )
            });
        let fact = self.facts[queued.key.fact.index()];

        if queued.key.entry.entry_fact == ZERO_FACT_ID
            && queued.key.fact == ZERO_FACT_ID
            && let Some(termination) = self.activate_point_seeds(
                problem,
                &point,
                queued.key.entry,
                queued.quality,
                request,
            )?
        {
            return Ok(Some(termination));
        }

        if is_procedure_exit(&point) {
            if let Some(termination) =
                self.process_exit(provider, &point, queued, problem, semantic_budget, request)?
            {
                return Ok(Some(termination));
            }
            return Ok(None);
        }

        if let Some(call) = crate::analyzer::semantic::icfg::invoked_call_at(&point)? {
            if let Some(termination) = self.process_call(
                provider,
                reusable,
                problem,
                &point,
                call,
                queued,
                fact,
                semantic_budget,
                request,
            )? {
                return Ok(Some(termination));
            }
        } else if let Some(termination) =
            self.process_local_edges(provider, problem, &point, queued, None, request)?
        {
            return Ok(Some(termination));
        }
        Ok(None)
    }

    fn propagate<P, Provider, Reusable>(
        &mut self,
        provider: &Provider,
        reusable: &mut Reusable,
        problem: &P,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<SolverTermination, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
        Provider: IcfgProvider + ?Sized,
        Reusable: ReusableSummaryProvider<Fact> + ?Sized,
    {
        while let Some(queued) = self.worklist.pop_front() {
            let member = self.procedures[queued.key.entry.procedure].clone();
            let result = self.capture_member(member, |state| {
                state.process_queued(
                    queued,
                    provider,
                    reusable,
                    problem,
                    semantic_budget,
                    request,
                )
            });
            if let Some(termination) = result? {
                return Ok(termination);
            }
        }
        if request.cancellation.is_cancelled() {
            Ok(SolverTermination::Cancelled)
        } else {
            Ok(SolverTermination::FixedPoint)
        }
    }

    fn process_exit<P, Provider>(
        &mut self,
        provider: &Provider,
        point: &ProgramPointHandle,
        queued: QueuedPath,
        problem: &P,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
        Provider: IcfgProvider + ?Sized,
    {
        let entry = point
            .procedure()
            .point_handle(queued.key.entry.entry_point)
            .ok_or_else(|| SemanticProviderError::internal("summary entry point is stale"))?;
        let (outcome, _) =
            match self.cached_exit_profile(provider, &entry, point, semantic_budget, request)? {
                Ok(outcome) => outcome,
                Err(termination) => return Ok(Some(termination)),
            };
        if let Some(termination) = self.observe_semantic_outcome(
            point,
            None,
            queued.key.entry.context,
            outcome.as_ref(),
            request,
        ) {
            return Ok(Some(termination));
        }
        if matches!(outcome.as_ref(), SemanticOutcome::Cancelled { .. })
            || request.cancellation.is_cancelled()
        {
            return Ok(Some(SolverTermination::Cancelled));
        }
        let Some(exit) = outcome.available_value().cloned() else {
            return Ok(None);
        };
        self.publish_end_summary(
            queued.key,
            exit,
            queued.quality,
            queued.evidence,
            problem,
            request,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn process_call<P, Provider, Reusable>(
        &mut self,
        provider: &Provider,
        reusable: &mut Reusable,
        problem: &P,
        point: &ProgramPointHandle,
        call: crate::analyzer::semantic::CallSiteId,
        queued: QueuedPath,
        fact: Fact,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
        Provider: IcfgProvider + ?Sized,
        Reusable: ReusableSummaryProvider<Fact> + ?Sized,
    {
        let caller = point.procedure();
        let semantic_call = caller.semantics().call_site(call).ok_or_else(|| {
            SemanticProviderError::internal("summary invoke event has no call row")
        })?;
        self.infeasible_edges
            .entry(queued.key.entry.procedure)
            .or_insert_with(|| {
                provider
                    .infeasible_control_edges(caller, request.cancellation)
                    .into()
            });
        let origin = caller
            .call_site_handle(call)
            .ok_or_else(|| SemanticProviderError::internal("failed to scope summary invoke"))?;
        let (outcome, newly_materialized) = match self.cached_call_transfers(
            provider,
            point,
            call,
            queued.key.entry.context,
            semantic_budget,
            request,
        )? {
            Ok(outcome) => outcome,
            Err(termination) => return Ok(Some(termination)),
        };
        // A sealed family whose every arm this problem analyzes accounts for
        // the dispatch's selection-only weakness (#11296). Budget-limited,
        // cancelled, unknown and ambiguous outcomes never qualify.
        // The solver keeps the analyzed arms in place of the raw answer, so
        // call, observation and matched-return edges and later cache hits all
        // read the same factored evidence.
        let analyzed_family = match outcome.as_ref() {
            SemanticOutcome::Complete { value, work }
            | SemanticOutcome::Unproven {
                partial: value,
                work,
            } if problem.closes_analyzed_dispatch_families() => {
                value.family_closure(&origin).map(|closure| {
                    Arc::new(SemanticOutcome::Complete {
                        value: closure.analyzed_arms(),
                        work: *work,
                    })
                })
            }
            _ => None,
        };
        let outcome = match analyzed_family {
            Some(analyzed) => {
                self.analyzed_family_calls.insert(origin.clone());
                self.call_cache.insert(
                    (origin.clone(), queued.key.entry.context),
                    Arc::clone(&analyzed),
                );
                analyzed
            }
            None => outcome,
        };
        if matches!(outcome.as_ref(), SemanticOutcome::Cancelled { .. })
            || request.cancellation.is_cancelled()
        {
            return Ok(Some(SolverTermination::Cancelled));
        }

        // A call whose callee a curated or policy model replaces keeps its
        // caller-side continuations and its dispatch boundaries, but the
        // solver must not descend into the callee: the model is the call's
        // whole behavior, and mounting an intentionally opaque body would
        // open the exact gaps the model exists to close.
        // A model cannot discharge missing caller evaluation. Keep this
        // separate from dispatch's content-only uncertainty and only retain
        // evidence for reached certified occurrences.
        let certified = origin
            .procedure()
            .semantics()
            .certified_call(origin.id())
            .is_some();
        if certified
            && outcome.available_value().is_some_and(|transfers| {
                transfers.caller_evaluation
                    != crate::analyzer::semantic::CallEvaluationStatus::Complete
            })
            && !self
                .closed_call_evaluation_refused
                .contains(&(origin.clone(), queued.key.entry.context))
        {
            if let Some(termination) = request.reserve(SolverWork {
                callback_rows: 1 + self.contexts[queued.key.entry.context].calls().len(),
                ..SolverWork::default()
            }) {
                return Ok(Some(termination));
            }
            self.closed_call_evaluation_refused
                .insert((origin.clone(), queued.key.entry.context));
            let boundary = SummaryBoundary::new(
                point.clone(),
                Some(origin.clone()),
                SummaryBoundaryKind::Semantic(SummarySemanticStatus::Unknown),
                &self.contexts[queued.key.entry.context],
            );
            if let Some(termination) = self.retain_boundary(boundary, request) {
                return Ok(Some(termination));
            }
        }
        let replaced_by_closed_call = certified
            && crate::analyzer::semantic::icfg::closed_call_outcome(outcome.as_ref()).is_some()
            && outcome
                .available_value()
                .is_some_and(|transfers| problem.call_replaced_by_closed_call(&origin, transfers));
        if !replaced_by_closed_call
            && let Some(termination) = self.observe_semantic_outcome(
                point,
                Some(origin.clone()),
                queued.key.entry.context,
                outcome.as_ref(),
                request,
            )
        {
            return Ok(Some(termination));
        }
        if replaced_by_closed_call
            && !self
                .closed_call_eligible
                .contains(&(origin.clone(), queued.key.entry.context))
        {
            if let Some(termination) = request.reserve(SolverWork {
                callback_rows: 1 + self.contexts[queued.key.entry.context].calls().len(),
                ..SolverWork::default()
            }) {
                return Ok(Some(termination));
            }
            self.closed_call_eligible
                .insert((origin.clone(), queued.key.entry.context));
        }
        let replaced = problem.call_replaced_by_model(&origin) || replaced_by_closed_call;
        // A model proven complete in every transfer is the call's whole
        // behavior at the derived tier (#3757): facts cross the call on the
        // caller's own continuation scaffolding, and the dispatch boundary is
        // retained for completion accounting only, so its weaker evidence
        // does not lower the quality of a path through a fully modeled call.
        let replaced_by_proven_model =
            replaced_by_closed_call || (replaced && problem.call_replaced_by_proven_model(&origin));
        if let Some(transfers) = outcome.available_value() {
            let call_to_return_edges = if newly_materialized {
                let mut projected_edges = Vec::new();
                let mut projection_reads = Vec::new();
                for boundary in &transfers.boundaries {
                    if request.cancellation.is_cancelled() {
                        return Ok(Some(SolverTermination::Cancelled));
                    }
                    let call_context = self.contexts[queued.key.entry.context].clone();
                    if let Some(termination) = self.retain_boundary(
                        SummaryBoundary::from_dispatch(
                            point.clone(),
                            boundary.origin.clone(),
                            &boundary.dispatch,
                            &call_context,
                        ),
                        request,
                    ) {
                        return Ok(Some(termination));
                    }
                    let project = || {
                        crate::analyzer::semantic::icfg::project_call_boundary(
                            caller,
                            semantic_call,
                            boundary,
                        )
                    };
                    let projection = if let Some(analyzer) = self.member_read_analyzer {
                        let (projection, reads) = capture_query_reads(analyzer, project);
                        projection_reads.push(reads);
                        projection?
                    } else {
                        project()?
                    };
                    for boundary in projection.boundaries {
                        if let Some(termination) =
                            self.observe_boundary(boundary, queued.key.entry.context, request)
                        {
                            return Ok(Some(termination));
                        }
                    }
                    if !replaced_by_proven_model {
                        projected_edges.extend(projection.edges);
                    }
                }
                // A resolved call also carries the caller's own control
                // continuations (#1952): caller-side facts that are not passed
                // into the callee survive the call unchanged, which used to be
                // carried only by the boundary edges of blanket dispatch gaps.
                // The edges are the caller's own scaffolding, so their
                // evidence is proven and complete. A model-replaced call whose
                // descent set was suppressed still needs them when no boundary
                // arm projects a continuation of its own; a boundary-carrying
                // replaced call keeps exactly its boundary edges, so the model
                // transfer is applied once with the boundary's evidence.
                if problem.resolved_call_to_return()
                    && (!transfers.transfers.is_empty()
                        || (replaced
                            && (transfers.boundaries.is_empty() || replaced_by_proven_model)))
                {
                    for (kind, continuation) in [
                        (
                            IcfgEdgeKind::CallToNormalContinuation,
                            semantic_call.normal_continuation,
                        ),
                        (
                            IcfgEdgeKind::CallToExceptionalContinuation,
                            semantic_call.exceptional_continuation,
                        ),
                    ] {
                        let crate::analyzer::semantic::ControlContinuation::Target(target_id) =
                            continuation
                        else {
                            continue;
                        };
                        let target = caller.point_handle(target_id).ok_or_else(|| {
                            SemanticProviderError::internal(
                                "summary call continuation target is stale",
                            )
                        })?;
                        projected_edges.push(ProcedureIcfgEdge {
                            source: point.clone(),
                            target,
                            kind,
                            origin: Some(origin.clone()),
                            proof: ProofStatus::Proven,
                            completeness: EvidenceCompleteness::Complete,
                            boundary: None,
                        });
                    }
                }
                // A model replaces the callee, not caller-side argument evaluation.
                if transfers.caller_conversion_may_run_user_code {
                    for edge in &mut projected_edges {
                        if matches!(edge.completeness, EvidenceCompleteness::Complete) {
                            edge.completeness = EvidenceCompleteness::Partial(
                                "an argument conversion may run user code".into(),
                            );
                        }
                    }
                }
                let feasibility = &self.guard_feasibility[&queued.key.entry.procedure];
                let provider_excluded = &self.infeasible_edges[&queued.key.entry.procedure];
                projected_edges.retain(|edge| {
                    let kind = match edge.kind {
                        IcfgEdgeKind::CallToNormalContinuation => {
                            crate::analyzer::semantic::ControlEdgeKind::Normal
                        }
                        IcfgEdgeKind::CallToExceptionalContinuation => {
                            crate::analyzer::semantic::ControlEdgeKind::Exceptional
                        }
                        _ => return true,
                    };
                    feasibility.allows_continuation(
                        caller.semantics(),
                        semantic_call.point,
                        edge.target.id(),
                        kind,
                        provider_excluded,
                    )
                });
                projected_edges.sort_by(compare_procedure_edges);
                projected_edges.dedup();
                for edge in &projected_edges {
                    if request.cancellation.is_cancelled() {
                        return Ok(Some(SolverTermination::Cancelled));
                    }
                    if let Some(termination) =
                        self.observe_edge(edge, queued.key.entry.context, request)
                    {
                        return Ok(Some(termination));
                    }
                }
                let projected_edges = Arc::<[ProcedureIcfgEdge]>::from(projected_edges);
                self.call_to_return_cache.insert(
                    (origin.clone(), queued.key.entry.context),
                    Arc::clone(&projected_edges),
                );
                if let Some(reads) = self
                    .call_receipts
                    .get(&(origin.clone(), queued.key.entry.context))
                {
                    projection_reads.push(Arc::clone(reads));
                }
                if self.member_read_analyzer.is_some() {
                    self.call_to_return_receipts
                        .insert((origin.clone(), queued.key.entry.context), projection_reads);
                }
                projected_edges
            } else {
                if let Some(reads) = self
                    .call_to_return_receipts
                    .get(&(origin.clone(), queued.key.entry.context))
                    .cloned()
                {
                    for receipt in &reads {
                        self.absorb_cached_reads(receipt);
                    }
                }
                self.call_to_return_cache
                    .get(&(origin.clone(), queued.key.entry.context))
                    .cloned()
                    .ok_or_else(|| {
                        SemanticProviderError::internal(
                            "summary call-to-return projection is absent from its cache",
                        )
                    })?
            };
            for edge in call_to_return_edges.iter() {
                if request.cancellation.is_cancelled() {
                    return Ok(Some(SolverTermination::Cancelled));
                }
                if let Some(termination) = self.propagate_owned_edge(
                    problem,
                    queued.key.entry,
                    queued.key.fact,
                    queued.quality,
                    queued.evidence,
                    edge,
                    false,
                    request,
                )? {
                    return Ok(Some(termination));
                }
            }

            // A model replaces the callee, not a callback the callee may
            // invoke: such an entry is still descended (#17223).
            for (transfer_index, transfer) in transfers.transfers.iter().enumerate() {
                if replaced && !problem.enters_unmodeled_callback(&origin, &transfer.callee) {
                    continue;
                }
                let edge = ProcedureIcfgEdge {
                    source: point.clone(),
                    target: transfer.callee_entry.clone(),
                    kind: IcfgEdgeKind::Call,
                    origin: Some(origin.clone()),
                    proof: transfer.proof.clone(),
                    completeness: transfer.completeness.clone(),
                    boundary: None,
                };
                if newly_materialized
                    && let Some(termination) =
                        self.observe_edge(&edge, queued.key.entry.context, request)
                {
                    return Ok(Some(termination));
                }
                let incoming_quality = queued
                    .quality
                    .through_evidence(&edge.proof, &edge.completeness);
                let descriptor = descriptor(&edge)
                    .with_caller_conversion(self.caller_conversions.contains(&origin))
                    .with_analyzed_family_arm(self.analyzed_family_calls.contains(&origin))
                    .with_call_transfer(transfer)
                    .with_call_context(&self.contexts[queued.key.entry.context])
                    .with_summary_entry_fact(self.facts[queued.key.entry.entry_fact.index()]);
                let outputs = match evaluate_transfer(
                    problem,
                    descriptor,
                    fact,
                    self.zero_fact,
                    queued.key.fact == ZERO_FACT_ID,
                    &mut self.transfer_scratch,
                    request,
                ) {
                    TransferEvaluation::Outputs(outputs) => outputs,
                    TransferEvaluation::Terminated(termination) => {
                        return Ok(Some(termination));
                    }
                };
                // An observation fact emitted while crossing the call edge
                // records a monitored event on the caller's path. Publishing
                // it as a callee entry would sever it from the concrete path
                // that produced it (#1917), so it lands in the calling
                // context at the call point instead.
                let (observations, outputs): (Vec<Fact>, Vec<Fact>) = outputs
                    .into_iter()
                    .partition(|output| problem.is_flow_observation(output));
                if !observations.is_empty() {
                    // The observation's row stays at the call point, so its
                    // witness evidence must also terminate there: record the
                    // crossing as a call-point step carrying the transfer's
                    // own proof and completeness. The step is not an entry
                    // into the callee - the fact never leaves the calling
                    // context - so it must not carry `IcfgEdgeKind::Call`,
                    // which every consumer reads as a call needing a matched
                    // return (#1954). It uses the same continuation kind a
                    // native callee's boundary observation carries.
                    let observation_edge = call_observation_edge(
                        point,
                        &origin,
                        &transfer.proof,
                        &transfer.completeness,
                    );
                    let witness_source = if self.witness_arena.is_enabled() {
                        Some(PathWitnessSource::Edge {
                            predecessor: queued.evidence.ok_or(
                                SummaryDataflowError::WitnessInvariant(
                                    "enabled call observation has no caller evidence",
                                ),
                            )?,
                            predecessor_quality: queued.quality,
                            edge: &observation_edge,
                            input_fact: queued.key.fact,
                        })
                    } else {
                        None
                    };
                    if let Some(termination) = self.publish_path_outputs(
                        problem,
                        queued.key.entry,
                        queued.key.point,
                        incoming_quality,
                        &observations,
                        witness_source,
                        request,
                    )? {
                        return Ok(Some(termination));
                    }
                }
                if let Some(termination) = self.publish_call_outputs(
                    queued.key,
                    queued.quality,
                    queued.evidence,
                    transfer_index,
                    transfer,
                    &edge,
                    incoming_quality,
                    &outputs,
                    problem,
                    request,
                )? {
                    return Ok(Some(termination));
                }
                if let Some(termination) = self.apply_reusable_callee_summaries(
                    provider,
                    reusable,
                    problem,
                    transfer,
                    &outputs,
                    semantic_budget,
                    request,
                )? {
                    return Ok(Some(termination));
                }
            }
        }

        self.process_local_edges(
            provider,
            problem,
            point,
            queued,
            Some(semantic_call),
            request,
        )
    }

    fn process_local_edges<P, Provider>(
        &mut self,
        provider: &Provider,
        problem: &P,
        point: &ProgramPointHandle,
        queued: QueuedPath,
        call: Option<&crate::analyzer::semantic::SemanticCallSite>,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
        Provider: IcfgProvider + ?Sized,
    {
        let procedure = point.procedure();
        let semantics = procedure.semantics();
        // The first path at a procedure asks the provider, inside that
        // procedure's member capture, so its receipt names what the proof
        // read. Later paths of the same procedure run under the same member.
        let infeasible = Arc::clone(
            self.infeasible_edges
                .entry(queued.key.entry.procedure)
                .or_insert_with(|| {
                    provider
                        .infeasible_control_edges(procedure, request.cancellation)
                        .into()
                }),
        );
        let mut previous_projected = None;
        for (edge_id, edge) in semantics.successor_edges(point.id()) {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            if infeasible.contains(&edge_id)
                || self.guard_feasibility[&queued.key.entry.procedure].excludes_edge(edge_id)
            {
                continue;
            }
            if call.is_some_and(|call| {
                crate::analyzer::semantic::icfg::is_call_scaffolding(edge, call)
            }) {
                continue;
            }
            let proven = crate::analyzer::semantic::statement_entries::control_edge_proves_route(
                semantics,
                edge.evidence,
            );
            let projected = (
                edge.kind,
                edge.target_point,
                (!proven).then_some(edge.evidence),
            );
            if previous_projected == Some(projected) {
                continue;
            }
            previous_projected = Some(projected);
            let target = procedure.point_handle(edge.target_point).ok_or_else(|| {
                SemanticProviderError::internal("summary local edge target is stale")
            })?;
            let evidence = semantics
                .evidence_row(edge.evidence)
                .expect("validated local edge has evidence");
            let owned = ProcedureIcfgEdge {
                source: point.clone(),
                target,
                kind: IcfgEdgeKind::Intraprocedural(edge.kind),
                origin: None,
                proof: if proven {
                    ProofStatus::Proven
                } else {
                    evidence.proof.clone()
                },
                completeness: if proven {
                    EvidenceCompleteness::Complete
                } else {
                    evidence.completeness.clone()
                },
                boundary: None,
            };
            if let Some(termination) = self.propagate_owned_edge(
                problem,
                queued.key.entry,
                queued.key.fact,
                queued.quality,
                queued.evidence,
                &owned,
                true,
                request,
            )? {
                return Ok(Some(termination));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn propagate_owned_edge<P>(
        &mut self,
        problem: &P,
        entry: EntryKey,
        fact_id: FactId,
        input_quality: PathQuality,
        predecessor_evidence: Option<WitnessEvidenceId>,
        edge: &ProcedureIcfgEdge,
        observe_evidence: bool,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
    {
        if observe_evidence
            && let Some(termination) = self.observe_edge(edge, entry.context, request)
        {
            return Ok(Some(termination));
        }
        let output_quality = input_quality.through_evidence(&edge.proof, &edge.completeness);
        let target = edge.target.id();
        let flow = descriptor(edge)
            .with_caller_conversion(
                edge.origin
                    .as_ref()
                    .is_some_and(|call| self.caller_conversions.contains(call)),
            )
            .with_closed_call_eligible(
                !self.closed_call_eligible.is_empty()
                    && edge.origin.as_ref().is_some_and(|call| {
                        self.closed_call_eligible
                            .contains(&(call.clone(), entry.context))
                    }),
            )
            .with_summary_entry_fact(self.facts[entry.entry_fact.index()]);
        let outputs = match evaluate_transfer(
            problem,
            flow,
            self.facts[fact_id.index()],
            self.zero_fact,
            fact_id == ZERO_FACT_ID,
            &mut self.transfer_scratch,
            request,
        ) {
            TransferEvaluation::Outputs(outputs) => outputs,
            TransferEvaluation::Terminated(termination) => {
                return Ok(Some(termination));
            }
        };
        let witness_source = if self.witness_arena.is_enabled() {
            Some(PathWitnessSource::Edge {
                predecessor: predecessor_evidence.ok_or(SummaryDataflowError::WitnessInvariant(
                    "enabled edge propagation has no predecessor evidence",
                ))?,
                predecessor_quality: input_quality,
                edge,
                input_fact: fact_id,
            })
        } else {
            None
        };
        self.publish_path_outputs(
            problem,
            entry,
            target,
            output_quality,
            &outputs,
            witness_source,
            request,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_reusable_callee_summaries<P, Provider, Reusable>(
        &mut self,
        provider: &Provider,
        reusable: &mut Reusable,
        problem: &P,
        transfer: &CallTransfer,
        entry_facts: &[Fact],
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
        Provider: IcfgProvider + ?Sized,
        Reusable: ReusableSummaryProvider<Fact> + ?Sized,
    {
        if self.call_context_limits.is_some() {
            return Ok(None);
        }
        for &entry_fact in entry_facts {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            let procedure = self
                .procedure_ids
                .get(&transfer.callee)
                .copied()
                .ok_or_else(|| {
                    SemanticProviderError::internal(
                        "reusable callee was not interned after call publication",
                    )
                })?;
            let entry_fact_id = self.fact_ids.get(&entry_fact).copied().ok_or_else(|| {
                SemanticProviderError::internal(
                    "reusable callee entry fact was not interned after call publication",
                )
            })?;
            let entry = EntryKey {
                context: 0,
                procedure,
                entry_point: transfer.callee_entry.id(),
                entry_fact: entry_fact_id,
            };
            if self.reusable_entries.contains(&entry) {
                continue;
            }
            let root = self.procedures[self.root].clone();
            let summary = match reusable.summary_for(&transfer.callee, &root, entry_fact, request) {
                Ok(Some(summary)) => summary,
                Ok(None) => {
                    self.metrics.reusable_summary_misses =
                        self.metrics.reusable_summary_misses.saturating_add(1);
                    continue;
                }
                Err(ReusableSummaryError::Terminated(termination)) => {
                    return Ok(Some(termination));
                }
                Err(ReusableSummaryError::MandatoryCutMiss) => {
                    return Err(SummaryDataflowError::MandatorySummaryCutMiss {
                        procedure: transfer.callee.clone(),
                    });
                }
            };
            if summary.call_cycle == SummaryCallCycle::IncludesRoot {
                // #2285. A relative summary carries only rows whose entry is
                // its own procedure, and replaying one skips the summarized
                // body. A callee that shares a call cycle with the solve root
                // calls back into the root, and that call would be skipped with
                // the body, so the root would silently lose its own recursive
                // entry and every row reached through it. Refuse the summary
                // and let the worklist solve the callee body: the guard costs
                // recomputation and never a fact.
                self.metrics.reusable_summary_cycle_refusals = self
                    .metrics
                    .reusable_summary_cycle_refusals
                    .saturating_add(1);
                continue;
            }
            if summary.called_procedures == SummaryCalledProcedures::MayEscapeContract {
                // #2296. Binding this summary skips the callee body and every
                // call it makes, so the subtree contributes no reached row and
                // no coverage row to this solve. A consumer that reads
                // completeness as a property of all reached rows and all
                // coverage rows -- `ValueFlowPlan::execution_result_modeled` in
                // `crate::value_flow::plan` is exactly that shape --
                // therefore finds its quantifiers easier to satisfy after the
                // replay than a fresh solve does.
                //
                // What makes that sound is not the quantifier: it is that the
                // summary exists at all. A summary is published only from a
                // solve that reported itself complete, and that solve did walk
                // the subtree, so the subtree's state is already recorded in
                // the summary's existence. That argument holds only while the
                // summary's validity contract covers what the body calls: it is
                // the contract that keeps a summary built under one set of
                // analysis inputs from being replayed into a query whose inputs
                // leave the same subtree unmodeled. When the provider cannot
                // state that, refuse and let the worklist solve the body. The
                // guard costs recomputation and never a completeness claim.
                self.metrics.reusable_summary_called_procedure_refusals = self
                    .metrics
                    .reusable_summary_called_procedure_refusals
                    .saturating_add(1);
                continue;
            }
            // #2291. Every reusable reached row must name the callee's own
            // procedure. That rule is what makes a summary relative and
            // replayable, and it is also the exact reason a replay omits rows:
            // binding a summary skips the callee's body, and with the body the
            // calls that body makes, so nothing below the callee is entered
            // through this bind. For a leaf callee that costs nothing, because
            // the callee's own rows are the whole subtree. For a non-leaf
            // callee the transitive callees' rows are simply absent from the
            // solve.
            //
            // This never touches the queried root's own rows, and it never
            // invents one: the replayed set is a subset of what a fresh solve
            // reaches, and everything outside the summarized subtree still
            // agrees exactly. `deterministic_summary_family_reuse_matches_fresh_and_reference`
            // in `tests/suite_semantic/dataflow_summaries.rs` pins all three of
            // those claims on the `non_leaf_reuse` family of the #1563 gate.
            //
            // No consumer turns the omission into a user-visible verdict today,
            // and each production oracle is in that position for its own
            // reason, not by accident:
            //
            // - The taint oracle folds a subtree's observations into an
            //   ancestor's summary along entry transfers
            //   (`flatten_taint_observations` in `analyzer/taint/summary.rs`)
            //   and re-injects them at the summarized callee's entry point
            //   (`TaintSummaryOracle::summary_for` in the same file), so the
            //   findings and the completeness verdict survive non-leaf reuse.
            //   `taint_client::wrapper_reuses_dependency_bearing_caller_with_transitive_sink_observations`
            //   pins both against an uncached solve.
            // - The typestate oracle cannot reach the case at all. A protocol
            //   summary needs a binding contract, and
            //   `ProtocolSemanticSummarySet::build_binding_contracts` in
            //   `analyzer/typestate/summary.rs` grants one only to a procedure
            //   with no dependencies -- that is, a leaf -- or to a validated
            //   recursive group, and a recursive group with any observed effect
            //   is dropped from publication in the same file. Without a
            //   contract the oracle declines and the projection marks the
            //   procedure ineligible, so no dependency-bearing procedure is
            //   ever published or replayed.
            //
            // A new provider must therefore either carry its subtree's
            // observations forward the way the taint route does, or accept that
            // the rows below its callee are absent. Do not read a missing row
            // from a reuse-backed solve as a proven negative.
            if !super::reusable_summary_rows_are_valid(
                &transfer.callee,
                summary.exits.iter().map(|row| row.qualities.as_ref()),
                summary
                    .reached
                    .iter()
                    .map(|row| (row.qualities.as_ref(), row.point.procedure())),
            ) {
                self.metrics.reusable_summary_misses =
                    self.metrics.reusable_summary_misses.saturating_add(1);
                continue;
            }
            let member = transfer.callee.clone();
            if let Some(termination) = self.capture_member(member, |state| {
                state.install_reusable_entry(
                    provider,
                    problem,
                    transfer,
                    entry,
                    summary,
                    semantic_budget,
                    request,
                )
            })? {
                return Ok(Some(termination));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn install_reusable_entry<P, Provider>(
        &mut self,
        provider: &Provider,
        problem: &P,
        transfer: &CallTransfer,
        entry: EntryKey,
        summary: ReusableProcedureSummary<Fact>,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
        Provider: IcfgProvider + ?Sized,
    {
        // Every served entry must bring complete, valid evidence. A bounded
        // arena may refuse the hit before committing any row or witness node.
        if self.complete_reusable_evidence && !self.witness_arena.is_enabled() {
            self.metrics.reusable_summary_misses =
                self.metrics.reusable_summary_misses.saturating_add(1);
            return Ok(None);
        }
        let strict = self.witness_arena.is_enabled() && self.complete_reusable_evidence;
        let entry_fact = self.facts[entry.entry_fact.index()];
        // Prepare profiles and post-gap qualities before admitting any row.
        // Provider callbacks and their request-local caches may already have run.
        let mut boundaries = HashSet::default();
        let mut exit_rows = Vec::new();
        for (index, row) in summary.exits.iter().enumerate() {
            let point_id = match row.exit_kind {
                crate::analyzer::semantic::ReturnTransferKind::Normal => {
                    transfer.callee.semantics().normal_exit_point()
                }
                crate::analyzer::semantic::ReturnTransferKind::Exceptional => {
                    transfer.callee.semantics().exceptional_exit_point()
                }
            };
            let point = transfer.callee.point_handle(point_id).ok_or_else(|| {
                SemanticProviderError::internal("reusable callee exit point is stale")
            })?;
            let (outcome, _) = match self.cached_exit_profile(
                provider,
                &transfer.callee_entry,
                &point,
                semantic_budget,
                request,
            )? {
                Ok(value) => value,
                Err(termination) => return Ok(Some(termination)),
            };
            let status = SummarySemanticStatus::from_outcome(outcome.as_ref());
            if !status.is_complete() {
                boundaries.insert(SummaryBoundary::new(
                    point.clone(),
                    None,
                    SummaryBoundaryKind::Semantic(status),
                    &self.contexts[entry.context],
                ));
            }
            let Some(exit) = outcome.available_value().cloned() else {
                continue;
            };
            if strict
                && !reusable_row_evidence_admits(
                    row.evidence.as_deref(),
                    &row.qualities,
                    &transfer.callee_entry,
                    &entry_fact,
                    &point,
                    &row.exit_fact,
                )
            {
                self.metrics.reusable_summary_misses =
                    self.metrics.reusable_summary_misses.saturating_add(1);
                return Ok(None);
            }
            exit_rows.push((index, point, exit));
        }
        if strict
            && summary.reached.iter().any(|row| {
                !problem.is_terminal_observation_without_witness(&row.fact)
                    && !reusable_row_evidence_admits(
                        row.evidence.as_deref(),
                        &row.qualities,
                        &transfer.callee_entry,
                        &entry_fact,
                        &row.point,
                        &row.fact,
                    )
            })
        {
            self.metrics.reusable_summary_misses =
                self.metrics.reusable_summary_misses.saturating_add(1);
            return Ok(None);
        }

        let mut facts = summary
            .exits
            .iter()
            .map(|row| row.exit_fact)
            .chain(summary.reached.iter().map(|row| row.fact))
            .collect::<Vec<_>>();
        if strict {
            let evidence = summary
                .exits
                .iter()
                .filter_map(|row| row.evidence.as_deref())
                .chain(
                    summary
                        .reached
                        .iter()
                        .filter_map(|row| row.evidence.as_deref()),
                );
            for step in evidence
                .flatten()
                .flat_map(|evidence| evidence.fragment.steps.iter())
            {
                facts.push(step.input_fact);
                facts.push(step.output_fact);
            }
        }
        facts.sort_unstable();
        facts.dedup();
        let Some(staged) = self.stage_facts(&facts, request)? else {
            return Ok(Some(SolverTermination::Cancelled));
        };
        let staged_ids = facts
            .iter()
            .copied()
            .zip(staged.ids.iter().copied())
            .collect::<HashMap<_, _>>();
        let mut frontiers = HashMap::<EndSummaryKey, PathQualityFrontier>::default();
        let mut prepared = Vec::new();
        for (index, point, exit) in &exit_rows {
            let row = &summary.exits[*index];
            let key = EndSummaryKey {
                entry,
                exit_point: point.id(),
                exit_fact: staged_ids[&row.exit_fact],
            };
            for &quality in row.qualities.iter() {
                let quality = WitnessEvidenceNode::end_summary_quality(quality, exit);
                let frontier = frontiers.entry(key).or_insert_with(|| {
                    self.summary_ids
                        .get(&key)
                        .map(|&id| self.summaries[id].qualities)
                        .unwrap_or_default()
                });
                let changed = frontier.insert(quality);
                prepared.push(PreparedReusableExit {
                    key,
                    exit: Arc::clone(exit),
                    quality,
                    frontier_changed: changed,
                });
            }
        }
        let mut reached_frontiers = HashMap::<PathEdgeKey, PathQualityFrontier>::default();
        for row in &summary.reached {
            let key = PathEdgeKey {
                entry,
                point: row.point.id(),
                fact: staged_ids[&row.fact],
            };
            let frontier = reached_frontiers
                .entry(key)
                .or_insert_with(|| self.reached.get(&key).copied().unwrap_or_default());
            for &quality in row.qualities.iter() {
                frontier.insert(quality);
            }
        }
        let new_reached_states = reached_frontiers
            .keys()
            .filter(|key| !self.reached.contains_key(key))
            .count();
        let new_end_summaries = frontiers
            .keys()
            .filter(|key| !self.summary_ids.contains_key(key))
            .count();
        let new_boundaries = boundaries
            .iter()
            .filter(|boundary| !self.boundaries.contains(*boundary))
            .count();

        // Stage the admitted evidence as ordinary witness nodes, inside the one
        // installation reservation below.
        let mut staged_witness_nodes = Vec::new();
        let mut staged_witness_bytes = 0usize;
        let mut exit_witnesses = HashMap::<EndSummaryKey, WitnessAlternatives>::default();
        let mut activated = HashMap::<(EndSummaryKey, PathQuality), WitnessEvidenceId>::default();
        let mut reached_witnesses = HashMap::<PathEdgeKey, WitnessAlternatives>::default();
        if strict {
            for (index, point, exit) in &exit_rows {
                let row = &summary.exits[*index];
                let key = EndSummaryKey {
                    entry,
                    exit_point: point.id(),
                    exit_fact: staged_ids[&row.exit_fact],
                };
                let frontier = frontiers[&key];
                let witnesses = exit_witnesses.entry(key).or_insert_with(|| {
                    let mut witnesses = self
                        .summary_ids
                        .get(&key)
                        .map(|&id| self.summaries[id].witnesses.clone())
                        .unwrap_or_default();
                    witnesses.retain_frontier(frontier);
                    witnesses
                });
                for evidence in row
                    .evidence
                    .as_deref()
                    .expect("strict evidence was admitted")
                {
                    let Some((last, last_quality)) = stage_fragment_chain(
                        &self.witness_arena,
                        &evidence.fragment.steps,
                        &staged_ids,
                        self.request_witness_staging_capacity(request),
                        &mut staged_witness_nodes,
                        &mut staged_witness_bytes,
                    )?
                    else {
                        self.metrics.reusable_summary_misses =
                            self.metrics.reusable_summary_misses.saturating_add(1);
                        return Ok(None);
                    };
                    debug_assert_eq!(last_quality, evidence.quality);
                    let end = WitnessEvidenceNode::end_summary(
                        last,
                        last_quality,
                        transfer.callee_entry.clone(),
                        entry.entry_fact,
                        Arc::clone(exit),
                        key.exit_fact,
                    );
                    let end_quality = end.quality();
                    let admission = self
                        .witness_arena
                        .stage_candidate(
                            witnesses,
                            end_quality,
                            WitnessCandidateBudget::new(
                                WitnessEvidenceNode::end_summary_retained_bytes(),
                                self.request_witness_staging_capacity(request),
                            ),
                            |existing| {
                                existing.matches_end_summary_derivation(
                                    last,
                                    last_quality,
                                    &transfer.callee_entry,
                                    entry.entry_fact,
                                    exit,
                                    key.exit_fact,
                                )
                            },
                            || end,
                            WitnessStaging::new(
                                &mut staged_witness_nodes,
                                &mut staged_witness_bytes,
                            ),
                        )
                        .map_err(|index| SummaryDataflowError::WitnessEvidenceIdOverflow {
                            index,
                        })?;
                    match admission {
                        WitnessAdmission::Retained(id) => {
                            activated.insert((key, end_quality), id);
                        }
                        WitnessAdmission::Duplicate | WitnessAdmission::Truncated => {
                            self.metrics.reusable_summary_misses =
                                self.metrics.reusable_summary_misses.saturating_add(1);
                            return Ok(None);
                        }
                        WitnessAdmission::Exhausted(refused) => {
                            if self.best_effort_witness_retention {
                                self.reuse.join_in(refused.reuse_verdict());
                                self.metrics.reusable_summary_misses =
                                    self.metrics.reusable_summary_misses.saturating_add(1);
                                return Ok(None);
                            }
                            return Err(SummaryDataflowError::WitnessInvariant(
                                "strict witness retention exhausted without a solver budget",
                            ));
                        }
                    }
                }
            }
            for row in &summary.reached {
                if problem.is_terminal_observation_without_witness(&row.fact) {
                    continue;
                }
                let key = PathEdgeKey {
                    entry,
                    point: row.point.id(),
                    fact: staged_ids[&row.fact],
                };
                let frontier = reached_frontiers[&key];
                let witnesses = reached_witnesses.entry(key).or_insert_with(|| {
                    let mut witnesses = self.path_witnesses.get(&key).cloned().unwrap_or_default();
                    witnesses.retain_frontier(frontier);
                    witnesses
                });
                for evidence in row
                    .evidence
                    .as_deref()
                    .expect("strict evidence was admitted")
                {
                    let (prefix, last) = evidence
                        .fragment
                        .steps
                        .split_last()
                        .map(|(last, prefix)| (prefix, last))
                        .expect("admitted fragments are not empty");
                    let predecessor = if prefix.is_empty() {
                        None
                    } else {
                        let Some(predecessor) = stage_fragment_chain(
                            &self.witness_arena,
                            prefix,
                            &staged_ids,
                            self.request_witness_staging_capacity(request),
                            &mut staged_witness_nodes,
                            &mut staged_witness_bytes,
                        )?
                        else {
                            self.metrics.reusable_summary_misses =
                                self.metrics.reusable_summary_misses.saturating_add(1);
                            return Ok(None);
                        };
                        Some(predecessor)
                    };
                    let step =
                        last.bind(staged_ids[&last.input_fact], staged_ids[&last.output_fact]);
                    let node = WitnessEvidenceNode::fragment_step(predecessor, step);
                    debug_assert_eq!(node.quality(), evidence.quality);
                    let bytes = node.retained_bytes();
                    let admission = self
                        .witness_arena
                        .stage_candidate(
                            witnesses,
                            evidence.quality,
                            WitnessCandidateBudget::new(
                                bytes,
                                self.request_witness_staging_capacity(request),
                            ),
                            |existing| existing == &node,
                            || node.clone(),
                            WitnessStaging::new(
                                &mut staged_witness_nodes,
                                &mut staged_witness_bytes,
                            ),
                        )
                        .map_err(|index| SummaryDataflowError::WitnessEvidenceIdOverflow {
                            index,
                        })?;
                    if let WitnessAdmission::Exhausted(refused) = admission {
                        if self.best_effort_witness_retention {
                            self.reuse.join_in(refused.reuse_verdict());
                            self.metrics.reusable_summary_misses =
                                self.metrics.reusable_summary_misses.saturating_add(1);
                            return Ok(None);
                        }
                        return Err(SummaryDataflowError::WitnessInvariant(
                            "strict witness retention exhausted without a solver budget",
                        ));
                    }
                    // A duplicate is an identical alternative the solver already
                    // retains, for example the seed at a leaf entry, so the
                    // row's evidence is complete, as in a fresh solve. A
                    // truncated alternative is not. Unlike an exit row, a
                    // reached row needs no evidence id to activate.
                    if admission == WitnessAdmission::Truncated {
                        self.metrics.reusable_summary_misses =
                            self.metrics.reusable_summary_misses.saturating_add(1);
                        return Ok(None);
                    }
                }
            }
        }

        let installation_work = SolverWork {
            interned_facts: staged.new_facts.len(),
            reached_states: new_reached_states,
            end_summaries: new_end_summaries,
            coverage_rows: new_boundaries,
            ..SolverWork::default()
        };
        #[cfg(test)]
        LAST_REUSABLE_ENTRY_RESERVATION.with(|last| {
            last.set(Some(SolverWork {
                witness_relations: staged_witness_nodes.len(),
                ..installation_work
            }));
        });
        if let Some(termination) =
            self.reserve_publication(installation_work, staged_witness_nodes.len(), request)
        {
            return Ok(Some(termination));
        }
        #[cfg(test)]
        CANCEL_NEXT_REUSABLE_ENTRY_BEFORE_COMMIT.with(|armed| {
            if armed.replace(false) {
                request.cancellation.cancel();
            }
        });
        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }
        // The entire entry is now a nonfallible commit. Applications below
        // consume their ordinary budgets and never cause a fresh body solve.
        self.commit_facts(staged.new_facts);
        self.boundaries.extend(boundaries);
        for (id, node) in staged_witness_nodes {
            self.witness_arena.commit(id, node);
        }
        for (key, frontier) in reached_frontiers {
            self.reached.insert(key, frontier);
            if let Some(witnesses) = reached_witnesses.remove(&key) {
                self.witness_arena.mark_alternatives_truncated(&witnesses);
                self.path_witnesses.insert(key, witnesses);
            }
        }
        self.metrics.reusable_observations = self
            .metrics
            .reusable_observations
            .saturating_add(summary.reached.len());
        let mut installed = HashSet::default();
        for row in &prepared {
            let key = row.key;
            if !installed.insert(key) {
                continue;
            }
            let qualities = frontiers[&key];
            let witnesses = exit_witnesses.remove(&key).unwrap_or_else(|| {
                self.summary_ids
                    .get(&key)
                    .map(|&id| self.summaries[id].witnesses.clone())
                    .unwrap_or_default()
            });
            self.witness_arena.mark_alternatives_truncated(&witnesses);
            self.install_end_summary_row(key, Arc::clone(&row.exit), qualities, witnesses);
        }
        self.reusable_entries.insert(entry);
        if self.witness_arena.is_enabled() && !strict {
            self.evidence_free_entries.insert(entry);
            self.mark_reusable_witnesses_omitted();
        }
        self.metrics.reusable_summary_hits = self.metrics.reusable_summary_hits.saturating_add(1);
        for row in prepared {
            if !row.frontier_changed {
                continue;
            }
            let evidence = activated.get(&(row.key, row.quality)).copied();
            debug_assert!(!strict || evidence.is_some());
            if let Some(termination) = self.propagate_end_summary(
                self.summary_ids[&row.key],
                row.quality,
                evidence,
                row.frontier_changed,
                problem,
                request,
            )? {
                return Ok(Some(termination));
            }
        }
        Ok(None)
    }

    /// Replace the solve root's exact Zero-entry relation with one reusable
    /// relation. This is deliberately a separate opt-in from callee reuse:
    /// clients that consume arbitrary reached rows or coverage still need to
    /// account for the whole root body being skipped.
    fn apply_reusable_root_summary<P, Provider, Reusable>(
        &mut self,
        provider: &Provider,
        reusable: &mut Reusable,
        problem: &P,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
        Provider: IcfgProvider + ?Sized,
        Reusable: ReusableSummaryProvider<Fact> + ?Sized,
    {
        if self.call_context_limits.is_some() {
            return Ok(None);
        }
        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }
        if self.witness_arena.is_enabled() && !self.best_effort_witness_retention {
            self.metrics.reusable_summary_misses =
                self.metrics.reusable_summary_misses.saturating_add(1);
            return Ok(None);
        }

        let root = self.procedures[self.root].clone();
        let entry_point = root
            .point_handle(root.semantics().entry_point())
            .ok_or_else(|| SemanticProviderError::internal("summary root entry point is stale"))?;
        let entry = EntryKey {
            context: 0,
            procedure: self.root,
            entry_point: entry_point.id(),
            entry_fact: ZERO_FACT_ID,
        };
        // A root lookup is optional speculation. Keep its solver charge in a
        // child ledger until the returned relation passes every admission
        // guard, so a miss or refusal leaves exactly the budget the ordinary
        // root solve would have received.
        let mut probe_budget = request.budget.clone();
        let mut probe_request = DataflowRequest::new(&mut probe_budget, request.cancellation)
            .with_query_plan_config(request.query_plan_config());
        let summary = match reusable.root_summary_for(&root, self.zero_fact, &mut probe_request) {
            Ok(Some(summary)) => summary,
            Ok(None) => {
                reusable.discard_root_summary(&root);
                if request.cancellation.is_cancelled() {
                    return Ok(Some(SolverTermination::Cancelled));
                }
                self.metrics.reusable_summary_misses =
                    self.metrics.reusable_summary_misses.saturating_add(1);
                return Ok(None);
            }
            Err(ReusableSummaryError::Terminated(SolverTermination::Cancelled)) => {
                reusable.discard_root_summary(&root);
                return Ok(Some(SolverTermination::Cancelled));
            }
            Err(ReusableSummaryError::Terminated(
                termination @ SolverTermination::ExceededBudget(_),
            )) => {
                // The probe falls back to the ordinary solve instead of
                // returning this termination, so its refusal's verdict joins
                // the root member's capture here, where its ambient mark went.
                self.reuse.join_in(termination.budget_verdict());
                reusable.discard_root_summary(&root);
                self.metrics.reusable_summary_misses =
                    self.metrics.reusable_summary_misses.saturating_add(1);
                return Ok(None);
            }
            Err(ReusableSummaryError::Terminated(SolverTermination::FixedPoint)) => {
                reusable.discard_root_summary(&root);
                return Err(SemanticProviderError::internal(
                    "reusable summary provider returned fixed point as a termination",
                )
                .into());
            }
            Err(ReusableSummaryError::MandatoryCutMiss) => {
                reusable.discard_root_summary(&root);
                return Err(SummaryDataflowError::MandatorySummaryCutMiss { procedure: root });
            }
        };
        if summary.call_cycle == SummaryCallCycle::IncludesRoot {
            reusable.discard_root_summary(&root);
            self.metrics.reusable_summary_cycle_refusals = self
                .metrics
                .reusable_summary_cycle_refusals
                .saturating_add(1);
            return Ok(None);
        }
        if summary.called_procedures == SummaryCalledProcedures::MayEscapeContract {
            reusable.discard_root_summary(&root);
            self.metrics.reusable_summary_called_procedure_refusals = self
                .metrics
                .reusable_summary_called_procedure_refusals
                .saturating_add(1);
            return Ok(None);
        }
        if !super::reusable_summary_rows_are_valid(
            &root,
            summary.exits.iter().map(|row| row.qualities.as_ref()),
            summary
                .reached
                .iter()
                .map(|row| (row.qualities.as_ref(), row.point.procedure())),
        ) {
            reusable.discard_root_summary(&root);
            self.metrics.reusable_summary_misses =
                self.metrics.reusable_summary_misses.saturating_add(1);
            return Ok(None);
        }
        let mut facts = summary
            .exits
            .iter()
            .map(|row| row.exit_fact)
            .chain(summary.reached.iter().map(|row| row.fact))
            .collect::<Vec<_>>();
        facts.sort_unstable();
        facts.dedup();
        let staged = match self.stage_facts(&facts, &probe_request) {
            Ok(Some(staged)) => staged,
            Ok(None) => {
                reusable.discard_root_summary(&root);
                return Ok(Some(SolverTermination::Cancelled));
            }
            Err(error) => {
                reusable.discard_root_summary(&root);
                return Err(error);
            }
        };
        let staged_ids = facts
            .iter()
            .copied()
            .zip(staged.ids.iter().copied())
            .collect::<HashMap<_, _>>();
        let new_reached_states = summary
            .reached
            .iter()
            .filter(|row| {
                !self.reached.contains_key(&PathEdgeKey {
                    entry,
                    point: row.point.id(),
                    fact: staged_ids[&row.fact],
                })
            })
            .count();
        if let Some(termination) = self.reserve_publication(
            SolverWork {
                interned_facts: staged.new_facts.len(),
                reached_states: new_reached_states,
                ..SolverWork::default()
            },
            0,
            &mut probe_request,
        ) {
            reusable.discard_root_summary(&root);
            return match termination {
                SolverTermination::Cancelled => Ok(Some(SolverTermination::Cancelled)),
                SolverTermination::ExceededBudget(_) => {
                    self.metrics.reusable_summary_misses =
                        self.metrics.reusable_summary_misses.saturating_add(1);
                    Ok(None)
                }
                SolverTermination::FixedPoint => Err(SemanticProviderError::internal(
                    "reusable root publication returned fixed point as a termination",
                )
                .into()),
            };
        }
        if request.cancellation.is_cancelled() {
            reusable.discard_root_summary(&root);
            return Ok(Some(SolverTermination::Cancelled));
        }
        if let Err(termination) = reusable.commit_root_summary(&root, request.cancellation) {
            reusable.discard_root_summary(&root);
            return Ok(Some(termination));
        }
        *request.budget = (*probe_request.budget).clone();
        if self.witness_arena.is_enabled() {
            self.evidence_free_entries.insert(entry);
            self.mark_reusable_witnesses_omitted();
        }
        self.commit_facts(staged.new_facts);
        self.reusable_entries.insert(entry);
        self.metrics.reusable_summary_hits = self.metrics.reusable_summary_hits.saturating_add(1);
        self.metrics.reusable_root_summary_hits =
            self.metrics.reusable_root_summary_hits.saturating_add(1);

        for row in summary.reached {
            let fact = self.fact_ids[&row.fact];
            let path = PathEdgeKey {
                entry,
                point: row.point.id(),
                fact,
            };
            let frontier = self.reached.entry(path).or_default();
            for quality in row.qualities {
                frontier.insert(quality);
            }
            self.metrics.reusable_observations =
                self.metrics.reusable_observations.saturating_add(1);
        }

        for row in summary.exits {
            let exit_point = match row.exit_kind {
                crate::analyzer::semantic::ReturnTransferKind::Normal => {
                    root.semantics().normal_exit_point()
                }
                crate::analyzer::semantic::ReturnTransferKind::Exceptional => {
                    root.semantics().exceptional_exit_point()
                }
            };
            let exit_point = root.point_handle(exit_point).ok_or_else(|| {
                SemanticProviderError::internal("reusable root exit point is stale")
            })?;
            let (outcome, _) = match self.cached_exit_profile(
                provider,
                &entry_point,
                &exit_point,
                semantic_budget,
                request,
            )? {
                Ok(outcome) => outcome,
                Err(termination) => return Ok(Some(termination)),
            };
            if let Some(termination) = self.observe_semantic_outcome(
                &exit_point,
                None,
                entry.context,
                outcome.as_ref(),
                request,
            ) {
                return Ok(Some(termination));
            }
            let Some(exit) = outcome.available_value().cloned() else {
                continue;
            };
            let path = PathEdgeKey {
                entry,
                point: exit_point.id(),
                fact: self.fact_ids[&row.exit_fact],
            };
            for quality in row.qualities {
                if let Some(termination) = self.publish_end_summary(
                    path,
                    Arc::clone(&exit),
                    quality,
                    None,
                    problem,
                    request,
                )? {
                    return Ok(Some(termination));
                }
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_call_outputs<P>(
        &mut self,
        caller_path: PathEdgeKey,
        caller_quality: PathQuality,
        caller_evidence: Option<WitnessEvidenceId>,
        transfer_index: usize,
        transfer: &CallTransfer,
        call_edge: &ProcedureIcfgEdge,
        quality: PathQuality,
        outputs: &[Fact],
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
    {
        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }
        if self.witness_arena.is_enabled() && caller_evidence.is_none() {
            return Err(SummaryDataflowError::WitnessInvariant(
                "enabled call propagation has no caller evidence",
            ));
        }
        let callee_context = if let Some(limits) = self.call_context_limits {
            let context =
                self.contexts[caller_path.entry.context].extended(transfer.origin.clone(), limits);
            if let Some(id) = self.context_ids.get(&context) {
                *id
            } else {
                if let Some(termination) = self.reserve(
                    SolverWork {
                        callback_rows: context.calls().len(),
                        ..SolverWork::default()
                    },
                    request,
                ) {
                    return Ok(Some(termination));
                }
                if let Some(termination) = self.reserve_provider_materialization(request) {
                    return Ok(Some(termination));
                }
                let id = self.contexts.len();
                self.contexts.push(context.clone());
                self.context_ids.insert(context, id);
                id
            }
        } else {
            0
        };
        let callee_procedure = self
            .procedure_ids
            .get(&transfer.callee)
            .copied()
            .unwrap_or(self.procedures.len());
        let mut new_facts = 0usize;

        // Compute the exact fact charge and validate every prospective ID
        // without retaining output-derived rows. Transfer outputs are already
        // canonical, so each missing fact occupies the next missing position.
        for &output in outputs {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            if !self.fact_ids.contains_key(&output) {
                let index = self.facts.len().saturating_add(new_facts);
                FactId::try_from_index(index)
                    .map_err(|_| SummaryDataflowError::FactIdOverflow { index })?;
                new_facts = new_facts.saturating_add(1);
            }
        }

        // Reproduce the established prospective-publication semantics before
        // allocating staging vectors: fact and callback/output work are exact
        // from the first row, while reached and incoming attempts grow one
        // canonical row at a time.
        let mut missing_facts = 0usize;
        let mut new_reached_states = 0usize;
        let mut new_incoming_calls = 0usize;
        for &output in outputs {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            let fact = self.fact_ids.get(&output).copied().unwrap_or_else(|| {
                let index = self.facts.len().saturating_add(missing_facts);
                missing_facts = missing_facts.saturating_add(1);
                FactId::try_from_index(index)
                    .expect("prospective fact IDs were validated during exact sizing")
            });
            let callee = EntryKey {
                context: callee_context,
                procedure: callee_procedure,
                entry_point: transfer.callee_entry.id(),
                entry_fact: fact,
            };
            let path = PathEdgeKey {
                entry: callee,
                point: transfer.callee_entry.id(),
                fact,
            };
            if !self.reached.contains_key(&path) {
                new_reached_states = new_reached_states.saturating_add(1);
            }
            let incoming_key = IncomingKey {
                callee,
                caller: caller_path.entry,
                call_point: caller_path.point,
                call_fact: caller_path.fact,
                transfer_index,
            };
            if !self.incoming_ids.contains_key(&incoming_key) {
                new_incoming_calls = new_incoming_calls.saturating_add(1);
            }
            if let Err(exceeded) = request.budget.check(SolverWork {
                interned_facts: new_facts,
                reached_states: new_reached_states,
                callback_rows: outputs.len(),
                propagated_outputs: outputs.len(),
                incoming_calls: new_incoming_calls,
                ..SolverWork::default()
            }) {
                return Ok(Some(SolverTermination::ExceededBudget(exceeded)));
            }
        }
        debug_assert_eq!(missing_facts, new_facts);

        let Some(staged) = self.stage_facts(outputs, request)? else {
            return Ok(Some(SolverTermination::Cancelled));
        };
        debug_assert_eq!(staged.new_facts.len(), new_facts);
        let mut staged_paths = Vec::with_capacity(outputs.len());
        let mut staged_incoming = Vec::with_capacity(outputs.len());
        let mut staged_witness_nodes = Vec::new();
        let mut staged_witness_bytes = 0usize;
        let mut witness_exhausted = false;
        for &fact in &staged.ids {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            let callee = EntryKey {
                context: callee_context,
                procedure: callee_procedure,
                entry_point: transfer.callee_entry.id(),
                entry_fact: fact,
            };
            let path = PathEdgeKey {
                entry: callee,
                point: transfer.callee_entry.id(),
                fact,
            };
            let existing_path = self.reached.get(&path).copied();
            let mut path_frontier = existing_path.unwrap_or_default();
            let path_frontier_changed = path_frontier.insert(PathQuality::PROVEN_COMPLETE);
            let mut path_witnesses = self.path_witnesses.get(&path).cloned().unwrap_or_default();
            let before_path_witnesses = path_witnesses.clone();
            if path_frontier_changed {
                path_witnesses.retain_frontier(path_frontier);
            }
            let mut path_evidence = None;
            if self.witness_arena.is_enabled() {
                let admission = self
                    .witness_arena
                    .stage_candidate(
                        &mut path_witnesses,
                        PathQuality::PROVEN_COMPLETE,
                        WitnessCandidateBudget::new(
                            WitnessEvidenceNode::seed_retained_bytes(),
                            self.request_witness_staging_capacity(request),
                        ),
                        |existing| existing.matches_seed_derivation(&transfer.callee_entry, fact),
                        || WitnessEvidenceNode::seed(transfer.callee_entry.clone(), fact),
                        WitnessStaging::new(&mut staged_witness_nodes, &mut staged_witness_bytes),
                    )
                    .map_err(|index| SummaryDataflowError::WitnessEvidenceIdOverflow { index })?;
                match admission {
                    WitnessAdmission::Retained(id) => path_evidence = Some(id),
                    WitnessAdmission::Exhausted(refused) if self.best_effort_witness_retention => {
                        self.reuse.join_in(refused.reuse_verdict());
                        witness_exhausted = true;
                    }
                    WitnessAdmission::Duplicate | WitnessAdmission::Truncated => {}
                    WitnessAdmission::Exhausted(_) => {
                        return Err(SummaryDataflowError::WitnessInvariant(
                            "strict witness retention exhausted without a solver budget",
                        ));
                    }
                }
            }
            if path_frontier_changed
                && self.witness_arena.is_enabled()
                && path_evidence.is_none()
                && !witness_exhausted
            {
                return Err(SummaryDataflowError::WitnessInvariant(
                    "new callee entry path did not retain relative seed evidence",
                ));
            }
            let path_witnesses_changed = path_witnesses != before_path_witnesses;
            if path_frontier_changed || path_witnesses_changed {
                staged_paths.push(StagedPathPublication {
                    key: path,
                    frontier: path_frontier,
                    frontier_changed: path_frontier_changed,
                    witnesses: path_witnesses,
                    witnesses_changed: path_witnesses_changed,
                    queued_evidence: path_evidence,
                });
            }

            let incoming_key = IncomingKey {
                callee,
                caller: caller_path.entry,
                call_point: caller_path.point,
                call_fact: caller_path.fact,
                transfer_index,
            };
            let existing_incoming = self.incoming_ids.get(&incoming_key).copied();
            let existing_frontier = existing_incoming.map(|id| self.incoming[id].qualities);
            let mut incoming_frontier = existing_frontier.unwrap_or_default();
            let incoming_frontier_changed = incoming_frontier.insert(quality);
            let mut incoming_witnesses = existing_incoming
                .map(|id| self.incoming[id].witnesses.clone())
                .unwrap_or_default();
            let before_incoming_witnesses = incoming_witnesses.clone();
            if incoming_frontier_changed {
                incoming_witnesses.retain_frontier(incoming_frontier);
            }
            let mut incoming_evidence = None;
            if self.witness_arena.is_enabled() && incoming_frontier.contains(quality) {
                if caller_quality.through_evidence(&call_edge.proof, &call_edge.completeness)
                    != quality
                {
                    return Err(SummaryDataflowError::WitnessInvariant(
                        "incoming call evidence quality does not match publication",
                    ));
                }
                let admission = self
                    .witness_arena
                    .stage_candidate(
                        &mut incoming_witnesses,
                        quality,
                        WitnessCandidateBudget::new(
                            WitnessEvidenceNode::edge_retained_bytes(call_edge),
                            self.request_witness_staging_capacity(request),
                        ),
                        |existing| {
                            existing.matches_edge_derivation(
                                caller_evidence.expect("enabled call evidence was validated"),
                                caller_quality,
                                call_edge,
                                caller_path.fact,
                                fact,
                            )
                        },
                        || {
                            WitnessEvidenceNode::edge(
                                caller_evidence.expect("enabled call evidence was validated"),
                                caller_quality,
                                call_edge,
                                caller_path.fact,
                                fact,
                            )
                        },
                        WitnessStaging::new(&mut staged_witness_nodes, &mut staged_witness_bytes),
                    )
                    .map_err(|index| SummaryDataflowError::WitnessEvidenceIdOverflow { index })?;
                match admission {
                    WitnessAdmission::Retained(id) => incoming_evidence = Some(id),
                    WitnessAdmission::Exhausted(refused) if self.best_effort_witness_retention => {
                        self.reuse.join_in(refused.reuse_verdict());
                        witness_exhausted = true;
                    }
                    WitnessAdmission::Duplicate | WitnessAdmission::Truncated => {}
                    WitnessAdmission::Exhausted(_) => {
                        return Err(SummaryDataflowError::WitnessInvariant(
                            "strict witness retention exhausted without a solver budget",
                        ));
                    }
                }
            }
            if incoming_frontier_changed
                && self.witness_arena.is_enabled()
                && incoming_evidence.is_none()
                && !witness_exhausted
            {
                return Err(SummaryDataflowError::WitnessInvariant(
                    "new incoming call quality did not retain witness evidence",
                ));
            }
            let incoming_witnesses_changed = incoming_witnesses != before_incoming_witnesses;
            staged_incoming.push(StagedIncomingPublication {
                key: incoming_key,
                existing: existing_incoming,
                frontier: incoming_frontier,
                witnesses: incoming_witnesses,
                frontier_changed: incoming_frontier_changed,
                witnesses_changed: incoming_witnesses_changed,
                reused_entry: existing_path.is_some(),
                activated_evidence: incoming_evidence,
            });
        }
        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }

        if witness_exhausted {
            self.abandon_best_effort_witnesses();
            staged_witness_nodes.clear();
        }
        if let Some(termination) = self.reserve_publication(
            SolverWork {
                interned_facts: new_facts,
                reached_states: new_reached_states,
                callback_rows: outputs.len(),
                propagated_outputs: outputs.len(),
                incoming_calls: new_incoming_calls,
                ..SolverWork::default()
            },
            staged_witness_nodes.len(),
            request,
        ) {
            return Ok(Some(termination));
        }

        if !outputs.is_empty() {
            let committed = self.intern_procedure(transfer.callee.clone());
            debug_assert_eq!(committed, callee_procedure);
        }
        self.commit_facts(staged.new_facts);
        if self.witness_arena.is_enabled() {
            for (id, node) in staged_witness_nodes {
                self.witness_arena.commit(id, node);
            }
        }
        for publication in staged_paths {
            if self.witness_arena.is_enabled() {
                self.witness_arena
                    .mark_alternatives_truncated(&publication.witnesses);
            }
            if publication.frontier_changed {
                self.reached.insert(publication.key, publication.frontier);
            }
            if self.witness_arena.is_enabled() && publication.witnesses_changed {
                self.path_witnesses
                    .insert(publication.key, publication.witnesses);
            }
            let evidence = self
                .witness_arena
                .is_enabled()
                .then_some(publication.queued_evidence)
                .flatten();
            if (publication.frontier_changed && !self.witness_arena.is_enabled())
                || evidence.is_some()
            {
                self.worklist.push_back(QueuedPath {
                    key: publication.key,
                    quality: PathQuality::PROVEN_COMPLETE,
                    evidence,
                });
            }
        }

        let mut activated = Vec::new();
        for publication in staged_incoming {
            if self.witness_arena.is_enabled() {
                self.witness_arena
                    .mark_alternatives_truncated(&publication.witnesses);
            }
            let id = if let Some(id) = publication.existing {
                if publication.frontier_changed {
                    self.incoming[id].qualities = publication.frontier;
                }
                if self.witness_arena.is_enabled() && publication.witnesses_changed {
                    self.incoming[id].witnesses = publication.witnesses;
                }
                id
            } else {
                let id = self.incoming.len();
                self.incoming.push(IncomingCall {
                    key: publication.key,
                    origin: transfer.origin.clone(),
                    qualities: publication.frontier,
                    witnesses: if self.witness_arena.is_enabled() {
                        publication.witnesses
                    } else {
                        WitnessAlternatives::default()
                    },
                });
                self.incoming_ids.insert(publication.key, id);
                self.incoming_by_entry
                    .entry(publication.key.callee)
                    .or_default()
                    .push(id);
                if publication.reused_entry {
                    self.metrics.reused_entry_contexts =
                        self.metrics.reused_entry_contexts.saturating_add(1);
                }
                id
            };
            if publication.frontier_changed && !self.witness_arena.is_enabled() {
                activated.push((id, quality, None));
            } else if let Some(evidence) = publication.activated_evidence {
                activated.push((id, quality, Some(evidence)));
            }
        }

        for (incoming, active_quality, active_evidence) in activated {
            if let Some(termination) = self.replay_existing_summaries(
                incoming,
                active_quality,
                active_evidence,
                problem,
                request,
            )? {
                return Ok(Some(termination));
            }
        }
        Ok(None)
    }

    fn publish_end_summary<P>(
        &mut self,
        path: PathEdgeKey,
        exit: Arc<IcfgExitProfile>,
        predecessor_quality: PathQuality,
        predecessor_evidence: Option<WitnessEvidenceId>,
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
    {
        let quality = if exit.has_matched_return_affecting_gaps() {
            predecessor_quality.conjoin(PathQuality::UNPROVEN_PARTIAL)
        } else {
            predecessor_quality
        };
        let key = EndSummaryKey {
            entry: path.entry,
            exit_point: exit.callee_exit().id(),
            exit_fact: path.fact,
        };
        let existing = self.summary_ids.get(&key).copied();
        let mut qualities = existing
            .map(|id| self.summaries[id].qualities)
            .unwrap_or_default();
        let frontier_changed = qualities.insert(quality);
        let mut witnesses = existing
            .map(|id| self.summaries[id].witnesses.clone())
            .unwrap_or_default();
        let before_witnesses = witnesses.clone();
        if frontier_changed {
            witnesses.retain_frontier(qualities);
        }

        let mut staged_witness_nodes = Vec::new();
        let mut staged_witness_bytes = 0usize;
        let mut activated_evidence = None;
        let mut witness_exhausted = false;
        let reusable_entry = self.evidence_free_entries.contains(&path.entry);
        if self.witness_arena.is_enabled() && qualities.contains(quality) && !reusable_entry {
            let predecessor =
                predecessor_evidence.ok_or(SummaryDataflowError::WitnessInvariant(
                    "enabled end-summary publication has no predecessor evidence",
                ))?;
            let entry_point = self.procedures[path.entry.procedure]
                .point_handle(path.entry.entry_point)
                .ok_or_else(|| SemanticProviderError::internal("summary entry point is stale"))?;
            let admission = self
                .witness_arena
                .stage_candidate(
                    &mut witnesses,
                    quality,
                    WitnessCandidateBudget::new(
                        WitnessEvidenceNode::end_summary_retained_bytes(),
                        self.request_witness_staging_capacity(request),
                    ),
                    |existing| {
                        existing.matches_end_summary_derivation(
                            predecessor,
                            predecessor_quality,
                            &entry_point,
                            path.entry.entry_fact,
                            &exit,
                            path.fact,
                        )
                    },
                    || {
                        WitnessEvidenceNode::end_summary(
                            predecessor,
                            predecessor_quality,
                            entry_point.clone(),
                            path.entry.entry_fact,
                            Arc::clone(&exit),
                            path.fact,
                        )
                    },
                    WitnessStaging::new(&mut staged_witness_nodes, &mut staged_witness_bytes),
                )
                .map_err(|index| SummaryDataflowError::WitnessEvidenceIdOverflow { index })?;
            match admission {
                WitnessAdmission::Retained(id) => activated_evidence = Some(id),
                WitnessAdmission::Exhausted(refused) if self.best_effort_witness_retention => {
                    self.reuse.join_in(refused.reuse_verdict());
                    witness_exhausted = true;
                }
                WitnessAdmission::Duplicate | WitnessAdmission::Truncated => {}
                WitnessAdmission::Exhausted(_) => {
                    return Err(SummaryDataflowError::WitnessInvariant(
                        "strict witness retention exhausted without a solver budget",
                    ));
                }
            }
        }
        if frontier_changed
            && self.witness_arena.is_enabled()
            && !reusable_entry
            && activated_evidence.is_none()
            && !witness_exhausted
        {
            return Err(SummaryDataflowError::WitnessInvariant(
                "new end-summary quality did not retain witness evidence",
            ));
        }
        let witnesses_changed = witnesses != before_witnesses;
        if witness_exhausted {
            self.abandon_best_effort_witnesses();
            staged_witness_nodes.clear();
        }
        if !frontier_changed && !witnesses_changed {
            return Ok(None);
        }

        if let Some(termination) = self.reserve_publication(
            SolverWork {
                end_summaries: usize::from(existing.is_none()),
                ..SolverWork::default()
            },
            staged_witness_nodes.len(),
            request,
        ) {
            return Ok(Some(termination));
        }
        if self.witness_arena.is_enabled() {
            for (id, node) in staged_witness_nodes {
                self.witness_arena.commit(id, node);
            }
            self.witness_arena.mark_alternatives_truncated(&witnesses);
        }
        let summary_id = self.install_end_summary_row(key, exit, qualities, witnesses);

        self.propagate_end_summary(
            summary_id,
            quality,
            activated_evidence,
            frontier_changed,
            problem,
            request,
        )
    }

    fn install_end_summary_row(
        &mut self,
        key: EndSummaryKey,
        exit: Arc<IcfgExitProfile>,
        qualities: PathQualityFrontier,
        mut witnesses: WitnessAlternatives,
    ) -> usize {
        let existing = self.summary_ids.get(&key).copied();
        let frontier_changed = existing
            .map(|id| self.summaries[id].qualities != qualities)
            .unwrap_or(true);
        if frontier_changed {
            witnesses.retain_frontier(qualities);
        }
        if let Some(id) = existing {
            if frontier_changed {
                self.summaries[id].qualities = qualities;
            }
            if self.witness_arena.is_enabled() && self.summaries[id].witnesses != witnesses {
                self.summaries[id].witnesses = witnesses;
            }
            id
        } else {
            let id = self.summaries.len();
            self.summaries.push(EndSummaryRow {
                key,
                exit,
                qualities,
                witnesses: if self.witness_arena.is_enabled() {
                    witnesses
                } else {
                    WitnessAlternatives::default()
                },
            });
            self.summary_ids.insert(key, id);
            self.summaries_by_entry
                .entry(key.entry)
                .or_default()
                .push(id);
            id
        }
    }

    fn propagate_end_summary<P>(
        &mut self,
        summary_id: usize,
        quality: PathQuality,
        activated_evidence: Option<WitnessEvidenceId>,
        frontier_changed: bool,
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
    {
        let key = self.summaries[summary_id].key;
        let reusable_entry = self.evidence_free_entries.contains(&key.entry);
        let incoming_ids = self
            .incoming_by_entry
            .get(&key.entry)
            .cloned()
            .unwrap_or_default();
        for incoming_id in incoming_ids {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            let qualities = self.incoming[incoming_id].qualities;
            for incoming_quality in qualities.iter() {
                if self.witness_arena.is_enabled() {
                    if activated_evidence.is_none() && !reusable_entry {
                        continue;
                    }
                    let incoming_evidence = self.incoming[incoming_id]
                        .witnesses
                        .ids(incoming_quality)
                        .to_vec();
                    for incoming_evidence in incoming_evidence {
                        if let Some(termination) = self.apply_summary(
                            incoming_id,
                            summary_id,
                            incoming_quality,
                            Some(incoming_evidence),
                            quality,
                            activated_evidence,
                            problem,
                            request,
                        )? {
                            return Ok(Some(termination));
                        }
                    }
                } else if frontier_changed
                    && let Some(termination) = self.apply_summary(
                        incoming_id,
                        summary_id,
                        incoming_quality,
                        None,
                        quality,
                        None,
                        problem,
                        request,
                    )?
                {
                    return Ok(Some(termination));
                }
            }
        }
        Ok(None)
    }

    fn replay_existing_summaries<P>(
        &mut self,
        incoming: usize,
        incoming_quality: PathQuality,
        incoming_evidence: Option<WitnessEvidenceId>,
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
    {
        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }
        if self.witness_arena.is_enabled()
            && incoming_evidence.is_none_or(|evidence| {
                !self.incoming[incoming]
                    .witnesses
                    .contains(incoming_quality, evidence)
            })
        {
            return Err(SummaryDataflowError::WitnessInvariant(
                "summary replay has no active incoming evidence",
            ));
        }
        // No applied-pair table is needed: this path runs only for one newly
        // admitted incoming derivation, while `publish_end_summary` runs only
        // for one newly admitted end-summary derivation. The side admitted
        // second owns the pair exactly once.
        let entry = self.incoming[incoming].key.callee;
        let summary_len = self.summaries_by_entry.get(&entry).map_or(0, Vec::len);
        if summary_len == 0 {
            self.metrics.summary_misses = self.metrics.summary_misses.saturating_add(1);
            return Ok(None);
        }
        self.metrics.summary_hits = self.metrics.summary_hits.saturating_add(1);
        for index in 0..summary_len {
            if request.cancellation.is_cancelled() {
                return Ok(Some(SolverTermination::Cancelled));
            }
            let summary = self
                .summaries_by_entry
                .get(&entry)
                .and_then(|ids| ids.get(index))
                .copied()
                .ok_or_else(|| {
                    SemanticProviderError::internal("summary end-summary index is stale")
                })?;
            let qualities = self.summaries[summary].qualities;
            for summary_quality in qualities.iter() {
                if self.witness_arena.is_enabled() {
                    let summary_evidence = self.summaries[summary]
                        .witnesses
                        .ids(summary_quality)
                        .to_vec();
                    if summary_evidence.is_empty()
                        && self.evidence_free_entries.contains(&entry)
                        && let Some(termination) = self.apply_summary(
                            incoming,
                            summary,
                            incoming_quality,
                            incoming_evidence,
                            summary_quality,
                            None,
                            problem,
                            request,
                        )?
                    {
                        return Ok(Some(termination));
                    }
                    for summary_evidence in summary_evidence {
                        if let Some(termination) = self.apply_summary(
                            incoming,
                            summary,
                            incoming_quality,
                            incoming_evidence,
                            summary_quality,
                            Some(summary_evidence),
                            problem,
                            request,
                        )? {
                            return Ok(Some(termination));
                        }
                    }
                } else if let Some(termination) = self.apply_summary(
                    incoming,
                    summary,
                    incoming_quality,
                    None,
                    summary_quality,
                    None,
                    problem,
                    request,
                )? {
                    return Ok(Some(termination));
                }
            }
        }
        Ok(None)
    }

    fn cached_incoming_transfer(
        &self,
        incoming: &IncomingCall,
    ) -> Result<&CallTransfer, SummaryDataflowError> {
        self.call_cache
            .get(&(incoming.origin.clone(), incoming.key.caller.context))
            .and_then(|outcome| outcome.available_value())
            .and_then(|transfers| transfers.transfers.get(incoming.key.transfer_index))
            .ok_or_else(|| {
                SemanticProviderError::internal(
                    "summary incoming transfer is absent from its cache",
                )
                .into()
            })
    }

    fn matched_return_projection(
        &mut self,
        incoming_id: usize,
        summary_id: usize,
        request: &DataflowRequest<'_>,
    ) -> Result<Option<Arc<CachedMatchedReturnProjection>>, SummaryDataflowError> {
        if request.cancellation.is_cancelled() {
            return Ok(None);
        }
        let key = {
            let incoming = &self.incoming[incoming_id];
            let summary = &self.summaries[summary_id];
            debug_assert_eq!(incoming.key.callee, summary.key.entry);
            MatchedReturnCacheKey {
                context: incoming.key.caller.context,
                origin: incoming.origin.clone(),
                transfer_index: incoming.key.transfer_index,
                callee_entry: summary.exit.callee_entry().clone(),
                callee_exit: summary.exit.callee_exit().clone(),
            }
        };
        if let Some(projection) = self.matched_return_cache.get(&key).cloned() {
            if let Some(reads) = self.matched_return_receipts.get(&key).cloned() {
                for receipt in &reads {
                    self.absorb_cached_reads(receipt);
                }
            }
            return Ok(Some(projection));
        }
        if request.cancellation.is_cancelled() {
            return Ok(None);
        }

        let mut projection_reads = None;
        let projection = {
            let incoming = &self.incoming[incoming_id];
            let summary = &self.summaries[summary_id];
            let transfer = self.cached_incoming_transfer(incoming)?;
            let project = || summary.exit.project_matched_return(transfer);
            let projected = if let Some(analyzer) = self.member_read_analyzer {
                let (projected, reads) = capture_query_reads(analyzer, project);
                projection_reads = Some(reads);
                projected?
            } else {
                project()?
            };
            let projection = match projected {
                MatchedReturnProjection::Edge {
                    edge,
                    implicit_abort_only: _,
                } if {
                    let caller = incoming.origin.procedure();
                    let feasibility = &self.guard_feasibility[&incoming.key.caller.procedure];
                    let call = caller
                        .semantics()
                        .call_site(incoming.origin.id())
                        .expect("validated call");
                    let kind = match edge.kind {
                        IcfgEdgeKind::NormalReturn => {
                            crate::analyzer::semantic::ControlEdgeKind::Normal
                        }
                        IcfgEdgeKind::ExceptionalReturn => {
                            crate::analyzer::semantic::ControlEdgeKind::Exceptional
                        }
                        _ => unreachable!("matched return kind"),
                    };
                    !feasibility.allows_continuation(
                        caller.semantics(),
                        call.point,
                        edge.target.id(),
                        kind,
                        &self.infeasible_edges[&incoming.key.caller.procedure],
                    )
                } =>
                {
                    CachedMatchedReturnProjection::Absent
                }
                MatchedReturnProjection::Edge {
                    edge,
                    implicit_abort_only,
                } => {
                    CachedMatchedReturnProjection::Edge(Arc::new(SummaryEdge::from_matched_return(
                        edge,
                        implicit_abort_only,
                        &self.contexts[key.context],
                    )))
                }
                MatchedReturnProjection::Absent => CachedMatchedReturnProjection::Absent,
                MatchedReturnProjection::Boundary(boundary) => {
                    CachedMatchedReturnProjection::Boundary(boundary)
                }
            };
            Arc::new(projection)
        };
        if request.cancellation.is_cancelled() {
            return Ok(None);
        }

        // This method is reached only after one summary-application charge, so
        // retained fact-independent projections cannot outgrow that budget.
        self.matched_return_cache
            .insert(key.clone(), Arc::clone(&projection));
        if self.member_read_analyzer.is_some() {
            let mut reads = Vec::new();
            if let Some(call) = self.call_receipts.get(&(key.origin.clone(), key.context)) {
                reads.push(Arc::clone(call));
            }
            let exit_key = (
                key.callee_exit.procedure().clone(),
                key.callee_entry.id(),
                key.callee_exit.id(),
            );
            if let Some(exit) = self.exit_receipts.get(&exit_key) {
                reads.push(Arc::clone(exit));
            }
            if let Some(projection) = projection_reads {
                reads.push(projection);
            }
            self.matched_return_receipts.insert(key, reads);
        }
        Ok(Some(projection))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_summary<P>(
        &mut self,
        incoming_id: usize,
        summary_id: usize,
        incoming_quality: PathQuality,
        incoming_evidence: Option<WitnessEvidenceId>,
        summary_quality: PathQuality,
        summary_evidence: Option<WitnessEvidenceId>,
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, SummaryDataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
    {
        let reusable_summary = self
            .evidence_free_entries
            .contains(&self.summaries[summary_id].key.entry);
        if self.witness_arena.is_enabled()
            && (incoming_evidence.is_none_or(|evidence| {
                !self.incoming[incoming_id]
                    .witnesses
                    .contains(incoming_quality, evidence)
            }) || (!reusable_summary
                && summary_evidence.is_none_or(|evidence| {
                    !self.summaries[summary_id]
                        .witnesses
                        .contains(summary_quality, evidence)
                })))
        {
            return Err(SummaryDataflowError::WitnessInvariant(
                "summary application evidence is not active",
            ));
        }
        if let Some(termination) = self.reserve_summary_application(request) {
            return Ok(Some(termination));
        }
        let (caller, summary_entry_fact, exit_fact) = {
            let incoming = &self.incoming[incoming_id];
            let summary = &self.summaries[summary_id];
            debug_assert_eq!(incoming.key.callee, summary.key.entry);
            (
                incoming.key.caller,
                summary.key.entry.entry_fact,
                summary.key.exit_fact,
            )
        };
        let Some(projection) = self.matched_return_projection(incoming_id, summary_id, request)?
        else {
            return Ok(Some(SolverTermination::Cancelled));
        };
        match projection.as_ref() {
            CachedMatchedReturnProjection::Absent => {
                self.metrics.summary_applications =
                    self.metrics.summary_applications.saturating_add(1);
                Ok(None)
            }
            CachedMatchedReturnProjection::Boundary(boundary) => {
                if let Some(termination) =
                    self.observe_boundary(boundary.clone(), caller.context, request)
                {
                    return Ok(Some(termination));
                }
                self.metrics.summary_applications =
                    self.metrics.summary_applications.saturating_add(1);
                Ok(None)
            }
            CachedMatchedReturnProjection::Edge(edge) => {
                if self.procedures[caller.procedure] != *edge.target().procedure() {
                    return Err(SemanticProviderError::internal(
                        "summary return target belongs to a different caller",
                    )
                    .into());
                }
                if let Some(termination) = self.observe_summary_edge(Arc::clone(edge), request) {
                    return Ok(Some(termination));
                }
                let quality = incoming_quality
                    .conjoin(summary_quality)
                    .through_evidence(edge.proof(), edge.completeness());
                let target = edge.target().id();
                let flow = summary_descriptor(edge)
                    .with_caller_conversion(
                        edge.origin()
                            .is_some_and(|call| self.caller_conversions.contains(call)),
                    )
                    .with_analyzed_family_arm(
                        edge.origin()
                            .is_some_and(|call| self.analyzed_family_calls.contains(call)),
                    )
                    .with_call_context(&self.contexts[caller.context])
                    .with_summary_entry_fact(self.facts[summary_entry_fact.index()]);
                let outputs = match evaluate_transfer(
                    problem,
                    flow,
                    self.facts[exit_fact.index()],
                    self.zero_fact,
                    exit_fact == ZERO_FACT_ID,
                    &mut self.transfer_scratch,
                    request,
                ) {
                    TransferEvaluation::Outputs(outputs) => outputs,
                    TransferEvaluation::Terminated(termination) => {
                        return Ok(Some(termination));
                    }
                };
                self.metrics.summary_applications =
                    self.metrics.summary_applications.saturating_add(1);
                let witness_source = if self.witness_arena.is_enabled() {
                    let incoming =
                        incoming_evidence.expect("enabled incoming evidence was validated");
                    Some(if reusable_summary {
                        PathWitnessSource::ReusableSummaryApplication {
                            incoming,
                            incoming_quality,
                            summary_quality,
                            return_edge: edge,
                            input_fact: exit_fact,
                        }
                    } else {
                        PathWitnessSource::SummaryApplication {
                            incoming,
                            incoming_quality,
                            summary: summary_evidence
                                .expect("enabled summary evidence was validated"),
                            summary_quality,
                            return_edge: edge,
                            input_fact: exit_fact,
                        }
                    })
                } else {
                    None
                };
                self.publish_path_outputs(
                    problem,
                    caller,
                    target,
                    quality,
                    &outputs,
                    witness_source,
                    request,
                )
            }
        }
    }

    fn finish(
        mut self,
        termination: SolverTermination,
        work: SolverWork,
        semantic_work: SemanticWork,
    ) -> SummaryDataflowResult<Fact> {
        let witness_owner = (self.witness_arena.is_enabled() || self.best_effort_witness_retention)
            .then(|| Arc::new(()));
        let witness_arena = std::mem::replace(
            &mut self.witness_arena,
            WitnessArena::new(WitnessRetentionLimits::disabled()),
        );
        let witness_store = if termination.is_fixed_point() && !self.best_effort_witness_retention {
            let mut witness_roots = Vec::new();
            for (key, witnesses) in &self.path_witnesses {
                let Some(frontier) = self.reached.get(key) else {
                    continue;
                };
                for quality in frontier.iter() {
                    witness_roots.extend(witnesses.ids(quality));
                }
            }
            for summary in &self.summaries {
                for quality in summary.qualities.iter() {
                    witness_roots.extend(summary.witnesses.ids(quality));
                }
            }
            // Incoming call evidence is a publication root, not solver scratch:
            // it is the only path back from a callee-relative observation to
            // the caller context that produced its entry fact (#2546).
            for incoming in &self.incoming {
                for quality in incoming.qualities.iter() {
                    witness_roots.extend(incoming.witnesses.ids(quality));
                }
            }
            let (witness_store, witness_remap) = witness_arena.into_compact_store(witness_roots);
            for witnesses in self.path_witnesses.values_mut() {
                witnesses.remap(&witness_remap);
            }
            for summary in &mut self.summaries {
                summary.witnesses.remap(&witness_remap);
            }
            for incoming in &mut self.incoming {
                incoming.witnesses.remap(&witness_remap);
            }
            witness_store
        } else {
            // A cancelled, budget-stopped, or locally capped best-effort solve
            // must return promptly. The arena is already relation-budgeted,
            // and preserving dense IDs avoids an uninterruptible full
            // traversal and peak-memory copy.
            witness_arena.into_store()
        };

        let mut reached_rows = self.reached.drain().collect::<Vec<_>>();
        reached_rows.sort_unstable_by_key(|(key, _)| *key);
        let reached = reached_rows
            .into_iter()
            .map(|(key, qualities)| {
                let witnesses = self.path_witnesses.remove(&key).unwrap_or_default();
                let procedure = self.procedures[key.entry.procedure].clone();
                let entry_point = procedure
                    .point_handle(key.entry.entry_point)
                    .expect("published summary entry point remains valid");
                let point = procedure
                    .point_handle(key.point)
                    .expect("published summary path point remains valid");
                SummaryReachedFact::new(
                    SummaryEntry::new(procedure, entry_point, key.entry.entry_fact)
                        .with_call_context(self.contexts[key.entry.context].clone()),
                    point,
                    key.fact,
                    qualities,
                    witnesses,
                    witness_owner.clone(),
                )
            })
            .collect();

        let mut summary_rows = std::mem::take(&mut self.summaries);
        summary_rows.sort_unstable_by_key(|row| row.key);
        let end_summaries = summary_rows
            .into_iter()
            .map(|row| {
                let procedure = self.procedures[row.key.entry.procedure].clone();
                let entry_point = procedure
                    .point_handle(row.key.entry.entry_point)
                    .expect("published summary entry point remains valid");
                TabulationEndSummary::new(
                    SummaryEntry::new(procedure, entry_point, row.key.entry.entry_fact)
                        .with_call_context(self.contexts[row.key.entry.context].clone()),
                    row.exit,
                    row.key.exit_fact,
                    row.qualities,
                    row.witnesses,
                    witness_owner.clone(),
                )
            })
            .collect();
        let mut incoming_rows = std::mem::take(&mut self.incoming);
        incoming_rows.sort_unstable_by_key(|row| row.key);
        let entry_transfers = incoming_rows
            .iter()
            .map(|row| {
                let callee_procedure = self.procedures[row.key.callee.procedure].clone();
                let callee_entry_point = callee_procedure
                    .point_handle(row.key.callee.entry_point)
                    .expect("published callee entry point remains valid");
                let caller_procedure = self.procedures[row.key.caller.procedure].clone();
                let caller_entry_point = caller_procedure
                    .point_handle(row.key.caller.entry_point)
                    .expect("published caller entry point remains valid");
                let call_point = caller_procedure
                    .point_handle(row.key.call_point)
                    .expect("published call point remains valid");
                SummaryEntryTransfer::new(
                    SummaryEntry::new(
                        caller_procedure,
                        caller_entry_point,
                        row.key.caller.entry_fact,
                    )
                    .with_call_context(self.contexts[row.key.caller.context].clone()),
                    SummaryEntry::new(
                        callee_procedure,
                        callee_entry_point,
                        row.key.callee.entry_fact,
                    )
                    .with_call_context(self.contexts[row.key.callee.context].clone()),
                    call_point,
                    row.key.call_fact,
                    row.origin.clone(),
                    row.qualities,
                )
            })
            .collect();
        // An incoming call row exists to carry its retained call witness back to
        // a client, so a solve that retained no witnesses publishes none. The
        // witness-independent topology remains available through entry
        // transfers without retaining witness alternatives (#2546).
        let incoming_calls = if witness_owner.is_some() {
            incoming_rows
                .into_iter()
                .map(|row| {
                    let callee_procedure = self.procedures[row.key.callee.procedure].clone();
                    let callee_entry_point = callee_procedure
                        .point_handle(row.key.callee.entry_point)
                        .expect("published callee entry point remains valid");
                    let caller_procedure = self.procedures[row.key.caller.procedure].clone();
                    let caller_entry_point = caller_procedure
                        .point_handle(row.key.caller.entry_point)
                        .expect("published caller entry point remains valid");
                    let call_point = caller_procedure
                        .point_handle(row.key.call_point)
                        .expect("published call point remains valid");
                    SummaryIncomingCall::new(
                        SummaryEntry::new(
                            callee_procedure,
                            callee_entry_point,
                            row.key.callee.entry_fact,
                        )
                        .with_call_context(self.contexts[row.key.callee.context].clone()),
                        SummaryEntry::new(
                            caller_procedure,
                            caller_entry_point,
                            row.key.caller.entry_fact,
                        )
                        .with_call_context(self.contexts[row.key.caller.context].clone()),
                        call_point,
                        row.key.call_fact,
                        row.origin,
                        row.qualities,
                        row.witnesses,
                        witness_owner.clone(),
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        self.matched_return_cache.clear();
        let coverage = SummaryCoverage::from_parts(
            self.unproven_edges
                .into_iter()
                .map(Arc::unwrap_or_clone)
                .collect(),
            self.partial_edges
                .into_iter()
                .map(Arc::unwrap_or_clone)
                .collect(),
            self.boundaries.into_iter().collect(),
        );
        let closed_call_evaluation_refused = self
            .closed_call_evaluation_refused
            .into_iter()
            .map(|(call, context)| (call, self.contexts[context].clone()))
            .collect();
        let closed_call_eligible = self
            .closed_call_eligible
            .into_iter()
            .map(|(call, context)| (call, self.contexts[context].clone()))
            .collect();
        SummaryDataflowResult::from_parts(
            self.member_receipts,
            self.facts,
            reached,
            end_summaries,
            entry_transfers,
            incoming_calls,
            coverage,
            termination,
            work,
            semantic_work,
            self.metrics,
            witness_store,
            self.witness_retention_truncated,
            self.reuse,
        )
        .with_caller_conversions(self.caller_conversions)
        .with_closed_call_eligible(closed_call_eligible)
        .with_closed_call_evaluation_refused(closed_call_evaluation_refused)
    }
}

/// A solve's result carries its own verdict, but the client results built from
/// it do not all carry one. Join it into the current captures, where each
/// refusal's ambient mark went, so none of them closes weaker.
pub(crate) fn join_solve_verdict<Provider>(provider: &Provider, verdict: ReuseVerdict)
where
    Provider: crate::analyzer::semantic::IcfgProvider + ?Sized,
{
    if !verdict.is_content() {
        provider
            .memo_attribution()
            .analyzer()
            .join_reuse_verdict(verdict);
    }
}

fn joined_solve_result<Provider, Fact>(
    provider: &Provider,
    result: SummaryDataflowResult<Fact>,
) -> SummaryDataflowResult<Fact>
where
    Provider: crate::analyzer::semantic::IcfgProvider + ?Sized,
{
    join_solve_verdict(provider, result.reuse_verdict());
    result
}

/// Solve one finite distributive problem with query-local procedure summaries.
pub fn solve_with_summaries<P, Provider>(
    input: SummarySolveInput<'_, P::Fact>,
    provider: &Provider,
    problem: &P,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<SummaryDataflowResult<P::Fact>, SummaryDataflowError>
where
    P: DistributiveDataflowProblem,
    Provider: IcfgProvider + ?Sized,
{
    let mut reusable = NoReusableSummaries;
    solve_with_reusable_end_summaries(
        input,
        provider,
        problem,
        &mut reusable,
        semantic_budget,
        request,
    )
}

fn report_summary_producer_work(
    root: &ProcedureHandle,
    before: brokk_bifrost_core::analyzer::carried_context::RustProducerWork,
    admission_before: brokk_bifrost_core::analyzer::carried_context::SelectedAdmissionWork,
) {
    brokk_bifrost_core::profiling::note_with(|| {
        let work = brokk_bifrost_core::analyzer::carried_context::current_rust_producer_meter()
            .expect("summary solve owns a producer meter")
            .performed()
            .saturating_sub(before);
        let admission =
            brokk_bifrost_core::analyzer::carried_context::current_rust_producer_meter()
                .expect("summary solve owns a producer meter")
                .admission_performed()
                .saturating_sub(admission_before);
        format!(
            "summary.producer_work root={} work={work:?} admission={admission:?}",
            root.id()
        )
    });
}

/// Solve with an optional validated cross-query callee-summary oracle.
pub fn solve_with_reusable_end_summaries<P, Provider, Reusable>(
    input: SummarySolveInput<'_, P::Fact>,
    provider: &Provider,
    problem: &P,
    reusable: &mut Reusable,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<SummaryDataflowResult<P::Fact>, SummaryDataflowError>
where
    P: DistributiveDataflowProblem,
    Provider: IcfgProvider + ?Sized,
    Reusable: ReusableSummaryProvider<P::Fact> + ?Sized,
{
    let _producer_work =
        brokk_bifrost_core::analyzer::carried_context::install_rust_producer_meter_if_absent();
    let _selected_operations =
        crate::analyzer::semantic::SelectedOperationScope::new(provider, request.cancellation);
    let report_root = input.root();
    let producer_before =
        brokk_bifrost_core::analyzer::carried_context::current_rust_producer_meter()
            .expect("summary solve owns a producer meter")
            .performed();
    let admission_before =
        brokk_bifrost_core::analyzer::carried_context::current_rust_producer_meter()
            .expect("summary solve owns a producer meter")
            .admission_performed();
    let initial_work = request.budget.used();
    let initial_semantic_work = semantic_budget.used();
    let mut state = SummaryState::new(
        problem.zero_fact(),
        input.witness_retention(),
        input.member_read_analyzer,
    );
    let root = input.root().clone();
    let initialization = state.capture_member(root, |state| state.initialize(input, request));
    let termination = if let Some(termination) = initialization? {
        termination
    } else {
        state.propagate(provider, reusable, problem, semantic_budget, request)?
    };
    let work = request.budget.used().saturating_sub(initial_work);
    let semantic_work = semantic_budget.used().saturating_sub(initial_semantic_work);
    report_summary_producer_work(report_root, producer_before, admission_before);
    Ok(joined_solve_result(
        provider,
        state.finish(termination, work, semantic_work),
    ))
}

/// Solve with optional validated cross-query summaries at both the exact
/// Zero-entry root and ordinary callee entries.
///
/// Root reuse is intentionally opt-in. Replaying it omits every ordinary
/// reached and coverage row from the root body, so only a client with its own
/// observation-completeness guard may consume the result as a full answer.
/// Inputs with explicit entry facts or point seeds conservatively use the
/// ordinary reusable-callee path because those seeds are not represented by
/// the provider's Zero-entry lookup.
pub fn solve_with_reusable_root_and_end_summaries<P, Provider, Reusable>(
    input: SummarySolveInput<'_, P::Fact>,
    provider: &Provider,
    problem: &P,
    reusable: &mut Reusable,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<SummaryDataflowResult<P::Fact>, SummaryDataflowError>
where
    P: DistributiveDataflowProblem,
    Provider: IcfgProvider + ?Sized,
    Reusable: ReusableSummaryProvider<P::Fact> + ?Sized,
{
    let _producer_work =
        brokk_bifrost_core::analyzer::carried_context::install_rust_producer_meter_if_absent();
    let _selected_operations =
        crate::analyzer::semantic::SelectedOperationScope::new(provider, request.cancellation);
    let report_root = input.root();
    let producer_before =
        brokk_bifrost_core::analyzer::carried_context::current_rust_producer_meter()
            .expect("summary solve owns a producer meter")
            .performed();
    let admission_before =
        brokk_bifrost_core::analyzer::carried_context::current_rust_producer_meter()
            .expect("summary solve owns a producer meter")
            .admission_performed();
    let initial_work = request.budget.used();
    let initial_semantic_work = semantic_budget.used();
    let root_reuse_eligible = input.entry_facts().is_empty() && input.point_seeds().is_empty();
    let mut state = SummaryState::new(
        problem.zero_fact(),
        input.witness_retention(),
        input.member_read_analyzer,
    );
    let root = input.root().clone();
    let initialization = state.capture_member(root, |state| state.initialize(input, request));
    let termination = if let Some(termination) = initialization? {
        termination
    } else {
        let root_termination = if root_reuse_eligible {
            state.capture_member(input.root().clone(), |state| {
                state.apply_reusable_root_summary(
                    provider,
                    reusable,
                    problem,
                    semantic_budget,
                    request,
                )
            })?
        } else {
            None
        };
        if let Some(termination) = root_termination {
            termination
        } else {
            state.propagate(provider, reusable, problem, semantic_budget, request)?
        }
    };
    let work = request.budget.used().saturating_sub(initial_work);
    let semantic_work = semantic_budget.used().saturating_sub(initial_semantic_work);
    report_summary_producer_work(report_root, producer_before, admission_before);
    Ok(joined_solve_result(
        provider,
        state.finish(termination, work, semantic_work),
    ))
}

fn canonicalize_call_transfer_set(mut set: CallTransferSet) -> CallTransferSet {
    let mut transfers = set.transfers.into_vec();
    transfers.sort_by(compare_call_transfers);
    transfers.dedup();
    let mut boundaries = set.boundaries.into_vec();
    boundaries.sort_by(compare_call_boundaries);
    boundaries.dedup();
    set.transfers = transfers.into_boxed_slice();
    set.boundaries = boundaries.into_boxed_slice();
    set
}

fn descriptor<Fact>(edge: &ProcedureIcfgEdge) -> DataflowEdge<'_, Fact> {
    let descriptor = DataflowEdge::new(
        edge.kind,
        edge.origin.as_ref(),
        &edge.source,
        &edge.target,
        &edge.proof,
        &edge.completeness,
    );
    match edge.boundary.as_ref() {
        Some(boundary) => descriptor.with_boundary(boundary),
        None => descriptor,
    }
}

fn summary_descriptor<Fact>(edge: &SummaryEdge) -> DataflowEdge<'_, Fact> {
    DataflowEdge::new(
        edge.kind(),
        edge.origin(),
        edge.source(),
        edge.target(),
        edge.proof(),
        edge.completeness(),
    )
}

fn compare_procedure_edges(left: &ProcedureIcfgEdge, right: &ProcedureIcfgEdge) -> Ordering {
    compare_points(&left.source, &right.source)
        .then_with(|| compare_points(&left.target, &right.target))
        .then_with(|| left.kind.label().cmp(right.kind.label()))
        .then_with(|| compare_optional_call_sites(left.origin.as_ref(), right.origin.as_ref()))
        .then_with(|| left.boundary.cmp(&right.boundary))
        .then_with(|| compare_proof(&left.proof, &right.proof))
        .then_with(|| compare_completeness(&left.completeness, &right.completeness))
}

fn is_procedure_exit(point: &ProgramPointHandle) -> bool {
    super::is_procedure_exit_kind(point, crate::analyzer::semantic::ReturnTransferKind::Normal)
        || super::is_procedure_exit_kind(
            point,
            crate::analyzer::semantic::ReturnTransferKind::Exceptional,
        )
}

fn compare_call_transfers(left: &CallTransfer, right: &CallTransfer) -> Ordering {
    compare_call_sites(&left.origin, &right.origin)
        .then_with(|| compare_procedures(&left.callee, &right.callee))
        .then_with(|| left.callee_entry.id().cmp(&right.callee_entry.id()))
        .then_with(|| compare_continuations(left.normal_continuation, right.normal_continuation))
        .then_with(|| {
            compare_continuations(
                left.exceptional_continuation,
                right.exceptional_continuation,
            )
        })
        .then_with(|| compare_proof(&left.proof, &right.proof))
        .then_with(|| compare_completeness(&left.completeness, &right.completeness))
        .then_with(
            || match (&left.argument_callable, &right.argument_callable) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(left), Some(right)) => compare_argument_callable(left, right),
            },
        )
}

fn compare_argument_callable(
    left: &crate::analyzer::semantic::ArgumentCallableProvenance,
    right: &crate::analyzer::semantic::ArgumentCallableProvenance,
) -> Ordering {
    use crate::analyzer::semantic::{
        CaptureBinding, CaptureMode, CaptureSource, compare_relation_provenance,
    };

    // Canonical scalar coordinates retain every capture field, including the
    // payload of language-defined modes. Handle fields use query-local identity.
    fn capture_key(binding: &CaptureBinding) -> impl Ord + '_ {
        (
            binding.id,
            binding.point,
            binding.callable,
            binding.target,
            binding.environment,
            match binding.captured {
                CaptureSource::Value(id) => (0, id.index()),
                CaptureSource::Location(id) => (1, id.index()),
            },
            binding.destination,
            (
                binding.mode.label(),
                match &binding.mode {
                    CaptureMode::LanguageDefined(detail) => Some(detail.as_ref()),
                    _ => None,
                },
            ),
            binding.source,
            binding.evidence,
        )
    }
    let producer_order = match (left.producer(), right.producer()) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(left), Some(right)) => compare_call_sites(left.producer(), right.producer())
            .then_with(|| compare_procedures(left.producer_callee(), right.producer_callee()))
            .then_with(|| compare_procedures(left.closure(), right.closure()))
            .then_with(|| left.captures().cmp(right.captures())),
    };
    producer_order
        .then_with(|| compare_call_sites(left.entering_call(), right.entering_call()))
        .then_with(|| compare_call_contexts(left.caller_context(), right.caller_context()))
        .then_with(|| compare_procedures(left.callee(), right.callee()))
        .then_with(|| left.formal_ordinal().cmp(&right.formal_ordinal()))
        .then_with(|| compare_procedures(left.actual().procedure(), right.actual().procedure()))
        .then_with(|| left.actual().id().cmp(&right.actual().id()))
        .then_with(|| compare_procedures(left.creation().procedure(), right.creation().procedure()))
        .then_with(|| left.creation().id().cmp(&right.creation().id()))
        .then_with(|| compare_procedures(left.closure(), right.closure()))
        .then_with(|| left.captures().cmp(right.captures()))
        .then_with(|| {
            left.capture_bindings()
                .iter()
                .map(capture_key)
                .cmp(right.capture_bindings().iter().map(capture_key))
        })
        .then_with(|| compare_relation_provenance(left.binding(), right.binding()))
}

fn compare_call_boundaries(left: &CallBoundary, right: &CallBoundary) -> Ordering {
    compare_call_sites(&left.origin, &right.origin)
        .then_with(|| compare_dispatch_boundary_kind(&left.dispatch.kind, &right.dispatch.kind))
        .then_with(|| compare_call_to_return_model(left.model, right.model))
        .then_with(|| {
            compare_boundary_evidence(
                Some(&left.dispatch.proof),
                Some(&left.dispatch.completeness),
                &left.dispatch.provenance,
                Some(&right.dispatch.proof),
                Some(&right.dispatch.completeness),
                &right.dispatch.provenance,
            )
        })
}

fn compare_call_to_return_model(
    left: crate::analyzer::semantic::CallToReturnModel,
    right: crate::analyzer::semantic::CallToReturnModel,
) -> Ordering {
    let rank = |model| match model {
        crate::analyzer::semantic::CallToReturnModel::Normal => 0,
        crate::analyzer::semantic::CallToReturnModel::Exceptional => 1,
        crate::analyzer::semantic::CallToReturnModel::NormalAndExceptional => 2,
    };
    rank(left).cmp(&rank(right))
}

fn compare_dispatch_boundary_kind(
    left: &crate::analyzer::semantic::DispatchBoundaryKind,
    right: &crate::analyzer::semantic::DispatchBoundaryKind,
) -> Ordering {
    use crate::analyzer::semantic::DispatchBoundaryKind;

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
                .then_with(|| deferred_kind_rank(*left_kind).cmp(&deferred_kind_rank(*right_kind))),
            _ => Ordering::Equal,
        })
}

fn deferred_kind_rank(kind: crate::analyzer::semantic::DeferredInvocationKind) -> u8 {
    use crate::analyzer::semantic::DeferredInvocationKind;
    match kind {
        DeferredInvocationKind::Async => 0,
        DeferredInvocationKind::Generator => 1,
        DeferredInvocationKind::AsyncGenerator => 2,
        DeferredInvocationKind::LanguageDefined => 3,
    }
}
