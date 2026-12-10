//! Client contracts for bounded distributive data-flow problems.

use std::hash::Hash;

use brokk_bifrost_analysis::analyzer::semantic::{
    CallSiteHandle, CallTransfer, DispatchBoundaryKind, EvidenceCompleteness, IcfgEdgeId,
    IcfgEdgeKind, IcfgNodeId, IcfgSnapshot, OracleCallContext, ProcedureHandle, ProcedureIcfgEdge,
    ProgramPointHandle, ProofStatus,
};
use brokk_bifrost_core::analyzer::dense_id::define_dense_id;

define_dense_id! {
    /// A run-local dense identifier for one client fact.
    ///
    /// Fact IDs are assigned deterministically by the solver and are meaningful
    /// only within the result of that solver run.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct FactId {
        new: pub,
        get: pub,
        index: pub,
        try_from_index: pub,
    }
}

/// One context-specific input fact for a bounded ICFG solve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DataflowSeed<F> {
    pub node: IcfgNodeId,
    pub fact: F,
}

impl<F> DataflowSeed<F> {
    pub const fn new(node: IcfgNodeId, fact: F) -> Self {
        Self { node, fact }
    }
}

/// Kernel-controlled output for seeds and transfer facts.
///
/// The kernel deduplicates rows into a request-bounded callback buffer before
/// canonicalizing them and atomically checking their semantic publication
/// charge. [`DataflowOutput::emit`] returns `false` when cancellation or that
/// row cap asks the callback to stop. The kernel will not retain additional
/// rows even if a callback ignores the signal, but clients must return
/// cooperatively to keep their own CPU work bounded.
pub trait DataflowOutput<T> {
    /// Return whether the callback may continue before it computes its next
    /// output. The default keeps simple collectors source-compatible; bounded
    /// kernel outputs override this to expose cancellation and exhausted work
    /// budgets even while a client is expanding intermediate rows.
    fn should_continue(&self) -> bool {
        true
    }

    /// Charge `rows` of intermediate work against the same allowance that
    /// bounds emitted rows, before the callback does that work. Return false
    /// when the allowance is exhausted or the callback must otherwise stop;
    /// the kernel then reports the budget. Collectors without an allowance
    /// keep the default.
    #[must_use]
    fn reserve_rows(&mut self, _rows: usize) -> bool {
        true
    }

    /// Emit one row, returning whether the callback may continue.
    #[must_use]
    fn emit(&mut self, value: T) -> bool;
}

/// Procedure-local semantic edge for one transfer-function evaluation.
///
/// Summary descriptors retain the bounded caller suffix used for dispatch.
/// Snapshot-local coordinates remain confined to the frozen input; they never
/// identify contextual summary capture associations.
#[derive(Debug, Clone, Copy)]
pub struct DataflowEdge<'graph, Fact = ()> {
    caller_conversion_may_run_user_code: bool,
    closed_call_eligible: bool,
    analyzed_family_arm: bool,
    kind: IcfgEdgeKind,
    origin: Option<&'graph CallSiteHandle>,
    source: &'graph ProgramPointHandle,
    target: &'graph ProgramPointHandle,
    proof: &'graph ProofStatus,
    completeness: &'graph EvidenceCompleteness,
    boundary: Option<&'graph DispatchBoundaryKind>,
    call_transfer: Option<&'graph CallTransfer>,
    summary_entry_fact: Option<Fact>,
    call_context: Option<&'graph OracleCallContext>,
    snapshot_edge: Option<IcfgEdgeId>,
}

/// A monitored call observation stays in the caller rather than entering the callee.
pub fn call_observation_edge(
    point: &ProgramPointHandle,
    origin: &CallSiteHandle,
    proof: &ProofStatus,
    completeness: &EvidenceCompleteness,
) -> ProcedureIcfgEdge {
    ProcedureIcfgEdge {
        source: point.clone(),
        target: point.clone(),
        kind: IcfgEdgeKind::CallToNormalContinuation,
        origin: Some(origin.clone()),
        proof: proof.clone(),
        completeness: completeness.clone(),
        boundary: None,
    }
}

impl<'graph, Fact> DataflowEdge<'graph, Fact> {
    pub const fn new(
        kind: IcfgEdgeKind,
        origin: Option<&'graph CallSiteHandle>,
        source: &'graph ProgramPointHandle,
        target: &'graph ProgramPointHandle,
        proof: &'graph ProofStatus,
        completeness: &'graph EvidenceCompleteness,
    ) -> Self {
        Self {
            caller_conversion_may_run_user_code: false,
            closed_call_eligible: false,
            analyzed_family_arm: false,
            kind,
            origin,
            source,
            target,
            proof,
            completeness,
            boundary: None,
            call_transfer: None,
            summary_entry_fact: None,
            call_context: None,
            snapshot_edge: None,
        }
    }

    pub const fn with_caller_conversion(mut self, may_run_user_code: bool) -> Self {
        self.caller_conversion_may_run_user_code = may_run_user_code;
        self
    }

    pub const fn caller_conversion_may_run_user_code(&self) -> bool {
        self.caller_conversion_may_run_user_code
    }

    /// Request-local eligibility established from this call's complete
    /// observed arm set. Missing evidence always uses ordinary call handling.
    pub const fn with_closed_call_eligible(mut self, eligible: bool) -> Self {
        self.closed_call_eligible = eligible;
        self
    }

    pub const fn closed_call_eligible(&self) -> bool {
        self.closed_call_eligible
    }

    pub const fn with_analyzed_family_arm(mut self, arm: bool) -> Self {
        self.analyzed_family_arm = arm;
        self
    }

    /// Whether this call or matched-return edge crosses one arm of a sealed
    /// dispatch family whose every arm the solve analyzes (#11296). Its proof
    /// stays the arm's own: only selection made it Unproven.
    pub const fn analyzed_family_arm(&self) -> bool {
        self.analyzed_family_arm
    }

    pub const fn with_boundary(mut self, boundary: &'graph DispatchBoundaryKind) -> Self {
        self.boundary = Some(boundary);
        self
    }

    /// Retain the exact provider transfer while a summary solver evaluates a
    /// call edge. Snapshot-backed descriptors do not carry this optional
    /// summary context.
    pub const fn with_call_transfer(mut self, transfer: &'graph CallTransfer) -> Self {
        self.call_transfer = Some(transfer);
        self
    }

    /// Attach the exact current procedure-summary entry fact.
    ///
    /// Bounded snapshot runs leave this absent. Summary-backed clients may use
    /// it to retain semantic attribution for side observations emitted while
    /// crossing a call or matched-return edge; it must not affect ordinary
    /// flow facts whose transfer is entry independent.
    pub fn with_summary_entry_fact(mut self, fact: Fact) -> Self {
        self.summary_entry_fact = Some(fact);
        self
    }

    /// Resolve one semantic edge and both procedure-local endpoint handles
    /// from the same bounded snapshot.
    ///
    /// Returning a descriptor only after all three rows resolve prevents
    /// callers from pairing an edge with nodes from a different snapshot.
    pub fn from_snapshot(snapshot: &'graph IcfgSnapshot, edge_id: IcfgEdgeId) -> Option<Self> {
        let edge = snapshot.edge(edge_id)?;
        let source = snapshot.node(edge.source)?;
        let target = snapshot.node(edge.target)?;
        let mut descriptor = Self::new(
            edge.kind,
            edge.origin.as_ref(),
            source.point(),
            target.point(),
            &edge.proof,
            &edge.completeness,
        );
        descriptor.snapshot_edge = Some(edge_id);
        Some(match edge.boundary.as_ref() {
            Some(boundary) => descriptor.with_boundary(boundary),
            None => descriptor,
        })
    }

    pub const fn kind(&self) -> IcfgEdgeKind {
        self.kind
    }

    pub const fn origin(&self) -> Option<&'graph CallSiteHandle> {
        self.origin
    }

    pub const fn source(&self) -> &'graph ProgramPointHandle {
        self.source
    }

    pub const fn target(&self) -> &'graph ProgramPointHandle {
        self.target
    }

    pub const fn proof(&self) -> &'graph ProofStatus {
        self.proof
    }

    pub const fn completeness(&self) -> &'graph EvidenceCompleteness {
        self.completeness
    }

    /// Structured dispatch boundary that produced this edge, when any.
    pub const fn boundary(&self) -> Option<&'graph DispatchBoundaryKind> {
        self.boundary
    }

    pub const fn call_transfer(&self) -> Option<&'graph CallTransfer> {
        self.call_transfer
    }

    /// Exact edge identity within the snapshot that supplied this descriptor.
    /// Summary descriptors leave it absent; contextual flow cannot replay there.
    pub const fn snapshot_edge(&self) -> Option<IcfgEdgeId> {
        self.snapshot_edge
    }

    pub const fn summary_entry_fact(&self) -> Option<&Fact> {
        self.summary_entry_fact.as_ref()
    }

    pub const fn with_call_context(mut self, context: &'graph OracleCallContext) -> Self {
        self.call_context = Some(context);
        self
    }

    pub const fn call_context(&self) -> Option<&'graph OracleCallContext> {
        self.call_context
    }
}

/// A finite, union-distributive may-data-flow transfer relation.
///
/// Each callback maps one input fact independently to zero or more output
/// facts. Because clients cannot inspect or replace the whole reached set,
/// these unary relations lift pointwise to union-distributive propagation.
/// Non-distributive analyses require a separately named solver contract.
///
/// For a given edge descriptor and fact, callbacks must produce a finite,
/// repeatable relation independent of invocation order. The kernel may
/// evaluate the same pair again when a stronger path-quality profile reaches
/// it. Cooperative cancellation is the only supported callback side effect.
pub trait DistributiveDataflowProblem {
    type Fact: Copy + Eq + Hash + Ord;

    /// The distinguished fact injected at every seed node and preserved by
    /// the kernel across every edge.
    ///
    /// Transfer callbacks still receive this fact and may generate additional
    /// facts from it. They do not need to return the zero fact themselves.
    fn zero_fact(&self) -> Self::Fact;

    /// Whether resolved calls also project their caller-side control
    /// continuations as call-to-return edges (#1952).
    ///
    /// A problem that opts in receives `call_to_return_flow` for every
    /// resolved call, so caller-side facts that are not passed into the
    /// callee can survive the call; its flow function is responsible for
    /// killing facts the callee rebinds. Problems that keep the default
    /// receive call-to-return edges only from unresolved boundaries, which
    /// preserves the historical kernel semantics.
    fn resolved_call_to_return(&self) -> bool {
        false
    }

    /// Whether this problem withholds entry into `callee` from `call`.
    ///
    /// The solver then evaluates nothing on that call edge, not even the
    /// zero fact it otherwise preserves on every edge, so no execution of the
    /// callee is analyzed through it. A call-model mode that refuses an
    /// assumed entry (a callback an unmodeled callee may invoke, under
    /// `require-model`) uses it; filtering facts in the call callback alone
    /// would still let the zero fact enter the callee and activate its
    /// sources.
    fn withholds_call_entry(&self, _call: &CallSiteHandle, _callee: &ProcedureHandle) -> bool {
        false
    }

    /// Whether the edge from `call` into `callee` enters a callback the
    /// call's unmodeled callee may invoke, rather than a callee of the call.
    ///
    /// A model that replaces the call (see `call_replaced_by_model`) states
    /// the callee's behavior, not the callback's body, so the solver still
    /// descends into such an edge. Skipping it would leave the callback
    /// counted as entered while none of its points is analyzed.
    fn enters_unmodeled_callback(&self, _call: &CallSiteHandle, _callee: &ProcedureHandle) -> bool {
        false
    }

    /// Whether a curated or policy model replaces this call's callee, so the
    /// solver must not descend into the callee at this call site. The
    /// caller-side continuation edges are still minted for a problem that
    /// takes resolved call-to-return, and dispatch boundaries are still
    /// retained for completion accounting; only the interprocedural descent
    /// is suppressed, because the model is the call's whole behavior.
    fn call_replaced_by_model(&self, _call: &CallSiteHandle) -> bool {
        false
    }

    /// Whether the model replacing this call is proven and complete in
    /// every transfer it states (#3757). Such a model is the call's whole
    /// behavior at the derived tier, so the solver crosses the call on the
    /// caller's own continuation scaffolding, proven and complete, instead
    /// of on the dispatch boundary's edges. The boundary is still retained
    /// for completion accounting.
    fn call_replaced_by_proven_model(&self, _call: &CallSiteHandle) -> bool {
        false
    }

    /// A certified call replacement whose eligibility depends on the caller's
    /// evaluated conversion evidence. The default retains ordinary dispatch.
    fn call_replaced_by_closed_call(
        &self,
        _call: &CallSiteHandle,
        _transfers: &brokk_bifrost_analysis::analyzer::semantic::icfg::CallTransferSet,
    ) -> bool {
        false
    }

    /// Whether this plan contains any certified calls at all.
    fn snapshot_has_closed_calls(&self) -> bool {
        false
    }

    /// Check raw snapshot evidence against this request's current plan.
    fn snapshot_closed_call_eligible(
        &self,
        _call: &CallSiteHandle,
        _evidence: &brokk_bifrost_analysis::analyzer::semantic::IcfgClosedCallEvidence,
    ) -> bool {
        false
    }

    /// Whether a missing snapshot proof must remain incomplete for this client.
    fn snapshot_closed_call_requires_evidence(&self, _call: &CallSiteHandle) -> bool {
        false
    }

    /// Whether this problem analyzes every arm of a sealed dispatch family
    /// for the same subject (#11296). The solver then discharges only the
    /// selection weakness that the family certificate accounts for: the
    /// family's open-remainder and abstract-declaration boundaries, and the
    /// selection-induced incompleteness of each arm's call edge. Each arm
    /// stays an Unproven may-target, so a violation through one arm remains a
    /// possible witness.
    fn closes_analyzed_dispatch_families(&self) -> bool {
        false
    }

    /// Whether `fact` records a monitored observation on the current path
    /// rather than a value that flows onward.
    ///
    /// An observation fact emitted while crossing a call edge belongs to the
    /// caller's path: the summary solver publishes it in the calling context
    /// instead of seeding a callee entry with it, so the concrete path that
    /// produced the observation stays reconstructable (#1917).
    fn is_flow_observation(&self, _fact: &Self::Fact) -> bool {
        false
    }

    /// A terminal observation whose solved row is retained without witness
    /// evidence or further propagation. Such facts never produce findings.
    fn is_terminal_observation_without_witness(&self, _fact: &Self::Fact) -> bool {
        false
    }

    /// Transfer over an ordinary intraprocedural edge.
    ///
    /// This includes branch, loop, cleanup, and async-normal edges. Cleanup
    /// remains visible through the original `IcfgEdgeKind`.
    fn normal_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );

    /// Transfer from a call site to a materialized callee entry.
    fn call_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );

    /// Transfer from a callee exit to its matched caller continuation.
    ///
    /// The original edge distinguishes normal from exceptional return.
    fn return_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );

    /// Transfer along an ICFG-provided call-to-continuation edge.
    ///
    /// These edges model explicit boundary arms, such as deferred invocation.
    /// The bounded ICFG also carries caller-side continuations for every
    /// resolved call. The kernel projects those continuations to this callback
    /// only when the problem opts in through `resolved_call_to_return`; the
    /// callback then models facts that flow past the call rather than through
    /// its callee.
    fn call_to_return_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );

    /// Transfer over local exceptional or async-exceptional control flow.
    fn exceptional_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );
}

/// A finite, union-distributive may-data-flow predecessor relation.
///
/// The callbacks are deliberately separate from [`DistributiveDataflowProblem`]
/// because a backward relation is not, in general, the same operation as
/// running a forward transfer over a reversed graph.  For example, kills and
/// strong updates need explicit preimage semantics, and call/return edges keep
/// their original orientation in the descriptor passed to these callbacks.
pub trait BackwardDistributiveDataflowProblem {
    type Fact: Copy + Eq + Hash + Ord;

    /// The distinguished fact injected at every backward seed node and
    /// preserved by the kernel across every predecessor edge.
    fn zero_fact(&self) -> Self::Fact;

    /// Whether resolved calls also project their caller-side control
    /// continuations as call-to-return edges (#1952, #2782).
    ///
    /// This is the backward half of
    /// [`DistributiveDataflowProblem::resolved_call_to_return`] and it means
    /// the same thing. The bounded snapshot carries those rows for every
    /// resolved call; the kernel delivers them only to a problem that declares
    /// it can take the preimage of a call the demanded value flowed past
    /// rather than through. A problem that keeps the default sees a resolved
    /// call exactly as it did before: call and matched-return edges only.
    fn resolved_call_to_return(&self) -> bool {
        false
    }

    /// Whether this plan contains any certified calls at all.
    fn snapshot_has_closed_calls(&self) -> bool {
        false
    }

    /// Check raw snapshot evidence against this request's current plan.
    fn snapshot_closed_call_eligible(
        &self,
        _call: &CallSiteHandle,
        _evidence: &brokk_bifrost_analysis::analyzer::semantic::IcfgClosedCallEvidence,
    ) -> bool {
        false
    }

    /// Whether a missing snapshot proof must remain incomplete for this client.
    fn snapshot_closed_call_requires_evidence(&self, _call: &CallSiteHandle) -> bool {
        false
    }

    /// See [`DistributiveDataflowProblem::withholds_call_entry`]; the
    /// backward kernel then takes no preimage across that call edge.
    fn withholds_call_entry(&self, _call: &CallSiteHandle, _callee: &ProcedureHandle) -> bool {
        false
    }

    /// Compute predecessor facts for an ordinary edge. `edge.source()` is the
    /// predecessor and `edge.target()` is the demanded successor; the edge
    /// descriptor itself retains that original orientation.
    fn normal_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );

    /// Compute predecessor facts for a call-to-entry edge.
    fn call_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );

    /// Compute predecessor facts for a matched return edge.
    fn return_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );

    /// Compute predecessor facts for a call-to-continuation edge.
    fn call_to_return_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );

    /// Compute predecessor facts for local exceptional or async-exceptional
    /// control flow.
    fn exceptional_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    );
}

/// Snapshot-specific seeds paired with a reusable transfer relation.
///
/// Only this bounded runner consumes dense, context-expanded `IcfgNodeId`
/// seeds. Keeping them out of [`DistributiveDataflowProblem`] allows later
/// procedure-summary backends to reuse transfer callbacks with their own
/// entry and incoming-call contracts.
pub trait BoundedSnapshotDataflowProblem: DistributiveDataflowProblem {
    /// Append every explicit, context-specific seed for this snapshot run.
    ///
    /// Seed production, like transfer evaluation, must be finite, repeatable,
    /// and cooperatively returning. The kernel bounds the unique seed buffer
    /// by the remaining callback-row budget, then canonicalizes the complete
    /// retained relation before charging facts and exact zero-inclusive states.
    fn seeds(&self, out: &mut dyn DataflowOutput<DataflowSeed<Self::Fact>>);
}

/// Snapshot-specific demands for a bounded backward solve.
pub trait BoundedSnapshotBackwardDataflowProblem: BackwardDistributiveDataflowProblem {
    /// Append every explicit, context-specific demanded fact for this snapshot
    /// run. The kernel traverses from these demands toward their predecessors.
    fn backward_seeds(&self, out: &mut dyn DataflowOutput<DataflowSeed<Self::Fact>>);
}
