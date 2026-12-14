//! Immutable Phase-1 closure ownership table and dedicated Phase-2 ICFG
//! provider for Rust pointer-safety analysis (#15452).
//!
//! Phase 1 (`rust_pointer_safety`) discovers the reachable pointer closure,
//! selects each procedure's ownership interpretation once, and freezes only
//! the actually-mounted `closure.snapshots` procedures and complete
//! empty-context `closure.bindings` edges into [`FrozenClosureOwnershipTable`].
//! Phase 2 constructs [`FrozenOwnershipIcfgProvider`] exclusively from that
//! immutable table: it never mutates caches, never acquires new ownership
//! interpretations, never swaps a frozen `Complete(Alternate)` body back to
//! `Base`, and keeps `WorkspaceIcfgProvider` and `WorkspaceValueFlowProvider`
//! untouched.

use std::cell::RefCell;
use std::sync::Arc;

use brokk_bifrost_core::retention_budget::{AllocationCharge, RetainedBytes};
use brokk_bifrost_semantic::analyzer::semantic::ir::artifact::{
    DurableProcedureKey, ExactProcedureIdentity, ProcedureInterpretation,
    SemanticArtifactMaterializationId,
};
use brokk_bifrost_semantic::analyzer::semantic::ir::model::CallInvocationMode;
use brokk_bifrost_semantic::analyzer::semantic::oracle::{
    OracleRelationArena, OracleRelationId, OracleRelationOwner, OracleRelationRecord,
};

use crate::ProjectFile;
use crate::analyzer::i_analyzer::QueryReadReceipt;
use crate::analyzer::read_ledger::DerivationExecutionCause;
use crate::analyzer::semantic::service::{
    native_procedure_lookup_key, reseal_selected_candidate, same_selected_body,
    select_pointer_closure_ownership, unwrap_native_procedure_base,
};
use crate::analyzer::semantic::{
    CallBoundary, CallSiteHandle, CallSiteId, CallToReturnModel, CallTransfer, CallTransferSet,
    DispatchBoundary, DispatchBoundaryKind, DispatchHints, DispatchOracle, DispatchReadAttribution,
    DispatchReadUnattributedReason, DispatchResult, EvidenceCompleteness, EvidenceHandle,
    IcfgExitProfile, IcfgProvider, IcfgProviderBehaviorIdentity, IcfgSnapshot, IcfgSnapshotLimits,
    OracleCallContext, OracleLimits, ProcedureHandle, ProgramPointHandle, ProofStatus,
    ReceiverPassing, SemanticArtifactCollector, SemanticArtifactKey, SemanticBudget,
    SemanticBudgetExceeded, SemanticCapability, SemanticOutcome, SemanticProviderError,
    SemanticRequest, SemanticWork, StableDigest, UnknownReceiverPassing, WorkspaceSemanticOracle,
};
use crate::analyzer::semantic_model::{
    ActiveSemanticModelSnapshot, ProcedureSummaryMemberKey, SemanticModelInput,
};
use crate::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
use crate::hash::{HashMap, HashSet};

use super::{
    LengthDelimitedDigest, apply_call_evaluation_gaps, boundary_call_to_return_model,
    call_binding_arity, call_binding_completeness, cancelled_call_transfer_outcome,
    charge_call_transfer_projection, completeness_reason_bytes, compute_exit_profile_read_only,
    deferred_boundary_provenance, deferred_invocation_kind, dispatch_read_attribution,
    materialize_icfg_snapshot, observed_icfg_stop, record_artifact_read_for_workspace,
    record_dispatch_read, record_dispatch_read_attribution, semantic_locator_work,
    supports_authored_normal_continuation_absence, weaken_call_transfer_outcome,
};

const INCOMPLETE_OWNERSHIP_EDGE_REASON: &str =
    "ownership selection is incomplete for this pointer closure edge";

/// Frozen Phase-1 ownership selection verdict for one mounted procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FrozenSelectionStatus {
    Complete,
    Unknown,
}

/// One mounted procedure's immutable Phase-1 ownership selection record.
///
/// Both `native` and `selected` are canonical handles admitted during Phase 1.
/// After freezing, `receipt` holds only immutable `RetainedQueryReads`.
/// Fields are private so production code cannot forge or relabel selections
/// outside [`Phase1ClosureOwnershipBuilder`].
#[derive(Debug, Clone)]
pub struct FrozenClosureSelection {
    pub(crate) native: ProcedureHandle,
    pub(crate) selected: ProcedureHandle,
    pub(crate) native_materialization_id: SemanticArtifactMaterializationId,
    pub(crate) status: FrozenSelectionStatus,
    pub(crate) receipt: QueryReadReceipt,
}

impl FrozenClosureSelection {
    pub fn native(&self) -> &ProcedureHandle {
        &self.native
    }

    pub fn selected(&self) -> &ProcedureHandle {
        &self.selected
    }

    pub const fn native_materialization_id(&self) -> SemanticArtifactMaterializationId {
        self.native_materialization_id
    }

    pub const fn status(&self) -> FrozenSelectionStatus {
        self.status
    }

    pub fn receipt(&self) -> &QueryReadReceipt {
        &self.receipt
    }

    /// Whether `procedure` (whose Base-normalized lookup key already matched
    /// this entry's key) belongs to this entry's native materialization or
    /// exact selected body (covering both `shared_ownership_base` projections
    /// and separate macro-guarded `CandidateAlternate` arenas).
    fn matches_lookup(
        &self,
        procedure: &ProcedureHandle,
        incoming_mat_id: SemanticArtifactMaterializationId,
    ) -> bool {
        if self.native_materialization_id == incoming_mat_id {
            return true;
        }
        // Macro-guarded `CandidateAlternate` arenas live in a separate
        // `SemanticArtifact` (`shared_ownership_base() == None`) whose
        // `materialization_id` folds candidate-alternate rows in addition to
        // native rows. Match those handles strictly by exact selected-body
        // identity, never bypassing native materialization checks for `Base`
        // handles or ownership projections.
        procedure.interpretation() != ProcedureInterpretation::Base
            && procedure.artifact().shared_ownership_base().is_none()
            && same_selected_body(procedure, &self.selected)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new_for_test(
        native: ProcedureHandle,
        selected: ProcedureHandle,
        native_materialization_id: SemanticArtifactMaterializationId,
        status: FrozenSelectionStatus,
        receipt: QueryReadReceipt,
    ) -> Self {
        Self {
            native,
            selected,
            native_materialization_id,
            status,
            receipt,
        }
    }
}

enum Phase1Lookup {
    Hit(Box<FrozenClosureSelection>),
    MaterializationConflict,
    Miss,
}

/// Request-local Phase-1 ownership selection accumulator pinned to a single
/// `(workspace, active_models)` provenance.
///
/// Production code can mint a [`FrozenClosureOwnershipTable`] ONLY by running
/// Phase-1 procedure selection through this builder and calling
/// [`Self::freeze`], which consumes the mutable nomination state before
/// Phase 2 begins. This structurally prevents relabeling captured receipts
/// onto a different workspace or active semantic model snapshot.
pub struct Phase1ClosureOwnershipBuilder<'a> {
    workspace: &'a WorkspaceAnalyzer,
    semantic_model_input: SemanticModelInput,
    entries: HashMap<DurableProcedureKey, FrozenClosureSelection>,
}

impl<'a> Phase1ClosureOwnershipBuilder<'a> {
    pub fn new(workspace: &'a WorkspaceAnalyzer, semantic_model_input: SemanticModelInput) -> Self {
        Self {
            workspace,
            semantic_model_input,
            entries: HashMap::default(),
        }
    }

    pub const fn workspace(&self) -> &'a WorkspaceAnalyzer {
        self.workspace
    }

    pub fn active_models(&self) -> Option<&Arc<ActiveSemanticModelSnapshot>> {
        self.semantic_model_input.snapshot()
    }

    pub fn semantic_model_input(&self) -> &SemanticModelInput {
        &self.semantic_model_input
    }

    /// Perform one Phase-1 ownership selection using a short-lived borrow of
    /// `cell`: the borrow is released before replaying receipts or calling
    /// `select_pointer_closure_ownership`, preventing re-entrancy panics while
    /// keeping the builder pinned to `(workspace, active_models)`.
    pub fn select_in_cell(
        cell: &RefCell<Self>,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ProcedureHandle>, SemanticProviderError> {
        Self::select_in_cell_with(cell, procedure, request, select_pointer_closure_ownership)
    }

    fn select_in_cell_with(
        cell: &RefCell<Self>,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
        selector: impl FnOnce(
            &WorkspaceAnalyzer,
            &ProcedureHandle,
            &mut SemanticRequest<'_>,
        )
            -> Result<SemanticOutcome<ProcedureHandle>, SemanticProviderError>,
    ) -> Result<SemanticOutcome<ProcedureHandle>, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let (key, incoming_mat_id) = native_procedure_lookup_key(procedure);
        let (workspace, semantic_model_input, lookup) = {
            let builder = cell.borrow();
            let lookup = match builder.entries.get(&key) {
                Some(entry) if entry.matches_lookup(procedure, incoming_mat_id) => {
                    Phase1Lookup::Hit(Box::new(entry.clone()))
                }
                Some(_) => Phase1Lookup::MaterializationConflict,
                None => Phase1Lookup::Miss,
            };
            (
                builder.workspace,
                builder.semantic_model_input.clone(),
                lookup,
            )
        };
        let observe_artifact = |handle: &ProcedureHandle, request: &SemanticRequest<'_>| {
            if let Some(collector) = request.artifact_collector() {
                let file = ProjectFile::new(
                    workspace.analyzer().project().root().to_path_buf(),
                    handle.artifact().key().path().as_path(),
                );
                collector.observe_complete(&file, handle.artifact());
            }
        };
        match lookup {
            Phase1Lookup::Hit(entry) => {
                entry.receipt.replay(workspace.analyzer());
                if request.cancellation.is_cancelled() {
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: SemanticWork::default(),
                    });
                }
                if let Err(exceeded) = request.budget.admit_held_artifact(entry.native.artifact()) {
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: SemanticWork::default(),
                    });
                }
                if !Arc::ptr_eq(entry.selected.artifact(), entry.native.artifact())
                    && let Err(exceeded) = request
                        .budget
                        .admit_held_artifact(entry.selected.artifact())
                {
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: SemanticWork::default(),
                    });
                }
                observe_artifact(&entry.native, request);
                if !Arc::ptr_eq(entry.selected.artifact(), entry.native.artifact()) {
                    observe_artifact(&entry.selected, request);
                }
                Ok(match entry.status {
                    FrozenSelectionStatus::Complete => SemanticOutcome::Complete {
                        value: entry.selected,
                        work: SemanticWork::default(),
                    },
                    FrozenSelectionStatus::Unknown => SemanticOutcome::Unknown {
                        partial: Some(entry.selected),
                        work: SemanticWork::default(),
                    },
                })
            }
            Phase1Lookup::MaterializationConflict => Ok(SemanticOutcome::Unknown {
                partial: None,
                work: SemanticWork::default(),
            }),
            Phase1Lookup::Miss => {
                let (result, receipt) =
                    QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                        let _model_scope = AnalyzerQueryScope::with_semantic_model_input(
                            workspace.analyzer(),
                            semantic_model_input.clone(),
                        );
                        // Join the selection's refusals while this capture is
                        // open, so its ledger sees their verdict.
                        let judged =
                            request.judged(|request| selector(workspace, procedure, request));
                        workspace.analyzer().join_reuse_verdict(judged.reuse);
                        judged.value
                    });
                // Replay captured deferred reads unconditionally BEFORE
                // unwrapping `result` so even `Err` paths preserve observed
                // reads and cancellation causes.
                receipt.replay(workspace.analyzer());
                let receipt_cancelled = receipt.incomplete_reasons().iter().any(|reason| {
                    reason.execution_cause() == Some(DerivationExecutionCause::Cancelled)
                });
                let outcome_cancelled = matches!(result, Ok(SemanticOutcome::Cancelled { .. }));
                if request.cancellation.is_cancelled() || receipt_cancelled || outcome_cancelled {
                    let work = result
                        .as_ref()
                        .map_or(SemanticWork::default(), SemanticOutcome::work);
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work,
                    });
                }
                let outcome = result?;
                let (selected_handle, status) = match &outcome {
                    SemanticOutcome::Complete { value, .. } => {
                        (Some(value.clone()), FrozenSelectionStatus::Complete)
                    }
                    SemanticOutcome::Unknown {
                        partial: Some(value),
                        ..
                    } => (Some(value.clone()), FrozenSelectionStatus::Unknown),
                    _ => (None, FrozenSelectionStatus::Unknown),
                };
                if let Some(selected) = selected_handle {
                    // Always derive `native` from the incoming `procedure` (whose
                    // unwound native root has `materialization_id == incoming_mat_id`),
                    // so separate macro-guarded `CandidateAlternate` arenas still keep
                    // their true native base handle and materialization ID.
                    let native = unwrap_native_procedure_base(procedure);
                    let mut builder = cell.borrow_mut();
                    match builder.entries.entry(key) {
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(FrozenClosureSelection {
                                native,
                                selected,
                                native_materialization_id: incoming_mat_id,
                                status,
                                receipt,
                            });
                        }
                        std::collections::hash_map::Entry::Occupied(existing) => {
                            let existing_entry = existing.get();
                            if !existing_entry.matches_lookup(procedure, incoming_mat_id) {
                                return Ok(SemanticOutcome::Unknown {
                                    partial: None,
                                    work: outcome.work(),
                                });
                            }
                            let canonical = existing_entry.selected.clone();
                            let canonical_status = existing_entry.status;
                            let work = outcome.work();
                            drop(builder);
                            return Ok(match canonical_status {
                                FrozenSelectionStatus::Complete => SemanticOutcome::Complete {
                                    value: canonical,
                                    work,
                                },
                                FrozenSelectionStatus::Unknown => SemanticOutcome::Unknown {
                                    partial: Some(canonical),
                                    work,
                                },
                            });
                        }
                    }
                }
                Ok(outcome)
            }
        }
    }

    /// Consume this mutable Phase-1 builder and freeze strictly the mounted
    /// `mounted_procedures` and complete empty-context
    /// `complete_candidate_bindings` into a transitively immutable
    /// [`FrozenClosureOwnershipTable`]. Unmounted nominations are dropped
    /// before Phase 2 starts.
    pub fn freeze<'b>(
        self,
        mounted_procedures: impl IntoIterator<Item = &'b ProcedureHandle>,
        complete_candidate_bindings: impl IntoIterator<
            Item = (&'b ProcedureHandle, CallSiteId, &'b ProcedureHandle),
        >,
        semantic_budget: &mut SemanticBudget,
    ) -> Arc<FrozenClosureOwnershipTable<'a>> {
        let mut raw_entries = self.entries;
        let mut mounted_entries: HashMap<DurableProcedureKey, FrozenClosureSelection> =
            HashMap::default();
        for mounted_handle in mounted_procedures {
            let (key, mat_id) = native_procedure_lookup_key(mounted_handle);
            if mounted_entries.contains_key(&key) {
                continue;
            }
            if let Some(entry) = raw_entries.remove(&key)
                && entry.matches_lookup(mounted_handle, mat_id)
                && same_selected_body(mounted_handle, &entry.selected)
            {
                mounted_entries.insert(key, entry);
            }
        }
        drop(raw_entries);

        let mut complete_mounted_bindings = HashSet::default();
        for (caller, call, callee) in complete_candidate_bindings {
            let (caller_key, caller_mat) = native_procedure_lookup_key(caller);
            let (callee_key, callee_mat) = native_procedure_lookup_key(callee);
            let Some(caller_entry) = mounted_entries.get(&caller_key) else {
                continue;
            };
            let Some(callee_entry) = mounted_entries.get(&callee_key) else {
                continue;
            };
            if caller_entry.status != FrozenSelectionStatus::Complete
                || callee_entry.status != FrozenSelectionStatus::Complete
                || !caller_entry.matches_lookup(caller, caller_mat)
                || !callee_entry.matches_lookup(callee, callee_mat)
                || !same_selected_body(caller, &caller_entry.selected)
                || !same_selected_body(callee, &callee_entry.selected)
            {
                continue;
            }
            complete_mounted_bindings.insert((
                caller_entry.selected.exact_identity(),
                call,
                callee_entry.selected.exact_identity(),
            ));
        }

        Arc::new(FrozenClosureOwnershipTable::from_verified_parts(
            self.workspace,
            self.semantic_model_input,
            mounted_entries,
            complete_mounted_bindings,
            semantic_budget,
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn entry_count_for_test(&self) -> usize {
        self.entries.len()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn contains_key_for_test(&self, key: &DurableProcedureKey) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_entry_materialization_id_for_test(
        &mut self,
        key: &DurableProcedureKey,
        materialization_id: SemanticArtifactMaterializationId,
    ) -> bool {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.native_materialization_id = materialization_id;
            true
        } else {
            false
        }
    }
}

/// Immutable Phase-1 ownership selection table bound to its originating
/// `(workspace, active_models)` provenance.
///
/// Contains zero interior mutability (`Mutex`, `RefCell`, `RwLock`, or
/// `OnceCell`): every retained read receipt is canonicalized via
/// `QueryReadReceipt::retain_root` before construction finishes.
/// Production callers can construct this table ONLY through
/// [`Phase1ClosureOwnershipBuilder::freeze`].
pub struct FrozenClosureOwnershipTable<'a> {
    workspace: &'a WorkspaceAnalyzer,
    semantic_model_input: SemanticModelInput,
    entries: HashMap<DurableProcedureKey, FrozenClosureSelection>,
    complete_mounted_bindings:
        HashSet<(ExactProcedureIdentity, CallSiteId, ExactProcedureIdentity)>,
    fingerprint: StableDigest,
    retained_bytes: usize,
    _charge: AllocationCharge,
}

impl std::fmt::Debug for FrozenClosureOwnershipTable<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrozenClosureOwnershipTable")
            .field("entry_count", &self.entries.len())
            .field(
                "complete_mounted_binding_count",
                &self.complete_mounted_bindings.len(),
            )
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl<'a> FrozenClosureOwnershipTable<'a> {
    /// Freeze validated Phase-1 mounted selections and complete empty-context
    /// bindings into a transitively immutable table.
    fn from_verified_parts(
        workspace: &'a WorkspaceAnalyzer,
        semantic_model_input: SemanticModelInput,
        mut entries: HashMap<DurableProcedureKey, FrozenClosureSelection>,
        complete_mounted_bindings: HashSet<(
            ExactProcedureIdentity,
            CallSiteId,
            ExactProcedureIdentity,
        )>,
        semantic_budget: &mut SemanticBudget,
    ) -> Self {
        let mut retain_work = SemanticWork::default();
        for (key, entry) in &mut entries {
            debug_assert_eq!(
                key.2,
                ProcedureInterpretation::Base,
                "frozen ownership table keys are normalized to Base"
            );
            debug_assert_eq!(
                entry.native.interpretation(),
                ProcedureInterpretation::Base,
                "frozen ownership native handle must be Base"
            );
            debug_assert!(
                entry.native.artifact().shared_ownership_base().is_none(),
                "frozen ownership native handle must be the shared native root"
            );
            debug_assert_eq!(
                entry.native.artifact().materialization_id(),
                entry.native_materialization_id,
                "frozen ownership entry materialization id must match its native handle"
            );
            debug_assert_eq!(
                native_procedure_lookup_key(&entry.selected).0,
                *key,
                "frozen ownership selected handle must match its durable key"
            );
            if entry.selected.artifact().shared_ownership_base().is_some() {
                debug_assert_eq!(
                    native_procedure_lookup_key(&entry.selected).1,
                    entry.native_materialization_id,
                    "ownership-projected selected handle must unwind to its native materialization"
                );
            }
            retain_work = retain_work.conservative_add(entry.receipt.retain_root());
        }
        semantic_budget.charge_work(retain_work);

        let fingerprint = compute_table_fingerprint(
            semantic_model_input.snapshot().map(Arc::as_ref),
            &entries,
            &complete_mounted_bindings,
        );
        let retained_bytes = estimate_table_retained_bytes(&entries, &complete_mounted_bindings);
        let _charge = AllocationCharge::acquire(workspace.retention_budget(), retained_bytes);

        Self {
            workspace,
            semantic_model_input,
            entries,
            complete_mounted_bindings,
            fingerprint,
            retained_bytes,
            _charge,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new_for_test(
        workspace: &'a WorkspaceAnalyzer,
        semantic_model_input: SemanticModelInput,
        entries: HashMap<DurableProcedureKey, FrozenClosureSelection>,
        complete_mounted_bindings: HashSet<(
            ExactProcedureIdentity,
            CallSiteId,
            ExactProcedureIdentity,
        )>,
        semantic_budget: &mut SemanticBudget,
    ) -> Self {
        Self::from_verified_parts(
            workspace,
            semantic_model_input,
            entries,
            complete_mounted_bindings,
            semantic_budget,
        )
    }

    pub const fn workspace(&self) -> &'a WorkspaceAnalyzer {
        self.workspace
    }

    pub fn active_models(&self) -> Option<&Arc<ActiveSemanticModelSnapshot>> {
        self.semantic_model_input.snapshot()
    }

    pub fn semantic_model_input(&self) -> &SemanticModelInput {
        &self.semantic_model_input
    }

    pub fn entries(&self) -> &HashMap<DurableProcedureKey, FrozenClosureSelection> {
        &self.entries
    }

    pub fn complete_mounted_bindings(
        &self,
    ) -> &HashSet<(ExactProcedureIdentity, CallSiteId, ExactProcedureIdentity)> {
        &self.complete_mounted_bindings
    }

    pub const fn fingerprint(&self) -> StableDigest {
        self.fingerprint
    }

    pub const fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    pub fn is_complete_mounted_binding(
        &self,
        caller: ExactProcedureIdentity,
        call: CallSiteId,
        callee: ExactProcedureIdentity,
    ) -> bool {
        self.complete_mounted_bindings
            .contains(&(caller, call, callee))
    }

    /// Construct the dedicated Phase-2 ICFG provider bound to this frozen
    /// table and its originating `(workspace, active_models)` provenance.
    pub fn icfg_provider(self: &Arc<Self>) -> FrozenOwnershipIcfgProvider<'a> {
        FrozenOwnershipIcfgProvider::from_table(Arc::clone(self))
    }
}

fn compute_table_fingerprint(
    active_models: Option<&ActiveSemanticModelSnapshot>,
    entries: &HashMap<DurableProcedureKey, FrozenClosureSelection>,
    complete_mounted_bindings: &HashSet<(
        ExactProcedureIdentity,
        CallSiteId,
        ExactProcedureIdentity,
    )>,
) -> StableDigest {
    let mut digest = LengthDelimitedDigest::new(b"brokk-bifrost.frozen-closure-ownership-table.v1");
    match active_models {
        Some(snapshot) => {
            digest.push(b"active-models");
            digest.push(snapshot.active_models().active_model_set_hash().as_bytes());
        }
        None => digest.push(b"no-active-models"),
    }

    let mut sorted_entries: Vec<_> = entries.iter().collect();
    sorted_entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
    let mut exact_parts = HashMap::default();
    digest.push(&(sorted_entries.len() as u64).to_le_bytes());
    for (key, entry) in sorted_entries {
        digest.push(key.0.path().as_str().as_bytes());
        digest.push(key.0.adapter().name().as_bytes());
        digest.push(&(key.1.index() as u64).to_le_bytes());
        digest.push(entry.native_materialization_id.as_bytes());
        let selected_mat = entry.selected.artifact().materialization_id();
        let selected_id = entry.selected.id();
        let selected_interp = entry.selected.interpretation();
        exact_parts.insert(
            entry.selected.exact_identity(),
            (selected_mat, selected_id, selected_interp),
        );
        digest.push(selected_mat.as_bytes());
        digest.push(&(selected_id.index() as u64).to_le_bytes());
        digest.push(&[match selected_interp {
            ProcedureInterpretation::Base => 0,
            ProcedureInterpretation::CandidateAlternate => 1,
            ProcedureInterpretation::ExecutableAlternate => 2,
        }]);
        digest.push(&[match entry.status {
            FrozenSelectionStatus::Complete => 1,
            FrozenSelectionStatus::Unknown => 0,
        }]);
        digest.push(entry.receipt.digest().as_bytes());
    }

    let mut sorted_bindings: Vec<_> = complete_mounted_bindings.iter().copied().collect();
    sorted_bindings.sort_unstable();
    digest.push(&(sorted_bindings.len() as u64).to_le_bytes());
    for (caller, call, callee) in sorted_bindings {
        if let Some((mat, id, interp)) = exact_parts.get(&caller) {
            digest.push(mat.as_bytes());
            digest.push(&(id.index() as u64).to_le_bytes());
            digest.push(&[match interp {
                ProcedureInterpretation::Base => 0,
                ProcedureInterpretation::CandidateAlternate => 1,
                ProcedureInterpretation::ExecutableAlternate => 2,
            }]);
        } else {
            digest.push(format!("{caller:?}").as_bytes());
        }
        digest.push(&(call.index() as u64).to_le_bytes());
        if let Some((mat, id, interp)) = exact_parts.get(&callee) {
            digest.push(mat.as_bytes());
            digest.push(&(id.index() as u64).to_le_bytes());
            digest.push(&[match interp {
                ProcedureInterpretation::Base => 0,
                ProcedureInterpretation::CandidateAlternate => 1,
                ProcedureInterpretation::ExecutableAlternate => 2,
            }]);
        } else {
            digest.push(format!("{callee:?}").as_bytes());
        }
    }
    digest.finish()
}

fn estimate_table_retained_bytes(
    entries: &HashMap<DurableProcedureKey, FrozenClosureSelection>,
    complete_mounted_bindings: &HashSet<(
        ExactProcedureIdentity,
        CallSiteId,
        ExactProcedureIdentity,
    )>,
) -> usize {
    let mut heap = crate::analyzer::store::cache_budget::RetainedHeap::default();
    // Actual backing-table storage using HashMap/HashSet capacities; this
    // already accounts for inline DurableProcedureKey and FrozenClosureSelection
    // (including inline QueryReadReceipt) without double-counting.
    heap.map(entries);
    heap.hash_set(complete_mounted_bindings);
    for (key, entry) in entries {
        // Charge only the heap-owned bytes behind SemanticArtifactKey (inline
        // size is covered by `heap.map(entries)`), separate from shared
        // artifact backing owned by the artifact cache / RQL lease window.
        heap.add(
            key.0
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<SemanticArtifactKey>()),
        );
        // Charge only heap-owned bytes behind QueryReadReceipt (inline `Self`
        // is already inside `FrozenClosureSelection` in `heap.map(entries)`).
        entry.receipt.retained_heap(&mut heap);
    }
    std::mem::size_of::<FrozenClosureOwnershipTable<'_>>().saturating_add(heap.total())
}

enum FrozenTableLookup<'t> {
    Hit(&'t FrozenClosureSelection),
    MaterializationConflict,
    Miss,
}

/// Dedicated Phase-2 read-only ICFG provider backed strictly by an immutable
/// [`FrozenClosureOwnershipTable`].
///
/// Never caches call transfers, never calls ownership acquisition, never swaps
/// a frozen `Complete(Alternate)` body back to `Base`, and always derives its
/// `(workspace, active_models)` provenance directly from the table.
#[derive(Clone)]
pub struct FrozenOwnershipIcfgProvider<'a> {
    table: Arc<FrozenClosureOwnershipTable<'a>>,
    oracle: WorkspaceSemanticOracle<'a>,
    behavior_identity: IcfgProviderBehaviorIdentity,
    discovery_receipt: Arc<super::DiscoveryDependency>,
    artifact_collector: Option<SemanticArtifactCollector>,
}

impl<'a> FrozenOwnershipIcfgProvider<'a> {
    /// Construct a Phase-2 provider bound exclusively to `table`'s originating
    /// workspace and active semantic model snapshot.
    pub fn from_table(table: Arc<FrozenClosureOwnershipTable<'a>>) -> Self {
        let workspace = table.workspace();
        let semantic_model_input = table.semantic_model_input().clone();
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let oracle = WorkspaceSemanticOracle::with_semantic_model_input_and_dispatch_hints(
            workspace,
            semantic_model_input.clone(),
            DispatchHints::empty(),
        );
        let (behavior_identity, discovery_receipt) = IcfgProviderBehaviorIdentity::frozen_ownership(
            workspace,
            oracle.hierarchy_expansion(),
            semantic_model_input.snapshot().map(Arc::as_ref),
            oracle.dispatch_hints().digest(),
            oracle
                .python_saved_default_safety()
                .map(|safety| safety.fingerprint()),
            *oracle.limits(),
            table.fingerprint(),
        );
        let discovery_receipt = Arc::new(super::DiscoveryDependency::new(discovery_receipt));
        discovery_receipt.replay(workspace.analyzer());
        Self {
            table,
            oracle,
            behavior_identity,
            discovery_receipt,
            artifact_collector: None,
        }
    }

    pub fn with_artifact_collector(mut self, collector: Option<SemanticArtifactCollector>) -> Self {
        self.artifact_collector = collector;
        self
    }

    pub fn table(&self) -> &Arc<FrozenClosureOwnershipTable<'a>> {
        &self.table
    }

    fn replay_discovery_dependency(&self) {
        self.discovery_receipt.replay(self.workspace().analyzer());
    }

    #[cfg(test)]
    pub(crate) fn discovery_replay_count(&self) -> usize {
        self.discovery_receipt
            .replays
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn workspace(&self) -> &'a WorkspaceAnalyzer {
        self.table.workspace()
    }

    fn with_collector_request<T>(
        &self,
        request: &mut SemanticRequest<'_>,
        run: impl FnOnce(&mut SemanticRequest<'_>) -> T,
    ) -> T {
        if request.artifact_collector.is_some() {
            return run(request);
        }
        let Some(collector) = self.artifact_collector.as_ref() else {
            return run(request);
        };
        struct RestoreCollector<'r, 'a> {
            request: &'r mut SemanticRequest<'a>,
        }
        impl Drop for RestoreCollector<'_, '_> {
            fn drop(&mut self) {
                self.request.artifact_collector = None;
            }
        }
        request.artifact_collector = Some(collector.clone());
        let guard = RestoreCollector { request };
        run(guard.request)
    }

    fn lookup_frozen(&self, procedure: &ProcedureHandle) -> FrozenTableLookup<'_> {
        let (key, mat_id) = native_procedure_lookup_key(procedure);
        match self.table.entries.get(&key) {
            Some(entry) if entry.matches_lookup(procedure, mat_id) => FrozenTableLookup::Hit(entry),
            Some(_) => FrozenTableLookup::MaterializationConflict,
            None => FrozenTableLookup::Miss,
        }
    }

    fn observe_artifact(&self, procedure: &ProcedureHandle, request: &SemanticRequest<'_>) {
        if let Some(collector) = request
            .artifact_collector()
            .or(self.artifact_collector.as_ref())
        {
            let file = crate::analyzer::ProjectFile::new(
                self.workspace().analyzer().project().root().to_path_buf(),
                procedure.artifact().key().path().as_path(),
            );
            collector.observe_complete(&file, procedure.artifact());
        }
    }

    fn admit_canonical_entry(
        &self,
        entry: &FrozenClosureSelection,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), SemanticBudgetExceeded> {
        request
            .budget
            .admit_held_artifact(entry.native.artifact())?;
        if !Arc::ptr_eq(entry.selected.artifact(), entry.native.artifact()) {
            request
                .budget
                .admit_held_artifact(entry.selected.artifact())?;
        }
        self.observe_artifact(&entry.selected, request);
        if !Arc::ptr_eq(entry.selected.artifact(), entry.native.artifact()) {
            self.observe_artifact(&entry.native, request);
        }
        Ok(())
    }

    fn call_transfers_frozen(
        &self,
        caller: &ProcedureHandle,
        call: CallSiteId,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<CallTransferSet>, SemanticProviderError> {
        if let Some(outcome) = observed_icfg_stop(request, SemanticWork::default()) {
            return Ok(outcome);
        }

        let mut staged_budget = request.budget.clone();
        let (caller_entry_exact, caller_ownership_unknown) = match self.lookup_frozen(caller) {
            FrozenTableLookup::Hit(entry) => {
                // Validate exact selected-body identity BEFORE reading dense
                // `CallSiteId` rows or indexing `caller.semantics()`.
                if !same_selected_body(caller, &entry.selected) {
                    return Err(SemanticProviderError::internal(
                        "frozen ownership ICFG provider requires call_transfers callers to match the frozen selected procedure body",
                    ));
                }
                entry.receipt.replay(self.workspace().analyzer());
                if request.cancellation.is_cancelled() {
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: SemanticWork::default(),
                    });
                }
                if let Err(exceeded) =
                    self.admit_canonical_entry(entry, &mut request.staged(&mut staged_budget))
                {
                    request.budget.retain_performed_work(&staged_budget);
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: SemanticWork::default(),
                    });
                }
                // Direct alias-equivalent caller: admit the supplied `caller`
                // allocation explicitly before reading its dense row or
                // retaining it as `origin`. When `Arc::ptr_eq`, canonical
                // admission above already covers it with zero extra residency.
                if !Arc::ptr_eq(caller.artifact(), entry.selected.artifact()) {
                    if let Err(exceeded) = staged_budget.admit_held_artifact(caller.artifact()) {
                        request.budget.retain_performed_work(&staged_budget);
                        return Ok(SemanticOutcome::ExceededBudget {
                            partial: None,
                            exceeded,
                            work: SemanticWork::default(),
                        });
                    }
                    self.observe_artifact(caller, request);
                }
                (
                    Some((entry.selected.exact_identity(), entry.status)),
                    entry.status == FrozenSelectionStatus::Unknown,
                )
            }
            FrozenTableLookup::MaterializationConflict => {
                // Never transport dense rows across different materialization shapes.
                return Ok(SemanticOutcome::Unknown {
                    partial: None,
                    work: SemanticWork::default(),
                });
            }
            FrozenTableLookup::Miss => {
                // Out-of-closure caller: never transport dense rows from an
                // unmounted alternate body; admit the native base allocation
                // mandatorily and fail closed with `Partial` + `Unknown`.
                if caller.interpretation() != ProcedureInterpretation::Base {
                    return Ok(SemanticOutcome::Unknown {
                        partial: None,
                        work: SemanticWork::default(),
                    });
                }
                if let Err(exceeded) = staged_budget.admit_held_artifact(caller.artifact()) {
                    request.budget.retain_performed_work(&staged_budget);
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: SemanticWork::default(),
                    });
                }
                let native_caller = unwrap_native_procedure_base(caller);
                if !Arc::ptr_eq(native_caller.artifact(), caller.artifact())
                    && let Err(exceeded) =
                        staged_budget.admit_held_artifact(native_caller.artifact())
                {
                    request.budget.retain_performed_work(&staged_budget);
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: SemanticWork::default(),
                    });
                }
                self.observe_artifact(caller, request);
                (None, true)
            }
        };

        record_artifact_read_for_workspace(self.workspace(), caller);
        let origin = caller
            .call_site_handle(call)
            .ok_or_else(|| SemanticProviderError::internal("failed to scope semantic call site"))?;
        let semantic_call = caller
            .semantics()
            .call_site(call)
            .ok_or_else(|| {
                SemanticProviderError::internal(
                    "scoped semantic call is missing from its owning procedure",
                )
            })?
            .clone();

        let (proof, refusal) = request
            .staged(&mut staged_budget)
            .judged_with_refusal(|request| {
                super::undischarged_call_evaluation_gaps(
                    self.workspace(),
                    caller,
                    &semantic_call,
                    request,
                )
            });
        let call_evaluation_gaps = match proof.value {
            Ok(gaps) => gaps,
            Err(error) => {
                request.budget.retain_performed_work(&staged_budget);
                return Err(error);
            }
        };
        if request.cancellation.is_cancelled() {
            request.budget.retain_performed_work(&staged_budget);
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        if let Some(refusal) = refusal {
            request.budget.retain_performed_work(&staged_budget);
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded: refusal.exceeded,
                work: SemanticWork::default(),
            });
        }
        if let Some(outcome) =
            observed_icfg_stop(&request.staged(&mut staged_budget), SemanticWork::default())
        {
            request.budget.retain_performed_work(&staged_budget);
            return Ok(outcome);
        }

        let before_probe = staged_budget.used();
        let contextual = self.oracle.resolve_argument_callable(
            &origin,
            context,
            &mut request.staged(&mut staged_budget),
            |entering, request| {
                record_artifact_read_for_workspace(self.workspace(), entering.procedure());
                self.oracle.resolve_call(entering, request)
            },
        );
        let contextual = match contextual {
            Ok(contextual) => contextual,
            Err(error) => {
                request.budget.retain_performed_work(&staged_budget);
                return Err(error);
            }
        };
        let probe_work = staged_budget.used().saturating_sub(before_probe);
        if request.cancellation.is_cancelled() {
            request.budget.retain_performed_work(&staged_budget);
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }

        let dispatch_outcome = if let Some(outcome) = contextual {
            Ok(outcome)
        } else {
            self.oracle
                .resolve_call(&origin, &mut request.staged(&mut staged_budget))
                .map(|mut outcome| {
                    match &mut outcome {
                        SemanticOutcome::Complete { work, .. }
                        | SemanticOutcome::Ambiguous { work, .. }
                        | SemanticOutcome::Unknown { work, .. }
                        | SemanticOutcome::Unsupported { work, .. }
                        | SemanticOutcome::Unproven { work, .. }
                        | SemanticOutcome::ExceededBudget { work, .. }
                        | SemanticOutcome::Cancelled { work, .. } => {
                            *work = probe_work.conservative_add(*work);
                        }
                    }
                    outcome
                })
        };
        let dispatch_outcome = match dispatch_outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                request.budget.retain_performed_work(&staged_budget);
                return Err(error);
            }
        };

        let dispatch_read = if context.calls().is_empty()
            && !crate::analyzer::semantic::workspace_oracle::call_context_truncated(
                self.workspace().analyzer(),
                context,
            ) {
            dispatch_read_attribution(&origin, &dispatch_outcome)
        } else {
            DispatchReadAttribution::Unattributed(
                DispatchReadUnattributedReason::CallContextUnavailable,
            )
        };
        record_dispatch_read_attribution(self.workspace(), &dispatch_read);

        let conversion_effect = match self.oracle.call_conversion_may_run_user_code(
            &origin,
            &dispatch_outcome,
            &mut request.staged(&mut staged_budget),
        ) {
            Ok(effect) => effect,
            Err(error) => {
                request.budget.retain_performed_work(&staged_budget);
                return Err(error);
            }
        };
        let inspect_conversions = conversion_effect.available_value().copied().unwrap_or(true);
        let conversion_work = conversion_effect.work();
        let conversion_interruption = match conversion_effect {
            SemanticOutcome::Cancelled { work, .. } => Some(SemanticOutcome::Cancelled {
                partial: None,
                work,
            }),
            SemanticOutcome::ExceededBudget { exceeded, work, .. } => {
                Some(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                })
            }
            _ => None,
        };

        let mut ownership_unknown = caller_ownership_unknown;
        let mut selection_interruption: Option<SemanticOutcome<CallTransferSet>> = None;
        let mapped = dispatch_outcome.try_map(|dispatch| {
            let mut transfers = Vec::new();
            let mut partial_transfer_indices = Vec::new();
            let mut partial_boundary_indices = Vec::new();
            let mut additional_work = SemanticWork::default();
            let argument_callable = dispatch.argument_callable().cloned().map(Arc::new);
            let capture_incomplete = argument_callable
                .as_ref()
                .is_some_and(|proof| !proof.captures().is_empty());
            if let Some(provenance) = &argument_callable {
                additional_work = additional_work.conservative_add(SemanticWork {
                    captures: provenance.capture_bindings().len().saturating_add(
                        provenance
                            .producer()
                            .map_or(0, |producer| producer.captures().len()),
                    ),
                    nested_entries: 8usize
                        .saturating_add(provenance.caller_context().calls().len())
                        .saturating_add(provenance.captures().len())
                        .saturating_add(provenance.capture_bindings().len())
                        .saturating_add(provenance.binding().len())
                        .saturating_add(provenance.producer().map_or(0, |producer| {
                            3usize.saturating_add(producer.captures().len())
                        })),
                    owned_text_bytes: provenance
                        .capture_bindings()
                        .iter()
                        .map(|row| match &row.mode {
                            crate::analyzer::semantic::CaptureMode::LanguageDefined(label) => {
                                label.len()
                            }
                            _ => 0,
                        })
                        .fold(0usize, usize::saturating_add),
                    ..SemanticWork::default()
                });
            }
            let crate::analyzer::semantic::oracle::dispatch::DispatchResultParts {
                candidates,
                boundaries: dispatch_boundaries,
                coverage,
                family: _,
            } = dispatch.into_parts();
            // Suppress family authority unconditionally on the frozen
            // ownership provider so ownership-resealed or uncovered arms never
            // claim family authority.
            let family = None;
            let family_inputs = None;
            let mut boundaries = dispatch_boundaries
                .into_vec()
                .into_iter()
                .map(|dispatch| {
                    let normal_continuation_absent = dispatch
                        .unmaterialized_external_target()
                        .is_some_and(|target| {
                            supports_authored_normal_continuation_absence(target.language())
                                && self.table.active_models().is_some_and(|snapshot| {
                                    snapshot.active_models().proves_normal_continuation_absent(
                                        ProcedureSummaryMemberKey::new(
                                            target.language().semantic_pack_label(),
                                            target.owner_fqn(),
                                            target.member(),
                                            target.has_receiver(),
                                            target.arity(),
                                        ).with_ruby_member_domain(target.ruby_is_static),
                                    )
                                })
                        });
                    CallBoundary {
                        origin: origin.clone(),
                        dispatch,
                        model: boundary_call_to_return_model(
                            semantic_call.invocation_mode,
                            normal_continuation_absent,
                        ),
                    }
                })
                .collect::<Vec<_>>();
            if caller_ownership_unknown {
                for (index, boundary) in boundaries.iter().enumerate() {
                    if matches!(boundary.dispatch.completeness, EvidenceCompleteness::Complete) {
                        partial_boundary_indices.push(index);
                    }
                }
            }

            // A direct await runs the lazy body this call constructs (#18156),
            // so the transfer enters it; its normal return reaches the await's
            // resume value, where the value-flow plan delivers it.
            let directly_awaited =
                crate::analyzer::semantic::partial_flow::ports::DirectAwaits::for_call(caller, call)
                    .is_some();
            for mut candidate in candidates.into_vec() {
                let properties = candidate.target.semantics().properties();
                if semantic_call.invocation_mode == CallInvocationMode::Detached {
                    let previous_reason_bytes = completeness_reason_bytes(&candidate.completeness);
                    let completeness = EvidenceCompleteness::Partial(
                        "callee body executes in a different task".into(),
                    );
                    let added_reason_bytes = completeness_reason_bytes(&completeness)
                        .saturating_sub(previous_reason_bytes);
                    let target = candidate.target.semantics().locator().clone();
                    let boundary_kind = DispatchBoundaryKind::Deferred {
                        target: target.clone(),
                        kind: crate::analyzer::semantic::DeferredInvocationKind::Async,
                    };
                    let (provenance, provenance_work) = deferred_boundary_provenance(
                        &origin,
                        &boundary_kind,
                        &candidate.provenance,
                        *self.oracle.limits(),
                    )?;
                    boundaries.push(CallBoundary {
                        origin: origin.clone(),
                        dispatch: DispatchBoundary {
                            executed_external_target: None,
                            from_import_boundary: false,
                            kind: boundary_kind,
                            external_callee_identity: None,
                            exact_external_target: None,
                            unmaterialized_external_target: None,
                            proof: candidate.proof,
                            completeness,
                            partial_cause: None,
                            provenance,
                        },
                        model: CallToReturnModel::Normal,
                    });
                    additional_work = additional_work
                        .conservative_add(semantic_locator_work(&target))
                        .conservative_add(provenance_work)
                        .conservative_add(SemanticWork {
                            owned_text_bytes: added_reason_bytes,
                            ..SemanticWork::default()
                        });
                    continue;
                }
                if properties.invocation.is_deferred()
                    && !(directly_awaited
                        && crate::analyzer::semantic::partial_flow::ports::activated_by_direct_await(
                            &candidate.target,
                        ))
                {
                    let previous_reason_bytes = completeness_reason_bytes(&candidate.completeness);
                    let completeness = EvidenceCompleteness::Partial(
                        "callee body execution requires a later resume transfer".into(),
                    );
                    let added_reason_bytes = completeness_reason_bytes(&completeness)
                        .saturating_sub(previous_reason_bytes);
                    let target = candidate.target.semantics().locator().clone();
                    let boundary_kind = DispatchBoundaryKind::Deferred {
                        target: target.clone(),
                        kind: deferred_invocation_kind(properties),
                    };
                    let (provenance, provenance_work) = deferred_boundary_provenance(
                        &origin,
                        &boundary_kind,
                        &candidate.provenance,
                        *self.oracle.limits(),
                    )?;
                    boundaries.push(CallBoundary {
                        origin: origin.clone(),
                        dispatch: DispatchBoundary {
                            executed_external_target: None,
                            from_import_boundary: false,
                            kind: boundary_kind,
                            external_callee_identity: None,
                            exact_external_target: None,
                            unmaterialized_external_target: None,
                            proof: candidate.proof,
                            completeness,
                            partial_cause: None,
                            provenance,
                        },
                        model: CallToReturnModel::NormalAndExceptional,
                    });
                    additional_work = additional_work
                        .conservative_add(semantic_locator_work(&target))
                        .conservative_add(provenance_work)
                        .conservative_add(SemanticWork {
                            owned_text_bytes: added_reason_bytes,
                            ..SemanticWork::default()
                        });
                    continue;
                }

                let mut candidate_ownership_unknown = false;
                match self.lookup_frozen(&candidate.target) {
                    FrozenTableLookup::Hit(callee_entry) => {
                        callee_entry.receipt.replay(self.workspace().analyzer());
                        if request.cancellation.is_cancelled() {
                            selection_interruption = Some(SemanticOutcome::Cancelled {
                                partial: None,
                                work: SemanticWork::default(),
                            });
                            break;
                        }
                        // Admit ONLY canonical stored handles — never the
                        // incoming callee alias, and never body-swap back to
                        // `Base`.
                        if let Err(exceeded) = self.admit_canonical_entry(
                            callee_entry,
                            &mut request.staged(&mut staged_budget),
                        ) {
                            selection_interruption = Some(SemanticOutcome::ExceededBudget {
                                partial: None,
                                exceeded,
                                work: SemanticWork::default(),
                            });
                            break;
                        }
                        let canonical_target = &callee_entry.selected;
                        let callback_conflicts = argument_callable
                            .as_ref()
                            .is_some_and(|proof| proof.closure() != canonical_target);
                        if callback_conflicts {
                            // Never retain a raw non-canonical callee handle when
                            // an argument-callable proof cannot carry the frozen
                            // canonical target: refuse this arm with a Partial
                            // unresolved boundary.
                            let boundary_work = push_unresolved_partial_boundary(
                                &origin,
                                &candidate.provenance,
                                semantic_call.invocation_mode,
                                "argument-callable proof does not match canonical frozen callee",
                                *self.oracle.limits(),
                                &mut boundaries,
                                &mut partial_boundary_indices,
                            )?;
                            additional_work = additional_work.conservative_add(boundary_work);
                            ownership_unknown = true;
                            continue;
                        }
                        candidate = reseal_selected_candidate(
                            &candidate,
                            &origin,
                            canonical_target,
                            *self.oracle.limits(),
                        )
                        .map_err(|error| SemanticProviderError::internal(error.to_string()))?;
                        let edge_mounted_complete = matches!(
                            caller_entry_exact,
                            Some((caller_exact, FrozenSelectionStatus::Complete))
                                if callee_entry.status == FrozenSelectionStatus::Complete
                                    && self.table.is_complete_mounted_binding(
                                        caller_exact,
                                        call,
                                        canonical_target.exact_identity(),
                                    )
                        );
                        if !edge_mounted_complete {
                            candidate_ownership_unknown = true;
                            ownership_unknown = true;
                        }
                    }
                    FrozenTableLookup::MaterializationConflict => {
                        // Never transport dense rows across mismatched
                        // materializations. Emit an explicit `Partial` boundary
                        // following the exact origin/provenance/invocation
                        // contract (`validate_call_transfer_set`).
                        let boundary_work = push_unresolved_partial_boundary(
                            &origin,
                            &candidate.provenance,
                            semantic_call.invocation_mode,
                            "callee materialization conflicts with frozen pointer closure",
                            *self.oracle.limits(),
                            &mut boundaries,
                            &mut partial_boundary_indices,
                        )?;
                        additional_work = additional_work.conservative_add(boundary_work);
                        ownership_unknown = true;
                        continue;
                    }
                    FrozenTableLookup::Miss => {
                        // Out-of-closure callee (Condition 2): admit native
                        // `Base` mandatorily, keep native `Base`, and force
                        // `Partial` + `Unknown`.
                        let native_target = unwrap_native_procedure_base(&candidate.target);
                        if let Err(exceeded) =
                            staged_budget.admit_held_artifact(native_target.artifact())
                        {
                            selection_interruption = Some(SemanticOutcome::ExceededBudget {
                                partial: None,
                                exceeded,
                                work: SemanticWork::default(),
                            });
                            break;
                        }
                        self.observe_artifact(&native_target, request);
                        let callback_conflicts = argument_callable
                            .as_ref()
                            .is_some_and(|proof| proof.closure() != &native_target);
                        if callback_conflicts {
                            let boundary_work = push_unresolved_partial_boundary(
                                &origin,
                                &candidate.provenance,
                                semantic_call.invocation_mode,
                                "argument-callable proof does not match out-of-closure native callee",
                                *self.oracle.limits(),
                                &mut boundaries,
                                &mut partial_boundary_indices,
                            )?;
                            additional_work = additional_work.conservative_add(boundary_work);
                            ownership_unknown = true;
                            continue;
                        }
                        if candidate.target != native_target {
                            candidate = reseal_selected_candidate(
                                &candidate,
                                &origin,
                                &native_target,
                                *self.oracle.limits(),
                            )
                            .map_err(|error| SemanticProviderError::internal(error.to_string()))?;
                        }
                        candidate_ownership_unknown = true;
                        ownership_unknown = true;
                    }
                }

                let Some(entry) = candidate
                    .target
                    .point_handle(candidate.target.semantics().entry_point())
                else {
                    continue;
                };
                let conversion_incomplete = inspect_conversions;
                let arity =
                    call_binding_arity(&semantic_call, candidate.target.semantics().values());
                let (mut completeness, mut added_reason_bytes) =
                    call_binding_completeness(arity, candidate.completeness);
                if conversion_incomplete && matches!(completeness, EvidenceCompleteness::Complete) {
                    let previous = completeness_reason_bytes(&completeness);
                    completeness = EvidenceCompleteness::Partial(
                        "an argument conversion or receiver deref without a selected complete Identity summary may run user code".into(),
                    );
                    added_reason_bytes = added_reason_bytes.saturating_add(
                        completeness_reason_bytes(&completeness).saturating_sub(previous),
                    );
                }
                if capture_incomplete {
                    let previous = completeness_reason_bytes(&completeness);
                    completeness = EvidenceCompleteness::Partial(match completeness {
                        EvidenceCompleteness::Complete => {
                            "callback argument capture environment transport is incomplete".into()
                        }
                        EvidenceCompleteness::Partial(reason) => format!(
                            "{reason}; callback argument capture environment transport is incomplete"
                        )
                        .into(),
                    });
                    added_reason_bytes = added_reason_bytes.saturating_add(
                        completeness_reason_bytes(&completeness).saturating_sub(previous),
                    );
                }
                if (caller_ownership_unknown || candidate_ownership_unknown)
                    && matches!(completeness, EvidenceCompleteness::Complete)
                {
                    partial_transfer_indices.push(transfers.len());
                }
                additional_work = additional_work.conservative_add(SemanticWork {
                    nested_entries: context.calls().len(),
                    owned_text_bytes: added_reason_bytes,
                    ..SemanticWork::default()
                });
                transfers.push(CallTransfer {
                    origin: origin.clone(),
                    callee: candidate.target,
                    callee_entry: entry,
                    argument_callable: argument_callable.clone(),
                    normal_continuation: semantic_call.normal_continuation,
                    exceptional_continuation: semantic_call.exceptional_continuation,
                    proof: candidate.proof,
                    completeness,
                });
            }

            if inspect_conversions {
                for boundary in &mut boundaries {
                    if matches!(boundary.dispatch.completeness, EvidenceCompleteness::Complete) {
                        boundary.dispatch.completeness = EvidenceCompleteness::Partial(
                            "an argument conversion or receiver deref without a selected complete Identity summary may run user code".into(),
                        );
                        additional_work = additional_work.conservative_add(SemanticWork {
                            owned_text_bytes: completeness_reason_bytes(
                                &boundary.dispatch.completeness,
                            ),
                            ..SemanticWork::default()
                        });
                    }
                }
            }
            let mut transfer_set = CallTransferSet {
                caller_conversion_may_run_user_code: inspect_conversions,
                caller_evaluation: super::CallEvaluationStatus::Complete,
                transfers: transfers.into_boxed_slice(),
                boundaries: boundaries.into_boxed_slice(),
                coverage,
                family,
                family_inputs,
            };
            additional_work = additional_work.conservative_add(SemanticWork {
                owned_text_bytes: apply_call_evaluation_gaps(
                    &call_evaluation_gaps,
                    &mut transfer_set,
                ),
                ..SemanticWork::default()
            });
            Ok::<_, SemanticProviderError>((
                transfer_set,
                additional_work,
                partial_transfer_indices,
                partial_boundary_indices,
            ))
        });

        let mapped = match mapped {
            Ok(mapped) => mapped,
            Err(error) => {
                request.budget.retain_performed_work(&staged_budget);
                return Err(error);
            }
        };
        if let Some(outcome) = selection_interruption {
            request.budget.retain_performed_work(&staged_budget);
            return Ok(outcome);
        }
        if let Some(outcome) = conversion_interruption {
            request.budget.retain_performed_work(&staged_budget);
            return Ok(outcome);
        }

        let (additional_work, partial_transfer_indices, partial_boundary_indices) =
            mapped.available_value().map_or(
                (SemanticWork::default(), Vec::new(), Vec::new()),
                |(_, work, t_idx, b_idx)| (*work, t_idx.clone(), b_idx.clone()),
            );
        let original_work = mapped.work();
        let mut total_work = original_work
            .conservative_add(conversion_work)
            .conservative_add(additional_work);
        let mapped_for_charge = mapped.map(|(transfer_set, work, _, _)| (transfer_set, work));
        if let Some(outcome) = charge_call_transfer_projection(
            &mapped_for_charge,
            &mut staged_budget,
            additional_work,
            total_work,
            request.cancellation,
        ) {
            request.budget.retain_performed_work(&staged_budget);
            return Ok(outcome);
        }

        // Apply unconditional `Partial` edge/boundary markers post-projection:
        // retain human-readable prose when `owned_text_bytes` fits, falling
        // back to 0-byte `Partial("")` so tight budgets never leave an
        // unmounted/unknown edge marked `Complete`.
        let mut transfer_outcome = mapped_for_charge.map(|(mut transfer_set, _)| {
            for index in partial_transfer_indices {
                if let Some(transfer) = transfer_set.transfers.get_mut(index)
                    && matches!(transfer.completeness, EvidenceCompleteness::Complete)
                {
                    let (completeness, added) = mark_partial_with_budget(
                        &mut staged_budget,
                        INCOMPLETE_OWNERSHIP_EDGE_REASON,
                    );
                    transfer.completeness = completeness;
                    total_work = total_work.conservative_add(added);
                }
            }
            for index in partial_boundary_indices {
                if let Some(boundary) = transfer_set.boundaries.get_mut(index) {
                    let needs_partial_reason = match &boundary.dispatch.completeness {
                        EvidenceCompleteness::Complete => true,
                        EvidenceCompleteness::Partial(text) => text.is_empty(),
                    };
                    if needs_partial_reason {
                        let (completeness, added) = mark_partial_with_budget(
                            &mut staged_budget,
                            INCOMPLETE_OWNERSHIP_EDGE_REASON,
                        );
                        boundary.dispatch.completeness = completeness;
                        total_work = total_work.conservative_add(added);
                    }
                }
            }
            transfer_set
        });

        if ownership_unknown {
            transfer_outcome = match transfer_outcome {
                SemanticOutcome::Complete { value, work } => SemanticOutcome::Unknown {
                    partial: Some(value),
                    work,
                },
                SemanticOutcome::Ambiguous { candidates, work } => SemanticOutcome::Unknown {
                    partial: Some(candidates),
                    work,
                },
                other => other,
            };
        }

        let mut outcome =
            weaken_call_transfer_outcome(transfer_outcome, &call_evaluation_gaps, total_work);
        if let SemanticOutcome::Complete { value, work } = &outcome
            && value.transfers.iter().any(|transfer| {
                transfer
                    .argument_callable
                    .as_ref()
                    .is_some_and(|proof| !proof.captures().is_empty())
            })
        {
            outcome = SemanticOutcome::Unsupported {
                capability: SemanticCapability::Captures,
                partial: Some(value.clone()),
                work: *work,
            };
        }
        if request.cancellation.is_cancelled()
            && !matches!(outcome, SemanticOutcome::Cancelled { .. })
        {
            outcome = cancelled_call_transfer_outcome(outcome, total_work);
        }
        if outcome.available_value().is_some() {
            *request.budget = staged_budget;
        } else {
            request.budget.retain_performed_work(&staged_budget);
        }
        Ok(outcome)
    }
}

fn mark_partial_with_budget(
    budget: &mut SemanticBudget,
    reason: &str,
) -> (EvidenceCompleteness, SemanticWork) {
    let work = SemanticWork {
        owned_text_bytes: reason.len(),
        ..SemanticWork::default()
    };
    if budget.admission_fits(work) {
        budget
            .admit(work)
            .expect("checked owned_text_bytes fits budget");
        (EvidenceCompleteness::Partial(Box::from(reason)), work)
    } else {
        (
            EvidenceCompleteness::Partial(Box::from("")),
            SemanticWork::default(),
        )
    }
}

fn push_unresolved_partial_boundary(
    origin: &CallSiteHandle,
    candidate_provenance: &[crate::analyzer::semantic::OracleRelationHandle],
    invocation_mode: CallInvocationMode,
    reason: &str,
    limits: OracleLimits,
    boundaries: &mut Vec<CallBoundary>,
    partial_boundary_indices: &mut Vec<usize>,
) -> Result<SemanticWork, SemanticProviderError> {
    let (provenance, provenance_work) =
        materialization_conflict_boundary_provenance(origin, candidate_provenance, limits)?;
    let proof = ProofStatus::Unproven(reason.into());
    let proof_reason_bytes = match &proof {
        ProofStatus::Unproven(text) => text.len(),
        ProofStatus::Proven => 0,
    };
    let boundary_index = boundaries.len();
    boundaries.push(CallBoundary {
        origin: origin.clone(),
        dispatch: DispatchBoundary {
            executed_external_target: None,
            from_import_boundary: false,
            kind: DispatchBoundaryKind::Unresolved,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: None,
            proof,
            completeness: EvidenceCompleteness::Partial(Box::from("")),
            partial_cause: None,
            provenance,
        },
        model: boundary_call_to_return_model(invocation_mode, false),
    });
    partial_boundary_indices.push(boundary_index);
    Ok(provenance_work.conservative_add(SemanticWork {
        owned_text_bytes: proof_reason_bytes,
        ..SemanticWork::default()
    }))
}

fn materialization_conflict_boundary_provenance(
    origin: &CallSiteHandle,
    candidate_provenance: &[crate::analyzer::semantic::OracleRelationHandle],
    limits: OracleLimits,
) -> Result<
    (
        Box<[crate::analyzer::semantic::OracleRelationHandle]>,
        SemanticWork,
    ),
    SemanticProviderError,
> {
    let expected_owner = OracleRelationOwner::Dispatch(origin.clone());
    let mut evidence = Vec::<EvidenceHandle>::new();
    for relation in candidate_provenance {
        if relation.owner() != &expected_owner {
            return Err(SemanticProviderError::internal(
                "materialization-conflict candidate has mismatched dispatch provenance owner",
            ));
        }
        for retained in relation.record().evidence() {
            if !evidence.contains(retained) {
                evidence.push(retained.clone());
            }
        }
    }
    if evidence.is_empty() {
        return Err(SemanticProviderError::internal(
            "materialization-conflict candidate has no semantic evidence",
        ));
    }
    let evidence_entries = evidence.len();
    let record = OracleRelationRecord::dispatch_boundary(
        DispatchBoundaryKind::Unresolved,
        evidence,
        limits,
    )
    .map_err(|error| {
        SemanticProviderError::internal(format!(
            "could not project materialization-conflict dispatch-boundary provenance: {error}"
        ))
    })?;
    let arena =
        OracleRelationArena::new(expected_owner, vec![record], limits).map_err(|error| {
            SemanticProviderError::internal(format!(
                "could not project materialization-conflict dispatch-boundary provenance: {error}"
            ))
        })?;
    let relation = arena
        .handle(OracleRelationId::new(0))
        .expect("materialization-conflict dispatch-boundary relation was inserted");
    Ok((
        vec![relation].into_boxed_slice(),
        SemanticWork {
            nested_entries: 2usize.saturating_add(evidence_entries),
            ..SemanticWork::default()
        },
    ))
}

impl DispatchOracle for FrozenOwnershipIcfgProvider<'_> {
    fn resolve_call(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        self.replay_discovery_dependency();
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let outcome = self
            .with_collector_request(request, |request| self.oracle.resolve_call(call, request))?;
        record_artifact_read_for_workspace(self.workspace(), call.procedure());
        record_dispatch_read(self.workspace(), call, &outcome);
        Ok(outcome)
    }

    fn resolve_call_in_context(
        &self,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        self.replay_discovery_dependency();
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let outcome = self.with_collector_request(request, |request| {
            self.oracle.resolve_call_in_context(call, context, request)
        })?;
        record_artifact_read_for_workspace(self.workspace(), call.procedure());
        let dispatch_read = if context.calls().is_empty()
            && !crate::analyzer::semantic::workspace_oracle::call_context_truncated(
                self.workspace().analyzer(),
                context,
            ) {
            dispatch_read_attribution(call, &outcome)
        } else {
            DispatchReadAttribution::Unattributed(
                DispatchReadUnattributedReason::CallContextUnavailable,
            )
        };
        record_dispatch_read_attribution(self.workspace(), &dispatch_read);
        Ok(outcome)
    }
}

impl IcfgProvider for FrozenOwnershipIcfgProvider<'_> {
    fn memo_dependency_reacquirer(
        &self,
    ) -> Option<&dyn crate::analyzer::semantic::MemoDependencyReacquirer> {
        Some(&self.oracle)
    }

    fn memo_attribution(&self) -> crate::analyzer::workspace_authority::OwnedMemoCapability {
        crate::analyzer::workspace_authority::workspace_memo_attribution(self.oracle.workspace())
    }

    fn behavior_identity(&self) -> IcfgProviderBehaviorIdentity {
        self.replay_discovery_dependency();
        self.behavior_identity
    }

    fn infeasible_control_edges(
        &self,
        procedure: &ProcedureHandle,
        cancellation: &crate::cancellation::CancellationToken,
    ) -> Vec<crate::analyzer::semantic::ControlEdgeId> {
        self.replay_discovery_dependency();
        crate::analyzer::semantic::statement_entries::language_infeasible_control_edges(
            self.workspace(),
            procedure,
            cancellation,
        )
    }

    fn exit_profile(
        &self,
        callee_entry: &ProgramPointHandle,
        callee_exit: &ProgramPointHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<IcfgExitProfile>, SemanticProviderError> {
        self.replay_discovery_dependency();
        self.with_collector_request(request, |request| {
            compute_exit_profile_read_only(&self.oracle, callee_entry, callee_exit, request)
        })
    }

    fn call_transfers(
        &self,
        caller: &ProcedureHandle,
        call: CallSiteId,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<CallTransferSet>, SemanticProviderError> {
        self.call_transfers_in_context(caller, call, &OracleCallContext::empty(), request)
    }

    fn call_transfers_in_context(
        &self,
        caller: &ProcedureHandle,
        call: CallSiteId,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<CallTransferSet>, SemanticProviderError> {
        self.replay_discovery_dependency();
        self.with_collector_request(request, |request| {
            self.call_transfers_frozen(caller, call, context, request)
        })
    }

    fn receiver_passing(
        &self,
        _call: &CallSiteHandle,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ReceiverPassing>, SemanticProviderError> {
        self.replay_discovery_dependency();
        Ok(SemanticOutcome::Complete {
            value: ReceiverPassing::Unknown(UnknownReceiverPassing::UnsupportedProvider),
            work: SemanticWork::default(),
        })
    }

    fn snapshot(
        &self,
        root: &ProcedureHandle,
        limits: IcfgSnapshotLimits,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<IcfgSnapshot>, SemanticProviderError> {
        self.replay_discovery_dependency();
        self.with_collector_request(request, |request| {
            if let Some(outcome) = observed_icfg_stop(request, SemanticWork::default()) {
                return Ok(outcome);
            }
            let (canonical_root, root_incomplete) = match self.lookup_frozen(root) {
                FrozenTableLookup::Hit(entry) => {
                    entry.receipt.replay(self.workspace().analyzer());
                    if request.cancellation.is_cancelled() {
                        return Ok(SemanticOutcome::Cancelled {
                            partial: None,
                            work: SemanticWork::default(),
                        });
                    }
                    // Admit ONLY the canonical stored handles (never an incoming
                    // alias root), and ALWAYS seed snapshot traversal from the
                    // canonical stored `entry.selected` handle.
                    if let Err(exceeded) = self.admit_canonical_entry(entry, request) {
                        return Ok(SemanticOutcome::ExceededBudget {
                            partial: None,
                            exceeded,
                            work: SemanticWork::default(),
                        });
                    }
                    (
                        entry.selected.clone(),
                        entry.status == FrozenSelectionStatus::Unknown,
                    )
                }
                FrozenTableLookup::MaterializationConflict => {
                    return Ok(SemanticOutcome::Unknown {
                        partial: None,
                        work: SemanticWork::default(),
                    });
                }
                FrozenTableLookup::Miss => {
                    let native_root = unwrap_native_procedure_base(root);
                    if let Err(exceeded) =
                        request.budget.admit_held_artifact(native_root.artifact())
                    {
                        return Ok(SemanticOutcome::ExceededBudget {
                            partial: None,
                            exceeded,
                            work: SemanticWork::default(),
                        });
                    }
                    self.observe_artifact(&native_root, request);
                    (native_root, true)
                }
            };
            let outcome = materialize_icfg_snapshot(
                self,
                self.workspace(),
                *self.oracle.limits(),
                &canonical_root,
                limits,
                request,
            )?;
            Ok(if root_incomplete {
                match outcome {
                    SemanticOutcome::Complete { value, work } => SemanticOutcome::Unknown {
                        partial: Some(value),
                        work,
                    },
                    other => other,
                }
            } else {
                outcome
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::ReadKey;
    use crate::analyzer::i_analyzer::{QueryReadIncomplete, capture_query_reads};
    use crate::analyzer::semantic::ir::go_extraction_support_26::{
        capabilities, key, minimal_procedure,
    };
    use crate::cancellation::CancellationToken;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15452: Phase1ClosureOwnershipBuilder::select_in_cell replays deferred reads before unwrapping Err and normalizes cancelled Err to typed Cancelled"
    )]
    fn select_in_cell_replays_deferred_reads_on_err_and_normalizes_cancelled_err() {
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let artifact_key = key();
        let artifact = Arc::new(
            crate::analyzer::semantic::SemanticArtifact::try_new(
                artifact_key.clone(),
                capabilities(&[]),
                vec![minimal_procedure(
                    &artifact_key,
                    crate::analyzer::semantic::ProcedureId::new(0),
                    "subject",
                    1,
                )],
            )
            .expect("minimal artifact"),
        );
        let procedure = artifact
            .procedure_handle(crate::analyzer::semantic::ProcedureId::new(0))
            .expect("procedure handle");
        let (durable_key, _) = native_procedure_lookup_key(&procedure);
        let expected_read = ReadKey::semantic_artifact(&artifact_key);

        let builder = RefCell::new(Phase1ClosureOwnershipBuilder::new(
            &workspace,
            SemanticModelInput::ModelFree,
        ));
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());

        // 1. Uncancelled Err carrying a deferred observable read preserves the
        //    original Err, replays the read into the enclosing ledger, and
        //    does not insert into the builder.
        let uncancelled = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let (uncancelled_result, uncancelled_reads) =
            capture_query_reads(workspace.analyzer(), || {
                Phase1ClosureOwnershipBuilder::select_in_cell_with(
                    &builder,
                    &procedure,
                    &mut SemanticRequest::new(&mut budget, &uncancelled),
                    |ws, proc_handle, _| {
                        record_artifact_read_for_workspace(ws, proc_handle);
                        Err(SemanticProviderError::internal(
                            "injected uncancelled failure",
                        ))
                    },
                )
            });
        let err = uncancelled_result.expect_err("uncancelled Err must be preserved");
        assert!(err.to_string().contains("injected uncancelled failure"));
        assert!(
            uncancelled_reads.keys().contains(&expected_read),
            "deferred read captured before Err must replay into the enclosing ledger"
        );
        assert!(
            !builder.borrow().contains_key_for_test(&durable_key),
            "failed selection must not populate the Phase-1 builder"
        );

        // 2. Cancelled Err (token cancelled during selection before returning
        //    Err) replays the deferred read, omits the entry from the builder,
        //    and normalizes to Ok(SemanticOutcome::Cancelled { partial: None, work: 0 }).
        let late_cancel = CancellationToken::default();
        let (cancelled_result, cancelled_reads) = capture_query_reads(workspace.analyzer(), || {
            Phase1ClosureOwnershipBuilder::select_in_cell_with(
                &builder,
                &procedure,
                &mut SemanticRequest::new(&mut budget, &late_cancel),
                |ws, proc_handle, request| {
                    record_artifact_read_for_workspace(ws, proc_handle);
                    request.cancellation.cancel();
                    Err(SemanticProviderError::internal(
                        "injected late-cancelled failure",
                    ))
                },
            )
        });
        assert!(
            matches!(
                cancelled_result,
                Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                }) if work == SemanticWork::default()
            ),
            "cancelled Err must normalize to typed Cancelled with zero work: {cancelled_result:#?}"
        );
        assert!(
            cancelled_reads.keys().contains(&expected_read),
            "deferred read captured before cancelled Err must replay into the enclosing ledger"
        );
        assert!(
            !builder.borrow().contains_key_for_test(&durable_key),
            "cancelled Err must not populate the Phase-1 builder"
        );

        // 3. Receipt-only Cancelled cause recorded before returning Err (even
        //    when token was not directly cancelled) also replays reads and
        //    normalizes to Ok(SemanticOutcome::Cancelled { partial: None, work: 0 }).
        let (receipt_cancelled_result, receipt_cancelled_reads) = capture_query_reads(
            workspace.analyzer(),
            || {
                Phase1ClosureOwnershipBuilder::select_in_cell_with(
                    &builder,
                    &procedure,
                    &mut SemanticRequest::new(&mut budget, &uncancelled),
                    |ws, proc_handle, _| {
                        record_artifact_read_for_workspace(ws, proc_handle);
                        ws.analyzer()
                            .record_query_incomplete(QueryReadIncomplete::ProofStopped {
                                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled("injected cancelled receipt on Err"),
                                scope: QueryReadIncomplete::GLOBAL_STOP,
                            });
                        Err(SemanticProviderError::internal(
                            "injected receipt-cancelled failure",
                        ))
                    },
                )
            },
        );
        assert!(
            matches!(
                receipt_cancelled_result,
                Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                }) if work == SemanticWork::default()
            ),
            "receipt-cancelled Err must normalize to typed Cancelled with zero work: {receipt_cancelled_result:#?}"
        );
        assert!(
            receipt_cancelled_reads.keys().contains(&expected_read),
            "deferred read captured before receipt-cancelled Err must replay into the enclosing ledger"
        );
        assert!(
            !builder.borrow().contains_key_for_test(&durable_key),
            "receipt-cancelled Err must not populate the Phase-1 builder"
        );
    }
}
