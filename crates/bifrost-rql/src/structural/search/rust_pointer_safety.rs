//! Query-local Rust pointer findings projected from the shared provenance solver.

use super::{DerivationExecutionCause, Incompleteness};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::{CodeQueryRustPointerFinding, CodeQuerySourceSpan};
use crate::analyzer::semantic::{
    AllocationId, CallBindings, CallSiteHandle, CandidateCoverage, DispatchCandidate,
    DispatchResult, FrozenClosureOwnershipTable, FrozenSelectionStatus, IcfgProvider, IcfgSnapshot,
    IcfgSnapshotLimits, OracleCallContext, OracleLimits, Phase1ClosureOwnershipBuilder,
    PointerAccessKind, PointerAccessWidth, PointerAlias, PointerByteOffset, PointerInvalidation,
    PointerInvalidationCause, PointerInvalidationTarget, PointerOrigin, PointerOriginId,
    PointerOriginKind, PointerRelationStrength, ProcedureHandle, SemanticArtifactCollector,
    SemanticBudget, SemanticOutcome, SemanticProviderError, SemanticRequest, SemanticWork,
    SourceMappingId, ValueFlowEndpoint, ValueFlowRelationKind, ValueFlowSnapshot, ValueId,
    WorkspaceIcfgProvider,
};
use crate::analyzer::semantic_model::{
    ActiveSemanticModelSnapshot, SemanticModelCallApplication, SemanticModelCallableDisposition,
    SemanticModelCallableKey, SemanticModelCompleteness, SemanticModelOverlay,
    SemanticModelOverlayDisposition, SemanticModelSymbol, SemanticModelSymbolKind, TypeRef,
};
use crate::analyzer::{Language, ProjectFile, WorkspaceAnalyzer};
use crate::cancellation::CancellationToken;
use crate::text_utils::compute_line_starts;
use brokk_bifrost_flow_api::dataflow::budget::{DataflowRequest, SolverBudget};
use brokk_bifrost_flow_api::dataflow::input::{DataflowError, IcfgSolveInput, SemanticInputStatus};
use brokk_bifrost_flow_api::value_flow::discovery::{
    BindingCoverage, ClosureLimits, DispatchStatus,
};
use brokk_bifrost_flow_api::value_flow::plan::ValueFlowInput;
use brokk_bifrost_flow_api::value_flow::pointer::{
    PointerBounds, PointerProvenanceAccess, PointerProvenanceAdditionalFacts,
    PointerProvenanceOrigin,
};
use brokk_bifrost_flow_api::value_flow::result::ValueFlowMayStatus;
use brokk_bifrost_flow_api::value_flow::solve_error::ValueFlowSolveError;
use brokk_bifrost_flow_lib::engine::PointerProvenancePlan;
use brokk_bifrost_flow_lib::value_flow::discovery::{DiscoveredClosure, discover_closure_with};
use brokk_bifrost_flow_lib::value_flow::provider::{
    ValueFlowCache, ValueFlowProvider, WorkspaceValueFlowProvider,
};

fn from_status(
    status: brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus,
) -> Incompleteness {
    use brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus;
    match status {
        SemanticInputStatus::Cancelled => {
            Incompleteness::Operational(DerivationExecutionCause::Cancelled)
        }
        SemanticInputStatus::ExceededBudget { .. } => {
            Incompleteness::Operational(DerivationExecutionCause::Budget)
        }
        SemanticInputStatus::Complete
        | SemanticInputStatus::Ambiguous
        | SemanticInputStatus::Unknown
        | SemanticInputStatus::Unsupported { .. }
        | SemanticInputStatus::Unproven => Incompleteness::Content,
    }
}

fn skip_incompleteness(
    reason: &brokk_bifrost_flow_api::value_flow::discovery::SkipReason,
) -> Incompleteness {
    use brokk_bifrost_flow_api::value_flow::discovery::SkipReason;
    match reason {
        SkipReason::ProviderError { .. } => {
            Incompleteness::Operational(DerivationExecutionCause::Provider)
        }
        SkipReason::RelationsUnavailable { status } => from_status(*status),
    }
}

fn fold_closure_incompleteness(closure: &DiscoveredClosure) -> (Incompleteness, Vec<String>, bool) {
    let mut incompleteness = Incompleteness::Content;
    let mut reasons = Vec::new();
    let mut has_incomplete_status = false;
    if closure.truncated {
        incompleteness = incompleteness.combine(Incompleteness::Operational(
            DerivationExecutionCause::Budget,
        ));
        reasons.push("pointer procedure closure reached procedure limit".to_owned());
    }
    for snapshot in &closure.snapshots {
        let status = snapshot.status();
        incompleteness = incompleteness.combine(from_status(status));
        if status != SemanticInputStatus::Complete {
            has_incomplete_status = true;
        }
    }
    for binding in &closure.bindings {
        let status = binding.status();
        incompleteness = incompleteness.combine(from_status(status));
        if status != SemanticInputStatus::Complete {
            has_incomplete_status = true;
        }
        if binding.value().coverage() != CandidateCoverage::Exhaustive
            || binding.value().context().was_truncated()
        {
            incompleteness = incompleteness.combine(Incompleteness::Content);
            has_incomplete_status = true;
        }
    }
    for skipped in &closure.skipped {
        incompleteness = incompleteness.combine(skip_incompleteness(&skipped.1));
        reasons.push(format!("skipped procedure: {skipped:#?}"));
    }
    let mut coverage_entries: Vec<_> = closure.coverage.iter().collect();
    coverage_entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
    for ((_, call_id), coverage) in coverage_entries {
        // Call-site truncation (bare Truncated / HierarchyUnenumerated / cap
        // marker) and uncovered boundaries are content coverage gaps unless an
        // explicit ExceededBudget status, closure procedure cap, or operational
        // read omission is also present. Always accumulate via `combine` so an
        // already-recorded operational cause is never overwritten.
        if coverage.truncated {
            incompleteness = incompleteness.combine(Incompleteness::Content);
            has_incomplete_status = true;
        }
        if coverage.has_uncovered_boundary {
            incompleteness = incompleteness.combine(Incompleteness::Content);
            has_incomplete_status = true;
        }
        match &coverage.dispatch {
            DispatchStatus::Resolved {
                status,
                coverage: candidate_coverage,
            } => {
                incompleteness = incompleteness.combine(from_status(*status));
                if *status != SemanticInputStatus::Complete {
                    has_incomplete_status = true;
                }
                if *candidate_coverage != CandidateCoverage::Exhaustive {
                    incompleteness = incompleteness.combine(Incompleteness::Content);
                    has_incomplete_status = true;
                }
            }
            DispatchStatus::Unavailable { status } => {
                incompleteness = incompleteness.combine(from_status(*status));
                has_incomplete_status = true;
                reasons.push(format!(
                    "call site {call_id:?} dispatch is unavailable: {status:?}"
                ));
            }
            DispatchStatus::ProviderError { detail } => {
                incompleteness = incompleteness.combine(Incompleteness::Operational(
                    DerivationExecutionCause::Provider,
                ));
                reasons.push(format!(
                    "call site {call_id:?} dispatch provider error: {detail}"
                ));
            }
        }
        for binding in &coverage.bindings {
            match binding {
                BindingCoverage::Answered { status } => {
                    incompleteness = incompleteness.combine(from_status(*status));
                    if *status != SemanticInputStatus::Complete {
                        has_incomplete_status = true;
                    }
                }
                BindingCoverage::ProviderError { detail } => {
                    incompleteness = incompleteness.combine(Incompleteness::Operational(
                        DerivationExecutionCause::Provider,
                    ));
                    reasons.push(format!(
                        "call site {call_id:?} binding provider error: {detail}"
                    ));
                }
            }
        }
    }
    (incompleteness, reasons, has_incomplete_status)
}

fn fold_read_incompleteness(
    mut incompleteness: Incompleteness,
    reasons: &mut Vec<String>,
    omissions: &[crate::analyzer::i_analyzer::QueryReadIncomplete],
) -> Incompleteness {
    for reason in omissions {
        if let Some(cause) = reason.execution_cause() {
            incompleteness = incompleteness.combine(Incompleteness::Operational(cause));
            reasons.push(format!(
                "pointer analysis read was incomplete ({cause:?}): {reason:?}"
            ));
        }
    }
    incompleteness
}

fn combine_discovery_incompleteness(
    prior: Incompleteness,
    status: brokk_bifrost_flow_api::value_flow::result::ValueFlowDiscoveryStatus,
) -> Incompleteness {
    match status.execution_cause() {
        Some(cause) => prior.combine(Incompleteness::Operational(cause)),
        None => prior,
    }
}

const MAX_CLOSURE_PROCEDURES: usize = 512;

#[derive(Debug, Clone)]
pub(super) struct RustPointerFindingValue {
    pub(super) file: ProjectFile,
    pub(super) byte_span: std::ops::Range<usize>,
    pub(super) row: CodeQueryRustPointerFinding,
    incomplete_reasons: Vec<String>,
    source_ranges_omitted: usize,
    alternative_states_omitted: usize,
    offset: PointerByteOffset,
    bounds: PointerBounds,
}

pub(super) struct RustPointerFindings {
    pub(super) incompleteness: Incompleteness,
    pub(super) rows: Vec<RustPointerFindingValue>,
    pub(super) complete: bool,
    pub(super) reasons: Vec<String>,
    pub(super) retained_source_bytes: usize,
}

pub(super) fn incomplete_diagnostic_message(
    reasons: &[String],
) -> brokk_bifrost_core::bounded_output::BoundedProse {
    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
        format_args!("Rust pointer provenance is incomplete: {reasons:#?}"),
        format_args!("Rust pointer provenance is incomplete"),
        reasons,
    )
}

#[derive(Clone, Copy)]
struct PointerSourceLimits {
    max_ranges: usize,
    max_bytes: usize,
}

fn modeled_call_return_owner(
    overlay: &SemanticModelOverlay,
    owner: &str,
    member: &str,
    has_receiver: bool,
    parameter_count: usize,
) -> Option<String> {
    let callable = unique_modeled_callable(overlay, owner, member, has_receiver, parameter_count)?;
    model_type_ref_owner(overlay, callable.structured_signature()?.returns.as_ref()?)
}

fn unique_modeled_callable(
    overlay: &SemanticModelOverlay,
    owner: &str,
    member: &str,
    has_receiver: bool,
    parameter_count: usize,
) -> Option<Arc<SemanticModelSymbol>> {
    let parameter_count = u32::try_from(parameter_count).ok()?;
    let application = SemanticModelCallApplication::positional(parameter_count);
    let matched = overlay.callable_for_application(
        SemanticModelCallableKey::new(
            Language::Rust.config_label(),
            owner,
            member,
            has_receiver,
            parameter_count,
        ),
        &application,
    );
    if matched.disposition != SemanticModelCallableDisposition::Unique {
        return None;
    }
    let [callable] = matched.records.as_slice() else {
        return None;
    };
    if !callable.externally_visible()
        || callable.provenance.ambiguous
        || callable.provenance.completeness != SemanticModelCompleteness::Complete
    {
        return None;
    }
    Some(callable.clone())
}

fn model_type_ref_owner(overlay: &SemanticModelOverlay, mut reference: &TypeRef) -> Option<String> {
    loop {
        match reference {
            TypeRef::ByRef { element, .. } | TypeRef::Pointer { element } => {
                reference = element;
            }
            TypeRef::Declared { id, .. } => {
                let matched = overlay.symbols_with_id_for(id, "rust");
                if matched.disposition != SemanticModelOverlayDisposition::Unique {
                    return None;
                }
                let [symbol] = matched.records.as_slice() else {
                    return None;
                };
                return is_complete_rust_nominal_type(symbol)
                    .then(|| symbol.qualified_name.clone());
            }
            TypeRef::Named { name, .. } => {
                let symbol = unique_rust_nominal_type(overlay, name)?;
                return Some(symbol.qualified_name.clone());
            }
            _ => return None,
        }
    }
}

fn unique_rust_nominal_type(
    overlay: &SemanticModelOverlay,
    identity: &str,
) -> Option<Arc<SemanticModelSymbol>> {
    let mut matches = overlay
        .symbols_named_for(identity, "rust")
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.qualified_name == identity && is_complete_rust_nominal_type(symbol)
        });
    let symbol = matches.next()?;
    matches.next().is_none().then_some(symbol.clone())
}

fn is_complete_rust_nominal_type(symbol: &SemanticModelSymbol) -> bool {
    symbol.owner_id.is_none()
        && symbol.language == Language::Rust.config_label()
        && symbol.externally_visible()
        && !symbol.provenance.ambiguous
        && symbol.provenance.completeness == SemanticModelCompleteness::Complete
        && matches!(
            symbol.kind,
            SemanticModelSymbolKind::Struct
                | SemanticModelSymbolKind::Enum
                | SemanticModelSymbolKind::Union
        )
}

fn merge_modeled_owner(
    owners: &mut std::collections::HashMap<crate::analyzer::semantic::ValueId, Box<str>>,
    ambiguous: &mut std::collections::HashSet<crate::analyzer::semantic::ValueId>,
    value: crate::analyzer::semantic::ValueId,
    owner: &str,
) -> bool {
    if ambiguous.contains(&value) {
        return false;
    }
    match owners.get(&value) {
        Some(existing) if existing.as_ref() == owner => false,
        Some(_) => {
            owners.remove(&value);
            ambiguous.insert(value);
            true
        }
        None => {
            owners.insert(value, owner.into());
            true
        }
    }
}

fn runtime_identity_sources(
    snapshot: &ValueFlowSnapshot,
) -> std::collections::HashMap<ValueId, Vec<ValueId>> {
    let mut sources_by_target = std::collections::HashMap::<ValueId, Vec<ValueId>>::new();
    for relation in snapshot.relations() {
        if relation.kind != ValueFlowRelationKind::Assignment
            || !relation.is_proven_complete()
            || relation
                .transfer
                .is_some_and(|transfer| !transfer.preserves_runtime_class())
        {
            continue;
        }
        let (ValueFlowEndpoint::Value(source), ValueFlowEndpoint::Value(target)) =
            (&relation.source, &relation.target)
        else {
            continue;
        };
        sources_by_target
            .entry(target.id())
            .or_default()
            .push(source.id());
    }
    for sources in sources_by_target.values_mut() {
        sources.sort_unstable_by_key(|value| value.index());
        sources.dedup();
    }
    sources_by_target
}

fn runtime_identity_roots(
    value: ValueId,
    sources_by_target: &std::collections::HashMap<ValueId, Vec<ValueId>>,
) -> Vec<ValueId> {
    let mut pending = vec![value];
    let mut visited = std::collections::HashSet::new();
    let mut roots = Vec::new();
    while let Some(target) = pending.pop() {
        if !visited.insert(target) {
            continue;
        }
        if let Some(sources) = sources_by_target.get(&target) {
            pending.extend(sources.iter().copied());
        } else {
            roots.push(target);
        }
    }
    if roots.is_empty() {
        roots.extend(visited);
    }
    roots.sort_unstable_by_key(|value| value.index());
    roots.dedup();
    roots
}

fn modeled_value_owners(
    snapshot: &ValueFlowSnapshot,
    overlay: &SemanticModelOverlay,
) -> (
    std::collections::HashMap<crate::analyzer::semantic::ValueId, Box<str>>,
    std::collections::HashSet<crate::analyzer::semantic::ValueId>,
) {
    let procedure = snapshot.procedure();
    let semantics = procedure.semantics();
    let mut owners = std::collections::HashMap::new();
    let mut ambiguous = std::collections::HashSet::new();
    for fact in semantics.receiver_type_facts() {
        let Some(call) = semantics.call_site(fact.call_site) else {
            unreachable!("validated receiver type fact names a live call site");
        };
        let Some(result) = call.result else {
            continue;
        };
        let owner = fact
            .receiver_type
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<&str>>()
            .join(".");
        if let Some(return_owner) = modeled_call_return_owner(
            overlay,
            &owner,
            &fact.member,
            call.receiver.is_some(),
            call.arguments.len(),
        ) {
            merge_modeled_owner(&mut owners, &mut ambiguous, result, &return_owner);
        }
    }
    loop {
        let mut changed = false;
        for relation in snapshot.relations() {
            if relation.kind != ValueFlowRelationKind::Assignment
                || relation
                    .transfer
                    .is_some_and(|transfer| !transfer.preserves_runtime_class())
            {
                continue;
            }
            let (ValueFlowEndpoint::Value(source), ValueFlowEndpoint::Value(target)) =
                (&relation.source, &relation.target)
            else {
                continue;
            };
            let source = source.id();
            let target = target.id();
            if ambiguous.contains(&source) {
                changed |= ambiguous.insert(target);
                owners.remove(&target);
                continue;
            }
            let Some(owner) = owners.get(&source).cloned() else {
                continue;
            };
            changed |= merge_modeled_owner(&mut owners, &mut ambiguous, target, &owner);
        }
        if !changed {
            break;
        }
    }
    (owners, ambiguous)
}

fn modeled_vec_pointer_facts(
    snapshots: &[ValueFlowInput<ValueFlowSnapshot>],
    overlay: &SemanticModelOverlay,
) -> PointerProvenanceAdditionalFacts {
    let mut facts = PointerProvenanceAdditionalFacts::default();
    for input in snapshots {
        let snapshot = input.value();
        let procedure = snapshot.procedure();
        let semantics = procedure.semantics();
        let (owners, ambiguous_owners) = modeled_value_owners(snapshot, overlay);
        let identity_sources = runtime_identity_sources(snapshot);
        let mut origins_by_owner = std::collections::HashMap::<ValueId, PointerOriginId>::new();
        let mut next_origin = semantics.pointer_origins().len();
        let mut next_allocation = semantics.allocations().len();

        for fact in semantics.receiver_type_facts() {
            let Some(call) = semantics.call_site(fact.call_site) else {
                unreachable!("validated receiver type fact names a live call site");
            };
            let Some(receiver) = call.receiver else {
                continue;
            };
            let owner = fact
                .receiver_type
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<&str>>()
                .join(".");
            if !matches!(owner.as_str(), "std.vec.Vec" | "alloc.vec.Vec")
                || unique_rust_nominal_type(overlay, &owner).is_none()
                || ambiguous_owners.contains(&receiver)
                || owners
                    .get(&receiver)
                    .is_some_and(|inferred| inferred.as_ref() != owner)
            {
                continue;
            }
            if unique_modeled_callable(overlay, &owner, &fact.member, true, call.arguments.len())
                .is_none()
            {
                continue;
            };

            match fact.member.as_ref() {
                "as_ptr" | "as_mut_ptr" => {
                    let Some(pointer) = call.result else {
                        continue;
                    };
                    if semantics
                        .pointer_aliases()
                        .iter()
                        .any(|alias| alias.point == call.point && alias.pointer == pointer)
                    {
                        continue;
                    }
                    for owner_identity in runtime_identity_roots(receiver, &identity_sources) {
                        let origin = if let Some(origin) =
                            origins_by_owner.get(&owner_identity).copied()
                        {
                            origin
                        } else {
                            let origin = PointerOriginId::try_from_index(next_origin).expect(
                                "query-local Rust pointer origin IDs fit the dense ID domain",
                            );
                            next_origin += 1;
                            let allocation = AllocationId::try_from_index(next_allocation)
                                .expect("query-local Rust allocation IDs fit the dense ID domain");
                            next_allocation += 1;
                            facts.origins.push((
                                procedure.clone(),
                                PointerOrigin {
                                    id: origin,
                                    point: call.point,
                                    kind: PointerOriginKind::Allocation { allocation },
                                    byte_extent: None,
                                    source: call.source,
                                    evidence: call.evidence,
                                },
                            ));
                            origins_by_owner.insert(owner_identity, origin);
                            origin
                        };
                        facts.aliases.push((
                            procedure.clone(),
                            PointerAlias {
                                point: call.point,
                                pointer,
                                origin,
                                byte_offset: PointerByteOffset::Exact(0),
                                strength: PointerRelationStrength::Must,
                                source: call.source,
                                evidence: call.evidence,
                            },
                        ));
                    }
                }
                "push" => {
                    for origin in runtime_identity_roots(receiver, &identity_sources)
                        .iter()
                        .filter_map(|owner_identity| origins_by_owner.get(owner_identity))
                        .copied()
                    {
                        facts.invalidations.push((
                            procedure.clone(),
                            PointerInvalidation {
                                point: call.point,
                                target: PointerInvalidationTarget::Origin(origin),
                                cause: PointerInvalidationCause::PossibleReallocation,
                                strength: PointerRelationStrength::May,
                                source: call.source,
                                evidence: call.evidence,
                            },
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    facts
}

/// Single-threaded Phase-1 pointer-safety discovery provider.
///
/// Wraps the unchanged executable-mode [`WorkspaceValueFlowProvider`] for
/// snapshots, dispatch, and call bindings while selecting Rust ownership
/// procedure interpretations once per `DurableProcedureKey` through the sealed
/// [`Phase1ClosureOwnershipBuilder`] pinned to `(workspace, semantic_model_input)`.
struct PointerSafetyDiscoveryProvider<'a> {
    inner: WorkspaceValueFlowProvider<'a>,
    artifact_collector: Option<SemanticArtifactCollector>,
    builder: RefCell<Phase1ClosureOwnershipBuilder<'a>>,
}

impl<'a> PointerSafetyDiscoveryProvider<'a> {
    fn new(
        workspace: &'a WorkspaceAnalyzer,
        semantic_model_input: SemanticModelInput,
        artifact_collector: Option<SemanticArtifactCollector>,
    ) -> Self {
        let icfg = WorkspaceIcfgProvider::with_semantic_model_input(
            workspace,
            semantic_model_input.clone(),
        );
        let inner = WorkspaceValueFlowProvider::with_oracle(
            icfg.oracle().clone(),
            icfg.behavior_identity(),
            ValueFlowCache::default(),
        );
        Self {
            inner,
            artifact_collector,
            builder: RefCell::new(Phase1ClosureOwnershipBuilder::new(
                workspace,
                semantic_model_input,
            )),
        }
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

    /// Consume this mutable Phase-1 provider and freeze strictly the actually-
    /// mounted `closure.snapshots` procedures and complete empty-context
    /// `closure.bindings` edges into a transitively immutable
    /// [`FrozenClosureOwnershipTable`]. Any Phase-1 nomination not mounted in
    /// `closure.snapshots` is dropped before Phase 2 starts.
    fn into_frozen_table(
        self,
        closure: &DiscoveredClosure,
        semantic_budget: &mut SemanticBudget,
    ) -> Arc<FrozenClosureOwnershipTable<'a>> {
        let mounted_procedures = closure
            .snapshots
            .iter()
            .map(|snapshot_input| snapshot_input.value().procedure());
        let complete_candidate_bindings = closure.bindings.iter().filter_map(|binding_input| {
            if !binding_input.status().is_complete() {
                return None;
            }
            let binding = binding_input.value();
            if binding.coverage() != CandidateCoverage::Exhaustive
                || !binding.context().calls().is_empty()
                || binding.context().was_truncated()
            {
                return None;
            }
            Some((
                binding.call().procedure(),
                binding.call().id(),
                binding.callee(),
            ))
        });
        self.builder.into_inner().freeze(
            mounted_procedures,
            complete_candidate_bindings,
            semantic_budget,
        )
    }
}

impl ValueFlowProvider for PointerSafetyDiscoveryProvider<'_> {
    type Error = SemanticProviderError;

    fn procedure_snapshot(
        &self,
        procedure: &ProcedureHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ValueFlowSnapshot>, Self::Error> {
        self.with_collector_request(request, |request| {
            self.inner.procedure_snapshot(procedure, context, request)
        })
    }

    fn resolve_call(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, Self::Error> {
        self.with_collector_request(request, |request| self.inner.resolve_call(call, request))
    }

    fn call_bindings(
        &self,
        call: &CallSiteHandle,
        candidate: &DispatchCandidate,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<CallBindings>, Self::Error> {
        self.with_collector_request(request, |request| {
            self.inner.call_bindings(call, candidate, context, request)
        })
    }

    fn canonical_procedure(&self, procedure: &ProcedureHandle) -> ProcedureHandle {
        self.inner.canonical_procedure(procedure)
    }

    fn selected_executable_procedure(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ProcedureHandle>, Self::Error> {
        self.with_collector_request(request, |request| {
            Phase1ClosureOwnershipBuilder::select_in_cell(&self.builder, procedure, request)
        })
    }
}

fn snapshot_has_canonical_root_entry(snapshot: &IcfgSnapshot, root: &ProcedureHandle) -> bool {
    snapshot.node_ids().any(|id| {
        snapshot.node(id).is_some_and(|node| {
            node.point().procedure() == root
                && node.point().id() == root.semantics().entry_point()
                && node.call_context().is_empty()
        })
    })
}

fn prepare_icfg_solve_input<'a>(
    root: &ProcedureHandle,
    icfg: &'a SemanticOutcome<IcfgSnapshot>,
) -> Result<Option<IcfgSolveInput<'a>>, String> {
    let has_valid_root = icfg
        .available_value()
        .is_some_and(|snapshot| snapshot_has_canonical_root_entry(snapshot, root));
    if !has_valid_root {
        if matches!(icfg, SemanticOutcome::Complete { .. }) {
            return Err(
                "pointer ICFG snapshot completed without the canonical root entry node".to_owned(),
            );
        }
        return Ok(None);
    }
    let input = IcfgSolveInput::from_outcome(icfg)
        .map_err(|error| format!("pointer ICFG snapshot has no solve input: {error}"))?;
    Ok(Some(input))
}

pub(super) struct PointerClosureDiscovery<'a> {
    pub(super) workspace: &'a WorkspaceAnalyzer,
    pub(super) selected_root: ProcedureHandle,
    pub(super) semantic_model_input: SemanticModelInput,
    pub(super) artifact_collector: Option<SemanticArtifactCollector>,
    pub(super) closure: DiscoveredClosure,
    pub(super) frozen_table: Arc<FrozenClosureOwnershipTable<'a>>,
    omissions: crate::analyzer::AnalyzerQueryScope<'a>,
    _model_scope: crate::analyzer::AnalyzerQueryScope<'a>,
}

impl PointerClosureDiscovery<'_> {
    pub(super) const fn has_root_snapshot(&self) -> bool {
        self.closure.root_snapshot.is_some()
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.frozen_table.retained_bytes()
    }
}

pub(super) fn discover_pointer_closure<'a>(
    workspace: &'a WorkspaceAnalyzer,
    root: &ProcedureHandle,
    semantic_model_input: SemanticModelInput,
    artifact_collector: Option<SemanticArtifactCollector>,
    semantic_budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<PointerClosureDiscovery<'a>, String> {
    let _model_scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        semantic_model_input.clone(),
    );
    let omissions =
        crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let discovery_provider = PointerSafetyDiscoveryProvider::new(
        workspace,
        semantic_model_input.clone(),
        artifact_collector.clone(),
    );
    let closure = discover_closure_with(
        &discovery_provider,
        root,
        ClosureLimits {
            max_procedures: MAX_CLOSURE_PROCEDURES,
        },
        semantic_budget,
        cancellation,
    )
    .map_err(|error| format!("pointer procedure closure failed: {error}"))?;
    let frozen_table = discovery_provider.into_frozen_table(&closure, semantic_budget);
    let selected_root = closure
        .root_snapshot
        .map(|index| closure.snapshots[index].value().procedure().clone())
        .unwrap_or_else(|| root.clone());
    Ok(PointerClosureDiscovery {
        workspace,
        selected_root,
        semantic_model_input,
        artifact_collector,
        closure,
        frozen_table,
        omissions,
        _model_scope,
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn analyze(
    workspace: &WorkspaceAnalyzer,
    root: &crate::analyzer::semantic::ProcedureHandle,
    semantic_model_input: SemanticModelInput,
    guards: Option<&brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::CompiledGuardBindings>,
    semantic_budget: &mut SemanticBudget,
    solver_work: brokk_bifrost_flow_api::dataflow::budget::SolverWork,
    max_source_bytes: usize,
    barrier_out_at_sinks: bool,
    cancellation: &CancellationToken,
) -> Result<RustPointerFindings, String> {
    let discovery = discover_pointer_closure(
        workspace,
        root,
        semantic_model_input,
        None,
        semantic_budget,
        cancellation,
    )?;
    solve_pointer_closure(
        discovery,
        guards,
        semantic_budget,
        solver_work,
        max_source_bytes,
        barrier_out_at_sinks,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn solve_pointer_closure<'a>(
    discovery: PointerClosureDiscovery<'a>,
    guards: Option<&brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::CompiledGuardBindings>,
    semantic_budget: &mut SemanticBudget,
    solver_work: brokk_bifrost_flow_api::dataflow::budget::SolverWork,
    max_source_bytes: usize,
    barrier_out_at_sinks: bool,
    cancellation: &CancellationToken,
) -> Result<RustPointerFindings, String> {
    solve_pointer_closure_inner(
        discovery,
        guards,
        None,
        semantic_budget,
        solver_work,
        max_source_bytes,
        barrier_out_at_sinks,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
fn solve_pointer_closure_inner<'a>(
    discovery: PointerClosureDiscovery<'a>,
    _guards: Option<&brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::CompiledGuardBindings>,
    seeded_icfg_outcome: Option<SemanticOutcome<IcfgSnapshot>>,
    semantic_budget: &mut SemanticBudget,
    solver_work: brokk_bifrost_flow_api::dataflow::budget::SolverWork,
    max_source_bytes: usize,
    barrier_out_at_sinks: bool,
    cancellation: &CancellationToken,
) -> Result<RustPointerFindings, String> {
    let PointerClosureDiscovery {
        _model_scope,
        omissions,
        workspace,
        selected_root,
        semantic_model_input,
        artifact_collector,
        closure,
        frozen_table,
    } = discovery;
    let (mut incompleteness, mut reasons, mut closure_has_incomplete_status) =
        fold_closure_incompleteness(&closure);
    if frozen_table
        .entries()
        .values()
        .any(|entry| entry.status() == FrozenSelectionStatus::Unknown)
    {
        reasons.push("Rust ownership acquisition is unknown".to_owned());
    }
    if closure.root_snapshot.is_none() {
        incompleteness = fold_read_incompleteness(
            incompleteness,
            &mut reasons,
            &omissions.captured_read_incompleteness(),
        );
        reasons.push("pointer procedure closure has no root snapshot".to_owned());
        reasons.sort_unstable();
        reasons.dedup();
        return Ok(RustPointerFindings {
            incompleteness,
            rows: Vec::new(),
            complete: false,
            reasons,
            retained_source_bytes: 0,
        });
    }
    let root = &selected_root;
    let additional_pointer_facts = semantic_model_input
        .snapshot()
        .map(std::sync::Arc::as_ref)
        .and_then(ActiveSemanticModelSnapshot::semantic_model_overlay)
        .map(|overlay| modeled_vec_pointer_facts(&closure.snapshots, overlay))
        .unwrap_or_default();
    let plan = PointerProvenancePlan::try_new_with_additional_facts(
        root.clone(),
        closure.snapshots,
        closure.bindings,
        additional_pointer_facts,
    )
    .map_err(|error| format!("pointer provenance plan failed: {error}"))?
    .with_barrier_out_at_sinks(barrier_out_at_sinks);
    let icfg_provider = frozen_table
        .icfg_provider()
        .with_artifact_collector(artifact_collector.clone());
    let icfg = match seeded_icfg_outcome {
        Some(outcome) => outcome,
        None => {
            let mut snapshot_request = SemanticRequest::new(semantic_budget, cancellation);
            if let Some(collector) = &artifact_collector {
                snapshot_request = snapshot_request.with_artifact_collector(collector);
            }
            icfg_provider
                .snapshot(root, IcfgSnapshotLimits::default(), &mut snapshot_request)
                .map_err(|error| format!("pointer ICFG snapshot failed: {error}"))?
        }
    };
    let Some(input) = prepare_icfg_solve_input(root, &icfg)? else {
        let icfg_status = SemanticInputStatus::from_outcome(&icfg);
        incompleteness = incompleteness.combine(from_status(icfg_status));
        incompleteness = fold_read_incompleteness(
            incompleteness,
            &mut reasons,
            &omissions.captured_read_incompleteness(),
        );
        reasons.push(format!(
            "pointer ICFG snapshot stopped before canonical root entry: {icfg_status:?}"
        ));
        reasons.sort_unstable();
        reasons.dedup();
        return Ok(RustPointerFindings {
            incompleteness,
            rows: Vec::new(),
            complete: false,
            reasons,
            retained_source_bytes: 0,
        });
    };
    incompleteness = incompleteness.combine(from_status(input.status()));
    if input.status() != SemanticInputStatus::Complete {
        closure_has_incomplete_status = true;
    }
    let mut solver_budget = SolverBudget::new(solver_work);
    let result = match brokk_bifrost_flow_lib::engine::engine()
        .solve_pointer_provenance_on_snapshot(
            &icfg_provider,
            &plan,
            input,
            OracleLimits::default(),
            semantic_budget,
            &mut DataflowRequest::new(&mut solver_budget, cancellation),
        ) {
        Ok(result) => result,
        Err(ValueFlowSolveError::CaptureProjectionCancelled) => {
            incompleteness = incompleteness.combine(Incompleteness::Operational(
                DerivationExecutionCause::Cancelled,
            ));
            incompleteness = fold_read_incompleteness(
                incompleteness,
                &mut reasons,
                &omissions.captured_read_incompleteness(),
            );
            reasons.push("pointer provenance capture projection cancelled".to_owned());
            reasons.sort_unstable();
            reasons.dedup();
            return Ok(RustPointerFindings {
                incompleteness,
                rows: Vec::new(),
                complete: false,
                reasons,
                retained_source_bytes: 0,
            });
        }
        Err(ValueFlowSolveError::CaptureProjectionBudgetExceeded(exceeded)) => {
            incompleteness = incompleteness.combine(Incompleteness::Operational(
                DerivationExecutionCause::Budget,
            ));
            incompleteness = fold_read_incompleteness(
                incompleteness,
                &mut reasons,
                &omissions.captured_read_incompleteness(),
            );
            reasons.push(format!(
                "pointer provenance capture projection exceeded budget: {exceeded}"
            ));
            reasons.sort_unstable();
            reasons.dedup();
            return Ok(RustPointerFindings {
                incompleteness,
                rows: Vec::new(),
                complete: false,
                reasons,
                retained_source_bytes: 0,
            });
        }
        Err(ValueFlowSolveError::Snapshot(DataflowError::MissingIcfgSnapshot { status })) => {
            incompleteness = incompleteness.combine(from_status(status));
            incompleteness = fold_read_incompleteness(
                incompleteness,
                &mut reasons,
                &omissions.captured_read_incompleteness(),
            );
            reasons.push(format!(
                "pointer provenance solver lacked traversable snapshot: {status:?}"
            ));
            reasons.sort_unstable();
            reasons.dedup();
            return Ok(RustPointerFindings {
                incompleteness,
                rows: Vec::new(),
                complete: false,
                reasons,
                retained_source_bytes: 0,
            });
        }
        Err(error) => return Err(format!("pointer provenance solver failed: {error}")),
    };

    incompleteness =
        combine_discovery_incompleteness(incompleteness, result.value_flow().discovery_status());
    if let Some(termination) = result.sink_barrier_termination() {
        use brokk_bifrost_flow_api::dataflow::budget::SolverTermination;
        let cause = match termination {
            SolverTermination::FixedPoint => None,
            SolverTermination::Cancelled => Some(DerivationExecutionCause::Cancelled),
            SolverTermination::ExceededBudget(_) => Some(DerivationExecutionCause::Budget),
        };
        if let Some(cause) = cause {
            incompleteness = incompleteness.combine(Incompleteness::Operational(cause));
            reasons.push(format!(
                "outgoing sink-barrier propagation stopped: {termination:?}"
            ));
        }
    }
    incompleteness = fold_read_incompleteness(
        incompleteness,
        &mut reasons,
        &omissions.captured_read_incompleteness(),
    );
    if !result.is_complete() || closure_has_incomplete_status {
        reasons.push("value-flow discovery is incomplete".to_owned());
    }
    let global_reasons = reasons.clone();
    let available = semantic_budget.remaining();
    let source_limits = PointerSourceLimits {
        max_ranges: available.nested_entries,
        max_bytes: max_source_bytes.min(available.owned_text_bytes),
    };
    let mut collecting_sources = source_limits;
    let mut rows = Vec::new();
    for access in result.accesses() {
        if !access.is_complete() {
            reasons.push(format!(
                "access {:?} has incomplete pointer evidence: {:#?}",
                access.access, access.incomplete_reasons
            ));
        }
        for origin in &access.origins {
            let origin_id = stable_origin_id(&origin.procedure, origin.origin.id.index());
            for PointerFindingWitness {
                relation,
                invalidation_cause,
                strength,
                path_proven,
                identity: witness_identity,
                source_procedure,
                source_mapping,
            } in pointer_finding_witnesses(access, origin)
            {
                let mapping = access
                    .procedure
                    .semantics()
                    .source_mapping(access.access.source)
                    .expect("validated pointer access retains its source mapping");
                let path = mapping.locator.path().as_str();
                let file = ProjectFile::new(
                    workspace.analyzer().project().root().to_path_buf(),
                    PathBuf::from(path),
                );
                let Some(source) = workspace.analyzer().indexed_source(&file) else {
                    reasons.push(format!(
                        "source text is unavailable for pointer access at {path}"
                    ));
                    continue;
                };
                let span = mapping.locator.anchor().span();
                let start = usize::try_from(span.start_byte())
                    .expect("validated semantic source offsets fit usize");
                let end = usize::try_from(span.end_byte())
                    .expect("validated semantic source offsets fit usize");
                let line_starts = compute_line_starts(&source);
                let range = super::render::range_for_offsets(&source, &line_starts, start, end);
                let source_mapping = source_procedure
                    .semantics()
                    .source_mapping(source_mapping)
                    .expect("validated pointer provenance retains its source mapping");
                let source_path = source_mapping.locator.path().as_str();
                let collected = collect_pointer_source(
                    &mut collecting_sources,
                    source_path,
                    || {
                        let source_file = ProjectFile::new(
                            workspace.analyzer().project().root().to_path_buf(),
                            PathBuf::from(source_path),
                        );
                        let source_text = workspace.analyzer().indexed_source(&source_file).ok_or_else(|| {
                        format!("source text is unavailable for pointer provenance at {source_path}")
                    })?;
                        let source_span = source_mapping.locator.anchor().span();
                        let start_byte = usize::try_from(source_span.start_byte())
                            .expect("validated semantic source offsets fit usize");
                        let end_byte = usize::try_from(source_span.end_byte())
                            .expect("validated semantic source offsets fit usize");
                        Ok(CodeQuerySourceSpan {
                            path: source_path.to_owned(),
                            range: super::render::range_for_offsets(
                                &source_text,
                                &compute_line_starts(&source_text),
                                start_byte,
                                end_byte,
                            ),
                            start_byte,
                            end_byte,
                        })
                    },
                );
                let (source_ranges, unavailable_source, source_ranges_omitted) = match collected {
                    CollectedPointerSource::Range(source) => (vec![source], None, 0),
                    CollectedPointerSource::Unavailable(reason) => {
                        reasons.push(reason.clone());
                        (Vec::new(), Some(reason), 0)
                    }
                    CollectedPointerSource::Omitted => (Vec::new(), None, 1),
                };
                let proof = if path_proven { "proven" } else { "unproven" };
                let completeness = if access.is_complete()
                    && result.is_complete()
                    && global_reasons.is_empty()
                    && unavailable_source.is_none()
                {
                    "complete"
                } else {
                    "partial"
                };
                let incomplete_reasons = if completeness == "partial" {
                    global_reasons
                        .iter()
                        .cloned()
                        .chain(
                            access
                                .incomplete_reasons
                                .iter()
                                .map(|reason| format!("{reason:?}")),
                        )
                        .chain(unavailable_source)
                        .collect()
                } else {
                    Vec::new()
                };
                let id = stable_finding_id(
                    relation,
                    &access.procedure,
                    access.access.point.index(),
                    &origin_id,
                    witness_identity,
                    invalidation_cause,
                );
                rows.push(RustPointerFindingValue {
                    file: file.clone(),
                    byte_span: start..end,
                    incomplete_reasons,
                    source_ranges_omitted,
                    alternative_states_omitted: 0,
                    offset: origin.byte_offset,
                    bounds: origin.bounds,
                    row: CodeQueryRustPointerFinding {
                        id,
                        path: path.to_string(),
                        language: "rust",
                        range,
                        relation,
                        source_ranges,
                        source_ranges_omitted: Default::default(),
                        origin_id: origin_id.clone(),
                        origin_kind: match &origin.origin.kind {
                            PointerOriginKind::StackPlace { .. } => "stack_place",
                            PointerOriginKind::Allocation { .. } => "allocation",
                        },
                        invalidation_cause,
                        access_kind: match access.access.kind {
                            PointerAccessKind::WriteWithoutDrop => "write",
                            kind => kind.label(),
                        },
                        strength: strength.label(),
                        path_proven,
                        bounds: bounds_label(origin.bounds),
                        byte_offset: offset_label(origin.byte_offset),
                        byte_extent: origin.origin.byte_extent.map(|extent| extent.to_string()),
                        access_width: width_label(access.access.width),
                        proof,
                        completeness,
                        reason: None,
                    },
                });
            }
        }
    }
    let retained_source_bytes = consolidate_pointer_findings(&mut rows, source_limits);
    // Revisit only borrowed solver facts. A dropped witness occurrence may
    // duplicate a retained location, so it is not a distinct-location count.
    // Sorting the bounded output in place avoids an additional path/ID set.
    rows.sort_unstable_by(|left, right| left.row.id.cmp(&right.row.id));
    for access in result.accesses() {
        for origin in &access.origins {
            let origin_id = stable_origin_id(&origin.procedure, origin.origin.id.index());
            for witness in pointer_finding_witnesses(access, origin) {
                semantic_budget.record_performed_work(SemanticWork {
                    nested_entries: 1,
                    ..SemanticWork::default()
                });
                let id = stable_finding_id(
                    witness.relation,
                    &access.procedure,
                    access.access.point.index(),
                    &origin_id,
                    witness.identity,
                    witness.invalidation_cause,
                );
                let Ok(index) = rows.binary_search_by(|row| row.row.id.cmp(&id)) else {
                    // The primary access itself may have unavailable source.
                    continue;
                };
                let row = &mut rows[index].row;
                let mapping = witness
                    .source_procedure
                    .semantics()
                    .source_mapping(witness.source_mapping)
                    .expect("validated pointer provenance retains its source mapping");
                record_missing_pointer_source(
                    row,
                    mapping.locator.path().as_str(),
                    mapping.locator.anchor().span().start_byte(),
                    mapping.locator.anchor().span().end_byte(),
                );
            }
        }
    }
    sort_pointer_findings(&mut rows);
    let mut source_work = SemanticWork::default();
    let mut omitted = 0usize;
    let mut alternative_states_omitted = 0usize;
    for row in &rows {
        source_work.nested_entries += row.row.source_ranges.len();
        source_work.owned_text_bytes += row
            .row
            .source_ranges
            .iter()
            .map(|s| s.path.len())
            .sum::<usize>();
        omitted = omitted.saturating_add(row.source_ranges_omitted);
        alternative_states_omitted =
            alternative_states_omitted.saturating_add(row.alternative_states_omitted);
    }
    semantic_budget
        .admit(source_work)
        .expect("source projection fits the remaining semantic grant");
    if omitted > 0 {
        incompleteness = incompleteness.combine(Incompleteness::Operational(
            DerivationExecutionCause::Budget,
        ));
        reasons.push(format!("pointer source evidence retention limits omitted at least {omitted} witness occurrence(s)"));
    }
    if alternative_states_omitted > 0 {
        reasons.push(format!("source evidence from {alternative_states_omitted} alternative pointer state(s) omitted under unchanged finding IDs"));
    }
    reasons.sort_unstable();
    reasons.dedup();
    Ok(RustPointerFindings {
        incompleteness,
        rows,
        complete: reasons.is_empty(),
        reasons,
        retained_source_bytes,
    })
}

enum CollectedPointerSource {
    Range(CodeQuerySourceSpan),
    Unavailable(String),
    Omitted,
}

fn collect_pointer_source(
    remaining: &mut PointerSourceLimits,
    path: &str,
    project: impl FnOnce() -> Result<CodeQuerySourceSpan, String>,
) -> CollectedPointerSource {
    // Check the shared grant before materializing a source path, file or span.
    let minimum_bytes = size_of::<CodeQuerySourceSpan>()
        .saturating_mul(4)
        .saturating_add(path.len());
    if remaining.max_ranges == 0 || minimum_bytes > remaining.max_bytes {
        return CollectedPointerSource::Omitted;
    }
    let projected = project();
    let bytes = match &projected {
        Ok(source) => source_range_bytes(source),
        // Retain both the row reason and its run diagnostic within this grant.
        Err(reason) => minimum_bytes.max(
            reason
                .capacity()
                .saturating_mul(2)
                .saturating_add(size_of::<String>().saturating_mul(8)),
        ),
    };
    if bytes > remaining.max_bytes {
        return CollectedPointerSource::Omitted;
    }
    remaining.max_ranges -= 1;
    remaining.max_bytes -= bytes;
    match projected {
        Ok(source) => CollectedPointerSource::Range(source),
        Err(reason) => CollectedPointerSource::Unavailable(reason),
    }
}

fn source_range_bytes(source: &CodeQuerySourceSpan) -> usize {
    // Cover the serialized terminal and owned vector/path allocations,
    // including Vec's minimum capacity of four entries for a short prefix.
    brokk_bifrost_analysis::analyzer::common::serialized_json_len(source).max(
        size_of::<CodeQuerySourceSpan>()
            .saturating_mul(4)
            .saturating_add(source.path.capacity()),
    )
}

fn bound_source_ranges(row: &mut RustPointerFindingValue, limits: PointerSourceLimits) -> usize {
    row.row.source_ranges.sort_by(|left, right| {
        (&left.path, left.start_byte, left.end_byte, left.range).cmp(&(
            &right.path,
            right.start_byte,
            right.end_byte,
            right.range,
        ))
    });
    row.row.source_ranges.dedup();
    let (retained, bytes, omitted) = super::witness_projection::retain_prefix_by_bytes(
        std::mem::take(&mut row.row.source_ranges),
        limits.max_ranges,
        limits.max_bytes,
        source_range_bytes,
    );
    row.row.source_ranges = retained;
    row.source_ranges_omitted = row.source_ranges_omitted.saturating_add(omitted);
    bytes
}

fn consolidate_pointer_findings(
    rows: &mut Vec<RustPointerFindingValue>,
    limits: PointerSourceLimits,
) -> usize {
    // These fields describe one coherent access alternative. They are not a
    // new public identity: the existing ID still chooses one representative.
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct State<'a> {
        path: &'a str,
        range: super::CodeQueryRange,
        relation: &'a str,
        origin_id: &'a str,
        origin_kind: &'a str,
        cause: Option<&'a str>,
        access_kind: &'a str,
        offset: (u8, i128, i128),
        bounds: (u8, Option<u8>),
        byte_extent: Option<&'a str>,
        access_width: Option<&'a str>,
    }
    impl<'a> From<&'a RustPointerFindingValue> for State<'a> {
        fn from(finding: &'a RustPointerFindingValue) -> Self {
            let row = &finding.row;
            let offset = match finding.offset {
                PointerByteOffset::Exact(value) => (0, value, 0),
                PointerByteOffset::Value(value) => (
                    1,
                    i128::try_from(value.index()).expect("semantic value IDs fit i128"),
                    0,
                ),
                PointerByteOffset::Range { minimum, maximum } => (2, minimum, maximum),
                PointerByteOffset::Unknown => (3, 0, 0),
            };
            let bounds = match finding.bounds {
                PointerBounds::InBounds => (0, None),
                PointerBounds::OutOfBounds => (1, None),
                PointerBounds::MayBeOutOfBounds => (2, None),
                PointerBounds::Incomplete(reason) => (3, Some(reason as u8)),
            };
            Self {
                path: &row.path,
                range: row.range,
                relation: row.relation,
                origin_id: &row.origin_id,
                origin_kind: row.origin_kind,
                cause: row.invalidation_cause,
                access_kind: row.access_kind,
                offset,
                bounds,
                byte_extent: row.byte_extent.as_deref(),
                access_width: row.access_width.as_deref(),
            }
        }
    }
    for row in rows.iter_mut() {
        bound_source_ranges(row, limits);
        debug_assert_eq!(row.row.byte_offset, offset_label(row.offset));
        debug_assert_eq!(row.row.bounds, bounds_label(row.bounds));
        if !row.incomplete_reasons.is_empty() {
            row.row.completeness = "partial";
        }
    }
    rows.sort_unstable_by(|left, right| {
        (&left.row.id, State::from(left))
            .cmp(&(&right.row.id, State::from(right)))
            .then_with(|| {
                left.row
                    .source_ranges
                    .iter()
                    .map(|s| (&s.path, s.start_byte, s.end_byte, s.range))
                    .cmp(
                        right
                            .row
                            .source_ranges
                            .iter()
                            .map(|s| (&s.path, s.start_byte, s.end_byte, s.range)),
                    )
            })
    });
    // Source mapping IDs are procedure-local. Distinct witness procedures can
    // share an existing row ID; retain all their evidence without rekeying it.
    rows.dedup_by(|later, earlier| {
        if later.row.id != earlier.row.id || State::from(&*later) != State::from(&*earlier) {
            return false;
        }
        // The row states existence of an invalidation before this access.
        // Keep the strongest known witness; an open alternative cannot erase it.
        // A must witness is always path-proven (see effective_strength).
        debug_assert!(earlier.row.strength != "must" || earlier.row.path_proven);
        debug_assert!(later.row.strength != "must" || later.row.path_proven);
        earlier.row.path_proven |= later.row.path_proven;
        earlier.row.proof = if earlier.row.path_proven {
            "proven"
        } else {
            "unproven"
        };
        if later.row.strength == "must" {
            earlier.row.strength = "must";
        }
        if later.row.completeness == "partial" {
            earlier.row.completeness = "partial";
        }
        earlier
            .incomplete_reasons
            .append(&mut later.incomplete_reasons);
        earlier
            .row
            .source_ranges
            .append(&mut later.row.source_ranges);
        earlier.source_ranges_omitted = earlier
            .source_ranges_omitted
            .saturating_add(later.source_ranges_omitted);
        // Each input was bounded; trim every merge before the next witness.
        bound_source_ranges(earlier, limits);
        true
    });
    // The legacy ID does not distinguish offsets. Keep a complete, coherent
    // actual record rather than manufacturing fields across alternatives.
    // Quality ranks proof first; completeness breaks a quality tie. The state
    // ordering above deterministically breaks remaining ties.
    rows.dedup_by(|later, earlier| {
        if later.row.id != earlier.row.id {
            return false;
        }
        let quality = |row: &RustPointerFindingValue| {
            (
                row.row.path_proven,
                row.row.strength == "must",
                row.row.completeness == "complete",
            )
        };
        if quality(later) > quality(earlier) {
            std::mem::swap(later, earlier);
        }
        // Losing state attributes and source ranges never join the survivor,
        // but their omitted evidence and unavailable-source reasons must stay visible.
        earlier.source_ranges_omitted = earlier
            .source_ranges_omitted
            .saturating_add(later.source_ranges_omitted);
        earlier.alternative_states_omitted = earlier
            .alternative_states_omitted
            .saturating_add(later.alternative_states_omitted)
            .saturating_add(1);
        earlier
            .incomplete_reasons
            .append(&mut later.incomplete_reasons);
        true
    });
    let mut remaining = limits;
    for row in rows.iter_mut() {
        let bytes = bound_source_ranges(row, remaining);
        remaining.max_ranges -= row.row.source_ranges.len();
        remaining.max_bytes -= bytes;
        if row.source_ranges_omitted > 0 {
            row.incomplete_reasons.push(format!(
                "pointer source evidence retention limits omitted at least {} witness occurrence(s)",
                row.source_ranges_omitted,
            ));
        }
        if row.alternative_states_omitted > 0 {
            row.incomplete_reasons.push(format!(
                "source evidence from {} alternative pointer state(s) omitted",
                row.alternative_states_omitted,
            ));
        }
        row.incomplete_reasons.sort();
        row.incomplete_reasons.dedup();
        if !row.incomplete_reasons.is_empty() {
            row.row.completeness = "partial";
            row.row.reason = Some(std::mem::take(&mut row.incomplete_reasons).join(", "));
        }
    }
    sort_pointer_findings(rows);
    limits.max_bytes - remaining.max_bytes
}

fn sort_pointer_findings(rows: &mut [RustPointerFindingValue]) {
    rows.sort_unstable_by(|left, right| {
        (
            &left.row.path,
            left.row.range.start_line,
            left.row.range.start_column,
            left.row.relation,
            &left.row.id,
        )
            .cmp(&(
                &right.row.path,
                right.row.range.start_line,
                right.row.range.start_column,
                right.row.relation,
                &right.row.id,
            ))
    });
}

fn record_missing_pointer_source(
    row: &mut CodeQueryRustPointerFinding,
    path: &str,
    start: u32,
    end: u32,
) {
    if !row.source_ranges_omitted.is_empty() {
        return;
    }
    // Consolidation sorts by path, byte offsets, then display range. A source
    // locator's first three keys identify its presence without rendering it.
    let start = usize::try_from(start).expect("validated semantic source offsets fit usize");
    let end = usize::try_from(end).expect("validated semantic source offsets fit usize");
    let retained = row
        .source_ranges
        .binary_search_by(|source| {
            (source.path.as_str(), source.start_byte, source.end_byte).cmp(&(path, start, end))
        })
        .is_ok();
    if !retained {
        row.source_ranges_omitted = brokk_bifrost_core::omission::OmissionCount::lower_bound(1);
    }
}

struct PointerFindingWitness<'a> {
    relation: &'static str,
    invalidation_cause: Option<&'static str>,
    strength: PointerRelationStrength,
    path_proven: bool,
    identity: usize,
    source_procedure: &'a ProcedureHandle,
    source_mapping: SourceMappingId,
}

fn pointer_finding_witnesses<'a>(
    access: &'a PointerProvenanceAccess,
    origin: &'a PointerProvenanceOrigin,
) -> impl Iterator<Item = PointerFindingWitness<'a>> {
    let scope_ends = origin
        .scope_ends_before
        .iter()
        .filter(|_| matches!(&origin.origin.kind, PointerOriginKind::StackPlace { .. }))
        .map(|witness| {
            let path_proven = witness.path_status == ValueFlowMayStatus::Proven;
            PointerFindingWitness {
                relation: "access_after_lifetime_ended",
                invalidation_cause: None,
                strength: effective_strength(origin.strength, None, path_proven),
                path_proven,
                identity: witness.scope_end.source.index(),
                source_procedure: &origin.procedure,
                source_mapping: origin.origin.source,
            }
        });
    let invalidations = origin.invalidations_before.iter().map(|witness| {
        let path_proven = witness.path_status == ValueFlowMayStatus::Proven;
        PointerFindingWitness {
            relation: "access_invalid_pointer",
            invalidation_cause: Some(witness.invalidation.cause.label()),
            strength: effective_strength(
                origin.strength,
                Some(witness.invalidation.strength),
                path_proven,
            ),
            path_proven,
            identity: witness.invalidation.source.index(),
            source_procedure: &witness.procedure,
            source_mapping: witness.invalidation.source,
        }
    });
    let bounds = matches!(
        origin.bounds,
        PointerBounds::OutOfBounds | PointerBounds::MayBeOutOfBounds
    )
    .then_some(PointerFindingWitness {
        relation: "access_invalid_pointer",
        invalidation_cause: None,
        strength: if origin.bounds == PointerBounds::MayBeOutOfBounds {
            PointerRelationStrength::May
        } else {
            origin.strength
        },
        path_proven: true,
        identity: access.access.point.index(),
        source_procedure: &origin.procedure,
        source_mapping: origin.origin.source,
    });
    scope_ends.chain(invalidations).chain(bounds)
}

fn effective_strength(
    alias: PointerRelationStrength,
    event: Option<PointerRelationStrength>,
    path_proven: bool,
) -> PointerRelationStrength {
    if alias == PointerRelationStrength::Must
        && event.is_none_or(|strength| strength == PointerRelationStrength::Must)
        && path_proven
    {
        PointerRelationStrength::Must
    } else {
        PointerRelationStrength::May
    }
}

fn bounds_label(bounds: PointerBounds) -> &'static str {
    match bounds {
        PointerBounds::InBounds => "in_bounds",
        PointerBounds::OutOfBounds => "out_of_bounds",
        PointerBounds::MayBeOutOfBounds => "may_be_out_of_bounds",
        PointerBounds::Incomplete(_) => "incomplete",
    }
}

fn offset_label(offset: PointerByteOffset) -> Option<String> {
    match offset {
        PointerByteOffset::Exact(value) => Some(value.to_string()),
        PointerByteOffset::Range { minimum, maximum } => Some(format!("{minimum}..{maximum}")),
        PointerByteOffset::Value(_) | PointerByteOffset::Unknown => None,
    }
}

fn width_label(width: PointerAccessWidth) -> Option<String> {
    match width {
        PointerAccessWidth::Exact(value) => Some(value.to_string()),
        PointerAccessWidth::ValueTimes { value, multiplier } => {
            Some(format!("value:{}*{multiplier}", value.index()))
        }
        PointerAccessWidth::Unknown => None,
    }
}

fn stable_origin_id(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    origin_index: usize,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"bifrost.rust.pointer_origin.v1\0");
    digest.update(brokk_bifrost_flow_api::flow_state::procedure_wire_id(procedure).as_bytes());
    digest.update((origin_index as u64).to_le_bytes());
    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&digest.finalize().into())
}

fn stable_finding_id(
    relation: &str,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    point: usize,
    origin_id: &str,
    witness_identity: usize,
    cause: Option<&str>,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"bifrost.rust.pointer_finding.v1\0");
    digest.update(relation.as_bytes());
    digest.update(brokk_bifrost_flow_api::flow_state::procedure_wire_id(procedure).as_bytes());
    digest.update((point as u64).to_le_bytes());
    digest.update(origin_id.as_bytes());
    digest.update((witness_identity as u64).to_le_bytes());
    if let Some(cause) = cause {
        digest.update(cause.as_bytes());
    }
    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&digest.finalize().into())
}

#[cfg(test)]
mod tests {

    use super::super::CodeQueryRange;
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#12430: semantic-only fixed points invented Provider while real closure failures must remain operational"
    )]
    fn pointer_content_gaps_do_not_hide_provider_cancel_or_budget_failures() {
        use brokk_bifrost_flow::dataflow::SemanticInputStatus;
        use brokk_bifrost_flow::value_flow::{SkipReason, ValueFlowDiscoveryStatus};
        assert_eq!(
            combine_discovery_incompleteness(
                Incompleteness::Content,
                ValueFlowDiscoveryStatus::Content
            ),
            Incompleteness::Content
        );
        let actual_failure = SkipReason::ProviderError {
            detail: "injected procedure snapshot failure".to_owned(),
        };
        assert_eq!(
            combine_discovery_incompleteness(
                skip_incompleteness(&actual_failure),
                ValueFlowDiscoveryStatus::Content
            ),
            Incompleteness::Operational(DerivationExecutionCause::Provider)
        );
        let cancellation = SkipReason::RelationsUnavailable {
            status: SemanticInputStatus::Cancelled,
        };
        assert_eq!(
            combine_discovery_incompleteness(
                skip_incompleteness(&cancellation),
                ValueFlowDiscoveryStatus::Content
            ),
            Incompleteness::Operational(DerivationExecutionCause::Cancelled)
        );
        assert_eq!(
            combine_discovery_incompleteness(
                Incompleteness::Content,
                ValueFlowDiscoveryStatus::Operational(DerivationExecutionCause::Budget)
            ),
            Incompleteness::Operational(DerivationExecutionCause::Budget)
        );
    }

    const SOURCE_LIMITS: PointerSourceLimits = PointerSourceLimits {
        max_ranges: usize::MAX,
        max_bytes: usize::MAX,
    };

    #[test]
    #[hardwon("#12312: 110 pointer reasons made a 30,152-byte diagnostic fail adaptation")]
    fn pointer_provenance_diagnostic_bounds_the_observed_30152_byte_shape() {
        const OBSERVED_BYTES: usize = 30_152;
        let mut reasons = (0..110)
            .map(|index| {
                format!(
                    "access PointerAccess {{ point: ProgramPointId({index}), pointer: ValueId({index}), \
                     kind: Read, width: Exact(8), source: SourceMappingId({index}), \
                     evidence: EvidenceId({index}) }} has incomplete pointer evidence"
                )
            })
            .collect::<Vec<_>>();
        let initial = format!("Rust pointer provenance is incomplete: {reasons:#?}");
        assert!(initial.len() < OBSERVED_BYTES);
        let padding = OBSERVED_BYTES - initial.len();
        let count = reasons.len();
        for (index, reason) in reasons.iter_mut().enumerate() {
            reason.push_str(&"x".repeat(padding / count + usize::from(index < padding % count)));
        }
        assert_eq!(
            format!("Rust pointer provenance is incomplete: {reasons:#?}").len(),
            OBSERVED_BYTES
        );

        let message = incomplete_diagnostic_message(&reasons);
        assert_eq!(
            brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES,
            4_096
        );
        assert!(message.len() <= 4_096);
        let detail = message
            .strip_prefix("Rust pointer provenance is incomplete; total_items=110, retained_items=")
            .unwrap();
        let (retained, omitted) = detail.rsplit_once(", omitted_items=").unwrap();
        let retained: Vec<String> = serde_json::from_str(retained).unwrap();
        assert!(!retained.is_empty());
        assert!(retained.len() < count);
        assert_eq!(retained, reasons[..retained.len()]);
        assert_eq!(omitted.parse::<usize>().unwrap(), count - retained.len());
    }

    fn pointer_finding() -> RustPointerFindingValue {
        let range = CodeQueryRange {
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 2,
        };
        RustPointerFindingValue {
            file: ProjectFile::new(
                std::env::current_dir().unwrap(),
                PathBuf::from("fixture.rs"),
            ),
            byte_span: 0..1,
            incomplete_reasons: Vec::new(),
            source_ranges_omitted: 0,
            alternative_states_omitted: 0,
            offset: PointerByteOffset::Unknown,
            bounds: PointerBounds::Incomplete(
                crate::analyzer::semantic::PointerIncompleteReason::UnknownAllocationExtent,
            ),
            row: CodeQueryRustPointerFinding {
                id: "same-row".into(),
                path: "fixture.rs".into(),
                language: "rust",
                range,
                source_ranges: vec![CodeQuerySourceSpan {
                    path: "a.rs".into(),
                    range,
                    start_byte: 0,
                    end_byte: 1,
                }],
                source_ranges_omitted: Default::default(),
                relation: "access_invalid_pointer",
                origin_id: "same-origin".into(),
                origin_kind: "allocation",
                invalidation_cause: Some("deallocated"),
                access_kind: "read",
                strength: "may",
                path_proven: false,
                bounds: "incomplete",
                byte_offset: None,
                byte_extent: None,
                access_width: None,
                proof: "unproven",
                completeness: "partial",
                reason: None,
            },
        }
    }

    #[test]
    #[hardwon("#11267: clipped source witnesses lacked a sound distinct-location omission count")]
    fn pointer_source_omissions_count_distinct_missing_locations_conservatively() {
        use brokk_bifrost_core::omission::OmissionCount;
        let mut row = pointer_finding().row;
        let id = row.id.clone();
        let mut second = row.source_ranges[0].clone();
        second.path = "b.rs".into();
        row.source_ranges.push(second);
        for _ in 0..128 {
            record_missing_pointer_source(&mut row, "a.rs", 0, 1);
            record_missing_pointer_source(&mut row, "b.rs", 0, 1);
        }
        assert_eq!(row.source_ranges_omitted, OmissionCount::exact(0));
        record_missing_pointer_source(&mut row, "c.rs", 0, 1);
        record_missing_pointer_source(&mut row, "c.rs", 0, 1);
        record_missing_pointer_source(&mut row, "d.rs", 0, 1);
        assert_eq!(row.source_ranges_omitted, OmissionCount::lower_bound(1));
        assert_eq!(row.id, id);
    }

    #[test]
    #[hardwon(
        "#11267: colliding pointer witnesses retained unbounded source evidence before policy caps"
    )]
    fn pointer_source_evidence_respects_entry_and_byte_grants() {
        let mut inputs = Vec::new();
        for index in 0..128 {
            let mut row = pointer_finding();
            row.row.source_ranges[0].path = format!("witness-{index:03}.rs");
            row.row.completeness = "complete";
            inputs.push(row);
        }
        let first_bytes = source_range_bytes(&inputs[0].row.source_ranges[0].clone());
        for (limits, retained) in [
            (
                PointerSourceLimits {
                    max_ranges: 0,
                    max_bytes: usize::MAX,
                },
                0,
            ),
            (
                PointerSourceLimits {
                    max_ranges: 2,
                    max_bytes: usize::MAX,
                },
                2,
            ),
            (
                PointerSourceLimits {
                    max_ranges: 128,
                    max_bytes: first_bytes - 1,
                },
                0,
            ),
            (
                PointerSourceLimits {
                    max_ranges: 128,
                    max_bytes: first_bytes,
                },
                1,
            ),
        ] {
            for reversed in [false, true] {
                let mut rows = inputs.clone();
                if reversed {
                    rows.reverse();
                }
                let bytes = consolidate_pointer_findings(&mut rows, limits);
                assert!(bytes <= limits.max_bytes);
                assert_eq!(rows.len(), 1);
                let row = &rows[0];
                assert_eq!(row.row.id, "same-row");
                assert_eq!(row.row.source_ranges.len(), retained);
                let allocated = row.row.source_ranges.capacity() * size_of::<CodeQuerySourceSpan>()
                    + row
                        .row
                        .source_ranges
                        .iter()
                        .map(|s| s.path.capacity())
                        .sum::<usize>();
                assert!(allocated <= bytes);
                assert_eq!(row.source_ranges_omitted, 128 - retained);
                assert_eq!(row.row.completeness, "partial");
                assert!(row.row.reason.as_ref().unwrap().contains(&format!(
                    "at least {} witness occurrence(s)",
                    128 - retained
                )));
                for (index, source) in row.row.source_ranges.iter().enumerate() {
                    assert_eq!(source.path, format!("witness-{index:03}.rs"));
                }
            }
        }
        let mut other = inputs[0].clone();
        other.row.id = "z-other-finding".into();
        inputs.push(other);
        consolidate_pointer_findings(
            &mut inputs,
            PointerSourceLimits {
                max_ranges: 2,
                max_bytes: usize::MAX,
            },
        );
        assert_eq!(inputs.len(), 2);
        assert_eq!(
            inputs
                .iter()
                .map(|r| r.row.source_ranges.len())
                .sum::<usize>(),
            2
        );
        assert!(inputs.iter().all(|r| r.row.completeness == "partial"));
        assert_eq!(inputs[1].row.id, "z-other-finding");
        assert_eq!(inputs[1].source_ranges_omitted, 1);
    }

    #[test]
    #[hardwon("#11267: source paths were allocated for every witness before enforcing the grant")]
    fn pointer_source_collection_is_bounded_before_projection() {
        let source = pointer_finding().row.source_ranges.pop().unwrap();
        let bytes = source_range_bytes(&source.clone());
        for (mut remaining, expected) in [
            (
                PointerSourceLimits {
                    max_ranges: 0,
                    max_bytes: usize::MAX,
                },
                0,
            ),
            (
                PointerSourceLimits {
                    max_ranges: 128,
                    max_bytes: 0,
                },
                0,
            ),
            (
                PointerSourceLimits {
                    max_ranges: 2,
                    max_bytes: usize::MAX,
                },
                2,
            ),
            (
                PointerSourceLimits {
                    max_ranges: 128,
                    max_bytes: bytes,
                },
                1,
            ),
        ] {
            let mut projected = 0;
            let mut retained = Vec::new();
            let mut omitted = 0;
            for _ in 0..128 {
                match collect_pointer_source(&mut remaining, &source.path, || {
                    projected += 1;
                    Ok(source.clone())
                }) {
                    CollectedPointerSource::Range(source) => retained.push(source),
                    CollectedPointerSource::Omitted => omitted += 1,
                    CollectedPointerSource::Unavailable(_) => panic!("source is available"),
                }
            }
            assert_eq!(projected, expected);
            assert_eq!(retained.len(), expected);
            assert_eq!(omitted, 128 - expected);
        }
        let mut remaining = PointerSourceLimits {
            max_ranges: 1,
            max_bytes: usize::MAX,
        };
        assert!(matches!(
            collect_pointer_source(&mut remaining, "missing.rs", || Err(
                "unavailable at missing.rs".into()
            )),
            CollectedPointerSource::Unavailable(_)
        ));
        assert!(matches!(
            collect_pointer_source(&mut remaining, "missing.rs", || panic!(
                "exhausted source grant must not project"
            )),
            CollectedPointerSource::Omitted
        ));
    }

    #[test]
    #[hardwon(
        "#11267: selecting an offset alternative hid omitted and unavailable source evidence"
    )]
    fn omitted_pointer_states_keep_their_evidence_incompleteness() {
        let mut selected = pointer_finding();
        selected.offset = PointerByteOffset::Exact(8);
        selected.row.byte_offset = offset_label(selected.offset);
        selected.row.path_proven = true;
        selected.row.proof = "proven";
        selected.row.strength = "must";
        selected.row.completeness = "complete";
        selected.row.source_ranges[0].path = "kept.rs".into();
        let mut missing = pointer_finding();
        missing.offset = PointerByteOffset::Exact(4);
        missing.row.byte_offset = offset_label(missing.offset);
        missing.row.source_ranges.clear();
        missing.source_ranges_omitted = 2;
        missing
            .incomplete_reasons
            .push("source text is unavailable at missing.rs".into());
        let mut other = pointer_finding();
        other.offset = PointerByteOffset::Exact(12);
        other.row.byte_offset = offset_label(other.offset);
        other.row.source_ranges[0].path = "omitted.rs".into();
        for inputs in [
            vec![selected.clone(), missing.clone(), other.clone()],
            vec![other, missing, selected],
        ] {
            let mut rows = inputs;
            consolidate_pointer_findings(&mut rows, SOURCE_LIMITS);
            assert_eq!(rows.len(), 1);
            let actual = &rows[0];
            assert_eq!(actual.row.id, "same-row");
            assert_eq!(actual.offset, PointerByteOffset::Exact(8));
            assert!(actual.row.path_proven);
            assert_eq!(actual.row.strength, "must");
            assert_eq!(
                actual
                    .row
                    .source_ranges
                    .iter()
                    .map(|s| s.path.as_str())
                    .collect::<Vec<_>>(),
                ["kept.rs"]
            );
            assert_eq!(actual.source_ranges_omitted, 2);
            assert_eq!(actual.alternative_states_omitted, 2);
            assert_eq!(actual.row.completeness, "partial");
            let reason = actual.row.reason.as_ref().unwrap();
            assert!(reason.contains("missing.rs"));
            assert!(reason.contains("2 alternative pointer state(s) omitted"));
            assert!(reason.contains("2 witness occurrence(s)"));
        }
    }

    #[test]
    #[hardwon("#11267: colliding witness ordinals lost stronger path evidence")]
    fn colliding_pointer_witnesses_keep_the_strongest_evidence_in_any_order() {
        let row = pointer_finding();
        for (path_proven, strength) in [(false, "may"), (true, "may"), (true, "must")] {
            for reversed in [false, true] {
                let mut second = row.clone();
                second.row.source_ranges[0].path = "b.rs".into();
                second.row.path_proven = path_proven;
                second.row.proof = if path_proven { "proven" } else { "unproven" };
                second.row.strength = strength;
                let mut rows = vec![row.clone(), second];
                if reversed {
                    rows.reverse();
                }
                consolidate_pointer_findings(&mut rows, SOURCE_LIMITS);
                assert_eq!(rows.len(), 1);
                let actual = &rows[0].row;
                assert_eq!(actual.id, "same-row");
                assert_eq!(actual.origin_id, "same-origin");
                assert_eq!(actual.path_proven, path_proven);
                assert_eq!(
                    actual.proof,
                    if path_proven { "proven" } else { "unproven" }
                );
                assert_eq!(actual.strength, strength);
                assert_eq!(
                    actual
                        .source_ranges
                        .iter()
                        .map(|s| s.path.as_str())
                        .collect::<Vec<_>>(),
                    ["a.rs", "b.rs"]
                );
            }
        }
    }

    #[test]
    #[hardwon("#11267: an unavailable source was omitted without marking its row partial")]
    fn unavailable_pointer_source_stays_partial_after_witness_consolidation() {
        let mut missing = pointer_finding();
        missing.row.source_ranges.clear();
        missing.row.completeness = "complete";
        missing
            .incomplete_reasons
            .push("source text is unavailable for pointer provenance at missing.rs".into());
        let mut known = pointer_finding();
        known.row.completeness = "complete";
        for mut rows in [
            vec![missing.clone()],
            vec![missing.clone(), known.clone()],
            vec![known.clone(), missing.clone()],
        ] {
            let mut unrelated = known.clone();
            unrelated.row.id = "unrelated".into();
            rows.push(unrelated);
            consolidate_pointer_findings(&mut rows, SOURCE_LIMITS);
            let missing = rows.iter().find(|r| r.row.id == "same-row").unwrap();
            assert_eq!(missing.row.completeness, "partial");
            assert!(
                missing
                    .row
                    .reason
                    .as_deref()
                    .unwrap()
                    .contains("missing.rs")
            );
            let unrelated = rows.iter().find(|r| r.row.id == "unrelated").unwrap();
            assert_eq!(unrelated.row.completeness, "complete");
            assert_eq!(unrelated.row.reason, None);
        }
    }

    #[test]
    #[hardwon("#11267: witness consolidation fabricated proof and strength across pointer offsets")]
    fn offset_alternatives_keep_a_coherent_actual_representative() {
        use crate::analyzer::semantic::PointerIncompleteReason;
        for (weak_offset, strong_offset, weak_bounds, strong_bounds) in [
            (
                PointerByteOffset::Exact(4),
                PointerByteOffset::Exact(8),
                PointerBounds::MayBeOutOfBounds,
                PointerBounds::OutOfBounds,
            ),
            (
                PointerByteOffset::Value(ValueId::try_from_index(0).unwrap()),
                PointerByteOffset::Value(ValueId::try_from_index(1).unwrap()),
                PointerBounds::Incomplete(PointerIncompleteReason::UnknownLayout),
                PointerBounds::Incomplete(PointerIncompleteReason::UnknownLayout),
            ),
            (
                PointerByteOffset::Unknown,
                PointerByteOffset::Unknown,
                PointerBounds::Incomplete(PointerIncompleteReason::MissingType),
                PointerBounds::Incomplete(PointerIncompleteReason::UnknownLayout),
            ),
        ] {
            let mut weak = pointer_finding();
            weak.offset = weak_offset;
            weak.bounds = weak_bounds;
            weak.row.byte_offset = offset_label(weak_offset);
            weak.row.bounds = bounds_label(weak_bounds);
            let mut strong = pointer_finding();
            strong.offset = strong_offset;
            strong.bounds = strong_bounds;
            strong.row.byte_offset = offset_label(strong_offset);
            strong.row.bounds = bounds_label(strong_bounds);
            strong.row.path_proven = true;
            strong.row.proof = "proven";
            strong.row.strength = "must";
            strong.row.source_ranges[0].path = "b.rs".into();
            let mut other_weak = weak.clone();
            other_weak.row.path_proven = true;
            other_weak.row.proof = "proven";
            other_weak.row.source_ranges[0].path = "c.rs".into();
            let mut same_offset = strong.clone();
            same_offset.row.path_proven = false;
            same_offset.row.proof = "unproven";
            same_offset.row.strength = "may";
            same_offset.row.source_ranges[0].path = "d.rs".into();
            let inputs = vec![weak, strong, other_weak, same_offset];
            for rotation in 0..inputs.len() {
                for reversed in [false, true] {
                    let mut rows = inputs.clone();
                    rows.rotate_left(rotation);
                    if reversed {
                        rows.reverse();
                    }
                    consolidate_pointer_findings(&mut rows, SOURCE_LIMITS);
                    assert_eq!(rows.len(), 1);
                    let actual = &rows[0];
                    let row = &actual.row;
                    assert_eq!(row.id, "same-row");
                    assert_eq!(row.origin_id, "same-origin");
                    assert_eq!(actual.offset, strong_offset);
                    assert_eq!(actual.bounds, strong_bounds);
                    assert_eq!(row.byte_offset, offset_label(strong_offset));
                    assert_eq!(row.bounds, bounds_label(strong_bounds));
                    assert_eq!(row.strength, "must");
                    assert!(row.path_proven);
                    assert_eq!(row.proof, "proven");
                    assert_eq!(
                        row.source_ranges
                            .iter()
                            .map(|s| s.path.as_str())
                            .collect::<Vec<_>>(),
                        ["b.rs", "d.rs"]
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#15452: closure.coverage errors and no-payload bindings must mark pointer analysis incomplete with their operational cause"
    )]
    fn closure_coverage_errors_and_no_payload_bindings_mark_pointer_analysis_incomplete() {
        use crate::analyzer::AnalyzerConfig;
        use crate::analyzer::semantic::{
            CallSiteId, SemanticBudgetDimension, SemanticBudgetExceeded,
        };
        use crate::structural::search::tests::inline_project::InlineTestProject;
        use brokk_bifrost_flow::dataflow::SemanticInputStatus;
        use brokk_bifrost_flow::value_flow::{
            BindingCoverage, CallSiteCoverage, DiscoveredClosure, DispatchStatus,
        };

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"cov-fold\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("materialize fixture")
            .available_value()
            .expect("complete fixture")
            .clone();
        let proc_key = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .expect("procedure exists")
            .durable_key();

        let empty_closure = || DiscoveredClosure {
            procedures: Vec::new(),
            snapshots: Vec::new(),
            bindings: Vec::new(),
            coverage: Default::default(),
            certified_dispatch_reads: Default::default(),
            skipped: Vec::new(),
            boundaries: Vec::new(),
            summary_cuts: Vec::new(),
            truncated: false,
            root_snapshot: None,
            reuse: crate::analyzer::reuse_verdict::ReuseVerdict::Content,
        };
        let call_key = (proc_key, CallSiteId::new(0));

        // 1. BindingCoverage::ProviderError with no closure.bindings entry.
        let mut binding_err = empty_closure();
        binding_err.coverage.insert(
            call_key.clone(),
            CallSiteCoverage {
                entered: Vec::new(),
                has_uncovered_boundary: false,
                truncated: false,
                complete_receiver_hint_refinable: false,
                dispatch: DispatchStatus::Resolved {
                    status: SemanticInputStatus::Complete,
                    coverage: crate::analyzer::semantic::CandidateCoverage::Exhaustive,
                },
                bindings: vec![BindingCoverage::ProviderError {
                    detail: "reseal failed".into(),
                }],
            },
        );
        let (incompleteness, reasons, has_incomplete) = fold_closure_incompleteness(&binding_err);
        assert_eq!(
            incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Provider)
        );
        assert!(!has_incomplete);
        assert!(
            reasons
                .iter()
                .any(|reason| reason.contains("reseal failed")),
            "{reasons:?}"
        );

        // 2. No-payload BindingCoverage::Answered with ExceededBudget.
        let mut binding_budget = empty_closure();
        binding_budget.coverage.insert(
            call_key.clone(),
            CallSiteCoverage {
                entered: Vec::new(),
                has_uncovered_boundary: false,
                truncated: false,
                complete_receiver_hint_refinable: false,
                dispatch: DispatchStatus::Resolved {
                    status: SemanticInputStatus::Complete,
                    coverage: crate::analyzer::semantic::CandidateCoverage::Exhaustive,
                },
                bindings: vec![BindingCoverage::Answered {
                    status: SemanticInputStatus::ExceededBudget {
                        exceeded: SemanticBudgetExceeded::new(
                            SemanticBudgetDimension::OwnedTextBytes,
                            5,
                            10,
                        ),
                    },
                }],
            },
        );
        let (incompleteness, _reasons, has_incomplete) =
            fold_closure_incompleteness(&binding_budget);
        assert_eq!(
            incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Budget)
        );
        assert!(
            has_incomplete,
            "no-payload non-Complete binding must mark closure incomplete"
        );

        // 3. DispatchStatus::ProviderError.
        let mut dispatch_err = empty_closure();
        dispatch_err.coverage.insert(
            call_key.clone(),
            CallSiteCoverage {
                entered: Vec::new(),
                has_uncovered_boundary: false,
                truncated: false,
                complete_receiver_hint_refinable: false,
                dispatch: DispatchStatus::ProviderError {
                    detail: "dispatch backend error".into(),
                },
                bindings: Vec::new(),
            },
        );
        let (incompleteness, reasons, _) = fold_closure_incompleteness(&dispatch_err);
        assert_eq!(
            incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Provider)
        );
        assert!(
            reasons
                .iter()
                .any(|reason| reason.contains("dispatch backend error")),
            "{reasons:?}"
        );

        // 4. Bare CandidateCoverage::Truncated / coverage.truncated stays
        // Incompleteness::Content + incomplete (never Operational(Budget) alone),
        // while explicit closure.truncated (procedure cap) is Operational(Budget).
        let mut truncated = empty_closure();
        truncated.coverage.insert(
            call_key.clone(),
            CallSiteCoverage {
                entered: Vec::new(),
                has_uncovered_boundary: false,
                truncated: true,
                complete_receiver_hint_refinable: false,
                dispatch: DispatchStatus::Resolved {
                    status: SemanticInputStatus::Complete,
                    coverage: crate::analyzer::semantic::CandidateCoverage::Truncated,
                },
                bindings: Vec::new(),
            },
        );
        let (incompleteness, _reasons, has_incomplete) = fold_closure_incompleteness(&truncated);
        assert_eq!(incompleteness, Incompleteness::Content);
        assert!(
            has_incomplete,
            "bare CandidateCoverage::Truncated must mark closure incomplete"
        );

        let mut procedure_cap = empty_closure();
        procedure_cap.truncated = true;
        procedure_cap.coverage.insert(
            call_key,
            CallSiteCoverage {
                entered: Vec::new(),
                has_uncovered_boundary: true,
                truncated: true,
                complete_receiver_hint_refinable: false,
                dispatch: DispatchStatus::Resolved {
                    status: SemanticInputStatus::Complete,
                    coverage: crate::analyzer::semantic::CandidateCoverage::Open,
                },
                bindings: Vec::new(),
            },
        );
        let (incompleteness, reasons, has_incomplete) = fold_closure_incompleteness(&procedure_cap);
        assert_eq!(
            incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Budget),
            "content gaps must combine without overwriting an operational budget cause"
        );
        assert!(has_incomplete);
        assert!(!reasons.is_empty(), "{reasons:?}");
    }

    #[test]
    #[hardwon(
        "#15452: operational SemanticEvidenceUnavailable during ownership selection must classify as Operational(Provider) at both pointer boundaries"
    )]
    fn stale_syntax_semantic_evidence_unavailable_classifies_as_operational_provider() {
        use crate::analyzer::{AnalyzerConfig, AnalyzerQueryScope};
        use crate::structural::search::CodeQuerySemanticLimits;
        use crate::structural::search::semantic::SemanticQueryContext;
        use crate::structural::search::tests::inline_project::InlineTestProject;

        const ORIGINAL_SOURCE: &str = r#"
pub fn f(x: i64) -> *const i64 {
    let local: i64 = x;
    let p: *const i64 = &local;
    println!("{}", { struct X; 1 });
    let owner: Box<i64> = Box::new(x);
    let heap_p = Box::into_raw(owner);
    let rebuilt = unsafe { Box::from_raw(heap_p) };
    drop(rebuilt);
    p
}
"#;
        const STALE_MODIFIED_SOURCE: &str = r#"
// modified after base artifact materialization
pub fn f(x: i64) -> *const i64 {
    let local: i64 = x;
    let p: *const i64 = &local;
    println!("{}", { struct X; 1 });
    let owner: Box<i64> = Box::new(x);
    let heap_p = Box::into_raw(owner);
    let rebuilt = unsafe { Box::from_raw(heap_p) };
    drop(rebuilt);
    p
}
"#;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"stale-ownership\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", ORIGINAL_SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("materialize original artifact")
            .available_value()
            .expect("complete original artifact")
            .clone();
        let stale_base = artifact
            .procedures()
            .iter()
            .find(|proc| proc.locator().declaration().last_segment_name() == Some("f"))
            .and_then(|proc| artifact.procedure_handle(proc.id()))
            .expect("procedure f exists");

        // Advance the workspace generation after the base handle was minted so
        // prepared ownership syntax reads a different SHA-256 than `stale_base`,
        // triggering `QueryReadIncomplete::SemanticEvidenceUnavailable("ownership syntax differs from base artifact")`.
        file.write(STALE_MODIFIED_SOURCE)
            .expect("overwrite src/lib.rs");
        let updated = workspace.update(&std::collections::BTreeSet::from([file.clone()]));

        // Boundary 1: SemanticQueryContext::select_ownership_procedure.
        let mut ctx = SemanticQueryContext::new(&updated, None, CodeQuerySemanticLimits::default());
        let selected = ctx.select_ownership_procedure(&file, stale_base.clone());
        assert!(selected.is_some(), "fallback base handle is returned");
        let diagnostics = ctx.take_diagnostics();
        assert!(
            diagnostics.iter().any(|diag| {
                diag.code == super::super::CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && diag.incompleteness
                        == Incompleteness::Operational(DerivationExecutionCause::Provider)
            }),
            "select_ownership_procedure must classify SemanticEvidenceUnavailable as Operational(Provider): {diagnostics:#?}"
        );

        // Boundary 2: canonical read-incompleteness folding in rust_pointer_safety
        // classifies every operational QueryReadIncomplete variant via
        // `QueryReadIncomplete::execution_cause()`, never downgrading them to Content.
        use crate::analyzer::i_analyzer::QueryReadIncomplete;
        for (omission, expected_cause) in [
            (
                QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "ownership syntax differs from base artifact".into(),
                ),
                DerivationExecutionCause::Provider,
            ),
            (
                QueryReadIncomplete::SemanticModelsPending,
                DerivationExecutionCause::Provider,
            ),
            (
                QueryReadIncomplete::StoreFailure(crate::analyzer::store::StoreError::new(
                    "store read failed",
                )),
                DerivationExecutionCause::Provider,
            ),
            (
                QueryReadIncomplete::InternalInvariant("unexpected state"),
                DerivationExecutionCause::Provider,
            ),
            (
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                        "non-deterministic proof stop",
                    ),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                },
                DerivationExecutionCause::Provider,
            ),
            (
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                        "ownership lexical guard acquisition stopped",
                    ),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                },
                DerivationExecutionCause::Budget,
            ),
            (
                QueryReadIncomplete::Cancelled,
                DerivationExecutionCause::Cancelled,
            ),
        ] {
            let mut reasons = Vec::new();
            let folded =
                fold_read_incompleteness(Incompleteness::Content, &mut reasons, &[omission]);
            assert_eq!(
                folded,
                Incompleteness::Operational(expected_cause),
                "operational omission must not be misclassified as Content"
            );
            assert!(
                !reasons.is_empty(),
                "operational omission must record a reason so pointer findings cannot be complete"
            );
        }

        // End-to-end Boundary 2: with immutable generations, analyze resolves
        // callees from the current workspace, so an in-place disk edit can no
        // longer make callee ownership syntax stale. Exercise the same
        // classification boundary with an unavailable semantic-model
        // activation: ownership macro route proof records
        // SemanticEvidenceUnavailable(PackActivationFailed), which analyze
        // must fold as Operational(Provider) and mark incomplete.
        const LIB_SOURCE: &str = "mod helper;\npub fn caller() { let _ = helper::f(1); }\n";
        let project2 = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"stale-ownership\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", LIB_SOURCE)
            .file("src/helper.rs", ORIGINAL_SOURCE)
            .build();
        let ws2 = project2.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        crate::structural::search::tests::ensure_test_semantic_ir(&ws2);
        let lib_file = ProjectFile::new(project2.root().to_path_buf(), "src/lib.rs");
        let helper_file = ProjectFile::new(project2.root().to_path_buf(), "src/helper.rs");
        let mut b2 = SemanticBudget::default();
        let lib_art = ws2
            .materialize_program_semantics(
                &lib_file,
                &mut SemanticRequest::new(&mut b2, &cancellation),
            )
            .expect("materialize lib")
            .available_value()
            .expect("complete lib")
            .clone();
        let _helper_art = ws2
            .materialize_program_semantics(
                &helper_file,
                &mut SemanticRequest::new(&mut b2, &cancellation),
            )
            .expect("materialize helper")
            .available_value()
            .expect("complete helper")
            .clone();
        let caller = lib_art
            .procedures()
            .iter()
            .find(|proc| proc.locator().declaration().last_segment_name() == Some("caller"))
            .and_then(|proc| lib_art.procedure_handle(proc.id()))
            .expect("caller exists");
        let semantic_model_input = SemanticModelInput::Activation(
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                None,
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus::Unavailable {
                    reason: "ownership selection semantic-model activation unavailable"
                        .to_owned(),
                    budget: None,
                },
            ),
        );
        let _scope = AnalyzerQueryScope::new(ws2.analyzer());
        let findings = analyze(
            &ws2,
            &caller,
            semantic_model_input,
            None,
            &mut SemanticBudget::default(),
            SolverBudget::default().limits(),
            1024 * 1024,
            false,
            &cancellation,
        )
        .expect("pointer analysis returns partial findings when semantic evidence is unavailable");
        assert!(
            !findings.complete,
            "unavailable semantic evidence must mark pointer findings incomplete: reasons={:?}",
            findings.reasons
        );
        assert_eq!(
            findings.incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Provider),
            "rust_pointer_safety::analyze must classify SemanticEvidenceUnavailable as Operational(Provider): reasons={:?}",
            findings.reasons
        );
        assert!(
            findings.reasons.iter().any(|reason| {
                reason.contains("SemanticEvidenceUnavailable(PackActivationFailed(")
                    && reason.contains("ownership selection semantic-model activation unavailable")
            }),
            "ownership selection must report the unavailable semantic-model activation: reasons={:?}",
            findings.reasons
        );
    }

    #[test]
    #[hardwon(
        "#15452: prepare_icfg_solve_input preserves typed Budget/Cancelled stops for valueless and rootless partial snapshots, rejects Complete without root, and keeps valid nonempty partials"
    )]
    fn prepare_icfg_solve_input_preserves_typed_stops_and_rejects_rootless_complete_snapshot() {
        use crate::analyzer::semantic::{
            SemanticBudgetDimension, SemanticBudgetExceeded, SemanticOutcome,
        };
        use crate::analyzer::{AnalyzerConfig, AnalyzerQueryScope};
        use crate::structural::search::tests::inline_project::InlineTestProject;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"rootless-icfg-guard\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn a() {}\npub fn b() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("materialize fixture")
            .available_value()
            .expect("complete fixture")
            .clone();
        let proc_named = |name: &str| {
            artifact
                .procedures()
                .iter()
                .find(|proc| proc.locator().declaration().last_segment_name() == Some(name))
                .and_then(|proc| artifact.procedure_handle(proc.id()))
                .unwrap_or_else(|| panic!("procedure `{name}` exists"))
        };
        let proc_a = proc_named("a");
        let proc_b = proc_named("b");
        let provider = WorkspaceIcfgProvider::new(&workspace);
        let snap_a = provider
            .snapshot(
                &proc_a,
                IcfgSnapshotLimits::default(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("snapshot a")
            .available_value()
            .expect("a snapshot available")
            .clone();
        let snap_b = provider
            .snapshot(
                &proc_b,
                IcfgSnapshotLimits::default(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("snapshot b")
            .available_value()
            .expect("b snapshot available")
            .clone();
        let exceeded = SemanticBudgetExceeded::new(SemanticBudgetDimension::OwnedTextBytes, 1, 2);

        // 1. Valueless ExceededBudget -> Ok(None) (RQL preserves Operational(Budget), never Provider).
        let valueless_budget = SemanticOutcome::<IcfgSnapshot>::ExceededBudget {
            partial: None,
            exceeded,
            work: SemanticWork::default(),
        };
        assert!(
            prepare_icfg_solve_input(&proc_a, &valueless_budget)
                .expect("valueless budget is not a provider invariant error")
                .is_none()
        );

        // 2. Empty-partial ExceededBudget (rootless) -> Ok(None) (never RootMismatch -> Provider).
        let empty_partial_budget = SemanticOutcome::ExceededBudget {
            partial: Some(IcfgSnapshot::empty()),
            exceeded,
            work: SemanticWork::default(),
        };
        assert!(
            prepare_icfg_solve_input(&proc_a, &empty_partial_budget)
                .expect("rootless partial budget is not a provider invariant error")
                .is_none()
        );

        // 3. Rootless Cancelled (both partial: None and empty partial) -> Ok(None).
        let valueless_cancel = SemanticOutcome::<IcfgSnapshot>::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        };
        assert!(
            prepare_icfg_solve_input(&proc_a, &valueless_cancel)
                .expect("valueless cancel is not a provider invariant error")
                .is_none()
        );
        let empty_partial_cancel = SemanticOutcome::Cancelled {
            partial: Some(IcfgSnapshot::empty()),
            work: SemanticWork::default(),
        };
        assert!(
            prepare_icfg_solve_input(&proc_a, &empty_partial_cancel)
                .expect("rootless partial cancel is not a provider invariant error")
                .is_none()
        );

        // 4. Genuinely Complete snapshot missing canonical root (empty or wrong root) -> Err (provider invariant error).
        let complete_empty = SemanticOutcome::Complete {
            value: IcfgSnapshot::empty(),
            work: SemanticWork::default(),
        };
        assert!(
            prepare_icfg_solve_input(&proc_a, &complete_empty).is_err(),
            "Complete empty snapshot must fail with provider invariant error"
        );
        let complete_wrong_root = SemanticOutcome::Complete {
            value: snap_b,
            work: SemanticWork::default(),
        };
        assert!(
            prepare_icfg_solve_input(&proc_a, &complete_wrong_root).is_err(),
            "Complete mismatched-root snapshot must fail with provider invariant error"
        );

        // 5. Nonempty partial snapshot WITH canonical root -> Ok(Some(input)) preserving typed status.
        let valid_partial_budget = SemanticOutcome::ExceededBudget {
            partial: Some(snap_a.clone()),
            exceeded,
            work: SemanticWork::default(),
        };
        let input_budget = prepare_icfg_solve_input(&proc_a, &valid_partial_budget)
            .expect("valid partial budget succeeds")
            .expect("canonical root present");
        assert!(matches!(
            input_budget.status(),
            SemanticInputStatus::ExceededBudget { .. }
        ));

        let valid_partial_unknown = SemanticOutcome::Unknown {
            partial: Some(snap_a.clone()),
            work: SemanticWork::default(),
        };
        let input_unknown = prepare_icfg_solve_input(&proc_a, &valid_partial_unknown)
            .expect("valid partial unknown succeeds")
            .expect("canonical root present");
        assert_eq!(input_unknown.status(), SemanticInputStatus::Unknown);

        // 6. End-to-end RQL boundary: Phase-2 Cancelled and ExceededBudget return
        // Ok(RustPointerFindings) with Operational(Cancelled) / Operational(Budget),
        // never Err / Operational(Provider).
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let discovery = discover_pointer_closure(
            &workspace,
            &proc_a,
            SemanticModelInput::ModelFree,
            None,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("phase 1 discovery succeeds");
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let cancelled_findings = solve_pointer_closure(
            discovery,
            None,
            &mut SemanticBudget::default(),
            SolverBudget::default().limits(),
            1024 * 1024,
            false,
            &cancelled,
        )
        .expect("cancelled phase 2 returns incomplete findings, not Provider error");
        assert!(!cancelled_findings.complete);
        assert_eq!(
            cancelled_findings.incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Cancelled)
        );

        let discovery2 = discover_pointer_closure(
            &workspace,
            &proc_a,
            SemanticModelInput::ModelFree,
            None,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("second phase 1 discovery succeeds");
        let mut tiny_budget =
            SemanticBudget::new(SemanticBudget::uniform(1).unwrap().limits()).unwrap();
        let budget_findings = solve_pointer_closure(
            discovery2,
            None,
            &mut tiny_budget,
            SolverBudget::default().limits(),
            1024 * 1024,
            false,
            &cancellation,
        )
        .expect("budget-exhausted phase 2 returns incomplete findings, not Provider error");
        assert!(!budget_findings.complete);
        assert_eq!(
            budget_findings.incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Budget)
        );

        // 7. End-to-end seeded partial snapshots passed directly into
        // `solve_pointer_provenance_on_snapshot`: CaptureProjectionCancelled ->
        // Operational(Cancelled) and CaptureProjectionBudgetExceeded ->
        // Operational(Budget), never Operational(Provider).
        let discovery_seeded_cancel = discover_pointer_closure(
            &workspace,
            &proc_a,
            SemanticModelInput::ModelFree,
            None,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("seeded cancel phase 1 succeeds");
        let seeded_cancelled_findings = solve_pointer_closure_inner(
            discovery_seeded_cancel,
            None,
            Some(SemanticOutcome::Cancelled {
                partial: Some(snap_a.clone()),
                work: SemanticWork::default(),
            }),
            &mut SemanticBudget::default(),
            SolverBudget::default().limits(),
            1024 * 1024,
            false,
            &cancelled,
        )
        .expect("seeded Cancelled(Some(snapshot)) must not stringify to Provider error");
        assert!(!seeded_cancelled_findings.complete);
        assert_eq!(
            seeded_cancelled_findings.incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Cancelled)
        );
        assert!(
            seeded_cancelled_findings
                .reasons
                .iter()
                .any(|reason| reason.contains("capture projection cancelled")),
            "expected typed capture-projection cancellation reason: {:#?}",
            seeded_cancelled_findings.reasons
        );

        let discovery_seeded_budget = discover_pointer_closure(
            &workspace,
            &proc_a,
            SemanticModelInput::ModelFree,
            None,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("seeded budget phase 1 succeeds");
        let zero_capture_work = brokk_bifrost_flow::dataflow::SolverWork {
            callback_rows: 0,
            ..SolverBudget::default().limits()
        };
        let seeded_budget_findings = solve_pointer_closure_inner(
            discovery_seeded_budget,
            None,
            Some(SemanticOutcome::Unknown {
                partial: Some(snap_a),
                work: SemanticWork::default(),
            }),
            &mut SemanticBudget::default(),
            zero_capture_work,
            1024 * 1024,
            false,
            &cancellation,
        )
        .expect("seeded partial with refused capture grant must not stringify to Provider error");
        assert!(!seeded_budget_findings.complete);
        assert_eq!(
            seeded_budget_findings.incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Budget)
        );
        assert!(
            seeded_budget_findings
                .reasons
                .iter()
                .any(|reason| reason.contains("capture projection exceeded budget")),
            "expected typed capture-projection budget reason: {:#?}",
            seeded_budget_findings.reasons
        );
    }

    #[test]
    #[hardwon(
        "#15452+#7262: PointerSafetyDiscoveryProvider replays reads on hit, enforces early/late cancellation, fails closed on materialization conflicts, and filters frozen table strictly to mounted snapshots and complete empty-context bindings"
    )]
    fn phase1_discovery_hit_replays_reads_handles_conflicts_and_normalizes_late_cancellation() {
        use crate::analyzer::i_analyzer::capture_query_reads;
        use crate::analyzer::semantic::{
            CallBindings, CallSiteId, SemanticBudgetDimension, SemanticBudgetExceeded,
            SemanticOutcome,
        };
        use crate::analyzer::{AnalyzerConfig, AnalyzerQueryScope};
        use crate::structural::search::tests::inline_project::InlineTestProject;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"phase1-conformance\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                concat!(
                    "pub fn mounted_caller() { mounted_callee(); }\n",
                    "pub fn mounted_callee() {}\n",
                    "pub fn unmounted_nomination() {}\n",
                ),
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("materialize fixture")
            .available_value()
            .expect("complete fixture")
            .clone();
        let proc_named = |name: &str| {
            artifact
                .procedures()
                .iter()
                .find(|proc| proc.locator().declaration().last_segment_name() == Some(name))
                .and_then(|proc| artifact.procedure_handle(proc.id()))
                .unwrap_or_else(|| panic!("procedure `{name}` exists"))
        };
        let caller = proc_named("mounted_caller");
        let callee = proc_named("mounted_callee");
        let unmounted = proc_named("unmounted_nomination");

        // Build an alias-equivalent Arc_2 for `caller` from a second analyzer
        // over the same project (different Arc::as_ptr, identical
        // DurableProcedureKey and native_materialization_id).
        let alias_workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let alias_artifact = alias_workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
            )
            .expect("materialize alias fixture")
            .available_value()
            .expect("complete alias fixture")
            .clone();
        assert!(!Arc::ptr_eq(&artifact, &alias_artifact));
        let alias_caller = alias_artifact
            .procedure_handle(caller.id())
            .expect("alias caller exists");
        assert!(crate::analyzer::semantic::service::same_selected_body(
            &caller,
            &alias_caller
        ));

        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let provider =
            PointerSafetyDiscoveryProvider::new(&workspace, SemanticModelInput::ModelFree, None);

        // 1. Cold miss vs warm hit (via alias_caller) full-channel read-set
        // parity (#7262): compare digest, sorted keys, channels, and
        // incomplete_reasons.
        let ((miss_outcome, miss_reads), miss_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                workspace.analyzer(),
                || {
                    capture_query_reads(workspace.analyzer(), || {
                        provider.selected_executable_procedure(
                            &caller,
                            &mut SemanticRequest::new(&mut budget, &cancellation),
                        )
                    })
                },
            );
        let miss_handle = miss_outcome
            .expect("cold selection succeeds")
            .available_value()
            .expect("cold selection produces handle")
            .clone();
        let ((hit_outcome, hit_reads), hit_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                workspace.analyzer(),
                || {
                    capture_query_reads(workspace.analyzer(), || {
                        provider.selected_executable_procedure(
                            &alias_caller,
                            &mut SemanticRequest::new(&mut budget, &cancellation),
                        )
                    })
                },
            );
        let hit_handle = hit_outcome
            .expect("warm alias hit succeeds")
            .available_value()
            .expect("warm alias hit produces handle")
            .clone();
        assert!(
            Arc::ptr_eq(miss_handle.artifact(), hit_handle.artifact()),
            "warm hit must return the stored canonical handle, never the incoming alias"
        );
        assert_eq!(
            hit_reads.digest(),
            miss_reads.digest(),
            "Phase-1 hit must replay the exact captured read digest of the cold miss"
        );
        let mut miss_keys = miss_reads.keys();
        miss_keys.sort();
        let mut hit_keys = hit_reads.keys();
        hit_keys.sort();
        assert_eq!(
            hit_keys, miss_keys,
            "Phase-1 hit must replay the exact ReadKey set of the cold miss"
        );
        assert_eq!(
            hit_reads.channels(),
            miss_reads.channels(),
            "Phase-1 hit must replay the exact ReadChannels of the cold miss"
        );
        assert_eq!(
            hit_receipt.incomplete_reasons(),
            miss_receipt.incomplete_reasons(),
            "Phase-1 hit must replay the exact incomplete_reasons of the cold miss"
        );

        // 2. Early cancellation gate on Phase-1 hit returns Cancelled without a handle.
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let cancelled_hit = provider
            .selected_executable_procedure(
                &caller,
                &mut SemanticRequest::new(&mut budget, &cancelled),
            )
            .expect("cancelled hit returns typed Cancelled");
        assert!(matches!(
            cancelled_hit,
            SemanticOutcome::Cancelled { partial: None, .. }
        ));

        // 3. Real Phase-1 late-cancellation DURING selection (NOT pre-cancelled!):
        // pass a token that stays uncancelled through the entry gate and trips
        // during `select_pointer_closure_ownership`, exercising the
        // post-acquisition normalization branch and verifying nothing is cached.
        let late_cancel = CancellationToken::cancel_after_checks_for_test(2);
        assert!(
            !late_cancel.cancel_after_checks_tripped_for_test(),
            "token must not be tripped before selection starts"
        );
        let late_cancel_miss = provider
            .selected_executable_procedure(
                &unmounted,
                &mut SemanticRequest::new(&mut budget, &late_cancel),
            )
            .expect("late-cancelled miss returns typed Cancelled");
        assert!(
            late_cancel.cancel_after_checks_tripped_for_test(),
            "token must trip DURING selection rather than at the pre-cancelled entry gate"
        );
        assert!(matches!(
            late_cancel_miss,
            SemanticOutcome::Cancelled { partial: None, .. }
        ));
        let (unmounted_key, _) =
            crate::analyzer::semantic::service::native_procedure_lookup_key(&unmounted);
        assert!(
            !provider
                .builder
                .borrow()
                .contains_key_for_test(&unmounted_key),
            "late-cancelled miss must never be cached into the Phase-1 builder"
        );

        // 4. Phase-1 materialization conflict on an already-present DurableProcedureKey
        // fails closed without overwriting or reselecting.
        let (callee_key, saved_mat) =
            crate::analyzer::semantic::service::native_procedure_lookup_key(&callee);
        let original_entry_count = provider.builder.borrow().entry_count_for_test();
        {
            // Nominate `callee` legitimately first, then replace its stored
            // native_materialization_id with a distinct digest via the
            // test-support hook to simulate a conflicting same-key materialization.
            let _ = provider
                .selected_executable_procedure(
                    &callee,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("callee selection succeeds");
            let other_project = InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[package]\nname = \"other-mat\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .file("src/lib.rs", "pub fn other() {}\n")
                .build();
            let other_ws = other_project.workspace_analyzer(AnalyzerConfig {
                parallelism: Some(1),
                ..AnalyzerConfig::default()
            });
            let other_art = other_ws
                .materialize_program_semantics(
                    &ProjectFile::new(other_project.root().to_path_buf(), "src/lib.rs"),
                    &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
                )
                .expect("materialize other")
                .available_value()
                .expect("other artifact")
                .clone();
            assert!(
                provider
                    .builder
                    .borrow_mut()
                    .set_entry_materialization_id_for_test(
                        &callee_key,
                        other_art.materialization_id(),
                    )
            );

            let conflict = provider
                .selected_executable_procedure(
                    &callee,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("materialization conflict returns Unknown");
            assert!(
                matches!(conflict, SemanticOutcome::Unknown { partial: None, .. }),
                "materialization conflict must fail closed with Unknown(None): {conflict:#?}"
            );
            assert_eq!(
                provider.builder.borrow().entry_count_for_test(),
                original_entry_count + 1,
                "materialization conflict must not grow or overwrite the builder entries"
            );

            // Restore the true materialization id so into_frozen_table checks below run cleanly.
            assert!(
                provider
                    .builder
                    .borrow_mut()
                    .set_entry_materialization_id_for_test(&callee_key, saved_mat)
            );
        }
        assert_eq!(
            provider.builder.borrow().entry_count_for_test(),
            original_entry_count + 1
        );

        // 5. Nominate `unmounted` cleanly, then verify `into_frozen_table`
        // excludes `unmounted` because it is NOT mounted in `closure.snapshots`,
        // and excludes a non-Complete `closure.bindings` payload from
        // `complete_mounted_bindings`.
        let _ = provider
            .selected_executable_procedure(
                &unmounted,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("nominate unmounted");
        assert!(
            provider
                .builder
                .borrow()
                .contains_key_for_test(&unmounted_key)
        );

        let real_closure = discover_closure_with(
            &provider,
            &caller,
            ClosureLimits {
                max_procedures: MAX_CLOSURE_PROCEDURES,
            },
            &mut budget,
            &cancellation,
        )
        .expect("discover real closure");
        assert_eq!(real_closure.bindings.len(), 1);
        let complete_binding: CallBindings = real_closure.bindings[0].value().clone();
        // Construct a closure where `caller` and `callee` are mounted, `unmounted`
        // is NOT mounted, and the single binding carries a non-Complete status.
        let mut partial_closure = real_closure;
        partial_closure.bindings = vec![ValueFlowInput::new(
            complete_binding,
            SemanticInputStatus::ExceededBudget {
                exceeded: SemanticBudgetExceeded::new(
                    SemanticBudgetDimension::OwnedTextBytes,
                    1,
                    2,
                ),
            },
        )];
        let frozen = provider.into_frozen_table(&partial_closure, &mut budget);
        assert!(
            !frozen.entries().contains_key(&unmounted_key),
            "into_frozen_table must exclude unmounted Phase-1 nominations"
        );
        assert!(
            frozen.complete_mounted_bindings().is_empty(),
            "non-Complete closure.bindings payload must not enter complete_mounted_bindings"
        );
        assert!(!frozen.is_complete_mounted_binding(
            caller.exact_identity(),
            CallSiteId::new(0),
            callee.exact_identity(),
        ));
    }

    #[test]
    #[hardwon(
        "#15452: select_ownership_procedure records Operational SemanticAnalysisPartial and marks execution-dependent even when the selection outcome is Complete if an operational read omission was captured"
    )]
    fn select_ownership_procedure_marks_operational_incompleteness_even_on_complete_outcome() {
        use crate::analyzer::i_analyzer::QueryReadIncomplete;
        use crate::analyzer::semantic::SemanticOutcome;
        use crate::analyzer::{AnalyzerConfig, AnalyzerQueryScope};
        use crate::structural::search::semantic::SemanticQueryContext;
        use crate::structural::search::tests::inline_project::InlineTestProject;
        use crate::structural::search::{CodeQueryDiagnosticCode, CodeQuerySemanticLimits};

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"complete-with-op-omission\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn simple(x: i64) -> i64 { x }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("materialize fixture")
            .available_value()
            .expect("complete fixture")
            .clone();
        let simple = artifact
            .procedures()
            .iter()
            .find(|proc| proc.locator().declaration().last_segment_name() == Some("simple"))
            .and_then(|proc| artifact.procedure_handle(proc.id()))
            .expect("simple exists");

        // Complete outcome WITH an operational read omission recorded during
        // selection MUST emit Operational(Budget) SemanticAnalysisPartial and
        // mark the context execution-dependent.
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let mut ctx =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let selected = ctx.select_ownership_procedure_with(&file, simple.clone(), |ws, base, _| {
            ws.analyzer()
                .record_query_incomplete(QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                        "injected operational observation on Complete",
                    ),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                });
            Ok(SemanticOutcome::Complete {
                value: base.clone(),
                work: SemanticWork::default(),
            })
        });
        assert!(selected.is_some());
        let diagnostics = ctx.take_diagnostics();
        assert!(
            diagnostics.iter().any(|diag| {
                diag.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && diag.incompleteness
                        == Incompleteness::Operational(DerivationExecutionCause::Budget)
            }),
            "Complete selection with operational read omission must emit Operational(Budget) SemanticAnalysisPartial: {diagnostics:#?}"
        );

        // Clean Complete selection emits no partial diagnostic.
        let mut clean_ctx =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let clean = clean_ctx.select_ownership_procedure(&file, simple);
        assert!(clean.is_some());
        let clean_diags = clean_ctx.take_diagnostics();
        assert!(
            !clean_diags
                .iter()
                .any(|diag| diag.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial),
            "clean Complete selection should not emit partial diagnostic: {clean_diags:#?}"
        );
    }
}
