//! Composition-only semantic oracle wrapper that consumes opt-in G3 admitted-pattern
//! relation deltas (`whole_value.field[k] -> binder`) with atomic `Values`-gap discharge.
//!
//! Plain [`WorkspaceSemanticOracle`] holds no opt-in fields or memos, so plain consumers
//! physically cannot observe or cache an admitted-pattern delta.

use std::collections::HashSet;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_semantic::analyzer::semantic::partial_flow::HeapSelector;
use brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::common::{
    Interruption, WorkStager,
};
use brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::value_flow::{
    GapDischargeVerdict, InertDropGlueMemo, LocalStoreBases, RelationProjectionHost,
    StrongUpdateStop, project_procedure_relations,
};

use crate::analyzer::languages::{AdmittedTupleBinding, SelectedTupleBinding, language_support};
use crate::analyzer::read_ledger::ReadKey;
use crate::analyzer::semantic::workspace_oracle::runtime_values::RuntimeKeyedReadResult;
use crate::analyzer::semantic::workspace_oracle::{ProcedureOpenness, WorkspaceSemanticOracle};
use crate::analyzer::semantic::{
    AccessPath, AccessPathRoot, AccessPathTail, AccessSelector, AdmittedPatternEventIndex,
    AdmittedPatternRelation, BindingOriginIndex, CallSiteHandle, GoPredeclaredBuiltin,
    GuardedPatternProjection, MemberReceiverFlow, MemoryLocationId, OracleCallContext,
    OracleLimits, PatternProjectionStep, ProcedureHandle, ProgramPointHandle, ProgramPointId,
    ProjectionOutcomeTag, ScopedSemanticLocator, SelectedPatternRelationDelta,
    SelectedPayloadProjection, SemanticCapability, SemanticEffect, SemanticGap, SemanticGapId,
    SemanticGapImpact, SemanticGapKind, SemanticGapSubject, SemanticOutcome, SemanticProviderError,
    SemanticRequest, SemanticValueKind, SemanticWork, StableDigest, ValueFlowEndpoint,
    ValueFlowOracle, ValueFlowSnapshot, ValueId, combine_projection_identities,
};
use crate::analyzer::semantic_model::CollectionFlowContract;
use crate::analyzer::usages::common::{
    QueryReadMemo, query_reentrant_memo_value, query_reentrant_request_local_memo_value,
};

type PatternDeltaMemoKey = (ProcedureHandle, Option<Box<str>>);

type PatternDeltaMemo = QueryReadMemo<
    PatternDeltaMemoKey,
    Result<SemanticOutcome<Arc<SelectedPatternRelationDelta>>, SemanticProviderError>,
>;

/// Request-scoped memo owned by [`brokk_bifrost_core::analyzer::outer_request::OuterRequest`].
///
/// Refused-reuse fills (such as cross-file type-alias formals) stay memoized
/// only for the lifetime of the enclosing outer request so relations and
/// openness observe one atomic delta within the request, while a later outer
/// request on the same [`AdmittedPatternSemanticOracle`] or its clone starts
/// with a fresh empty memo and can never observe stale refused-reuse entries.
struct RequestPatternDeltaMemo {
    memo: std::sync::Mutex<Option<Arc<PatternDeltaMemo>>>,
}

impl Default for RequestPatternDeltaMemo {
    fn default() -> Self {
        Self {
            memo: std::sync::Mutex::new(Some(Arc::new(QueryReadMemo::default()))),
        }
    }
}

impl brokk_bifrost_core::analyzer::outer_request::RequestResource for RequestPatternDeltaMemo {
    fn close(&self) {
        self.memo
            .lock()
            .expect("request pattern delta memo poisoned")
            .take();
    }
}

impl RequestPatternDeltaMemo {
    fn current() -> Option<Arc<PatternDeltaMemo>> {
        let resource = crate::analyzer::i_analyzer::current_outer_request()?
            .resource::<Self, std::convert::Infallible>(
                brokk_bifrost_core::analyzer::outer_request::RequestEntryKey::AdmittedPatternDeltas,
                || Ok(Arc::default()),
            )
            .ok()?;
        let guard = resource
            .memo
            .lock()
            .expect("request pattern delta memo poisoned");
        guard.as_ref().map(Arc::clone)
    }
}

/// Combined query-time projection summary for a composition discovery consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CombinedProjectionIdentity {
    /// Combined digest keying opt-in caches (`None` only when neither payload nor
    /// guarded-pattern admission examined this procedure).
    pub identity: Option<StableDigest>,
    /// Whether this procedure must bypass persisted stored partial flows and compute
    /// fresh flows from the opt-in snapshot. False when all guarded pattern candidates
    /// were rejected and payload projection is unaffected, while still preserving a
    /// non-`None` `identity` and replayed rejection reads.
    pub bypasses_stored_flows: bool,
}

/// Composition-only oracle wrapper over [`WorkspaceSemanticOracle`].
///
/// Scopes refused-reuse admitted-pattern deltas strictly to the enclosing
/// `OuterRequest` (with a reuse-checked fallback memo when called outside any
/// outer request) and delegates all plain/shared operations to `inner`. Plain
/// `WorkspaceSemanticOracle` never shares or reads these memos.
#[derive(Clone)]
pub struct AdmittedPatternSemanticOracle<'a> {
    inner: WorkspaceSemanticOracle<'a>,
    pattern_deltas: Arc<PatternDeltaMemo>,
}

impl<'a> AdmittedPatternSemanticOracle<'a> {
    pub fn new(inner: WorkspaceSemanticOracle<'a>) -> Self {
        Self {
            inner,
            pattern_deltas: Arc::new(QueryReadMemo::default()),
        }
    }

    pub fn inner(&self) -> &WorkspaceSemanticOracle<'a> {
        &self.inner
    }

    /// Memoized opt-in admitted-pattern delta for `procedure`.
    ///
    /// Procedures with no `guarded_pattern_projections()` return an empty delta with
    /// `identity = None` and zero work. Procedures with at least one candidate always
    /// capture and replay all admission reads (including all-rejected runs) and produce
    /// `identity = Some(...)` so opt-in caches never alias plain (`None`) products and
    /// subsequent pack activation invalidates cleanly.
    ///
    /// Inside an active `OuterRequest`, the memo is owned by that request via
    /// `query_reentrant_request_local_memo_value` so relations and openness share
    /// one atomic delta even for `refuse_read_reuse` type-alias formals without
    /// leaking refused-reuse entries into any subsequent request. Outside an
    /// `OuterRequest`, `query_reentrant_memo_value` never retains refused-reuse fills.
    pub fn admitted_pattern_delta(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<Arc<SelectedPatternRelationDelta>>, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        if procedure
            .semantics()
            .guarded_pattern_projections()
            .is_empty()
        {
            return Ok(SemanticOutcome::Complete {
                value: Arc::new(SelectedPatternRelationDelta::default()),
                work: SemanticWork::default(),
            });
        }
        let model_hash = self
            .inner
            .active_semantic_model_snapshot()
            .map(|snapshot| Box::<str>::from(snapshot.active_models().active_model_set_hash()));
        let key = (procedure.clone(), model_hash);
        let built = std::cell::Cell::new(false);
        let result = if let Some(request_memo) = RequestPatternDeltaMemo::current() {
            let guard = query_reentrant_request_local_memo_value(
                &request_memo,
                self.inner.workspace().analyzer(),
                &key,
                || {
                    built.set(true);
                    self.compute_admitted_pattern_delta(procedure, request)
                        .map(|outcome| outcome.map(Arc::new))
                },
                |result| matches!(result, Ok(SemanticOutcome::Complete { .. })),
            );
            (*guard).clone()?
        } else {
            let guard = query_reentrant_memo_value(
                &self.pattern_deltas,
                self.inner.workspace().analyzer(),
                &key,
                || {
                    built.set(true);
                    self.compute_admitted_pattern_delta(procedure, request)
                        .map(|outcome| outcome.map(Arc::new))
                },
                |result| matches!(result, Ok(SemanticOutcome::Complete { .. })),
            );
            (*guard).clone()?
        };
        if let SemanticOutcome::Complete { value, .. } = &result {
            let retained = value.retained_census();
            if retained != SemanticWork::default() && !request.budget.has_replay_holder(value) {
                if !built.get()
                    && let Err(exceeded) = request.budget.admit(retained)
                {
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: SemanticWork::default(),
                    });
                }
                request.budget.track_replay_holder(value, retained);
            }
        }
        Ok(if built.get() {
            result
        } else {
            result
                .completed_replay()
                .expect("retained admitted-pattern delta is complete")
        })
    }

    /// Combined identity and stored-flow bypass decision for composition caches.
    ///
    /// Never early-returns on non-complete payload states: every payload state
    /// (`Complete`, `Unknown`, `Unsupported`, `Unproven`, `Ambiguous`,
    /// `Cancelled`, `ExceededBudget`) folds in the pattern-delta component
    /// through [`combine_projection_identities`] under a distinct tagged domain,
    /// ensuring all-rejected receipt replay runs even under an `Unknown` payload
    /// and opt-in keys never collide with plain keys.
    pub fn combined_projection_identity(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<CombinedProjectionIdentity>, SemanticProviderError> {
        let payload = self.inner.payload_projection_identity(procedure, request)?;
        let payload_tag = ProjectionOutcomeTag::of(&payload);
        let payload_id = payload.available_value().copied().flatten();
        let pattern = self.admitted_pattern_delta(procedure, request)?;
        let pattern_tag = ProjectionOutcomeTag::of(&pattern);
        let pattern_delta = pattern.available_value();
        let pattern_id = pattern_delta.and_then(|delta| delta.identity);
        let work = payload.work().conservative_add(pattern.work());
        let combined = CombinedProjectionIdentity {
            identity: combine_projection_identities(
                payload_tag,
                payload_id,
                pattern_tag,
                pattern_id,
            ),
            bypasses_stored_flows: payload_id.is_some()
                || payload_tag != ProjectionOutcomeTag::Complete
                || pattern_delta.is_some_and(|delta| delta.has_effects())
                || pattern_tag != ProjectionOutcomeTag::Complete,
        };
        Ok(match (payload, pattern) {
            (SemanticOutcome::Cancelled { .. }, _) | (_, SemanticOutcome::Cancelled { .. }) => {
                SemanticOutcome::Cancelled {
                    partial: Some(combined),
                    work,
                }
            }
            (SemanticOutcome::ExceededBudget { exceeded, .. }, _)
            | (_, SemanticOutcome::ExceededBudget { exceeded, .. }) => {
                SemanticOutcome::ExceededBudget {
                    partial: Some(combined),
                    exceeded,
                    work,
                }
            }
            (SemanticOutcome::Unsupported { capability, .. }, _)
            | (_, SemanticOutcome::Unsupported { capability, .. }) => {
                SemanticOutcome::Unsupported {
                    capability,
                    partial: Some(combined),
                    work,
                }
            }
            (SemanticOutcome::Unknown { .. }, _) | (_, SemanticOutcome::Unknown { .. }) => {
                SemanticOutcome::Unknown {
                    partial: Some(combined),
                    work,
                }
            }
            (SemanticOutcome::Unproven { .. }, _) | (_, SemanticOutcome::Unproven { .. }) => {
                SemanticOutcome::Unproven {
                    partial: combined,
                    work,
                }
            }
            (SemanticOutcome::Ambiguous { .. }, _) | (_, SemanticOutcome::Ambiguous { .. }) => {
                SemanticOutcome::Ambiguous {
                    candidates: combined,
                    work,
                }
            }
            (SemanticOutcome::Complete { .. }, SemanticOutcome::Complete { .. }) => {
                SemanticOutcome::Complete {
                    value: combined,
                    work,
                }
            }
        })
    }

    /// Opt-in procedure relations with atomic admitted-pattern `MemoryLoad` replacement
    /// and linked `Values`-gap discharge.
    pub fn procedure_relations(
        &self,
        procedure: &ProcedureHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError> {
        let judged = request.judged(|request| {
            project_procedure_relations(self, procedure, context, *self.inner.limits(), request)
        });
        self.inner.join_judged(judged)
    }

    /// Opt-in procedure openness sharing the exact same memoized admitted-pattern delta.
    pub fn procedure_openness(
        &self,
        procedure: &ProcedureHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ProcedureOpenness>, SemanticProviderError> {
        super::value_flow::procedure_openness_for_host(self, procedure, context, request)
    }

    fn compute_admitted_pattern_delta(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<SelectedPatternRelationDelta>, SemanticProviderError> {
        self.inner
            .workspace()
            .analyzer()
            .record_read(ReadKey::semantic_artifact(procedure.artifact().key()));
        let active_models = self.inner.active_semantic_models();
        let candidates = procedure.semantics().guarded_pattern_projections();
        let mut digest = CanonicalHasher::new(b"rust-admitted-pattern-delta:v1");
        digest.value(procedure.artifact().key().fingerprint().as_bytes());
        match active_models {
            Some(models) => {
                digest.value(b"models:some");
                digest.value(models.active_model_set_hash().as_bytes());
            }
            None => digest.value(b"models:none"),
        }
        let Some(support) = language_support(procedure.artifact().key().language().language())
        else {
            digest.value(b"language:unsupported");
            return Ok(SemanticOutcome::Complete {
                value: SelectedPatternRelationDelta {
                    identity: Some(StableDigest::from_array(digest.finish())),
                    entries: Box::default(),
                    limitations: Box::default(),
                },
                work: SemanticWork::default(),
            });
        };

        let mut entries = Vec::new();
        let mut limitations: Vec<Box<str>> = Vec::new();
        let mut work = SemanticWork::default();

        for candidate in candidates {
            if request.cancellation.is_cancelled() {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                });
            }
            work.nested_entries = work.nested_entries.saturating_add(1);
            let Some(projection) =
                self.inner
                    .selected_pattern_projection_at(procedure, candidate.ordinal, request)?
            else {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                });
            };
            // Always replay every candidate's captured admission reads (including
            // all-rejected runs) into the memo receipt so ReadLedger invalidates
            // cleanly when packs or declarations later change.
            projection.replay_reads(self.inner.workspace());
            digest.value(&candidate.ordinal.to_le_bytes());

            match &projection.binding {
                SelectedTupleBinding::Admitted(binding) => {
                    match build_admitted_entry(
                        support,
                        procedure,
                        candidate,
                        binding,
                        StableDigest::from_array(*projection.receipt_id().as_bytes()),
                    ) {
                        Ok(entry) => {
                            digest.value(b"admitted");
                            digest.value(&entry.index.point.get().to_le_bytes());
                            digest.value(&entry.index.placeholder_event.to_le_bytes());
                            digest.value(&(entry.gap.index() as u64).to_le_bytes());
                            if let Some(payload_gap) = entry.payload_gap {
                                digest.value(b"payload-gap:some");
                                digest.value(&(payload_gap.index() as u64).to_le_bytes());
                            } else {
                                digest.value(b"payload-gap:none");
                            }
                            digest.value(entry.field_id.as_bytes());
                            digest.value(entry.pack_digest.as_bytes());
                            digest.value(entry.record_id.as_bytes());
                            digest.value(entry.selected_constructor.as_bytes());
                            digest.value(entry.receipt_digest.as_bytes());
                            entries.push(entry);
                        }
                        Err(reason) => {
                            digest.value(b"rejected:contract");
                            digest.value(reason.as_bytes());
                        }
                    }
                }
                SelectedTupleBinding::Rejected { reason, .. } => {
                    digest.value(b"rejected");
                    digest.value(reason.as_bytes());
                }
                SelectedTupleBinding::Unavailable(cause) => {
                    digest.value(b"unavailable");
                    digest.value(cause.reason().as_bytes());
                    limitations.push(cause.reason().into());
                }
                SelectedTupleBinding::Observed(_) => {
                    digest.value(b"rejected:observed");
                }
            }
        }

        entries.sort_by_key(|entry| (entry.index.point, entry.index.placeholder_event));
        // Fail closed if two candidates ever targeted the same placeholder event or gap.
        let mut seen_events = HashSet::new();
        let mut seen_gaps = HashSet::new();
        let mut conflicting_events = HashSet::new();
        let mut conflicting_gaps = HashSet::new();
        for entry in &entries {
            if !seen_events.insert((entry.index.point, entry.index.placeholder_event)) {
                conflicting_events.insert((entry.index.point, entry.index.placeholder_event));
            }
            if !seen_gaps.insert(entry.gap) {
                conflicting_gaps.insert(entry.gap);
            }
        }
        if !conflicting_events.is_empty() || !conflicting_gaps.is_empty() {
            entries.retain(|entry| {
                !conflicting_events.contains(&(entry.index.point, entry.index.placeholder_event))
                    && !conflicting_gaps.contains(&entry.gap)
            });
            let reason = "conflicting admitted pattern placeholder or gap";
            digest.value(b"conflict");
            limitations.push(reason.into());
        }

        let delta = SelectedPatternRelationDelta {
            identity: Some(StableDigest::from_array(digest.finish())),
            entries: entries.into_boxed_slice(),
            limitations: limitations.into_boxed_slice(),
        };
        request.budget.charge_work(work);
        let retained = delta.retained_census();
        if let Err(exceeded) = request.budget.admit(retained) {
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work,
            });
        }
        work = work.conservative_add(retained);
        Ok(SemanticOutcome::Complete { value: delta, work })
    }
}

fn build_admitted_entry(
    support: &dyn crate::analyzer::languages::LanguageSupport,
    procedure: &ProcedureHandle,
    candidate: &GuardedPatternProjection,
    binding: &AdmittedTupleBinding,
    receipt_digest: StableDigest,
) -> Result<AdmittedPatternRelation, &'static str> {
    let semantics = procedure.semantics();
    let Some(gap_id) = candidate.gap else {
        return Err("candidate has no linked Values gap");
    };
    let Some(gap) = semantics.gaps().get(gap_id.index()) else {
        return Err("candidate linked gap is missing");
    };
    if gap.id != gap_id
        || gap.point != candidate.point
        || gap.subject != SemanticGapSubject::Value(candidate.binder)
        || gap.capability != SemanticCapability::Values
        || gap.kind != SemanticGapKind::Unsupported
        || !gap.impacts.contains(SemanticGapImpact::ValueFlow)
    {
        return Err("candidate linked gap failed contract check");
    }
    let Some(point) = semantics.point(candidate.point) else {
        return Err("candidate program point is missing");
    };
    if !point
        .events
        .iter()
        .any(|event| matches!(event.effect, SemanticEffect::Gap { gap: id } if id == gap_id))
    {
        return Err("candidate point lacks linked gap event");
    }
    let mut placeholders = point
        .events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            let SemanticEffect::Assignment { target, value } = event.effect else {
                return None;
            };
            (target == candidate.binder
                && semantics
                    .value(value)
                    .is_some_and(|row| matches!(row.kind, SemanticValueKind::Temporary)))
            .then_some(index)
        });
    let Some(placeholder) = placeholders.next() else {
        return Err("candidate binder placeholder assignment is missing");
    };
    if placeholders.next().is_some() {
        return Err("candidate binder has multiple placeholder assignments");
    }
    let placeholder_event =
        u32::try_from(placeholder).map_err(|_| "placeholder event index overflow")?;
    let Some(HeapSelector::Field(member)) = support.summary_endpoint_projection_selector(
        semantics.locator(),
        &PatternProjectionStep::Tuple(binding.ordinal),
    ) else {
        return Err("language has no canonical tuple field selector");
    };
    let scoped = ScopedSemanticLocator::new(Arc::clone(procedure.artifact()), member)
        .map_err(|_| "invalid scoped field locator")?;
    let whole = procedure
        .value_handle(candidate.whole_value)
        .ok_or("candidate whole value is missing")?;
    let root = match ValueFlowEndpoint::for_value(whole) {
        ValueFlowEndpoint::Value(value) => AccessPathRoot::Value(value),
        ValueFlowEndpoint::Port(port) => AccessPathRoot::ProcedurePort(port),
        ValueFlowEndpoint::Location(_) => return Err("whole value cannot be a heap location"),
    };
    let path = AccessPath::bounded(
        root,
        vec![AccessSelector::Field(scoped)],
        AccessPathTail::Exact,
        Default::default(),
    )
    .map_err(|_| "invalid admitted tuple field access path")?;
    let source =
        ValueFlowEndpoint::for_path(path).map_err(|_| "invalid admitted tuple field endpoint")?;
    let binder = procedure
        .value_handle(candidate.binder)
        .ok_or("candidate binder value is missing")?;
    let target = ValueFlowEndpoint::for_value(binder);
    let pack_digest = binding
        .reads
        .selected_pack_digest
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or("admission has no pack digest")?;
    let record_id = binding
        .reads
        .selected_record_id
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or("admission has no declaration record id")?;
    let selected_constructor = binding
        .reads
        .selected_constructor
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or("admission has no selected constructor")?;
    if binding.field_id.is_empty() {
        return Err("admission has no tuple field id");
    }
    Ok(AdmittedPatternRelation {
        index: AdmittedPatternEventIndex {
            point: candidate.point,
            placeholder_event,
            candidate_ordinal: candidate.ordinal,
        },
        gap: gap_id,
        payload_gap: brokk_bifrost_semantic::analyzer::semantic::pattern_placeholder_payload_gap(
            procedure,
            candidate.point,
            candidate.binder,
        ),
        source,
        target,
        receipt_digest,
        field_id: binding.field_id.as_str().into(),
        pack_digest: pack_digest.into(),
        record_id: record_id.into(),
        selected_constructor: selected_constructor.into(),
    })
}

impl RelationProjectionHost for AdmittedPatternSemanticOracle<'_> {
    fn selected_payload_projection(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<SelectedPayloadProjection>, SemanticProviderError> {
        RelationProjectionHost::selected_payload_projection(&self.inner, procedure, request)
    }

    fn selected_pattern_relation_delta(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<SelectedPatternRelationDelta>, SemanticProviderError> {
        Ok(self
            .admitted_pattern_delta(procedure, request)?
            .map(|delta| delta.as_ref().clone()))
    }

    fn member_receiver_flow(
        &self,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        place: Option<ValueFlowEndpoint>,
        request: &mut SemanticRequest<'_>,
        limits: OracleLimits,
    ) -> Result<SemanticOutcome<MemberReceiverFlow>, SemanticProviderError> {
        self.inner
            .member_receiver_flow(call, context, place, request, limits)
    }

    fn runtime_refinements(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<RuntimeKeyedReadResult>, SemanticProviderError> {
        self.inner.runtime_refinements(procedure, request)
    }

    fn go_builtin_scope_absent(
        &self,
        procedure: &ProcedureHandle,
        builtin: GoPredeclaredBuiltin,
        limit: usize,
        staged: &mut WorkStager,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<bool, Interruption> {
        self.inner
            .go_builtin_scope_absent(procedure, builtin, limit, staged, cancellation)
    }

    fn refuted_catch_bindings(
        &self,
        procedure: &ProcedureHandle,
        request: &SemanticRequest<'_>,
    ) -> Result<HashSet<(ProgramPointId, usize)>, SemanticProviderError> {
        self.inner.refuted_catch_bindings(procedure, request)
    }

    fn canonical_index_identity_discharged(
        &self,
        procedure: &ProcedureHandle,
        context: &OracleCallContext,
        gap: &SemanticGap,
        bases: &LocalStoreBases,
        staged: &mut WorkStager,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<bool, StrongUpdateStop> {
        self.inner.canonical_index_identity_discharged(
            procedure,
            context,
            gap,
            bases,
            staged,
            cancellation,
        )
    }

    fn external_constant_field_read_discharged(
        &self,
        gap: &SemanticGap,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<GapDischargeVerdict, SemanticProviderError> {
        self.inner
            .external_constant_field_read_discharged(gap, procedure, request)
    }

    fn cleanup_member_discharged(
        &self,
        key: crate::analyzer::semantic::GapKey,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<GapDischargeVerdict, SemanticProviderError> {
        self.inner
            .cleanup_member_discharged(key, procedure, request)
    }

    fn inert_drop_glue_discharged(
        &self,
        gap: &SemanticGap,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
        inert: &mut Option<InertDropGlueMemo>,
    ) -> Result<GapDischargeVerdict, SemanticProviderError> {
        self.inner
            .inert_drop_glue_discharged(gap, procedure, request, inert)
    }

    fn residual_conversion_discharged(
        &self,
        gap: &SemanticGap,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<GapDischargeVerdict, SemanticProviderError> {
        self.inner
            .residual_conversion_discharged(gap, procedure, request)
    }

    fn may_have_complete_collection_flow_contracts(&self) -> bool {
        self.inner.may_have_complete_collection_flow_contracts()
    }

    fn constructed_class(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Box<str>>, SemanticProviderError> {
        self.inner.constructed_class(call, request)
    }

    fn collection_flow_contract(
        &self,
        call: &CallSiteHandle,
        receiver_class: &str,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Arc<CollectionFlowContract>>, SemanticProviderError> {
        self.inner
            .collection_flow_contract(call, receiver_class, request)
    }

    fn selected_value_discharged(
        &self,
        gap: &SemanticGap,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
        proven: &mut Option<Vec<SemanticGapId>>,
    ) -> Result<GapDischargeVerdict, SemanticProviderError> {
        self.inner
            .selected_value_discharged(gap, procedure, request, proven)
    }

    fn resolved_member_identity_discharged(
        &self,
        gap: &SemanticGap,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
        proven: &mut Option<Vec<SemanticGapId>>,
    ) -> Result<GapDischargeVerdict, SemanticProviderError> {
        self.inner
            .resolved_member_identity_discharged(gap, procedure, request, proven)
    }

    fn allocation_lifetime_discharged(
        &self,
        gap: &SemanticGap,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
        proven: &mut Option<Vec<SemanticGapId>>,
    ) -> Result<GapDischargeVerdict, SemanticProviderError> {
        self.inner
            .allocation_lifetime_discharged(gap, procedure, request, proven)
    }

    fn store_holds_strong_update(
        &self,
        procedure: &ProcedureHandle,
        context: &OracleCallContext,
        point: &ProgramPointHandle,
        event_index: usize,
        location: MemoryLocationId,
        stored: ValueId,
        bases: &LocalStoreBases,
        binding_origins: Option<&BindingOriginIndex>,
        staged: &mut WorkStager,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<bool, StrongUpdateStop> {
        self.inner.store_holds_strong_update(
            procedure,
            context,
            point,
            event_index,
            location,
            stored,
            bases,
            binding_origins,
            staged,
            cancellation,
        )
    }
}
