//! Exact, location-first workspace dispatch and candidate materialization.
//!
//! Control-flow stitching consumes the workspace-oracle facade; it does not
//! reach into the usage-graph dispatch resolver directly.

use crate::analyzer::common::language_for_file;
use crate::analyzer::derivation_host::read_frame::OperationReadFrame;
use crate::analyzer::usages::get_definition::{
    ExternalClassCallResolver, independent_external_class_call_identity,
};

use crate::analyzer::semantic::oracle::dispatch::{
    UnmaterializedExternalTargetEngineExt, boundary_coverage_limit,
};
use crate::analyzer::semantic::workspace_oracle::value_flow::{GapDischargeVerdict, InertDropRole};

use crate::analyzer::languages::language_support_for_hook;

use crate::analyzer::semantic::completeness_reason_bytes;

use crate::analyzer::semantic::type_flow::DispatchHintProof;

use crate::analyzer::semantic::workspace_oracle::WorkspaceSemanticOracle;

use crate::analyzer::semantic::AbstractObjectIdentity;
use crate::analyzer::semantic::AllocationKind;
use crate::analyzer::semantic::ArgumentCallableProvenance;
use crate::analyzer::semantic::CallArgumentEndpoint;
use crate::analyzer::semantic::CallBinding;
use crate::analyzer::semantic::CallSiteHandle;
use crate::analyzer::semantic::CallableReferenceKind;
use crate::analyzer::semantic::CallableTarget;
use crate::analyzer::semantic::CallableTargetResolution;
use crate::analyzer::semantic::CallerReceiverBinding;
use crate::analyzer::semantic::CancellationToken;
use crate::analyzer::semantic::CandidateCoverage;
use crate::analyzer::semantic::DeclarationLocator;
use crate::analyzer::semantic::DeclarationSegment;
use crate::analyzer::semantic::DeclarationSegmentKind;
use crate::analyzer::semantic::DispatchBoundary;
use crate::analyzer::semantic::DispatchBoundaryKind;
use crate::analyzer::semantic::DispatchBoundaryPartialCause;
use crate::analyzer::semantic::DispatchCandidate;
use crate::analyzer::semantic::DispatchExtensibility;
use crate::analyzer::semantic::DispatchOracle;
use crate::analyzer::semantic::DispatchResult;
use crate::analyzer::semantic::EvidenceCompleteness;
use crate::analyzer::semantic::EvidenceHandle;
use crate::analyzer::semantic::ExactExternalProcedureTarget;
use crate::analyzer::semantic::HeapOracle;
use crate::analyzer::semantic::MemberDeclaration;
use crate::analyzer::semantic::MemoryLocationKind;
use crate::analyzer::semantic::ObjectCardinality;
use crate::analyzer::semantic::ObservationPhase;
use crate::analyzer::semantic::OracleCallContext;
use crate::analyzer::semantic::OracleLimits;
use crate::analyzer::semantic::OracleRelationArena;
use crate::analyzer::semantic::OracleRelationId;
use crate::analyzer::semantic::OracleRelationOwner;
use crate::analyzer::semantic::OracleRelationRecord;
use crate::analyzer::semantic::OracleRelationSubject;
use crate::analyzer::semantic::ProcedureHandle;
use crate::analyzer::semantic::ProcedureKind;
use crate::analyzer::semantic::ProcedurePortKind;
use crate::analyzer::semantic::ProofStatus;
use crate::analyzer::semantic::ReturnedCallableProvenance;
use crate::analyzer::semantic::SemanticArtifact;
use crate::analyzer::semantic::SemanticBudgetDimension;
use crate::analyzer::semantic::SemanticBudgetExceeded;
use crate::analyzer::semantic::SemanticCallSite;
use crate::analyzer::semantic::SemanticCapability;
use crate::analyzer::semantic::SemanticEffect;
use crate::analyzer::semantic::SemanticGap;
use crate::analyzer::semantic::SemanticGapImpact;
use crate::analyzer::semantic::SemanticGapImpacts;
use crate::analyzer::semantic::SemanticGapKind;
use crate::analyzer::semantic::SemanticGapSubject;
use crate::analyzer::semantic::SemanticLanguage;
use crate::analyzer::semantic::SemanticLocator;
use crate::analyzer::semantic::SemanticOutcome;
use crate::analyzer::semantic::SemanticProviderError;
use crate::analyzer::semantic::SemanticRequest;
use crate::analyzer::semantic::SemanticRole;
use crate::analyzer::semantic::SemanticWork;
use crate::analyzer::semantic::SourceSiteKind;
use crate::analyzer::semantic::StablePackageValueProvenance;
use crate::analyzer::semantic::UnmaterializedExternalTarget;
use crate::analyzer::semantic::UnmodeledCallbackProvenance;
use crate::analyzer::semantic::ValueAtPoint;
use crate::analyzer::semantic::ValueFlowOracle;
use crate::analyzer::semantic::WorkspaceMountId;
use crate::analyzer::semantic::WorkspaceRelativePath;
use crate::analyzer::semantic::split_canonical_qualified_callee;
use crate::analyzer::semantic::unmaterialized_external_mount;
use crate::analyzer::semantic::unmaterialized_external_path;

use crate::analyzer::semantic_model::CompiledProcedureSummary;
use crate::analyzer::semantic_model::Completeness;
use crate::analyzer::semantic_model::ProcedureSummaryApplicability;
use crate::analyzer::semantic_model::ProcedureSummaryMatch;
use crate::analyzer::semantic_model::ProcedureSummaryMemberKey;
use crate::analyzer::semantic_model::SemanticModelCompleteness;
use crate::analyzer::semantic_model::SemanticModelMatchDisposition;
use crate::analyzer::semantic_model::SemanticModelSymbolKind;
use crate::analyzer::semantic_model::TypeRef;
use crate::analyzer::semantic_model::target_needs_override_claim;
use crate::analyzer::semantic_model::{
    activated_procedure_summary_flow_claims_agree, compiled_summary_has_callee_dependencies,
};

use crate::analyzer::structural::resolution::BoundaryStatus;
use crate::analyzer::structural::resolution::MethodFamilyRelation;

use crate::analyzer::usages::call_relations::PrefetchedCallFile;

use crate::analyzer::usages::get_definition::BoundedResolution;
use crate::analyzer::usages::get_definition::CallApplicationKind;
use crate::analyzer::usages::get_definition::DefinitionLookupStatus;
use crate::analyzer::usages::get_definition::DispatchQuality;
use crate::analyzer::usages::get_definition::ExactExternalCallProof;
use crate::analyzer::usages::get_definition::dispatch_quality_for_status;
use crate::analyzer::usages::get_definition::parse_tree_for_language;

use crate::analyzer::usages::CallDispatchBoundaryKind;
use crate::analyzer::usages::CallDispatchLookup;
use crate::analyzer::usages::CallDispatchSession;
use crate::analyzer::usages::CallDispatchTarget;
use crate::analyzer::usages::CallRelationService;
use crate::analyzer::usages::ExternalMemberFamilyStatus;
use crate::analyzer::usages::UsageProof;
use crate::analyzer::usages::call_dispatch_equivalence_source;

use crate::analyzer::AnalyzerQueryScope;
use crate::analyzer::QueryScope;

use crate::analyzer::CodeUnit;
use crate::analyzer::CodeUnitType;
use crate::analyzer::IAnalyzer;
use crate::analyzer::Language;
use crate::analyzer::LanguageDialect;
use crate::analyzer::ProjectFile;
use crate::analyzer::Range;
use crate::analyzer::WorkspaceAnalyzer;

use crate::hash::HashMap;
use crate::hash::HashSet;

use brokk_bifrost_jvm::realm::JvmExternalMemberIdentity;
use brokk_bifrost_jvm::realm::JvmReceiverSemantics;

pub use brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::dispatch::*;

use brokk_bifrost_core::analyzer::reuse_verdict::Judged;
use brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxStop;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::cmp::Ordering;

use std::collections::VecDeque;

use std::sync::Arc;
use std::sync::Mutex;

/// Source-scoped callable identity used only while resolving dispatch. The
/// location-first resolver may return both a C/C++ declaration and a related
/// body, but the oracle never manufactures equivalents from a workspace-global
/// FQN: external linkage does not identify one link unit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CallableDefinitionIdentity {
    kind: CodeUnitType,
    fq_name: String,
    signature: Option<String>,
    source_scope: Option<ProjectFile>,
}

impl CallableDefinitionIdentity {
    fn of(analyzer: &dyn IAnalyzer, definition: &CodeUnit) -> Self {
        Self::with_source_scope(
            definition,
            call_dispatch_equivalence_source(analyzer, definition),
        )
    }

    pub(in crate::analyzer::semantic) fn with_source_scope(
        definition: &CodeUnit,
        source_scope: Option<ProjectFile>,
    ) -> Self {
        Self {
            kind: definition.kind(),
            fq_name: definition.fq_name(),
            signature: definition.signature().map(str::to_owned),
            source_scope,
        }
    }
}

#[doc(hidden)]
pub fn dispatch_target_groups(
    analyzer: &dyn IAnalyzer,
    targets: Vec<CallDispatchTarget>,
) -> Vec<DispatchTargetGroup> {
    let mut groups = Vec::<DispatchTargetGroup>::new();
    let mut index = HashMap::<CallableDefinitionIdentity, usize>::default();
    for target in targets {
        let identity = CallableDefinitionIdentity::of(analyzer, &target.definition);
        if let Some(group) = index
            .get(&identity)
            .and_then(|group| groups.get_mut(*group))
        {
            if target.definition < group.representative {
                group.representative = target.definition;
            }
            if target.proof == UsageProof::Proven {
                group.proof = ProofStatus::Proven;
                group.completeness = EvidenceCompleteness::Complete;
            }
            if group.native_incomplete_source_reason.as_deref()
                != target.native_incomplete_source_reason.as_deref()
            {
                group.native_incomplete_source_reason = None;
            }
            continue;
        }
        index.insert(identity, groups.len());
        groups.push(DispatchTargetGroup {
            representative: target.definition,
            proof: proof_from_usage(target.proof),
            completeness: completeness_from_usage(target.proof),
            receiver_hint: false,
            implementor_identity_partial: false,
            native_incomplete_source_reason: target.native_incomplete_source_reason,
        });
    }
    groups
}

#[doc(hidden)]
pub struct PreparedCallDispatch {
    #[doc(hidden)]
    pub lookup: CallDispatchLookup,
}

fn field_callable_may_apply(lookup: &CallDispatchLookup, call: &SemanticCallSite) -> bool {
    let exact_callable_lookup = lookup.status == Some(DefinitionLookupStatus::Resolved)
        && matches!(lookup.targets.as_slice(), [target]
            if target.proof == UsageProof::Proven && target.definition.is_callable())
        && lookup.boundaries.is_empty()
        && !lookup.truncated
        && !lookup.budget_exhausted;
    !lookup.cancelled
        && !exact_callable_lookup
        && !matches!(call.declared_targets, CallableTargetResolution::Proven(_))
        && (lookup
            .targets
            .iter()
            .any(|target| target.definition.is_field())
            || matches!(
                lookup.call_application,
                CallApplicationKind::Unknown | CallApplicationKind::ReceiverBindingUnknown
            ))
}

struct DispatchSourceAuthority {
    family: bool,
    field_callable: bool,
    js_ts_module_root: Option<Option<(String, String)>>,
}

/// Byte-bounded provider-local prepared syntax keyed by artifact content identity.
///
/// The pool shares only the immutable caller source and its parsed syntax.
/// Every call still performs its own resolver work, consumes its own remaining
/// budget, and returns the ordinary workspace-oracle outcome. A source parse
/// whose charge rolls back remains absent from the prepared session, so a
/// later call must parse and pay for it again.
#[doc(hidden)]
pub struct PreparedWorkspaceDispatchPool<'a> {
    oracle: WorkspaceSemanticOracle<'a>,
    cpp_batch_loss: crate::analyzer::usages::call_relations::CppDispatchBatchLoss,
    #[doc(hidden)]
    pub sessions: Cache<StableDigest, (u32, Arc<PreparedWorkspaceDispatchPoolEntry>)>,
    expected: Cache<StableDigest, Vec<Range>>,
    prefetched: Mutex<
        HashMap<
            ProjectFile,
            (
                PrefetchedCallFile,
                Arc<crate::analyzer::usages::common::QueryMemoReads>,
            ),
        >,
    >,
}

#[doc(hidden)]
pub struct PreparedWorkspaceDispatchPoolEntry {
    artifact: crate::analyzer::semantic::service::CachedSemanticArtifact,
    /// Exact syntax and the definition state lent with it, taken and
    /// returned as one unit.
    source: Mutex<
        Option<(
            CallDispatchSession,
            crate::analyzer::usages::get_definition::DefinitionLanguageCarry,
        )>,
    >,
    reads: Mutex<Option<Arc<crate::analyzer::usages::common::RequestReadState>>>,
}

impl<'a> PreparedWorkspaceDispatchPool<'a> {
    /// Resolve only native forward answers for the reverse inventory. Artifact
    /// materialization and all semantic projection stay on the demanding thread.
    #[doc(hidden)]
    pub fn prefetch_callers(
        &self,
        sites: &[crate::analyzer::usages::CallSite],
        request: &SemanticRequest<'_>,
    ) -> Result<(), SemanticProviderError> {
        if request.stop_observed()
            || request.cancellation.is_cancelled()
            || request.cancellation.soft_deadline_passed()
        {
            self.discard_prefetched();
            return Ok(());
        }
        // The prefetch is one language's native operation, so ask the supports
        // that own the submitted sites. A language without a selected native
        // reverse operation answers nothing and stays on the demand path.
        let semantic_model_input = self.oracle.semantic_model_input().clone();
        let languages = sites
            .iter()
            .map(|site| site.file.language())
            .collect::<HashSet<_>>();
        let mut answers = HashMap::default();
        for language in languages {
            let Some(support) =
                language_support_for_hook(language, "prefetch_reverse_call_targets")
            else {
                continue;
            };
            let (result, reads) = crate::analyzer::usages::common::capture_memo_reads(
                crate::analyzer::usages::common::QueryMemoOwner::DispatchPrefetch,
                self.oracle.workspace.analyzer(),
                || {
                    self.oracle.active_semantic_models();
                    support.prefetch_reverse_call_targets(
                        self.oracle.workspace,
                        sites,
                        request.cancellation,
                        semantic_model_input.clone(),
                    )
                },
            );
            let Some(result) = result else {
                continue;
            };
            let result =
                result.map_err(|error| SemanticProviderError::internal(error.to_string()))?;
            let Some(reads) = reads.admitted() else {
                continue;
            };
            let reads = Arc::new(reads);
            answers.extend(
                result
                    .into_iter()
                    .map(|(file, value)| (file, (value, Arc::clone(&reads)))),
            );
        }
        if crate::profiling::enabled() {
            let prefetched = answers
                .values()
                .map(|(file, _)| file.outcomes.len())
                .sum::<usize>();
            crate::profiling::note(format!(
                "taint.compose.callers.prefetch retained={} prefetched={prefetched}",
                sites.len()
            ));
        }
        self.prefetched
            .lock()
            .expect("caller prefetch lock")
            .extend(answers);
        Ok(())
    }

    #[doc(hidden)]
    pub fn discard_prefetched(&self) {
        self.prefetched
            .lock()
            .expect("caller prefetch lock")
            .clear();
        for (_, (_, entry)) in self.sessions.iter() {
            if let Some((source, _)) = entry.source.lock().expect("prepared source lock").as_mut() {
                source.discard_prefetched();
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn weights_without_carry_for_test(&self) -> Vec<(u32, u64)> {
        self.sessions.run_pending_tasks();
        self.sessions
            .iter()
            .map(|(_, (weight, entry))| {
                let source = entry.source.lock().expect("prepared source lock");
                let (low_level, _) = source.as_ref().expect("ready source");
                let without_carry =
                    crate::analyzer::semantic::semantic_artifact_retained_bytes(&entry.artifact)
                        .saturating_add(low_level.retained_bytes() as u64)
                        .saturating_add(
                            std::mem::size_of::<PreparedWorkspaceDispatchPoolEntry>() as u64
                        );
                (weight, without_carry)
            })
            .collect()
    }

    /// Estimated artifact bytes pinned by ready prepared sessions.
    #[doc(hidden)]
    pub fn artifact_bytes(&self) -> u64 {
        self.sessions.run_pending_tasks();
        let mut census = ArtifactRetentionCensus::default();
        for (_, (_, entry)) in self.sessions.iter() {
            census.artifact(&entry.artifact);
        }
        census.artifact_bytes()
    }

    /// Announce calls this pool will be asked to resolve.
    ///
    /// Nothing is resolved or charged here. The next call of the same
    /// artifact whose resolution reaches the source resolver resolves the
    /// announced calls' callee ranges in its own batch, and each announced
    /// call later reads its outcome from the session and pays only its own
    /// post-resolution work. An announced call that is never resolved costs
    /// its share of that batch and nothing else.
    #[doc(hidden)]
    pub fn expect_calls<'c>(&self, calls: impl IntoIterator<Item = &'c CallSiteHandle>) {
        let mut expected = HashMap::<StableDigest, Vec<Range>>::default();
        for call in calls {
            let Ok(range) = exact_call_range(call) else {
                continue;
            };
            expected
                .entry(call.procedure().artifact().key().fingerprint())
                .or_default()
                .push(range);
        }
        for (key, ranges) in expected {
            let mut pending = self.expected.get(&key).unwrap_or_default();
            pending.extend(ranges);
            self.expected.insert(key, pending);
        }
    }

    /// Resolve a contextual callback with the same paid caller-source pool.
    /// Contextual answers are not memoized: each binding and capture proof is
    /// re-established against the supplied exact suffix and request budget.
    #[doc(hidden)]
    pub fn resolve_call_in_context(
        &self,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        self.oracle
            .resolve_contextual_call(call, context, request, |call, request| {
                self.resolve_call(call, request)
            })
    }

    /// Resolve one call through the prepared session for its exact artifact
    /// allocation. The verdict joins the captures open on this thread; a
    /// caller with its own capture uses [`Self::resolve_call_judged`].
    #[doc(hidden)]
    pub fn resolve_call(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        self.oracle
            .join_judged(self.resolve_call_judged(call, request))
    }

    /// [`Self::resolve_call`] with the verdict of the stops it observed.
    #[doc(hidden)]
    pub fn resolve_call_judged(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Judged<Result<SemanticOutcome<DispatchResult>, SemanticProviderError>> {
        request.judged(|request| self.resolve_prepared_call(call, request))
    }

    fn resolve_prepared_call(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        if request.stop_observed()
            || request.cancellation.is_cancelled()
            || request.cancellation.soft_deadline_passed()
        {
            self.discard_prefetched();
        }
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }

        let key = call.procedure().artifact().key().fingerprint();
        let mut expected = Some(self.expected.remove(&key).unwrap_or_default());
        let mut built = None;
        // Single-flight builds finish before admission. An unpaid or empty
        // source session never becomes a ready cache entry.
        let cached = self.sessions.optionally_get_with(key, || {
            let entry = Arc::new(PreparedWorkspaceDispatchPoolEntry {
                artifact: crate::analyzer::semantic::service::CachedSemanticArtifact::new(
                    call.procedure().artifact(),
                ),
                source: Mutex::new(None),
                reads: Mutex::new(None),
            });
            let (outcome, weight) = self.resolve_with_entry(
                &entry,
                call,
                expected.take().expect("builder owns expected calls"),
                request,
            );
            built = Some(outcome);
            weight.map(|weight| (weight, entry))
        });
        if let Some(outcome) = built {
            self.sessions.run_pending_tasks();
            return outcome;
        }
        // A follower of a rejected build has no ready source. It still runs
        // its own call with its own budget and typed outcome.
        let entry = cached.map_or_else(
            || {
                Arc::new(PreparedWorkspaceDispatchPoolEntry {
                    artifact: crate::analyzer::semantic::service::CachedSemanticArtifact::new(
                        call.procedure().artifact(),
                    ),
                    source: Mutex::new(None),
                    reads: Mutex::new(None),
                })
            },
            |(_, entry)| entry,
        );
        let (outcome, weight) = self.resolve_with_entry(
            &entry,
            call,
            expected.take().expect("follower owns expected calls"),
            request,
        );
        if let Some(weight) = weight {
            self.sessions.insert(key, (weight, entry));
        } else {
            self.sessions.invalidate(&key);
        }
        self.sessions.run_pending_tasks();
        outcome
    }

    fn resolve_with_entry(
        &self,
        entry: &PreparedWorkspaceDispatchPoolEntry,
        call: &CallSiteHandle,
        expected: Vec<Range>,
        request: &mut SemanticRequest<'_>,
    ) -> (
        Result<SemanticOutcome<DispatchResult>, SemanticProviderError>,
        Option<u32>,
    ) {
        let mut retained = entry.reads.lock().expect("prepared input receipt lock");
        let mut state = entry;
        let (result, reads) = crate::analyzer::usages::common::capture_mutable_memo_reads(
            crate::analyzer::usages::common::QueryMemoOwner::DispatchSession,
            self.oracle.workspace.analyzer(),
            &mut state,
            retained.as_deref(),
            |entry| {
                entry.source.lock().expect("prepared source lock").take();
            },
            |_| {
                self.oracle.workspace.analyzer().record_read(
                    crate::analyzer::ReadKey::semantic_artifact(call.procedure().artifact().key()),
                );
                self.oracle.active_semantic_models();
                // Join while the session's memo capture is still open, so its
                // own ledger sees the verdict, not only the enclosing one.
                self.oracle.join_judged(request.judged(|request| {
                    self.resolve_with_entry_and_inputs(
                        entry,
                        call,
                        expected,
                        retained.as_ref().and_then(|state| state.admitted()),
                        request,
                    )
                }))
            },
        );
        let (outcome, weight) = result;
        let weight = reads
            .as_ref()
            .and_then(|reads| reads.admitted())
            .and_then(|reads| {
                weight.map(|bytes| {
                    (u64::from(bytes)
                        + crate::analyzer::usages::common::memo_read_bytes(reads) as u64)
                        .min(u64::from(u32::MAX)) as u32
                })
            });
        *retained = reads.map(Arc::new);
        (outcome, weight)
    }

    fn resolve_with_entry_and_inputs(
        &self,
        entry: &PreparedWorkspaceDispatchPoolEntry,
        call: &CallSiteHandle,
        expected: Vec<Range>,
        prior_inputs: Option<&crate::analyzer::usages::common::QueryMemoReads>,
        request: &mut SemanticRequest<'_>,
    ) -> (
        Result<SemanticOutcome<DispatchResult>, SemanticProviderError>,
        Option<u32>,
    ) {
        // Keep the source lock for the call so concurrent users pay once.
        // Native syntax has no semantic handles; bind emitted provenance to
        // the demanding allocation, even after equal-content re-lowering.
        let mut source = entry.source.lock().expect("prepared source lock");
        let previously_paid = source.is_some();
        let mut session = self
            .oracle
            .prepare_call_dispatch_session_retained_across_calls(Arc::clone(
                call.procedure().artifact(),
            ));
        session.track_cpp_batch_loss(self.cpp_batch_loss.clone());
        // The pool is the carry's only retention owner: lend it for this
        // call and take it straight back, never through the analyzer budget.
        session.lent_carry = Some(match source.take() {
            Some((low_level, carry)) => {
                session.low_level = Some(low_level);
                carry
            }
            None => Default::default(),
        });
        session.low_level_source_paid = session.low_level.is_some();
        let file = ProjectFile::new(
            self.oracle.workspace.analyzer().project().root(),
            call.procedure().artifact().key().path().as_path(),
        );
        let mut prefetched_inputs = None;
        if let Some((prefetched, reads)) = self
            .prefetched
            .lock()
            .expect("caller prefetch lock")
            .remove(&file)
        {
            crate::analyzer::usages::common::replay_memo_reads(
                &reads,
                self.oracle.workspace.analyzer(),
            );
            session.prefetched = Some(prefetched);
            prefetched_inputs = Some(reads);
        }
        session.expect_calls(expected);
        let outcome = if call.procedure().artifact().key().language()
            == SemanticLanguage::Standard(Language::Java)
        {
            // Prepared and prefetched lookups were acquired outside the call's
            // producer capture. Replay them inside it before consuming syntax.
            crate::analyzer::semantic::oracle::dispatch::capture_dispatch_family(
                self.oracle.workspace.analyzer(),
                request,
                |request| {
                    for reads in prior_inputs.into_iter().chain(prefetched_inputs.as_deref()) {
                        crate::analyzer::usages::common::replay_memo_reads(
                            reads,
                            self.oracle.workspace.analyzer(),
                        );
                    }
                    // This pool branch is Java-only and has no Rust macro proof
                    // owner; native ICFG dispatch lends its session and token
                    // through resolve_call_with_definition_session instead.
                    session.resolve_call_with_definition_inputs(call, request, None, None, false)
                },
            )
        } else {
            session.resolve_call(call, request)
        };
        let replayable = outcome.as_ref().is_ok_and(|outcome| {
            matches!(
                outcome,
                SemanticOutcome::Complete { .. }
                    | SemanticOutcome::Ambiguous { .. }
                    | SemanticOutcome::Unproven { .. }
                    | SemanticOutcome::Unknown {
                        partial: Some(_),
                        ..
                    }
                    | SemanticOutcome::Unsupported {
                        partial: Some(_),
                        ..
                    }
            )
        });
        let weight = if (previously_paid || replayable)
            && session.retains_exact_source()
            && session.retained_bytes() > 0
        {
            let carry = session.lent_carry.take().unwrap_or_default();
            let bytes = crate::analyzer::semantic::semantic_artifact_retained_bytes(&entry.artifact)
                .saturating_add(session.retained_bytes() as u64)
                .saturating_add(carry.weigh() as u64)
                .saturating_add(std::mem::size_of::<PreparedWorkspaceDispatchPoolEntry>() as u64)
                .min(u64::from(u32::MAX)) as u32;
            *source = session.low_level.take().map(|low_level| (low_level, carry));
            Some(bytes)
        } else {
            None
        };
        (outcome, weight)
    }
}

/// A lazy serial dispatch session bound to one exact semantic artifact.
///
/// Construction performs no source or resolver work. The first actual call
/// reads and parses its exact source snapshot; later calls from the same
/// artifact reuse that tree while definition lookup, target materialization,
/// cancellation, and budgets remain ordered per call.
#[doc(hidden)]
pub struct PreparedWorkspaceDispatchSession<'a> {
    oracle: WorkspaceSemanticOracle<'a>,
    pub(super) artifact: Arc<SemanticArtifact>,
    low_level: Option<CallDispatchSession>,
    low_level_source_paid: bool,
    owner: PreparedDispatchOwner,
    pub(super) callee_binding:
        Option<Box<crate::analyzer::usages::call_relations::CalleeBindingCapture>>,
    source_residency: Arc<()>,
    /// Announced whole-call spans held until the exact-syntax session exists.
    expected_calls: Vec<Range>,
    prefetched: Option<PrefetchedCallFile>,
    /// Definition state carried between this session's calls. Only states
    /// whose fills replay their own build receipts are kept, so a call
    /// inherits the reads of the entries it uses and nothing else.
    definition_carry: crate::analyzer::usages::get_definition::RetainedDefinitionCarry,
    /// A carry the dispatch pool lends for one call. The call hands it back
    /// here, and the pool weighs and admits it; it never enters the
    /// analyzer's retention budget.
    lent_carry: Option<crate::analyzer::usages::get_definition::DefinitionLanguageCarry>,
}

enum PreparedDispatchOwner {
    Retained(Option<crate::analyzer::usages::call_relations::CppDispatchBatchLoss>),
    OneCall,
}

/// One request's native definition owners, separated by language. Artifact
/// entries borrow these sessions and retain only their own prepared syntax.
#[derive(Default)]
pub(crate) struct RequestDispatchOperations<'a> {
    depth: std::cell::Cell<usize>,
    query_scope: std::cell::RefCell<Option<crate::analyzer::AnalyzerQueryScope<'a>>>,
    definitions: std::cell::RefCell<
        crate::hash::HashMap<
            brokk_bifrost_core::analyzer::model::Language,
            Box<dyn crate::analyzer::usages::get_definition::DefinitionDispatchSession + 'a>,
        >,
    >,
}

impl<'a> RequestDispatchOperations<'a> {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn install_definition_session_for_test(
        &self,
        language: brokk_bifrost_core::analyzer::model::Language,
        session: Box<dyn crate::analyzer::usages::get_definition::DefinitionDispatchSession + 'a>,
    ) {
        assert!(
            self.definitions
                .borrow_mut()
                .insert(language, session)
                .is_none()
        );
    }

    pub(crate) fn begin(
        &self,
        analyzer: &'a dyn crate::analyzer::IAnalyzer,
        cancellation: &CancellationToken,
    ) {
        if self.depth.get() == 0 {
            *self.query_scope.borrow_mut() = Some(
                crate::analyzer::AnalyzerQueryScope::with_cancellation(analyzer, cancellation),
            );
        }
        self.depth.set(
            self.depth
                .get()
                .checked_add(1)
                .expect("request scope depth fits usize"),
        );
    }

    pub(crate) fn end(&self) {
        let depth = self.depth.get();
        assert!(depth > 0, "selected operation scopes are balanced");
        self.depth.set(depth - 1);
        if depth == 1 {
            let definitions = std::mem::take(&mut *self.definitions.borrow_mut());
            drop(definitions);
            let scope = self
                .query_scope
                .borrow_mut()
                .take()
                .expect("outer request owns its query scope");
            drop(scope);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn retained_selected_operation_count(&self) -> usize {
        self.definitions
            .borrow()
            .values()
            .filter(|definitions| definitions.retains_selected_operation())
            .count()
    }

    pub(crate) fn with_definitions<T>(
        &self,
        analyzer: &'a dyn crate::analyzer::IAnalyzer,
        language: brokk_bifrost_core::analyzer::model::Language,
        cancellation: &CancellationToken,
        operation: impl FnOnce(
            &mut (dyn crate::analyzer::usages::get_definition::DefinitionDispatchSession + 'a),
            crate::analyzer::QueryToken<'_>,
        ) -> T,
    ) -> T {
        struct Scope<'a, 'owner>(&'a RequestDispatchOperations<'owner>);
        impl Drop for Scope<'_, '_> {
            fn drop(&mut self) {
                self.0.end();
            }
        }
        self.begin(analyzer, cancellation);
        let _scope = Scope(self);
        let query_scope = self.query_scope.borrow();
        let token = query_scope
            .as_ref()
            .expect("native request owns its query scope")
            .token();
        let mut definitions = self.definitions.borrow_mut();
        let definitions = definitions.entry(language).or_insert_with(|| {
            Box::new(
                crate::analyzer::usages::get_definition::ScalarCallTargetSession::new(analyzer),
            )
        });
        let result = operation(definitions.as_mut(), token);
        definitions.make_file_operation_dormant();
        result
    }
}

/// Prepared artifact syntax borrowing the provider's request-owned operations.
#[doc(hidden)]
pub struct PreparedIcfgDispatchSession<'a> {
    source: PreparedWorkspaceDispatchSession<'a>,
    operations: std::rc::Rc<RequestDispatchOperations<'a>>,
}

impl<'a> std::ops::Deref for PreparedIcfgDispatchSession<'a> {
    type Target = PreparedWorkspaceDispatchSession<'a>;
    fn deref(&self) -> &Self::Target {
        &self.source
    }
}
impl std::ops::DerefMut for PreparedIcfgDispatchSession<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.source
    }
}

impl PreparedIcfgDispatchSession<'_> {
    pub(crate) fn resolve_call(
        &mut self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        self.operations.with_definitions(
            self.source.oracle.workspace.analyzer(),
            call.procedure().artifact().key().language().language(),
            request.cancellation,
            |definitions, token| {
                self.source.resolve_call_with_definition_session(
                    call,
                    request,
                    Some(definitions),
                    Some(token),
                    false,
                )
            },
        )
    }

    pub(crate) fn call_conversion_may_run_user_code(
        &mut self,
        call: &CallSiteHandle,
        dispatch: &SemanticOutcome<DispatchResult>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<bool>, SemanticProviderError> {
        self.operations.with_definitions(
            self.source.oracle.workspace.analyzer(),
            call.procedure().artifact().key().language().language(),
            request.cancellation,
            |definitions, token| {
                self.source.oracle.call_conversion_with_resolver(
                    call,
                    dispatch,
                    request,
                    definitions,
                    Some(token),
                )
            },
        )
    }
}

impl<'a> PreparedWorkspaceDispatchSession<'a> {
    #[doc(hidden)]
    pub fn track_cpp_batch_loss(
        &mut self,
        loss: crate::analyzer::usages::call_relations::CppDispatchBatchLoss,
    ) {
        if matches!(self.owner, PreparedDispatchOwner::Retained(_)) {
            self.owner = PreparedDispatchOwner::Retained(Some(loss));
        }
    }

    pub(super) fn disable_automatic_cpp_prefetch(&mut self) {
        self.owner = PreparedDispatchOwner::OneCall;
    }

    pub(super) fn is_for_one_call(&self) -> bool {
        matches!(self.owner, PreparedDispatchOwner::OneCall)
    }

    fn new_low_level(&self, file: ProjectFile, source: Arc<str>) -> CallDispatchSession {
        match &self.owner {
            PreparedDispatchOwner::OneCall => {
                CallRelationService::dispatch_session_for_one_call(file, source)
            }
            PreparedDispatchOwner::Retained(loss)
                if loss.as_ref().is_some_and(|loss| loss.contains(&file)) =>
            {
                CallRelationService::dispatch_session_for_one_call(file, source)
            }
            PreparedDispatchOwner::Retained(loss) => {
                let mut session =
                    CallRelationService::dispatch_session_retained_across_calls(file, source);
                if let Some(loss) = loss {
                    session.track_cpp_batch_loss(loss.clone());
                }
                session
            }
        }
    }

    fn validate_macro_proof_mount(&self) -> Result<(), SemanticProviderError> {
        if self.artifact.key().language().language() != Language::Rust {
            return Ok(());
        }
        let root = self.oracle.workspace.analyzer().project().root();
        if self.artifact.key().mount() != WorkspaceMountId::from_root(root) {
            return Err(SemanticProviderError::invalid_identity(
                "dispatch artifact belongs to a different workspace mount",
            ));
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        debug_assert_eq!(
            self.low_level.is_some(),
            self.low_level_source_paid,
            "retained exact syntax must have a committed source charge"
        );
        self.low_level
            .as_ref()
            .map_or(0, CallDispatchSession::retained_bytes)
            + self.language_carry_bytes()
    }

    fn language_carry_bytes(&self) -> usize {
        self.definition_carry.retained_bytes()
    }

    pub(super) fn retained_syntax_bytes(&self) -> usize {
        self.low_level
            .as_ref()
            .map_or(0, CallDispatchSession::retained_syntax_bytes)
    }

    pub(super) fn discard_optional_special_memos(&mut self) {
        if let Some(source) = self.low_level.as_mut() {
            source.discard_optional_special_memos();
        }
    }

    pub(super) fn discard_optional_retention(&mut self) {
        if let Some(source) = self.low_level.as_mut() {
            source.discard_optional_retention();
        }
    }

    /// Announce whole-call spans this session will be asked to resolve; see
    /// [`PreparedWorkspaceDispatchPool::expect_calls`].
    pub(crate) fn expect_calls(&mut self, call_spans: Vec<Range>) {
        match self.low_level.as_mut() {
            Some(low_level) => low_level.expect_calls(call_spans),
            None => self.expected_calls.extend(call_spans),
        }
    }

    #[doc(hidden)]
    pub const fn retains_exact_source(&self) -> bool {
        self.low_level_source_paid
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn carried_definition_bytes_for_test(&self) -> usize {
        self.definition_carry.retained_bytes()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn clear_definition_carry_for_test(&mut self) {
        self.lent_carry = None;
        drop(self.definition_carry.take());
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn cancelled_definition_batch_for_test(
        &mut self,
        file: ProjectFile,
        source: Arc<str>,
        cancellation: &CancellationToken,
    ) {
        let analyzer = self.oracle.workspace.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let (_, carry) =
            crate::analyzer::usages::get_definition::resolve_call_target_batch_with_language_carry(
                analyzer,
                scope.token(),
                Vec::new(),
                file,
                source,
                None,
                Some(cancellation),
                self.definition_carry.take(),
            );
        self.definition_carry.retain(analyzer, carry);
    }

    pub(crate) fn discard_exact_source(&mut self) {
        self.low_level = None;
        self.lent_carry = None;
        drop(self.definition_carry.take());
        self.callee_binding = None;
        self.low_level_source_paid = false;
        self.source_residency = Arc::new(());
    }

    /// Resolve one call through this session. The first call that parses the
    /// session's file pays the source charge; later calls reuse that parse.
    #[doc(hidden)]
    pub fn resolve_call(
        &mut self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        let mut definitions = crate::analyzer::usages::get_definition::ScalarCallTargetSession::new(
            self.oracle.workspace.analyzer(),
        );
        let lent = self.lent_carry.take();
        let pooled = lent.is_some();
        definitions.install_language_carry(match lent {
            Some(carry) => carry,
            None => self.definition_carry.take(),
        });
        let outcome = self.resolve_call_with_definition_session(
            call,
            request,
            Some(&mut definitions),
            None,
            false,
        );
        // The lookup itself drops the carry on cancellation or an operational
        // failure; a failed call drops it here as well.
        let carry = definitions
            .take_language_carry()
            .filter(|_| outcome.is_ok())
            .unwrap_or_default();
        if pooled {
            // Hand a lent carry back to the pool, which weighs and admits it.
            self.lent_carry = Some(carry);
        } else {
            self.definition_carry
                .retain(self.oracle.workspace.analyzer(), carry);
        }
        outcome
    }

    /// Resolve the only call this session will see. Nothing is carried, so
    /// nothing is weighed or admitted.
    pub(crate) fn resolve_single_call(
        &mut self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        let mut definitions = crate::analyzer::usages::get_definition::ScalarCallTargetSession::new(
            self.oracle.workspace.analyzer(),
        );
        self.resolve_call_with_definition_session(
            call,
            request,
            Some(&mut definitions),
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve_call_with_definition_session(
        &mut self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
        definition_session: Option<
            &mut (dyn crate::analyzer::usages::get_definition::DefinitionDispatchSession + 'a),
        >,
        macro_proof_token: Option<crate::analyzer::QueryToken<'_>>,
        capture_callee_binding: bool,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        if call.procedure().artifact().key().language()
            != SemanticLanguage::Standard(Language::Java)
        {
            return self.resolve_call_with_definition_inputs(
                call,
                request,
                definition_session,
                macro_proof_token,
                capture_callee_binding,
            );
        }
        crate::analyzer::semantic::oracle::dispatch::capture_dispatch_family(
            self.oracle.workspace.analyzer(),
            request,
            |request| {
                self.resolve_call_with_definition_inputs(
                    call,
                    request,
                    definition_session,
                    macro_proof_token,
                    capture_callee_binding,
                )
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_call_with_definition_inputs(
        &mut self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
        mut definition_session: Option<
            &mut (dyn crate::analyzer::usages::get_definition::DefinitionDispatchSession + 'a),
        >,
        macro_proof_token: Option<crate::analyzer::QueryToken<'_>>,
        capture_callee_binding: bool,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        self.oracle
            .workspace
            .analyzer()
            .record_read(crate::analyzer::ReadKey::semantic_artifact(
                call.procedure().artifact().key(),
            ));
        if let Some(source) = &self.low_level {
            let (_, bytes) = source.source_admission();
            // This session already retained (and parsed) its source. Moving it
            // into the requesting region's resident ledger is not another read.
            if let Err(exceeded) = request.budget.readmit_source(&self.source_residency, bytes) {
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work: SemanticWork::default(),
                });
            }
        }
        request.budget.record_source_reacquisition(
            &self.source_residency,
            crate::analyzer::semantic::MemoSourceDependency {
                procedure: call.procedure().durable_key(),
                acquisition: crate::analyzer::semantic::MemoSourceAcquisition::Readmit,
            },
        );
        let _timing = self.oracle.dispatch_materialization_timer();
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let _scope = AnalyzerQueryScope::with_semantic_model_input(
            self.oracle.workspace.analyzer(),
            self.oracle.semantic_model_input().clone(),
        );
        if !Arc::ptr_eq(call.procedure().artifact(), &self.artifact) {
            return Err(SemanticProviderError::invalid_identity(
                "prepared dispatch call must belong to the exact semantic artifact allocation",
            ));
        }
        let before_callable_probe = request.budget.used();
        if let Some(outcome) = self.resolve_declared_indirect_local_call(call, request)? {
            return Ok(outcome);
        }
        if let Some(outcome) = self.resolve_returned_local_callable(
            call,
            request,
            definition_session.as_deref_mut(),
            macro_proof_token,
        )? {
            return Ok(outcome);
        }
        let probe_work = request.budget.used().saturating_sub(before_callable_probe);
        let mut outcome = self.resolve_call_through_source(
            call,
            request,
            definition_session,
            macro_proof_token,
            capture_callee_binding,
        )?;
        let callback_work = self.mark_unmodeled_callbacks(call, &mut outcome, request)?;
        match &mut outcome {
            SemanticOutcome::Complete { work, .. }
            | SemanticOutcome::Ambiguous { work, .. }
            | SemanticOutcome::Unknown { work, .. }
            | SemanticOutcome::Unsupported { work, .. }
            | SemanticOutcome::Unproven { work, .. }
            | SemanticOutcome::ExceededBudget { work, .. }
            | SemanticOutcome::Cancelled { work, .. } => {
                *work = probe_work
                    .conservative_add(*work)
                    .conservative_add(callback_work);
            }
        }
        Ok(outcome)
    }

    /// Publish the local closures passed to a call that has no candidate body.
    ///
    /// Only a call whose every boundary is an external or unresolved callee
    /// qualifies: nothing in the workspace runs in its place, so nothing
    /// proves that the callee does not invoke a callable argument. Each
    /// argument is resolved through the same exact local-callable proof as a
    /// local invocation, which requires every capture of the closure to be
    /// bound by this creation. An argument without that proof, or an async or
    /// generator closure whose body does not run on invocation, is left out
    /// and stays unentered. Returns the work the proofs charged.
    fn mark_unmodeled_callbacks(
        &self,
        call: &CallSiteHandle,
        outcome: &mut SemanticOutcome<DispatchResult>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticWork, SemanticProviderError> {
        let result = match outcome {
            SemanticOutcome::Complete { value, .. }
            | SemanticOutcome::Unproven { partial: value, .. }
            | SemanticOutcome::Unknown {
                partial: Some(value),
                ..
            }
            | SemanticOutcome::Unsupported {
                partial: Some(value),
                ..
            } => value,
            _ => return Ok(SemanticWork::default()),
        };
        if !result.candidates().is_empty()
            || result.boundaries().is_empty()
            || !result.boundaries().iter().all(|boundary| {
                matches!(
                    boundary.kind,
                    DispatchBoundaryKind::External(_) | DispatchBoundaryKind::Unresolved
                )
            })
        {
            return Ok(SemanticWork::default());
        }
        if !language_support_for_hook(
            self.artifact.key().language().language(),
            "unmodeled_callback_entry",
        )
        .is_some_and(|support| support.unmodeled_callback_entry())
        {
            return Ok(SemanticWork::default());
        }
        let semantics = call.procedure().semantics();
        let semantic_call = semantics
            .call_site(call.id())
            .ok_or_else(|| SemanticProviderError::internal("semantic call-site handle is stale"))?;
        // No creation in the caller means no argument can be a local
        // closure; skip the charged value-flow walk for ordinary calls.
        if !semantics.points().iter().any(|point| {
            point
                .events
                .iter()
                .any(|event| matches!(event.effect, SemanticEffect::CallableCreation { .. }))
        }) {
            return Ok(SemanticWork::default());
        }
        let mut work = SemanticWork::default();
        let mut callbacks = Vec::new();
        for argument in semantic_call.arguments.iter() {
            let local =
                self.oracle
                    .local_callable_target(call.procedure(), argument.value, request)?;
            work = work.conservative_add(local.work());
            let local = match local {
                SemanticOutcome::Complete {
                    value: Some(local), ..
                } => local,
                // A stopped proof publishes the dispatch as stopped, so no
                // consumer reads the missing callbacks as a complete answer.
                SemanticOutcome::ExceededBudget { exceeded, .. } => {
                    let partial = outcome.available_value().cloned();
                    *outcome = SemanticOutcome::ExceededBudget {
                        partial,
                        exceeded,
                        work: outcome.work(),
                    };
                    return Ok(work);
                }
                SemanticOutcome::Cancelled { .. } => {
                    let partial = outcome.available_value().cloned();
                    *outcome = SemanticOutcome::Cancelled {
                        partial,
                        work: outcome.work(),
                    };
                    return Ok(work);
                }
                _ => continue,
            };
            let properties = local.closure.semantics().properties();
            if properties.is_async || properties.is_generator {
                continue;
            }
            callbacks.push(UnmodeledCallbackProvenance::new(local.closure));
        }
        // One closure passed twice is one possible execution.
        let mut seen = HashSet::default();
        callbacks.retain(|callback| seen.insert(callback.closure().durable_key()));
        if !callbacks.is_empty() {
            result.mark_unmodeled_callbacks(callbacks);
        }
        Ok(work)
    }

    /// Finish one invocation on the ordinary source-resolver route.
    ///
    /// The extracted body owns the lazy exact-syntax session and its paid
    /// source accounting, so every route that reaches the resolver pays the
    /// same way and the session cannot return with unpaid exact syntax.
    #[allow(clippy::too_many_arguments)]
    fn resolve_call_through_source(
        &mut self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
        mut definition_session: Option<
            &mut (dyn crate::analyzer::usages::get_definition::DefinitionDispatchSession + 'a),
        >,
        macro_proof_token: Option<crate::analyzer::QueryToken<'_>>,
        capture_callee_binding: bool,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        let _scope = AnalyzerQueryScope::with_semantic_model_input(
            self.oracle.workspace.analyzer(),
            self.oracle.semantic_model_input().clone(),
        );
        let call_span = exact_call_range(call)?;
        debug_assert_eq!(
            self.low_level.is_some(),
            self.low_level_source_paid,
            "a returned prepared session retains only paid exact syntax"
        );
        let initialized_low_level = self.low_level.is_none();
        if self.low_level.is_none() {
            let max_source_bytes = request.budget.limits().source_bytes;
            let (file, exact_source) = match exact_source_for_procedure(
                self.oracle.workspace,
                call.procedure(),
                max_source_bytes,
            )?
            .on_budget(request.budget)?
            {
                Ok(source) => source,
                Err(exceeded) => {
                    let work = SemanticWork::default();
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work,
                    });
                }
            };
            self.low_level = Some(self.new_low_level(file, exact_source));
            let (_, bytes) = self
                .low_level
                .as_ref()
                .expect("opened source")
                .source_admission();
            // The parse that follows charges this source's bytes as work, so
            // this admission is the retained hold, not another read.
            if let Err(exceeded) = request.budget.hold_source(&self.source_residency, bytes) {
                self.low_level = None;
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work: SemanticWork::default(),
                });
            }
        }
        request.budget.record_source_reacquisition(
            &self.source_residency,
            crate::analyzer::semantic::MemoSourceDependency {
                procedure: call.procedure().durable_key(),
                acquisition: if initialized_low_level {
                    crate::analyzer::semantic::MemoSourceAcquisition::Hold
                } else {
                    crate::analyzer::semantic::MemoSourceAcquisition::Readmit
                },
            },
        );

        if definition_session.is_some()
            && let Err(error) = self.validate_macro_proof_mount()
        {
            // Invalid identity after a cold admission must release its unpaid
            // syntax. Native preparation is deferred until an identity borrow.
            if initialized_low_level {
                self.discard_exact_source();
            }
            return Err(error);
        }
        let low_level = self
            .low_level
            .as_mut()
            .expect("the first real dispatch call initializes its source session");
        if let Some(prefetched) = self.prefetched.take() {
            low_level.install_prefetched(prefetched);
        }
        low_level.expect_calls(std::mem::take(&mut self.expected_calls));
        let capture = if capture_callee_binding {
            Some(
                self.callee_binding
                    .get_or_insert_with(Default::default)
                    .as_mut(),
            )
        } else {
            None
        };
        let lookup = low_level.dispatch_at_bounded_with_operation(
            self.oracle.workspace.analyzer(),
            _scope.token(),
            &call_span,
            usize::MAX,
            Some(request.cancellation),
            definition_session.as_deref_mut(),
            call.procedure()
                .semantics()
                .call_site(call.id())
                .ok_or_else(|| {
                    SemanticProviderError::internal("semantic call-site handle is stale")
                })?
                .member_selection
                .as_deref(),
            (call.procedure().artifact().key().language().language() == Language::Rust)
                .then_some(&mut *request.budget),
            macro_proof_token,
            capture,
        );
        // Generic target expansion may check out another store reader. An
        // exclusive reader must leave before that checkout on this thread.
        if let Some(session) = definition_session.as_deref_mut() {
            session.release_before_store_read();
        }
        let parsed_source = lookup.work.scanned_files > 0;
        let semantic_call = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .ok_or_else(|| SemanticProviderError::internal("semantic call-site handle is stale"))?;
        // The exact-dispatch session has already parsed this source. Inspect
        // this call's function expression without visiting the procedure IR.
        let field_callable = field_callable_may_apply(&lookup, semantic_call)
            && low_level.is_field_callable(&call_span).unwrap_or(false);
        let js_ts_module_root = low_level.js_ts_nested_module_root(&call_span);

        let mut prepared = Some(PreparedCallDispatch { lookup });
        let mut outcome = None;
        let mut continuation =
            |frame: Option<OperationReadFrame<'_>>,
             constructor: &mut ExternalClassCallResolver<'_>| {
                outcome = Some(
                    self.oracle.resolve_prepared_call_with_read_frame(
                        call,
                        prepared
                            .take()
                            .expect("one dispatch continuation per lookup"),
                        request,
                        frame,
                        DispatchSourceAuthority {
                            family: true,
                            field_callable,
                            js_ts_module_root: js_ts_module_root.clone(),
                        },
                        constructor,
                    ),
                );
            };
        let entered = match definition_session {
            Some(session) => session.with_dependent_dispatch(&mut continuation),
            None => {
                continuation(None, &mut independent_external_class_call_identity);
                Ok(())
            }
        };
        // Frame acquisition and continuation failures share source cleanup.
        let outcome = entered
            .map_err(|error| SemanticProviderError::internal(error.to_string()))
            .and_then(|()| outcome.expect("an entered frame runs its continuation"));
        if !outcome
            .as_ref()
            .is_ok_and(|value| value.available_value().is_some())
        {
            self.callee_binding = None;
        }
        if initialized_low_level || parsed_source {
            // The source admission was taken before parsing. Work telemetry
            // survives a rejected result, so it cannot prove holder ownership.
            let keep_source = outcome
                .as_ref()
                .is_ok_and(|outcome| outcome.available_value().is_some());
            self.low_level_source_paid = keep_source;
            if !keep_source {
                self.discard_exact_source();
            }
        }
        if outcome.is_err()
            || request.cancellation.is_cancelled()
            || matches!(
                &outcome,
                Ok(SemanticOutcome::Cancelled { .. } | SemanticOutcome::ExceededBudget { .. })
            )
        {
            self.discard_optional_special_memos();
        }
        assert_eq!(
            self.low_level.is_some(),
            self.low_level_source_paid,
            "a prepared session cannot return with unpaid exact syntax"
        );
        outcome
    }

    /// Materialize an adapter-proven same-artifact local target without asking
    /// a source-level definition resolver to rediscover it.
    ///
    /// The target may be written in place, such as an immediately invoked
    /// function expression or a constructor called on one, or reached through
    /// a lexical callable value binding. Both spellings name the one procedure
    /// the adapter proved, and the source resolver models neither a function
    /// expression callee nor a lexical callable value binding. The semantic
    /// artifact validation already proved the local procedure ID, and the
    /// source read below retains the current immutable generation, so the
    /// dispatch provenance below is as exact as the ordinary resolver route's.
    ///
    /// A `TypeScriptTsx` or `JavaScriptJsx` artifact is admitted on purpose:
    /// those dialects lower through the same JavaScript/TypeScript adapter as
    /// `Standard`, so their proven targets have the same meaning. A `CppC`
    /// artifact is not: its own lowering does not publish proven call-site
    /// local targets.
    fn resolve_declared_indirect_local_call(
        &mut self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<SemanticOutcome<DispatchResult>>, SemanticProviderError> {
        if !matches!(
            self.artifact.key().language(),
            LanguageDialect::Standard(_)
                | LanguageDialect::TypeScriptTsx
                | LanguageDialect::JavaScriptJsx
        ) {
            return Ok(None);
        }
        let semantic_call = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .ok_or_else(|| SemanticProviderError::internal("semantic call-site handle is stale"))?;
        let (target, local_work) =
            if let CallableTargetResolution::Proven(CallableTarget::Local(target_id)) =
                &semantic_call.declared_targets
            {
                let target = self.artifact.procedure_handle(*target_id).ok_or_else(|| {
                    SemanticProviderError::internal(
                        "validated local call target is absent from its semantic artifact",
                    )
                })?;
                (target, SemanticWork::default())
            } else {
                if !language_support_for_hook(
                    self.artifact.key().language().language(),
                    "local_callable_dispatch",
                )
                .is_some_and(|support| support.local_callable_dispatch())
                {
                    return Ok(None);
                }
                // A uniquely created local callable can be exact even when the
                // syntax-only declared target is unresolved. The oracle checks
                // every assignment and environment binding before closing it.
                // No local creation means this route cannot prove a target.
                // Avoid a charged value-flow walk for ordinary unresolved calls.
                if !call.procedure().semantics().points().iter().any(|point| {
                    point.events.iter().any(|event| {
                        matches!(event.effect, SemanticEffect::CallableCreation { .. })
                    })
                }) {
                    return Ok(None);
                }
                match self.oracle.local_callable_target(
                    call.procedure(),
                    semantic_call.callee,
                    request,
                )? {
                    SemanticOutcome::Complete {
                        value: Some(local),
                        work,
                    } => {
                        // Creation identity does not prove immediate entry of
                        // an async or generator body. Keep their existing
                        // suspended-call resolution boundary open.
                        let properties = local.closure.semantics().properties();
                        if properties.is_async || properties.is_generator {
                            return Ok(None);
                        }
                        (local.closure, work)
                    }
                    SemanticOutcome::ExceededBudget { exceeded, work, .. } => {
                        return Ok(Some(SemanticOutcome::ExceededBudget {
                            partial: None,
                            exceeded,
                            work,
                        }));
                    }
                    SemanticOutcome::Cancelled { work, .. } => {
                        return Ok(Some(SemanticOutcome::Cancelled {
                            partial: None,
                            work,
                        }));
                    }
                    _ => return Ok(None),
                }
            };
        let initialized_low_level = self.low_level.is_none();
        let source_work = if initialized_low_level {
            let max_source_bytes = request.budget.limits().source_bytes;
            let (file, exact_source) = match exact_source_for_procedure(
                self.oracle.workspace,
                call.procedure(),
                max_source_bytes,
            )?
            .on_budget(request.budget)?
            {
                Ok(source) => source,
                Err(exceeded) => {
                    let work = SemanticWork::default();
                    return Ok(Some(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work,
                    }));
                }
            };
            let source_work = SemanticWork {
                source_bytes: exact_source.len(),
                ..SemanticWork::default()
            };
            self.low_level = Some(self.new_low_level(file, exact_source));
            source_work
        } else {
            SemanticWork::default()
        };
        let mut candidates = vec![
            DispatchCandidate::new(
                target,
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
                std::iter::empty(),
                *self.oracle.limits(),
            )
            .map_err(|error| {
                SemanticProviderError::internal(format!(
                    "declared local dispatch candidate is invalid: {error}"
                ))
            })?,
        ];
        let mut boundaries = Vec::new();
        attach_dispatch_provenance(
            call,
            &mut candidates,
            &mut boundaries,
            scoped_target_dispatch_gap(call, semantic_call),
            scoped_procedure_dispatch_gap(call.procedure()),
            *self.oracle.limits(),
        )?;
        let result = DispatchResult::new(
            call,
            candidates,
            boundaries,
            CandidateCoverage::Exhaustive,
            *self.oracle.limits(),
        )
        .map_err(|error| {
            SemanticProviderError::internal(format!(
                "declared local dispatch result is invalid: {error}"
            ))
        })?;
        let work = local_work
            .conservative_add(source_work)
            .conservative_add(dispatch_result_work(&result));
        let mut staged = request.budget.clone();
        let source_admission = self
            .low_level
            .as_ref()
            .map(|session| session.source_admission());
        let admitted = match source_admission {
            Some((_, bytes)) if initialized_low_level => {
                staged.hold_source(&self.source_residency, bytes)
            }
            Some((_, bytes)) => staged.readmit_source(&self.source_residency, bytes),
            None => Ok(()),
        }
        .and_then(|()| staged.admit(dispatch_result_work(&result)));
        if let Err(exceeded) = admitted {
            request.budget.retain_performed_work(&staged);
            if initialized_low_level {
                self.low_level = None;
            }
            return Ok(Some(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work,
            }));
        }
        staged.record_source_reacquisition(
            &self.source_residency,
            crate::analyzer::semantic::MemoSourceDependency {
                procedure: call.procedure().durable_key(),
                acquisition: if initialized_low_level {
                    crate::analyzer::semantic::MemoSourceAcquisition::Hold
                } else {
                    crate::analyzer::semantic::MemoSourceAcquisition::Readmit
                },
            },
        );
        *request.budget = staged;
        if initialized_low_level {
            self.low_level_source_paid = true;
        }
        assert_eq!(
            self.low_level.is_some(),
            self.low_level_source_paid,
            "a prepared session cannot return with unpaid exact syntax"
        );
        Ok(Some(SemanticOutcome::Complete {
            value: result,
            work,
        }))
    }

    /// Resolve an invocation whose local callee is proven to hold the exact
    /// callable one procedure returned.
    ///
    /// This is the shared consumer of callable-result provenance. The value
    /// walk locates the producing call site from the invocation's own callee
    /// value, the ordinary resolver identifies that call, and the value-flow
    /// provider proves which local callable the result carries. Only the
    /// adapters that publish the structured local capture association the
    /// proof consumes are gated in; every other language keeps the ordinary
    /// resolver route, and an unproven chain keeps the refusal it has today.
    fn resolve_returned_local_callable(
        &mut self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
        definition_session: Option<
            &mut (dyn crate::analyzer::usages::get_definition::DefinitionDispatchSession + 'a),
        >,
        macro_proof_token: Option<crate::analyzer::QueryToken<'_>>,
    ) -> Result<Option<SemanticOutcome<DispatchResult>>, SemanticProviderError> {
        let SemanticLanguage::Standard(language) = self.artifact.key().language() else {
            return Ok(None);
        };
        if !matches!(
            language,
            Language::Go | Language::JavaScript | Language::TypeScript
        ) {
            return Ok(None);
        }
        let _scope = AnalyzerQueryScope::with_semantic_model_input(
            self.oracle.workspace.analyzer(),
            self.oracle.semantic_model_input().clone(),
        );
        let semantic_call = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .ok_or_else(|| SemanticProviderError::internal("semantic call-site handle is stale"))?;
        let producer_outcome =
            returned_callable_producer(call.procedure(), semantic_call.callee, request)?;
        let producer_work = producer_outcome.work();
        let (factory_call, returned_result) = match producer_outcome {
            SemanticOutcome::Complete {
                value: Some(producer),
                ..
            } => producer,
            SemanticOutcome::ExceededBudget { exceeded, work, .. } => {
                return Ok(Some(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                }));
            }
            SemanticOutcome::Cancelled { work, .. } => {
                return Ok(Some(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                }));
            }
            _ => return Ok(None),
        };
        // `const f = f()` parses, and its callee is its own result. The factory
        // resolution below does not follow returned callables, so it stops.
        let factory_outcome =
            match self.resolve_declared_indirect_local_call(&factory_call, request)? {
                Some(outcome) => outcome,
                None => self.resolve_call_through_source(
                    &factory_call,
                    request,
                    definition_session,
                    macro_proof_token,
                    false,
                )?,
            };
        let factory_work = producer_work.conservative_add(factory_outcome.work());
        let factory_result = match factory_outcome {
            SemanticOutcome::Complete { value, .. } => value,
            SemanticOutcome::ExceededBudget { exceeded, work, .. } => {
                return Ok(Some(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work: producer_work.conservative_add(work),
                }));
            }
            SemanticOutcome::Cancelled { work, .. } => {
                return Ok(Some(SemanticOutcome::Cancelled {
                    partial: None,
                    work: producer_work.conservative_add(work),
                }));
            }
            _ => return Ok(None),
        };
        if factory_result.coverage() != CandidateCoverage::Exhaustive {
            return Ok(None);
        }
        let [candidate] = factory_result.candidates() else {
            return Ok(None);
        };
        if !matches!(candidate.proof(), ProofStatus::Proven)
            || !matches!(candidate.completeness(), EvidenceCompleteness::Complete)
        {
            return Ok(None);
        }
        let target_outcome = self.oracle.returned_callable_target(
            &factory_call,
            candidate,
            returned_result,
            &OracleCallContext::empty(),
            request,
        )?;
        let target_work = target_outcome.work();
        let Some(target) = (match target_outcome {
            SemanticOutcome::Complete { value, .. } => value,
            SemanticOutcome::ExceededBudget { exceeded, work, .. } => {
                return Ok(Some(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work: factory_work.conservative_add(work),
                }));
            }
            SemanticOutcome::Cancelled { work, .. } => {
                return Ok(Some(SemanticOutcome::Cancelled {
                    partial: None,
                    work: factory_work.conservative_add(work),
                }));
            }
            _ => None,
        }) else {
            return Ok(None);
        };
        let provenance = ReturnedCallableProvenance::new(
            factory_call.clone(),
            candidate.target().clone(),
            target.closure.clone(),
            target.captures.clone(),
            target.creation.id(),
            target.creation_point,
            target.creation_event_index,
            target.capture_bindings.clone(),
        );
        let mut candidates = vec![
            DispatchCandidate::new(
                target.closure,
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
                std::iter::empty(),
                *self.oracle.limits(),
            )
            .map_err(|error| {
                SemanticProviderError::internal(format!(
                    "returned-callable dispatch candidate is invalid: {error}"
                ))
            })?,
        ];
        let mut boundaries = Vec::new();
        attach_dispatch_provenance(
            call,
            &mut candidates,
            &mut boundaries,
            scoped_target_dispatch_gap(call, semantic_call),
            scoped_procedure_dispatch_gap(call.procedure()),
            *self.oracle.limits(),
        )?;
        let mut result = DispatchResult::new(
            call,
            candidates,
            boundaries,
            CandidateCoverage::Exhaustive,
            *self.oracle.limits(),
        )
        .map_err(|error| {
            SemanticProviderError::internal(format!(
                "returned-callable dispatch result is invalid: {error}"
            ))
        })?;
        result.mark_returned_callable(provenance);
        let result_work = dispatch_result_work(&result);
        let work = factory_work
            .conservative_add(target_work)
            .conservative_add(result_work);
        if let Err(exceeded) = request.budget.admit(result_work) {
            return Ok(Some(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work,
            }));
        }
        Ok(Some(SemanticOutcome::Complete {
            value: result,
            work,
        }))
    }
}

impl<'a> WorkspaceSemanticOracle<'a> {
    /// Open an empty provider-local pool of exact-artifact dispatch sessions.
    #[doc(hidden)]
    pub fn prepare_workspace_dispatch_pool(&self) -> PreparedWorkspaceDispatchPool<'a> {
        let cpp_batch_loss =
            crate::analyzer::usages::call_relations::CppDispatchBatchLoss::default();
        PreparedWorkspaceDispatchPool {
            oracle: self.clone(),
            cpp_batch_loss,
            sessions: Cache::builder()
                .max_capacity(
                    crate::analyzer::semantic::service::SEMANTIC_MATERIALIZATION_CACHE_BYTES,
                )
                .weigher(
                    |_: &StableDigest, entry: &(u32, Arc<PreparedWorkspaceDispatchPoolEntry>)| {
                        entry.0
                    },
                )
                .eviction_listener(
                    |_, (_, entry): (u32, Arc<PreparedWorkspaceDispatchPoolEntry>), cause| {
                        if cause != moka::notification::RemovalCause::Replaced
                            && let Some(source) =
                                entry.source.lock().expect("prepared source lock").as_ref()
                        {
                            source.0.record_lost_cpp_batch();
                        }
                    },
                )
                .build(),
            expected: Cache::builder()
                .max_capacity(
                    self.workspace
                        .config()
                        .map_or(256 * 1024 * 1024, |config| config.memo_cache_budget_bytes())
                        / 8,
                )
                .weigher(|_: &StableDigest, ranges: &Vec<Range>| {
                    (ranges.capacity() * std::mem::size_of::<Range>()).min(u32::MAX as usize) as u32
                })
                .build(),
            prefetched: Mutex::new(HashMap::default()),
        }
    }

    pub(crate) fn prepare_icfg_dispatch_session(
        &self,
        artifact: Arc<SemanticArtifact>,
        operations: std::rc::Rc<RequestDispatchOperations<'a>>,
    ) -> PreparedIcfgDispatchSession<'a> {
        PreparedIcfgDispatchSession {
            source: self.prepare_call_dispatch_session_for_one_call(artifact),
            operations,
        }
    }

    /// Open a dispatch session over one artifact. Opening does no source work.
    #[doc(hidden)]
    pub fn prepare_call_dispatch_session_retained_across_calls(
        &self,
        artifact: Arc<SemanticArtifact>,
    ) -> PreparedWorkspaceDispatchSession<'a> {
        PreparedWorkspaceDispatchSession {
            oracle: self.clone(),
            artifact,
            low_level: None,
            low_level_source_paid: false,
            owner: PreparedDispatchOwner::Retained(None),
            callee_binding: None,
            source_residency: Arc::new(()),
            expected_calls: Vec::new(),
            prefetched: None,
            definition_carry: Default::default(),
            lent_carry: None,
        }
    }

    /// Open a source session for a single call, without speculative C++ batching.
    #[doc(hidden)]
    pub fn prepare_call_dispatch_session_for_one_call(
        &self,
        artifact: Arc<SemanticArtifact>,
    ) -> PreparedWorkspaceDispatchSession<'a> {
        let mut session = self.prepare_call_dispatch_session_retained_across_calls(artifact);
        session.owner = PreparedDispatchOwner::OneCall;
        session
    }

    /// Resolve a prepared value after its definition operation has ended.
    /// Retained definition sessions use the guard-owning continuation below.
    #[doc(hidden)]
    pub fn resolve_prepared_call(
        &self,
        call: &CallSiteHandle,
        prepared: PreparedCallDispatch,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        // A publicly supplied lookup can exercise projection, but it does not
        // prove that this exact call selected the supplied declaration. Only
        // the owned source/session path captures and seals membership inputs.
        let semantic_call = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .ok_or_else(|| SemanticProviderError::internal("semantic call-site handle is stale"))?;
        let supports_field_calls = language_support_for_hook(
            call.procedure().artifact().key().language().language(),
            "field_callable_dispatch",
        )
        .is_some_and(|support| support.field_callable_dispatch());
        let mut syntax_session = None;
        let mut syntax_work = SemanticWork::default();
        let field_callable = if supports_field_calls
            && field_callable_may_apply(&prepared.lookup, semantic_call)
        {
            if request.cancellation.is_cancelled() {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: syntax_work,
                });
            }
            let _scope = AnalyzerQueryScope::with_semantic_model_input(
                self.workspace.analyzer(),
                self.semantic_model_input().clone(),
            );
            let source = exact_source_for_procedure(
                self.workspace,
                call.procedure(),
                request.budget.limits().source_bytes,
            )?;
            let (file, source) = match source {
                crate::analyzer::semantic::SemanticArtifactSourceOutcome::Held(source) => source,
                crate::analyzer::semantic::SemanticArtifactSourceOutcome::Refused(exceeded) => {
                    request.budget.note_admission_refusal(exceeded);
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: syntax_work,
                    });
                }
                crate::analyzer::semantic::SemanticArtifactSourceOutcome::Unavailable => {
                    return Ok(SemanticOutcome::Unknown {
                        partial: None,
                        work: syntax_work,
                    });
                }
            };
            let mut session = CallRelationService::dispatch_session_for_one_call(file, source);
            let (holder, bytes) = session.source_admission();
            if let Err(exceeded) = request.budget.hold_source(holder, bytes) {
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work: syntax_work,
                });
            }
            request.budget.record_source_reacquisition(
                holder,
                crate::analyzer::semantic::MemoSourceDependency {
                    procedure: call.procedure().durable_key(),
                    acquisition: crate::analyzer::semantic::MemoSourceAcquisition::Hold,
                },
            );
            syntax_work.source_bytes = bytes;
            request.budget.charge_work(syntax_work);
            let classification = session.prepare_field_callable_syntax(
                self.workspace.analyzer(),
                request.cancellation,
                &exact_call_range(call)?,
            );
            let classification = match classification {
                Err(EmbeddedSyntaxStop::Cancelled) => {
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: syntax_work,
                    });
                }
                Err(EmbeddedSyntaxStop::Memory(error)) => {
                    return Err(SemanticProviderError::Memory(error));
                }
                Err(EmbeddedSyntaxStop::Exceeded) => None,
                Ok(classification) => classification,
            };
            if request.cancellation.is_cancelled() {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: syntax_work,
                });
            }
            let Some(classification) = classification else {
                return Ok(SemanticOutcome::Unknown {
                    partial: None,
                    work: syntax_work,
                });
            };
            // Keep the charged source live through the projection.
            syntax_session = Some(session);
            classification
        } else {
            false
        };
        let mut outcome = self.resolve_prepared_call_with_read_frame(
            call,
            prepared,
            request,
            None,
            DispatchSourceAuthority {
                family: false,
                field_callable,
                js_ts_module_root: js_ts_supplied_direct_receiver(self.workspace.analyzer(), call)
                    .then_some(None),
            },
            &mut independent_external_class_call_identity,
        )?;
        drop(syntax_session);
        let work = match &mut outcome {
            SemanticOutcome::Complete { work, .. }
            | SemanticOutcome::Ambiguous { work, .. }
            | SemanticOutcome::Unknown { work, .. }
            | SemanticOutcome::Unsupported { work, .. }
            | SemanticOutcome::Unproven { work, .. }
            | SemanticOutcome::ExceededBudget { work, .. }
            | SemanticOutcome::Cancelled { work, .. } => work,
        };
        *work = work.conservative_add(syntax_work);
        Ok(outcome.map(DispatchResult::without_family_authority))
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_prepared_call_with_read_frame(
        &self,
        call: &CallSiteHandle,
        prepared: PreparedCallDispatch,
        request: &mut SemanticRequest<'_>,
        // Keep the retained resolver's selected inventory framed through every
        // dependent read and early return, before the resolver can be mutated.
        _dependent_read_frame: Option<OperationReadFrame<'_>>,
        // Only the owned source/session path can publish a sealed family
        // membership; a supplied lookup drops the family after projection, so
        // it must not spend the caller's traversal allowance on the premise.
        source_authority: DispatchSourceAuthority,
        constructor: &mut ExternalClassCallResolver<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        let DispatchSourceAuthority {
            family: family_authority,
            field_callable,
            js_ts_module_root,
        } = source_authority;
        let semantic_call = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .ok_or_else(|| SemanticProviderError::internal("semantic call-site handle is stale"))?;
        let call_language = call.procedure().artifact().key().language();
        // Read the proven callee reference once: it scans the procedure's
        // selection events.
        let proven_callee = call
            .procedure()
            .semantics()
            .proven_callee_reference(call.id());
        let type_selected_method = matches!(
            proven_callee.and_then(|callable| {
                call.procedure()
                    .semantics()
                    .caller_receiver_binding_for(call.id(), callable)
            }),
            Some(CallerReceiverBinding::TypeQualified(_))
        );
        let proven_plain_function_call =
            proven_callee.is_some_and(|callable| callable.kind == CallableReferenceKind::Function);
        let call_dispatch_gap = scoped_target_dispatch_gap(call, semantic_call);
        let procedure_call_gap = scoped_procedure_dispatch_gap(call.procedure());
        let declared_targets_ambiguous = matches!(
            &semantic_call.declared_targets,
            CallableTargetResolution::Ambiguous(_)
        );

        let max_dispatch_targets = self.limits.dispatch_targets();
        // `dispatch_targets` bounds the final unique ProcedureHandle projection,
        // not raw resolver declarations. Raw exploration instead consumes the
        // request's generic nested-entry budget; any omission at this layer is
        // therefore a semantic-budget partial, not an oracle-target cap.
        let mut staged_budget = request.budget.clone();
        let PreparedCallDispatch { lookup } = prepared;
        if lookup.dispatch_execution_cause.is_some() {
            crate::analyzer::i_analyzer::join_execution_dependence(self.workspace.analyzer());
        }
        let go_interface_receiver = lookup.go_interface_receiver;
        let go_selector_member = lookup.go_selector_member.clone();
        let member_field_anchor = semantic_call
            .member_selection
            .as_ref()
            .filter(|_| !lookup.truncated && !lookup.cancelled && !lookup.budget_exhausted)
            .and(lookup.member_field_anchor);
        let receiver_owner_relation =
            if lookup.truncated || lookup.cancelled || lookup.budget_exhausted {
                crate::analyzer::semantic::ReceiverOwnerRelation::Unknown
            } else {
                lookup.receiver_owner_relation
            };
        let declared_receiver = if lookup.truncated || lookup.cancelled || lookup.budget_exhausted {
            None
        } else {
            lookup.declared_receiver
        };
        let external_receiver_passing_record =
            if lookup.truncated || lookup.cancelled || lookup.budget_exhausted {
                None
            } else {
                lookup
                    .exact_external_call
                    .as_ref()
                    .and_then(|proof| proof.receiver_passing_record.clone())
            };
        let member_receiver_preparation = if receiver_owner_relation
            == crate::analyzer::semantic::ReceiverOwnerRelation::Direct
        {
            lookup.member_receiver_preparation
        } else {
            semantic_call
                .member_selection
                .as_ref()
                .filter(|_| !lookup.truncated && !lookup.cancelled && !lookup.budget_exhausted)
                .and(lookup.member_receiver_preparation)
        };
        debug_assert!(lookup.work.scanned_files <= 1);
        debug_assert!(
            lookup.status.is_none()
                || !lookup.targets.is_empty()
                || !lookup.boundaries.is_empty()
                || lookup.adjudicated_non_callable,
            "every completed dispatch status must retain a target or typed boundary"
        );
        let dispatch_work =
            low_level_dispatch_work(lookup.work).conservative_add(lookup.receipt_retain_work);
        if lookup.cancelled || request.cancellation.is_cancelled() {
            return cancelled_lookup_outcome(
                self.workspace,
                call,
                self.limits,
                CancelledLookupArtifacts {
                    resolved_targets: &lookup.targets,
                    low_level_boundaries: &lookup.boundaries,
                    exact_external_call: lookup.exact_external_call.as_ref(),
                    call_dispatch_gap,
                    procedure_call_gap,
                    observed_work: dispatch_work,
                },
                request,
            );
        }
        staged_budget.charge_work(dispatch_work);
        let mut reported_work = dispatch_work;
        debug_assert!(
            !lookup.budget_exhausted || lookup.truncated,
            "prepared dispatch never submits a zero-sized low-level budget"
        );
        // A path call is statically dispatched only after the body that runs
        // has been selected. A call that searched a trait itself, such as
        // `T::m` or `Trait::m`, names a declaration only (#16311, #22767).
        let open_declaration_only_call = match &lookup.exact_external_call {
            Some(proof) => proof.selects_declaration_only(),
            None => {
                semantic_call.receiver.is_none()
                    && lookup.dispatch_extensibility == Some(DispatchExtensibility::Open)
            }
        };
        // Go has no virtual override dispatch, and a Rust method call on a
        // concrete receiver type dispatches statically (#3757): an exact
        // closed proof from either selects the whole target set.
        let exact_closed_external_call = if matches!(
            call_language,
            SemanticLanguage::Standard(Language::Go | Language::Rust)
        ) && lookup.status
            == Some(DefinitionLookupStatus::UnresolvableImportBoundary)
            && lookup.boundary == Some(BoundaryStatus::ExternalIndexed)
        {
            lookup.exact_external_call.as_ref().filter(|proof| {
                proof.resolver_proves_static_external_call()
                    || (proof.call_application() == CallApplicationKind::BoundReceiver
                        && proof.dispatch_extensibility() == Some(DispatchExtensibility::Closed))
            })
        } else {
            None
        };

        let native_java_candidate_set_proven = call_language
            == LanguageDialect::Standard(Language::Java)
            && lookup.status == Some(DefinitionLookupStatus::Ambiguous)
            && !lookup.targets.is_empty()
            && lookup
                .targets
                .iter()
                .all(|target| target.proof == UsageProof::Proven)
            && lookup.boundaries.is_empty()
            && !lookup.truncated
            && !lookup.cancelled
            && !lookup.budget_exhausted;
        // This is call-local proof: Java super invocations are nonvirtual,
        // Rust concrete receivers select one impl or trait-default body, and a
        // Ruby member call on an exact receiver with a closed method table
        // selects the one body the resolver found (#3494). None needs an
        // override-family proof for the selected body.
        let nonvirtual_receiver = matches!(
            call_language,
            SemanticLanguage::Standard(Language::Java | Language::Rust | Language::Ruby)
        ) && lookup.status == Some(DefinitionLookupStatus::Resolved)
            && lookup.call_application == CallApplicationKind::BoundReceiver
            && lookup.dispatch_extensibility == Some(DispatchExtensibility::Closed)
            && matches!(lookup.targets.as_slice(), [target]
                if target.proof == UsageProof::Proven
                    && target.native_incomplete_source_reason.is_none())
            && lookup.boundaries.is_empty()
            && !lookup.truncated
            && !lookup.cancelled
            && !lookup.budget_exhausted;
        if let Some(proof) = lookup.exact_external_call.as_ref().filter(|proof| {
            proof.call_application() == CallApplicationKind::PackageFunction && !lookup.truncated
        }) && lookup.targets.is_empty()
        {
            let before_materialization = staged_budget.used();
            let mut materialization_request = request.staged(&mut staged_budget);
            let attempted =
                language_support_for_hook(call_language.language(), "materialize_callable_factory")
                    .expect("call language has registered support")
                    .materialize_callable_factory(
                        self,
                        call,
                        proof,
                        &mut materialization_request,
                    )?;
            if let Some(outcome) = attempted {
                *request.budget = staged_budget;
                let mut outcome = outcome;
                match &mut outcome {
                    SemanticOutcome::Complete { work, .. }
                    | SemanticOutcome::Ambiguous { work, .. }
                    | SemanticOutcome::Unknown { work, .. }
                    | SemanticOutcome::Unsupported { work, .. }
                    | SemanticOutcome::Unproven { work, .. }
                    | SemanticOutcome::ExceededBudget { work, .. }
                    | SemanticOutcome::Cancelled { work, .. } => {
                        *work = work.conservative_add(dispatch_work);
                    }
                }
                return Ok(outcome);
            }
            reported_work = reported_work
                .conservative_add(staged_budget.used().saturating_sub(before_materialization));
        }
        let mut candidates = Vec::new();
        let mut boundaries = lookup
            .boundaries
            .iter()
            .map(|boundary| {
                let mut projected = low_level_boundary(
                    boundary,
                    call_language,
                    Some(semantic_call),
                    lookup.exact_external_call.as_ref(),
                    &lookup.diagnostic_kinds,
                );
                if let Some(target) = &mut projected.unmaterialized_external_target
                    && target.language() == SemanticLanguage::Standard(Language::Rust)
                    && !target.has_resolver_owned_call_shape()
                    && matches!(target.rust_member_applicability(), brokk_bifrost_resolution_api::active_models::RustExternalMemberApplicability::Unknown)
                    && let Some(overlay) = self
                        .workspace
                        .analyzer()
                        .semantic_model_overlay_read()
                        .published()
                    && let Some(support) = language_support_for_hook(
                        Language::Rust,
                        "model_name_only_target_applicability",
                    )
                {
                    let applicability = support.model_name_only_target_applicability(
                        self.workspace.analyzer(),
                        &overlay,
                        target,
                    );
                    target.set_rust_member_applicability(applicability);
                }
                if lookup.consulted_import_gap
                    && matches!(projected.kind, DispatchBoundaryKind::Unresolved)
                    && matches!(projected.completeness, EvidenceCompleteness::Partial(_))
                    && projected.partial_cause.is_none()
                {
                    projected.partial_cause =
                        Some(DispatchBoundaryPartialCause::ConsultedImportGap);
                }
                projected
            })
            .collect::<Vec<_>>();
        let exact_standard_format_macro = (call_language
            == SemanticLanguage::Standard(Language::Rust)
            && lookup.status == Some(DefinitionLookupStatus::Resolved)
            && lookup.targets.len() == 1
            && lookup.targets[0].proof == UsageProof::Proven)
            .then(|| rust_builtin_format_macro_identity(&lookup.targets[0].definition))
            .flatten();
        let mut ordinary_targets = Vec::with_capacity(lookup.targets.len());
        for target in &lookup.targets {
            if call_language == SemanticLanguage::Standard(Language::Rust)
                && target.definition.is_macro()
            {
                let locator =
                    locator_for_definition(self.workspace.analyzer(), &target.definition)?;
                let proof = proof_from_usage(target.proof);
                if exact_standard_format_macro
                    .as_ref()
                    .is_some_and(|identity| identity.member() == target.definition.terminal_name())
                {
                    let identity = exact_standard_format_macro
                        .as_ref()
                        .expect("matching exact standard macro identity");
                    boundaries.push(DispatchBoundary {
                        executed_external_target: None,
                        from_import_boundary: false,
                        kind: DispatchBoundaryKind::External(Some(locator)),
                        external_callee_identity: Some(identity.clone()),
                        exact_external_target: None,
                        unmaterialized_external_target: None,
                        proof,
                        completeness: completeness_from_usage(target.proof),
                        partial_cause: None,
                        provenance: Box::new([]),
                    });
                } else {
                    boundaries.push(DispatchBoundary {
                        executed_external_target: None,
                        from_import_boundary: false,
                        kind: DispatchBoundaryKind::Unmaterialized(locator),
                        external_callee_identity: None,
                        exact_external_target: None,
                        unmaterialized_external_target: None,
                        proof,
                        completeness: EvidenceCompleteness::Partial(
                            "resolved Rust macro definition has no executable expansion summary"
                                .into(),
                        ),
                        partial_cause: None,
                        provenance: Box::new([]),
                    });
                }
                continue;
            }
            ordinary_targets.push(target.clone());
        }
        let mut target_groups = VecDeque::from(dispatch_target_groups(
            self.workspace.analyzer(),
            ordinary_targets,
        ));
        // A resolved receiver call can still have a DynamicDispatch gap. A
        // complete receiver set answers that gap only when its declarations
        // agree with the resolver's targets. Keep those targets and their
        // proofs: feedback must not redirect an already selected callable.
        // Receiverless calls (including class-qualified Python calls) have a
        // different callable-identity contract and cannot use this discharge.
        let resolved_receiver_hint = self
            .dispatch_hints()
            .for_call(call.procedure(), call.id())
            .filter(|hints| {
                hints.exhaustive()
                    && hints.proof() == DispatchHintProof::Proven
                    && !hints.hints().is_empty()
                    && semantic_call.receiver.is_some()
                    && lookup.status == Some(DefinitionLookupStatus::Resolved)
                    && !lookup.truncated
                    && boundaries.is_empty()
                    && !target_groups.is_empty()
                    && call_dispatch_gap.is_some_and(|gap| {
                        gap.subject == SemanticGapSubject::CallSite(call.id())
                            && is_target_dispatch_gap(gap)
                            && matches!(
                                gap.kind,
                                SemanticGapKind::Unknown | SemanticGapKind::Unproven
                            )
                    })
            })
            .filter(|hints| {
                let resolved = target_groups
                    .iter()
                    .map(|group| &group.representative)
                    .collect::<HashSet<_>>();
                let propagated = hints
                    .hints()
                    .iter()
                    .map(|hint| match hint.declaration() {
                        MemberDeclaration::Workspace(declaration) => Some(declaration),
                        MemberDeclaration::External(_) => None,
                    })
                    .collect::<Option<HashSet<_>>>();
                propagated.is_some_and(|declarations| declarations == resolved)
            });
        let displaceable_heuristic_external_boundaries = boundaries
            .iter()
            .filter(|boundary| {
                heuristic_external_boundary_without_resolver_authority(boundary)
                    && boundary
                        .unmaterialized_external_target()
                        .is_none_or(|target| !external_target_has_active_model(self, target))
            })
            .cloned()
            .collect::<Vec<_>>();
        let ordinary_dispatch_is_only_unresolved_or_heuristic_external = target_groups.is_empty()
            && !lookup.truncated
            && boundaries.iter().all(|boundary| {
                boundary.kind == DispatchBoundaryKind::Unresolved
                    || displaceable_heuristic_external_boundaries.contains(boundary)
            })
            && (call_dispatch_gap.is_some()
                || boundaries
                    .iter()
                    .any(|boundary| boundary.kind == DispatchBoundaryKind::Unresolved));
        let hinted_dispatch = ordinary_dispatch_is_only_unresolved_or_heuristic_external
            .then(|| self.dispatch_hints().for_call(call.procedure(), call.id()))
            .flatten();
        let mut hinted_arms_materialized = hinted_dispatch.is_some();
        let mut hinted_external_targets = HashSet::<SemanticLocator>::default();
        let mut hinted_covered_external_targets =
            HashSet::<UnmaterializedExternalTarget>::default();
        if let Some(hint_set) = hinted_dispatch {
            let receiver_classes = hint_set
                .hints()
                .iter()
                .map(|hint| hint.receiver_class().qualified_name())
                .collect::<Vec<_>>();
            let proof = match hint_set.proof() {
                DispatchHintProof::Proven => ProofStatus::Proven,
                DispatchHintProof::Unproven => ProofStatus::Unproven(
                    format!("target selected by propagated receiver classes {receiver_classes:?}")
                        .into(),
                ),
            };
            let completeness = if hint_set.exhaustive() {
                EvidenceCompleteness::Complete
            } else {
                EvidenceCompleteness::Partial(
                    "propagated receiver classes do not cover every call arm".into(),
                )
            };
            let mut declarations = HashSet::default();
            for hint in hint_set.hints() {
                match hint.declaration() {
                    MemberDeclaration::Workspace(declaration) => {
                        if declarations.insert(declaration.clone()) {
                            target_groups.push_back(DispatchTargetGroup {
                                representative: declaration.clone(),
                                proof: proof.clone(),
                                completeness: completeness.clone(),
                                receiver_hint: true,
                                implementor_identity_partial: false,
                                native_incomplete_source_reason: None,
                            });
                        }
                    }
                    MemberDeclaration::External(declaration) => {
                        let Some(targets) = hinted_external_member_targets(
                            self,
                            declaration,
                            call_language,
                            semantic_call,
                        ) else {
                            hinted_arms_materialized = false;
                            continue;
                        };
                        for (target, summary_closure) in targets {
                            let target_covered = summary_closure.is_some();
                            let body_closed = matches!(
                                summary_closure,
                                Some(SummaryBoundaryClosure::TargetAndBody)
                            );
                            hinted_arms_materialized &= target_covered;
                            hinted_external_targets.insert(target.locator().clone());
                            if target_covered {
                                hinted_covered_external_targets.insert(target.clone());
                            }
                            boundaries.push(DispatchBoundary {
                                executed_external_target: None,
                                from_import_boundary: false,
            kind: DispatchBoundaryKind::External(Some(
                                    target.locator().clone(),
                                )),
                                external_callee_identity: None,
                                exact_external_target: None,
                                unmaterialized_external_target: Some(target),
                                proof: proof.clone(),
                                completeness: if body_closed {
                                    EvidenceCompleteness::Complete
                                } else if target_covered {
                                    EvidenceCompleteness::Partial(
                                        "propagated external receiver member summary requires callee dependency binding".into(),
                                    )
                                } else {
                                    EvidenceCompleteness::Partial(
                                        "propagated external receiver member has no complete authored procedure summary".into(),
                                    )
                                },
                                partial_cause: (proof == ProofStatus::Proven && matches!(summary_closure, Some(SummaryBoundaryClosure::TargetOnly))).then_some(DispatchBoundaryPartialCause::ExternalBodyUnavailable),
                                provenance: Box::new([]),
                            });
                        }
                    }
                }
            }
        }
        // The Python adapter marks external receiver classes exhaustive only
        // after proving the exact result, a stable local binding, every
        // selected declaration's callable shape, and no workspace member
        // replacement. A complete procedure summary is not needed to close
        // each target identity; external body boundaries stay partial.
        let python_exact_external_receiver_identities = hinted_dispatch
            .and_then(|hint_set| {
                python_exact_external_receiver_hints(self, call_language, semantic_call, hint_set)
            })
            .or_else(|| {
                (call_language.language() == Language::Python
                    && hinted_external_targets.is_empty()
                    && semantic_call.receiver.is_some()
                    && !lookup.budget_exhausted
                    && !request.cancellation.is_cancelled()
                    && call_dispatch_gap.is_none_or(|gap| gap.budget.is_none()))
                .then(|| {
                    language_support_for_hook(
                        Language::Python,
                        "exact_external_receiver_identities",
                    )?
                    .exact_external_receiver_identities(
                        self.workspace,
                        call.procedure(),
                        semantic_call,
                    )
                })
                .flatten()
            });
        let mut python_exact_external_receiver = false;
        if let Some(identities) = &python_exact_external_receiver_identities {
            if hinted_external_targets.is_empty() {
                let arity = u32::try_from(semantic_call.arguments.len()).ok();
                let targets = arity.and_then(|arity| {
                    let overlay = self.workspace.analyzer().semantic_model_overlay_read().published()?;
                    let active = self.active_semantic_models()?;
                    identities
                        .iter()
                        .map(|identity| {
                            let owners = overlay.python_symbols_named(identity.owner_fqn());
                            if matches!(owners.disposition, crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) {
                                return None;
                            }
                            let [owner] = owners.records.as_slice() else {
                                return None;
                            };
                            if owner.kind != SemanticModelSymbolKind::Class
                                || owner.language != Language::Python.config_label()
                                || owner.provenance.ambiguous
                            {
                                return None;
                            }
                            let declaration = language_support_for_hook(
                                Language::Python,
                                "external_member_declaration",
                            )?
                            .external_member_declaration(&overlay, &owner.id, identity.member())?;
                            let signature = declaration.structured_signature()?;
                            let formals = python_external_model_formals(signature);
                            let target = UnmaterializedExternalTarget::new_modeled(
                                identity.owner_fqn(),
                                identity.member(),
                                call_language,
                                arity,
                                true,
                            )?
                            .with_python_artifact_selection_from(
                                None,
                                &semantic_call.arguments,
                                &formals,
                            )?;
                            let target = if target.selected_python_artifact().is_some() {
                                Some(target)
                            } else if let Some((evidence, manifest)) =
                                python_external_class_artifact_selection(active, owner)
                            {
                                target.with_python_artifact_selection(
                                    &evidence,
                                    &manifest,
                                    &semantic_call.arguments,
                                    &formals,
                                )
                            } else {
                                Some(target)
                            }?;
                            Some((identity.clone(), target))
                        })
                        .collect::<Option<Vec<_>>>()
                });
                if let Some(targets) = targets.filter(|targets| !targets.is_empty()) {
                    let reusable_boundary = boundaries
                        .iter()
                        .position(|boundary| {
                            matches!(boundary.kind, DispatchBoundaryKind::External(_))
                                && boundary.unmaterialized_external_target().is_some_and(
                                    |existing| {
                                        targets.iter().any(|(identity, _)| {
                                            existing.owner_fqn() == identity.owner_fqn()
                                                && existing.member() == identity.member()
                                        })
                                    },
                                )
                        })
                        .or_else(|| {
                            boundaries.iter().position(|boundary| {
                                boundary.kind == DispatchBoundaryKind::Unresolved
                            })
                        })
                        .or_else(|| (!boundaries.is_empty()).then_some(0));
                    if let Some(index) = reusable_boundary {
                        let template = boundaries.remove(index);
                        boundaries.clear();
                        candidates.clear();
                        for (identity, target) in targets {
                            let mut boundary = template.clone();
                            boundary.kind =
                                DispatchBoundaryKind::External(Some(target.locator().clone()));
                            boundary.external_callee_identity = Some(identity);
                            boundary.unmaterialized_external_target = Some(target);
                            boundary.proof = ProofStatus::Proven;
                            boundary.completeness = EvidenceCompleteness::Partial(
                                "the exact external method body is outside the workspace".into(),
                            );
                            boundary.partial_cause = None;
                            boundaries.push(boundary);
                        }
                        python_exact_external_receiver = true;
                    }
                }
            } else {
                let mut matched_targets = HashSet::default();
                for boundary in &mut boundaries {
                    if let Some(target) = boundary.unmaterialized_external_target() {
                        let locator = target.locator().clone();
                        if hinted_external_targets.contains(&locator)
                            && let Some(identity) = identities.iter().find(|identity| {
                                identity.matches_unmaterialized_external_target(target)
                            })
                        {
                            boundary.external_callee_identity = Some(identity.clone());
                            matched_targets.insert(locator);
                        }
                    }
                }
                python_exact_external_receiver = matched_targets == hinted_external_targets;
            }
        }
        // Every declaration this call has already queued, so a class-hierarchy
        // expansion (below) can never queue the same implementor twice and two
        // interfaces that declare the same member cannot loop.
        let mut queued_declarations = target_groups
            .iter()
            .map(|group| group.representative.clone())
            .collect::<HashSet<CodeUnit>>();
        // These premises are collected before selection uncertainty is folded
        // into public may-candidates. Reuse the ordinary hierarchy answers;
        // this is an inventory of that work, not a second family walk.
        let family_requested = call_language == SemanticLanguage::Standard(Language::Java)
            && call_dispatch_gap.is_some_and(call_target_requires_override_enumeration)
            && !type_selected_method
            && !nonvirtual_receiver;
        let family_roots = if family_requested {
            queued_declarations.clone()
        } else {
            HashSet::default()
        };
        let mut family_inventory = family_roots.clone();
        let mut family_pending = family_roots.clone();
        let mut family_selection_only = HashSet::default();
        let mut family_inputs = Vec::new();
        let mut native_family_inputs = Vec::new();
        let mut family_complete = family_requested
            && !lookup.truncated
            && !lookup.cancelled
            && !lookup.budget_exhausted
            && !declared_targets_ambiguous
            && ((lookup.status == Some(DefinitionLookupStatus::Resolved)
                && matches!(lookup.targets.as_slice(), [target] if target.proof == UsageProof::Proven)
                && lookup.boundaries.is_empty())
                || (lookup.targets.is_empty()
                    && boundaries.len() == 1
                    && boundaries[0].proof == ProofStatus::Proven
                    && boundaries[0].unmaterialized_external_target().is_some()));
        let mut family_external_remainder = None;
        let mut candidate_indexes = HashMap::<ProcedureHandle, usize>::default();
        let mut final_candidates_truncated = false;
        let mut cancelled_targets_truncated = false;
        let mut materialization_quality = DispatchQuality::Complete;
        // #3507: whether every C++ target this call retained names a member
        // whose declaration rows all answer `closed` for dispatch. The
        // question is a property of the declaration, not of the call, so it is
        // read from the analyzer's joined metadata (an out-of-line definition
        // gets its answer from the include-visible class body) and only for
        // the definitions that actually retained a target.
        let mut cpp_target_dispatch_closed =
            call_language == SemanticLanguage::Standard(Language::Cpp);
        // #2480: whether every concrete (materialized-body) match this call
        // resolved to has a class-hierarchy-proven *empty* override set. A
        // concrete match starts this `true`; it becomes `false` the moment
        // any matched declaration's override set is unproven or non-empty.
        // A proven empty family can discharge the call's override gap.
        // A resolved static member names one body when called through its
        // type; no override family can replace it. Its exact selection does
        // not depend on the declaring class's extensibility (#19374). Only
        // the Python, JavaScript and TypeScript adapters lower a static
        // member as an ordinary bound receiver; other languages already
        // publish static selection as exact, so they keep their existing
        // reads and answers.
        let selected_static_member = matches!(
            call_language.language(),
            Language::Python | Language::JavaScript | Language::TypeScript
        ) && lookup.status == Some(DefinitionLookupStatus::Resolved)
            && !lookup.truncated
            && !lookup.cancelled
            && !lookup.budget_exhausted
            && lookup.boundaries.is_empty()
            && !lookup.targets.is_empty()
            && lookup.targets.iter().all(|target| {
                target.proof == UsageProof::Proven && {
                    let entries = self
                        .workspace
                        .analyzer()
                        .signature_metadata(&target.definition);
                    !entries.is_empty()
                        && entries.iter().all(|metadata| {
                            metadata.callable_modifiers_recorded() && metadata.callable_is_static()
                        })
                }
            });
        let open_receiver_dispatch = (semantic_call.receiver.is_some()
            || open_declaration_only_call)
            && !python_exact_external_receiver
            && resolved_receiver_hint.is_none()
            && !nonvirtual_receiver
            && !selected_static_member
            && !type_selected_method
            && lookup.dispatch_extensibility != Some(DispatchExtensibility::Closed)
            && call_dispatch_gap.is_none_or(call_target_requires_override_enumeration)
            && (lookup.dispatch_extensibility == Some(DispatchExtensibility::Open)
                || call_dispatch_gap.is_some());
        let enumerate_concrete_overrides = self.hierarchy_expansion().concrete_overrides;
        let mut concrete_overrides_proven_absent = true;
        let mut matched_concrete_groups = false;
        let mut unproven_member_family_reasons = Vec::new();
        let lookup_truncated_by_unique_python_receiver =
            python_exact_external_receiver && !lookup.budget_exhausted;
        let mut files_not_lowered: HashMap<ProjectFile, String> = HashMap::default();
        let mut materialized_files: HashMap<ProjectFile, SemanticOutcome<Arc<SemanticArtifact>>> =
            HashMap::default();
        let mut staged_request = request.staged(&mut staged_budget);

        let (go_interface_receiver_refined, go_receiver_work, go_receiver_stop) =
            if call_language == SemanticLanguage::Standard(Language::Go) && go_interface_receiver {
                self.refine_go_interface_receiver_dispatch(
                    call,
                    semantic_call,
                    go_selector_member.as_deref(),
                    &mut target_groups,
                    &mut boundaries,
                    &mut staged_request,
                )?
            } else {
                (false, SemanticWork::default(), None)
            };
        reported_work = reported_work.conservative_add(go_receiver_work);
        if go_receiver_stop.is_some() {
            crate::analyzer::i_analyzer::join_execution_dependence(self.workspace.analyzer());
        }
        if go_receiver_stop
            == Some(crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled)
        {
            request.budget.retain_performed_work(&staged_budget);
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: reported_work,
            });
        }
        let dispatch_execution_cause = go_receiver_stop.or(lookup.dispatch_execution_cause);
        let mut materialization_exceeded = None;
        let mut direct_java_receiver_allocations = None;
        if go_interface_receiver_refined {
            materialization_quality = DispatchQuality::Complete;
        }

        // Exact external construction must be decided before a workspace
        // family can introduce overrides of a different runtime class. The
        // proof accepts no workspace candidate and checks the selected external
        // identity and construction origin itself.
        let mut java_constructed_exceeded = None;
        let mut java_constructed_class = None;
        let early_java_constructed_discharge = if target_groups.is_empty()
            && !go_interface_receiver_refined
            && resolved_receiver_hint.is_none()
        {
            if let Some(gap) = call_dispatch_gap {
                Some(java_exact_constructed_receiver_discharges_gap(
                    self,
                    call,
                    semantic_call,
                    &lookup,
                    &candidates,
                    &boundaries,
                    gap,
                    procedure_call_gap,
                    &[],
                    &mut reported_work,
                    &mut staged_request,
                    &mut java_constructed_exceeded,
                    &mut java_constructed_class,
                )?)
            } else {
                None
            }
        } else {
            None
        };
        if java_constructed_exceeded.is_some() {
            materialization_exceeded = materialization_exceeded.or(java_constructed_exceeded);
        }
        // #2580: an external member has no workspace CodeUnit from which the
        // ordinary member-family inversion can start. Ask the JVM hierarchy
        // seam with the resolver-owned external identity before materializing
        // targets. Every answer queues the workspace members it proved into
        // the ordinary path below; complete-empty is recorded authoritatively.
        // Every non-complete status is retained for the
        // targetless boundary added after dispatch-gap refinement.
        let mut external_workspace_families = HashMap::default();
        if call_dispatch_gap.is_some_and(call_target_requires_override_enumeration)
            && !python_exact_external_receiver
        {
            let is_java = call_language == SemanticLanguage::Standard(Language::Java);
            let receiver_allocation_spans = if is_java && !enumerate_concrete_overrides {
                java_receiver_allocation_spans(call.procedure(), semantic_call)
            } else {
                Vec::new()
            };
            let call_artifact_key = call.procedure().artifact().key();
            let mut external_targets = boundaries
                .iter()
                .filter_map(|boundary| boundary.unmaterialized_external_target.clone())
                .filter(UnmaterializedExternalTarget::has_receiver)
                .collect::<Vec<_>>();
            external_targets.sort();
            external_targets.dedup();
            // The resolver proved the one selected member non-overridable (a
            // final Java method), so no workspace type can override it and its
            // family is empty by the language. Walking every workspace type
            // anyway records an unrelated class's unresolved supertype as a
            // gap of this call (#14293).
            let selected_member_closed = matches!(external_targets.as_slice(), [_])
                && lookup.dispatch_extensibility == Some(DispatchExtensibility::Closed);
            for target in external_targets {
                let Some(identity) = jvm_external_member_identity(&target, call_language) else {
                    continue;
                };
                if selected_member_closed {
                    external_workspace_families
                        .insert(target, ExternalMemberFamilyStatus::Complete);
                    continue;
                }
                // #2277 permits mandatory abstract implementation discovery.
                // Concrete targets stay census-only when overrides are off.
                // Unknown kind expands conservatively and cannot close a family.
                let declaration_is_abstract = is_java
                    .then(|| {
                        external_member_declaration_is_abstract(self.workspace.analyzer(), &target)
                    })
                    .flatten();
                let census_only = is_java
                    && !enumerate_concrete_overrides
                    && declaration_is_abstract == Some(false);
                let answer = if staged_request.charge_execution_traversal(1) {
                    let max_visits = usize::MAX;
                    self.workspace
                        .analyzer()
                        .member_family_provider()
                        .map(|provider| {
                            provider.external_member_family(
                                &identity,
                                max_visits,
                                Some(request.cancellation),
                            )
                        })
                        .unwrap_or_else(
                            crate::analyzer::usages::ExternalMemberFamilyAnswer::unsupported,
                        )
                } else {
                    crate::analyzer::usages::ExternalMemberFamilyAnswer {
                        status: ExternalMemberFamilyStatus::BudgetExhausted,
                        candidates: Vec::new(),
                        visited: 0,
                    }
                };
                let hierarchy_work = SemanticWork {
                    nested_entries: answer.visited,
                    ..SemanticWork::default()
                };
                staged_request.budget.charge_work(hierarchy_work);
                reported_work = reported_work.conservative_add(hierarchy_work);
                let family_status = if (census_only && !answer.candidates.is_empty())
                    || (is_java && declaration_is_abstract.is_none() && answer.is_complete())
                {
                    ExternalMemberFamilyStatus::Unsupported
                } else {
                    answer.status
                };
                if family_requested {
                    family_complete &= family_status == ExternalMemberFamilyStatus::Complete;
                    family_inventory.extend(answer.candidates.iter().cloned());
                    if let Some(is_abstract) = declaration_is_abstract {
                        use crate::analyzer::semantic::DispatchFamilyExternalSummaryInput;
                        family_complete &= target.has_resolver_owned_call_shape();
                        // Even a negative model lookup is an input. Summary
                        // applicability and effects do not define enumeration.
                        let (summary_input, bindings) = match self.active_semantic_models() {
                            None => (DispatchFamilyExternalSummaryInput::Absent, Vec::new()),
                            Some(active) => {
                                let matched =
                                    active.procedure_summaries_for_external_target(&target);
                                let bindings = matched
                                    .records
                                    .iter()
                                    .map(|record| record.bind_unmaterialized_call_shape(&target))
                                    .collect::<Option<Vec<_>>>();
                                let reviewed = matched.applicability
                                    == ProcedureSummaryApplicability::Complete
                                    && matching_summaries_satisfy(&matched, |record| {
                                        record.completeness == Completeness::Complete
                                            && record.covers_overrides
                                    })
                                    && bindings.is_some();
                                let summary_input = if matched.applicability
                                    != ProcedureSummaryApplicability::Complete
                                {
                                    DispatchFamilyExternalSummaryInput::Partial
                                } else if reviewed {
                                    DispatchFamilyExternalSummaryInput::Reviewed
                                } else {
                                    match matched.disposition {
                                        SemanticModelMatchDisposition::Empty => {
                                            DispatchFamilyExternalSummaryInput::Absent
                                        }
                                        SemanticModelMatchDisposition::Conflict => {
                                            DispatchFamilyExternalSummaryInput::Ambiguous
                                        }
                                        SemanticModelMatchDisposition::Unique
                                        | SemanticModelMatchDisposition::Open(_) => {
                                            DispatchFamilyExternalSummaryInput::Partial
                                        }
                                    }
                                };
                                (summary_input, bindings.unwrap_or_default())
                            }
                        };
                        family_external_remainder = Some(
                            crate::analyzer::semantic::DispatchFamilyExternalRemainder::new(
                                &target,
                                is_abstract,
                                summary_input,
                                bindings,
                            ),
                        );
                    } else {
                        // An unknown declaration kind cannot identify which
                        // arms of the family are executable.
                        family_complete = false;
                    }
                }
                // An open family retains known possible overrides (#10497).
                // Concrete Java calls remain census-only with the opt-in off
                // (#2277), except a declaration written inside the receiver's
                // own allocation: an anonymous creation's class body is the
                // receiver's exact runtime type, so its override is not a
                // speculative concrete-override widening.
                for candidate in answer.candidates {
                    // Exact construction selects the runtime class, so a
                    // member owned by another class cannot execute here.
                    // Keep the complete family census and its status above:
                    // modeled-summary closure consumes that same evidence.
                    if early_java_constructed_discharge == Some(true)
                        && let Some(Some(class)) = &java_constructed_class
                        && self
                            .workspace
                            .analyzer()
                            .parent_of(&candidate)
                            .is_some_and(|owner| owner.fq_name_str() != class.as_ref())
                    {
                        continue;
                    }
                    if census_only
                        && !definition_within_receiver_allocation(
                            self.workspace.analyzer(),
                            &candidate,
                            call_artifact_key,
                            &receiver_allocation_spans,
                        )
                    {
                        continue;
                    }
                    if queued_declarations.insert(candidate.clone()) {
                        if family_requested {
                            family_selection_only.insert(candidate.clone());
                        }
                        target_groups.push_back(DispatchTargetGroup {
                            representative: candidate,
                            proof: ProofStatus::Unproven(
                                "dispatch target is a possible workspace implementation of the external member".into(),
                            ),
                            completeness: EvidenceCompleteness::Partial(
                                "dispatch cannot prove one runtime implementation target identity".into(),
                            ),
                            receiver_hint: false,
                            implementor_identity_partial: false,
                            native_incomplete_source_reason: None,
                        });
                    }
                }
                external_workspace_families.insert(target, family_status);
            }
        }

        // #3787: candidates reached through a Go package variable carry the
        // workspace census that proves the variable still holds its
        // function-literal initializer.
        let mut stable_package_values = Vec::new();
        let mut open_bound_candidates = HashSet::default();
        while let Some(group) = target_groups.pop_front() {
            if request.cancellation.is_cancelled() {
                cancelled_targets_truncated |= append_cancelled_target_boundaries(
                    self.workspace.analyzer(),
                    &candidates,
                    &mut boundaries,
                    std::iter::once(group).chain(target_groups.drain(..)),
                    self.limits,
                    call_dispatch_gap,
                    procedure_call_gap,
                )?;
                materialization_quality = DispatchQuality::Cancelled;
                break;
            }
            if !staged_request.charge_execution_traversal(1) {
                append_execution_budget_target_boundaries(
                    self.workspace.analyzer(),
                    &candidates,
                    &mut boundaries,
                    std::iter::once(group).chain(target_groups.drain(..)),
                    self.limits,
                    call_dispatch_gap,
                    procedure_call_gap,
                )?;
                materialization_quality = DispatchQuality::Truncated;
                break;
            }
            // Exact dispatch already performed the structured, language-aware
            // declaration/body expansion. Do not repeat it by global FQN here:
            // that would cross C/C++ link units and bypass dispatch work bounds.
            let mut matched_any = false;
            let mut matched_quality = match &group.proof {
                ProofStatus::Proven => DispatchQuality::Complete,
                ProofStatus::Unproven(_) => DispatchQuality::Unproven,
            };
            let mut failure_quality = DispatchQuality::Complete;
            // Whether the declaration's own file was materialized completely.
            // Only then does "no procedure matched this declaration" mean "this
            // declaration has no body", which is the condition the
            // class-hierarchy expansion below is scoped to.
            let mut complete_materialization = false;
            // Why a declaration without its own body did not reach one.
            let mut no_body_reason = None;
            let mut no_body_cause = None;
            let definition = group.representative.clone();
            let outcome = if let Some(outcome) = materialized_files.get(definition.source()) {
                outcome.clone()
            } else {
                let outcome = match self
                    .workspace
                    .materialize_program_semantics(definition.source(), &mut staged_request)
                {
                    // The target runs, but its file has no artifact. The other
                    // targets stay valid beside an open boundary.
                    Err(error) if error.is_file_scoped() => {
                        files_not_lowered.insert(definition.source().clone(), error.to_string());
                        SemanticOutcome::Unknown {
                            partial: None,
                            work: SemanticWork::default(),
                        }
                    }
                    outcome => outcome?,
                };
                reported_work = reported_work.conservative_add(outcome.work());
                materialized_files.insert(definition.source().clone(), outcome.clone());
                outcome
            };
            if let Some(detail) = files_not_lowered.get(definition.source()) {
                no_body_reason = Some(format!(
                    "the target's file {} could not be lowered: {detail}",
                    crate::path_utils::rel_path_string(definition.source())
                ));
                no_body_cause = Some(DispatchBoundaryPartialCause::Execution(
                    crate::analyzer::read_ledger::DerivationExecutionCause::Provider,
                ));
            }
            let materialized_targets = if open_receiver_dispatch && !group.receiver_hint {
                outcome
                    .available_value()
                    .map(|artifact| {
                        selected_dispatch_procedures(
                            self.workspace.analyzer(),
                            &definition,
                            semantic_call.arguments.len(),
                            artifact,
                        )
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut group_overrides_proven_absent = false;
            if family_requested && family_inventory.contains(&definition) {
                use crate::analyzer::semantic::{
                    DispatchFamilyMemberBody, DispatchFamilyMemberInput,
                };
                let declaration = locator_for_definition(self.workspace.analyzer(), &definition)?;
                let targets = outcome
                    .available_value()
                    .map(|artifact| {
                        procedures_for_definition(self.workspace.analyzer(), &definition, artifact)
                    })
                    .unwrap_or_default();
                let metadata = self.workspace.analyzer().signature_metadata(&definition);
                if metadata
                    .iter()
                    .any(|entry| entry.callable_modifiers_recorded() && entry.callable_is_native())
                {
                    // Body availability is not a hierarchy proof. Defer native
                    // proof work to the owned capture; supplied lookups cannot
                    // demand this additional authority.
                    native_family_inputs.push(definition.clone());
                    family_pending.remove(&definition);
                }
                let abstract_declaration = !metadata.is_empty()
                    && metadata.iter().all(|entry| {
                        entry.callable_override_modifier()
                            == Some(crate::analyzer::CallableOverrideModifier::Abstract)
                    });
                // Multiple bodies for one canonical declaration are an
                // identity ambiguity, independent of runtime selection.
                family_complete &= targets.len() <= 1;
                let body = match targets.as_slice() {
                    [target] => DispatchFamilyMemberBody::Materialized(target.clone()),
                    [] if abstract_declaration => DispatchFamilyMemberBody::AbstractDeclaration,
                    _ => DispatchFamilyMemberBody::Unavailable,
                };
                let selection_only = family_selection_only.contains(&definition);
                let (proof, completeness) = if matches!(outcome, SemanticOutcome::Complete { .. }) {
                    let proof = if selection_only {
                        ProofStatus::Proven
                    } else {
                        group.proof.clone()
                    };
                    let completeness = if let Some(reason) = &group.native_incomplete_source_reason
                    {
                        EvidenceCompleteness::Partial(reason.clone())
                    } else if selection_only {
                        EvidenceCompleteness::Complete
                    } else {
                        group.completeness.clone()
                    };
                    (proof, completeness)
                } else {
                    (
                        ProofStatus::Unproven(
                            "member semantic materialization is not authoritative".into(),
                        ),
                        EvidenceCompleteness::Partial(
                            "member semantic materialization is incomplete".into(),
                        ),
                    )
                };
                let completeness = if body == DispatchFamilyMemberBody::Unavailable {
                    EvidenceCompleteness::Partial("member executable body is unavailable".into())
                } else {
                    completeness
                };
                family_inputs.push(DispatchFamilyMemberInput::new(
                    declaration,
                    body,
                    proof,
                    completeness,
                ));
            }
            let exact_external_artifact =
                outcome.available_value().map(|value| value.key().clone());
            match outcome {
                SemanticOutcome::Complete { value, .. } => {
                    let (has_match, truncated) = retain_artifact_candidates(
                        self.workspace.analyzer(),
                        &definition,
                        semantic_call.arguments.len(),
                        &value,
                        &mut candidates,
                        &mut candidate_indexes,
                        group.proof.clone(),
                        group.completeness.clone(),
                        group.native_incomplete_source_reason.clone(),
                        group.implementor_identity_partial,
                        max_dispatch_targets,
                    );
                    matched_any |= has_match;
                    final_candidates_truncated |= truncated;
                    if !has_match
                        && call_language == SemanticLanguage::Standard(Language::Go)
                        && definition.is_field()
                    {
                        match self.stable_package_function_value(
                            &definition,
                            &value,
                            &staged_request,
                        )? {
                            None => {}
                            Some(Ok(provenance)) => {
                                final_candidates_truncated |= retain_dispatch_candidate(
                                    &mut candidates,
                                    &mut candidate_indexes,
                                    DispatchCandidate::new(
                                        provenance.initializer().clone(),
                                        group.proof.clone(),
                                        group.completeness.clone(),
                                        std::iter::empty(),
                                        OracleLimits::default(),
                                    )
                                    .expect(
                                        "an empty dispatch draft fits every positive provenance limit",
                                    ),
                                    max_dispatch_targets,
                                );
                                stable_package_values.push(provenance);
                                matched_any = true;
                            }
                            Some(Err(reason)) => {
                                no_body_reason = Some(format!(
                                    "package variable `{}` is not proven to hold its function-literal initializer: {reason}",
                                    definition.identifier()
                                ));
                            }
                        }
                    }
                    if has_match && cpp_target_dispatch_closed {
                        let rows = self.workspace.analyzer().signature_metadata(&definition);
                        cpp_target_dispatch_closed = !rows.is_empty()
                            && rows.iter().all(|entry| {
                                entry.dispatch_extensibility()
                                    == Some(DispatchExtensibility::Closed)
                            });
                    }
                    // A selected native-Java source declaration may publish a
                    // semantic callable for candidate-local binding while its
                    // executable body remains outside the workspace. Keep the
                    // candidate, but do not classify that declaration as a
                    // published workspace body for dispatch expansion.
                    complete_materialization = language_for_file(definition.source())
                        != Language::Java
                        || group.native_incomplete_source_reason.is_none();
                }
                SemanticOutcome::Ambiguous {
                    candidates: value, ..
                }
                | SemanticOutcome::Unproven { partial: value, .. } => {
                    let (has_match, truncated) = retain_artifact_candidates(
                        self.workspace.analyzer(),
                        &definition,
                        semantic_call.arguments.len(),
                        &value,
                        &mut candidates,
                        &mut candidate_indexes,
                        ProofStatus::Unproven(
                            "target semantic materialization is not authoritative".into(),
                        ),
                        EvidenceCompleteness::Partial(
                            "target semantic materialization is incomplete".into(),
                        ),
                        group.native_incomplete_source_reason.clone(),
                        false,
                        max_dispatch_targets,
                    );
                    matched_any |= has_match;
                    final_candidates_truncated |= truncated;
                    if has_match {
                        matched_quality =
                            merge_dispatch_quality(matched_quality, DispatchQuality::Unproven);
                    } else {
                        failure_quality =
                            merge_dispatch_quality(failure_quality, DispatchQuality::Unproven);
                    }
                }
                SemanticOutcome::Unknown { partial, .. } => {
                    let has_match = partial.as_ref().is_some_and(|value| {
                        let (has_match, truncated) = retain_artifact_candidates(
                            self.workspace.analyzer(),
                            &definition,
                            semantic_call.arguments.len(),
                            value,
                            &mut candidates,
                            &mut candidate_indexes,
                            ProofStatus::Unproven(
                                "target semantic materialization is unknown".into(),
                            ),
                            EvidenceCompleteness::Partial(
                                "target semantic materialization retained only an unknown partial"
                                    .into(),
                            ),
                            group.native_incomplete_source_reason.clone(),
                            false,
                            max_dispatch_targets,
                        );
                        final_candidates_truncated |= truncated;
                        has_match
                    });
                    matched_any |= has_match;
                    let quality = DispatchQuality::Unknown;
                    if has_match {
                        matched_quality = merge_dispatch_quality(matched_quality, quality);
                    } else {
                        failure_quality = merge_dispatch_quality(failure_quality, quality);
                    }
                }
                SemanticOutcome::Unsupported {
                    capability,
                    partial,
                    ..
                } => {
                    let has_match = partial.as_ref().is_some_and(|value| {
                        let (has_match, truncated) = retain_artifact_candidates(
                            self.workspace.analyzer(),
                            &definition,
                            semantic_call.arguments.len(),
                            value,
                            &mut candidates,
                            &mut candidate_indexes,
                            ProofStatus::Unproven(
                                format!(
                                    "target semantic materialization does not completely support {}",
                                    capability.label()
                                )
                                .into(),
                            ),
                            EvidenceCompleteness::Partial(
                                "target semantic materialization retained an unsupported partial"
                                    .into(),
                            ),
                            group.native_incomplete_source_reason.clone(),
                            false,
                            max_dispatch_targets,
                        );
                        final_candidates_truncated |= truncated;
                        has_match
                    });
                    matched_any |= has_match;
                    let quality = DispatchQuality::Unsupported(capability);
                    if has_match {
                        matched_quality = merge_dispatch_quality(matched_quality, quality);
                    } else {
                        failure_quality = merge_dispatch_quality(failure_quality, quality);
                    }
                }
                SemanticOutcome::ExceededBudget {
                    partial, exceeded, ..
                } => {
                    if let Some(value) = partial {
                        let (has_match, truncated) = retain_artifact_candidates(
                            self.workspace.analyzer(),
                            &definition,
                            semantic_call.arguments.len(),
                            &value,
                            &mut candidates,
                            &mut candidate_indexes,
                            ProofStatus::Unproven(
                                "target semantic materialization exceeded its budget".into(),
                            ),
                            EvidenceCompleteness::Partial(
                                "target semantic materialization retained a budget-limited partial"
                                    .into(),
                            ),
                            group.native_incomplete_source_reason.clone(),
                            false,
                            max_dispatch_targets,
                        );
                        matched_any |= has_match;
                        final_candidates_truncated |= truncated;
                    }
                    boundaries.push(truncated_dispatch_boundary());
                    materialization_exceeded = Some(exceeded);
                    materialization_quality = DispatchQuality::Truncated;
                }
                SemanticOutcome::Cancelled { partial, .. } => {
                    if let Some(value) = partial {
                        let (has_match, truncated) = retain_artifact_candidates(
                            self.workspace.analyzer(),
                            &definition,
                            semantic_call.arguments.len(),
                            &value,
                            &mut candidates,
                            &mut candidate_indexes,
                            ProofStatus::Unproven(
                                "target semantic materialization was cancelled".into(),
                            ),
                            EvidenceCompleteness::Partial(
                                "target semantic materialization retained a cancelled partial"
                                    .into(),
                            ),
                            group.native_incomplete_source_reason.clone(),
                            false,
                            max_dispatch_targets,
                        );
                        matched_any |= has_match;
                        final_candidates_truncated |= truncated;
                    }
                    materialization_quality = DispatchQuality::Cancelled;
                }
            }

            let interruption = materialization_interruption(
                materialization_quality,
                materialization_exceeded.is_some(),
                request.cancellation,
            );
            if matched_any {
                materialization_quality =
                    merge_dispatch_quality(materialization_quality, matched_quality);
                // A materialized body proves availability, not runtime
                // selection. Open receiver calls retain known overrides as
                // possible targets and keep the bound body unproven unless
                // the family proves that overrides are absent.
                // An anonymous Java class has no name by which a separate
                // subtype can extend it. Do not add unrelated family arms
                // before the later singleton-allocation refinement can select
                // its body, including when that allocation flows via a local.
                let java_anonymous_method = call_language
                    == SemanticLanguage::Standard(Language::Java)
                    && self
                        .workspace
                        .analyzer()
                        .parent_of(&definition)
                        .is_some_and(|owner| owner.is_class() && owner.is_anonymous())
                    && !materialized_targets.is_empty()
                    && materialized_targets.iter().all(|target| {
                        target
                            .semantics()
                            .locator()
                            .declaration()
                            .segments()
                            .iter()
                            .rev()
                            .find(|segment| segment.kind() == DeclarationSegmentKind::Type)
                            .is_some_and(|owner| owner.name().is_none())
                    });
                let inside_direct_java_receiver = java_anonymous_method
                    && definition_within_receiver_allocation(
                        self.workspace.analyzer(),
                        &definition,
                        call.procedure().artifact().key(),
                        direct_java_receiver_allocations.get_or_insert_with(|| {
                            java_receiver_allocation_spans(call.procedure(), semantic_call)
                        }),
                    );
                if complete_materialization
                    && !group.receiver_hint
                    && !go_interface_receiver_refined
                    && !inside_direct_java_receiver
                    && !java_anonymous_method
                    && !type_selected_method
                    && !nonvirtual_receiver
                    && call_dispatch_gap.is_none_or(call_target_requires_override_enumeration)
                {
                    if staged_request.charge_execution_traversal(1) {
                        matched_concrete_groups = true;
                        let (implementor_targets, family_outcome) = virtual_dispatch_member_family(
                            self.workspace.analyzer(),
                            &group.representative,
                            request.cancellation,
                        );
                        if family_requested && family_roots.contains(&definition) {
                            family_pending.remove(&definition);
                            if !native_family_inputs.contains(&definition) {
                                family_complete &= family_outcome == Some(crate::analyzer::structural::resolution::MemberFamilyOutcome::Proven);
                            }
                        } else if family_requested
                            && !family_roots.is_empty()
                            && family_outcome.is_some()
                        {
                            // Source-root inversion can retain an arm with an
                            // unresolved second parent. External-root families
                            // instead use #10497's complete source/artifact
                            // ancestry proof, including its unresolved parents.
                            family_complete &= family_outcome == Some(crate::analyzer::structural::resolution::MemberFamilyOutcome::Proven);
                        }
                        if family_requested {
                            match &implementor_targets {
                                ImplementorTargets::Proven(members)
                                | ImplementorTargets::Unproven {
                                    established: members,
                                    ..
                                } => {
                                    family_inventory.extend(members.iter().cloned());
                                    if !enumerate_concrete_overrides
                                        && (family_roots.contains(&definition)
                                            || members.iter().any(|member| {
                                                !queued_declarations.contains(member)
                                            }))
                                        && !members.is_empty()
                                    {
                                        family_complete = false;
                                    }
                                }
                                ImplementorTargets::NotApplicable => {}
                            }
                        }
                        if let ImplementorTargets::Unproven {
                            reason: Some(reason),
                            ..
                        } = &implementor_targets
                        {
                            unproven_member_family_reasons.push(reason.label());
                        }
                        match implementor_targets {
                            ImplementorTargets::Proven(overrides) if overrides.is_empty() => {
                                group_overrides_proven_absent = true;
                                // Proven: no workspace declaration overrides
                                // this member. `concrete_overrides_proven_absent`
                                // stays true.
                            }
                            ImplementorTargets::Proven(overrides)
                            | ImplementorTargets::Unproven {
                                established: overrides,
                                ..
                            } => {
                                concrete_overrides_proven_absent = false;
                                if enumerate_concrete_overrides {
                                    for overriding in overrides {
                                        if queued_declarations.insert(overriding.clone()) {
                                            if family_requested {
                                                family_selection_only.insert(overriding.clone());
                                            }
                                            target_groups.push_back(DispatchTargetGroup {
                                                representative: overriding,
                                                proof: ProofStatus::Unproven(
                                                    "dispatch target is a possible override".into(),
                                                ),
                                                completeness: EvidenceCompleteness::Partial(
                                                    "dispatch cannot prove one complete override target identity"
                                                        .into(),
                                                ),
                                                receiver_hint: false,
                                                implementor_identity_partial: false,
                                                native_incomplete_source_reason: None,
                                            });
                                        }
                                    }
                                }
                            }
                            ImplementorTargets::NotApplicable => {
                                // No applicable member-family proof establishes
                                // whether overrides exist.
                                concrete_overrides_proven_absent = false;
                            }
                        }
                    } else {
                        // The expansion could not be charged, so the target set
                        // is knowingly short of the overrides that could run,
                        // and the empty-override proof this call would have
                        // needed to discharge its dispatch gap was not taken.
                        concrete_overrides_proven_absent = false;
                        if enumerate_concrete_overrides {
                            materialization_quality = merge_dispatch_quality(
                                materialization_quality,
                                DispatchQuality::Truncated,
                            );
                        }
                    }
                }
                if open_receiver_dispatch
                    && !group.receiver_hint
                    && !go_interface_receiver_refined
                    && !inside_direct_java_receiver
                    && (open_declaration_only_call || !group_overrides_proven_absent)
                {
                    // A static member names one body when called through its
                    // type; no override family can replace it. Its exact
                    // selection does not depend on the declaring class's
                    // extensibility (#19374). A call that names only a trait's
                    // declaration has not selected that body, even when the
                    // workspace has no impl that replaces it.
                    open_bound_candidates.extend(materialized_targets.into_iter().filter(
                        |target| {
                            open_declaration_only_call || !target.semantics().properties().is_static
                        },
                    ));
                }
            } else if interruption.is_none() {
                let target =
                    locator_for_definition(self.workspace.analyzer(), &group.representative)?;
                boundaries.push(DispatchBoundary {
                    executed_external_target: None,
                    from_import_boundary: false,
                    kind: DispatchBoundaryKind::Unmaterialized(target.clone()),
                    external_callee_identity: None,
                    exact_external_target: exact_external_artifact.as_ref().and_then(|artifact| {
                        exact_external_procedure_target(
                            self.workspace.analyzer(),
                            &group.representative,
                            artifact,
                            target.clone(),
                            semantic_call.receiver.is_some(),
                        )
                        .map(|mut target| {
                            target.unadmitted_receiver_deref = lookup
                                .exact_external_call
                                .as_ref()
                                .is_some_and(|proof| proof.unadmitted_receiver_deref);
                            target.with_receiver_adjustments(
                                lookup
                                    .exact_external_call
                                    .as_ref()
                                    .map(|proof| proof.receiver_adjustments.clone())
                                    .unwrap_or_default(),
                            )
                        })
                    }),
                    unmaterialized_external_target: None,
                    proof: group.proof.clone(),
                    completeness: EvidenceCompleteness::Partial(
                        no_body_reason
                            .unwrap_or_else(|| {
                                "equivalent callable declarations have no published workspace body"
                                    .to_owned()
                            })
                            .into(),
                    ),
                    partial_cause: no_body_cause,
                    provenance: Box::new([]),
                });
                let missing_quality = if failure_quality == DispatchQuality::Complete {
                    DispatchQuality::Unproven
                } else {
                    failure_quality
                };
                materialization_quality =
                    merge_dispatch_quality(materialization_quality, missing_quality);
                // The declaration's own file was analyzed completely and still
                // published no body for it, so this callee is an interface or
                // abstract member and the code that runs is in the workspace
                // types below it (#2205). Queue those implementors as further
                // dispatch targets. They stay `Unproven`, and the boundary
                // pushed just above stays with them, so the answer says "the
                // named callee has no body, and these are the members that
                // could run" rather than claiming a resolved edge.
                if complete_materialization
                    && !group.receiver_hint
                    && !type_selected_method
                    && !nonvirtual_receiver
                    && call_dispatch_gap.is_none_or(call_target_requires_override_enumeration)
                {
                    if staged_request.charge_execution_traversal(1) {
                        let (implementor_targets, family_outcome) = virtual_dispatch_member_family(
                            self.workspace.analyzer(),
                            &group.representative,
                            request.cancellation,
                        );
                        if family_requested && family_roots.contains(&definition) {
                            family_pending.remove(&definition);
                            if !native_family_inputs.contains(&definition) {
                                family_complete &= family_outcome == Some(crate::analyzer::structural::resolution::MemberFamilyOutcome::Proven);
                            }
                        } else if family_requested
                            && !family_roots.is_empty()
                            && family_outcome.is_some()
                        {
                            // Source-root inversion can retain an arm with an
                            // unresolved second parent. External-root families
                            // instead use #10497's complete source/artifact
                            // ancestry proof, including its unresolved parents.
                            family_complete &= family_outcome == Some(crate::analyzer::structural::resolution::MemberFamilyOutcome::Proven);
                        }
                        if let ImplementorTargets::Proven(implementors)
                        | ImplementorTargets::Unproven {
                            established: implementors,
                            ..
                        } = implementor_targets
                        {
                            if family_requested {
                                family_inventory.extend(implementors.iter().cloned());
                            }
                            for implementor in implementors {
                                if queued_declarations.insert(implementor.clone()) {
                                    if family_requested {
                                        family_selection_only.insert(implementor.clone());
                                    }
                                    target_groups.push_back(DispatchTargetGroup {
                                        representative: implementor,
                                        proof: ProofStatus::Unproven(
                                            "dispatch target is a possible implementor".into(),
                                        ),
                                        completeness: EvidenceCompleteness::Partial(
                                            "dispatch cannot prove one complete implementor target identity"
                                                .into(),
                                        ),
                                        receiver_hint: false,
                                        implementor_identity_partial: true,
                                        native_incomplete_source_reason: None,
                                    });
                                }
                            }
                        }
                    } else {
                        // The expansion this body-less callee needs could not be
                        // charged, so the target set is knowingly short of the
                        // members that could run. Say so instead of answering as
                        // if the hierarchy had been consulted.
                        materialization_quality = merge_dispatch_quality(
                            materialization_quality,
                            DispatchQuality::Truncated,
                        );
                    }
                }
            }

            if let Some(interruption) = interruption {
                if interruption == MaterializationInterruption::Cancelled {
                    let current = (!matched_any).then_some(group);
                    cancelled_targets_truncated |= append_cancelled_target_boundaries(
                        self.workspace.analyzer(),
                        &candidates,
                        &mut boundaries,
                        current.into_iter().chain(target_groups.drain(..)),
                        self.limits,
                        call_dispatch_gap,
                        procedure_call_gap,
                    )?;
                    materialization_quality = DispatchQuality::Cancelled;
                }
                break;
            }
        }

        // A structured ambiguous call names possible local bodies without
        // proving which one runs. Preserve those candidates in the shared
        // dispatch projection while keeping each arm partial; this applies
        // across languages and does not let a lower-level single-target
        // lookup erase the call site's explicit ambiguity.
        if let CallableTargetResolution::Ambiguous(declared_targets) =
            &semantic_call.declared_targets
        {
            for declared_target in declared_targets.iter() {
                let CallableTarget::Local(procedure_id) = declared_target else {
                    continue;
                };
                let target = call
                    .procedure()
                    .artifact()
                    .procedure_handle(*procedure_id)
                    .expect("validated local call target has a procedure row");
                let proof_reason: Box<str> =
                    "the call site retains multiple possible local bodies".into();
                let completeness_reason: Box<str> =
                    "ambiguous call targets do not cover one selected body".into();
                if let Some(index) = candidate_indexes.get(&target).cloned() {
                    let candidate = candidates
                        .get_mut(index)
                        .expect("dispatch candidate index points into the candidate list");
                    candidate.proof = ProofStatus::Unproven(proof_reason);
                    candidate.completeness = EvidenceCompleteness::Partial(completeness_reason);
                    candidate.partial_cause = Some(brokk_bifrost_semantic::analyzer::semantic::oracle::dispatch::DispatchCandidatePartialCause::Unattributed);
                } else {
                    let candidate = DispatchCandidate::new(
                        target,
                        ProofStatus::Unproven(proof_reason),
                        EvidenceCompleteness::Partial(completeness_reason),
                        std::iter::empty(),
                        self.limits,
                    )
                    .map_err(|error| {
                        SemanticProviderError::internal(format!(
                            "ambiguous local dispatch candidate is invalid: {error}"
                        ))
                    })?;
                    final_candidates_truncated |= retain_dispatch_candidate(
                        &mut candidates,
                        &mut candidate_indexes,
                        candidate,
                        max_dispatch_targets,
                    );
                }
            }
            if !boundaries
                .iter()
                .any(|boundary| boundary.kind == DispatchBoundaryKind::Unresolved)
            {
                boundaries.push(DispatchBoundary {
                    executed_external_target: None,
                    from_import_boundary: false,
                    kind: DispatchBoundaryKind::Unresolved,
                    external_callee_identity: None,
                    exact_external_target: None,
                    unmaterialized_external_target: None,
                    proof: ProofStatus::Unproven(
                        "the call site retains multiple possible local bodies".into(),
                    ),
                    completeness: EvidenceCompleteness::Partial(
                        "ambiguous call resolution leaves an open target boundary".into(),
                    ),
                    partial_cause: None,
                    provenance: Box::new([]),
                });
            }
        }

        if final_candidates_truncated {
            if !boundaries
                .iter()
                .any(|boundary| boundary.kind == DispatchBoundaryKind::Truncated)
            {
                boundaries.push(truncated_dispatch_boundary());
            }
            materialization_quality =
                merge_dispatch_quality(materialization_quality, DispatchQuality::Truncated);
        }

        let resolved_receiver_refined = resolved_receiver_hint.is_some()
            && materialization_quality == DispatchQuality::Complete
            && materialization_exceeded.is_none()
            && !final_candidates_truncated
            && !request.cancellation.is_cancelled()
            && boundaries.is_empty()
            && !candidates.is_empty()
            && candidates.iter().all(|candidate| {
                matches!(candidate.proof, ProofStatus::Proven)
                    && matches!(candidate.completeness, EvidenceCompleteness::Complete)
            });
        let hint_refinement_complete = resolved_receiver_refined
            || hinted_dispatch.is_some_and(|hint_set| {
                hint_set.exhaustive()
                    && hint_set.proof() == DispatchHintProof::Proven
                    && (hinted_arms_materialized || python_exact_external_receiver)
                    && materialization_exceeded.is_none()
                    && !final_candidates_truncated
                    && !request.cancellation.is_cancelled()
                    && boundaries.iter().all(|boundary| {
                        boundary.kind == DispatchBoundaryKind::Unresolved
                            || displaceable_heuristic_external_boundaries.contains(boundary)
                            || matches!(
                                &boundary.kind,
                                DispatchBoundaryKind::External(Some(target))
                                    if hinted_external_targets.contains(target)
                                        && (matches!(
                                            boundary.completeness,
                                            EvidenceCompleteness::Complete
                                        ) || (boundary.proof == ProofStatus::Proven
                                            && (python_exact_external_receiver
                                                || boundary.unmaterialized_external_target().is_some_and(|t| hinted_covered_external_targets.contains(t)))))
                            )
                    })
            });
        if hint_refinement_complete {
            boundaries.retain(|boundary| {
                boundary.kind != DispatchBoundaryKind::Unresolved
                    && !displaceable_heuristic_external_boundaries.contains(boundary)
            });
        }

        let (anonymous_receiver_refined, receiver_refinement_work) = self
            .refine_java_anonymous_receiver_dispatch(
                call,
                semantic_call,
                &mut candidates,
                &mut boundaries,
                &mut staged_request,
            )?;
        reported_work = reported_work.conservative_add(receiver_refinement_work);
        if anonymous_receiver_refined {
            materialization_quality = DispatchQuality::Complete;
        }

        let resolver_proven_external_static =
            resolver_proven_external_static_boundary(lookup.status, &candidates, &boundaries)
                && !open_declaration_only_call;
        // An exact closed receiver proof names one method on
        // one concrete nominal type. Rust inherent methods and Go concrete
        // method sets cannot acquire overrides.
        // A unique complete procedure summary additionally closes the external
        // body boundary; without one, effects remain partial. Trait, ambiguous,
        // incomplete, or merely name-matched receivers never receive this
        // resolver proof and keep the generic gap below.
        let proven_bound_receiver = resolver_proven_closed_bound_receiver_boundary(
            call_language,
            lookup.status,
            lookup.exact_external_call.as_ref(),
            &candidates,
            &boundaries,
        );
        let proven_bound_receiver_dispatch = proven_bound_receiver.is_some();
        let modeled_bound_receiver_closure = proven_bound_receiver
            .filter(|target| active_unique_complete_receiver_summary(self, target))
            .cloned();
        let selected_receiver = proven_bound_receiver.cloned();
        if let Some(target) = &modeled_bound_receiver_closure {
            for boundary in &mut boundaries {
                if boundary.unmaterialized_external_target() == Some(target) {
                    boundary.completeness = EvidenceCompleteness::Complete;
                    boundary.partial_cause = None;
                }
            }
        }
        // Retain declaration selection independently of the external body's
        // completeness; only the existing exact Closed receiver check sets it.
        if let Some(selected) = selected_receiver {
            for boundary in &mut boundaries {
                if let Some(target) = &mut boundary.unmaterialized_external_target
                    && *target == selected
                {
                    target.resolver_closed_bound_receiver = true;
                }
            }
        }
        let resolver_proven_java_nonvirtual = resolver_proven_java_nonvirtual_boundary(
            call_language,
            lookup.status,
            lookup.exact_external_call.as_ref(),
            &candidates,
            &boundaries,
            call_dispatch_gap,
        );
        // #3406: a require-bound or namespace-bound JS/TS member call whose
        // exact resolver proved the external member closes its residual
        // dynamic-dispatch arm when the activated models carry one complete,
        // override-covering procedure summary for that exact member and no
        // workspace source can replace the member value first. The reviewed
        // summary then also supplies the call's complete transfer set, so the
        // external boundary stops stating the body as unobserved. A call
        // without such a summary, or with a visible member write or
        // module-object escape, keeps the arm and stays honestly open.
        let (js_ts_modeled_member_closure, js_ts_closes_body, js_ts_member_mutation_unproven) = {
            let shape =
                js_ts_proven_external_member_boundary(call_language, &candidates, &boundaries)
                    .and_then(|target| {
                        active_covering_complete_summary_closure(self, target).map(|closure| {
                            (
                                target,
                                matches!(closure, SummaryBoundaryClosure::TargetAndBody),
                            )
                        })
                    });
            let mutation_free = shape.map(|(target, _)| {
                js_ts_module_root.as_ref().is_some_and(|root| {
                    let (owner, member) = root
                        .as_ref()
                        .map_or((target.owner_fqn(), target.member()), |(owner, member)| {
                            (owner.as_str(), member.as_str())
                        });
                    let (closed, base_work, nested_work) = js_ts_module_member_closure_with_work(
                        self.workspace.analyzer(),
                        owner,
                        member,
                        root.is_some(),
                        request.cancellation,
                    );
                    request.budget.charge_work(SemanticWork {
                        events: base_work,
                        ..SemanticWork::default()
                    });
                    if let Some(nested_work) = nested_work {
                        request.budget.charge_work(SemanticWork {
                            events: nested_work,
                            ..SemanticWork::default()
                        });
                    }
                    closed
                })
            });
            let closure = match (shape, mutation_free) {
                (Some((target, closes_body)), Some(true)) => Some((target.clone(), closes_body)),
                _ => None,
            };
            let unproven = shape.is_some() && closure.is_none();
            let (closure, closes_body) = closure.map_or((None, false), |(target, closes_body)| {
                (Some(target), closes_body)
            });
            (closure, closes_body, unproven)
        };
        // Java, C# and PHP receiver resolution carry the same exact owner/member
        // and arity proof for an external instance method. A complete summary
        // that explicitly covers overrides closes the external member family;
        // without that author claim, an XmlWriter-style virtual call must
        // retain its dynamic-dispatch gap.
        let (modeled_external_member_closure, modeled_closes_body) =
            proven_external_member_boundary(
                call_language,
                lookup.exact_external_call.as_ref(),
                &candidates,
                &boundaries,
            )
            .filter(|target| {
                // A reviewed summary covers the external remainder only. Java
                // also needs a complete workspace census, including when the
                // concrete-override switch permits only a complete-empty proof.
                call_language != SemanticLanguage::Standard(Language::Java)
                    || external_workspace_families.get(*target)
                        == Some(&ExternalMemberFamilyStatus::Complete)
            })
            .and_then(|target| {
                active_covering_complete_summary_closure(self, target).map(|closure| {
                    (
                        target.clone(),
                        matches!(closure, SummaryBoundaryClosure::TargetAndBody),
                    )
                })
            })
            .map_or((None, false), |(target, closes_body)| {
                (Some(target), closes_body)
            });
        // The Python analogue: a receiverless call of an imported module's
        // function whose exact resolver proved the external member and whose
        // activated models carry one complete summary for it. The same
        // replacement hazard has to be absent before the boundary is upgraded.
        let (
            python_modeled_function_closure,
            python_closes_body,
            python_function_mutation_unproven,
        ) = {
            let boundary_target =
                python_proven_external_function_boundary(call_language, &candidates, &boundaries);
            let shape = boundary_target.and_then(|target| {
                active_covering_complete_summary_closure(self, target).map(|closure| {
                    (
                        target,
                        matches!(closure, SummaryBoundaryClosure::TargetAndBody),
                    )
                })
            });
            let closure = shape
                .filter(|(target, _)| {
                    python_module_member_mutation_free(self.workspace.analyzer(), target, request)
                })
                .map(|(target, closes_body)| (target.clone(), closes_body));
            let unproven = shape.is_some() && closure.is_none();
            let (closure, closes_body) = closure.map_or((None, false), |(target, closes_body)| {
                (Some(target), closes_body)
            });
            (closure, closes_body, unproven)
        };
        let python_external_class_call = python_external_class_result_call(
            self,
            call.procedure(),
            call_language,
            &candidates,
            &boundaries,
            semantic_call,
            constructor,
        );
        // When the reviewed summary is active but a member write or a
        // module-object escape may replace the member, the plan-level authored
        // closure must not close the residual arm over the write: the call may
        // not dispatch to the modeled member at all. Refuse the workspace half
        // the same way an unenumerated hierarchy refuses it (#2371), so the
        // run stays typed inconclusive instead of asserting a precision the
        // authored claim does not cover.
        for (target, closes_body) in [
            (&modeled_external_member_closure, modeled_closes_body),
            (&js_ts_modeled_member_closure, js_ts_closes_body),
            (&python_modeled_function_closure, python_closes_body),
        ] {
            let Some(target) = target.as_ref().filter(|_| closes_body) else {
                continue;
            };
            for boundary in &mut boundaries {
                if boundary.unmaterialized_external_target() == Some(target) {
                    boundary.completeness = EvidenceCompleteness::Complete;
                    boundary.partial_cause = None;
                }
            }
        }
        if let Some(class_call) = &python_external_class_call {
            let [boundary] = boundaries.as_mut_slice() else {
                unreachable!("external class call helper returned for one boundary");
            };
            boundary.kind =
                DispatchBoundaryKind::External(Some(class_call.target.locator().clone()));
            boundary.external_callee_identity = Some(class_call.identity.clone());
            boundary.unmaterialized_external_target = Some(class_call.target.clone());
            boundary.proof = ProofStatus::Proven;
            if class_call.closes_body {
                boundary.completeness = EvidenceCompleteness::Complete;
                boundary.partial_cause = None;
            }
        }
        if js_ts_member_mutation_unproven || python_function_mutation_unproven {
            boundaries.push(modeled_member_mutation_unproven_boundary());
            materialization_quality =
                merge_dispatch_quality(materialization_quality, DispatchQuality::Truncated);
        }
        // An implicit constructor is represented by its resolved class rather
        // than an executable procedure. Special dispatch still selects that
        // single target exactly; missing formals/body remain partial evidence.
        let implicit_constructor_dispatch_closed = call_language
            == SemanticLanguage::Standard(Language::Java)
            && call_dispatch_gap.is_some_and(|gap| {
                gap.dispatch
                    == brokk_bifrost_semantic::analyzer::semantic::CallTargetDispatch::Special
            })
            && lookup.status == Some(DefinitionLookupStatus::Resolved)
            && matches!(lookup.targets.as_slice(), [target]
                if target.definition.is_class() && target.proof == UsageProof::Proven)
            && lookup.boundaries.is_empty()
            && !lookup.truncated
            && !lookup.cancelled
            && !lookup.budget_exhausted;
        let java_constructed_discharge = if !implicit_constructor_dispatch_closed
            && !anonymous_receiver_refined
            && !go_interface_receiver_refined
            && !hint_refinement_complete
        {
            if let Some(answer) = early_java_constructed_discharge.filter(|_| candidates.is_empty())
            {
                answer
            } else if let Some(gap) = call_dispatch_gap {
                java_exact_constructed_receiver_discharges_gap(
                    self,
                    call,
                    semantic_call,
                    &lookup,
                    &candidates,
                    &boundaries,
                    gap,
                    procedure_call_gap,
                    &unproven_member_family_reasons,
                    &mut reported_work,
                    &mut staged_request,
                    &mut java_constructed_exceeded,
                    &mut java_constructed_class,
                )?
            } else {
                false
            }
        } else {
            false
        };
        if !java_constructed_discharge
            && !implicit_constructor_dispatch_closed
            && !anonymous_receiver_refined
            && !go_interface_receiver_refined
            && !hint_refinement_complete
            && let Some(gap) = call_dispatch_gap
            && let Some(executed) = java_executed_external_target(
                self,
                call,
                semantic_call,
                &lookup,
                &candidates,
                &boundaries,
                gap,
                procedure_call_gap,
                &unproven_member_family_reasons,
                &mut reported_work,
                &mut staged_request,
                &mut java_constructed_exceeded,
                &mut java_constructed_class,
            )?
        {
            // The declared target, proof and gap remain unchanged.
            boundaries[0].executed_external_target = Some(executed);
        }
        if java_constructed_exceeded.is_some() {
            materialization_exceeded = materialization_exceeded.or(java_constructed_exceeded);
        }
        let call_dispatch_gap = (!implicit_constructor_dispatch_closed
            && !anonymous_receiver_refined
            && !go_interface_receiver_refined
            && !hint_refinement_complete)
            .then_some(call_dispatch_gap)
            .flatten()
            .filter(|gap| {
                !java_constructed_discharge
                    && !closed_dispatch_discharges_gap(&candidates, gap)
                    && !proven_static_target_discharges_gap(
                        call.procedure(),
                        &semantic_call.declared_targets,
                        semantic_call.receiver.is_none(),
                        &candidates,
                        &boundaries,
                        lookup.status == Some(DefinitionLookupStatus::Resolved),
                        materialization_quality,
                        gap,
                    )
                    && !exact_nonvirtual_member_dispatch_discharges_gap(
                        lookup.status == Some(DefinitionLookupStatus::Resolved),
                        &candidates,
                        &boundaries,
                        materialization_quality,
                        match call_language {
                            SemanticLanguage::Standard(Language::Cpp) => cpp_target_dispatch_closed,
                            SemanticLanguage::Standard(
                                Language::Java | Language::Rust | Language::Ruby,
                            ) => nonvirtual_receiver,
                            _ => false,
                        },
                        gap,
                    )
                    && !concrete_overrides_proven_absent_discharges_gap(
                        &candidates,
                        &boundaries,
                        gap,
                        matched_concrete_groups,
                        concrete_overrides_proven_absent,
                    )
                    && !exact_closed_external_dispatch_discharges_gap(
                        exact_closed_external_call,
                        call_language,
                        &candidates,
                        &boundaries,
                        gap,
                    )
                    && !resolver_proven_external_static_dispatch_discharges_gap(
                        resolver_proven_external_static || resolver_proven_java_nonvirtual,
                        gap,
                    )
                    && !(proven_bound_receiver_dispatch
                        && matches!(
                            gap.capability,
                            SemanticCapability::Calls | SemanticCapability::DynamicDispatch
                        )
                        && matches!(
                            gap.kind,
                            SemanticGapKind::Unknown | SemanticGapKind::Unproven
                        ))
                    && !kotlin_external_declared_callee_discharges_gap(
                        call_language,
                        lookup.status,
                        &candidates,
                        &boundaries,
                        semantic_call.receiver.is_none(),
                        gap,
                    )
                    && !((modeled_external_member_closure.is_some()
                        || js_ts_modeled_member_closure.is_some()
                        || python_modeled_function_closure.is_some())
                        && is_target_dispatch_gap(gap)
                        && matches!(
                            gap.kind,
                            SemanticGapKind::Unknown | SemanticGapKind::Unproven
                        ))
                    && !(python_external_class_call.is_some()
                        && matches!(
                            gap.capability,
                            SemanticCapability::Calls | SemanticCapability::DynamicDispatch
                        )
                        && matches!(
                            gap.kind,
                            SemanticGapKind::Unknown | SemanticGapKind::Unproven
                        ))
            });
        let gap_exceeded = call_dispatch_gap
            .and_then(|gap| gap.budget)
            .or_else(|| procedure_call_gap.and_then(|gap| gap.budget));
        if let Some(gap) = call_dispatch_gap.filter(|gap| {
            !(python_exact_external_receiver
                && is_target_dispatch_gap(gap)
                && matches!(
                    gap.kind,
                    SemanticGapKind::Unknown | SemanticGapKind::Unproven
                )
                && gap.budget.is_none())
        }) {
            materialization_quality = merge_dispatch_quality(
                materialization_quality,
                apply_dynamic_dispatch_gap(gap, &unproven_member_family_reasons, &mut boundaries),
            );
        }
        if let Some(gap) = procedure_call_gap.filter(|gap| {
            !(semantic_call.receiver.is_none()
                && !type_selected_method
                && plain_function_call_discharges_procedure_gap(
                    proven_plain_function_call,
                    resolver_proven_external_static,
                    &candidates,
                    gap,
                ))
        }) {
            materialization_quality = merge_dispatch_quality(
                materialization_quality,
                apply_procedure_call_gap(gap, &mut boundaries),
            );
        }
        // A path call carries no dynamic-dispatch gap, so nothing above leaves
        // declaration-only evidence unproven.
        if open_declaration_only_call && call_dispatch_gap.is_none() {
            push_dispatch_gap_boundary(
                SemanticGapKind::Unproven,
                "the selected trait item does not prove which implementation runs".to_owned(),
                "the trait item's implementation set is open".to_owned(),
                &mut boundaries,
            );
            materialization_quality =
                merge_dispatch_quality(materialization_quality, DispatchQuality::Unproven);
        }

        // #2371/#2580: an ordinary external member call needs the workspace
        // implementor family enumerated before its residual dynamic-dispatch
        // gap can close. An exact Python constructor receiver has a narrower
        // proof: C3 selected the pack declaration for the exact class, its
        // callable shape is complete, and no workspace replacement is visible.
        // That proof closes this member call without requiring overload-family
        // completeness, which a Python CSMI declaration cannot establish.
        let mut workspace_hierarchy_unenumerated = false;
        if call_dispatch_gap.is_some_and(call_target_requires_override_enumeration)
            && !python_exact_external_receiver
        {
            let mut classified_targets = HashSet::default();
            let statuses = boundaries
                .iter()
                .filter_map(|boundary| match &boundary.kind {
                    DispatchBoundaryKind::External(Some(_)) => {
                        boundary.unmaterialized_external_target.as_ref()
                    }
                    _ => None,
                })
                // The exact Python function closure above already discharges
                // this target. Keep the prior unresolved-hierarchy evidence
                // for every other external function, including C/C++ calls.
                .filter(|target| python_modeled_function_closure.as_ref() != Some(*target))
                .filter(|target| classified_targets.insert((*target).clone()))
                .filter_map(|target| {
                    if let Some(status) = external_workspace_families.get(target) {
                        return (*status != ExternalMemberFamilyStatus::Complete)
                            .then_some(*status);
                    }
                    (!external_member_workspace_override_proven_absent(
                        self.workspace.analyzer(),
                        target,
                    ))
                    .then_some(ExternalMemberFamilyStatus::Unsupported)
                })
                .collect::<Vec<_>>();
            if !statuses.is_empty() {
                for status in statuses {
                    boundaries.push(workspace_hierarchy_unenumerated_boundary(status));
                    materialization_quality = merge_dispatch_quality(
                        materialization_quality,
                        workspace_hierarchy_unenumerated_quality(status),
                    );
                }
                workspace_hierarchy_unenumerated = true;
            }
        }

        candidates.sort_by(|left, right| {
            left.target
                .semantics()
                .locator()
                .cmp(right.target.semantics().locator())
        });
        boundaries.sort_by(compare_dispatch_boundaries);
        boundaries.dedup();
        if boundaries
            .iter()
            .any(|boundary| boundary.kind == DispatchBoundaryKind::Unresolved)
        {
            // A typed unresolved arm is itself unproven, even when the
            // low-level location lookup reported `Resolved`. That status can
            // describe a lexical callable value (for example a function-typed
            // parameter) without publishing any callable body.
            materialization_quality =
                merge_dispatch_quality(materialization_quality, DispatchQuality::Unproven);
        }
        if lookup.truncated && !lookup_truncated_by_unique_python_receiver {
            if !boundaries
                .iter()
                .any(|boundary| boundary.kind == DispatchBoundaryKind::Truncated)
            {
                boundaries.push(truncated_dispatch_boundary());
            }
            materialization_quality =
                merge_dispatch_quality(materialization_quality, DispatchQuality::Truncated);
        }
        if field_callable {
            // The resolver's field declaration is not the stored callable.
            // Do not retain callable candidates until load and store identity
            // are independently certified by the resolver.
            candidates.clear();
            for boundary in &mut boundaries {
                if matches!(boundary.kind, DispatchBoundaryKind::Unmaterialized(_)) {
                    boundary.proof =
                        ProofStatus::Unproven("field callable target is not enumerated".into());
                    boundary.completeness = EvidenceCompleteness::Partial(
                        "targets of a callable stored in a field are not enumerated".into(),
                    );
                    boundary.partial_cause =
                        Some(DispatchBoundaryPartialCause::FieldCallableTargetsNotEnumerated);
                }
            }
            crate::analyzer::i_analyzer::record_current_query_incomplete(
                crate::analyzer::QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                        brokk_bifrost_core::analyzer::query_read_incomplete::FIELD_CALLABLE_TARGETS_NOT_ENUMERATED,
                    ),
                    scope: crate::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                },
            );
            materialization_quality =
                merge_dispatch_quality(materialization_quality, DispatchQuality::Unproven);
            boundaries.push(DispatchBoundary {
                kind: DispatchBoundaryKind::Unresolved,
                from_import_boundary: false,
                external_callee_identity: None,
                exact_external_target: None,
                executed_external_target: None,
                unmaterialized_external_target: None,
                proof: ProofStatus::Unproven("field callable target is not enumerated".into()),
                completeness: EvidenceCompleteness::Partial(
                    "targets of a callable stored in a field are not enumerated".into(),
                ),
                partial_cause: Some(
                    DispatchBoundaryPartialCause::FieldCallableTargetsNotEnumerated,
                ),
                provenance: Box::new([]),
            });
        }
        if let Some(cause) = dispatch_execution_cause {
            retain_operational_dispatch_boundary(
                &mut boundaries,
                lookup.status,
                &lookup.diagnostic_kinds,
                cause,
            );
        }
        let provenance_truncated = bound_dispatch_projection(
            &mut candidates,
            &mut boundaries,
            self.limits,
            call_dispatch_gap,
            procedure_call_gap,
        );
        if provenance_truncated {
            materialization_quality =
                merge_dispatch_quality(materialization_quality, DispatchQuality::Truncated);
        }
        // Classify the retained projection after enrichment and bounding. A
        // crossing without a locator does not identify a callable target.
        let has_unnamed_external = boundaries.iter().any(DispatchBoundary::is_unnamed_external);
        if has_unnamed_external {
            materialization_quality =
                merge_dispatch_quality(materialization_quality, DispatchQuality::Unproven);
        }
        let cancelled = materialization_quality == DispatchQuality::Cancelled
            || request.cancellation.is_cancelled();
        let boundary_limit = boundary_coverage_limit(&boundaries);
        let dispatch_truncated = cancelled_targets_truncated
            || provenance_truncated
            || boundaries
                .iter()
                .any(|boundary| boundary.kind == DispatchBoundaryKind::Truncated);
        // A call expression the resolver proved is not an applicable call at
        // all -- a Go conversion to a type an activated model publishes --
        // has no callee. Its empty target set is a complete answer, not an
        // unreached one, so it reports exhaustive coverage with no arm.
        let resolver_proved_no_callee = lookup.adjudicated_non_callable
            && dispatch_execution_cause.is_none()
            && !dispatch_truncated
            && !cancelled
            && candidates.is_empty()
            && boundaries.is_empty();
        let static_member_dispatch_exact = selected_static_member
            && boundaries.is_empty()
            && !candidates.is_empty()
            && candidates.iter().all(|candidate| {
                matches!(candidate.proof, ProofStatus::Proven)
                    && matches!(candidate.completeness, EvidenceCompleteness::Complete)
            });
        let coverage = if dispatch_truncated
            || dispatch_execution_cause
                == Some(crate::analyzer::read_ledger::DerivationExecutionCause::Budget)
        {
            CandidateCoverage::Truncated
        } else if field_callable
            || dispatch_execution_cause.is_some()
            || cancelled
            || workspace_hierarchy_unenumerated
            || boundary_limit == Some(CandidateCoverage::Open)
            || (hinted_dispatch.is_some_and(|hints| hints.proof() != DispatchHintProof::Proven)
                && !static_member_dispatch_exact)
        {
            // Exhaustive inferred receiver classes are not proof of their
            // origin. Keep the hinted arms and the ordinary remainder open.
            CandidateCoverage::Open
        } else if resolver_proved_no_callee
            || anonymous_receiver_refined
            || go_interface_receiver_refined
            || resolver_proven_external_static
            || resolver_proven_java_nonvirtual
            || static_member_dispatch_exact
            || hint_refinement_complete
            || python_exact_external_receiver
            || modeled_external_member_closure.is_some()
            || js_ts_modeled_member_closure.is_some()
            || python_external_class_call.is_some()
            || python_modeled_function_closure.is_some()
        {
            CandidateCoverage::Exhaustive
        } else {
            dispatch_coverage(lookup.status, &boundaries)
        };
        // Closure refinements above can make an initially open receiver exact.
        // Only revise binding evidence once the final coverage is known, so a
        // resolved exhaustive call keeps its selected body's proof.
        if coverage != CandidateCoverage::Exhaustive {
            for candidate in &mut candidates {
                if open_bound_candidates.contains(&candidate.target)
                    && matches!(candidate.proof, ProofStatus::Proven)
                {
                    candidate.proof = ProofStatus::Unproven(
                        "a statically bound member may dispatch to an override".into(),
                    );
                    candidate.mark_override_demoted();
                    if matches!(candidate.completeness, EvidenceCompleteness::Complete) {
                        candidate.completeness = EvidenceCompleteness::Partial(
                            "the selected runtime body is not established".into(),
                        );
                    }
                }
            }
        }
        attach_dispatch_provenance(
            call,
            &mut candidates,
            &mut boundaries,
            call_dispatch_gap,
            procedure_call_gap,
            self.limits,
        )?;
        if let [candidate] = candidates.as_mut_slice() {
            candidate.mark_receiver_owner_relation(receiver_owner_relation);
        }
        let mut result = DispatchResult::new(call, candidates, boundaries, coverage, self.limits)
            .map_err(|error| {
            SemanticProviderError::internal(format!(
                "workspace dispatch produced invalid relation provenance: {error}"
            ))
        })?;
        // A SAM-synthesized class (Java lambda/method reference, Kotlin fun
        // interface, Scala function literal) implements exactly one abstract
        // method and declares nothing the census sees. A one-member family may
        // become proven only when no such class can supply the called method.
        // Read the owner only when the family can actually seal one executable
        // arm and only on the path that can publish the membership certificate;
        // supplied lookups discard the family after projection.
        let family_singleton_candidate = !field_callable
            && family_requested
            && family_complete
            && family_pending.is_empty()
            && family_external_remainder.is_none()
            && native_family_inputs.is_empty()
            && family_inputs
                .iter()
                .filter(|input| {
                    !matches!(
                        input.body(),
                        crate::analyzer::semantic::DispatchFamilyMemberBody::AbstractDeclaration
                    )
                })
                .count()
                == 1;
        let sam_exclusion = if family_singleton_candidate && family_authority {
            family_excludes_sam_implementation(
                self.workspace.analyzer(),
                &staged_request,
                &family_roots,
                &family_inputs,
                &family_inventory,
            )
        } else {
            SamExclusionDecision::Withholds
        };
        // The optional proof premise must not turn cancellation into a weaker
        // dispatch answer that a capture could retain. There is no provider
        // error for cancellation at this point; the producer represents it with
        // this flag and the trailing `SemanticOutcome::Cancelled` paths.
        let cancelled = cancelled || sam_exclusion == SamExclusionDecision::Cancelled;
        let family_excludes_sam_implementation = sam_exclusion == SamExclusionDecision::Excludes;

        result.mark_family_excludes_sam_implementation(family_excludes_sam_implementation);
        if family_requested && !field_callable {
            let inventory = family_inventory
                .iter()
                .map(|definition| locator_for_definition(self.workspace.analyzer(), definition))
                .collect::<Result<Vec<_>, _>>()?;
            result.stage_family(
                call,
                inventory,
                family_inputs,
                family_external_remainder,
                native_family_inputs,
                family_complete
                    && family_pending.is_empty()
                    && !cancelled
                    && !dispatch_truncated
                    && !final_candidates_truncated
                    && materialization_exceeded.is_none(),
            );
        }
        if go_interface_receiver {
            result.mark_go_interface_receiver_preparation(member_receiver_preparation);
        } else {
            result.mark_member_receiver_preparation(member_receiver_preparation);
        }
        result.mark_member_field_anchor(member_field_anchor);
        result.mark_declared_receiver(declared_receiver);
        result.mark_external_receiver_passing_record(external_receiver_passing_record);
        if resolver_proved_no_callee {
            result.mark_resolver_proved_no_callee();
        }
        stable_package_values.retain(|proof: &StablePackageValueProvenance| {
            result
                .candidates()
                .iter()
                .any(|candidate| candidate.target() == proof.initializer())
        });
        result.mark_stable_package_values(stable_package_values);
        if !field_callable
            && workspace_hierarchy_unenumerated
            && ordinary_dispatch_is_only_unresolved_or_heuristic_external
            && !displaceable_heuristic_external_boundaries.is_empty()
            && hinted_dispatch.is_none()
            && !final_candidates_truncated
            && !cancelled_targets_truncated
            && !provenance_truncated
            && materialization_exceeded.is_none()
            && !request.cancellation.is_cancelled()
        {
            result.mark_complete_receiver_hint_refinable();
        }
        let retained_work = dispatch_projection_work(&result);
        let total_work = reported_work.conservative_add(retained_work);
        if let Err(exceeded) = staged_budget.admit(retained_work) {
            request.budget.retain_performed_work(&staged_budget);
            if cancelled {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: total_work,
                });
            }
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work: total_work,
            });
        }
        reported_work = total_work;
        *request.budget = staged_budget;

        let interruption = materialization_exceeded.or(gap_exceeded);
        let result =
            match finish_dispatch_interruption(result, cancelled, interruption, reported_work) {
                Ok(result) => result,
                Err(outcome) => return Ok(*outcome),
            };
        let status_quality = if let Some(cause) = dispatch_execution_cause {
            match cause {
                crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled => {
                    DispatchQuality::Cancelled
                }
                crate::analyzer::read_ledger::DerivationExecutionCause::Budget => {
                    DispatchQuality::Truncated
                }
                crate::analyzer::read_ledger::DerivationExecutionCause::Snapshot
                | crate::analyzer::read_ledger::DerivationExecutionCause::Provider => {
                    DispatchQuality::Unknown
                }
            }
        } else if declared_targets_ambiguous {
            DispatchQuality::Ambiguous
        } else if anonymous_receiver_refined
            || proven_bound_receiver_dispatch
            || go_interface_receiver_refined
            || resolver_proven_external_static
            || resolver_proven_java_nonvirtual
            || native_java_candidate_set_proven
            || modeled_external_member_closure.is_some()
            || js_ts_modeled_member_closure.is_some()
            || python_modeled_function_closure.is_some()
            || python_external_class_call.is_some()
            || python_exact_external_receiver
            || resolver_proved_no_callee
        {
            // The modeled-member closure answers the same target-set question
            // the receiverless static closure answers: the exact resolver
            // proved the external member and the reviewed complete summary
            // closes its behavior, so the boundary is a resolved external
            // arm, not an unknown external root (#3406).
            //
            // A native Java overload envelope can retain multiple targets
            // while proving that every possible target was retained. Keep
            // that call complete at the dispatch layer; the declaration lookup
            // remains Ambiguous for consumers that need one overload.
            //
            // A conversion the resolver adjudicated as not applicable names
            // no callee at all: the empty target set is the complete answer,
            // so the low-level `NoDefinition` status cannot degrade it to an
            // unknown outcome (#3428).
            DispatchQuality::Complete
        } else {
            dispatch_quality_for_status(
                lookup.status,
                lookup.boundary,
                result.boundaries().iter().any(|boundary| {
                    matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
                        && matches!(boundary.proof, ProofStatus::Proven)
                }),
            )
        };
        let quality = if status_quality == DispatchQuality::Ambiguous
            && matches!(
                materialization_quality,
                DispatchQuality::Complete | DispatchQuality::Ambiguous | DispatchQuality::Unproven
            ) {
            // Ambiguous lookup remains the precise dispatch classification
            // when its retained candidates are merely unproven or partial.
            // Candidate evidence must not collapse the set-level ambiguity
            // into generic Unproven.
            DispatchQuality::Ambiguous
        } else {
            merge_dispatch_quality(status_quality, materialization_quality)
        };
        dispatch_outcome(result, quality, reported_work)
    }

    /// The function-literal body a Go package variable holds at every call in
    /// the workspace, with the census that proves it (#3787), or the reason
    /// the proof does not hold.
    ///
    /// `None` means the rule does not apply: the declaration is not a
    /// package-level `var` spec, or the execution or source budget, or a
    /// changed source, prevents reading it. The ordinary no-body boundary
    /// then stands.
    ///
    /// `artifact` is the declaring file's complete semantic artifact. The
    /// proof reads that artifact's exact source so the initializer span it
    /// returns names a procedure of the same revision.
    fn stable_package_function_value(
        &self,
        variable: &CodeUnit,
        artifact: &Arc<SemanticArtifact>,
        request: &SemanticRequest<'_>,
    ) -> Result<Option<Result<StablePackageValueProvenance, String>>, SemanticProviderError> {
        if !request.charge_execution_traversal(1) {
            return Ok(None);
        }
        let Some(snapshot) = self
            .workspace
            .current_program_semantics_artifact_source(variable.source(), usize::MAX)?
            .held_or_refused()?
        else {
            return Ok(None);
        };
        if snapshot.key() != artifact.key() {
            return Ok(None);
        }
        let (_, source) = snapshot.into_parts();
        let proof = match language_support_for_hook(
            variable.source().language(),
            "stable_package_function_value_proof",
        )
        .and_then(|support| {
            support.stable_package_function_value_proof(
                self.workspace.analyzer(),
                variable,
                &source,
            )
        }) {
            None => return Ok(None),
            Some(Ok(proof)) => proof,
            Some(Err(reason)) => return Ok(Some(Err(reason))),
        };
        let bodies = artifact
            .procedures()
            .iter()
            .filter(|procedure| {
                let span = procedure.locator().anchor().span();
                procedure.kind() == ProcedureKind::Lambda
                    && procedure.lexical_parent().is_none()
                    && span.start_byte() as usize == proof.initializer_start
                    && span.end_byte() as usize == proof.initializer_end
            })
            .collect::<Vec<_>>();
        let [body] = bodies.as_slice() else {
            return Ok(Some(Err(format!(
                "the initializer has {} published bodies, not one",
                bodies.len()
            ))));
        };
        let initializer = artifact
            .procedure_handle(body.id())
            .expect("a procedure of the artifact has a handle in that artifact");
        Ok(Some(Ok(StablePackageValueProvenance::new(
            variable.clone(),
            initializer,
            proof.references.into_boxed_slice(),
            proof.scope,
        ))))
    }

    /// Refine a Java virtual call only when the source resolver and heap
    /// oracle independently close the callable and receiver identities.
    ///
    /// Resolver candidates own callable identity. A proven singleton
    /// allocation owns receiver identity. An anonymous implementation method
    /// is structurally contained by its object-creation source anchor, so one
    /// contained resolver candidate composes those facts without comparing a
    /// method name or rendered signature.
    fn refine_java_anonymous_receiver_dispatch(
        &self,
        call: &CallSiteHandle,
        semantic_call: &SemanticCallSite,
        candidates: &mut Vec<DispatchCandidate>,
        boundaries: &mut Vec<DispatchBoundary>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(bool, SemanticWork), SemanticProviderError> {
        if call.procedure().artifact().key().language()
            != SemanticLanguage::Standard(Language::Java)
        {
            return Ok((false, SemanticWork::default()));
        }
        let Some(receiver_id) = semantic_call.receiver else {
            return Ok((false, SemanticWork::default()));
        };
        if candidates.is_empty()
            || boundaries.is_empty()
            || boundaries
                .iter()
                .any(|boundary| !matches!(boundary.kind, DispatchBoundaryKind::Unmaterialized(_)))
            || candidates.iter().any(|candidate| {
                !candidate
                    .target()
                    .semantics()
                    .locator()
                    .declaration()
                    .segments()
                    .iter()
                    .rev()
                    .find(|segment| segment.kind() == DeclarationSegmentKind::Type)
                    .is_some_and(|owner| owner.name().is_none())
            })
        {
            return Ok((false, SemanticWork::default()));
        }

        let procedure = call.procedure();
        let receiver = procedure.value_handle(receiver_id).ok_or_else(|| {
            SemanticProviderError::internal("Java dispatch receiver value is stale")
        })?;
        let point = procedure
            .point_handle(semantic_call.point)
            .ok_or_else(|| SemanticProviderError::internal("Java dispatch call point is stale"))?;
        let query = ValueAtPoint::new(
            receiver,
            point,
            ObservationPhase::BeforeEffects,
            OracleCallContext::empty(),
        )
        .map_err(|error| {
            SemanticProviderError::internal(format!(
                "could not construct Java receiver points-to query: {error}"
            ))
        })?;
        let outcome = HeapOracle::pointees(self, &query, request)?;
        let work = outcome.work();
        let SemanticOutcome::Complete {
            value: points_to, ..
        } = &outcome
        else {
            return Ok((false, work));
        };
        if points_to.objects().coverage() != CandidateCoverage::Exhaustive {
            return Ok((false, work));
        }
        let [object] = points_to.objects().candidates() else {
            return Ok((false, work));
        };
        if !object.is_proven_complete()
            || object.value().cardinality() != ObjectCardinality::Singleton
        {
            return Ok((false, work));
        }
        let AbstractObjectIdentity::Allocation(allocation) = object.value().identity() else {
            return Ok((false, work));
        };
        if allocation.procedure() != procedure {
            return Ok((false, work));
        }
        let allocation_row = procedure
            .semantics()
            .allocation(allocation.id())
            .ok_or_else(|| SemanticProviderError::internal("Java receiver allocation is stale"))?;
        let allocation_span = procedure
            .semantics()
            .source_mapping(allocation_row.source)
            .ok_or_else(|| {
                SemanticProviderError::internal("Java receiver allocation source is stale")
            })?
            .locator
            .anchor()
            .span();

        let mut retained = candidates
            .iter()
            .filter(|candidate| {
                let target = candidate.target();
                if target.artifact().key() != procedure.artifact().key() {
                    return false;
                }
                let span = target.semantics().locator().anchor().span();
                allocation_span.start_byte() <= span.start_byte()
                    && span.end_byte() <= allocation_span.end_byte()
            })
            .cloned();
        let Some(mut exact) = retained.next() else {
            return Ok((false, work));
        };
        if retained.next().is_some() {
            return Ok((false, work));
        }

        exact.excluded_targets = candidates
            .iter()
            .filter(|candidate| candidate.target() != exact.target())
            .map(|candidate| candidate.target().clone())
            .collect();
        exact.proof = ProofStatus::Proven;
        exact.completeness = EvidenceCompleteness::Complete;
        exact.partial_cause = None;
        candidates.clear();
        candidates.push(exact);
        boundaries.clear();
        Ok((true, work))
    }

    /// Close a Go interface call only when the heap oracle proves an
    /// exhaustive set of allocation objects and every allocation has one
    /// structured concrete Go method for the selected member.
    fn refine_go_interface_receiver_dispatch(
        &self,
        call: &CallSiteHandle,
        semantic_call: &SemanticCallSite,
        member: Option<&str>,
        target_groups: &mut VecDeque<DispatchTargetGroup>,
        boundaries: &mut Vec<DispatchBoundary>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        (
            bool,
            SemanticWork,
            Option<crate::analyzer::read_ledger::DerivationExecutionCause>,
        ),
        SemanticProviderError,
    > {
        let Some(member) = member else {
            return Ok((false, SemanticWork::default(), None));
        };
        let Some(receiver_id) = semantic_call.receiver else {
            return Ok((false, SemanticWork::default(), None));
        };
        let procedure = call.procedure();
        let receiver = procedure.value_handle(receiver_id).ok_or_else(|| {
            SemanticProviderError::internal("Go dispatch receiver value is stale")
        })?;
        let point = procedure
            .point_handle(semantic_call.point)
            .ok_or_else(|| SemanticProviderError::internal("Go dispatch call point is stale"))?;
        let query = ValueAtPoint::new(
            receiver,
            point,
            ObservationPhase::BeforeEffects,
            OracleCallContext::empty(),
        )
        .map_err(|error| {
            SemanticProviderError::internal(format!(
                "could not construct Go receiver points-to query: {error}"
            ))
        })?;
        let outcome = HeapOracle::pointees(self, &query, request)?;
        let mut work = outcome.work();
        let SemanticOutcome::Complete {
            value: points_to, ..
        } = outcome
        else {
            return Ok((false, work, None));
        };
        if points_to.objects().coverage() != CandidateCoverage::Exhaustive {
            return Ok((false, work, None));
        }

        // Points-to proves which allocation sites can reach the receiver, but
        // the implementation must still satisfy the declared interface
        // method's structured signature. Reuse Go's method-family relation as
        // that independent check; matching the selector name alone is not a
        // sufficient proof.
        let Some(interface_member) = target_groups
            .front()
            .map(|group| &group.representative)
            .filter(|member| member.owner_is_type_scope())
        else {
            return Ok((false, work, None));
        };
        let ImplementorTargets::Proven(compatible_methods) = virtual_dispatch_implementor_targets(
            self.workspace.analyzer(),
            interface_member,
            request.cancellation,
        ) else {
            return Ok((false, work, None));
        };
        let compatible_methods = compatible_methods.into_iter().collect::<HashSet<_>>();

        let analyzer = self.workspace.analyzer();
        let project_root = analyzer.project().root();
        let mount = WorkspaceMountId::from_root(project_root);
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut methods = HashSet::default();
        for object in points_to.objects().candidates() {
            if !object.is_proven_complete() {
                return Ok((false, work, None));
            }
            let AbstractObjectIdentity::Allocation(allocation) = object.value().identity() else {
                return Ok((false, work, None));
            };
            let allocation_procedure = allocation.procedure();
            let key = allocation_procedure.artifact().key();
            if key.mount() != mount || key.language() != SemanticLanguage::Standard(Language::Go) {
                return Ok((false, work, None));
            }
            let allocation_site = allocation_procedure
                .semantics()
                .allocation(allocation.id())
                .ok_or_else(|| {
                    SemanticProviderError::internal("Go receiver allocation is stale")
                })?;
            let allocation_span = allocation_procedure
                .semantics()
                .source_mapping(allocation_site.source)
                .ok_or_else(|| {
                    SemanticProviderError::internal("Go receiver allocation has no source mapping")
                })?
                .locator
                .anchor()
                .span();
            let file = ProjectFile::new(project_root.to_path_buf(), key.path().as_path());
            let Some(source) = analyzer.indexed_source(&file) else {
                return Ok((false, work, None));
            };
            let Some(tree) = parse_tree_for_language(&file, Language::Go, &source) else {
                return Ok((false, work, None));
            };
            let start = allocation_span.start_byte() as usize;
            let end = allocation_span.end_byte() as usize;
            let Some(allocation_node) = tree.root_node().descendant_for_byte_range(start, end)
            else {
                return Ok((false, work, None));
            };
            let mut reuse = crate::analyzer::reuse_verdict::ReuseVerdict::Content;
            let support =
                language_support_for_hook(Language::Go, "definition_allocation_selector_method")
                    .expect("Go allocation language support");
            #[cfg(any(test, feature = "test-support"))]
            let support = test_support::allocation_hook_override().unwrap_or(support);
            let resolution = support.definition_allocation_selector_method(
                analyzer,
                scope.token(),
                &file,
                &source,
                tree.root_node(),
                allocation_node,
                member,
                start,
                crate::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget::default(),
                Some(request.cancellation),
                &mut reuse,
            );
            // The dispatch answer cannot carry a verdict; it joins the current
            // captures, where the hook's ambient mark went.
            analyzer.join_reuse_verdict(reuse);
            let resolution_work = resolution.work();
            let charged = SemanticWork {
                nested_entries: resolution_work.total_with_setup(),
                ..SemanticWork::default()
            };
            work = work.conservative_add(charged);
            request.budget.charge_work(charged);
            match resolution {
                BoundedResolution::Complete {
                    value: Some(method),
                    ..
                } if compatible_methods.contains(&method) => {
                    methods.insert(method);
                }
                BoundedResolution::Complete { value: None, .. }
                | BoundedResolution::Complete { value: Some(_), .. } => {
                    return Ok((false, work, None));
                }
                BoundedResolution::Exceeded { .. } => {
                    return Ok((
                        false,
                        work,
                        Some(crate::analyzer::read_ledger::DerivationExecutionCause::Budget),
                    ));
                }
                BoundedResolution::Unavailable { .. } => {
                    return Ok((
                        false,
                        work,
                        Some(crate::analyzer::read_ledger::DerivationExecutionCause::Provider),
                    ));
                }
                BoundedResolution::Cancelled { .. } => {
                    return Ok((
                        false,
                        work,
                        Some(crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled),
                    ));
                }
            }
        }
        if methods.is_empty() {
            return Ok((false, work, None));
        }

        target_groups.clear();
        let mut methods = methods.into_iter().collect::<Vec<_>>();
        methods.sort();
        target_groups.extend(methods.into_iter().map(|method| DispatchTargetGroup {
            representative: method,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            receiver_hint: false,
            implementor_identity_partial: false,
            native_incomplete_source_reason: None,
        }));
        boundaries.retain(|boundary| {
            if matches!(boundary.kind, DispatchBoundaryKind::External(_)) {
                return false;
            }
            !matches!(
                (&boundary.kind, &boundary.proof),
                (
                    DispatchBoundaryKind::Unresolved,
                    ProofStatus::Unproven(reason)
                ) if reason.as_ref()
                    == "Go interface implementations are not closed by the analyzed module"
            )
        });
        Ok((true, work, None))
    }
}

impl WorkspaceSemanticOracle<'_> {
    fn resolve_contextual_call(
        &self,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
        mut resolve_call: impl FnMut(
            &CallSiteHandle,
            &mut SemanticRequest<'_>,
        )
            -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        let before = request.budget.used();
        if let Some(outcome) =
            self.resolve_argument_callable(call, context, request, &mut resolve_call)?
        {
            return Ok(outcome);
        }
        let probe = request.budget.used().saturating_sub(before);
        let mut outcome = resolve_call(call, request)?;
        match &mut outcome {
            SemanticOutcome::Complete { work, .. }
            | SemanticOutcome::Ambiguous { work, .. }
            | SemanticOutcome::Unknown { work, .. }
            | SemanticOutcome::Unsupported { work, .. }
            | SemanticOutcome::Unproven { work, .. }
            | SemanticOutcome::ExceededBudget { work, .. }
            | SemanticOutcome::Cancelled { work, .. } => *work = probe.conservative_add(*work),
        }
        Ok(outcome)
    }

    pub(crate) fn resolve_argument_callable(
        &self,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
        mut resolve_entering: impl FnMut(
            &CallSiteHandle,
            &mut SemanticRequest<'_>,
        ) -> Result<
            SemanticOutcome<DispatchResult>,
            SemanticProviderError,
        >,
    ) -> Result<Option<SemanticOutcome<DispatchResult>>, SemanticProviderError> {
        if self.call_context_truncated(context)
            || context.calls().len() > self.limits().call_context_depth()
            || call.procedure().artifact().key().language()
                != SemanticLanguage::Standard(Language::Go)
        {
            return Ok(None);
        }
        let Some(entering_call) = context.calls().last() else {
            return Ok(None);
        };
        let row = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .ok_or_else(|| SemanticProviderError::internal("callback call is absent"))?;
        let ordinal_outcome = parameter_origin(call.procedure(), row.callee, request)?;
        let ordinal_work = ordinal_outcome.work();
        let ordinal = match ordinal_outcome {
            SemanticOutcome::Complete {
                value: Some(value), ..
            } => value,
            SemanticOutcome::ExceededBudget { exceeded, work, .. } => {
                return Ok(Some(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                }));
            }
            SemanticOutcome::Cancelled { work, .. } => {
                return Ok(Some(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                }));
            }
            _ => return Ok(None),
        };
        let entering_outcome = resolve_entering(entering_call, request)?;
        let work = ordinal_work.conservative_add(entering_outcome.work());
        let entering = match entering_outcome {
            SemanticOutcome::Complete { value, .. } => value,
            SemanticOutcome::ExceededBudget { exceeded, .. } => {
                return Ok(Some(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                }));
            }
            SemanticOutcome::Cancelled { .. } => {
                return Ok(Some(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                }));
            }
            _ => return Ok(None),
        };
        if entering.coverage() != CandidateCoverage::Exhaustive {
            return Ok(None);
        }
        let [candidate] = entering.candidates() else {
            return Ok(None);
        };
        if candidate.target() != call.procedure()
            || candidate.proof() != &ProofStatus::Proven
            || candidate.completeness() != &EvidenceCompleteness::Complete
        {
            return Ok(None);
        }
        let caller_context = OracleCallContext::bounded(
            context.calls()[..context.calls().len() - 1].to_vec(),
            *self.limits(),
        );
        let bindings_outcome =
            self.call_bindings(entering_call, candidate, &caller_context, request)?;
        let mut work = work.conservative_add(bindings_outcome.work());
        let bindings = match bindings_outcome {
            SemanticOutcome::Complete { value, .. } => value,
            SemanticOutcome::ExceededBudget { exceeded, .. } => {
                return Ok(Some(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                }));
            }
            SemanticOutcome::Cancelled { .. } => {
                return Ok(Some(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                }));
            }
            _ => return Ok(None),
        };
        if request.cancellation.is_cancelled() {
            return Ok(Some(SemanticOutcome::Cancelled {
                partial: None,
                work,
            }));
        }
        let scan = binding_scan_work(&bindings);
        work = work.conservative_add(scan);
        request.budget.charge_work(scan);
        let Some(mapping) = unique_argument_for_parameter(&bindings, call.procedure(), ordinal)
        else {
            return Ok(None);
        };
        let actual = mapping.value().actual().value();
        let target_outcome =
            self.local_callable_target(actual.procedure(), actual.id(), request)?;
        work = work.conservative_add(target_outcome.work());
        let mut producer = None;
        let target = match target_outcome {
            SemanticOutcome::Complete {
                value: Some(value), ..
            } => value,
            SemanticOutcome::Complete { value: None, .. } => {
                let produced =
                    returned_callable_producer(actual.procedure(), actual.id(), request)?;
                work = work.conservative_add(produced.work());
                let (factory_call, returned_result) = match produced {
                    SemanticOutcome::Complete {
                        value: Some(value), ..
                    } => value,
                    SemanticOutcome::ExceededBudget { exceeded, .. } => {
                        return Ok(Some(SemanticOutcome::ExceededBudget {
                            partial: None,
                            exceeded,
                            work,
                        }));
                    }
                    SemanticOutcome::Cancelled { .. } => {
                        return Ok(Some(SemanticOutcome::Cancelled {
                            partial: None,
                            work,
                        }));
                    }
                    _ => return Ok(None),
                };
                let factory = resolve_entering(&factory_call, request)?;
                work = work.conservative_add(factory.work());
                let factory = match factory {
                    SemanticOutcome::Complete { value, .. } => value,
                    SemanticOutcome::ExceededBudget { exceeded, .. } => {
                        return Ok(Some(SemanticOutcome::ExceededBudget {
                            partial: None,
                            exceeded,
                            work,
                        }));
                    }
                    SemanticOutcome::Cancelled { .. } => {
                        return Ok(Some(SemanticOutcome::Cancelled {
                            partial: None,
                            work,
                        }));
                    }
                    _ => return Ok(None),
                };
                if factory.coverage() != CandidateCoverage::Exhaustive {
                    return Ok(None);
                }
                let [factory_candidate] = factory.candidates() else {
                    return Ok(None);
                };
                if factory_candidate.proof() != &ProofStatus::Proven
                    || factory_candidate.completeness() != &EvidenceCompleteness::Complete
                {
                    return Ok(None);
                }
                let returned = self.returned_callable_target(
                    &factory_call,
                    factory_candidate,
                    returned_result,
                    &caller_context,
                    request,
                )?;
                work = work.conservative_add(returned.work());
                let target = match returned {
                    SemanticOutcome::Complete {
                        value: Some(value), ..
                    } => value,
                    SemanticOutcome::ExceededBudget { exceeded, .. } => {
                        return Ok(Some(SemanticOutcome::ExceededBudget {
                            partial: None,
                            exceeded,
                            work,
                        }));
                    }
                    SemanticOutcome::Cancelled { .. } => {
                        return Ok(Some(SemanticOutcome::Cancelled {
                            partial: None,
                            work,
                        }));
                    }
                    _ => return Ok(None),
                };
                producer = Some(ReturnedCallableProvenance::new(
                    factory_call,
                    factory_candidate.target().clone(),
                    target.closure.clone(),
                    target.captures.clone(),
                    target.creation.id(),
                    target.creation_point,
                    target.creation_event_index,
                    target.capture_bindings.clone(),
                ));
                target
            }
            SemanticOutcome::ExceededBudget { exceeded, .. } => {
                return Ok(Some(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                }));
            }
            SemanticOutcome::Cancelled { .. } => {
                return Ok(Some(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                }));
            }
            _ => return Ok(None),
        };
        let mut candidates = vec![
            DispatchCandidate::new(
                target.closure.clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
                std::iter::empty(),
                *self.limits(),
            )
            .map_err(|error| {
                SemanticProviderError::internal(format!("invalid callback candidate: {error}"))
            })?,
        ];
        let mut boundaries = Vec::new();
        attach_dispatch_provenance(
            call,
            &mut candidates,
            &mut boundaries,
            scoped_target_dispatch_gap(call, row),
            scoped_procedure_dispatch_gap(call.procedure()),
            *self.limits(),
        )?;
        let mut result = DispatchResult::new(
            call,
            candidates,
            boundaries,
            CandidateCoverage::Exhaustive,
            *self.limits(),
        )
        .map_err(|error| {
            SemanticProviderError::internal(format!("invalid callback dispatch: {error}"))
        })?;
        result.mark_argument_callable(ArgumentCallableProvenance {
            producer,
            entering_call: entering_call.clone(),
            caller_context,
            callee: call.procedure().clone(),
            formal_ordinal: ordinal,
            actual: actual.clone(),
            creation: target.creation,
            closure: target.closure,
            captures: target.captures,
            capture_bindings: target.capture_bindings,
            binding: mapping.provenance().to_vec().into_boxed_slice(),
        });
        let output_work = dispatch_result_work(&result).conservative_add(SemanticWork {
            captures: result
                .argument_callable()
                .expect("argument proof just published")
                .producer()
                .map_or(0, |producer| producer.captures().len()),
            nested_entries: (8usize
                + result
                    .argument_callable()
                    .expect("argument proof just published")
                    .producer()
                    .map_or(0, |producer| 3 + producer.captures().len()))
            .saturating_add(
                result
                    .argument_callable()
                    .expect("argument proof just published")
                    .captures()
                    .len()
                    .saturating_add(
                        result
                            .argument_callable()
                            .expect("argument proof just published")
                            .capture_bindings()
                            .len(),
                    )
                    .saturating_add(
                        result
                            .argument_callable()
                            .expect("argument proof just published")
                            .binding()
                            .len(),
                    ),
            ),
            ..SemanticWork::default()
        });
        let work = work.conservative_add(output_work);
        if let Err(exceeded) = request.budget.admit(output_work) {
            return Ok(Some(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work,
            }));
        }
        Ok(Some(SemanticOutcome::Complete {
            value: result,
            work,
        }))
    }
}

/// The work of scanning every argument mapping of `bindings` once.
fn binding_scan_work(bindings: &crate::analyzer::semantic::CallBindings) -> SemanticWork {
    SemanticWork {
        nested_entries: bindings
            .bindings()
            .iter()
            .map(|binding| match binding {
                CallBinding::ArgumentGroup(group) => group.mappings().len(),
                _ => 0,
            })
            .sum(),
        ..SemanticWork::default()
    }
}

/// The one actual an entering call binds to formal parameter `ordinal` of
/// `target`, when the binding proves it exactly: the binding set and every
/// argument group are exhaustive, and the only mapping to that formal is
/// proven, complete, identity-preserving and from a single actual value. A
/// splat, a keyword spread or any second candidate mapping refuses.
pub(crate) fn unique_argument_for_parameter<'b>(
    bindings: &'b crate::analyzer::semantic::CallBindings,
    target: &ProcedureHandle,
    ordinal: u32,
) -> Option<
    &'b crate::analyzer::semantic::EvidenceBacked<crate::analyzer::semantic::CallArgumentMapping>,
> {
    if bindings.coverage() != CandidateCoverage::Exhaustive {
        return None;
    }
    let mut selected = None;
    for binding in bindings.bindings() {
        let CallBinding::ArgumentGroup(group) = binding else {
            continue;
        };
        if group.coverage() != CandidateCoverage::Exhaustive {
            return None;
        }
        for mapping in group.mappings() {
            if mapping.value().formal().kind() != (ProcedurePortKind::Parameter { ordinal }) {
                continue;
            }
            if mapping.value().formal().procedure() != target
                || mapping.proof() != &ProofStatus::Proven
                || mapping.completeness() != &EvidenceCompleteness::Complete
                || !mapping.value().preserves_reference_identity()
                || !matches!(mapping.value().actual(), CallArgumentEndpoint::Value(_))
                || selected.is_some()
            {
                return None;
            }
            selected = Some(mapping);
        }
    }
    selected
}

impl DispatchOracle for WorkspaceSemanticOracle<'_> {
    fn resolve_call(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        let mut session = self
            .prepare_call_dispatch_session_for_one_call(Arc::clone(call.procedure().artifact()));
        session.resolve_single_call(call, request)
    }
    fn resolve_call_in_context(
        &self,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
        self.resolve_contextual_call(call, context, request, |call, request| {
            self.resolve_call(call, request)
        })
    }
}

/// Proof state of the workspace implementor set for one declaration.
#[derive(Debug)]
#[doc(hidden)]
pub enum ImplementorTargets {
    NotApplicable,
    Unproven {
        established: Vec<CodeUnit>,
        reason: Option<crate::analyzer::structural::resolution::MemberFamilyReason>,
    },
    Proven(Vec<CodeUnit>),
}

/// The workspace members that implement or override a body-less callee
/// declaration: class-hierarchy analysis for virtual dispatch (#2205).
///
/// A call written against an interface, or against an abstract method, names a
/// declaration that has no body. Dispatch resolves the call to that declaration,
/// materializes its file, finds no procedure, and stops. The value-flow snapshot
/// of the enclosing procedure is then reported unknown and require-model taint
/// abstains -- even though the code that actually runs is in the same workspace,
/// in the classes below the declared type. This function supplies those classes'
/// members so the flow can continue through one of them.
///
/// Three properties make this honest rather than a guess.
///
/// It is *scoped*. The caller only asks after the declaration's own file
/// materialized completely, so "no member family" is a fact about the hierarchy
/// rather than about how far materialization got. Two callers ask, and they are
/// scoped differently.
///
/// The first is the body-less case: the file published no procedure for the
/// declaration, which is exactly the interface-method and abstract-method case
/// (#2205). Without expansion there is no code to analyze at all, so this
/// caller always asks.
///
/// The second is the concrete case: the file did publish a body, and the
/// question is whether a subclass override could run instead (#2277). That
/// strictly widens a candidate set which already names analyzable code, so this
/// caller always asks to establish whether the override set is empty, but
/// expands nonempty targets only when the workspace's
/// [`crate::analyzer::DispatchHierarchyExpansion::concrete_overrides`] is on
/// or a Java call-target obligation requires enumeration.
///
/// A `native` method is excluded from both: its body is outside every source
/// this workspace can read, which is a boundary fact rather than a hierarchy
/// question, and the declaration records it.
///
/// It is *exact*. The edges come from the member-family capability
/// ([`crate::analyzer::usages::MemberFamilyProvider`], #1477), which derives
/// `implemented_by` and `overridden_by` by bounded inversion over the same
/// forward `implements`/`overrides` relation an analyzer proves from a
/// declaration and its owner's hierarchy. Nothing is matched by fully-qualified
/// name or by rendered signature text. Callers expand only a proven family; an
/// inheritance cycle, an unrecorded modifier, or an unresolved overload set
/// leaves the dispatch gap open.
///
/// It is *bounded*. The family walk carries its own shared visit budget and the
/// caller's cancellation token, and the caller charges the expansion against the
/// request's traversal allowance before asking.
///
/// The result is a set of *candidates*, never proven edges. The caller queues
/// them with [`UsageProof::Unproven`] and keeps the unmaterialized boundary for
/// the declaration itself, so an implementor the analyzer cannot materialize
/// still surfaces as its own honest diagnostic beside any flow that completes
/// through a sibling implementor.
///
/// `Proven` contains the targets of a proven family, possibly empty. Only a
/// proven empty set establishes the absence of implementors. `Unproven` carries
/// the targets an unproven family did establish and its reason; callers must
/// not treat that set as exhaustive. `NotApplicable` means the question does not
/// apply to this declaration or the language states no member-family capability.
///
/// Set `BIFROST_DEBUG_CHA=1` to print one line per expansion, which is how the
/// resolution was measured at corpus scale.
#[doc(hidden)]
pub fn virtual_dispatch_implementor_targets(
    analyzer: &dyn IAnalyzer,
    declaration: &CodeUnit,
    cancellation: &CancellationToken,
) -> ImplementorTargets {
    virtual_dispatch_member_family(analyzer, declaration, cancellation).0
}

// Keep the full producer status before the legacy candidate projection loses
// independent ancestor/identity uncertainty. Both projections share one walk.
fn virtual_dispatch_member_family(
    analyzer: &dyn IAnalyzer,
    declaration: &CodeUnit,
    cancellation: &CancellationToken,
) -> (
    ImplementorTargets,
    Option<crate::analyzer::structural::resolution::MemberFamilyOutcome>,
) {
    if !declaration.is_function() {
        return (ImplementorTargets::NotApplicable, None);
    }
    let metadata = analyzer.signature_metadata(declaration);
    if metadata
        .iter()
        .any(|entry| entry.callable_modifiers_recorded() && entry.callable_is_native())
    {
        return (ImplementorTargets::NotApplicable, None);
    }
    let Some(family) = query_virtual_dispatch_family(analyzer, declaration, cancellation) else {
        return (ImplementorTargets::NotApplicable, None);
    };
    let targets = if family.descendants.is_proven() {
        ImplementorTargets::Proven(family.members)
    } else {
        ImplementorTargets::Unproven {
            established: family.members,
            reason: family.descendants.reason,
        }
    };
    (targets, Some(family.outcome))
}

pub(in crate::analyzer::semantic) struct VirtualDispatchFamilyInput {
    pub outcome: crate::analyzer::structural::resolution::MemberFamilyOutcome,
    pub descendants: crate::analyzer::usages::member_family::MemberFamilyCompleteness,
    pub members: Vec<CodeUnit>,
}

/// Fixed bound on the optional SAM-exclusion reads.
///
/// The check must not touch the request's traversal budget: an exhausted
/// charge there would mark the enclosing capture execution-dependent and
/// discard the whole family membership, including closure a multi-arm family
/// already had. A constant cap keeps the premise a pure function of its inputs
/// and withholds the proof when the inventory is too large to inspect.
const SAM_EXCLUSION_READ_CAP: usize = 64;

/// The result of the optional SAM-exclusion premise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SamExclusionDecision {
    /// The family excludes a SAM-synthesized implementation; the proof may stand.
    Excludes,
    /// A SAM implementation is possible, or the check could not decide within
    /// its fixed read cap. The proof is withheld.
    Withholds,
    /// The request was cancelled while checking. The caller must report a
    /// cancelled outcome instead of publishing this dispatch answer.
    Cancelled,
}

/// Spend one of [`SAM_EXCLUSION_READ_CAP`]'s reads. Returns false when the cap
/// is already spent.
fn spend_sam_read(reads: &mut usize) -> bool {
    if *reads >= SAM_EXCLUSION_READ_CAP {
        return false;
    }
    *reads += 1;
    true
}

/// Whether the family excludes a SAM-synthesized implementation of the called
/// method.
///
/// A Java lambda or method reference, a Kotlin fun-interface conversion, and a
/// Scala function literal all synthesize a class that implements exactly one
/// abstract method and declares no member the family census can see. Such a
/// class can extend an abstract class as well as implement an interface.
///
/// The singleton proof is allowed only when:
///
/// - every family input whose body is an abstract declaration is one of the
///   family roots (an abstract member the roots do not name could be supplied
///   by a synthesized class); a family with no abstract input has a concrete
///   root and needs no owner reads;
/// - each abstract root's owner declares abstract members with at least two
///   different names, so one synthesized class cannot implement it; and
/// - every direct descendant of that owner is itself the owner of an executable
///   family member that declares its own override of the called method; an
///   interface, an abstract or concrete class without such an override, or an
///   unknown descendant leaves room for a synthesized implementation.
///
/// The reads are bounded by [`SAM_EXCLUSION_READ_CAP`] and never charged to the
/// request's traversal budget. Missing metadata, a missing hierarchy provider,
/// an open or ambiguous descendant enumeration, or an exhausted cap withholds
/// the proof; cancellation is reported so the caller can publish a cancelled
/// outcome rather than a weaker answer.
fn family_excludes_sam_implementation(
    analyzer: &dyn IAnalyzer,
    request: &crate::analyzer::semantic::SemanticRequest<'_>,
    family_roots: &HashSet<CodeUnit>,
    family_inputs: &[crate::analyzer::semantic::DispatchFamilyMemberInput],
    family_inventory: &HashSet<CodeUnit>,
) -> SamExclusionDecision {
    use crate::analyzer::semantic::DispatchFamilyMemberBody;
    if request.cancellation.is_cancelled() {
        return SamExclusionDecision::Cancelled;
    }
    let abstract_inputs = family_inputs
        .iter()
        .filter(|input| matches!(input.body(), DispatchFamilyMemberBody::AbstractDeclaration))
        .map(|input| input.declaration())
        .collect::<Vec<_>>();
    if abstract_inputs.is_empty() {
        return SamExclusionDecision::Excludes;
    }
    // Every abstract input must be a family root. A root's locator is the one
    // the family staging built for it, so the comparison is exact.
    let mut abstract_roots = Vec::new();
    for root in family_roots {
        if request.cancellation.is_cancelled() {
            return SamExclusionDecision::Cancelled;
        }
        let Ok(locator) = locator_for_definition(analyzer, root) else {
            return SamExclusionDecision::Withholds;
        };
        if abstract_inputs.contains(&&locator) {
            abstract_roots.push(root.clone());
        }
    }
    if abstract_roots.len() != abstract_inputs.len() {
        return SamExclusionDecision::Withholds;
    }
    abstract_roots.sort_by_key(CodeUnit::fq_name);
    let mut reads = 0usize;
    for root in &abstract_roots {
        match sam_excludes_root(analyzer, request, root, family_inventory, &mut reads) {
            SamExclusionDecision::Excludes => {}
            decision => return decision,
        }
    }
    SamExclusionDecision::Excludes
}

/// One abstract root's part of [`family_excludes_sam_implementation`].
fn sam_excludes_root(
    analyzer: &dyn IAnalyzer,
    request: &crate::analyzer::semantic::SemanticRequest<'_>,
    root: &CodeUnit,
    family_inventory: &HashSet<CodeUnit>,
    reads: &mut usize,
) -> SamExclusionDecision {
    let Some(owner) = analyzer.parent_of(root).filter(CodeUnit::is_class) else {
        return SamExclusionDecision::Withholds;
    };
    // The owner must declare abstract members with at least two different
    // names. JLS 9.8 Object-method redeclarations do not count, and same-name
    // overloads do not count twice: a parameterization can make their
    // signatures override-equivalent and leave one abstract method.
    // Stop at the second name so unrelated members cannot spend the read cap
    // that the descendant check below needs.
    let mut first_abstract_name: Option<String> = None;
    let mut two_abstract_names = false;
    for member in analyzer.direct_children(&owner) {
        if !member.is_function() {
            continue;
        }
        if matches!(member.identifier(), "equals" | "hashCode" | "toString") {
            continue;
        }
        if !spend_sam_read(reads) {
            return SamExclusionDecision::Withholds;
        }
        let member_metadata = analyzer.signature_metadata(&member);
        if member_metadata.is_empty() {
            return SamExclusionDecision::Withholds;
        }
        if member_metadata.iter().any(|entry| {
            entry.callable_override_modifier()
                == Some(crate::analyzer::CallableOverrideModifier::Abstract)
        }) {
            match &first_abstract_name {
                None => first_abstract_name = Some(member.identifier().to_owned()),
                Some(name) if name != member.identifier() => {
                    two_abstract_names = true;
                    break;
                }
                Some(_) => {}
            }
        }
    }
    if !two_abstract_names {
        return SamExclusionDecision::Withholds;
    }
    // Every direct descendant must be the owner of an executable family member
    // that declares its own override of the called method. The descendant
    // enumeration is the request-scoped one the member-family census walks; it
    // records its lookup on the enclosing read receipt, so a new descendant
    // withdraws a warm proof.
    let Some(hierarchy) = analyzer.type_hierarchy_provider() else {
        return SamExclusionDecision::Withholds;
    };
    if request.cancellation.is_cancelled() {
        return SamExclusionDecision::Cancelled;
    }
    if !spend_sam_read(reads) {
        return SamExclusionDecision::Withholds;
    }
    let scope = crate::analyzer::DescendantIndexScope::whole_workspace(request.cancellation);
    let descendants = match hierarchy.get_direct_descendants_within(&owner, &scope) {
        Ok(descendants) => descendants,
        Err(_cancelled) => return SamExclusionDecision::Cancelled,
    };
    if !descendants.is_complete() {
        return SamExclusionDecision::Withholds;
    }
    for descendant in descendants.edges {
        if request.cancellation.is_cancelled() {
            return SamExclusionDecision::Cancelled;
        }
        if !spend_sam_read(reads) {
            return SamExclusionDecision::Withholds;
        }
        let mut covered = false;
        for child in analyzer.direct_children(&descendant) {
            if !child.is_function() || child.identifier() != root.identifier() {
                continue;
            }
            if !family_inventory.contains(&child) {
                continue;
            }
            if request.cancellation.is_cancelled() {
                return SamExclusionDecision::Cancelled;
            }
            if !spend_sam_read(reads) {
                return SamExclusionDecision::Withholds;
            }
            let child_metadata = analyzer.signature_metadata(&child);
            if child_metadata.is_empty() {
                return SamExclusionDecision::Withholds;
            }
            let executable = child_metadata.iter().all(|entry| {
                entry.callable_override_modifier()
                    != Some(crate::analyzer::CallableOverrideModifier::Abstract)
                    && !entry.callable_is_native()
            });
            if executable {
                covered = true;
                break;
            }
        }
        if !covered {
            return SamExclusionDecision::Withholds;
        }
    }
    SamExclusionDecision::Excludes
}

/// One shared provider walk. The legacy raw projection and owned native
/// membership proof select their own published premises from this answer.
pub(in crate::analyzer::semantic) fn query_virtual_dispatch_family(
    analyzer: &dyn IAnalyzer,
    declaration: &CodeUnit,
    cancellation: &CancellationToken,
) -> Option<VirtualDispatchFamilyInput> {
    let provider = analyzer.member_family_provider()?;
    // A provider that exists for the workspace as a whole may still state no
    // family for *this* member's language (Kotlin publishes the external-root
    // half only, for example). That is `NotApplicable`: the language
    // states no member family, which is not an empty answer about the
    // hierarchy and must never read as one.
    if provider.member_family_capability(declaration)
        == crate::analyzer::structural::resolution::MemberFamilyCapability::Unsupported
    {
        return None;
    }
    let answer = provider.member_family(declaration, Some(cancellation));
    let targets = answer
        .edges
        .iter()
        .filter(|edge| {
            matches!(
                edge.relation,
                MethodFamilyRelation::ImplementedBy | MethodFamilyRelation::OverriddenBy
            )
        })
        .filter(|edge| {
            language_support_for_hook(
                declaration.source().language(),
                "virtual_dispatch_target_is_applicable",
            )
            .is_none_or(|support| {
                support.virtual_dispatch_target_is_applicable(
                    analyzer,
                    declaration,
                    edge.owner.source(),
                )
            })
        })
        .map(|edge| edge.target.clone())
        .collect::<Vec<_>>();
    if debug_cha_enabled() {
        eprintln!(
            "virtual_dispatch_implementor_targets {} proven={} outcome={:?} reason={:?} implemented_by={}",
            declaration.fq_name(),
            answer.descendants.is_proven(),
            answer.outcome,
            answer.reason,
            targets.len()
        );
    }
    Some(VirtualDispatchFamilyInput {
        outcome: answer.outcome,
        descendants: answer.descendants,
        members: targets,
    })
}

pub(crate) fn jvm_external_member_identity(
    target: &UnmaterializedExternalTarget,
    call_language: SemanticLanguage,
) -> Option<JvmExternalMemberIdentity> {
    let SemanticLanguage::Standard(declaring_language) = target.language() else {
        return None;
    };
    if !matches!(
        declaring_language,
        Language::Java | Language::Kotlin | Language::Scala
    ) {
        return None;
    }
    // The target names the declaring language, but the workspace family
    // provider routes by the caller's language and refuses mixed JVM realms.
    let SemanticLanguage::Standard(
        language @ (Language::Java | Language::Kotlin | Language::Scala),
    ) = call_language
    else {
        return None;
    };
    Some(JvmExternalMemberIdentity::new(
        language,
        target.owner_fqn(),
        target.member(),
        usize::try_from(target.arity()).expect("u32 call arity fits usize"),
        if target.has_receiver() {
            JvmReceiverSemantics::Instance
        } else {
            JvmReceiverSemantics::Static
        },
    ))
}

// Prefer the exact selected declaration, including raw JDK/JAR declarations
// without model records. Model lookup supplies secondary structured evidence.
fn external_member_declaration_is_abstract(
    analyzer: &dyn IAnalyzer,
    target: &UnmaterializedExternalTarget,
) -> Option<bool> {
    if let Some(is_abstract) = target.declaration_is_abstract {
        return Some(is_abstract);
    }
    use crate::analyzer::semantic_model::{
        SemanticModelCallApplication, SemanticModelCallableKey, selected_model_callable,
    };
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let matched = selected_model_callable(
        analyzer,
        &overlay,
        SemanticModelCallableKey::new(
            target.language().language().config_label(),
            target.owner_fqn(),
            target.member(),
            target.has_receiver(),
            target.arity(),
        )
        .with_ruby_member_domain(target.ruby_is_static),
        target.selected_external_descriptor.as_ref(),
        &SemanticModelCallApplication::positional(target.arity()),
    )?;
    let matched = matched.matched;
    if matched.disposition
        == crate::analyzer::semantic_model::SemanticModelCallableDisposition::Incomplete(
            crate::analyzer::semantic_model::SemanticModelCallableIncompleteReason::AmbiguousModel,
        )
    {
        return None;
    }
    let is_abstract = matched.records.first()?.declaration_is_abstract();
    matched
        .records
        .iter()
        .all(|record| record.declaration_is_abstract() == is_abstract)
        .then_some(is_abstract)
}

/// Byte spans of the object allocations the call receiver directly names.
///
/// Java lowers an anonymous creation's class body as part of the creation
/// expression, and the creation's result is the expression's value. The
/// allocation source span therefore contains every declaration written in
/// the anonymous class body.
fn java_receiver_allocation_spans(
    procedure: &ProcedureHandle,
    semantic_call: &SemanticCallSite,
) -> Vec<(usize, usize)> {
    let Some(receiver) = semantic_call.receiver else {
        return Vec::new();
    };
    let semantics = procedure.semantics();
    semantics
        .allocations()
        .iter()
        .filter(|allocation| {
            allocation.kind == AllocationKind::Object && allocation.result == receiver
        })
        .filter_map(|allocation| semantics.source_mapping(allocation.source))
        .map(|mapping| {
            let span = mapping.locator.anchor().span();
            (span.start_byte() as usize, span.end_byte() as usize)
        })
        .collect()
}

/// Whether `definition` is declared inside one of the receiver's direct
/// object allocations in the same artifact as the call.
fn definition_within_receiver_allocation(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
    artifact: &crate::analyzer::semantic::SemanticArtifactKey,
    allocation_spans: &[(usize, usize)],
) -> bool {
    if allocation_spans.is_empty()
        || WorkspaceMountId::from_root(definition.source().root()) != artifact.mount()
    {
        return false;
    }
    let Ok(path) = WorkspaceRelativePath::try_from_path(definition.source().rel_path()) else {
        return false;
    };
    if &path != artifact.path() {
        return false;
    }
    let mut ranges = analyzer.ranges_of(definition);
    ranges.sort_by_key(|range| (range.start_byte, range.end_byte));
    let Some(range) = ranges.first() else {
        return false;
    };
    allocation_spans
        .iter()
        .any(|(start, end)| *start <= range.start_byte && range.end_byte <= *end)
}

/// #2371 fallback for non-JVM analyzers: whether the complete short-name index
/// proves that no workspace declaration can override `target`'s external
/// member.
///
/// `virtual_dispatch_implementor_targets` above answers the same "workspace
/// half" question for a *workspace* declaration with no body, by expanding its
/// `CodeUnit` through class-hierarchy analysis. An unmaterialized external
/// member has no such `CodeUnit` -- it is definitionally not indexed -- so
/// that expansion never runs for it, and #2371's discharge rule cannot treat
/// "never ran" as "enumerated and proven empty". JVM calls no longer use this
/// fallback: #2580 asks their exact external-root hierarchy query instead.
///
/// The proof this asks instead: a workspace type overriding `target` must
/// declare a member spelled exactly like it (the same terminal identifier), so
/// no workspace declaration with that identifier means no workspace type
/// overrides it. `lookup_candidates_by_identifier` answers this from the
/// analyzer's persisted index without a source scan, but only a *complete*
/// index makes an empty answer conclusive; an analyzer that cannot answer
/// cheaply reports an empty set regardless, so the completeness flag is
/// checked first.
///
/// The proof is sound only in the refusing direction. An unrelated
/// same-named declaration -- a workspace class with its own, unconnected
/// `getParameter` method, say -- costs a discharge, exactly like an
/// incomplete index does: both fail closed rather than open. Neither
/// manufactures a false discharge, which is what keeps the workspace-double
/// fixture (#2371) from being skated past in languages without the stronger
/// capability.
pub(crate) fn external_member_workspace_override_proven_absent(
    analyzer: &dyn IAnalyzer,
    target: &UnmaterializedExternalTarget,
) -> bool {
    language_support_for_hook(target.language().language(), "external_type_is_sealed")
        .and_then(|support| {
            support.external_type_is_sealed(
                analyzer,
                analyzer.semantic_model_overlay_read().published(),
                target.owner_fqn(),
            )
        })
        .is_some_and(|sealed| sealed)
        || (analyzer.has_complete_symbol_lookup_index()
            && analyzer
                .lookup_candidates_by_identifier(target.member())
                .is_empty())
}

fn workspace_hierarchy_unenumerated_quality(status: ExternalMemberFamilyStatus) -> DispatchQuality {
    match status {
        ExternalMemberFamilyStatus::Complete => {
            unreachable!("a complete external member family needs no refusing boundary")
        }
        ExternalMemberFamilyStatus::Unsupported | ExternalMemberFamilyStatus::Incomplete(_) => {
            DispatchQuality::Unproven
        }
        ExternalMemberFamilyStatus::Cancelled => DispatchQuality::Cancelled,
        ExternalMemberFamilyStatus::BudgetExhausted => DispatchQuality::Truncated,
    }
}

/// #2371: the arm a call keeps when the workspace half of its residual
/// dynamic-dispatch gap is not proven enumerated. Stable incompleteness and
/// cancellation retain a typed hierarchy boundary; budget exhaustion stays
/// truncated. Both kinds refuse complete dispatch and mark possible omitted
/// workspace procedures without depending on diagnostic reason text.
pub(crate) fn workspace_hierarchy_unenumerated_boundary(
    status: ExternalMemberFamilyStatus,
) -> DispatchBoundary {
    let completeness = match status {
        ExternalMemberFamilyStatus::Complete => {
            unreachable!("a complete external member family needs no refusing boundary")
        }
        ExternalMemberFamilyStatus::Incomplete(reason) => {
            format!("external-root workspace hierarchy query was incomplete: {reason:?}")
        }
        ExternalMemberFamilyStatus::Unsupported => {
            "external-root workspace hierarchy query is unsupported".to_owned()
        }
        ExternalMemberFamilyStatus::Cancelled => {
            "external-root workspace hierarchy query was cancelled".to_owned()
        }
        ExternalMemberFamilyStatus::BudgetExhausted => {
            "external-root workspace hierarchy query exhausted its caller budget".to_owned()
        }
    };
    DispatchBoundary {
        executed_external_target: None,
        from_import_boundary: false,
        kind: match status {
            ExternalMemberFamilyStatus::BudgetExhausted => DispatchBoundaryKind::Truncated,
            _ => DispatchBoundaryKind::HierarchyUnenumerated,
        },
        external_callee_identity: None,
        exact_external_target: None,
        unmaterialized_external_target: None,
        proof: ProofStatus::Unproven(
            "workspace implementors of the external member are not proven enumerated".into(),
        ),
        completeness: EvidenceCompleteness::Partial(completeness.into()),
        partial_cause: None,
        provenance: Box::new([]),
    }
}

/// #3406: the arm a modeled member call keeps when the reviewed summary is
/// active but a workspace member write or module-object escape means the
/// member value may have been replaced before the call runs. The authored
/// claim describes implementations of the external member, not a different
/// value written over it, so the workspace half refuses the closure with the
/// same typed shape an unenumerated hierarchy uses (#2371).
pub(crate) fn modeled_member_mutation_unproven_boundary() -> DispatchBoundary {
    DispatchBoundary {
        executed_external_target: None,
        from_import_boundary: false,
            kind: DispatchBoundaryKind::Truncated,
        external_callee_identity: None,
        exact_external_target: None,
        unmaterialized_external_target: None,
        proof: ProofStatus::Unproven(
            "workspace mutation of the external member is not proven absent".into(),
        ),
        completeness: EvidenceCompleteness::Partial(
            "a member write or module-object escape may replace the external member before the call runs"
                .into(),
        ),
        partial_cause: None,
        provenance: Box::new([]),
    }
}

/// Whether a class-hierarchy-proven *empty* override set discharges a call's
/// dynamic-dispatch gap, for an overridable (non-final, non-private,
/// non-static) concrete method (#2480).
///
/// `closed_dispatch_discharges_gap` only answers the structural half: a
/// `final`/`private`/`static` member cannot be overridden, so its call sites
/// never carry a residual dispatch arm. An ordinary overridable instance
/// method called on a same-class or same-object receiver -- `doPost(...)`
/// inside `doGet`'s own body, say -- is `DispatchExtensibility::Open`
/// regardless of whether any override actually exists, so that predicate
/// never discharges it, and the call's own "may select an override" gap
/// (added unconditionally at Java-adapter lowering) stays open on every such
/// call in the corpus.
///
/// The class-hierarchy answer this call's own resolution already computed
/// (`concrete_overrides_proven_absent` in `resolve_call`, independent of the
/// `concrete_overrides` widen flag) closes exactly that residual honestly: if
/// class-hierarchy analysis *proves* the override set of every concrete match
/// is empty, no other target could have run, so the single retained candidate
/// is the whole answer. This can only discharge more, never select a
/// different target: an empty proven set contributes no candidate of its own,
/// so a wrong answer here would require `virtual_dispatch_implementor_targets`
/// itself to be unsound, which is the same proof #2205 and #2371 already rely
/// on for the body-less and external-interface cases.
///
/// `matched_concrete_groups` guards against the vacuous case where no
/// concrete match happened at all (`concrete_overrides_proven_absent` starts
/// `true` and is never touched): a call resolved only through a body-less
/// declaration, or not resolved at all, must not discharge here.
///
/// `boundaries` must be empty because a boundary arm is exactly a dispatch
/// arm the empty-override proof does not cover. A body-less root (an
/// interface or abstract member) queues its workspace implementors as
/// further target groups, and each implementor is itself a concrete match
/// with a possibly proven-empty override set -- but the open question at
/// such a call is the *implementor set* of the root, which the boundary
/// pushed for the body-less declaration records and which proving each known
/// implementor override-free does not close. The same holds for external,
/// truncated, and unenumerated-hierarchy arms. Without this condition,
/// `interface Shape { int area(); }` with two workspace implementors claimed
/// an exhaustive target set (caught by
/// `open_interface_receiver_never_upgrades_to_proven_dispatch` and
/// `a_possible_dispatch_downgrades_a_definite_declaration_to_a_possible_effect`).
pub(crate) fn concrete_overrides_proven_absent_discharges_gap(
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    gap: &SemanticGap,
    matched_concrete_groups: bool,
    concrete_overrides_proven_absent: bool,
) -> bool {
    is_target_dispatch_gap(gap)
        && matches!(
            gap.kind,
            SemanticGapKind::Unknown | SemanticGapKind::Unproven
        )
        && !candidates.is_empty()
        && candidates.iter().all(|candidate| {
            matches!(candidate.proof, ProofStatus::Proven)
                && matches!(candidate.completeness, EvidenceCompleteness::Complete)
        })
        && boundaries.is_empty()
        && matched_concrete_groups
        && concrete_overrides_proven_absent
}

fn scoped_target_dispatch_gap<'a>(
    call: &'a CallSiteHandle,
    row: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<&'a SemanticGap> {
    scoped_call_dispatch_gap(call.procedure().semantics(), row).or_else(|| {
        if call.procedure().artifact().key().language()
            != SemanticLanguage::Standard(Language::Java)
        {
            return None;
        }
        let (gap, _) = brokk_bifrost_semantic::analyzer::semantic::call_target_gap_pair(
            row,
            call.procedure().semantics().gaps(),
        )?;
        Some(gap)
    })
}

// Exact Java dispatch still owns a target obligation, but cannot acquire
// runtime overrides merely because that obligation has not yet been consumed.
fn call_target_requires_override_enumeration(gap: &SemanticGap) -> bool {
    !matches!(
        gap.dispatch,
        brokk_bifrost_semantic::analyzer::semantic::CallTargetDispatch::Static
            | brokk_bifrost_semantic::analyzer::semantic::CallTargetDispatch::Special
    )
}

fn is_target_dispatch_gap(gap: &SemanticGap) -> bool {
    gap.capability == SemanticCapability::DynamicDispatch
        || (gap.capability == SemanticCapability::Calls
            && matches!(gap.subject, SemanticGapSubject::CallSite(_)))
}

/// Whether exact Go or Rust resolution closes the target set of an external
/// package function or concrete method selected from an activated
/// declaration overlay.
///
/// A package function is statically selected. Go also has no virtual method
/// override dispatch: the resolver carries a closed receiver proof only after
/// structured value typing and the declaration overlay prove one direct public
/// method on one concrete struct. A Rust method on a receiver whose written
/// type names one concrete type is statically dispatched too, and the Rust
/// route carries a closed proof only for that shape (#3757). Interface, trait
/// object, and otherwise unresolved receiver calls carry no proof and remain
/// open.
pub(crate) fn exact_closed_external_dispatch_discharges_gap(
    exact_closed_external_call: Option<&ExactExternalCallProof>,
    call_language: SemanticLanguage,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    gap: &SemanticGap,
) -> bool {
    let Some(proof) = exact_closed_external_call else {
        return false;
    };
    let SemanticLanguage::Standard(language) = call_language else {
        return false;
    };
    let Some((expected_owner, expected_member)) =
        split_canonical_qualified_callee(proof.canonical_callee(), language)
    else {
        return false;
    };
    is_target_dispatch_gap(gap)
        && matches!(
            gap.kind,
            SemanticGapKind::Unknown | SemanticGapKind::Unproven
        )
        && candidates.is_empty()
        && matches!(
            boundaries,
            [boundary]
                if matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
                    && matches!(boundary.proof, ProofStatus::Proven)
                    && boundary
                        .unmaterialized_external_target
                        .as_ref()
                        .is_some_and(|target| {
                            target.language() == call_language
                                && target.owner_fqn() == expected_owner
                                && target.member() == expected_member
                                && target.has_receiver() == proof.has_receiver()
                                && target.arity() == proof.parameter_count()
                        })
        )
}

/// Finality or source-proven exact dispatch closes only the selected Java target set.
/// The missing external body remains an independent boundary.
pub(crate) fn resolver_proven_java_nonvirtual_boundary(
    language: SemanticLanguage,
    status: Option<DefinitionLookupStatus>,
    proof: Option<&ExactExternalCallProof>,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    gap: Option<&SemanticGap>,
) -> bool {
    if language != SemanticLanguage::Standard(Language::Java)
        || !matches!(
            status,
            Some(
                DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            )
        )
        || !candidates.is_empty()
    {
        return false;
    }
    let Some(proof) = proof.filter(|proof| {
        proof.dispatch_extensibility() == Some(DispatchExtensibility::Closed)
            || gap.is_some_and(|gap| !call_target_requires_override_enumeration(gap))
    }) else {
        return false;
    };
    let Some((owner, member)) =
        split_canonical_qualified_callee(proof.canonical_callee(), Language::Java)
    else {
        return false;
    };
    matches!(boundaries, [boundary] if matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
        && matches!(boundary.proof, ProofStatus::Proven)
        && boundary.unmaterialized_external_target.as_ref().is_some_and(|target|
            target.language() == language && target.owner_fqn() == owner && target.member() == member
            && target.has_receiver() == proof.has_receiver() && target.arity() == proof.parameter_count()))
}

/// Whether an exact Java external receiver call on an ordinary `new C(...)`
/// closes the target-set gap without manufacturing a typed cause.
///
/// The resolver must have proved one bound-receiver external declaration. The
/// local-origin proof then establishes that every reaching definition of the
/// receiver is one ordinary same-procedure Java construction of the same
/// class `C`; Java fixes that object's runtime class at construction, so a
/// subclass override cannot run at this call. Receiver calls and publication
/// are allowed: they cannot change the immutable class. This is distinct from
/// #10989's per-key no-escape proof.
///
/// The named external boundary remains, with its body gap and authored
/// summary, exactly as before. Only the generic call-target gap is discharged.
#[allow(clippy::too_many_arguments)]
fn java_exact_constructed_receiver_discharges_gap(
    oracle: &WorkspaceSemanticOracle<'_>,
    call: &CallSiteHandle,
    semantic_call: &SemanticCallSite,
    lookup: &CallDispatchLookup,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    gap: &SemanticGap,
    procedure_call_gap: Option<&SemanticGap>,
    member_family_reasons: &[&str],
    work: &mut SemanticWork,
    request: &mut SemanticRequest<'_>,
    exceeded: &mut Option<SemanticBudgetExceeded>,
    constructed_class: &mut Option<Option<Box<str>>>,
) -> Result<bool, SemanticProviderError> {
    // This dispatch entry has no caller OracleCallContext. Cancellation and
    // refusals recorded by this proof are checked explicitly; a prior
    // unrelated refusal in the shared request budget is not evidence that this
    // proof stopped, so the broad `stop_observed` predicate is deliberately
    // not used.
    let refusals_before = request.budget.refusal_count();
    if request.cancellation.is_cancelled()
        || call.procedure().artifact().key().language()
            != SemanticLanguage::Standard(Language::Java)
        || procedure_call_gap.is_some()
        || !member_family_reasons.is_empty()
        || !candidates.is_empty()
        || lookup.truncated
        || lookup.cancelled
        || lookup.budget_exhausted
        || !matches!(
            lookup.status,
            Some(
                DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            )
        )
        || !is_target_dispatch_gap(gap)
        || !matches!(
            gap.kind,
            SemanticGapKind::Unknown | SemanticGapKind::Unproven
        )
        || gap.budget.is_some()
        || !matches!(
            gap.discharge,
            crate::analyzer::semantic::SemanticGapDischarge::None
        )
        || !call_target_requires_override_enumeration(gap)
    {
        return Ok(false);
    }
    let Some(proof) = lookup.exact_external_call.as_ref() else {
        return Ok(false);
    };
    if proof.call_application() != CallApplicationKind::BoundReceiver
        || !proof.has_receiver()
        || proof.declaration_is_abstract != Some(false)
        || proof.declaration_only
    {
        return Ok(false);
    }
    let Some(receiver) = semantic_call.receiver else {
        return Ok(false);
    };
    let Some((owner, member)) =
        split_canonical_qualified_callee(proof.canonical_callee(), Language::Java)
    else {
        return Ok(false);
    };
    let [boundary] = boundaries else {
        return Ok(false);
    };
    if !matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
        || boundary.proof != ProofStatus::Proven
    {
        return Ok(false);
    }
    let Some(target) = boundary.unmaterialized_external_target() else {
        return Ok(false);
    };
    if target.language() != SemanticLanguage::Standard(Language::Java)
        || target.owner_fqn() != owner
        || target.member() != member
        || !target.has_receiver()
        || target.arity() != proof.parameter_count()
        || target.declaration_is_abstract != Some(false)
    {
        return Ok(false);
    }
    // The canonical callee/arity is not a Java overload proof: a same-name
    // inherited overload can win while a first-owner walk sees another
    // declaration. #17011 supplies this identity only for a complete,
    // unambiguous hierarchy selection; its absence is never inferred. Compare
    // the boundary's selected provider/owner/ordinal row, not merely presence.
    let Some(identity) = proof.external_member_identity() else {
        return Ok(false);
    };
    if target.selected_external_descriptor.as_ref() != Some(identity) {
        return Ok(false);
    }
    Ok(java_exact_constructed_receiver_class_once(
        oracle,
        call,
        semantic_call,
        receiver,
        refusals_before,
        work,
        request,
        exceeded,
        constructed_class,
    )?
    .is_some_and(|class| class.as_ref() == owner))
}

#[allow(clippy::too_many_arguments)]
fn java_exact_constructed_receiver_class_once(
    oracle: &WorkspaceSemanticOracle<'_>,
    call: &CallSiteHandle,
    semantic_call: &SemanticCallSite,
    receiver: crate::analyzer::semantic::ValueId,
    refusals_before: usize,
    work: &mut SemanticWork,
    request: &mut SemanticRequest<'_>,
    exceeded: &mut Option<SemanticBudgetExceeded>,
    cached: &mut Option<Option<Box<str>>>,
) -> Result<Option<Box<str>>, SemanticProviderError> {
    if let Some(class) = cached {
        return Ok(class.clone());
    }
    let class = java_exact_constructed_receiver_class(
        oracle,
        call,
        semantic_call,
        receiver,
        refusals_before,
        work,
        request,
        exceeded,
    )?;
    *cached = Some(class.clone());
    Ok(class)
}

// Both dispatch refinements use the same exact local origin and syntax proof.
#[allow(clippy::too_many_arguments)]
fn java_exact_constructed_receiver_class(
    oracle: &WorkspaceSemanticOracle<'_>,
    call: &CallSiteHandle,
    semantic_call: &SemanticCallSite,
    receiver: crate::analyzer::semantic::ValueId,
    refusals_before: usize,
    work: &mut SemanticWork,
    request: &mut SemanticRequest<'_>,
    exceeded: &mut Option<SemanticBudgetExceeded>,
) -> Result<Option<Box<str>>, SemanticProviderError> {
    // Only an eligible identity reaches this indexed per-call gap lookup; a
    // procedure with no eligible identity pays no full gap scan.
    let mut raw_call_targets = 0usize;
    for logical in call
        .procedure()
        .semantics()
        .call_gap_candidates(semantic_call)
    {
        let raw = logical.base;
        if !matches!(
            raw.capability,
            SemanticCapability::Calls | SemanticCapability::DynamicDispatch
        ) {
            continue;
        }
        if !is_target_dispatch_gap(raw)
            || !matches!(raw.subject, SemanticGapSubject::CallSite(id) if id == call.id())
        {
            return Ok(None);
        }
        if raw.budget.is_some()
            || !matches!(
                raw.discharge,
                crate::analyzer::semantic::SemanticGapDischarge::None
            )
        {
            return Ok(None);
        }
        raw_call_targets = raw_call_targets.saturating_add(1);
    }
    if raw_call_targets != 1 {
        return Ok(None);
    }

    let origin = crate::analyzer::semantic::local_value_origins::exact_local_constructed_origin(
        oracle.workspace,
        call.procedure(),
        receiver,
        call.id(),
        crate::analyzer::semantic::local_value_origins::LocalConstantOriginLimits::default(),
        request,
    );
    oracle.workspace.analyzer().join_reuse_verdict(origin.reuse);
    let origin_work = SemanticWork {
        nested_entries: origin.work,
        source_bytes: origin.source_bytes,
        ..SemanticWork::default()
    };
    *work = (*work).conservative_add(origin_work);
    if let Some(refusal) = origin.exceeded {
        *exceeded = Some(refusal);
        return Ok(None);
    }
    if origin.cancelled || origin.budget_exhausted {
        return Ok(None);
    }
    let Some(allocation) = origin.allocation else {
        return Ok(None);
    };
    let Some(allocation) = call.procedure().semantics().allocation(allocation) else {
        return Ok(None);
    };
    if allocation.kind != AllocationKind::Object {
        return Ok(None);
    }
    let Some(class) = java_exact_constructed_class(
        oracle,
        call.procedure(),
        allocation,
        call.id(),
        work,
        request,
        exceeded,
    )?
    else {
        return Ok(None);
    };
    if request.cancellation.is_cancelled() || request.budget.refusal_count() != refusals_before {
        return Ok(None);
    }
    Ok(Some(class))
}

// Prove a separate executed body without changing the declared dispatch arm.
#[allow(clippy::too_many_arguments)]
fn java_executed_external_target(
    oracle: &WorkspaceSemanticOracle<'_>,
    call: &CallSiteHandle,
    semantic_call: &SemanticCallSite,
    lookup: &CallDispatchLookup,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    gap: &SemanticGap,
    procedure_call_gap: Option<&SemanticGap>,
    member_family_reasons: &[&str],
    work: &mut SemanticWork,
    request: &mut SemanticRequest<'_>,
    exceeded: &mut Option<SemanticBudgetExceeded>,
    constructed_class: &mut Option<Option<Box<str>>>,
) -> Result<Option<UnmaterializedExternalTarget>, SemanticProviderError> {
    let refusals_before = request.budget.refusal_count();
    if request.cancellation.is_cancelled()
        || call.procedure().artifact().key().language()
            != SemanticLanguage::Standard(Language::Java)
        || procedure_call_gap.is_some()
        || !member_family_reasons.is_empty()
        || !candidates.is_empty()
        || lookup.truncated
        || lookup.cancelled
        || lookup.budget_exhausted
        || !matches!(
            lookup.status,
            Some(
                DefinitionLookupStatus::NoDefinition
                    | DefinitionLookupStatus::UnresolvableImportBoundary
            )
        )
        || !is_target_dispatch_gap(gap)
        || !matches!(
            gap.kind,
            SemanticGapKind::Unknown | SemanticGapKind::Unproven
        )
        || gap.budget.is_some()
        || !matches!(
            gap.discharge,
            crate::analyzer::semantic::SemanticGapDischarge::None
        )
        || !call_target_requires_override_enumeration(gap)
    {
        return Ok(None);
    }
    let Some(proof) = lookup.exact_external_call.as_ref() else {
        return Ok(None);
    };
    if proof.call_application() != CallApplicationKind::BoundReceiver || !proof.has_receiver() {
        return Ok(None);
    }
    let Some(receiver) = semantic_call.receiver else {
        return Ok(None);
    };
    let Some((owner, member)) =
        split_canonical_qualified_callee(proof.canonical_callee(), Language::Java)
    else {
        return Ok(None);
    };
    let [boundary] = boundaries else {
        return Ok(None);
    };
    if !matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
        || boundary.proof != ProofStatus::Proven
    {
        return Ok(None);
    }
    let Some(target) = boundary.unmaterialized_external_target() else {
        return Ok(None);
    };
    if target.language() != SemanticLanguage::Standard(Language::Java)
        || target.owner_fqn() != owner
        || target.member() != member
        || !target.has_receiver()
        || target.arity() != proof.parameter_count()
        || proof
            .external_member_identity()
            .is_some_and(|identity| target.selected_external_descriptor.as_ref() != Some(identity))
    {
        return Ok(None);
    }
    let Some(class) = java_exact_constructed_receiver_class_once(
        oracle,
        call,
        semantic_call,
        receiver,
        refusals_before,
        work,
        request,
        exceeded,
        constructed_class,
    )?
    else {
        return Ok(None);
    };
    if class.as_ref() == owner {
        return Ok(None);
    }
    let analyzer = oracle.workspace.analyzer();
    let key = call.procedure().artifact().key();
    let root = analyzer.project().root();
    if key.mount() != crate::analyzer::semantic::WorkspaceMountId::from_root(root) {
        return Ok(None);
    }
    let file = crate::analyzer::ProjectFile::new(root.to_path_buf(), key.path().as_path());
    let Some(provider) = analyzer.exact_receiver_dispatch_provider_for_file(&file) else {
        return Ok(None);
    };
    // This is an optional candidate refinement: a stable proof stop must not
    // change the declared dispatch answer. Read dependencies and operational
    // failures still cross the candidate-classification boundary.
    let _refinement_scope =
        crate::analyzer::AnalyzerQueryScope::capturing_candidate_classification(analyzer);
    type ExactMemoKey = (
        usize,
        CallSiteHandle,
        Box<str>,
        UnmaterializedExternalTarget,
        crate::analyzer::semantic::StableDigest,
    );
    type ExactMemoValue = (
        Result<
            Result<
                crate::analyzer::i_analyzer::ExecutedExternalMember,
                crate::analyzer::i_analyzer::ExecutedMemberFailure,
            >,
            SemanticProviderError,
        >,
        SemanticWork,
    );
    struct ExactMemo(crate::analyzer::usages::common::QueryReadMemo<ExactMemoKey, ExactMemoValue>);
    let memo =
        request.request_memo(|| ExactMemo(crate::analyzer::usages::common::query_read_memo()));
    let model_digest = analyzer.model_set_digest(
        oracle
            .semantic_model_input()
            .snapshot()
            .map(|snapshot| snapshot.active_models().active_model_set_hash()),
    );
    let key = (
        analyzer as *const dyn crate::analyzer::IAnalyzer as *const () as usize,
        call.clone(),
        class.clone(),
        target.clone(),
        model_digest,
    );
    let before = request.budget.used();
    let answer = crate::analyzer::usages::common::query_reentrant_request_local_memo_value(
        &memo.0,
        analyzer,
        &key,
        || {
            let answer =
                provider.executed_external_member(analyzer, &file, &class, target, request);
            (answer, request.budget.used().saturating_sub(before))
        },
        |(answer, work)| answer.is_ok() && *work == SemanticWork::default(),
    )
    .0
    .clone();
    if request.cancellation.is_cancelled() {
        return Err(SemanticProviderError::internal(
            "exact receiver dispatch cancelled",
        ));
    }
    let executed = match answer? {
        Ok(executed) => executed,
        Err(_) => return Ok(None),
    };
    let Some(bindings) = executed.owner_bindings else {
        return Ok(None);
    };
    let mut executed_proof = crate::analyzer::usages::get_definition::ExactExternalCallProof::java_bound_external_member(&executed.owner_fqn, &member, target.arity())
        .with_external_member_identity(Some(executed.identity));
    executed_proof.declaration_is_abstract = Some(false);
    executed_proof.type_argument_bindings = Some(bindings);
    executed_proof.source_jdk_artifact = executed.selected_jdk_artifact;
    let canonical = format!("{}.{member}", executed.owner_fqn);
    let Some(executed_target) = synthetic_unmaterialized_external(
        &canonical,
        SemanticLanguage::Standard(Language::Java),
        semantic_call,
        Some(&executed_proof),
        None,
        Some(Language::Java),
    ) else {
        return Ok(None);
    };
    let scope =
        crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(
            analyzer,
            request.cancellation,
        );
    let admitted = (|| {
        let overlay = oracle.semantic_model_overlay()?;
        let key = crate::analyzer::semantic_model::SemanticModelCallableKey::new(
            "java",
            executed_target.owner_fqn(),
            executed_target.member(),
            true,
            executed_target.arity(),
        );
        let selected = crate::analyzer::semantic_model::selected_model_callable(
            analyzer,
            &overlay,
            key,
            executed_target.selected_external_descriptor.as_ref(),
            &crate::analyzer::semantic_model::SemanticModelCallApplication::positional(
                executed_target.arity(),
            ),
        )?;
        if selected.matched.disposition
            != crate::analyzer::semantic_model::SemanticModelCallableDisposition::Unique
        {
            return None;
        }
        let matched = oracle.admitted_external_procedure_summaries(&executed_target)?;
        (matched.disposition == SemanticModelMatchDisposition::Unique
            && matched.applicability == ProcedureSummaryApplicability::Complete
            && !matched.records.is_empty()
            && matched.records.iter().all(|record| {
                record
                    .bind_unmaterialized_call_shape(&executed_target)
                    .is_some()
            }))
        .then_some(())
    })();
    let reasons = scope.captured_read_incompleteness();
    if request.cancellation.is_cancelled()
        || reasons.iter().any(|reason| reason.is_execution_dependent())
    {
        return Err(SemanticProviderError::internal(
            "executed member summary selection stopped",
        ));
    }
    if reasons.iter().any(|reason| {
        matches!(
            reason.base_cause(),
            crate::analyzer::QueryReadIncomplete::ProofStopped { .. }
        )
    }) {
        return Ok(None);
    }
    if admitted.is_none() {
        return Ok(None);
    }
    Ok(Some(executed_target))
}

/// Ask the language provider whether this creation's constructor owner is
/// the allocated runtime class. A provider must refuse anonymous subtypes.
pub(super) fn ordinary_external_construction(
    oracle: &WorkspaceSemanticOracle<'_>,
    constructor: &CallSiteHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<bool, SemanticProviderError> {
    let procedure = constructor.procedure();
    let key = procedure.artifact().key();
    let analyzer = oracle.workspace.analyzer();
    let root = analyzer.project().root();
    if key.mount() != WorkspaceMountId::from_root(root) {
        return Ok(false);
    }
    let Some(call) = procedure.semantics().call_site(constructor.id()) else {
        return Ok(false);
    };
    let Some(mapping) = procedure.semantics().source_mapping(call.source) else {
        return Ok(false);
    };
    let file = ProjectFile::new(root.to_path_buf(), key.path().as_path());
    let Some(provider) = analyzer.exact_receiver_dispatch_provider_for_file(&file) else {
        return Ok(false);
    };
    provider.ordinary_construction(
        analyzer,
        &file,
        key.revision().content(),
        mapping.locator.anchor().span(),
        request,
    )
}

/// Resolve the unique ordinary Java constructor that produced this allocation
/// and return its class. The class is read from one proven external `<init>`
/// arm; constructor overload selection cannot change the allocated class, so
/// an adjacent generic unresolved arm is ignored while competing candidates,
/// external arms, or non-unresolved boundaries still refuse.
fn java_exact_constructed_class(
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    allocation: &crate::analyzer::semantic::AllocationSite,
    call: crate::analyzer::semantic::CallSiteId,
    work: &mut SemanticWork,
    request: &mut SemanticRequest<'_>,
    exceeded: &mut Option<SemanticBudgetExceeded>,
) -> Result<Option<Box<str>>, SemanticProviderError> {
    let semantics = procedure.semantics();
    let scan = SemanticWork {
        nested_entries: semantics.call_sites().len(),
        ..SemanticWork::default()
    };
    *work = (*work).conservative_add(scan);
    let constructor = request.budget.with_temporary_admissions(|budget| {
        budget.admit(scan)?;
        let mut constructors = semantics.call_sites().iter().filter(|candidate| {
            candidate.receiver.is_none() && candidate.result == Some(allocation.result)
        });
        let first = constructors.next();
        Ok::<_, SemanticBudgetExceeded>(first.filter(|_| constructors.next().is_none()))
    });
    let constructor = match constructor {
        Ok(Some(constructor)) => constructor,
        Ok(None) => {
            return Ok(None);
        }
        Err(refusal) => {
            *exceeded = Some(refusal);
            return Ok(None);
        }
    };
    if constructor.id == call {
        // A constructor lookup must never re-enter the caller's discharge.
        return Ok(None);
    }
    let constructor_arity = constructor.arguments.len() as u32;
    let Some(constructor) = procedure.call_site_handle(constructor.id) else {
        return Ok(None);
    };
    if !ordinary_external_construction(oracle, &constructor, request)? {
        return Ok(None);
    }
    // Ordinary Java construction is context-independent here. If a
    // context-sensitive constructor route is introduced, resolve it with the
    // caller's matching context instead.
    let outcome = oracle.resolve_call(&constructor, request)?;
    *work = (*work).conservative_add(outcome.work());
    match &outcome {
        SemanticOutcome::ExceededBudget {
            exceeded: refusal, ..
        } => {
            *exceeded = Some(*refusal);
            return Ok(None);
        }
        SemanticOutcome::Cancelled { .. } => return Ok(None),
        _ => {}
    }
    let Some(dispatch) = outcome.available_value() else {
        return Ok(None);
    };
    // Constructor overload choice cannot change the allocated class: `new C`
    // only invokes C's constructors. The resolver can still leave a generic
    // call-target gap beside the one external <init> arm, so accept that arm
    // for the class identity while rejecting competing external owners.
    if !dispatch.candidates().is_empty() {
        return Ok(None);
    }
    let mut external = dispatch
        .boundaries()
        .iter()
        .filter(|boundary| matches!(boundary.kind, DispatchBoundaryKind::External(Some(_))));
    let Some(boundary) = external.next() else {
        return Ok(None);
    };
    if external.next().is_some()
        || boundary.proof != ProofStatus::Proven
        || !(matches!(boundary.completeness, EvidenceCompleteness::Complete)
            || boundary.partial_cause
                == Some(DispatchBoundaryPartialCause::ExternalBodyUnavailable))
    {
        return Ok(None);
    }
    if dispatch.boundaries().iter().any(|other| {
        !matches!(other.kind, DispatchBoundaryKind::External(Some(_)))
            && other.kind != DispatchBoundaryKind::Unresolved
    }) {
        return Ok(None);
    }
    let Some(target) = boundary.unmaterialized_external_target() else {
        return Ok(None);
    };
    if target.member() != "<init>" || target.has_receiver() || target.arity() != constructor_arity {
        return Ok(None);
    }
    if request.cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(target.owner_fqn().into()))
}

/// Whether structured language resolution proved one receiverless external
/// target whose call cannot participate in dynamic dispatch.
///
/// The boundary stays partial with respect to the unavailable body. This
/// answers only the target-set question; exact declaration and formal proof
/// remain the semantic-model binder's responsibility.
#[doc(hidden)]
pub fn resolver_proven_external_static_boundary(
    status: Option<DefinitionLookupStatus>,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
) -> bool {
    matches!(
        status,
        Some(
            DefinitionLookupStatus::NoDefinition
                | DefinitionLookupStatus::UnresolvableImportBoundary
        )
    ) && candidates.is_empty()
        && matches!(
            boundaries,
            [boundary]
                if matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
                    && matches!(boundary.proof, ProofStatus::Proven)
                    && boundary
                        .unmaterialized_external_target
                        .as_ref()
                        .is_some_and(UnmaterializedExternalTarget::resolver_proves_static_call)
        )
}

/// The exact bound-receiver shape whose external method has a
/// closed target set. The resolver publishes this proof only for one complete
/// nominal receiver and one unique active-model method declaration.
pub(crate) fn resolver_proven_closed_bound_receiver_boundary<'a>(
    language: SemanticLanguage,
    status: Option<DefinitionLookupStatus>,
    proof: Option<&ExactExternalCallProof>,
    candidates: &[DispatchCandidate],
    boundaries: &'a [DispatchBoundary],
) -> Option<&'a UnmaterializedExternalTarget> {
    if !language_support_for_hook(
        language.language(),
        "closed_receiver_summary_closes_external_body",
    )?
    .closed_receiver_summary_closes_external_body()
        || status != Some(DefinitionLookupStatus::UnresolvableImportBoundary)
        || !candidates.is_empty()
    {
        return None;
    }
    let proof = proof.filter(|proof| {
        proof.call_application() == CallApplicationKind::BoundReceiver
            && proof.dispatch_extensibility() == Some(DispatchExtensibility::Closed)
    })?;
    let (expected_owner, expected_member) = split_canonical_qualified_callee(
        proof.canonical_callee(),
        match language {
            SemanticLanguage::Standard(language) => language,
            _ => return None,
        },
    )?;
    let [boundary] = boundaries else {
        return None;
    };
    if !matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
        || !matches!(boundary.proof, ProofStatus::Proven)
    {
        return None;
    }
    boundary.unmaterialized_external_target().filter(|target| {
        target.language() == language
            && target.owner_fqn() == expected_owner
            && target.member() == expected_member
            && target.has_receiver()
            && target.arity() == proof.parameter_count()
    })
}

/// Closed concrete method sets have no override set: one unambiguous complete
/// summary for the exact proven receiver method may replace the absent body.
pub(crate) fn active_unique_complete_receiver_summary(
    oracle: &WorkspaceSemanticOracle<'_>,
    target: &UnmaterializedExternalTarget,
) -> bool {
    debug_assert!(
        language_support_for_hook(
            target.language().language(),
            "closed_receiver_summary_closes_external_body"
        )
        .is_some_and(|support| support.closed_receiver_summary_closes_external_body()),
        "closed-receiver summary requires language admission: {target:?}",
    );
    if !target.has_receiver() {
        return false;
    }
    let Some(matched) = oracle.admitted_external_procedure_summaries(target) else {
        return false;
    };
    matched.applicability
        == crate::analyzer::semantic_model::ProcedureSummaryApplicability::Complete
        && matches!(matched.disposition, SemanticModelMatchDisposition::Unique)
        && matches!(
            matched.records.as_slice(),
            [selected] if selected.record.completeness == Completeness::Complete && !compiled_summary_has_callee_dependencies(&selected.record) && crate::analyzer::semantic_model::compiled_summary_supports_flow_mapping(&selected.record, selected.actual_to_formal.as_deref())
        )
}

/// Whether a receiverless Kotlin call the resolver proved lands on a declared
/// external type discharges the blanket per-call dynamic-dispatch gap (#3453).
///
/// Kotlin writes a construction as an ordinary call -- `URL(address)` -- and
/// the lowering cannot tell that spelling from a workspace call, because the
/// type is declared outside the file. It therefore publishes the same blanket
/// "a Kotlin call may select an override" gap it publishes for every call
/// whose callee the file does not index. For the external shape the resolver
/// actually proved, the receiverless call names no receiver whose override set
/// could select anything else. The site keeps its single proven external
/// boundary as the residual. Discharging this blanket gap does not establish
/// target-set completeness: the unnamed external remains an open dispatch arm.
///
/// Every part of the shape is resolver evidence: the boundary status, the
/// empty candidate set, the one proven boundary that named no unmaterialized
/// target, and the receiverless call. A workspace-resolved callee never
/// reaches this predicate (`Resolved`, not the boundary status), a Kotlin
/// member call keeps its receiver, and any second or unproven boundary
/// refuses the discharge, so an unproven hierarchy still opens the run.
pub(crate) fn kotlin_external_declared_callee_discharges_gap(
    language: SemanticLanguage,
    status: Option<DefinitionLookupStatus>,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    receiverless: bool,
    gap: &SemanticGap,
) -> bool {
    language == SemanticLanguage::Standard(Language::Kotlin)
        && is_target_dispatch_gap(gap)
        && matches!(
            gap.kind,
            SemanticGapKind::Unknown | SemanticGapKind::Unproven
        )
        && receiverless
        && status == Some(DefinitionLookupStatus::UnresolvableImportBoundary)
        && candidates.is_empty()
        && matches!(
            boundaries,
            [boundary]
                if matches!(boundary.kind, DispatchBoundaryKind::External(None))
                    && matches!(boundary.proof, ProofStatus::Proven)
                    && boundary.unmaterialized_external_target.is_none()
        )
}

/// Whether a statically proven target set discharges an avoidable per-call
/// dynamic-dispatch gap (#1952).
///
/// Several adapters publish a blanket `Unknown` dynamic-dispatch gap on every
/// call site -- "complete target coverage requires lexical and value-flow
/// refinement" -- including calls whose target is statically known. The gap is
/// answered, and must not open the run, in exactly two proven situations:
/// the adapter itself proved `declared_targets` and dispatch retained that
/// target with proven, complete evidence; or the workspace resolver performed
/// the demanded whole-program refinement and proved a clean result (lookup
/// resolved, every retained candidate proven and complete, no boundary, no
/// truncation). The second situation is decided per receiver route: only the
/// routes whose receiver identity the source itself fixes -- a receiverless
/// call, a Go concrete method set -- accept a clean result, because only there
/// is the resolver's candidate list the whole selectable set. A Ruby member
/// call needs more than its written receiver (#3494): the resolver proves the
/// receiver exact and its method table closed, and the call discharges through
/// [`exact_nonvirtual_member_dispatch_discharges_gap`] instead. `Unsupported`,
/// `Ambiguous`, and `ExceededBudget` gaps keep standing: they assert something
/// a proven target set does not answer.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn proven_static_target_discharges_gap(
    caller: &ProcedureHandle,
    declared_targets: &CallableTargetResolution,
    receiverless: bool,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    lookup_resolved: bool,
    materialization_quality: DispatchQuality,
    gap: &SemanticGap,
) -> bool {
    if !is_target_dispatch_gap(gap)
        || !matches!(
            gap.kind,
            SemanticGapKind::Unknown | SemanticGapKind::Unproven
        )
        || candidates.is_empty()
    {
        return false;
    }
    let proven_complete = |candidate: &DispatchCandidate| {
        matches!(candidate.proof, ProofStatus::Proven)
            && matches!(candidate.completeness, EvidenceCompleteness::Complete)
    };
    if let CallableTargetResolution::Proven(target) = declared_targets
        && candidates.iter().all(|candidate| {
            proven_complete(candidate)
                && candidate_matches_declared_target(caller, candidate, target)
        })
    {
        return true;
    }
    // The resolver-proven arm normally accepts only receiverless calls whose
    // retained candidates are free functions: a plain function call's target
    // set is exactly what the whole-program resolver proved. Go is the one
    // receiver-call exception. Its named concrete methods are selected from a
    // compile-time method set and cannot be overridden; interface calls remain
    // open because their body-less declaration or implementor search retains a
    // boundary. Thus a resolved, boundary-free Go method candidate is the same
    // exhaustive proof as a resolved free function, including promoted methods
    // whose structured method-set lookup selected one declaration.
    let go_concrete_method = matches!(
        caller.artifact().key().language(),
        LanguageDialect::Standard(crate::analyzer::Language::Go)
    ) && candidates
        .iter()
        .all(|candidate| candidate.target().semantics().kind() == ProcedureKind::Method);
    // Selecting a function through a type does not dispatch on the explicit
    // receiver actual's dynamic class. The resolver already chose the body.
    let type_selected_method = matches!(gap.subject, SemanticGapSubject::CallSite(id)
        if matches!(caller.semantics().proven_caller_receiver_binding(id),
            Some(CallerReceiverBinding::TypeQualified(_))));
    let java_exact_target = caller.artifact().key().language()
        == SemanticLanguage::Standard(Language::Java)
        && candidates.len() == 1
        && (matches!(
            gap.dispatch,
            brokk_bifrost_semantic::analyzer::semantic::CallTargetDispatch::Static
                | brokk_bifrost_semantic::analyzer::semantic::CallTargetDispatch::Special
        ) || candidates.iter().all(|candidate| {
            candidate
                .target()
                .semantics()
                .properties()
                .dispatch_extensibility
                == DispatchExtensibility::Closed
        }));
    (receiverless || go_concrete_method || java_exact_target)
        && lookup_resolved
        && boundaries.is_empty()
        && materialization_quality == DispatchQuality::Complete
        && candidates.iter().all(|candidate| {
            proven_complete(candidate)
                && (go_concrete_method
                    || java_exact_target
                    || type_selected_method
                    || candidate_has_free_target(candidate))
        })
}

/// Whether an exact nonvirtual member call discharges its own
/// dynamic-dispatch gap (#3507).
///
/// Discharge a member-call gap only after the language proves nonvirtual
/// selection and every retained source body is proven and complete. C++ gets
/// that proof from include-visible declaration rows; Java also has call-local
/// superclass invocation evidence. Both use the same materialization checks.
///
/// Everything else keeps the gap standing. For C++, `open` is what a `virtual` member,
/// a member of a class that writes a base clause, a template, and a recovered
/// region publish, and a declaration that keeps no answer -- unresolved, or
/// declared in a class body this workspace cannot see -- refuses the proof
/// too. A candidate set that names a free function refuses it as well, so the
/// receiverless proof stays the only route out of the gap for those calls.
pub(crate) fn exact_nonvirtual_member_dispatch_discharges_gap(
    lookup_resolved: bool,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    materialization_quality: DispatchQuality,
    selection_dispatch_closed: bool,
    gap: &SemanticGap,
) -> bool {
    selection_dispatch_closed
        && is_target_dispatch_gap(gap)
        && matches!(
            gap.kind,
            SemanticGapKind::Unknown | SemanticGapKind::Unproven
        )
        && lookup_resolved
        && boundaries.is_empty()
        && !candidates.is_empty()
        && materialization_quality == DispatchQuality::Complete
        && candidates.iter().all(|candidate| {
            matches!(candidate.proof, ProofStatus::Proven)
                && matches!(candidate.completeness, EvidenceCompleteness::Complete)
                && candidate_is_type_owned_member(candidate)
        })
}

#[doc(hidden)]
pub fn finish_dispatch_interruption(
    result: DispatchResult,
    cancelled: bool,
    exceeded: Option<SemanticBudgetExceeded>,
    work: SemanticWork,
) -> Result<DispatchResult, Box<SemanticOutcome<DispatchResult>>> {
    if cancelled {
        return Err(Box::new(SemanticOutcome::Cancelled {
            partial: Some(result),
            work,
        }));
    }
    if let Some(exceeded) = exceeded {
        return Err(Box::new(SemanticOutcome::ExceededBudget {
            partial: Some(result),
            exceeded,
            work,
        }));
    }
    Ok(result)
}

/// Attach the operational stop before bounding and provenance construction.
#[doc(hidden)]
pub fn retain_operational_dispatch_boundary(
    boundaries: &mut Vec<DispatchBoundary>,
    status: Option<DefinitionLookupStatus>,
    diagnostic_kinds: &[Box<str>],
    cause: crate::analyzer::read_ledger::DerivationExecutionCause,
) {
    if let Some(boundary) = boundaries.iter_mut().find(|boundary| {
        boundary.kind == DispatchBoundaryKind::Unresolved
            && matches!(boundary.completeness, EvidenceCompleteness::Partial(_))
    }) {
        boundary.partial_cause = Some(
            if boundary
                .partial_cause
                .is_some_and(DispatchBoundaryPartialCause::has_consulted_import_gap)
            {
                DispatchBoundaryPartialCause::ExecutionWithConsultedImportGap(cause)
            } else {
                DispatchBoundaryPartialCause::Execution(cause)
            },
        );
    } else {
        let mut boundary = unresolved_dispatch_boundary(
            status.unwrap_or(DefinitionLookupStatus::Incomplete),
            diagnostic_kinds,
        );
        boundary.partial_cause = Some(DispatchBoundaryPartialCause::Execution(cause));
        boundaries.push(boundary);
    }
}

/// Keep the final projected answer within the finite provenance arena. The
/// result-level `Truncated` coverage records any omitted arms, so no synthetic
/// uncharged boundary is needed merely to report the cap.
#[doc(hidden)]
pub fn bound_dispatch_projection(
    candidates: &mut Vec<DispatchCandidate>,
    boundaries: &mut Vec<DispatchBoundary>,
    limits: OracleLimits,
    call_dispatch_gap: Option<&SemanticGap>,
    procedure_call_gap: Option<&SemanticGap>,
) -> bool {
    let original_candidates = candidates.len();
    let original_boundaries = boundaries.len();
    // An operational stop must survive projection even when candidates fill
    // the provenance arena. Reserve its record and call-site evidence first.
    let operational = boundaries.iter().position(|boundary| {
        matches!(
            boundary.partial_cause,
            Some(
                DispatchBoundaryPartialCause::Execution(_)
                    | DispatchBoundaryPartialCause::ExecutionWithConsultedImportGap(_)
            )
        )
    });
    if let Some(index) = operational {
        boundaries.swap(0, index);
    }
    let reserved = usize::from(operational.is_some());
    let retained_candidates = candidates
        .len()
        .min(limits.dispatch_targets())
        .min(limits.provenance_records().saturating_sub(reserved))
        .min(limits.evidence_handles().saturating_sub(reserved));
    candidates.truncate(retained_candidates);

    let mut remaining_records = limits
        .provenance_records()
        .saturating_sub(retained_candidates);
    let mut remaining_evidence = limits
        .evidence_handles()
        .saturating_sub(retained_candidates);
    let mut retained_boundaries = 0;
    for boundary in boundaries.iter() {
        let evidence =
            dispatch_boundary_evidence_count(boundary, call_dispatch_gap, procedure_call_gap);
        if remaining_records == 0 || evidence > remaining_evidence {
            break;
        }
        remaining_records -= 1;
        remaining_evidence -= evidence;
        retained_boundaries += 1;
    }
    boundaries.truncate(retained_boundaries);

    candidates.len() != original_candidates || boundaries.len() != original_boundaries
}

pub(crate) fn dispatch_boundary_evidence_count(
    boundary: &DispatchBoundary,
    call_dispatch_gap: Option<&SemanticGap>,
    procedure_call_gap: Option<&SemanticGap>,
) -> usize {
    if matches!(
        boundary.partial_cause,
        Some(
            DispatchBoundaryPartialCause::Execution(_)
                | DispatchBoundaryPartialCause::ExecutionWithConsultedImportGap(_)
        )
    ) {
        return 1;
    }
    let expected_exceeded = match &boundary.kind {
        DispatchBoundaryKind::Unresolved | DispatchBoundaryKind::HierarchyUnenumerated => {
            Some(false)
        }
        DispatchBoundaryKind::Truncated => Some(true),
        DispatchBoundaryKind::External(_)
        | DispatchBoundaryKind::Unmaterialized(_)
        | DispatchBoundaryKind::Deferred { .. } => None,
    };
    let mut evidence = Vec::with_capacity(2);
    for gap in [call_dispatch_gap, procedure_call_gap]
        .into_iter()
        .flatten()
    {
        if expected_exceeded
            .is_some_and(|exceeded| (gap.kind == SemanticGapKind::ExceededBudget) == exceeded)
            && !evidence.contains(&gap.evidence)
        {
            evidence.push(gap.evidence);
        }
    }
    evidence.len().max(1)
}

#[doc(hidden)]
pub fn attach_dispatch_provenance(
    call: &CallSiteHandle,
    candidates: &mut [DispatchCandidate],
    boundaries: &mut [DispatchBoundary],
    call_dispatch_gap: Option<&SemanticGap>,
    procedure_call_gap: Option<&SemanticGap>,
    limits: OracleLimits,
) -> Result<(), SemanticProviderError> {
    let call_row = call
        .procedure()
        .semantics()
        .call_site(call.id())
        .ok_or_else(|| SemanticProviderError::internal("semantic call-site handle is stale"))?;
    let call_evidence = call
        .procedure()
        .evidence_handle(call_row.evidence)
        .ok_or_else(|| SemanticProviderError::internal("semantic call site has no evidence row"))?;
    let target_evidence = call
        .procedure()
        .evidence_handle(call_row.target_evidence)
        .ok_or_else(|| {
            SemanticProviderError::internal("semantic call site has no target evidence row")
        })?;
    let mut gap_evidence = Vec::new();
    for gap in [call_dispatch_gap, procedure_call_gap]
        .into_iter()
        .flatten()
    {
        let evidence = call
            .procedure()
            .evidence_handle(gap.evidence)
            .ok_or_else(|| {
                SemanticProviderError::internal("semantic dispatch gap has no evidence row")
            })?;
        if !gap_evidence
            .iter()
            .any(|(kind, retained): &(SemanticGapKind, EvidenceHandle)| {
                *kind == gap.kind && retained == &evidence
            })
        {
            gap_evidence.push((gap.kind, evidence));
        }
    }
    let mut records = Vec::with_capacity(candidates.len().saturating_add(boundaries.len()));
    records.extend(
        candidates
            .iter()
            .map(|candidate| {
                OracleRelationRecord::dispatch_candidate(
                    candidate.target().clone(),
                    [target_evidence.clone()],
                    limits,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                SemanticProviderError::internal(format!(
                    "could not create bounded dispatch provenance: {error}"
                ))
            })?,
    );
    records.extend(
        boundaries
            .iter()
            .map(|boundary| {
                let evidence = if matches!(
                    boundary.partial_cause,
                    Some(
                        DispatchBoundaryPartialCause::Execution(_)
                            | DispatchBoundaryPartialCause::ExecutionWithConsultedImportGap(_)
                    )
                ) {
                    vec![call_evidence.clone()]
                } else if boundary.target_locator().is_some()
                    || boundary.external_callee_identity().is_some()
                {
                    vec![target_evidence.clone()]
                } else {
                    let expected_gap_kind = match &boundary.kind {
                        DispatchBoundaryKind::Unresolved
                        | DispatchBoundaryKind::HierarchyUnenumerated => Some(false),
                        DispatchBoundaryKind::Truncated => Some(true),
                        DispatchBoundaryKind::External(None) => None,
                        DispatchBoundaryKind::External(Some(_))
                        | DispatchBoundaryKind::Unmaterialized(_)
                        | DispatchBoundaryKind::Deferred { .. } => {
                            unreachable!("named dispatch boundaries handled above")
                        }
                    };
                    let mut evidence = Vec::new();
                    for (_, retained) in gap_evidence.iter().filter(|(kind, _)| {
                        expected_gap_kind.is_some_and(|exceeded| {
                            (*kind == SemanticGapKind::ExceededBudget) == exceeded
                        })
                    }) {
                        if !evidence.contains(retained) {
                            evidence.push(retained.clone());
                        }
                    }
                    if evidence.is_empty() {
                        evidence.push(call_evidence.clone());
                    }
                    evidence
                };
                OracleRelationRecord::dispatch_boundary(boundary.kind.clone(), evidence, limits)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                SemanticProviderError::internal(format!(
                    "could not create bounded dispatch provenance: {error}"
                ))
            })?,
    );
    let arena =
        OracleRelationArena::new(OracleRelationOwner::Dispatch(call.clone()), records, limits)
            .map_err(|error| {
                SemanticProviderError::internal(format!(
                    "could not create bounded dispatch provenance: {error}"
                ))
            })?;
    for (index, candidate) in candidates.iter_mut().enumerate() {
        let id = u32::try_from(index)
            .map(OracleRelationId::new)
            .map_err(|_| {
                SemanticProviderError::internal(
                    "dispatch provenance exceeds dense relation ID space",
                )
            })?;
        let relation = arena
            .handle(id)
            .expect("dispatch candidate record was inserted into the relation arena");
        candidate.provenance = vec![relation].into_boxed_slice();
    }
    let offset = candidates.len();
    for (index, boundary) in boundaries.iter_mut().enumerate() {
        let id = u32::try_from(offset.saturating_add(index))
            .map(OracleRelationId::new)
            .map_err(|_| {
                SemanticProviderError::internal(
                    "dispatch provenance exceeds dense relation ID space",
                )
            })?;
        let relation = arena
            .handle(id)
            .expect("dispatch boundary record was inserted into the relation arena");
        boundary.provenance = vec![relation].into_boxed_slice();
    }
    Ok(())
}

/// Materialize the single target already proven by the reverse call relation.
/// The caller may use this only after matching that relation to exactly one
/// semantic call-site handle; the normal dispatch query is still required for
/// ambiguous or incomplete incoming edges.
pub(crate) fn candidate_for_proven_incoming_relation(
    call: &CallSiteHandle,
    target: &ProcedureHandle,
    limits: OracleLimits,
) -> Result<DispatchCandidate, SemanticProviderError> {
    let mut candidates = vec![
        DispatchCandidate::new(
            target.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
            std::iter::empty(),
            limits,
        )
        .map_err(|error| {
            SemanticProviderError::internal(format!(
                "proven incoming dispatch candidate is invalid: {error}"
            ))
        })?,
    ];
    attach_dispatch_provenance(call, &mut candidates, &mut [], None, None, limits)?;
    let result = DispatchResult::new(
        call,
        candidates,
        Vec::new(),
        CandidateCoverage::Exhaustive,
        limits,
    )
    .map_err(|error| {
        SemanticProviderError::internal(format!(
            "proven incoming dispatch result is invalid: {error}"
        ))
    })?;
    Ok(result
        .candidates()
        .first()
        .expect("one incoming dispatch candidate was constructed")
        .clone())
}

#[doc(hidden)]
pub struct CancelledLookupArtifacts<'a> {
    #[doc(hidden)]
    pub resolved_targets: &'a [CallDispatchTarget],
    #[doc(hidden)]
    pub low_level_boundaries: &'a [CallDispatchBoundaryKind],
    #[doc(hidden)]
    pub exact_external_call: Option<&'a ExactExternalCallProof>,
    #[doc(hidden)]
    pub call_dispatch_gap: Option<&'a SemanticGap>,
    #[doc(hidden)]
    pub procedure_call_gap: Option<&'a SemanticGap>,
    #[doc(hidden)]
    pub observed_work: SemanticWork,
}

#[doc(hidden)]
pub fn cancelled_lookup_outcome(
    workspace: &WorkspaceAnalyzer,
    call: &CallSiteHandle,
    limits: OracleLimits,
    artifacts: CancelledLookupArtifacts<'_>,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
    let CancelledLookupArtifacts {
        resolved_targets,
        low_level_boundaries,
        exact_external_call,
        call_dispatch_gap,
        procedure_call_gap,
        observed_work,
    } = artifacts;
    if observed_work == SemanticWork::default()
        && resolved_targets.is_empty()
        && low_level_boundaries.is_empty()
    {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        });
    }

    let cancelled_language = call.procedure().artifact().key().language();
    let cancelled_semantic_call = call.procedure().semantics().call_site(call.id());
    let mut boundaries = low_level_boundaries
        .iter()
        .map(|boundary| {
            low_level_boundary(
                boundary,
                cancelled_language,
                cancelled_semantic_call,
                exact_external_call,
                &[],
            )
        })
        .collect::<Vec<_>>();
    let resolved_target_groups =
        dispatch_target_groups(workspace.analyzer(), resolved_targets.to_vec());
    let resolved_target_limit = limits
        .dispatch_targets()
        .min(limits.provenance_records())
        .min(limits.evidence_handles());
    let resolved_targets_truncated = resolved_target_groups.len() > resolved_target_limit;
    boundaries.extend(
        resolved_target_groups
            .iter()
            .take(resolved_target_limit)
            .map(|target| cancelled_target_boundary(workspace.analyzer(), target))
            .collect::<Result<Vec<_>, _>>()?,
    );
    boundaries.sort_by(compare_dispatch_boundaries);
    boundaries.dedup();
    let mut candidates = Vec::new();
    let truncated = bound_dispatch_projection(
        &mut candidates,
        &mut boundaries,
        limits,
        call_dispatch_gap,
        procedure_call_gap,
    );
    attach_dispatch_provenance(
        call,
        &mut candidates,
        &mut boundaries,
        call_dispatch_gap,
        procedure_call_gap,
        limits,
    )?;
    let retained_truncation = resolved_targets_truncated
        || truncated
        || boundaries
            .iter()
            .any(|boundary| boundary.kind == DispatchBoundaryKind::Truncated);
    let result = DispatchResult::new(
        call,
        candidates,
        boundaries,
        // Cancellation alone leaves coverage open. An independent finite cap
        // still records known omission as truncated while the outer outcome
        // preserves the operation-level cancellation state.
        if retained_truncation {
            CandidateCoverage::Truncated
        } else {
            CandidateCoverage::Open
        },
        limits,
    )
    .map_err(|error| {
        SemanticProviderError::internal(format!(
            "cancelled dispatch produced invalid relation provenance: {error}"
        ))
    })?;
    let retained_work = dispatch_result_work(&result);
    let total_work = observed_work.conservative_add(retained_work);
    let mut staged_budget = request.budget.clone();
    staged_budget.charge_work(observed_work);
    if staged_budget.admit(retained_work).is_err() {
        request.budget.retain_performed_work(&staged_budget);
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: total_work,
        });
    }
    *request.budget = staged_budget;
    Ok(SemanticOutcome::Cancelled {
        partial: Some(result),
        work: total_work,
    })
}

pub(crate) fn cancelled_target_boundary(
    analyzer: &dyn IAnalyzer,
    target: &DispatchTargetGroup,
) -> Result<DispatchBoundary, SemanticProviderError> {
    unmaterialized_target_boundary(analyzer, target, CANCELLED_TARGET_REASON)
}

pub(crate) fn unmaterialized_target_boundary(
    analyzer: &dyn IAnalyzer,
    target: &DispatchTargetGroup,
    reason: &'static str,
) -> Result<DispatchBoundary, SemanticProviderError> {
    Ok(DispatchBoundary {
        executed_external_target: None,
        from_import_boundary: false,
        kind: DispatchBoundaryKind::Unmaterialized(locator_for_definition(
            analyzer,
            &target.representative,
        )?),
        external_callee_identity: None,
        exact_external_target: None,
        unmaterialized_external_target: None,
        proof: target.proof.clone(),
        completeness: EvidenceCompleteness::Partial(reason.into()),
        partial_cause: None,
        provenance: Box::new([]),
    })
}

#[doc(hidden)]
pub fn append_cancelled_target_boundaries(
    analyzer: &dyn IAnalyzer,
    candidates: &[DispatchCandidate],
    boundaries: &mut Vec<DispatchBoundary>,
    groups: impl IntoIterator<Item = DispatchTargetGroup>,
    limits: OracleLimits,
    call_dispatch_gap: Option<&SemanticGap>,
    procedure_call_gap: Option<&SemanticGap>,
) -> Result<bool, SemanticProviderError> {
    append_unmaterialized_target_boundaries(
        analyzer,
        candidates,
        boundaries,
        groups,
        limits,
        call_dispatch_gap,
        procedure_call_gap,
        CANCELLED_TARGET_REASON,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_execution_budget_target_boundaries(
    analyzer: &dyn IAnalyzer,
    candidates: &[DispatchCandidate],
    boundaries: &mut Vec<DispatchBoundary>,
    groups: impl IntoIterator<Item = DispatchTargetGroup>,
    limits: OracleLimits,
    call_dispatch_gap: Option<&SemanticGap>,
    procedure_call_gap: Option<&SemanticGap>,
) -> Result<bool, SemanticProviderError> {
    append_unmaterialized_target_boundaries(
        analyzer,
        candidates,
        boundaries,
        groups,
        limits,
        call_dispatch_gap,
        procedure_call_gap,
        "resolved target was not materialized because the request execution budget was exhausted",
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_unmaterialized_target_boundaries(
    analyzer: &dyn IAnalyzer,
    candidates: &[DispatchCandidate],
    boundaries: &mut Vec<DispatchBoundary>,
    groups: impl IntoIterator<Item = DispatchTargetGroup>,
    limits: OracleLimits,
    call_dispatch_gap: Option<&SemanticGap>,
    procedure_call_gap: Option<&SemanticGap>,
    reason: &'static str,
) -> Result<bool, SemanticProviderError> {
    let retained_target_arms = candidates.len().saturating_add(
        boundaries
            .iter()
            .filter(|boundary| boundary.target_locator().is_some())
            .count(),
    );
    let retained_records = candidates.len().saturating_add(boundaries.len());
    let retained_evidence = candidates.len().saturating_add(
        boundaries
            .iter()
            .map(|boundary| {
                dispatch_boundary_evidence_count(boundary, call_dispatch_gap, procedure_call_gap)
            })
            .fold(0usize, usize::saturating_add),
    );
    let mut remaining_targets = limits
        .dispatch_targets()
        .saturating_sub(retained_target_arms);
    let mut remaining_records = limits.provenance_records().saturating_sub(retained_records);
    let mut remaining_evidence = limits.evidence_handles().saturating_sub(retained_evidence);
    let mut groups = groups.into_iter();

    loop {
        if remaining_targets == 0 || remaining_records == 0 || remaining_evidence == 0 {
            // Consume at most one omitted group to distinguish an exactly-full
            // projection from a truncated one without allocating the tail.
            return Ok(groups.next().is_some());
        }
        let Some(group) = groups.next() else {
            return Ok(false);
        };
        let boundary = unmaterialized_target_boundary(analyzer, &group, reason)?;
        let evidence =
            dispatch_boundary_evidence_count(&boundary, call_dispatch_gap, procedure_call_gap);
        if evidence > remaining_evidence {
            return Ok(true);
        }
        boundaries.push(boundary);
        remaining_targets -= 1;
        remaining_records -= 1;
        remaining_evidence -= evidence;
    }
}

#[doc(hidden)]
pub fn dispatch_result_work(result: &DispatchResult) -> SemanticWork {
    dispatch_projection_work(result).conservative_add(SemanticWork {
        owned_text_bytes: result.family().map_or(
            0,
            crate::analyzer::semantic::DispatchFamilyEvidence::retained_bytes,
        ),
        ..SemanticWork::default()
    })
}

fn dispatch_projection_work(result: &DispatchResult) -> SemanticWork {
    let relation_subject_work = result
        .candidates()
        .iter()
        .flat_map(|candidate| candidate.provenance.iter())
        .chain(
            result
                .boundaries()
                .iter()
                .flat_map(|boundary| boundary.provenance.iter()),
        )
        .filter_map(|relation| match relation.record().subject() {
            Some(OracleRelationSubject::DispatchBoundary(kind)) => {
                Some(dispatch_boundary_kind_locator_work(kind))
            }
            Some(OracleRelationSubject::DispatchCandidate(_))
            | Some(OracleRelationSubject::MemoryOperation(_))
            | None => None,
        })
        .fold(SemanticWork::default(), SemanticWork::conservative_add);
    let owned_text_bytes = result
        .candidates()
        .iter()
        .map(|candidate| {
            candidate
                .proof
                .retained_heap_bytes()
                .saturating_add(completeness_reason_bytes(&candidate.completeness))
        })
        .chain(result.boundaries().iter().map(|boundary| {
            boundary
                .proof
                .retained_heap_bytes()
                .saturating_add(completeness_reason_bytes(&boundary.completeness))
                .saturating_add(dispatch_boundary_locator_work(boundary).owned_text_bytes)
        }))
        .fold(0usize, usize::saturating_add)
        .saturating_add(relation_subject_work.owned_text_bytes)
        .saturating_add(
            result
                .external_receiver_passing_record()
                .map_or(0, |record| {
                    brokk_bifrost_core::allocation_size::allocation_size(record.pack_digest.len())
                        .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                            record.record_id.len(),
                        ))
                }),
        );
    let provenance_entries = result
        .candidates()
        .iter()
        .flat_map(|candidate| candidate.provenance.iter())
        .chain(
            result
                .boundaries()
                .iter()
                .flat_map(|boundary| boundary.provenance.iter()),
        )
        .map(|relation| {
            // One payload handle, one arena record, and the record's retained
            // evidence-handle array are all distinct nested entries.
            2usize.saturating_add(relation.record().evidence().len())
        })
        .fold(0usize, usize::saturating_add);
    SemanticWork {
        nested_entries: result
            .candidates()
            .len()
            .saturating_add(result.boundaries().len())
            .saturating_add(
                result
                    .boundaries()
                    .iter()
                    .map(dispatch_boundary_locator_work)
                    .map(|work| work.nested_entries)
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(provenance_entries)
            .saturating_add(relation_subject_work.nested_entries),
        owned_text_bytes,
        ..SemanticWork::default()
    }
}

pub(crate) fn dispatch_boundary_locator_work(boundary: &DispatchBoundary) -> SemanticWork {
    let mut work = dispatch_boundary_kind_locator_work(&boundary.kind);
    let adjustments = boundary
        .exact_external_target()
        .map(|target| target.receiver_adjustments())
        .or_else(|| {
            boundary
                .unmaterialized_external_target()
                .map(|target| target.receiver_adjustments.as_ref())
        })
        .unwrap_or(&[]);
    work.nested_entries = work.nested_entries.saturating_add(adjustments.len());
    work.owned_text_bytes = work.owned_text_bytes.saturating_add(
        adjustments
            .iter()
            .map(|step| step.retained_heap_bytes())
            .sum::<usize>(),
    );
    if let Some(target) = boundary.exact_external_target() {
        let procedure = semantic_locator_work(target.procedure());
        let formal = target.formal_contract();
        let formal_text_bytes =
            formal
                .parameters()
                .iter()
                .fold(formal.label().len(), |bytes, parameter| {
                    bytes
                        .saturating_add(parameter.label().len())
                        .saturating_add(parameter.declared_type().map_or(0, str::len))
                });
        work.nested_entries = work
            .nested_entries
            .saturating_add(1)
            .saturating_add(procedure.nested_entries)
            .saturating_add(formal.parameters().len());
        work.owned_text_bytes = work
            .owned_text_bytes
            .saturating_add(target.symbol().len())
            .saturating_add(target.artifact().path().as_str().len())
            .saturating_add(target.artifact().adapter().name().len())
            .saturating_add(procedure.owned_text_bytes)
            .saturating_add(formal_text_bytes);
    } else if let Some(target) = boundary.unmaterialized_external_target() {
        let locator = semantic_locator_work(target.locator());
        work.nested_entries = work
            .nested_entries
            .saturating_add(1)
            .saturating_add(locator.nested_entries);
        work.owned_text_bytes = work
            .owned_text_bytes
            .saturating_add(locator.owned_text_bytes)
            .saturating_add(target.owner_fqn().len())
            .saturating_add(target.member().len());
    }
    if let Some(identity) = boundary.external_callee_identity() {
        work.nested_entries = work.nested_entries.saturating_add(1);
        work.owned_text_bytes = work
            .owned_text_bytes
            .saturating_add(identity.owner_fqn().len())
            .saturating_add(identity.member().len());
    }
    work
}

pub fn exact_source_for_procedure(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    max_source_bytes: usize,
) -> Result<
    crate::analyzer::semantic::SemanticArtifactSourceOutcome<(ProjectFile, Arc<str>)>,
    SemanticProviderError,
> {
    use crate::analyzer::semantic::SemanticArtifactSourceOutcome;
    if let Some(source) = procedure.artifact().query_source() {
        let root = workspace.analyzer().project().root();
        if procedure.artifact().key().mount() != WorkspaceMountId::from_root(root) {
            return Err(SemanticProviderError::invalid_identity(
                "call-site artifact belongs to a different workspace mount",
            ));
        }
        let file = ProjectFile::new(
            root.to_path_buf(),
            procedure.artifact().key().path().as_path(),
        );
        return Ok(if source.len() <= max_source_bytes {
            SemanticArtifactSourceOutcome::Held((file, source.clone()))
        } else {
            SemanticArtifactSourceOutcome::Refused(SemanticBudgetExceeded::new(
                SemanticBudgetDimension::SourceBytes,
                max_source_bytes,
                source.len(),
            ))
        });
    }
    exact_source_for_artifact(workspace, procedure.artifact().key(), max_source_bytes)
}

fn exact_source_for_artifact(
    workspace: &WorkspaceAnalyzer,
    key: &crate::analyzer::semantic::SemanticArtifactKey,
    max_source_bytes: usize,
) -> Result<
    crate::analyzer::semantic::SemanticArtifactSourceOutcome<(ProjectFile, Arc<str>)>,
    SemanticProviderError,
> {
    let project = workspace.analyzer().project();
    let root = project.root();
    if key.mount() != WorkspaceMountId::from_root(root) {
        return Err(SemanticProviderError::invalid_identity(
            "call-site artifact belongs to a different workspace mount",
        ));
    }
    let file = ProjectFile::new(root.to_path_buf(), key.path().as_path());
    if workspace
        .program_semantics_provider_for_file(&file)
        .is_none()
    {
        return Err(SemanticProviderError::invalid_identity(
            "call-site artifact has no semantic provider in the current analyzer generation",
        ));
    }
    use crate::analyzer::semantic::SemanticArtifactSourceOutcome;
    let snapshot =
        match workspace.current_program_semantics_artifact_source(&file, max_source_bytes)? {
            SemanticArtifactSourceOutcome::Held(snapshot) => snapshot,
            SemanticArtifactSourceOutcome::Refused(exceeded) => {
                return Ok(SemanticArtifactSourceOutcome::Refused(exceeded));
            }
            SemanticArtifactSourceOutcome::Unavailable => {
                return Ok(SemanticArtifactSourceOutcome::Unavailable);
            }
        };
    if snapshot.key() != key {
        return Err(SemanticProviderError::invalid_identity(
            "call-site artifact no longer matches the current semantic analyzer generation",
        ));
    }
    let (_, source) = snapshot.into_parts();
    Ok(SemanticArtifactSourceOutcome::Held((file, source)))
}

impl crate::analyzer::semantic::MemoDependencyReacquirer for WorkspaceSemanticOracle<'_> {
    fn resident_payload_projection(
        &self,
        procedure: &crate::analyzer::semantic::DurableProcedureKey,
        artifact: &std::sync::Weak<crate::analyzer::semantic::SemanticArtifact>,
    ) -> Result<
        crate::analyzer::semantic::MemoDependencyGuard,
        crate::analyzer::semantic::MemoDependencyRefusal,
    > {
        use crate::analyzer::semantic::{MemoDependencyGuard, MemoDependencyRefusal};
        let projection = crate::analyzer::usages::common::peek_resident_payload_projection(
            &self.payload_projections,
            procedure,
            artifact,
        )
        .and_then(|owner| owner.upgrade())
        .ok_or(MemoDependencyRefusal::MissingDependency)?;
        let census = projection.retained_census();
        Ok(MemoDependencyGuard::new(projection, census, None))
    }

    fn hold_source(
        &self,
        key: &crate::analyzer::semantic::MemoSourceDependency,
        max_bytes: usize,
    ) -> Result<
        crate::analyzer::semantic::MemoDependencyGuard,
        crate::analyzer::semantic::MemoDependencyRefusal,
    > {
        use crate::analyzer::semantic::{MemoDependencyGuard, MemoDependencyRefusal};
        self.workspace
            .analyzer()
            .record_read(crate::analyzer::ReadKey::semantic_artifact(
                &key.procedure.0,
            ));
        let (file, source) =
            match exact_source_for_artifact(self.workspace, &key.procedure.0, max_bytes)
                .map_err(MemoDependencyRefusal::Provider)?
            {
                crate::analyzer::semantic::SemanticArtifactSourceOutcome::Held(source) => source,
                crate::analyzer::semantic::SemanticArtifactSourceOutcome::Refused(exceeded) => {
                    return Err(MemoDependencyRefusal::SourceAdmission(exceeded));
                }
                crate::analyzer::semantic::SemanticArtifactSourceOutcome::Unavailable => {
                    return Err(MemoDependencyRefusal::MissingDependency);
                }
            };
        let bytes = source.len();
        let session = CallRelationService::dispatch_session_for_one_call(file, source);
        Ok(MemoDependencyGuard::new(
            Arc::new(std::sync::Mutex::new(session)),
            SemanticWork {
                source_bytes: bytes,
                ..SemanticWork::default()
            },
            Some(Arc::downgrade(&self.source_region)),
        ))
    }
}

/// Whether a `FieldMemory` gap is discharged because the field it occurs on
/// is provably a `static final` field on an *external* type (#2538).
///
/// A `static final` field on an external type is, by Java Language
/// Specification semantics, either a compile-time constant (a primitive or
/// `String` field initialized with a constant expression) or an immutable
/// reference (any other type); either way, reading it carries no
/// attacker-influenced value flow. Java's own field-identity resolution
/// (`memory_member_locator`,
/// `crates/bifrost-analysis/src/analyzer/java/semantic/values.rs`) has no
/// path at all for a type-qualified static access -- it only resolves
/// `instance.field` through a local variable of a same-file-declared type --
/// so lowering mints an ordinary, unresolved `FieldMemory` gap for every
/// `Type.FIELD`-shaped read, external or not, and lowering itself has no
/// access to the external declaration surface to tell the two apart: Java
/// CFG lowering is a per-file, syntax-only pass with no analyzer or
/// dependency access (see the #2538 ExecPlan's Decision Log for why the
/// proof is not attempted there instead).
///
/// This predicate runs at query time, where full analyzer access exists, and
/// mirrors exactly how [`exact_source_for_procedure`] and
/// `CallRelationService::dispatch_at_bounded` already resolve an unmaterialized
/// external *call* target above: recover the field access's own literal
/// written spelling from the gap's own recorded source span (fetch the
/// procedure's exact source text via [`exact_source_for_procedure`], slice it
/// at the span), and resolve that spelling through the language's
/// `LanguageSupport::external_compile_time_constant_member` capability (Java
/// answers via the same resolver `#1900` built for "go to definition" and
/// diagnostics, unmodified; every other language currently answers `false`).
///
/// Fails closed in every case the proof is unavailable: a non-`FieldMemory`
/// gap, a gap not on a `MemoryLocation`, a non-`Field` memory location, a
/// language whose support offers no external-constant proof, a dialect
/// projection, a source fetch that comes up empty or over budget, a
/// spelling the resolver cannot place on any external declaration, or a
/// resolved member that is not proven both `is_static()` and
/// `is_compile_time_constant()`. None of those return an error; they return
/// `Undischarged`, leaving the gap exactly as open as it was, because a missing
/// proof for one gap must never abort the rest of the sweep it is composed
/// into.
/// Language-owned exact field-read proofs also participate in this predicate.
pub(crate) fn external_constant_field_read_discharges_gap(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    if language_support_for_hook(
        procedure.artifact().key().language().language(),
        "external_field_read_discharges_gap",
    )
    .is_some_and(|support| support.external_field_read_discharges_gap(workspace, procedure, gap))
    {
        return Ok(GapDischargeVerdict::Discharged);
    }
    if gap.capability != SemanticCapability::FieldMemory {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    let SemanticGapSubject::MemoryLocation(location_id) = gap.subject else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let LanguageDialect::Standard(language) = procedure.artifact().key().language() else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let Some(support) =
        language_support_for_hook(language, "external_compile_time_constant_member")
    else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let Some(location) = procedure.semantics().memory_location(location_id) else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    if !matches!(location.kind, MemoryLocationKind::Field { .. }) {
        return Ok(GapDischargeVerdict::Undischarged);
    }

    let max_source_bytes = request.budget.limits().source_bytes;
    let (file, exact_source) =
        match exact_source_for_procedure(workspace, procedure, max_source_bytes)?
            .on_budget(request.budget)?
        {
            Ok(source) => source,
            Err(exceeded) => {
                // Source admission refused this proof under the request limit.
                // Keep the gap open and preserve that execution dependency.
                return Ok(GapDischargeVerdict::RefusedByRequestBudget(exceeded));
            }
        };
    let Some(mapping) = procedure.semantics().source_mapping(gap.source) else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let span = mapping.locator.anchor().span();
    let (start, end) = (span.start_byte() as usize, span.end_byte() as usize);
    if start > end || end > exact_source.len() {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    let Some(spelling) = exact_source.get(start..end) else {
        return Ok(GapDischargeVerdict::Undischarged);
    };

    Ok(support
        .external_compile_time_constant_member(workspace.analyzer(), &file, spelling)
        .into())
}

/// Whether `gap` is a field- or index-memory identity gap that the workspace
/// resolver retires (#9402).
///
/// The language's support answers for the whole procedure at once, because
/// the proof compares every member occurrence in it; `proven` memoizes that
/// answer across the gaps one sweep visits. An unavailable source leaves the
/// gap standing.
pub(crate) fn resolved_member_identity_discharges_gap(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    proven: &mut Option<Vec<crate::analyzer::semantic::SemanticGapId>>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    if !matches!(
        gap.capability,
        SemanticCapability::FieldMemory | SemanticCapability::IndexMemory
    ) || !matches!(gap.subject, SemanticGapSubject::MemoryLocation(_))
    {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    if let Some(proven) = proven {
        return Ok(proven.contains(&gap.id).into());
    }
    let LanguageDialect::Standard(language) = procedure.artifact().key().language() else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let Some(support) = language_support_for_hook(language, "resolved_member_identity_gaps") else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let max_source_bytes = request.budget.limits().source_bytes;
    let (file, exact_source) =
        match exact_source_for_procedure(workspace, procedure, max_source_bytes)?
            .on_budget(request.budget)?
        {
            Ok(source) => source,
            Err(exceeded) => {
                return Ok(GapDischargeVerdict::RefusedByRequestBudget(exceeded));
            }
        };
    let answer = support.resolved_member_identity_gaps(workspace, procedure, &file, &exact_source);
    let discharged = answer.contains(&gap.id);
    *proven = Some(answer);
    Ok(discharged.into())
}

/// Whether `gap` is an allocation's resource-lifetime gap that the workspace
/// resolver retires (#11428): an `Unknown` `ResourceManagement` point gap
/// with no declared discharge, at a call whose one result an object
/// allocation produces.
///
/// The shape is stated in IR terms, so a lifetime gap a lowering publishes at
/// a scope exit, an `unset`, or a macro or `try` boundary never reaches a
/// language's proof. The language's support answers for the whole procedure
/// at once and reads whatever source its proof needs itself; `proven`
/// memoizes the answer across the gaps of one procedure visit.
/// Whether `gap` is an allocation's resource-lifetime gap that the workspace
/// resolver retires (#11428): an `Unknown` `ResourceManagement` point gap
/// with no declared discharge, at a call whose one result an object
/// allocation produces.
///
/// The shape is stated in IR terms, so a lifetime gap a lowering publishes at
/// a scope exit, an `unset`, or a macro or `try` boundary never reaches a
/// language's proof. The language's support answers for the whole procedure
/// at once and reads whatever source its proof needs itself; `proven`
/// memoizes the answer across the gaps of one procedure visit. A proof the
/// request stops (a budget refusal or a cancellation) leaves a partial
/// answer: the gap stays open, the stop is reported as
/// `RefusedByRequestLimit`, and the memoized partial answer still fails
/// closed for every gap the proof never finished.
pub(crate) fn resolved_allocation_lifetime_discharges_gap(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    proven: &mut Option<Vec<crate::analyzer::semantic::SemanticGapId>>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    if gap.capability != SemanticCapability::ResourceManagement
        || !matches!(gap.subject, SemanticGapSubject::Point)
        || gap.kind != SemanticGapKind::Unknown
        || gap.discharge != crate::analyzer::semantic::SemanticGapDischarge::None
        || !allocating_call_at(procedure, gap.point)
    {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    if let Some(proven) = proven {
        return Ok(proven.contains(&gap.id).into());
    }
    let LanguageDialect::Standard(language) = procedure.artifact().key().language() else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let Some(support) = language_support_for_hook(language, "resolved_allocation_lifetime_gaps")
    else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let (answer, refusal) = request.judged_with_refusal(|request| {
        support.resolved_allocation_lifetime_gaps(workspace, procedure, request)
    });
    let answer = answer.value;
    if let Some(refusal) = refusal {
        return Ok(GapDischargeVerdict::RefusedByRequestBudget(
            refusal.exceeded,
        ));
    }
    let discharged = answer.contains(&gap.id);
    *proven = Some(answer);
    if request.stop_observed() {
        return Ok(GapDischargeVerdict::RefusedByRequestLimit);
    }
    Ok(discharged.into())
}

/// Whether a call at `point` produces its one result by allocating an object.
fn allocating_call_at(
    procedure: &ProcedureHandle,
    point: crate::analyzer::semantic::ProgramPointId,
) -> bool {
    let semantics = procedure.semantics();
    semantics.call_sites().iter().any(|call| {
        call.point == point
            && call.result.is_some_and(|result| {
                semantics.allocations().iter().any(|allocation| {
                    allocation.result == result && allocation.kind == AllocationKind::Object
                })
            })
    })
}

/// Cleanup gaps are obligations even when lowering represents their unwind branch.
pub fn cleanup_drop_obligations_discharged(
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
) -> Result<bool, SemanticProviderError> {
    cleanup_drop_obligations_discharged_with_macro_proofs(procedure, workspace, request, None)
}

pub(crate) fn cleanup_drop_obligations_discharged_with_macro_proofs(
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    mut macro_proofs: Option<crate::analyzer::usages::call_conversion::NativeMacroProofSession<'_>>,
) -> Result<bool, SemanticProviderError> {
    if procedure.semantics().gaps().iter().any(|gap| {
        gap.is_implicit_drop_omission()
            && matches!(
                gap.control_flow_discharge(),
                crate::analyzer::semantic::SemanticGapDischarge::ImplicitDropExecution
                    | crate::analyzer::semantic::SemanticGapDischarge::ExitOnlyProcedureCompletion
            )
    }) {
        return Ok(false);
    }
    let mut memo = None;
    for gap in procedure.semantics().gaps() {
        if !matches!(gap.control_flow_discharge(),
            crate::analyzer::semantic::SemanticGapDischarge::InertDropGlue
            | crate::analyzer::semantic::SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops)
        {
            continue;
        }
        for logical in procedure.semantics().logical_gaps_of(gap) {
            let verdict = if logical.member.is_some() {
                cleanup_member_discharges_gap_with_macro_proofs(
                    logical.key(),
                    procedure,
                    workspace,
                    request,
                    macro_proofs.as_mut().map(|proof| proof.reborrow()),
                )?
            } else {
                inert_drop_glue_discharges_gap_with_macro_proofs(
                    gap,
                    procedure,
                    workspace,
                    request,
                    &mut memo,
                    macro_proofs.as_mut().map(|proof| proof.reborrow()),
                )?
            };
            if verdict != GapDischargeVerdict::Discharged {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

pub(crate) fn inert_drop_gap_value_range(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
) -> Option<std::ops::Range<usize>> {
    let SemanticGapSubject::Value(value) = gap.subject else {
        return None;
    };
    inert_drop_owner_range(value, procedure)
}

fn inert_drop_owner_range(
    value: crate::analyzer::semantic::ValueId,
    procedure: &ProcedureHandle,
) -> Option<std::ops::Range<usize>> {
    let semantics = procedure.semantics();
    let mapping = semantics.source_mapping(semantics.value(value)?.source)?;
    if mapping.kind != crate::analyzer::semantic::SourceMappingKind::Exact {
        return None;
    }
    let span = mapping.locator.anchor().span();
    Some(span.start_byte() as usize..span.end_byte() as usize)
}

/// The single per-owner proof seam for cleanup consumers.
pub fn cleanup_member_discharges_gap(
    key: crate::analyzer::semantic::GapKey,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    cleanup_member_discharges_gap_with_macro_proofs(key, procedure, workspace, request, None)
}

pub(crate) fn cleanup_member_discharges_gap_with_macro_proofs(
    key: crate::analyzer::semantic::GapKey,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    macro_proofs: Option<crate::analyzer::usages::call_conversion::NativeMacroProofSession<'_>>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    let Some(logical) = procedure.semantics().logical_gap(key) else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let Some(member) = logical.member else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    // The early stop belongs to this proof attempt too, before source or
    // inventory acquisition installs its narrower attribution scope.
    let _proof = crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_proof_completion(
        workspace.analyzer(),
    );
    if request.stop_observed() {
        return Ok(cleanup_member_proof_stop(
            request,
            GapDischargeVerdict::RefusedByRequestLimit,
        ));
    }
    let Some(range) = inert_drop_owner_range(member.owner, procedure) else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let verdict = inert_drop_glue_proof(
        logical.base,
        Some(range),
        InertDropRole::Value,
        procedure,
        workspace,
        request,
        &mut None,
        macro_proofs,
    )?;
    if let GapDischargeVerdict::RefusedByRequestBudget(_) = verdict {
        return Ok(cleanup_member_proof_stop(request, verdict));
    }
    if request.stop_observed() || verdict == GapDischargeVerdict::RefusedByRequestLimit {
        return Ok(cleanup_member_proof_stop(
            request,
            GapDischargeVerdict::RefusedByRequestLimit,
        ));
    }
    Ok(verdict)
}

fn cleanup_member_proof_stop(
    request: &SemanticRequest<'_>,
    verdict: GapDischargeVerdict,
) -> GapDischargeVerdict {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    gap_sweep::poison();
    let cause = if request.cancellation.is_cancelled() {
        DerivationExecutionCause::Cancelled
    } else {
        DerivationExecutionCause::Budget
    };
    crate::analyzer::i_analyzer::record_proof_incomplete_on_current_contexts(
        crate::analyzer::QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CleanupMemberStopped, cause),
            scope: crate::analyzer::QueryReadIncomplete::GLOBAL_STOP,
        },
    );
    verdict
}

// The weak allocation keeps instance addresses from being recycled while the
// request owns an entry. Durable artifact keys alone can name partial instances.
// The fence pins everything else a stopped proof's reasons were derived from;
// the reasons are request-stable only under a key that embeds it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InertDropQueryKey {
    allocation: usize,
    procedure: crate::analyzer::semantic::ProcedureId,
    range: Option<std::ops::Range<usize>>,
    role: InertDropRole,
    macro_proofs: bool,
    fence: crate::analyzer::request_stability::RequestFence,
}

impl InertDropQueryKey {
    fn capture(
        workspace: &WorkspaceAnalyzer,
        procedure: &ProcedureHandle,
        range: &Option<std::ops::Range<usize>>,
        role: InertDropRole,
        macro_proofs: bool,
    ) -> Option<Self> {
        Some(Self {
            allocation: Arc::as_ptr(procedure.artifact()) as usize,
            procedure: procedure.id(),
            range: range.clone(),
            role,
            macro_proofs,
            fence: crate::analyzer::request_stability::RequestFence::capture(workspace)?,
        })
    }
}

impl RetainedBytes for InertDropQueryKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.fence.retained_heap_bytes()
    }
}

pub(super) mod gap_sweep;
pub(crate) use gap_sweep::GapSweep;

type InertDropQueryEntries =
    brokk_bifrost_core::retention_budget::BudgetRegion<InertDropQueryKey, InertDropQueryProof>;

type InertDropQueryRegion = (
    brokk_bifrost_core::retention_budget::RetentionBudget,
    u64,
    InertDropQueryEntries,
    gap_sweep::GapSweepEntries,
);

struct RequestInertDropQueryMemo {
    /// One request-private budget region per analyzer and retention owner; `None` once
    /// the request has closed so no entry can land after close.
    regions: std::sync::Mutex<Option<Vec<InertDropQueryRegion>>>,
    // Profiling metadata; no answer depends on it.
    profiling_nonce: std::sync::atomic::AtomicU64,
}

impl Default for RequestInertDropQueryMemo {
    fn default() -> Self {
        Self {
            regions: std::sync::Mutex::new(Some(Vec::new())),
            profiling_nonce: std::sync::atomic::AtomicU64::default(),
        }
    }
}

impl brokk_bifrost_core::analyzer::outer_request::RequestResource for RequestInertDropQueryMemo {
    fn close(&self) {
        self.invalidate();
    }
}

impl Drop for RequestInertDropQueryMemo {
    fn drop(&mut self) {
        self.invalidate();
    }
}

static NEXT_INERT_DROP_PROFILE_MEMO: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

impl RequestInertDropQueryMemo {
    fn current_for(analyzer: &dyn IAnalyzer) -> Option<(Arc<Self>, InertDropQueryEntries)> {
        use crate::analyzer::i_analyzer::{
            current_outer_request, current_request_cache_domain, in_quiet_read_verification,
        };
        use brokk_bifrost_core::analyzer::outer_request::RequestEntryKey;

        if current_request_cache_domain().is_some() || in_quiet_read_verification() {
            return None;
        }
        let request = current_outer_request()?;
        if !analyzer
            .read_ledger_contexts()
            .iter()
            .any(|context| context.same_outer_request(&request))
        {
            return None;
        }
        let memo = request
            .resource::<Self, std::convert::Infallible>(RequestEntryKey::InertDropQueryMemo, || {
                Ok(Arc::default())
            })
            .ok()?;
        let registry = analyzer.owned_lookup_memo()?;
        let budget = registry.owner();
        let analyzer_id = analyzer.request_memo_owner_id();
        if analyzer_id == 0 {
            return None;
        }
        let region = {
            let mut regions = memo
                .regions
                .lock()
                .expect("request inert Drop memo poisoned");
            let regions = regions.as_mut()?;
            if let Some((_, _, region, _)) = regions
                .iter()
                .find(|(owner, id, _, _)| owner.ptr_eq(budget) && *id == analyzer_id)
            {
                region.clone()
            } else {
                let region = budget.region("request-inert-drop-query", None);
                regions.push((
                    budget.clone(),
                    analyzer_id,
                    region.clone(),
                    budget.region("request-inert-drop-sweep", None),
                ));
                region
            }
        };
        Some((memo, region))
    }

    fn invalidate(&self) {
        let closed = self
            .regions
            .lock()
            .expect("request inert Drop memo poisoned")
            .take();
        for (_, _, region, sweep) in closed.into_iter().flatten() {
            region.invalidate_all();
            sweep.invalidate_all();
        }
    }

    fn insert(
        &self,
        region: &InertDropQueryEntries,
        key: InertDropQueryKey,
        proof: InertDropQueryProof,
    ) {
        let regions = self
            .regions
            .lock()
            .expect("request inert Drop memo poisoned");
        if regions.is_some() {
            region.insert(key, proof);
        }
    }

    /// Addresses can be reused after a request ends. This counter is profiling
    /// metadata; no answer depends on it.
    fn profiling_nonce(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        if !crate::profiling::enabled() {
            return 0;
        }
        let current = self.profiling_nonce.load(Relaxed);
        if current != 0 {
            return current;
        }
        let next = NEXT_INERT_DROP_PROFILE_MEMO.fetch_add(1, Relaxed);
        match self
            .profiling_nonce
            .compare_exchange(0, next, Relaxed, Relaxed)
        {
            Ok(_) => next,
            Err(existing) => existing,
        }
    }
}

enum InertDropQueryReads {
    Content(crate::analyzer::usages::common::QueryMemoReads),
    // Request-local proofs carry their typed completion and refusal channels.
    RequestLocal(Box<crate::analyzer::i_analyzer::QueryReadReceipt>),
}

struct InertDropQueryProof {
    artifact: std::sync::Weak<crate::analyzer::semantic::SemanticArtifact>,
    answer: bool,
    source_bytes: usize,
    reads: InertDropQueryReads,
    fill: crate::analyzer::semantic::SemanticMemoFill,
}

impl RetainedBytes for InertDropQueryProof {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + match &self.reads {
                InertDropQueryReads::Content(reads) => {
                    crate::analyzer::usages::common::memo_read_bytes(reads)
                }
                InertDropQueryReads::RequestLocal(receipt) => {
                    let inline = std::mem::size_of_val(receipt.as_ref());
                    allocation_size(inline) + receipt.retained_bytes() - inline
                }
            }
            + self.fill.retained_bytes()
            // A weak reference keeps the Arc allocation alive.
            + std::mem::size_of::<crate::analyzer::semantic::SemanticArtifact>()
            + 2 * std::mem::size_of::<usize>()
    }
}

/// Whether `gap` is an implicit-drop omission whose obligation the procedure's
/// language discharges (#3757): every subject it can destroy has drop glue that
/// provably runs no user code.
///
/// Exact owner ranges share the existing request memo and replay their read
/// and completion receipts. Non-value legacy gaps use the procedure proof.
/// An unavailable source leaves the gap standing.
#[doc(hidden)]
pub fn inert_drop_glue_discharges_gap(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    inert: &mut Option<
        brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::value_flow::InertDropGlueMemo,
    >,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    inert_drop_glue_discharges_gap_with_macro_proofs(
        gap, procedure, workspace, request, inert, None,
    )
}

pub(crate) fn inert_drop_glue_discharges_gap_with_macro_proofs(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    inert: &mut Option<
        brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::value_flow::InertDropGlueMemo,
    >,
    macro_proofs: Option<crate::analyzer::usages::call_conversion::NativeMacroProofSession<'_>>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    assert!(
        !matches!(gap.subject, SemanticGapSubject::CleanupOwners(_)),
        "compact cleanup rows must be proved through logical_gap_is_discharged"
    );
    #[cfg(any(test, feature = "test-support"))]
    test_support::note_inert_drop_predicate();
    crate::profiling::note_with(|| "inert_drop.predicate calls=1".to_owned());
    if !matches!(gap.control_flow_discharge(),
        crate::analyzer::semantic::SemanticGapDischarge::InertDropGlue
            | crate::analyzer::semantic::SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops)
    {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    if request.cancellation.is_cancelled() {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    let range = match gap.subject {
        crate::analyzer::semantic::SemanticGapSubject::Value(_) => {
            let Some(range) = inert_drop_gap_value_range(gap, procedure) else {
                return Ok(GapDischargeVerdict::Undischarged);
            };
            Some(range)
        }
        _ => None,
    };
    // A try residual is a return port at its own point, not the successful
    // expression value at the same source range. The Rust hook verifies the
    // exact try-expression AST before answering this distinct obligation.
    let role = match gap.subject {
        SemanticGapSubject::Value(value)
            if procedure.semantics().value(value).is_some_and(|row|
                row.kind == crate::analyzer::semantic::SemanticValueKind::Return)
                && procedure.semantics().point(gap.point).is_some_and(|point|
                    point.events.iter().any(|event| matches!(event.effect,
                        crate::analyzer::semantic::SemanticEffect::ProcedureReturn { value: Some(returned) } if returned == value))) => InertDropRole::TryResidual,
        _ => InertDropRole::Value,
    };
    inert_drop_glue_proof(
        gap,
        range,
        role,
        procedure,
        workspace,
        request,
        inert,
        macro_proofs,
    )
}

/// Match the derivation replay gates: other active-operation readers are untraced.
fn ambient_proof_authority_present() -> bool {
    crate::analyzer::derivation_host::read_frame::active()
        || crate::analyzer::store::store_backend().rust_selected_operation_active()
}

// The borrowed macro capability accompanies the existing exact Drop question.
#[allow(clippy::too_many_arguments)]
fn inert_drop_glue_proof(
    gap: &SemanticGap,
    range: Option<std::ops::Range<usize>>,
    role: InertDropRole,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    inert: &mut Option<
        brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::value_flow::InertDropGlueMemo,
    >,
    macro_proofs: Option<crate::analyzer::usages::call_conversion::NativeMacroProofSession<'_>>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    if !matches!(gap.control_flow_discharge(),
        crate::analyzer::semantic::SemanticGapDischarge::InertDropGlue
        | crate::analyzer::semantic::SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops)
    {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    let LanguageDialect::Standard(Language::Rust) = procedure.artifact().key().language() else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let cancellation = request.cancellation;
    let active_cancellation = workspace.analyzer().active_query_cancellation();
    let time_stopped = || {
        cancellation.is_cancelled()
            || cancellation.soft_deadline_passed()
            || active_cancellation
                .as_ref()
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
    };
    let ambient = ambient_proof_authority_present();
    let has_macro_proofs = macro_proofs.is_some();
    // Heap sweeps use the non-macro interface. A nested macro proof must
    // never contribute to a summary that interface can replay.
    if has_macro_proofs {
        gap_sweep::poison();
    }
    let capture_key =
        || InertDropQueryKey::capture(workspace, procedure, &range, role, has_macro_proofs);
    let query_memo = if request.stop_observed() || time_stopped() || ambient {
        None
    } else {
        RequestInertDropQueryMemo::current_for(workspace.analyzer())
    };
    let key = query_memo.as_ref().and_then(|_| capture_key());
    if let Some(((_, region), key)) = query_memo.as_ref().zip(key.as_ref())
        && let Some(proof) = region.get(key)
        && !request.stop_observed()
        && !time_stopped()
    {
        // A cold exact-source read checks this limit even when it needs no
        // resident admission. Reacquisition alone cannot restore that check.
        if proof.source_bytes <= request.budget.limits().source_bytes
            && proof
                .artifact
                .upgrade()
                .is_some_and(|artifact| std::sync::Arc::ptr_eq(&artifact, procedure.artifact()))
        {
            let mut staged = request.budget.speculative();
            let staged_touches = staged.isolate_memo_touches();
            let admitted = crate::analyzer::i_analyzer::QueryReadReceipt::inspect(
                workspace.analyzer(),
                || {
                    let oracle = WorkspaceSemanticOracle::new(workspace);
                    #[cfg(any(test, feature = "test-support"))]
                    test_support::note_gap_admission();
                    let result = staged.replay_memo_fill_with(&proof.fill, Some(&oracle));
                    #[cfg(any(test, feature = "test-support"))]
                    if result.is_ok() {
                        test_support::run_inert_drop_admission_hook();
                    }
                    result
                },
            );
            // Reacquisition can span a publication. Only a still-current key
            // may commit the staged budget and replay its receipt.
            if matches!(admitted, Some(Ok(())))
                && !ambient_proof_authority_present()
                && !request.stop_observed()
                && !time_stopped()
                && capture_key().as_ref() == Some(key)
                && !request.stop_observed()
                && !time_stopped()
            {
                staged.commit_memo_touches(staged_touches);
                request.budget.commit_probe(staged);
                match &proof.reads {
                    InertDropQueryReads::Content(reads) => {
                        crate::analyzer::usages::common::replay_memo_reads(
                            reads,
                            workspace.analyzer(),
                        )
                    }
                    InertDropQueryReads::RequestLocal(receipt) => {
                        receipt.replay(workspace.analyzer())
                    }
                }
                gap_sweep::record(&proof);
                crate::profiling::note_with(|| "inert_drop.query_hit calls=1".to_owned());
                return Ok(proof.answer.into());
            }
        }
        region.invalidate(key);
    }
    gap_sweep::poison();
    let memo = inert.get_or_insert_with(Default::default);
    let cached = match (&range, has_macro_proofs) {
        (_, true) => None,
        (Some(range), false) => memo
            .value
            .as_ref()
            .filter(|((cached, cached_role), _)| cached == range && *cached_role == role)
            .map(|(_, proof)| proof),
        (None, false) => memo.procedure.as_ref(),
    };
    if let Some((answer, _, reads, channels)) = cached.filter(|(_, source_bytes, _, _)| {
        !ambient
            && !has_macro_proofs
            && query_memo.is_none()
            && *source_bytes <= request.budget.limits().source_bytes
            && !request.stop_observed()
            && !time_stopped()
    }) {
        crate::analyzer::i_analyzer::replay_shared_query_read_receipt(
            workspace.analyzer(),
            reads,
            *channels,
        );
        return Ok((*answer).into());
    }
    let cpu = crate::profiling::enabled().then(crate::profiling::thread_cpu_time);
    let hook = if role == InertDropRole::TryResidual {
        "try_residual_drop_runs_no_user_code"
    } else if range.is_some() {
        "value_drop_runs_no_user_code"
    } else {
        "procedure_drops_run_no_user_code"
    };
    let Some(support) = language_support_for_hook(Language::Rust, hook) else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let before = request.budget.replay_snapshot();
    let (proof, refusal) = request.judged_with_refusal(|request| {
        crate::analyzer::i_analyzer::QueryReadReceipt::capture(workspace.analyzer(), || {
            crate::analyzer::usages::common::capture_memo_reads(
                crate::analyzer::usages::common::QueryMemoOwner::InertDropProof,
                workspace.analyzer(),
                || {
                    crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                        // The refusal verdict must reach the read captures
                        // opened above, where the ambient refusal mark lands.
                        crate::analyzer::i_analyzer::join_semantic_refusals(workspace.analyzer(), || {
                            let max_source_bytes = request.budget.limits().source_bytes;
                            let (file, exact_source) = match exact_source_for_procedure(
                                workspace, procedure, max_source_bytes,
                            )?.on_budget(request.budget)? {
                                Ok(source) => source,
                                Err(exceeded) => return Ok::<_, SemanticProviderError>(Err(exceeded)),
                            };
                            let _proof = crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_proof_completion(
                                workspace.analyzer(),
                            );
                            // Auxiliary type lookups do not add candidates to the
                            // definition trace that requested this proof.
                            let answer = crate::analyzer::usages::get_definition::trace::without_recording(
                                || match &range {
                                    Some(range) if role == InertDropRole::TryResidual => support
                                        .try_residual_drop_runs_no_user_code(
                                            workspace, request, &file, &exact_source, range.clone(), macro_proofs,
                                        ),
                                    Some(range) => support.value_drop_runs_no_user_code(
                                        workspace, request, &file, &exact_source, range.clone(), macro_proofs,
                                    ),
                                    None => {
                                        let span = procedure.semantics().locator().anchor().span();
                                        support.procedure_drops_run_no_user_code(
                                            workspace, request, &file, &exact_source,
                                            span.start_byte() as usize..span.end_byte() as usize,
                                            macro_proofs,
                                        )
                                    }
                                },
                            );
                            Ok(Ok((answer, exact_source.len())))
                        })
                    })
                },
            )
        })
    });
    let (((answer, reads), admission), mut receipt) = proof.value;
    let (answer, source_bytes) = match answer? {
        Ok(answer) => answer,
        Err(exceeded) => return Ok(GapDischargeVerdict::RefusedByRequestBudget(exceeded)),
    };
    if let Some(refusal) = refusal {
        return Ok(GapDischargeVerdict::RefusedByRequestBudget(
            refusal.exceeded,
        ));
    }
    #[cfg(any(test, feature = "test-support"))]
    test_support::note_inert_drop_cold_proof();
    #[cfg(any(test, feature = "test-support"))]
    test_support::note_inert_drop_computation();
    brokk_bifrost_core::profile_count!("inert_drop.proof", 1);
    if let Some(cpu) = cpu {
        crate::profiling::note_with(|| {
            format!(
                "inert_drop.proof calls=1 answer={} process={} memo={} key={key:?} cpu_ns={}",
                answer,
                std::process::id(),
                query_memo
                    .as_ref()
                    .map_or(0, |(memo, _)| memo.profiling_nonce()),
                crate::profiling::thread_cpu_time()
                    .saturating_sub(cpu)
                    .as_nanos()
            )
        });
    }
    crate::profiling::note_with(|| {
        format!(
            "inert_drop.query_completion reasons={:?}",
            receipt.incomplete_reasons()
        )
    });
    let admitted_reads = admission.admitted();
    let retryable_stop = !proof.reuse.is_content() || request.stop_observed() || time_stopped();
    let cacheable =
        admitted_reads.is_some() && !retryable_stop && receipt.reusable_for_retained_drop_proof();
    let complete = receipt.incomplete_reasons().is_empty();
    if !retryable_stop
        && !ambient_proof_authority_present()
        && let Some(((memo, region), key)) = query_memo.zip(key)
        && capture_key().as_ref() == Some(&key)
    {
        // Assumption: a complete macro-backed proof gives the same answer whichever
        // session computes it. Clean replay into a refusing session is acceptable:
        // admission requires bounded channels, no refusal and a content verdict,
        // and reads are replayed. Refused replay into a certified session only
        // withholds persistence. Reopen this premise on any macro-backed fill or
        // hit with a persistence refusal, or a value difference between sessions
        // for one key.
        let memo_reads = if cacheable {
            admitted_reads.map(InertDropQueryReads::Content)
        } else if receipt.reusable_for_persistence_refused_drop_proof()
            || (!answer && receipt.reusable_for_stopped_drop_proof())
        {
            request.budget.charge_work(receipt.retain_root());
            Some(InertDropQueryReads::RequestLocal(Box::new(receipt)))
        } else {
            None
        };
        if let Some(memo_reads) = memo_reads
            && !ambient_proof_authority_present()
            && capture_key().as_ref() == Some(&key)
        {
            let fill = request.budget.capture_memo_fill(&before);
            memo.insert(
                &region,
                key,
                InertDropQueryProof {
                    artifact: std::sync::Arc::downgrade(procedure.artifact()),
                    answer,
                    source_bytes,
                    reads: memo_reads,
                    fill,
                },
            );
        }
    }
    let proof = (
        answer,
        source_bytes,
        reads.canonical_keys(),
        reads.channels(),
    );
    if cacheable && complete && !ambient && !has_macro_proofs {
        match range {
            Some(range) => memo.value = Some(((range, role), proof)),
            None => memo.procedure = Some(proof),
        }
    }
    Ok(answer.into())
}

/// Whether `gap` is an unknown Values gap whose value producer the
/// procedure's language proves through recorded selected resolution (#12210),
/// for example a path-qualified unit struct defined in another file.
///
/// Persisted lowering is file-local and keeps the gap; this query-time
/// predicate obtains proofs for the whole procedure once, memoized in `proven`
/// for this sweep. A source beyond the request's byte limit is a refusal,
/// not a discharge.
pub(crate) fn selected_value_discharges_gap(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    proven: &mut Option<Vec<crate::analyzer::semantic::SemanticGapId>>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    if gap.capability != SemanticCapability::Values
        || gap.kind != crate::analyzer::semantic::SemanticGapKind::Unknown
        || !matches!(gap.subject, SemanticGapSubject::Value(_))
    {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    if proven.is_none() {
        let LanguageDialect::Standard(language) = procedure.artifact().key().language() else {
            return Ok(GapDischargeVerdict::Undischarged);
        };
        let Some(support) = language_support_for_hook(language, "selected_value_gaps") else {
            return Ok(GapDischargeVerdict::Undischarged);
        };
        let (file, source) = match exact_source_for_procedure(
            workspace,
            procedure,
            request.budget.limits().source_bytes,
        )?
        .on_budget(request.budget)?
        {
            Ok(source) => source,
            Err(exceeded) => {
                return Ok(GapDischargeVerdict::RefusedByRequestBudget(exceeded));
            }
        };
        let (answer, refusal) = request.judged_with_refusal(|request| {
            support.selected_value_gaps(workspace, procedure, &file, &source, request)
        });
        let mut answer = answer.value?;
        if let Some(refusal) = refusal {
            return Ok(GapDischargeVerdict::RefusedByRequestBudget(
                refusal.exceeded,
            ));
        }
        // Membership stays logarithmic when one procedure has many gaps.
        answer.sort_unstable();
        *proven = Some(answer);
    }
    let discharged = proven
        .as_ref()
        .expect("selected value proofs were computed")
        .binary_search(&gap.id)
        .is_ok();
    if !discharged && request.stop_observed() {
        return Ok(GapDischargeVerdict::RefusedByRequestLimit);
    }
    Ok(discharged.into())
}

/// Whether `gap` is a residual-conversion obligation the procedure's language
/// discharges (#4967): the `?` operator's `From` conversion on the error path
/// provably runs no user code.
///
/// The decision belongs to the language's own support; generic dispatch only
/// checks that the gap carries the obligation and that the procedure has a
/// language whose support can answer it. An unavailable source leaves the gap
/// standing rather than aborting the sweep this predicate is composed into.
pub(crate) fn residual_conversion_discharges_gap(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    if gap.control_flow_discharge()
        != crate::analyzer::semantic::SemanticGapDischarge::ResidualConversion
    {
        return Ok(GapDischargeVerdict::Undischarged);
    }
    let LanguageDialect::Standard(language) = procedure.artifact().key().language() else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let Some(support) =
        language_support_for_hook(language, "residual_conversion_runs_no_user_code")
    else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let max_source_bytes = request.budget.limits().source_bytes;
    let (file, exact_source) =
        match exact_source_for_procedure(workspace, procedure, max_source_bytes)?
            .on_budget(request.budget)?
        {
            Ok(source) => source,
            Err(exceeded) => {
                return Ok(GapDischargeVerdict::RefusedByRequestBudget(exceeded));
            }
        };
    let Some(mapping) = procedure.semantics().source_mapping(gap.source) else {
        return Ok(GapDischargeVerdict::Undischarged);
    };
    let span = mapping.locator.anchor().span();
    Ok(support
        .residual_conversion_runs_no_user_code(
            workspace.analyzer(),
            &file,
            &exact_source,
            span.start_byte() as usize..span.end_byte() as usize,
        )
        .into())
}

/// Discharge the exact conversion sites owned by a deferred coverage row.
pub fn residual_conversion_sites_discharged(
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    sites: &[crate::analyzer::semantic::ResidualConversionSite],
) -> Result<bool, SemanticProviderError> {
    if sites.is_empty() {
        return Ok(false);
    }
    Ok(
        residual_conversion_site_verdicts(procedure, workspace, request, sites)?
            .into_iter()
            .all(|proved| proved),
    )
}

/// Prove each requested site once, preserving its position in the input.
pub fn residual_conversion_site_verdicts(
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    sites: &[crate::analyzer::semantic::ResidualConversionSite],
) -> Result<Vec<bool>, SemanticProviderError> {
    if sites.is_empty() || request.stop_observed() {
        return Ok(vec![false; sites.len()]);
    }
    let LanguageDialect::Standard(language) = procedure.artifact().key().language() else {
        return Ok(vec![false; sites.len()]);
    };
    let Some(support) =
        language_support_for_hook(language, "residual_conversion_runs_no_user_code")
    else {
        return Ok(vec![false; sites.len()]);
    };
    let max_source_bytes = request.budget.limits().source_bytes;
    let (file, exact_source) =
        match exact_source_for_procedure(workspace, procedure, max_source_bytes)?
            .on_budget(request.budget)?
        {
            Ok(source) => source,
            Err(_) => return Ok(vec![false; sites.len()]),
        };
    let procedure_span = procedure.semantics().locator().anchor().span();
    let mut verdicts = Vec::with_capacity(sites.len());
    for site in sites {
        let refused = request.stop_observed()
            || site.start >= site.end
            || site.start < procedure_span.start_byte() as usize
            || site.end > procedure_span.end_byte() as usize
            || site.end > exact_source.len()
            || request
                .budget
                .admit(SemanticWork {
                    nested_entries: 1,
                    ..SemanticWork::default()
                })
                .is_err()
            || !support.coverage_residual_conversion_runs_no_user_code(
                workspace.analyzer(),
                &file,
                &exact_source,
                *site,
            );
        verdicts.push(!refused);
    }
    Ok(verdicts)
}

/// Whether initializing `class`, which a call to `callee` can start, provably
/// runs no user code (#17208).
///
/// `class` must be the type that declares `callee`, so its source is the
/// callee's own file. The language hook decides from structured workspace
/// facts and reads any supertype it consults through the analyzer, which
/// records those reads for the enclosing capture. A missing hook, unavailable
/// source or a budget refusal keeps the initialization open.
pub fn class_initialization_runs_no_user_code(
    callee: &ProcedureHandle,
    class: &crate::analyzer::semantic::DeclarationLocator,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
) -> Result<bool, SemanticProviderError> {
    if request.stop_observed() {
        return Ok(false);
    }
    let LanguageDialect::Standard(language) = callee.artifact().key().language() else {
        return Ok(false);
    };
    let Some(support) =
        language_support_for_hook(language, "class_initialization_runs_no_user_code")
    else {
        return Ok(false);
    };
    let Some(declaring_type) = class.segments().last() else {
        return Ok(false);
    };
    let callee_segments = callee.semantics().locator().declaration().segments();
    if !callee_segments.starts_with(class.segments()) {
        return Ok(false);
    }
    let max_source_bytes = request.budget.limits().source_bytes;
    let (file, exact_source) =
        match exact_source_for_procedure(workspace, callee, max_source_bytes)?
            .on_budget(request.budget)?
        {
            Ok(source) => source,
            Err(_) => return Ok(false),
        };
    let span = declaring_type.anchor().span();
    let class_range = span.start_byte() as usize..span.end_byte() as usize;
    if class_range.start >= class_range.end
        || class_range.end > exact_source.len()
        || request
            .budget
            .admit(SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            })
            .is_err()
    {
        return Ok(false);
    }
    Ok(support.class_initialization_runs_no_user_code(
        workspace.analyzer(),
        &file,
        &exact_source,
        class_range,
    ))
}

#[doc(hidden)]
pub fn low_level_boundary(
    boundary: &CallDispatchBoundaryKind,
    language: SemanticLanguage,
    semantic_call: Option<&SemanticCallSite>,
    exact_external_call: Option<&ExactExternalCallProof>,
    lookup_diagnostic_kinds: &[Box<str>],
) -> DispatchBoundary {
    match boundary {
        // #1978: when the resolver retained a fully-qualified callee text for an
        // external boundary, synthesize its canonical identity so an activated
        // authored summary can bind it even though it never materializes.
        CallDispatchBoundaryKind::External {
            from_import_boundary,
            callee_text,
            normalized_static_owner,
            external_callee_identity,
        } => {
            // PHP's resolver proves global functions through its ordered
            // namespace lookup, but the resulting identity has no source
            // spelling that `synthetic_unmaterialized_external` can split:
            // the global owner is a synthetic namespace. Keep this narrow
            // identity-to-target bridge here rather than reaching into the
            // PHP adapter from the shared oracle. A non-global PHP identity
            // remains an external boundary until a reviewed model can prove
            // it, so namespaced functions and methods do not acquire a
            // name-only target.
            let php_global_target = external_callee_identity
                .as_ref()
                .filter(|identity| {
                    identity.language() == Language::Php && identity.owner_fqn() == "_php_global_"
                })
                .zip(semantic_call)
                .and_then(|(identity, semantic_call)| {
                    synthetic_php_global_external(identity, semantic_call)
                });
            let resolver_owned_callee = match language {
                SemanticLanguage::Standard(Language::Rust) => {
                    exact_external_call.map(ExactExternalCallProof::canonical_callee)
                }
                SemanticLanguage::Standard(Language::Python) => exact_external_call
                    .filter(|proof| {
                        proof.call_application() == CallApplicationKind::PackageFunction
                    })
                    .map(ExactExternalCallProof::canonical_callee),
                _ => None,
            };
            let rust_builtin_target = external_callee_identity
                .as_ref()
                .filter(|identity| rust_builtin_macro_identity_is_intrinsic(identity))
                .zip(semantic_call)
                .and_then(|(identity, semantic_call)| {
                    synthetic_rust_builtin_macro_external(identity, semantic_call)
                });
            let rust_builtin_target_is_complete = rust_builtin_target.is_some();
            let declared_only = exact_external_call.is_none()
                && external_callee_identity
                    .as_ref()
                    .is_some_and(|identity| identity.declared_shape().is_some());
            let declared_target = external_callee_identity
                .as_ref()
                .filter(|identity| identity.declared_shape().is_some())
                .zip(semantic_call)
                .and_then(|(identity, call)| synthetic_external_identity_target(identity, call));
            match declared_target.or(rust_builtin_target)
                .or(php_global_target)
                .or_else(|| {
                resolver_owned_callee
                    .or(callee_text.as_deref())
                    .zip(semantic_call)
                    .and_then(|(text, semantic_call)| {
                        synthetic_unmaterialized_external(
                            text,
                            language,
                            semantic_call,
                            exact_external_call,
                            normalized_static_owner.as_deref(),
                            external_callee_identity
                                .as_ref()
                                .map(crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::language),
                        )
                    })
                })
            .or_else(|| {
                (exact_external_call.is_none()
                    && !rust_builtin_target_is_complete
                    && language == SemanticLanguage::Standard(Language::Rust))
                    .then_some(())
                    .and_then(|()| {
                        external_callee_identity
                            .as_ref()
                            .filter(|identity| identity.language() == Language::Rust)
                            .zip(semantic_call)
                            .and_then(|(identity, semantic_call)| {
                                synthetic_external_identity_target(identity, semantic_call)
                            })
                    })
            }) {
                Some(target) => DispatchBoundary {
                    kind: DispatchBoundaryKind::External(Some(target.locator().clone())),
                    executed_external_target: None,
                    from_import_boundary: *from_import_boundary,
                    external_callee_identity: external_identity_for_target(
                        external_callee_identity.as_ref(),
                        &target,
                    ),
                    exact_external_target: None,
                    unmaterialized_external_target: Some(target),
                    proof: if declared_only { ProofStatus::Unproven("model declaration is only a possible runtime target".into()) } else { ProofStatus::Proven },
                    completeness: if rust_builtin_target_is_complete {
                        EvidenceCompleteness::Complete
                    } else {
                        EvidenceCompleteness::Partial(
                            "external callee body is outside the indexed workspace; transfers require an applicable summary"
                                .into(),
                        )
                    },
                    partial_cause: (!rust_builtin_target_is_complete && !declared_only)
                        .then_some(DispatchBoundaryPartialCause::ExternalBodyUnavailable),
                    provenance: Box::new([]),
                },
                None => DispatchBoundary {
                    kind: DispatchBoundaryKind::External(None),
                    executed_external_target: None,
                    from_import_boundary: *from_import_boundary,
                    external_callee_identity: external_identity_for_language(
                        external_callee_identity.as_ref(),
                        language,
                    ),
                    exact_external_target: None,
                    unmaterialized_external_target: None,
                    proof: ProofStatus::Proven,
                    completeness: EvidenceCompleteness::Partial(
                        "external declaration body is outside the indexed workspace".into(),
                    ),
                    partial_cause: None,
                    provenance: Box::new([]),
                },
            }
        }
        CallDispatchBoundaryKind::Unresolved(status) => {
            unresolved_dispatch_boundary(*status, lookup_diagnostic_kinds)
        }
        CallDispatchBoundaryKind::UnresolvedReason(reason) => DispatchBoundary {
            executed_external_target: None,
            from_import_boundary: false,
            kind: DispatchBoundaryKind::Unresolved,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: None,
            proof: ProofStatus::Unproven(reason.clone()),
            completeness: EvidenceCompleteness::Partial(reason.clone()),
            partial_cause: None,
            provenance: Box::new([]),
        },
        CallDispatchBoundaryKind::UnresolvedWithTarget {
            status,
            callee_text,
            normalized_static_owner,
        } => {
            let resolver_owned_callee = match language {
                SemanticLanguage::Standard(Language::Rust) => {
                    exact_external_call.map(ExactExternalCallProof::canonical_callee)
                }
                SemanticLanguage::Standard(Language::Python) => exact_external_call
                    .filter(|proof| {
                        proof.call_application() == CallApplicationKind::PackageFunction
                    })
                    .map(ExactExternalCallProof::canonical_callee),
                _ => None,
            };
            match semantic_call.and_then(|semantic_call| {
                synthetic_unmaterialized_external(
                    resolver_owned_callee.unwrap_or(callee_text),
                    language,
                    semantic_call,
                    exact_external_call,
                    normalized_static_owner.as_deref(),
                    None,
                )
            }) {
                Some(target) => DispatchBoundary {
                    executed_external_target: None,
                    from_import_boundary: false,
                    kind: DispatchBoundaryKind::External(Some(target.locator().clone())),
                    external_callee_identity: None,
                    exact_external_target: None,
                    unmaterialized_external_target: Some(target),
                    proof: ProofStatus::Unproven(
                        format!("exact dispatch status is {}", status.as_str()).into(),
                    ),
                    completeness: EvidenceCompleteness::Partial(
                        "the retained canonical callee does not prove one resolved dispatch target"
                            .into(),
                    ),
                    partial_cause: receiver_prefix_bound_cause(lookup_diagnostic_kinds),
                    provenance: Box::new([]),
                },
                None => unresolved_dispatch_boundary(*status, lookup_diagnostic_kinds),
            }
        }
        CallDispatchBoundaryKind::UnprovenTargetIdentity => DispatchBoundary {
            executed_external_target: None,
            from_import_boundary: false,
            kind: DispatchBoundaryKind::Unresolved,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: None,
            proof: ProofStatus::Unproven(
                "C/C++ include evidence does not prove one link-unit target identity".into(),
            ),
            completeness: EvidenceCompleteness::Partial(
                "additional or alternative linked bodies may exist".into(),
            ),
            partial_cause: None,
            provenance: Box::new([]),
        },
        CallDispatchBoundaryKind::Truncated => truncated_dispatch_boundary(),
    }
}

/// Build a complete modeled target for a Rust built-in macro's already-lowered
/// external effect. The exact identity comes from Rust macro dispatch, and the
/// macro lowerer accounts for the value semantics; the target keeps endpoint
/// models bound to the standard library sink identity.
pub(crate) fn synthetic_rust_builtin_macro_external(
    identity: &crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    semantic_call: &SemanticCallSite,
) -> Option<UnmaterializedExternalTarget> {
    let arity = u32::try_from(semantic_call.arguments.len()).ok()?;
    let mut target = UnmaterializedExternalTarget::new_modeled(
        identity.owner_fqn(),
        identity.member(),
        SemanticLanguage::Standard(Language::Rust),
        arity,
        semantic_call.receiver.is_some(),
    )?
    .with_call_arguments(&semantic_call.arguments);
    target.set_rust_member_applicability(
        brokk_bifrost_resolution_api::active_models::RustExternalMemberApplicability::Applies,
    );
    Some(target)
}

/// Build an unmaterialized external target from a resolver-owned Rust
/// `(owner_fqn, member)` identity without fabricating an exact external proof.
pub(crate) fn synthetic_external_identity_target(
    identity: &crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    semantic_call: &SemanticCallSite,
) -> Option<UnmaterializedExternalTarget> {
    let arity = u32::try_from(semantic_call.arguments.len()).ok()?;
    let has_receiver = identity
        .declared_shape()
        .map_or(semantic_call.receiver.is_some(), |(_, has_receiver)| {
            has_receiver
        });
    let language = SemanticLanguage::Standard(identity.language());
    let anchor = zero_source_anchor();
    let locator_owner = match identity.ruby_is_static() {
        Some(true) => format!("{}::", identity.owner_fqn()),
        Some(false) => format!("{}#", identity.owner_fqn()),
        None => identity.owner_fqn().to_owned(),
    };
    let owner =
        DeclarationSegment::named(DeclarationSegmentKind::Type, locator_owner, anchor, 0).ok()?;
    let kind = if has_receiver {
        DeclarationSegmentKind::Method
    } else {
        DeclarationSegmentKind::Function
    };
    let member = DeclarationSegment::named(kind, identity.member(), anchor, arity).ok()?;
    let locator = SemanticLocator::new(
        unmaterialized_external_mount(),
        unmaterialized_external_path(),
        language,
        DeclarationLocator::new(vec![owner, member]).ok()?,
        SemanticRole::Procedure,
        anchor,
    );
    let mut target = UnmaterializedExternalTarget::new_with_normalized_static_owner(
        identity.owner_fqn().to_owned(),
        identity.member().to_owned(),
        arity,
        has_receiver,
        None,
        locator,
    )
    .with_call_arguments(&semantic_call.arguments)
    .with_target_identity_only();
    target.ruby_is_static = identity.ruby_is_static();
    if identity.declared_shape().is_some() {
        target = target.with_possible_runtime_target();
    }
    Some(target)
}

/// Build the resolver-owned target for a PHP global function. PHP's builtin
/// functions are published by the test/authoring declaration pack under the
/// synthetic `_php_global_` owner; the resolver has already proved that owner
/// through PHP's namespace-first/global-fallback lookup. The target therefore
/// uses the source call's actual argument count, while the identity supplies
/// the declaration owner and member without parsing source text.
pub(crate) fn synthetic_php_global_external(
    identity: &crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    semantic_call: &SemanticCallSite,
) -> Option<UnmaterializedExternalTarget> {
    let arity = u32::try_from(semantic_call.arguments.len()).ok()?;
    let anchor = zero_source_anchor();
    let owner_segment = DeclarationSegment::named(
        DeclarationSegmentKind::Type,
        identity.owner_fqn(),
        anchor,
        0,
    )
    .ok()?;
    let member_segment = DeclarationSegment::named(
        DeclarationSegmentKind::Function,
        identity.member(),
        anchor,
        arity,
    )
    .ok()?;
    let declaration = DeclarationLocator::new(vec![owner_segment, member_segment]).ok()?;
    let locator = SemanticLocator::new(
        unmaterialized_external_mount(),
        unmaterialized_external_path(),
        SemanticLanguage::Standard(Language::Php),
        declaration,
        SemanticRole::Procedure,
        anchor,
    );
    Some(
        UnmaterializedExternalTarget::new_for_resolver_owned_call(
            identity.owner_fqn(),
            identity.member(),
            arity,
            false,
            None,
            locator,
        )
        .with_call_arguments(&semantic_call.arguments),
    )
}

pub(crate) fn external_identity_for_language(
    identity: Option<&crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity>,
    language: SemanticLanguage,
) -> Option<crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity> {
    let identity = identity?;
    let matches_language = crate::analyzer::languages::calls_external_declarations_of(
        language.language(),
        identity.language(),
    );
    debug_assert!(
        matches_language,
        "resolver-owned external identity language must match its call boundary"
    );
    matches_language.then(|| identity.clone())
}

pub(crate) fn external_identity_for_target(
    identity: Option<&crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity>,
    target: &UnmaterializedExternalTarget,
) -> Option<crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity> {
    let identity = identity?;
    let matches_target = identity.matches_unmaterialized_external_target(target);
    debug_assert!(
        matches_target,
        "resolver-owned external identity must match its unmaterialized target"
    );
    matches_target.then(|| identity.clone())
}

pub(crate) fn hinted_external_member_targets(
    oracle: &WorkspaceSemanticOracle<'_>,
    declaration: &crate::analyzer::semantic::ExternalMemberDeclaration,
    language: SemanticLanguage,
    semantic_call: &SemanticCallSite,
) -> Option<Vec<(UnmaterializedExternalTarget, Option<SummaryBoundaryClosure>)>> {
    let overlay = oracle.semantic_model_overlay()?;
    let arity = u32::try_from(semantic_call.arguments.len()).ok()?;
    let mut targets = Vec::new();
    for symbol_id in declaration.symbol_ids() {
        let matched = overlay.symbols_with_id_for(symbol_id, language.semantic_pack_label());
        if matches!(
            matched.disposition,
            crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        let [symbol] = matched.records.as_slice() else {
            return None;
        };
        if !matches!(
            symbol.kind,
            SemanticModelSymbolKind::Constructor
                | SemanticModelSymbolKind::Method
                | SemanticModelSymbolKind::Function
        ) || symbol.language != language.semantic_pack_label()
        {
            return None;
        }
        let owner_id = symbol.owner_id.as_deref()?;
        let owners = overlay.symbols_with_id_for(owner_id, language.semantic_pack_label());
        if matches!(
            owners.disposition,
            crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        let [owner] = owners.records.as_slice() else {
            return None;
        };
        let target = modeled_unmaterialized_external(
            &owner.qualified_name,
            &symbol.name,
            language,
            arity,
            symbol.has_receiver(),
        )?
        .with_call_arguments(&semantic_call.arguments);
        let closure = hinted_external_summary_closure(oracle, &target);
        targets.push((target, closure));
    }
    targets.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    targets.dedup_by(|left, right| {
        if left.0 == right.0 {
            right.1 = match (left.1, right.1) {
                (
                    Some(SummaryBoundaryClosure::TargetAndBody),
                    Some(SummaryBoundaryClosure::TargetAndBody),
                ) => Some(SummaryBoundaryClosure::TargetAndBody),
                (Some(_), Some(_)) => Some(SummaryBoundaryClosure::TargetOnly),
                _ => None,
            };
            true
        } else {
            false
        }
    });
    (!targets.is_empty()).then_some(targets)
}

pub(crate) fn hinted_external_summary_closure(
    oracle: &WorkspaceSemanticOracle<'_>,
    target: &UnmaterializedExternalTarget,
) -> Option<SummaryBoundaryClosure> {
    let matched = oracle.admitted_external_procedure_summaries(target)?;
    matching_summary_closure(&matched, |record| {
        record.completeness == Completeness::Complete
    })
}

/// An open lookup counts as possibly modeled: the caller displaces a boundary
/// only when the target is proven unmodeled, and a partial read proves nothing.
pub(crate) fn external_target_has_active_model(
    oracle: &WorkspaceSemanticOracle<'_>,
    target: &UnmaterializedExternalTarget,
) -> bool {
    let Some(active) = oracle.active_semantic_models() else {
        return false;
    };
    active
        .procedure_summaries_for_member(
            ProcedureSummaryMemberKey::new(
                target.language().semantic_pack_label(),
                target.owner_fqn(),
                target.member(),
                target.has_receiver(),
                target
                    .python_formal_parameter_count()
                    .unwrap_or_else(|| target.arity()),
            )
            .with_ruby_member_domain(target.ruby_is_static),
        )
        .disposition
        != SemanticModelMatchDisposition::Empty
}

/// Whether the activated models select one complete procedure summary for the
/// exact member `target`, with the override claim a receiver-bearing target
/// needs before the summary can close its whole target set (#3406).
///
/// The selection rule is the one the policy route's summary binding applies
/// (`select_unmaterialized_flow_summary`): a unique match, or a conflict set
/// whose candidates all make the same flow-observable claims. The completeness
/// and `covers_overrides` checks are the ones `authored_target_closure`
/// applies to the same target, so the dispatch discharge below and the
/// plan-level closure never disagree about which summary was consumed.
pub(crate) fn active_covering_complete_summary_closure(
    oracle: &WorkspaceSemanticOracle<'_>,
    target: &UnmaterializedExternalTarget,
) -> Option<SummaryBoundaryClosure> {
    let matched = oracle.admitted_external_procedure_summaries(target)?;
    matching_summary_body_closure(&matched, target.has_receiver())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SummaryBoundaryClosure {
    TargetOnly,
    TargetAndBody,
}

pub(crate) fn matching_summary_body_closure(
    matched: &ProcedureSummaryMatch,
    has_receiver: bool,
) -> Option<SummaryBoundaryClosure> {
    let claims_cover = |record: &CompiledProcedureSummary| {
        record.completeness == Completeness::Complete
            && (!target_needs_override_claim(has_receiver, false) || record.covers_overrides)
    };
    matching_summary_closure(matched, claims_cover)
}

pub(crate) fn matching_summary_closure(
    matched: &ProcedureSummaryMatch,
    accepts: impl Fn(&CompiledProcedureSummary) -> bool,
) -> Option<SummaryBoundaryClosure> {
    matching_summaries_satisfy(matched, accepts).then(|| {
        if matched
            .records
            .iter()
            .all(|selected| !compiled_summary_has_callee_dependencies(&selected.record))
        {
            SummaryBoundaryClosure::TargetAndBody
        } else {
            SummaryBoundaryClosure::TargetOnly
        }
    })
}

pub(crate) fn matching_summaries_satisfy(
    matched: &ProcedureSummaryMatch,
    accepts: impl Fn(&CompiledProcedureSummary) -> bool,
) -> bool {
    if matched.applicability
        != crate::analyzer::semantic_model::ProcedureSummaryApplicability::Complete
    {
        return false;
    }
    match matched.disposition {
        SemanticModelMatchDisposition::Unique => {
            matches!(matched.records.as_slice(), [selected] if accepts(&selected.record) && crate::analyzer::semantic_model::compiled_summary_supports_flow_mapping(&selected.record, selected.actual_to_formal.as_deref()))
        }
        SemanticModelMatchDisposition::Conflict => {
            let Some((first, rest)) = matched.records.split_first() else {
                return false;
            };
            !rest.is_empty()
                && accepts(&first.record)
                && crate::analyzer::semantic_model::compiled_summary_supports_flow_mapping(
                    &first.record,
                    first.actual_to_formal.as_deref(),
                )
                && rest.iter().all(|other| {
                    crate::analyzer::semantic_model::compiled_summary_supports_flow_mapping(
                        &other.record,
                        other.actual_to_formal.as_deref(),
                    ) && accepts(&other.record)
                        && activated_procedure_summary_flow_claims_agree(other, first)
                })
        }
        SemanticModelMatchDisposition::Empty | SemanticModelMatchDisposition::Open(_) => false,
    }
}

/// The one boundary shape the JS/TS modeled-member discharge answers: the
/// exact resolver proved a receiver-bound external member (no workspace
/// candidate at all) and named it through one proven external boundary
/// (#3406).
pub(crate) fn js_ts_proven_external_member_boundary<'a>(
    call_language: SemanticLanguage,
    candidates: &[DispatchCandidate],
    boundaries: &'a [DispatchBoundary],
) -> Option<&'a UnmaterializedExternalTarget> {
    if !matches!(
        call_language.language(),
        Language::JavaScript | Language::TypeScript
    ) {
        return None;
    }
    proven_unmaterialized_external_boundary(candidates, boundaries)
        .filter(|target| target.has_receiver())
}

/// The exact Java, C# or PHP receiver-bound member shape whose complete,
/// override-covering summary closes the external target family. Instance
/// methods remain dynamically dispatchable unless the
/// authored summary makes that family claim; the resolver proof supplies the
/// identity and arity used here. None of these languages lets a workspace file
/// replace a declared method in place, so no mutation scan is needed, unlike
/// the JS/TS and Python closures. Java callers must additionally establish
/// complete workspace hierarchy coverage before using this shape to close a gap.
pub(crate) fn proven_external_member_boundary<'a>(
    call_language: SemanticLanguage,
    proof: Option<&ExactExternalCallProof>,
    candidates: &[DispatchCandidate],
    boundaries: &'a [DispatchBoundary],
) -> Option<&'a UnmaterializedExternalTarget> {
    let SemanticLanguage::Standard(language @ (Language::Java | Language::CSharp | Language::Php)) =
        call_language
    else {
        return None;
    };
    if !candidates.is_empty() {
        return None;
    }
    let proof =
        proof.filter(|proof| proof.call_application() == CallApplicationKind::BoundReceiver)?;
    let (expected_owner, expected_member) =
        split_canonical_qualified_callee(proof.canonical_callee(), language)?;
    let [boundary] = boundaries else {
        return None;
    };
    if !matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
        || !matches!(boundary.proof, ProofStatus::Proven)
    {
        return None;
    }
    boundary.unmaterialized_external_target().filter(|target| {
        target.language() == call_language
            && target.owner_fqn() == expected_owner
            && target.member() == expected_member
            && target.has_receiver()
            && target.arity() == proof.parameter_count()
    })
}

/// A supplied lookup has no resolver syntax session. Only a structurally
/// identified identifier receiver can use the ordinary one-level key.
fn js_ts_supplied_direct_receiver(analyzer: &dyn IAnalyzer, call: &CallSiteHandle) -> bool {
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
    let procedure = call.procedure();
    if !matches!(
        procedure.artifact().key().language().language(),
        Language::JavaScript | Language::TypeScript
    ) {
        return false;
    }
    let semantics = procedure.semantics();
    let Some(receiver) = semantics
        .call_site(call.id())
        .and_then(|site| site.receiver)
    else {
        return false;
    };
    let Some(identity) = semantics
        .value(receiver)
        .and_then(|value| semantics.source_mapping(value.source))
        .and_then(|mapping| mapping.ast_identity)
    else {
        return false;
    };
    let file = ProjectFile::new(
        analyzer.project().root().to_path_buf(),
        procedure.artifact().key().path().as_path(),
    );
    analyzer
        .structural_fact_providers()
        .into_iter()
        .filter_map(|provider| provider.structural_facts(&file))
        .any(|facts| {
            facts.source_identity() == identity.content()
                && facts
                    .nodes()
                    .get(identity.node_id() as usize)
                    .is_some_and(|node| node.kind == NormalizedKind::Identifier)
        })
}

/// Whether no workspace source can replace the member value a require or
/// namespace binding reads from `target`'s module before the call runs
/// (#3406).
///
/// The require-bound receiver resolution proves the receiver *is* the shared
/// module object, but JavaScript permits replacing an own member of that
/// object (`cp.execSync = fake`), and the member-minting route deliberately
/// leaves that question open. A reviewed complete summary closes the residual
/// dynamic-dispatch arm only while the member value at the call can still be
/// the module's own, so every JavaScript and TypeScript file in the workspace
/// is scanned for member writes and module-object escapes before the arm is
/// discharged. The scan runs once per discharged call and only after the
/// cheaper summary check has already selected the closure.
#[cfg(test)]
pub(crate) fn js_ts_module_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    target: &UnmaterializedExternalTarget,
    cancellation: &CancellationToken,
) -> bool {
    js_ts_module_member_mutation_free_key(
        analyzer,
        target.owner_fqn(),
        target.member(),
        cancellation,
    )
}

#[cfg(test)]
fn js_ts_module_member_mutation_free_key(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
) -> bool {
    js_ts_module_member_mutation_free_key_with_work(analyzer, owner, member, cancellation).0
}

fn js_ts_module_member_mutation_free_key_with_work(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
) -> (bool, usize) {
    use crate::analyzer::workspace_authority::{
        AuthorityInputs, WorkspaceAuthorityMemo, memo_attribution,
    };
    let (verdict, work) = WorkspaceAuthorityMemo::new(
        crate::analyzer::WorkspaceFactFamily::JsTsExternalModuleMemberMutation,
        (),
    )
    .read(
        &memo_attribution(analyzer),
        |_| js_ts_module_member_mutation_verdict_with_work(analyzer, owner, member, cancellation),
        |(verdict, _)| AuthorityInputs::Fact {
            language: Language::JavaScript,
            subject: crate::analyzer::FactSubject::NamedMember {
                owner: owner.into(),
                member: member.into(),
            },
            answer: verdict.digest(),
        },
    );
    (verdict.mutation_free(), work)
}

fn js_ts_module_member_closure_with_work(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    needs_nested: bool,
    cancellation: &CancellationToken,
) -> (bool, usize, Option<usize>) {
    let (base, base_work) =
        js_ts_module_member_mutation_free_key_with_work(analyzer, owner, member, cancellation);
    if !base || !needs_nested {
        return (base, base_work, None);
    }
    let (nested, nested_work) = js_ts_nested_module_member_mutation_free_key_with_work(
        analyzer,
        owner,
        member,
        cancellation,
    );
    (nested, base_work, Some(nested_work))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn js_ts_mutation_closure_for_test(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    needs_nested: bool,
) -> (bool, usize, Option<usize>) {
    js_ts_module_member_closure_with_work(
        analyzer,
        owner,
        member,
        needs_nested,
        &CancellationToken::default(),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModuleMemberMutationVerdict {
    Closed,
    MutationOrEscape,
    CoverageLimited,
    IncompleteSyntax { mutation_free: bool },
}

impl ModuleMemberMutationVerdict {
    fn mutation_free(self) -> bool {
        matches!(
            self,
            Self::Closed
                | Self::IncompleteSyntax {
                    mutation_free: true
                }
        )
    }

    fn digest(self) -> crate::analyzer::semantic::StableDigest {
        let mut digest = crate::analyzer::semantic::LengthDelimitedDigest::new(
            b"bifrost.js-ts-module-member-mutation.v1",
        );
        digest.push(match self {
            Self::Closed => b"closed",
            Self::MutationOrEscape => b"mutation-or-escape",
            Self::CoverageLimited => b"coverage-limited",
            Self::IncompleteSyntax {
                mutation_free: true,
            } => b"syntax-incomplete-unmutated",
            Self::IncompleteSyntax {
                mutation_free: false,
            } => b"syntax-incomplete-mutated",
        });
        digest.finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn js_ts_mutation_answer_for_test(
    analyzer: &dyn IAnalyzer,
) -> Option<crate::analyzer::semantic::StableDigest> {
    js_ts_module_member_mutation_answer(analyzer, "child_process", "execSync")
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn js_ts_mutation_answer_with_work_for_test(
    analyzer: &dyn IAnalyzer,
) -> (Option<crate::analyzer::semantic::StableDigest>, usize) {
    let (verdict, work) = js_ts_module_member_mutation_scan_with_work(
        analyzer,
        "child_process",
        "execSync",
        &CancellationToken::default(),
        brokk_bifrost_js_ts::syntax::module_mutation_facts::fold_base,
    );
    let digest = match verdict {
        ModuleMemberMutationVerdict::Closed | ModuleMemberMutationVerdict::MutationOrEscape => {
            Some(verdict.digest())
        }
        ModuleMemberMutationVerdict::CoverageLimited
        | ModuleMemberMutationVerdict::IncompleteSyntax { .. } => None,
    };
    (digest, work)
}

pub(crate) fn js_ts_module_member_mutation_answer(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
) -> Option<crate::analyzer::semantic::StableDigest> {
    let (verdict, _) = js_ts_module_member_mutation_scan_with_work(
        analyzer,
        owner,
        member,
        &CancellationToken::default(),
        brokk_bifrost_js_ts::syntax::module_mutation_facts::fold_base,
    );
    match verdict {
        ModuleMemberMutationVerdict::Closed | ModuleMemberMutationVerdict::MutationOrEscape => {
            Some(verdict.digest())
        }
        ModuleMemberMutationVerdict::CoverageLimited
        | ModuleMemberMutationVerdict::IncompleteSyntax { .. } => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum JsTsMutationPass {
    Base,
    Nested,
}

#[derive(Clone, Debug)]
pub(crate) struct JsTsMutationKey {
    pass: JsTsMutationPass,
    scope: crate::analyzer::mutation_memo::MutationScopeKey,
    view: Option<std::sync::Weak<crate::analyzer::multi_analyzer::WorkspaceBuildContext>>,
    owner: Box<str>,
}

impl PartialEq for JsTsMutationKey {
    fn eq(&self, other: &Self) -> bool {
        self.pass == other.pass
            && self.scope == other.scope
            && self.view.as_ref().map(std::sync::Weak::as_ptr)
                == other.view.as_ref().map(std::sync::Weak::as_ptr)
            && self.owner == other.owner
    }
}
impl Eq for JsTsMutationKey {}
impl std::hash::Hash for JsTsMutationKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.pass, state);
        std::hash::Hash::hash(&self.scope, state);
        std::hash::Hash::hash(&self.view.as_ref().map(std::sync::Weak::as_ptr), state);
        std::hash::Hash::hash(&self.owner, state);
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for JsTsMutationKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.owner.len()
            + brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&self.scope)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct JsTsMutationAnswer {
    verdict: ModuleMemberMutationVerdict,
    work: usize,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for JsTsMutationAnswer {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// The context is shared by ordinary clones and replaced by selected views.
/// A weak handle keeps the allocation identity unique without retaining the view.
#[derive(Clone, Debug)]
pub(crate) struct JsTsEpochKey {
    pass: JsTsMutationPass,
    scope: crate::analyzer::mutation_memo::MutationScopeKey,
    view: std::sync::Weak<crate::analyzer::multi_analyzer::WorkspaceBuildContext>,
    owner: Box<str>,
    member: Box<str>,
}

impl PartialEq for JsTsEpochKey {
    fn eq(&self, other: &Self) -> bool {
        self.pass == other.pass
            && self.scope == other.scope
            && self.view.ptr_eq(&other.view)
            && self.owner == other.owner
            && self.member == other.member
    }
}
impl Eq for JsTsEpochKey {}
impl std::hash::Hash for JsTsEpochKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.pass, state);
        std::hash::Hash::hash(&self.scope, state);
        std::hash::Hash::hash(&self.view.as_ptr(), state);
        std::hash::Hash::hash(&self.owner, state);
        std::hash::Hash::hash(&self.member, state);
    }
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for JsTsEpochKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.owner.len()
            + self.member.len()
            + brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&self.scope)
    }
}

pub(crate) struct JsTsMutationIndex {
    files: Vec<brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites>,
    source_unavailable: bool,
    fixed_walk_limit: bool,
    incomplete_syntax: bool,
    work: usize,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for JsTsMutationIndex {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.files.capacity()
                * std::mem::size_of::<brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites>()
            + self
                .files
                .iter()
                .map(|writes| writes.retained_heap_bytes())
                .sum::<usize>()
    }
}

brokk_bifrost_core::domain_memo_set! {
    struct JsTsMutationRequestMemo {
        indexes: brokk_bifrost_core::domain_memo::ReplayingRegion<JsTsMutationKey, crate::analyzer::mutation_memo::SharedPublished<JsTsMutationIndex>>
        ; test_only { fills: std::sync::atomic::AtomicUsize }
    }
}

impl JsTsMutationIndex {
    fn verdict(&self, member: &str) -> ModuleMemberMutationVerdict {
        use brokk_bifrost_js_ts::syntax::JsTsModuleMemberMutation;
        let mut mutated = false;
        let mut coverage_limited = self.source_unavailable;
        for writes in &self.files {
            match writes.mutation(member) {
                Some(JsTsModuleMemberMutation::Budget) => coverage_limited = true,
                Some(JsTsModuleMemberMutation::Write(_) | JsTsModuleMemberMutation::Escape(_)) => {
                    mutated = true
                }
                None => {}
            }
        }
        if coverage_limited {
            ModuleMemberMutationVerdict::CoverageLimited
        } else if self.incomplete_syntax {
            ModuleMemberMutationVerdict::IncompleteSyntax {
                mutation_free: !mutated,
            }
        } else if mutated {
            ModuleMemberMutationVerdict::MutationOrEscape
        } else {
            ModuleMemberMutationVerdict::Closed
        }
    }
}

#[cfg(test)]
thread_local! {
    static JS_TS_INVENTORY_COMPUTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static JS_TS_FAIL_SOURCE_ONCE: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
thread_local! { static JS_TS_MUTATION_SOURCE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_mutation_source_reads_for_test() -> usize {
    JS_TS_MUTATION_SOURCE_READS.with(|count| count.replace(0))
}

// Read persisted facts in bounded batches and fold in selected-file order.
fn js_ts_mutation_documents(
    analyzer: &dyn IAnalyzer,
    files: &std::collections::BTreeSet<ProjectFile>,
    cancellation: &CancellationToken,
    mut consume: impl FnMut(&brokk_bifrost_js_ts::syntax::module_mutation_facts::Document),
) -> Option<(bool, bool)> {
    use brokk_bifrost_js_ts::syntax::module_mutation_facts as facts;
    let mut reusable = true;
    let mut unavailable = false;
    let selected: Vec<_> = files
        .iter()
        .filter_map(|file| {
            let language = language_for_file(file);
            matches!(language, Language::JavaScript | Language::TypeScript).then(|| {
                (
                    file,
                    language,
                    analyzer
                        .mutation_fact_blob_key(file)
                        .map(|key| (key, LanguageDialect::for_path(language, file.rel_path()))),
                )
            })
        })
        .collect();
    let store = analyzer.analyzer_store_for_reads();
    let mut offset = 0;
    while offset < selected.len() {
        let end = (offset + 400).min(selected.len());
        let candidates = &selected[offset..end];
        let keys: Vec<_> = candidates
            .iter()
            .filter_map(|(_, _, key)| key.clone())
            .collect();
        let (consumed, cached): (usize, HashMap<_, _>) = match store {
            Some(store) => match store.module_member_mutation_facts(&keys) {
                Ok((consumed, rows)) => (consumed, rows.into_iter().collect()),
                Err(error) => {
                    analyzer.record_query_failure(error);
                    return None;
                }
            },
            None => (keys.len(), HashMap::default()),
        };
        let mut key_count = 0;
        let mut batch_len = 0;
        for (_, _, key) in candidates {
            if key.is_some() {
                if key_count == consumed {
                    break;
                }
                key_count += 1;
            }
            batch_len += 1;
        }
        assert!(
            batch_len > 0,
            "mutation fact reader must consume a requested key"
        );
        let batch = &candidates[..batch_len];
        offset += batch_len;
        for (file, language, key) in batch {
            if cancellation.is_cancelled() {
                return None;
            }
            let persisted = key.as_ref().and_then(|key| {
                cached
                    .get(key)
                    .filter(|_| analyzer.record_mutation_fact_read(file, &key.0))
                    .map(|row| (key, row))
            });
            let doc = if let Some((_key, json)) = persisted {
                match facts::decode_projection(json) {
                    Ok(doc) => doc,
                    Err(error) => {
                        analyzer.record_query_failure(crate::analyzer::store::StoreError::corrupt(
                            format!("invalid module-member mutation facts: {error}"),
                        ));
                        return None;
                    }
                }
            } else {
                #[cfg(test)]
                let injected_failure = JS_TS_FAIL_SOURCE_ONCE.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    if slot.as_deref() == Some(file.rel_path()) {
                        *slot = None;
                        true
                    } else {
                        false
                    }
                });
                #[cfg(not(test))]
                let injected_failure = false;
                #[cfg(any(test, feature = "test-support"))]
                JS_TS_MUTATION_SOURCE_READS.with(|count| count.set(count.get() + 1));
                let source = if injected_failure {
                    None
                } else {
                    analyzer
                        .selected_generation_source(file, None)
                        .ok()
                        .flatten()
                        .map(|(_, source)| source)
                };
                let Some(source) = source else {
                    unavailable = true;
                    reusable = false;
                    continue;
                };
                if key.as_ref().is_some_and(|key| key.0.oid != source.oid()) {
                    reusable = false;
                }
                let dialect = LanguageDialect::for_path(*language, file.rel_path());
                let Some(tree) =
                    brokk_bifrost_js_ts::parse::parse_mutation_tree(source.source(), dialect)
                else {
                    unavailable = true;
                    reusable = false;
                    continue;
                };
                let root = tree.root_node();
                let lexical = brokk_bifrost_js_ts::syntax::JsTsLexicalBindingIndex::build(
                    root,
                    source.source(),
                );
                let imports = brokk_bifrost_js_ts::syntax::compute_import_binder_for_root(
                    source.source(),
                    root,
                );
                brokk_bifrost_core::profile_count!("js_ts.module_mutation_facts.builds", 1);
                if brokk_bifrost_core::profiling::counters_enabled() {
                    brokk_bifrost_core::profile_count!(
                        "js_ts.module_mutation_facts.read_only_miss",
                        1
                    );
                }
                facts::extract(root, source.source(), &lexical, &imports)
            };
            consume(&doc);
            if cancellation.is_cancelled() {
                return None;
            }
        }
    }
    Some((unavailable, reusable))
}

// Only a live canonical source publication can receive a satellite.
fn eligible_mutation_sources(
    store: &crate::analyzer::store::AnalyzerStore,
    keys: &[crate::analyzer::store::BlobKey],
) -> Result<
    HashMap<crate::analyzer::store::BlobKey, crate::analyzer::store::SourcePublicationWitness>,
    crate::analyzer::store::StoreError,
> {
    Ok(store.source_publications(keys)?.into_iter().collect())
}

/// Cheap readiness probe; the shared build flight owns all extraction and writes.
pub(crate) fn js_ts_mutation_facts_missing(
    workspace: &crate::analyzer::WorkspaceAnalyzer,
    files: &[ProjectFile],
) -> Result<(bool, bool), crate::analyzer::store::StoreError> {
    let analyzer = workspace.analyzer();
    let Some(store) = analyzer.analyzer_store_for_reads() else {
        return Ok((false, false));
    };
    let mut seen = HashSet::default();
    let mut keys = Vec::new();
    let mut complete = true;
    let mut needs_build = false;
    for file in files {
        let language = language_for_file(file);
        if !matches!(language, Language::JavaScript | Language::TypeScript) {
            continue;
        }
        let Some(blob) = analyzer.mutation_fact_blob_key(file) else {
            complete = false;
            continue;
        };
        let key = (blob, LanguageDialect::for_path(language, file.rel_path()));
        if seen.insert(key.clone()) {
            keys.push(key);
        }
    }
    for chunk in keys.chunks(400) {
        let present: HashSet<_> = store
            .module_member_mutation_fact_keys(chunk)?
            .into_iter()
            .collect();
        let missing: Vec<_> = chunk
            .iter()
            .filter(|key| !present.contains(*key))
            .map(|key| key.0.clone())
            .collect();
        if !missing.is_empty() {
            complete = false;
            needs_build |= !eligible_mutation_sources(store.as_ref(), &missing)?.is_empty();
        }
    }
    Ok((needs_build, complete))
}

/// Called only from the semantic IR writable ensure, after its workspace write gate.
pub(crate) fn ensure_js_ts_mutation_facts(
    workspace: &crate::analyzer::WorkspaceAnalyzer,
    files: Vec<ProjectFile>,
    cancellation: &CancellationToken,
) -> Result<(), crate::analyzer::store::StoreError> {
    use brokk_bifrost_js_ts::syntax::module_mutation_facts as facts;
    let _total = crate::profiling::scope("mutation_ensure.total");
    let analyzer = workspace.analyzer();
    let Some(store) = analyzer.analyzer_store_for_reads() else {
        return Ok(());
    };
    let inventory_scope = crate::profiling::scope("mutation_ensure.inventory");
    let keys_scope = crate::profiling::scope("mutation_ensure.inventory.keys");
    let mut seen = HashSet::default();
    let selected: Vec<_> = files
        .iter()
        .filter_map(|file| {
            let language = language_for_file(file);
            if !matches!(language, Language::JavaScript | Language::TypeScript) {
                return None;
            }
            let key = (
                analyzer.mutation_fact_blob_key(file)?,
                LanguageDialect::for_path(language, file.rel_path()),
            );
            seen.insert(key.clone()).then_some((file, language, key))
        })
        .collect();
    drop(keys_scope);
    drop(inventory_scope);
    for batch in selected.chunks(400) {
        if cancellation.is_cancelled() {
            return Err(crate::analyzer::store::StoreError::cancelled(
                "mutation fact ensure cancelled",
            ));
        }
        let keys: Vec<_> = batch.iter().map(|(_, _, key)| key.clone()).collect();
        let missing_scope = crate::profiling::scope("mutation_ensure.missing_check");
        let cached: HashSet<_> = store
            .module_member_mutation_fact_keys(&keys)?
            .into_iter()
            .collect();
        let missing: Vec<_> = keys
            .into_iter()
            .filter(|key| !cached.contains(key))
            .collect();
        drop(missing_scope);
        if missing.is_empty() {
            continue;
        }
        let witness_scope = crate::profiling::scope("mutation_ensure.witnesses");
        let missing_blobs: Vec<_> = missing.iter().map(|key| key.0.clone()).collect();
        let witnesses = eligible_mutation_sources(store.as_ref(), &missing_blobs)?;
        drop(witness_scope);
        let mut publish = Vec::new();
        let mut publish_bytes = 0usize;
        for (file, _language, key) in batch {
            if cancellation.is_cancelled() {
                return Err(crate::analyzer::store::StoreError::cancelled(
                    "mutation fact ensure cancelled",
                ));
            }
            if !missing.contains(key) {
                continue;
            }
            let Some(witness) = witnesses.get(&key.0) else {
                continue;
            };
            let source_scope = crate::profiling::scope("mutation_ensure.source");
            let source_result = analyzer.selected_generation_source(file, None);
            drop(source_scope);
            let Ok(Some((_, source))) = source_result else {
                continue;
            };
            if source.oid() != key.0.oid {
                continue;
            }
            let extraction_scope = crate::profiling::scope("mutation_ensure.extract");
            let Some(tree) =
                brokk_bifrost_js_ts::parse::parse_mutation_tree(source.source(), key.1)
            else {
                continue;
            };
            let root = tree.root_node();
            let lexical =
                brokk_bifrost_js_ts::syntax::JsTsLexicalBindingIndex::build(root, source.source());
            let imports =
                brokk_bifrost_js_ts::syntax::compute_import_binder_for_root(source.source(), root);
            let document = facts::extract(root, source.source(), &lexical, &imports);
            if cancellation.is_cancelled() {
                return Err(crate::analyzer::store::StoreError::cancelled(
                    "mutation fact ensure cancelled",
                ));
            }
            let json = facts::encode_projection(&document).map_err(|error| {
                crate::analyzer::store::StoreError::new(format!(
                    "encoding module-member mutation facts: {error}"
                ))
            })?;
            drop(extraction_scope);
            publish_bytes = publish_bytes.saturating_add(json.len());
            publish.push((witness.clone(), key.1, json));
            if publish_bytes >= brokk_bifrost_resolution_api::store_api::MODULE_MUTATION_BATCH_BYTES
            {
                store.publish_module_member_mutation_facts(
                    std::mem::take(&mut publish),
                    cancellation,
                )?;
                publish_bytes = 0;
            }
        }
        if !publish.is_empty() {
            let _publication = crate::profiling::scope("mutation_ensure.publish");
            store.publish_module_member_mutation_facts(publish, cancellation)?;
        }
    }
    Ok(())
}

fn js_ts_request_mutation_verdict(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
) -> Result<Option<JsTsMutationAnswer>, ()> {
    js_ts_request_mutation_verdict_for(
        analyzer,
        owner,
        member,
        cancellation,
        JsTsMutationPass::Base,
    )
}

fn js_ts_request_mutation_verdict_for(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
    pass: JsTsMutationPass,
) -> Result<Option<JsTsMutationAnswer>, ()> {
    use crate::analyzer::mutation_memo::{Fill, published_js};

    let request_cancellation = analyzer.active_query_cancellation();
    let combined_cancellation = request_cancellation
        .as_ref()
        .map(|request| cancellation.combined_with(request));
    let memo_cancellation = combined_cancellation.as_ref().unwrap_or(cancellation);
    let request_cancelled = || {
        request_cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    };
    let stopped = || cancellation.is_cancelled() || request_cancelled();
    let cancelled = || {
        if request_cancelled() {
            analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
        }
        Err(())
    };
    if stopped() {
        return cancelled();
    }
    if brokk_bifrost_core::analyzer::project_reads::project_read_memo_replay_blocked() {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(caches) = analyzer.snapshot_caches() {
            caches.module_mutation_answers.record_bypass_for_test();
        }
        return Ok(None);
    }
    let Some(memo) = analyzer
        .owned_lookup_memo()
        .and_then(|registry| registry.memo::<JsTsMutationRequestMemo>())
    else {
        return Ok(None);
    };
    let generation = analyzer.project().analysis_generation();
    let epoch = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
    let scope = crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, || {
        analyzer.workspace_scope_read_key(&[Language::JavaScript, Language::TypeScript])
    })
    .0;
    let request_scope =
        crate::analyzer::mutation_memo::MutationScopeKey::new(analyzer, scope, epoch, generation);
    let view_context = (analyzer as &dyn std::any::Any)
        .downcast_ref::<crate::analyzer::multi_analyzer::MultiAnalyzer>()
        .and_then(|multi| multi.workspace_build_context());
    let key = JsTsMutationKey {
        pass,
        scope: request_scope.for_epoch(),
        view: view_context.as_ref().map(std::sync::Arc::downgrade),
        owner: owner.into(),
    };
    let answer_key = view_context.as_ref().map(|view| JsTsEpochKey {
        pass,
        scope: key.scope.clone(),
        view: std::sync::Arc::downgrade(view),
        owner: owner.into(),
        member: member.into(),
    });
    let epoch_cache = analyzer
        .snapshot_caches()
        .zip(answer_key.as_ref())
        .map(|(caches, _)| caches.module_mutation_answers.for_epoch(epoch));
    if !stopped()
        && let Some(hit) = epoch_cache
            .as_ref()
            .and_then(|cache| cache.get(answer_key.as_ref()?))
        && request_scope.is_current(
            analyzer,
            brokk_bifrost_core::analyzer::project::analyzer_input_epoch(),
        )
    {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(caches) = analyzer.snapshot_caches() {
            caches.module_mutation_answers.record_hit_for_test();
        }
        hit.replay();
        if stopped() {
            return cancelled();
        }
        return Ok(Some(hit.value));
    }
    let index = published_js(
        analyzer,
        &memo.indexes,
        key.clone(),
        generation,
        memo_cancellation,
        &stopped,
        || {
            #[cfg(test)]
            memo.fills
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut index = JsTsMutationIndex {
                files: Vec::new(),
                source_unavailable: false,
                fixed_walk_limit: false,
                incomplete_syntax: false,
                work: 0,
            };
            let Some(files) = crate::analyzer::i_analyzer::selected_generation_inventory(
                analyzer,
                &[Language::JavaScript, Language::TypeScript],
            ) else {
                index.source_unavailable = true;
                return Some(Fill {
                    value: index,
                    reusable: false,
                });
            };
            #[cfg(test)]
            JS_TS_INVENTORY_COMPUTATIONS.with(|count| count.set(count.get() + 1));
            let (source_unavailable, documents_reusable) = js_ts_mutation_documents(
                analyzer,
                &files.files,
                memo_cancellation,
                |document| {
                    let outcome = match pass {
                        JsTsMutationPass::Base => {
                            brokk_bifrost_js_ts::syntax::module_mutation_facts::fold_base(
                                document, owner,
                            )
                        }
                        JsTsMutationPass::Nested => {
                            brokk_bifrost_js_ts::syntax::module_mutation_facts::fold_nested(
                                document, owner,
                            )
                        }
                    };
                    index.incomplete_syntax |= document.coverage == brokk_bifrost_js_ts::syntax::module_mutation_facts::Coverage::IncompleteSyntax;
                    index.work = index.work.saturating_add(outcome.work_units);
                    index.fixed_walk_limit |= outcome.writes.exceeded_fixed_walk_limit();
                    index.files.push(outcome.writes);
                },
            )?;
            index.source_unavailable = source_unavailable;
            if stopped() {
                return None;
            }

            Some(Fill {
                value: index,
                reusable: files.reusable && documents_reusable,
            })
        },
    );
    let Some(index) = index else {
        return if stopped() { cancelled() } else { Ok(None) };
    };
    if stopped() {
        return cancelled();
    }
    if !request_scope.is_current(
        analyzer,
        brokk_bifrost_core::analyzer::project::analyzer_input_epoch(),
    ) {
        return Ok(None);
    }
    let answer = JsTsMutationAnswer {
        verdict: index.value.verdict(member),
        work: index.value.work,
    };
    if stopped() {
        return cancelled();
    }
    if let (Some(cache), Some(answer_key)) = (epoch_cache, answer_key)
        && index.is_complete()
        && index.has_js_ts_selected_inventories()
        && !index.value.source_unavailable
        && (index.value.fixed_walk_limit
            || !matches!(answer.verdict, ModuleMemberMutationVerdict::CoverageLimited))
    {
        cache.insert(answer_key.clone(), index.project(answer));
        if stopped() {
            cache.invalidate(&answer_key);
            return cancelled();
        }
    }
    if stopped() {
        return cancelled();
    }
    Ok(Some(answer))
}

#[cfg(test)]
fn js_ts_module_member_mutation_verdict(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
) -> ModuleMemberMutationVerdict {
    js_ts_module_member_mutation_verdict_with_work(analyzer, owner, member, cancellation).0
}

fn js_ts_module_member_mutation_verdict_with_work(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
) -> (ModuleMemberMutationVerdict, usize) {
    match js_ts_request_mutation_verdict(analyzer, owner, member, cancellation) {
        Ok(Some(answer)) => (answer.verdict, answer.work),
        Ok(None) => js_ts_module_member_mutation_scan_with_work(
            analyzer,
            owner,
            member,
            cancellation,
            brokk_bifrost_js_ts::syntax::module_mutation_facts::fold_base,
        ),
        Err(()) => (ModuleMemberMutationVerdict::CoverageLimited, 0),
    }
}

#[cfg(test)]
fn js_ts_nested_module_member_mutation_free_key(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
) -> bool {
    js_ts_nested_module_member_mutation_free_key_with_work(analyzer, owner, member, cancellation).0
}

fn js_ts_nested_module_member_mutation_free_key_with_work(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
) -> (bool, usize) {
    let (verdict, work) = match js_ts_request_mutation_verdict_for(
        analyzer,
        owner,
        member,
        cancellation,
        JsTsMutationPass::Nested,
    ) {
        Ok(Some(answer)) => (answer.verdict, answer.work),
        Ok(None) => js_ts_module_member_mutation_scan_with_work(
            analyzer,
            owner,
            member,
            cancellation,
            brokk_bifrost_js_ts::syntax::module_mutation_facts::fold_nested,
        ),
        Err(()) => (ModuleMemberMutationVerdict::CoverageLimited, 0),
    };
    (matches!(verdict, ModuleMemberMutationVerdict::Closed), work)
}

#[cfg(test)]
thread_local! {
    static JS_TS_DIRECT_MUTATION_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn js_ts_mutation_baseline_answer_for_test(
    analyzer: &dyn IAnalyzer,
) -> Option<crate::analyzer::semantic::StableDigest> {
    match js_ts_module_member_mutation_scan(
        analyzer,
        "child_process",
        "execSync",
        &CancellationToken::default(),
        brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites::collect,
    ) {
        verdict @ (ModuleMemberMutationVerdict::Closed
        | ModuleMemberMutationVerdict::MutationOrEscape) => Some(verdict.digest()),
        _ => None,
    }
}

#[cfg(any(test, feature = "test-support"))]
fn js_ts_module_member_mutation_scan(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
    collect: impl Fn(
        tree_sitter::Node<'_>,
        &str,
        &str,
    ) -> brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites,
) -> ModuleMemberMutationVerdict {
    #[cfg(test)]
    JS_TS_DIRECT_MUTATION_SCANS.with(|count| count.set(count.get() + 1));
    let request_cancellation = analyzer.active_query_cancellation();
    let request_cancelled = || {
        request_cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    };
    let stopped = || cancellation.is_cancelled() || request_cancelled();
    if stopped() {
        if request_cancelled() {
            analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
        }
        return ModuleMemberMutationVerdict::CoverageLimited;
    }
    let Some(files) = crate::analyzer::i_analyzer::selected_generation_inventory(
        analyzer,
        &[Language::JavaScript, Language::TypeScript],
    ) else {
        return ModuleMemberMutationVerdict::CoverageLimited;
    };

    let mut verdict = ModuleMemberMutationVerdict::Closed;
    let mut coverage_limited = false;
    let mut incomplete_syntax = false;
    if crate::analyzer::mutation_memo::walk_files(files.files.iter(), &stopped, |file| {
        let language = crate::analyzer::common::language_for_file(file);
        if !matches!(language, Language::JavaScript | Language::TypeScript) {
            return std::ops::ControlFlow::<()>::Continue(());
        }
        let Ok(Some((_, snapshot))) = analyzer.selected_generation_source(file, None) else {
            coverage_limited = true;
            return std::ops::ControlFlow::Continue(());
        };
        let source = snapshot.source();
        let Some(tree) = brokk_bifrost_js_ts::syntax::parse_js_ts_tree(file, source, language)
        else {
            coverage_limited = true;
            return std::ops::ControlFlow::Continue(());
        };
        incomplete_syntax |= tree.root_node().has_error();
        use brokk_bifrost_js_ts::syntax::JsTsModuleMemberMutation;
        match collect(tree.root_node(), source, owner).mutation(member) {
            Some(JsTsModuleMemberMutation::Budget) => coverage_limited = true,
            Some(JsTsModuleMemberMutation::Write(_) | JsTsModuleMemberMutation::Escape(_)) => {
                verdict = ModuleMemberMutationVerdict::MutationOrEscape;
            }
            None => {}
        }
        std::ops::ControlFlow::Continue(())
    })
    .is_none()
        || stopped()
    {
        if request_cancelled() {
            analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
        }
        return ModuleMemberMutationVerdict::CoverageLimited;
    }
    if coverage_limited {
        ModuleMemberMutationVerdict::CoverageLimited
    } else if incomplete_syntax {
        // Preserve the cold scanner's bool result while refusing to certify
        // reuse from an error-recovered tree.
        ModuleMemberMutationVerdict::IncompleteSyntax {
            mutation_free: verdict.mutation_free(),
        }
    } else {
        verdict
    }
}

fn js_ts_module_member_mutation_scan_with_work(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: &CancellationToken,
    fold: fn(
        &brokk_bifrost_js_ts::syntax::module_mutation_facts::Document,
        &str,
    ) -> brokk_bifrost_js_ts::syntax::module_mutation_facts::FoldOutcome,
) -> (ModuleMemberMutationVerdict, usize) {
    #[cfg(test)]
    JS_TS_DIRECT_MUTATION_SCANS.with(|count| count.set(count.get() + 1));
    let request_cancellation = analyzer.active_query_cancellation();
    let request_cancelled = || {
        request_cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    };
    let stopped = || cancellation.is_cancelled() || request_cancelled();
    if stopped() {
        if request_cancelled() {
            analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
        }
        return (ModuleMemberMutationVerdict::CoverageLimited, 0);
    }
    let Some(files) = crate::analyzer::i_analyzer::selected_generation_inventory(
        analyzer,
        &[Language::JavaScript, Language::TypeScript],
    ) else {
        return (ModuleMemberMutationVerdict::CoverageLimited, 0);
    };
    #[cfg(test)]
    JS_TS_INVENTORY_COMPUTATIONS.with(|count| count.set(count.get() + 1));
    let combined = request_cancellation
        .as_ref()
        .map(|request| cancellation.combined_with(request));
    let mut coverage_limited = false;
    let mut verdict = ModuleMemberMutationVerdict::Closed;
    let mut incomplete_syntax = false;
    let mut work = 0usize;
    let result = js_ts_mutation_documents(
        analyzer,
        &files.files,
        combined.as_ref().unwrap_or(cancellation),
        |document| {
            let outcome = fold(document, owner);
            incomplete_syntax |= document.coverage
                == brokk_bifrost_js_ts::syntax::module_mutation_facts::Coverage::IncompleteSyntax;
            work = work.saturating_add(outcome.work_units);
            use brokk_bifrost_js_ts::syntax::JsTsModuleMemberMutation;
            match outcome.writes.mutation(member) {
                Some(JsTsModuleMemberMutation::Budget) => coverage_limited = true,
                Some(JsTsModuleMemberMutation::Write(_) | JsTsModuleMemberMutation::Escape(_)) => {
                    verdict = ModuleMemberMutationVerdict::MutationOrEscape;
                }
                None => {}
            }
        },
    );
    if stopped() || result.is_none() {
        if request_cancelled() {
            analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
        }
        return (ModuleMemberMutationVerdict::CoverageLimited, work);
    }
    let (unavailable, _) = result.unwrap();
    coverage_limited |= unavailable;
    if stopped() {
        if request_cancelled() {
            analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::Cancelled);
        }
        return (ModuleMemberMutationVerdict::CoverageLimited, work);
    }
    let verdict = if coverage_limited {
        ModuleMemberMutationVerdict::CoverageLimited
    } else if incomplete_syntax {
        ModuleMemberMutationVerdict::IncompleteSyntax {
            mutation_free: verdict.mutation_free(),
        }
    } else {
        verdict
    };
    (verdict, work)
}

/// The one boundary shape the Python modeled-function discharge answers: the
/// exact resolver proved a receiverless external module function (no workspace
/// candidate at all) and named it through one proven external boundary.
///
/// The Python analogue of the JS/TS member shape above is simpler, because the
/// call has no receiver: `os.system(...)` names a member of an imported module
/// object, and the import binder is what proves the module. The replacement
/// hazard is the same one, and it is proven absent the same way.
pub(crate) fn python_proven_external_function_boundary<'a>(
    call_language: SemanticLanguage,
    candidates: &[DispatchCandidate],
    boundaries: &'a [DispatchBoundary],
) -> Option<&'a UnmaterializedExternalTarget> {
    if call_language.language() != Language::Python {
        return None;
    }
    proven_unmaterialized_external_boundary(candidates, boundaries)
        .filter(|target| !target.has_receiver())
}

pub(crate) fn proven_unmaterialized_external_boundary<'a>(
    candidates: &[DispatchCandidate],
    boundaries: &'a [DispatchBoundary],
) -> Option<&'a UnmaterializedExternalTarget> {
    if !candidates.is_empty() {
        return None;
    }
    let [boundary] = boundaries else {
        return None;
    };
    if !matches!(boundary.kind, DispatchBoundaryKind::External(Some(_)))
        || !matches!(boundary.proof, ProofStatus::Proven)
    {
        return None;
    }
    boundary.unmaterialized_external_target()
}

/// Recheck every exhaustive Python external receiver hint before closing its
/// dispatch. Exact result claims must prove a stable local origin; each hinted
/// method must still be complete and selected by C3 for its exact class.
pub(crate) fn python_exact_external_receiver_hints(
    oracle: &WorkspaceSemanticOracle<'_>,
    call_language: SemanticLanguage,
    semantic_call: &SemanticCallSite,
    hint_set: &crate::analyzer::semantic::DispatchHintSet,
) -> Option<Vec<crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity>> {
    if call_language.language() != Language::Python
        || semantic_call.receiver.is_none()
        || !hint_set.exhaustive()
    {
        return None;
    }
    let hints = hint_set.hints();
    let [_, ..] = hints else {
        return None;
    };
    let proven = hint_set.proof() == DispatchHintProof::Proven;
    let constructor_origin = proven
        && hints
            .iter()
            .all(|hint| hint.origin().kind == SourceSiteKind::ConstructorCall);
    let exact_result_origin = proven
        && hints.iter().all(|hint| {
            matches!(
                hint.origin().kind,
                SourceSiteKind::ExactCallResult | SourceSiteKind::ExactAccessResult
            )
        });
    if !constructor_origin && !exact_result_origin {
        return None;
    }
    let overlay = oracle.semantic_model_overlay()?;
    let mut identities = Vec::with_capacity(hints.len());
    for hint in hints {
        let crate::analyzer::semantic::ClassIdentity::External {
            symbol_id: receiver_class_id,
            ..
        } = hint.receiver_class()
        else {
            return None;
        };
        let crate::analyzer::semantic::MemberDeclaration::External(declaration) =
            hint.declaration()
        else {
            return None;
        };
        let [member_id] = declaration.symbol_ids() else {
            return None;
        };
        let matched = overlay.symbols_with_id_for(member_id, "python");
        if matches!(
            matched.disposition,
            crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        let [member] = matched.records.as_slice() else {
            return None;
        };
        if member.id != member_id.as_ref()
            || member.kind != SemanticModelSymbolKind::Method
            || !member.has_receiver()
            || member.language != Language::Python.config_label()
            || member.provenance.ambiguous
            || !member.has_complete_callable_shape_evidence()
            || member.structured_signature().is_none()
        {
            return None;
        }
        let selected = language_support_for_hook(Language::Python, "external_member_declaration")?
            .external_member_declaration(&overlay, receiver_class_id, &member.name)?;
        if selected.id != member.id {
            return None;
        }
        let owner_id = member.owner_id.as_deref()?;
        let owners = overlay.symbols_with_id_for(owner_id, "python");
        if matches!(
            owners.disposition,
            crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        let [owner] = owners.records.as_slice() else {
            return None;
        };
        if owner.kind != SemanticModelSymbolKind::Class
            || owner.language != Language::Python.config_label()
            || owner.provenance.ambiguous
        {
            return None;
        }
        identities.push(
            crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
                Language::Python,
                owner.qualified_name.clone(),
                member.name.clone(),
            ),
        );
    }
    identities.sort_unstable();
    identities.dedup();
    Some(identities)
}

pub(crate) struct PythonExternalClassCall {
    pub(crate) closes_body: bool,
    identity: crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
    target: UnmaterializedExternalTarget,
}

/// Resolve an external Python class call to its exact initializer when one
/// complete active summary applies. Otherwise, an exact class or factory
/// result with no applicable summary is a resolved no-flow constructor.
pub(crate) fn python_external_class_result_call(
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    call_language: SemanticLanguage,
    candidates: &[DispatchCandidate],
    boundaries: &[DispatchBoundary],
    semantic_call: &SemanticCallSite,
    constructor: &mut ExternalClassCallResolver<'_>,
) -> Option<PythonExternalClassCall> {
    if call_language.language() != Language::Python || !candidates.is_empty() {
        return None;
    }
    let [boundary] = boundaries else {
        return None;
    };
    let exact_external_boundary = matches!(boundary.kind, DispatchBoundaryKind::External(_))
        && boundary.proof == ProofStatus::Proven;
    let direct_constructor_class = if exact_external_boundary {
        None
    } else {
        constructor(oracle.workspace, procedure, semantic_call)
    };
    let (owner_fqn, member) = if exact_external_boundary {
        if let Some(identity) = boundary.external_callee_identity.as_ref() {
            if identity.language() != Language::Python {
                return None;
            }
            (
                identity.owner_fqn().to_owned(),
                identity.member().to_owned(),
            )
        } else {
            let target = boundary.unmaterialized_external_target()?;
            if target.language().language() != Language::Python
                || !target.has_resolver_owned_call_shape()
                || target.has_receiver()
            {
                return None;
            }
            (target.owner_fqn().to_owned(), target.member().to_owned())
        }
    } else {
        let class = direct_constructor_class.as_ref()?;
        split_canonical_qualified_callee(class.qualified_name(), Language::Python)?
    };
    let arity = u32::try_from(semantic_call.arguments.len()).ok()?;
    let canonical = format!("{owner_fqn}.{member}");
    let overlay = oracle.semantic_model_overlay()?;
    let exact_records = overlay
        .python_symbols_named(&canonical)
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.qualified_name == canonical
                && symbol.language == Language::Python.config_label()
                && !symbol.provenance.ambiguous
        })
        .collect::<Vec<_>>();
    let expected_constructor_class_id =
        direct_constructor_class
            .as_ref()
            .and_then(|class| match class {
                crate::analyzer::semantic::ClassIdentity::External { symbol_id, .. } => {
                    Some(symbol_id.as_ref())
                }
                crate::analyzer::semantic::ClassIdentity::Workspace(_)
                | crate::analyzer::semantic::ClassIdentity::Intrinsic { .. } => None,
            });
    let direct_class = match exact_records.as_slice() {
        [class]
            if class.kind == SemanticModelSymbolKind::Class
                && class.owner_id.is_none()
                && expected_constructor_class_id.is_none_or(|symbol_id| class.id == symbol_id) =>
        {
            Some(std::sync::Arc::clone(class))
        }
        _ => None,
    };
    let function_records = exact_records
        .iter()
        .filter(|&symbol| {
            symbol.kind == SemanticModelSymbolKind::Function
                && !symbol.has_receiver()
                && symbol.has_complete_callable_shape_evidence()
                && symbol.structured_signature().is_some()
        })
        .cloned()
        .collect::<Vec<_>>();
    let modeled_factory_result = function_records.len() == 1
        && function_records.len() == exact_records.len()
        && python_model_function_returns_one_exact_class(&overlay, &function_records).is_some();
    let class = direct_class
        .clone()
        .filter(|_| exact_records.len() == 1)
        .or_else(|| {
            modeled_factory_result.then(|| {
                python_model_function_returns_one_exact_class(&overlay, &function_records)
                    .expect("the exact modeled factory return was checked above")
            })
        })?;

    let active = oracle.active_semantic_models()?;
    let call_summary = active.procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
        LanguageDialect::from(Language::Python).semantic_pack_label(),
        &owner_fqn,
        &member,
        false,
        arity,
    ));
    if call_summary.applicability != ProcedureSummaryApplicability::Complete
        || call_summary.disposition != SemanticModelMatchDisposition::Empty
    {
        return None;
    }
    let initializer_target = match direct_class {
        Some(_) => {
            let initializer_declaration =
                language_support_for_hook(Language::Python, "external_member_declaration")?
                    .external_member_declaration(&overlay, &class.id, "__init__");
            match initializer_declaration {
                Some(initializer) => {
                    let signature = initializer.structured_signature()?;
                    let owner_id = initializer.owner_id.as_deref()?;
                    let declaring_owner = overlay.symbols_with_id_for(owner_id, "python");
                    if matches!(
                        declaring_owner.disposition,
                        crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
                    ) {
                        return None;
                    }
                    let [declaring_owner] = declaring_owner.records.as_slice() else {
                        return None;
                    };
                    if declaring_owner.kind != SemanticModelSymbolKind::Class
                        || declaring_owner.language != Language::Python.config_label()
                        || declaring_owner.provenance.ambiguous
                        || initializer.provenance.pack_id != class.provenance.pack_id
                    {
                        return None;
                    }
                    let formals = python_external_model_formals(signature);
                    let target = UnmaterializedExternalTarget::new_modeled(
                        declaring_owner.qualified_name.as_str(),
                        "__init__",
                        call_language,
                        arity,
                        true,
                    )?;
                    let target = target.with_python_artifact_selection_from(
                        boundary.unmaterialized_external_target(),
                        &semantic_call.arguments,
                        &formals,
                    );
                    let target = target?;
                    let target = if declaring_owner.id != class.id {
                        target.with_python_constructor_class(class.qualified_name.as_str())?
                    } else {
                        target
                    };
                    let artifact_selection =
                        python_external_class_artifact_selection(active, &class);
                    let target = if target.selected_python_artifact().is_some() {
                        target
                    } else if let Some((evidence, manifest)) = artifact_selection {
                        let selected = target.with_python_artifact_selection(
                            &evidence,
                            &manifest,
                            &semantic_call.arguments,
                            &formals,
                        );
                        selected?
                    } else {
                        target
                    };
                    let summary = oracle.admitted_external_procedure_summaries(&target)?;
                    let closes_body = python_initializer_summary_closes_body(&summary)?;
                    Some((target, closes_body))
                }
                None => None,
            }
        }
        None => None,
    };
    let (target, closes_body) = if let Some(target) = initializer_target {
        target
    } else if let Some(target) = boundary.unmaterialized_external_target() {
        if target.language() != call_language
            || target.owner_fqn() != owner_fqn
            || target.member() != member
            || target.has_receiver()
            || target.arity() != arity
        {
            return None;
        }
        (target.clone(), true)
    } else {
        (
            modeled_unmaterialized_external(&owner_fqn, &member, call_language, arity, false)?,
            true,
        )
    };
    let identity = crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
        Language::Python,
        owner_fqn.to_owned(),
        member.to_owned(),
    );
    Some(PythonExternalClassCall {
        identity,
        target,
        closes_body,
    })
}

pub(crate) fn python_initializer_summary_closes_body(
    summary: &ProcedureSummaryMatch,
) -> Option<bool> {
    if summary.applicability != ProcedureSummaryApplicability::Complete {
        return None;
    }
    match summary.disposition {
        SemanticModelMatchDisposition::Empty => Some(true),
        SemanticModelMatchDisposition::Unique => match summary.records.as_slice() {
            [selected]
                if crate::analyzer::semantic_model::compiled_summary_supports_flow_mapping(
                    &selected.record,
                    selected.actual_to_formal.as_deref(),
                ) =>
            {
                Some(
                    selected.record.completeness == Completeness::Complete
                        && !compiled_summary_has_callee_dependencies(&selected.record),
                )
            }
            _ => None,
        },
        SemanticModelMatchDisposition::Conflict | SemanticModelMatchDisposition::Open(_) => None,
    }
}

pub(crate) fn python_external_class_artifact_selection(
    active: &crate::analyzer::semantic_model::ResolvedActiveSemanticModels,
    class: &crate::analyzer::semantic_model::SemanticModelSymbol,
) -> Option<(
    crate::analyzer::semantic_model::SemanticModelActivationEvidence,
    String,
)> {
    let shards = active.shards();
    let mut selections = shards
        .iter()
        .filter(|shard| {
            shard.manifest.pack_id == class.provenance.pack_id
                && shard.manifest.semantic_sha256 == class.provenance.pack_digest
                && shard.source_id == class.provenance.activation.source_id
        })
        .flat_map(|shard| {
            shard.matching_evidence.iter().filter_map(move |evidence| {
                (evidence.language == "python"
                    && evidence.ecosystem == "python"
                    && evidence
                        .package
                        .as_ref()
                        .is_some_and(|package| package.name.starts_with("pkg:pypi/"))
                    && !evidence.verified_raw_artifacts.is_empty())
                .then_some((evidence, shard.manifest.content_sha256.as_str()))
            })
        })
        .collect::<Vec<_>>();
    selections.sort_unstable();
    selections.dedup();
    let [(evidence, manifest)] = selections.as_slice() else {
        return None;
    };
    Some(((*evidence).clone(), (*manifest).to_owned()))
}

pub(crate) fn python_model_function_returns_one_exact_class(
    overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
    records: &[Arc<crate::analyzer::semantic_model::SemanticModelSymbol>],
) -> Option<Arc<crate::analyzer::semantic_model::SemanticModelSymbol>> {
    let mut classes = records.iter().map(|record| {
        let returns = record.structured_signature()?.returns.as_ref()?;
        let candidates = match returns {
            TypeRef::Named {
                name,
                arguments,
                nullable: false,
            } if arguments.is_empty() => overlay
                .python_symbols_named(name)
                .records
                .into_iter()
                .filter(|symbol| symbol.qualified_name == *name)
                .collect::<Vec<_>>(),
            TypeRef::Declared {
                id,
                arguments,
                nullable: false,
            } if arguments.is_empty() => overlay.symbols_with_id_for(id, "python").records,
            _ => return None,
        };
        match candidates.as_slice() {
            [class]
                if class.kind == SemanticModelSymbolKind::Class
                    && class.language == Language::Python.config_label()
                    && class.owner_id.is_none()
                    && !class.provenance.ambiguous
                    && class.provenance.completeness == SemanticModelCompleteness::Complete =>
            {
                Some(std::sync::Arc::clone(class))
            }
            _ => None,
        }
    });
    let class = classes.next()??;
    classes
        .all(|candidate| candidate.is_some_and(|candidate| candidate.id == class.id))
        .then_some(class)
}

/// Whether no workspace Python source can replace the member an import binding
/// reads from `target`'s module before the call runs.
///
/// Python permits replacing an attribute of a shared module object
/// (`os.system = fake`), and the member-minting route deliberately leaves that
/// question open. A reviewed complete summary closes the call only while the
/// member value at the call can still be the module's own, so every Python file
/// in the workspace is scanned for member writes and module-object escapes
/// before the boundary is upgraded. The scan runs once per discharged call and
/// only after the cheaper summary check has already selected the closure.
pub(crate) fn python_module_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    target: &UnmaterializedExternalTarget,
    request: &SemanticRequest<'_>,
) -> bool {
    python_workspace_module_member_mutation_free(
        analyzer,
        target.owner_fqn(),
        target.member(),
        usize::MAX,
        &|| !request.cancellation.is_cancelled(),
    )
    .unwrap_or(false)
}

/// Scan the current Python workspace for writes through aliases of one module.
///
/// This is the shared implementation for semantic-model module members and
/// Python's proven module-global initializer reads. `None` means the caller's
/// bounded query stopped; a completed but unprovable workspace returns
/// `Some(false)` and is safe to memoize as an open answer.
///
/// `keep_going` is a free stop check and must not charge work: the scan
/// bounds its own work by the selected Python inventory and `max_nodes`.
#[doc(hidden)]
pub fn python_workspace_module_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    module: &str,
    member: &str,
    max_nodes: usize,
    keep_going: &dyn Fn() -> bool,
) -> Option<bool> {
    crate::analyzer::workspace_authority::record_workspace_authority_read(
        analyzer,
        crate::analyzer::WorkspaceFactFamily::PythonExternalModuleMemberMutation,
        crate::analyzer::workspace_authority::AuthorityInputs::SourceOf(&[Language::Python]),
    );
    if let Some(ledger) = crate::analyzer::i_analyzer::innermost_read_ledger() {
        debug_assert!(
            ledger
                .keys()
                .contains(&analyzer.workspace_scope_read_key(&[Language::Python])),
            "every Python module-member mutation scan names its workspace inputs"
        );
    }

    language_support_for_hook(Language::Python, "workspace_module_member_mutation_free")?
        .workspace_module_member_mutation_free(analyzer, module, member, max_nodes, keep_going)
}

/// Whether a low-level external boundary is only a syntax-derived placeholder
/// for a receiver whose concrete type the resolver did not know.
///
/// A complete type-flow hint may refine this arm because none of its external
/// identity, target, or call shape came from the language resolver. Exact and
/// resolver-owned arms must remain; the caller separately excludes targets
/// selected by the active semantic-model snapshot.
#[doc(hidden)]
pub fn heuristic_external_boundary_without_resolver_authority(boundary: &DispatchBoundary) -> bool {
    matches!(
        (&boundary.kind, boundary.unmaterialized_external_target()),
        (DispatchBoundaryKind::External(Some(locator)), Some(target))
            if locator == target.locator()
                && target.language() == SemanticLanguage::Standard(Language::Python)
                && !target.has_resolver_owned_call_shape()
                && target.normalized_static_owner().is_none()
                && boundary.external_callee_identity().is_none()
                && boundary.exact_external_target().is_none()
    )
}

/// The proof names the definition-lookup diagnostic kinds behind `status`, so
/// an incomplete consumer can say which lookup outcome left the call unresolved
/// (#4823).
pub(crate) fn unresolved_dispatch_boundary(
    status: DefinitionLookupStatus,
    lookup_diagnostic_kinds: &[Box<str>],
) -> DispatchBoundary {
    let proof = if lookup_diagnostic_kinds.is_empty() {
        format!("exact dispatch status is {}", status.as_str())
    } else {
        format!(
            "exact dispatch status is {}; definition lookup diagnostics: {lookup_diagnostic_kinds:?}",
            status.as_str()
        )
    };
    DispatchBoundary {
        executed_external_target: None,
        from_import_boundary: false,
        kind: DispatchBoundaryKind::Unresolved,
        external_callee_identity: None,
        exact_external_target: None,
        unmaterialized_external_target: None,
        proof: ProofStatus::Unproven(proof.into()),
        completeness: EvidenceCompleteness::Partial(
            "no materialized workspace target is available".into(),
        ),
        partial_cause: receiver_prefix_bound_cause(lookup_diagnostic_kinds),
        provenance: Box::new([]),
    }
}

/// The Python receiver-prefix content bound is a typed cause whenever the
/// definition lookup that left a boundary open reported it.
fn receiver_prefix_bound_cause(
    lookup_diagnostic_kinds: &[Box<str>],
) -> Option<DispatchBoundaryPartialCause> {
    use brokk_bifrost_core::analyzer::query_read_incomplete::PYTHON_RECEIVER_PREFIX_BOUND_REASON;
    lookup_diagnostic_kinds
        .iter()
        .any(|kind| kind.as_ref() == PYTHON_RECEIVER_PREFIX_BOUND_REASON)
        .then_some(DispatchBoundaryPartialCause::ReceiverPrefixBound)
}

/// Build the canonical identity for a fully-qualified external callee that never
/// materializes to a workspace or classpath artifact (#1978).
///
/// Only fully-qualified callees are in scope: the owner must be a multi-segment
/// path present verbatim in the callee text, written with the separator the
/// language uses (`java.net.URLDecoder.decode`, `std::str::from_utf8`). The
/// owner is published dot-joined whatever the source separator was, because
/// that is the spelling authored summaries are indexed under (#2596).
///
/// Instance-method transforms whose owner needs type resolution (`s.trim()`)
/// are deliberately excluded; they need type resolution this cut does not
/// perform. An import-qualified call (`URLDecoder.decode`, `Path::new`) reaches
/// here already expanded when its language could prove the expansion from its
/// import binders, and is otherwise excluded for the same reason.
///
/// A language whose external surface is spelled with single-segment owners
/// (`JSON.parse`, `path.join`) opts out of the multi-segment requirement
/// through [`brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge::publishes_single_segment_external_owners`]
/// (#2598). The owner such a callee arrives with has already been decided by
/// the classification stage, which is the only place that holds the call site's
/// file and can tell a runtime global from a parameter of the enclosing
/// procedure. Keeping the requirement for every other language is what stops a
/// Java `URLDecoder.decode` from minting under a bare class name that import
/// resolution should have expanded.
///
/// Go is another reviewed single-segment case. Its exact resolver replaces a
/// source alias such as `files.Open` with the structured canonical import path
/// `os.Open` before classification. JS/TS direct named imports likewise arrive
/// with the module specifier and imported symbol proven by the import binder,
/// even though the source call itself is bare. Any resolver-owned exact proof
/// may carry a single-segment owner: Python's explicit import binder proves
/// `subprocess.run` without treating that spelling as a global API.
#[doc(hidden)]
pub fn synthetic_unmaterialized_external(
    callee_text: &str,
    language: SemanticLanguage,
    semantic_call: &SemanticCallSite,
    exact_external_call: Option<&ExactExternalCallProof>,
    normalized_static_owner: Option<&str>,
    resolver_declaring_language: Option<Language>,
) -> Option<UnmaterializedExternalTarget> {
    let defining_callee = exact_external_call
        .filter(|proof| {
            language == SemanticLanguage::Standard(Language::Python)
                && proof.call_application() == CallApplicationKind::PackageFunction
        })
        .map(ExactExternalCallProof::canonical_callee)
        .unwrap_or(callee_text);
    let (owner_fqn, member) =
        split_canonical_qualified_callee(defining_callee, language.language())?;
    let canonical_go_import = language == SemanticLanguage::Standard(Language::Go);
    let resolver_owned_identity =
        exact_external_call.is_some_and(|proof| proof.canonical_callee() == defining_callee);
    if !owner_fqn.contains('.')
        && !canonical_go_import
        && !resolver_owned_identity
        && !crate::analyzer::languages::language_knowledge(language.language())
            .is_some_and(|support| support.publishes_single_segment_external_owners())
    {
        return None;
    }
    let normalized_static_owner = normalized_static_owner.map(Box::<str>::from);
    let (arity, has_receiver, resolver_owned_call_shape) = match exact_external_call {
        Some(proof) if proof.canonical_callee() == defining_callee => {
            match proof.call_application() {
                CallApplicationKind::PackageFunction
                | CallApplicationKind::BoundReceiver
                | CallApplicationKind::ExtensionArgument => {}
                CallApplicationKind::ReceiverBindingUnknown | CallApplicationKind::Unknown => {
                    return None;
                }
            }
            (proof.parameter_count(), proof.has_receiver(), true)
        }
        Some(_) => return None,
        None if language == SemanticLanguage::Standard(Language::Go) => return None,
        None => (
            u32::try_from(semantic_call.arguments.len()).ok()?,
            crate::analyzer::semantic::normalized_external_has_receiver(
                semantic_call.receiver.is_some(),
                language,
                &owner_fqn,
                normalized_static_owner.as_deref(),
            ),
            false,
        ),
    };
    let anchor = zero_source_anchor();
    // Ruby's two receiver-bearing domains need distinct synthetic procedure
    // identities, while the target keeps the actual owner and member names.
    let ruby_is_static = exact_external_call.and_then(ExactExternalCallProof::ruby_is_static);
    let locator_owner = match ruby_is_static {
        Some(true) => format!("{owner_fqn}::"),
        Some(false) => format!("{owner_fqn}#"),
        None => owner_fqn.clone(),
    };
    let owner_segment =
        DeclarationSegment::named(DeclarationSegmentKind::Type, locator_owner, anchor, 0).ok()?;
    // Arity and receiver shape enter the synthetic declaration, so the locator
    // distinguishes different-arity overloads of one `owner.member`. Same-arity
    // overloads that differ only by parameter type cannot be told apart for an
    // unmaterialized callee, whose parameter types are unrecoverable.
    let member_kind = if has_receiver {
        DeclarationSegmentKind::Method
    } else {
        DeclarationSegmentKind::Function
    };
    let member_segment =
        DeclarationSegment::named(member_kind, member.clone(), anchor, arity).ok()?;
    let declaration = DeclarationLocator::new(vec![owner_segment, member_segment]).ok()?;
    // The callee is declared outside the calling artifact, so it carries the
    // dialect of its declaration. A `.c` translation unit is a `cpp-c`
    // artifact, but everything it calls outside the workspace is declared in
    // a header, which keeps the C++ interpretation
    // (`LanguageDialect::for_path`) and the `cpp` label the header pack
    // publishes under. That is also the label `modeled_procedure_key_for_unit`
    // gives a `.c` workspace function, so a C procedure key has one label
    // whichever side of the boundary its callee is on (#3535).
    // A resolver that selected the callee itself also names the language
    // that declares it: a Kotlin call to a JDK method calls a Java method.
    let declaring_language = match (resolver_declaring_language, language) {
        (Some(declaring), _)
            if resolver_owned_call_shape
                || matches!(
                    (declaring, language),
                    (
                        Language::Java,
                        SemanticLanguage::Standard(Language::Scala | Language::Kotlin)
                    )
                ) =>
        {
            debug_assert!(crate::analyzer::languages::calls_external_declarations_of(
                language.language(),
                declaring
            ));
            SemanticLanguage::Standard(declaring)
        }
        (_, SemanticLanguage::CppC) => SemanticLanguage::Standard(Language::Cpp),
        (_, other) => other,
    };
    let locator = SemanticLocator::new(
        unmaterialized_external_mount(),
        unmaterialized_external_path(),
        declaring_language,
        declaration,
        SemanticRole::Procedure,
        anchor,
    );
    let target = if resolver_owned_call_shape {
        UnmaterializedExternalTarget::new_for_resolver_owned_call(
            owner_fqn,
            member,
            arity,
            has_receiver,
            exact_external_call
                .and_then(ExactExternalCallProof::source_jdk_artifact)
                .cloned(),
            locator,
        )
    } else {
        UnmaterializedExternalTarget::new_with_normalized_static_owner(
            owner_fqn,
            member,
            arity,
            has_receiver,
            normalized_static_owner,
            locator,
        )
    };
    let mut target = target.with_call_arguments(&semantic_call.arguments);
    target.ruby_is_static = ruby_is_static;
    // A Rust declaration-only proof identifies the callable for navigation,
    // but does not identify the body needed to bind its authored summary:
    // a selection that stopped at an unjoined trait item, or any receiverless
    // open proof (a receiverless summary cannot carry a covers_overrides
    // claim). An ordinary open receiver call, such as through a trait object
    // or a type parameter, keeps the covers_overrides gate.
    if language == SemanticLanguage::Standard(Language::Rust)
        && exact_external_call.is_some_and(ExactExternalCallProof::selects_declaration_only)
    {
        target = target.with_target_identity_only();
    }
    target.implicit_receiver = exact_external_call.is_some_and(|proof| {
        resolver_owned_call_shape && proof.has_receiver() && proof.implicit_receiver
    });
    if exact_external_call.is_some_and(|proof| {
        proof.canonical_callee() == defining_callee
            && proof.call_application() == CallApplicationKind::ExtensionArgument
    }) {
        target.bind_receiver_as_first_formal();
    }
    target.selected_external_descriptor = exact_external_call
        .and_then(ExactExternalCallProof::external_member_identity)
        .cloned();
    target.declaration_is_abstract =
        exact_external_call.and_then(|proof| proof.declaration_is_abstract);
    target.type_argument_bindings =
        exact_external_call.and_then(|proof| proof.type_argument_bindings.clone());
    target.unadmitted_receiver_deref =
        exact_external_call.is_some_and(|proof| proof.unadmitted_receiver_deref);
    target.receiver_adjustments = exact_external_call
        .map(|proof| proof.receiver_adjustments.clone())
        .unwrap_or_default();
    if let Some(proof) =
        exact_external_call.filter(|proof| proof.python_runtime_artifact().is_some())
    {
        target.with_selected_python_artifact(proof, &semantic_call.arguments)
    } else {
        Some(target)
    }
}

pub(crate) fn modeled_unmaterialized_external(
    owner_fqn: &str,
    member: &str,
    language: SemanticLanguage,
    arity: u32,
    has_receiver: bool,
) -> Option<UnmaterializedExternalTarget> {
    let anchor = zero_source_anchor();
    let owner_segment = DeclarationSegment::named(
        DeclarationSegmentKind::Type,
        owner_fqn.to_owned(),
        anchor,
        0,
    )
    .ok()?;
    let member_kind = if has_receiver {
        DeclarationSegmentKind::Method
    } else {
        DeclarationSegmentKind::Function
    };
    let member_segment =
        DeclarationSegment::named(member_kind, member.to_owned(), anchor, arity).ok()?;
    let declaration = DeclarationLocator::new(vec![owner_segment, member_segment]).ok()?;
    let locator = SemanticLocator::new(
        unmaterialized_external_mount(),
        unmaterialized_external_path(),
        language,
        declaration,
        SemanticRole::Procedure,
        anchor,
    );
    Some(
        UnmaterializedExternalTarget::new_with_normalized_static_owner(
            owner_fqn.to_owned(),
            member.to_owned(),
            arity,
            has_receiver,
            None,
            locator,
        ),
    )
}

pub(crate) fn truncated_dispatch_boundary() -> DispatchBoundary {
    DispatchBoundary {
        executed_external_target: None,
        from_import_boundary: false,
        kind: DispatchBoundaryKind::Truncated,
        external_callee_identity: None,
        exact_external_target: None,
        unmaterialized_external_target: None,
        proof: ProofStatus::Unproven("dispatch candidate set was truncated".into()),
        completeness: EvidenceCompleteness::Partial(
            "not every dispatch candidate was retained".into(),
        ),
        partial_cause: None,
        provenance: Box::new([]),
    }
}

#[doc(hidden)]
pub fn dispatch_coverage(
    status: Option<DefinitionLookupStatus>,
    boundaries: &[DispatchBoundary],
) -> CandidateCoverage {
    if boundaries
        .iter()
        .any(|boundary| boundary.kind == DispatchBoundaryKind::Truncated)
    {
        CandidateCoverage::Truncated
    } else if (status == Some(DefinitionLookupStatus::UnresolvableImportBoundary)
        && boundaries.is_empty())
        || boundaries.iter().any(|boundary| {
            matches!(
                boundary.kind,
                DispatchBoundaryKind::Unresolved | DispatchBoundaryKind::HierarchyUnenumerated
            ) || boundary.is_unnamed_external()
                || matches!(boundary.proof, ProofStatus::Unproven(_))
        })
    {
        CandidateCoverage::Open
    } else {
        match status {
            Some(
                DefinitionLookupStatus::Resolved
                | DefinitionLookupStatus::Ambiguous
                | DefinitionLookupStatus::UnresolvableImportBoundary,
            ) => CandidateCoverage::Exhaustive,
            Some(
                DefinitionLookupStatus::NotAReference
                | DefinitionLookupStatus::NoDefinition
                | DefinitionLookupStatus::Unavailable
                | DefinitionLookupStatus::Incomplete
                | DefinitionLookupStatus::Cancelled
                | DefinitionLookupStatus::ExceededBudget(_)
                | DefinitionLookupStatus::UnsupportedLanguage
                | DefinitionLookupStatus::InvalidLocation
                | DefinitionLookupStatus::NotFound,
            )
            | None => CandidateCoverage::Open,
        }
    }
}

pub(crate) fn rust_builtin_format_macro_identity(
    definition: &CodeUnit,
) -> Option<crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity> {
    if !definition.is_macro() || !definition.is_synthetic() {
        return None;
    }
    let package = definition.package_name();
    if !matches!(package, "std" | "core" | "alloc") {
        return None;
    }
    let member = definition.terminal_name();
    if !matches!(
        member,
        "format"
            | "format_args"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "panic"
    ) {
        return None;
    }
    Some(
        crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
            Language::Rust,
            package,
            member,
        ),
    )
}

pub(crate) fn rust_builtin_macro_identity_is_intrinsic(
    identity: &crate::analyzer::semantic::ResolverOwnedExternalCalleeIdentity,
) -> bool {
    if identity.language() != Language::Rust {
        return false;
    }
    matches!(
        (identity.owner_fqn(), identity.member()),
        (
            "std" | "core" | "alloc",
            "format"
                | "format_args"
                | "print"
                | "println"
                | "eprint"
                | "eprintln"
                | "write"
                | "writeln"
                | "panic",
        ) | ("alloc.fmt", "format")
            | ("core.panicking", "panic_fmt" | "assert_failed")
            | ("std.io.stdio", "_print" | "_eprint")
            | ("core", "matches")
            | ("alloc", "vec")
    )
}

#[doc(hidden)]
pub fn apply_dynamic_dispatch_gap(
    gap: &SemanticGap,
    member_family_reasons: &[&str],
    boundaries: &mut Vec<DispatchBoundary>,
) -> DispatchQuality {
    let mut proof_reason = format!(
        "{} dynamic-dispatch evidence does not prove the complete target set: {}",
        gap.kind.label(),
        gap.detail
    );
    for family_reason in member_family_reasons {
        proof_reason.push_str("; member family unproven: ");
        proof_reason.push_str(family_reason);
    }
    let completeness_reason = format!(
        "dynamic-dispatch target coverage is incomplete: {}",
        gap.detail
    );
    push_dispatch_gap_boundary(gap.kind, proof_reason, completeness_reason, boundaries);
    dispatch_gap_quality(gap)
}

/// A dispatch-coverage-only procedure gap cannot affect a receiverless,
/// non-type-qualified call to a free function. This gives trait methods the
/// same answer as the identical call outside a trait. A dynamic `$fn()` has
/// no candidates, and a scoped `Foo::f()` has a Method candidate, so neither
/// discharges the gap. The caller also requires a single proven, complete
/// plain-function callee reference.
fn plain_function_call_discharges_procedure_gap(
    proven_plain_function_call: bool,
    resolver_proven_external_static: bool,
    candidates: &[DispatchCandidate],
    gap: &SemanticGap,
) -> bool {
    // Inspect the full set before bounding; truncation independently opens
    // coverage, and later proof downgrades follow the coverage decision.
    let proven_free_target = resolver_proven_external_static
        || (!candidates.is_empty()
            && candidates.iter().all(|candidate| {
                matches!(candidate.proof, ProofStatus::Proven)
                    && candidate.target().semantics().kind() == ProcedureKind::Function
            }));
    proven_plain_function_call
        && gap.impacts == SemanticGapImpacts::single(SemanticGapImpact::DispatchCoverage)
        && resolver_proven_external_static_dispatch_discharges_gap(proven_free_target, gap)
}

pub(crate) fn apply_procedure_call_gap(
    gap: &SemanticGap,
    boundaries: &mut Vec<DispatchBoundary>,
) -> DispatchQuality {
    let proof_reason = format!(
        "procedure-wide {} evidence does not prove this complete call target set: {}",
        gap.capability.label(),
        gap.detail
    );
    let completeness_reason = format!(
        "procedure-wide {} coverage is incomplete: {}",
        gap.capability.label(),
        gap.detail
    );
    push_dispatch_gap_boundary(gap.kind, proof_reason, completeness_reason, boundaries);
    if gap.kind == SemanticGapKind::ExceededBudget {
        DispatchQuality::Truncated
    } else {
        DispatchQuality::Unproven
    }
}

pub(crate) fn push_dispatch_gap_boundary(
    gap_kind: SemanticGapKind,
    proof_reason: String,
    completeness_reason: String,
    boundaries: &mut Vec<DispatchBoundary>,
) {
    let boundary_kind = if gap_kind == SemanticGapKind::ExceededBudget {
        DispatchBoundaryKind::Truncated
    } else {
        DispatchBoundaryKind::Unresolved
    };
    if !boundaries
        .iter()
        .any(|boundary| boundary.kind == boundary_kind)
    {
        boundaries.push(DispatchBoundary {
            executed_external_target: None,
            from_import_boundary: false,
            kind: boundary_kind,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: None,
            proof: ProofStatus::Unproven(proof_reason.into()),
            completeness: EvidenceCompleteness::Partial(completeness_reason.into()),
            partial_cause: None,
            provenance: Box::new([]),
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn retain_artifact_candidates(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
    actual_count: usize,
    artifact: &Arc<SemanticArtifact>,
    candidates: &mut Vec<DispatchCandidate>,
    indexes: &mut HashMap<ProcedureHandle, usize>,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
    native_incomplete_source_reason: Option<Box<str>>,
    implementor_identity_partial: bool,
    max_candidates: usize,
) -> (bool, bool) {
    let targets = selected_dispatch_procedures(analyzer, definition, actual_count, artifact);
    let matched = !targets.is_empty();
    let mut truncated = false;
    for target in targets {
        let candidate = DispatchCandidate::new(
            target,
            proof.clone(),
            completeness.clone(),
            std::iter::empty(),
            OracleLimits::default(),
        )
        .expect("an empty dispatch draft fits every positive provenance limit");
        let mut candidate = candidate;
        if implementor_identity_partial && native_incomplete_source_reason.is_none() {
            candidate.partial_cause = Some(brokk_bifrost_semantic::analyzer::semantic::oracle::dispatch::DispatchCandidatePartialCause::ImplementorIdentity);
        }
        let candidate = if let Some(reason) = native_incomplete_source_reason.as_deref() {
            candidate.with_unique_incomplete_native_source(reason)
        } else {
            candidate
        };
        truncated |= retain_dispatch_candidate(candidates, indexes, candidate, max_candidates);
    }
    (matched, truncated)
}

fn selected_dispatch_procedures(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
    actual_count: usize,
    artifact: &Arc<SemanticArtifact>,
) -> Vec<ProcedureHandle> {
    let mut targets = procedures_for_definition(analyzer, definition, artifact);
    if !targets.is_empty()
        && analyzer.ranges_of(definition).len() > 1
        && !cpp_unit_written_twice(artifact, analyzer, definition)
        && let Some(range) = crate::analyzer::usages::call_relations::selected_callable_range(
            analyzer,
            definition,
            actual_count,
        )
    {
        targets.retain(|target| {
            let span = target.semantics().locator().anchor().span();
            range.start_byte <= span.start_byte() as usize
                && range.end_byte >= span.end_byte() as usize
        });
    }
    targets
}

/// Whether the retention above keeps every written range of `definition`
/// instead of narrowing a multi-range unit to the one declaration a call
/// selects.
///
/// The written shape is [`declares_one_logical_callable`]'s question, and the
/// unit's language decides whether this oracle asks it at all. Only a C++
/// translation unit answers yes. The C++ adapter gives a `.c` translation unit
/// its own dialect and its own storage identity, and a C prototype beside the
/// body that completes it stays on the base narrowing until #3640 settles how
/// a C prototype is keyed across translation units; no other language pairs a
/// prototype with an out-of-line body this way.
///
/// The dialect is the analyzer's own structured answer for the materialized
/// file: the artifact key records exactly the language the semantic layer
/// decided for the unit's source when it planned the materialization, so this
/// reads no path and no extension.
pub(crate) fn cpp_unit_written_twice(
    artifact: &Arc<SemanticArtifact>,
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
) -> bool {
    artifact.key().language() == SemanticLanguage::Standard(Language::Cpp)
        && declares_one_logical_callable(analyzer, definition)
}

/// Whether a declaration's several ranges are several written occurrences of
/// one callable -- an in-class prototype beside the out-of-line definition that
/// completes it -- rather than an overload set (#3507, #3508).
///
/// [`selected_callable_range`] narrows a multi-range unit to the accepting
/// declaration a call selects, which is what an overload set needs. It is the
/// wrong question for one callable written twice: the definition range carries
/// the body, and narrowing to the prototype beside it drops the only
/// materialized target and reports a resolved call as an unmaterialized
/// boundary. The published shape decides which case this is, exactly as it
/// decides identity elsewhere ([`agreed_callable_identity`]).
///
/// [`selected_callable_range`]: crate::analyzer::usages::call_relations::selected_callable_range
pub(crate) fn declares_one_logical_callable(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
) -> bool {
    use crate::analyzer::usages::callable_signature::{
        agreed_callable_identity, callable_signature_reports,
    };

    let entries = analyzer.signature_metadata(definition);
    let reports = callable_signature_reports("dispatch-retention", definition, &entries);
    agreed_callable_identity(&reports).is_some()
}

pub(crate) fn dispatch_outcome(
    result: DispatchResult,
    quality: DispatchQuality,
    work: SemanticWork,
) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
    Ok(match quality {
        DispatchQuality::Complete => SemanticOutcome::Complete {
            value: result,
            work,
        },
        DispatchQuality::Ambiguous => SemanticOutcome::Ambiguous {
            candidates: result,
            work,
        },
        DispatchQuality::Unproven | DispatchQuality::Truncated => SemanticOutcome::Unproven {
            partial: result,
            work,
        },
        DispatchQuality::Unknown => SemanticOutcome::Unknown {
            partial: Some(result),
            work,
        },
        DispatchQuality::Unsupported(capability) => SemanticOutcome::Unsupported {
            capability,
            partial: Some(result),
            work,
        },
        DispatchQuality::Cancelled => SemanticOutcome::Cancelled {
            partial: Some(result),
            work,
        },
    })
}

pub(crate) fn procedures_for_definition(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
    artifact: &Arc<SemanticArtifact>,
) -> Vec<ProcedureHandle> {
    let cancellation = CancellationToken::default();
    let lookup = procedures_for_definition_with_limits(
        analyzer,
        definition,
        artifact,
        usize::MAX,
        &cancellation,
    );
    if lookup.status == ProcedureRangeLookupStatus::Complete {
        lookup.handles
    } else {
        Vec::new()
    }
}

pub fn procedures_for_definition_with_limits(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
    artifact: &Arc<SemanticArtifact>,
    max_examined: usize,
    cancellation: &CancellationToken,
) -> ProcedureRangeLookup {
    let mut progress = ProcedureLookupProgress::new(max_examined, cancellation);
    let answer = (|| {
        validate_definition_artifact_source(
            analyzer,
            definition.source(),
            artifact,
            &mut progress,
        )?;
        let ranges = definition_ranges(analyzer, definition, cancellation, &mut progress)?;
        definition_procedure_handles(
            artifact,
            definition,
            &ranges,
            artifact.procedures(),
            &mut progress,
        )
    })();
    match answer {
        Ok(handles) => ProcedureRangeLookup {
            handles,
            examined: progress.examined,
            status: ProcedureRangeLookupStatus::Complete,
        },
        Err(status) => progress.failed(status),
    }
}

/// Opt-in request-local declaration lookup for many targets in one exact
/// artifact instance. Anchor intervals prune repeated names before applying
/// the same definition matching and ranking as the one-off API.
pub struct ProcedureDefinitionIndex {
    artifact: Arc<SemanticArtifact>,
    file: ProjectFile,
    spans: ProcedureSpanIndex<crate::analyzer::semantic::ProcedureId>,
    indexed_blob: git2::Oid,
    parse_variant: brokk_bifrost_core::gitblob::ParseVariant,
}

impl ProcedureDefinitionIndex {
    pub fn new(
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
        progress: &mut ProcedureLookupProgress<'_>,
    ) -> Result<Self, ProcedureRangeLookupStatus> {
        progress.examine()?;
        let indexed_blob = analyzer
            .indexed_blob_oid(file)
            .ok_or(ProcedureRangeLookupStatus::SourceChanged)?;
        let parse_variant = analyzer
            .selected_parse_variant(file)
            .ok_or(ProcedureRangeLookupStatus::SourceChanged)?;
        validate_definition_artifact_source(analyzer, file, artifact, progress)?;
        if analyzer.indexed_blob_oid(file) != Some(indexed_blob)
            || analyzer.selected_parse_variant(file) != Some(parse_variant)
        {
            return Err(ProcedureRangeLookupStatus::SourceChanged);
        }
        let mut spans = Vec::with_capacity(artifact.procedures().len());
        for procedure in artifact.procedures() {
            progress.examine()?;
            let span = procedure.locator().anchor().span();
            spans.push((
                span.start_byte() as usize,
                span.end_byte() as usize,
                procedure.id(),
            ));
        }
        let spans = ProcedureSpanIndex::new(spans, progress, Ord::cmp)?;
        Ok(Self {
            artifact: Arc::clone(artifact),
            file: file.clone(),
            spans,
            indexed_blob,
            parse_variant,
        })
    }

    pub fn lookup(
        &self,
        analyzer: &dyn IAnalyzer,
        definition: &CodeUnit,
        max_examined: usize,
        cancellation: &CancellationToken,
    ) -> ProcedureRangeLookup {
        let mut progress = ProcedureLookupProgress::new(max_examined, cancellation);
        let answer = (|| {
            progress.examine()?;
            if definition.source() != &self.file
                || analyzer.indexed_blob_oid(&self.file) != Some(self.indexed_blob)
                || analyzer.selected_parse_variant(&self.file) != Some(self.parse_variant)
            {
                return Err(ProcedureRangeLookupStatus::SourceChanged);
            }
            let ranges = definition_ranges(analyzer, definition, cancellation, &mut progress)?;
            let mut seen = HashMap::default();
            let mut candidates = Vec::new();
            for range in &ranges {
                self.spans
                    .visit_overlapping(range, &mut progress, |_, _, &id, _| {
                        if seen.insert(id, ()).is_none() {
                            candidates.push(
                                self.artifact
                                    .procedure_handle(id)
                                    .expect("index owns procedure ID"),
                            );
                        }
                        Ok(())
                    })?;
            }
            definition_procedure_handles(
                &self.artifact,
                definition,
                &ranges,
                candidates.iter().map(ProcedureHandle::semantics),
                &mut progress,
            )
        })();
        match answer {
            Ok(handles) => ProcedureRangeLookup {
                handles,
                examined: progress.examined,
                status: ProcedureRangeLookupStatus::Complete,
            },
            Err(status) => progress.failed(status),
        }
    }
}

fn validate_definition_artifact_source(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    artifact: &Arc<SemanticArtifact>,
    progress: &mut ProcedureLookupProgress<'_>,
) -> Result<(), ProcedureRangeLookupStatus> {
    progress.examine()?;
    let indexed_source = analyzer
        .indexed_source(file)
        .ok_or(ProcedureRangeLookupStatus::SourceChanged)?;
    let variant = analyzer
        .selected_parse_variant(file)
        .ok_or(ProcedureRangeLookupStatus::SourceChanged)?;
    let identity = content_identity_with_progress(&indexed_source, progress)?;
    let identity = crate::analyzer::semantic::ContentIdentity::from_source_digest(
        identity.digest(),
        file.language(),
        variant,
    );
    if identity != artifact.key().revision().content() {
        return Err(ProcedureRangeLookupStatus::SourceChanged);
    }
    Ok(())
}

fn definition_ranges(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
    cancellation: &CancellationToken,
    progress: &mut ProcedureLookupProgress<'_>,
) -> Result<Vec<Range>, ProcedureRangeLookupStatus> {
    progress.examine()?;
    let (ranges, inspected, incomplete) =
        analyzer.ranges_with_limit(definition, progress.remaining(), cancellation);
    for _ in 0..inspected {
        progress.examine()?;
    }
    if incomplete {
        return Err(if cancellation.is_cancelled() {
            ProcedureRangeLookupStatus::Cancelled
        } else {
            ProcedureRangeLookupStatus::BudgetExhausted
        });
    }
    Ok(ranges)
}

fn definition_procedure_handles<'a>(
    artifact: &Arc<SemanticArtifact>,
    definition: &CodeUnit,
    ranges: &[Range],
    candidates: impl IntoIterator<Item = &'a crate::analyzer::semantic::ProcedureSemantics>,
    progress: &mut ProcedureLookupProgress<'_>,
) -> Result<Vec<ProcedureHandle>, ProcedureRangeLookupStatus> {
    let mut exact = Vec::new();
    let mut boundary_aligned = Vec::new();
    let mut enclosing = Vec::new();
    for procedure in candidates {
        progress.examine()?;
        if !procedure_matches_definition(procedure, definition) {
            continue;
        }
        let span = procedure.locator().anchor().span();
        let mut exact_match = false;
        let mut boundary_aligned_match = false;
        let mut enclosing_match = false;
        for range in ranges {
            progress.examine()?;
            if range.start_byte == span.start_byte() as usize
                && range.end_byte == span.end_byte() as usize
            {
                exact_match = true;
                break;
            }
            boundary_aligned_match |= range.start_byte == span.start_byte() as usize
                || range.end_byte == span.end_byte() as usize;
            enclosing_match |= (range.start_byte <= span.start_byte() as usize
                && range.end_byte >= span.end_byte() as usize)
                || (span.start_byte() as usize <= range.start_byte
                    && span.end_byte() as usize >= range.end_byte);
        }
        let target = if exact_match {
            &mut exact
        } else if boundary_aligned_match {
            &mut boundary_aligned
        } else if enclosing_match {
            &mut enclosing
        } else {
            continue;
        };
        target.push(procedure);
    }
    let matches = if !exact.is_empty() {
        exact
    } else if !boundary_aligned.is_empty() {
        boundary_aligned
    } else {
        enclosing
    };
    let matches = sort_procedures_by_locator(matches, progress)?;
    let mut handles = Vec::with_capacity(matches.len());
    for procedure in matches {
        progress.examine()?;
        if let Some(handle) = artifact.procedure_handle(procedure.id()) {
            handles.push(handle);
        }
    }
    Ok(handles)
}

pub(crate) fn exact_external_procedure_target(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
    artifact: &crate::analyzer::semantic::SemanticArtifactKey,
    procedure: SemanticLocator,
    call_has_receiver: bool,
) -> Option<ExactExternalProcedureTarget> {
    let has_receiver = if artifact.language() == SemanticLanguage::Standard(Language::Go) {
        let declaration_has_receiver = definition.owner_is_type_scope();
        if call_has_receiver != declaration_has_receiver {
            return None;
        }
        declaration_has_receiver
    } else {
        call_has_receiver
    };
    let formal_contract = agreed_external_formal_contract(analyzer.signature_metadata(definition))?;
    let symbol = format!("{}{}", definition.identifier(), definition.signature()?);
    ExactExternalProcedureTarget::new(
        artifact.clone(),
        procedure,
        symbol,
        has_receiver,
        formal_contract,
    )
}

pub(crate) fn locator_for_definition(
    analyzer: &dyn IAnalyzer,
    definition: &CodeUnit,
) -> Result<SemanticLocator, SemanticProviderError> {
    #[cfg(any(test, feature = "test-support"))]
    if crate::test_support::source_acquisition_refused(
        analyzer,
        definition.source(),
        crate::test_support::SourceAcquisitionPhase::DefinitionLocator,
    ) {
        return Err(SemanticProviderError::source_access(
            "scoped locator source acquisition failure",
        ));
    }
    let source = analyzer
        .indexed_source(definition.source())
        .ok_or_else(|| {
            SemanticProviderError::source_access(format!(
                "indexed source is unavailable for resolved declaration `{}`",
                definition.fq_name()
            ))
        })?;
    let mut ranges = analyzer.ranges_of(definition);
    ranges.sort_by_key(|range| (range.start_byte, range.end_byte));
    let range = ranges.into_iter().next().unwrap_or(Range {
        start_byte: 0,
        end_byte: source.len(),
        start_line: 0,
        end_line: source.lines().count().saturating_sub(1),
    });
    let anchor = source_anchor_for_range(&source, &range)?;
    let file_name = definition
        .source()
        .rel_path()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("source");
    let file_segment =
        DeclarationSegment::named(DeclarationSegmentKind::File, file_name, anchor, 0)
            .map_err(|error| SemanticProviderError::invalid_identity(error.to_string()))?;
    let kind = match definition.kind() {
        CodeUnitType::Class => DeclarationSegmentKind::Type,
        CodeUnitType::Function => DeclarationSegmentKind::Function,
        CodeUnitType::Field
        | CodeUnitType::Module
        | CodeUnitType::Macro
        | CodeUnitType::FileScope => DeclarationSegmentKind::AnonymousCallable,
    };
    let declaration_segment =
        DeclarationSegment::named(kind, definition.identifier(), anchor, 0)
            .map_err(|error| SemanticProviderError::invalid_identity(error.to_string()))?;
    let declaration = DeclarationLocator::new(vec![file_segment, declaration_segment])
        .map_err(|error| SemanticProviderError::invalid_identity(error.to_string()))?;
    let path = WorkspaceRelativePath::try_from_path(definition.source().rel_path())
        .map_err(|error| SemanticProviderError::invalid_identity(error.to_string()))?;
    Ok(SemanticLocator::new(
        WorkspaceMountId::from_root(definition.source().root()),
        path,
        LanguageDialect::for_path(
            crate::analyzer::common::language_for_file(definition.source()),
            definition.source().rel_path(),
        ),
        declaration,
        SemanticRole::Procedure,
        anchor,
    ))
}

#[doc(hidden)]
pub fn compare_dispatch_boundaries(left: &DispatchBoundary, right: &DispatchBoundary) -> Ordering {
    dispatch_boundary_rank(&left.kind)
        .cmp(&dispatch_boundary_rank(&right.kind))
        .then_with(|| left.from_import_boundary.cmp(&right.from_import_boundary))
        .then_with(|| match (&left.kind, &right.kind) {
            (DispatchBoundaryKind::External(left), DispatchBoundaryKind::External(right)) => {
                compare_optional_locators(left.as_ref(), right.as_ref())
            }
            (
                DispatchBoundaryKind::Unmaterialized(left),
                DispatchBoundaryKind::Unmaterialized(right),
            ) => compare_locator_fields(left, right),
            (
                DispatchBoundaryKind::Deferred {
                    target: left_target,
                    kind: left_kind,
                },
                DispatchBoundaryKind::Deferred {
                    target: right_target,
                    kind: right_kind,
                },
            ) => left_kind
                .label()
                .cmp(right_kind.label())
                .then_with(|| compare_locator_fields(left_target, right_target)),
            (
                DispatchBoundaryKind::HierarchyUnenumerated,
                DispatchBoundaryKind::HierarchyUnenumerated,
            )
            | (DispatchBoundaryKind::Unresolved, DispatchBoundaryKind::Unresolved)
            | (DispatchBoundaryKind::Truncated, DispatchBoundaryKind::Truncated) => Ordering::Equal,
            _ => unreachable!("matching boundary ranks must identify the same variant"),
        })
        .then_with(|| {
            left.external_callee_identity
                .cmp(&right.external_callee_identity)
        })
}

impl Drop for PreparedWorkspaceDispatchPool<'_> {
    fn drop(&mut self) {
        if crate::profiling::enabled() {
            crate::profiling::note(format!(
                "semantic.prepared_pool.run_end prepared_pool_artifact_bytes={}",
                self.artifact_bytes()
            ));
        }
    }
}

use crate::analyzer::semantic::service::ArtifactRetentionCensus;

use moka::sync::Cache;

use crate::analyzer::semantic::StableDigest;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "dispatch/js_ts_tests_support.rs"]
pub mod js_ts_tests_support;

#[doc(hidden)]
#[cfg(test)]
pub mod tests {
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#2445: an unsupported external member family was reported as budget truncation")]
    fn unsupported_external_member_family_stays_open_without_budget_truncation() {
        use super::*;
        let status = ExternalMemberFamilyStatus::Unsupported;
        let boundary = workspace_hierarchy_unenumerated_boundary(status);
        assert_eq!(boundary.kind, DispatchBoundaryKind::HierarchyUnenumerated);
        assert_eq!(
            workspace_hierarchy_unenumerated_quality(status),
            DispatchQuality::Unproven
        );
        assert_eq!(
            dispatch_coverage(Some(DefinitionLookupStatus::Resolved), &[boundary]),
            CandidateCoverage::Open
        );
    }

    #[test]
    fn unresolved_with_synthetic_external_target_keeps_receiver_prefix_bound_cause() {
        use super::*;
        use crate::analyzer::semantic::ids::{
            CallSiteId, EvidenceId, ProgramPointId, SourceMappingId, ValueId,
        };
        use crate::analyzer::semantic::{
            CallInvocationMode, CallableTargetResolution, ControlContinuation, ExecutionTiming,
        };

        let semantic_call = SemanticCallSite {
            id: CallSiteId::new(0),
            point: ProgramPointId::new(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameInvocation,
            callee: ValueId::new(0),
            receiver: Some(ValueId::new(1)),
            member_selection: None,
            arguments: Box::new([]),
            normal_results: Box::new([]),
            result: None,
            thrown: None,
            declared_targets: CallableTargetResolution::Unknown,
            target_evidence: EvidenceId::new(0),
            normal_continuation: ControlContinuation::Absent,
            exceptional_continuation: ControlContinuation::Absent,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        };
        let kinds: [Box<str>; 1] = [
            brokk_bifrost_core::analyzer::query_read_incomplete::PYTHON_RECEIVER_PREFIX_BOUND_REASON
                .into(),
        ];
        let boundary = low_level_boundary(
            &CallDispatchBoundaryKind::UnresolvedWithTarget {
                status: DefinitionLookupStatus::Incomplete,
                callee_text: "pymongo.Collection.find".into(),
                normalized_static_owner: None,
            },
            SemanticLanguage::Standard(Language::Python),
            Some(&semantic_call),
            None,
            &kinds,
        );
        assert!(
            matches!(boundary.kind, DispatchBoundaryKind::External(Some(_))),
            "the synthetic target arm must stay a target: {boundary:#?}"
        );
        assert_eq!(
            boundary.partial_cause,
            Some(DispatchBoundaryPartialCause::ReceiverPrefixBound),
            "{boundary:#?}"
        );
        assert!(
            matches!(boundary.completeness, EvidenceCompleteness::Partial(_)),
            "the target stays a partial boundary: {boundary:#?}"
        );
    }

    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::agreed_external_formal_contract;

    use crate::analyzer::CallableArity;

    use crate::analyzer::ParameterMetadata;

    use crate::analyzer::SignatureMetadata;

    fn external_signature(
        label: &str,
        parameter_label: &str,
        parameter_type: Option<&str>,
    ) -> SignatureMetadata {
        let metadata = SignatureMetadata::new(
            label,
            vec![ParameterMetadata::new(
                parameter_label,
                0,
                parameter_label.len(),
            )],
        )
        .with_callable_arity(CallableArity::exact(1));
        match parameter_type {
            Some(parameter_type) => {
                metadata.with_callable_parameter_types(vec![parameter_type.to_owned()])
            }
            None => metadata,
        }
    }

    #[cfg(test)]
    #[test]
    fn exact_external_formal_contract_rejects_same_arity_overloads() {
        let contract = agreed_external_formal_contract([
            external_signature("execute(String)", "value", Some("String")),
            external_signature("execute(int)", "value", Some("int")),
        ]);

        assert!(contract.is_none());
    }

    #[cfg(test)]
    #[test]
    fn exact_external_formal_contract_rejects_missing_discriminators() {
        let contract = agreed_external_formal_contract([
            external_signature("execute(String)", "value", None),
            external_signature("execute(String)", "value", Some("String")),
        ]);

        assert!(contract.is_none());
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod rust_tests_test_support {

    /// The Rust fixture behind the #2596 acceptance. Each function holds one
    /// external call, written in one of the three spellings the issue names.
    #[doc(hidden)]
    pub const RUST_EXTERNAL_CALL_SOURCE: &str = r#"use std::path::Path;

pub fn scoped(bytes: &[u8]) {
    let _ = std::str::from_utf8(bytes);
}

pub fn imported(text: &str) {
    let _ = Path::new(text);
}

pub fn prelude(text: &str) {
    let _ = String::from(text);
}
"#;
}

#[cfg(test)]
mod prepared_pool_input_tests {
    use super::*;
    use crate::analyzer::{WorkspaceAnalyzer, capture_query_reads};

    #[test]
    fn prepared_dispatch_announcements_are_exact_caller_inputs() {
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let oracle = WorkspaceSemanticOracle::new(&workspace);
        let pool = oracle.prepare_workspace_dispatch_pool();
        let first = StableDigest::sha256(b"first exact artifact");
        let other = StableDigest::sha256(b"other exact artifact");
        let spans = vec![Range {
            start_byte: 1,
            end_byte: 5,
            start_line: 0,
            end_line: 0,
        }];
        pool.expected.insert(first, spans.clone());
        for _ in 0..2 {
            let (selected, reads) =
                capture_query_reads(workspace.analyzer(), || pool.expected.get(&first));
            assert_eq!(selected, Some(spans.clone()));
            assert!(pool.expected.get(&other).is_none());
            assert!(
                reads.keys().is_empty(),
                "announcements contain only caller-supplied ranges"
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod generation_scan_test_support {
    use crate::analyzer::tree_sitter_analyzer::{LanguageAdapter, ParsedFile, TreeSitterAnalyzer};
    use crate::analyzer::{Language, ProjectFile, WorkspaceAnalyzer};
    use brokk_bifrost_store::analyzer::store::StoreLanguageAdapter;
    use std::sync::Arc;

    pub(crate) struct ScanAdapter(pub Language);
    impl StoreLanguageAdapter for ScanAdapter {
        fn language(&self) -> Language {
            self.0
        }
    }
    impl LanguageAdapter for ScanAdapter {
        fn parse_time_semantic_lowerer(
            &self,
        ) -> Option<crate::analyzer::semantic::service::ParseTimeSemanticLowerer> {
            None
        }
        fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
            brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
                literals: &[],
                interpolations: &[],
                composites: &[],
            }
        }
        fn query_directory(&self) -> &'static str {
            "javascript"
        }
        fn file_extension(&self) -> &'static str {
            "js"
        }
        fn parse_file(
            &self,
            file: &ProjectFile,
            source: &str,
            _tree: &tree_sitter::Tree,
        ) -> ParsedFile {
            let mut parsed = ParsedFile::new(String::new());
            parsed.add_file_scope(file, source);
            parsed
        }
    }
    pub(crate) fn workspace(
        project: &crate::inline_project::BuiltInlineTestProject,
    ) -> (
        crate::analyzer::languages::neutral_fixture::NeutralRulesFixture,
        WorkspaceAnalyzer,
    ) {
        let project = project.certified_project_dyn();
        project_workspace(project)
    }
    pub(crate) fn project_workspace(
        project: Arc<dyn crate::analyzer::Project>,
    ) -> (
        crate::analyzer::languages::neutral_fixture::NeutralRulesFixture,
        WorkspaceAnalyzer,
    ) {
        let rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            Language::JavaScript,
            Language::TypeScript,
            Language::Python,
        ]);
        let mut context =
            crate::analyzer::tree_sitter_analyzer::ephemeral_store_context(project.as_ref())
                .unwrap();
        let listing = project.all_files_with_omissions().unwrap();
        context.membership = Some(
            crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::observe(
                Some(listing),
                project.as_ref(),
                context.store.retention_budget(),
            ),
        );
        let build_context = Arc::new(crate::analyzer::multi_analyzer::WorkspaceBuildContext::new(
            Arc::clone(&project),
            Default::default(),
            context.clone(),
            None,
        ));
        let delegates = [Language::JavaScript, Language::TypeScript, Language::Python]
            .into_iter()
            .map(|language| {
                let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    Arc::clone(&project),
                    ScanAdapter(language),
                    Default::default(),
                    context.clone(),
                    None,
                )
                .unwrap();
                (
                    language,
                    crate::analyzer::multi_analyzer::AnalyzerDelegate::new(analyzer),
                )
            })
            .collect();
        (
            rules,
            WorkspaceAnalyzer::Multi(Box::new(
                crate::analyzer::multi_analyzer::MultiAnalyzer::new_for_workspace(
                    delegates,
                    build_context,
                ),
            )),
        )
    }
}

#[cfg(test)]
mod js_ts_external_module_member_mutation {
    use super::*;
    use crate::analyzer::read_verification::workspace_fact_test_support::verdict_without_field_slots;
    use crate::analyzer::{WorkspaceAnalyzer, capture_query_reads};
    use crate::inline_project::InlineTestProject;

    fn capture(workspace: &WorkspaceAnalyzer) -> (bool, Arc<crate::analyzer::ReadLedger>) {
        let target = UnmaterializedExternalTarget::new_modeled(
            "child_process",
            "execSync",
            SemanticLanguage::Standard(Language::JavaScript),
            1,
            true,
        )
        .unwrap();
        let (closed, reads) = capture_query_reads(workspace.analyzer(), || {
            js_ts_module_member_mutation_free(
                workspace.analyzer(),
                &target,
                &CancellationToken::default(),
            )
        });
        assert_eq!(reads.unattributed_reads(), 0);
        assert_eq!(reads.keys().len(), 1);
        assert!(
            matches!(&reads.keys()[0], crate::analyzer::ReadKey::Lookup { question: crate::analyzer::LookupQuestion::WorkspaceFact { family: crate::analyzer::WorkspaceFactFamily::JsTsExternalModuleMemberMutation, subject: crate::analyzer::FactSubject::NamedMember { owner, member }, .. }, .. } if owner.as_ref() == "child_process" && member.as_ref() == "execSync")
        );
        (closed, reads)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22474: a failed generation update dropped a writer from a live scan"
    )]
    fn failed_js_update_with_dropped_writer_is_not_closed() {
        use crate::analyzer::tree_sitter_analyzer::{
            LanguageAdapter, ParsedFile, TreeSitterAnalyzer,
        };
        use crate::analyzer::{CodeUnitIndex, IAnalyzer, Project, ProjectFile};
        use brokk_bifrost_store::analyzer::store::StoreLanguageAdapter;

        struct JsAdapter(Language);
        impl StoreLanguageAdapter for JsAdapter {
            fn language(&self) -> Language {
                self.0
            }
        }
        impl LanguageAdapter for JsAdapter {
            fn parse_time_semantic_lowerer(
                &self,
            ) -> Option<crate::analyzer::semantic::service::ParseTimeSemanticLowerer> {
                None
            }
            fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
                brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
                    literals: &[],
                    interpolations: &[],
                    composites: &[],
                }
            }
            fn query_directory(&self) -> &'static str {
                "javascript"
            }
            fn file_extension(&self) -> &'static str {
                "js"
            }
            fn parse_file(
                &self,
                file: &ProjectFile,
                source: &str,
                _tree: &tree_sitter::Tree,
            ) -> ParsedFile {
                let mut parsed = ParsedFile::new(String::new());
                parsed.add_file_scope(file, source);
                parsed
            }
        }
        let _rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            Language::JavaScript,
            Language::TypeScript,
        ]);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let writer = ProjectFile::new(&root, "writer.js");
        writer
            .write("const pkg = require('pkg'); pkg.value = 1;\n")
            .unwrap();
        let project: Arc<dyn Project> =
            Arc::new(brokk_bifrost_core::analyzer::project::FilesystemProject::new(&root).unwrap());
        let analyzer = TreeSitterAnalyzer::new(project.clone(), JsAdapter(Language::JavaScript));
        let typescript = TreeSitterAnalyzer::new(project.clone(), JsAdapter(Language::TypeScript));
        assert!(typescript.indexed_source_files().complete);
        assert!(analyzer.indexed_source_files().rows.contains(&writer));
        let pinned = analyzer.clone_pinned_view();
        std::fs::remove_file(writer.abs_path()).unwrap();
        project.invalidate_cached_file_listing();
        assert!(!project.all_files_shared().unwrap().contains(&writer));
        let failed = pinned.update(&std::collections::BTreeSet::from([writer]));
        let scope = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&failed);
        assert!(scope.store_error().is_some(), "update must fail");
        assert!(
            !failed.indexed_source_files().complete,
            "failed update must withdraw inventory completeness"
        );
        drop(scope);
        let merged = crate::analyzer::multi_analyzer::MultiAnalyzer::new(
            std::collections::BTreeMap::from([
                (
                    Language::JavaScript,
                    crate::analyzer::multi_analyzer::AnalyzerDelegate::new(failed),
                ),
                (
                    Language::TypeScript,
                    crate::analyzer::multi_analyzer::AnalyzerDelegate::new(typescript),
                ),
            ]),
        );
        assert_eq!(
            merged.languages(),
            std::collections::BTreeSet::from([Language::JavaScript, Language::TypeScript])
        );
        assert!(
            !merged.indexed_source_files().complete,
            "the merged inventory must retain the failed delegate gap"
        );
        let verdict = js_ts_module_member_mutation_scan(
            &merged,
            "pkg",
            "value",
            &CancellationToken::default(),
            brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites::collect,
        );
        assert!(
            !matches!(verdict, ModuleMemberMutationVerdict::Closed),
            "failed update cannot certify a closed scan"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#18103: modeled JS member scans repeated for each call")]
    fn mutation_index_replays_nested_reads_and_reuses_completed_epoch() {
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file(
            "app.js",
            "const forge = require('node-forge'); forge.pki.f();",
        )
        .file("other.js", "const marker = 0;")
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let analyzer = workspace.analyzer();
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = analyzer
                .owned_lookup_memo()
                .unwrap()
                .memo::<JsTsMutationRequestMemo>()
                .unwrap();
            let (direct, direct_reads) = capture_query_reads(analyzer, || {
                js_ts_module_member_mutation_scan(
                    analyzer,
                    "node-forge",
                    "pki",
                    &CancellationToken::default(),
                    brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites::collect_nested,
                )
            });
            assert!(matches!(direct, ModuleMemberMutationVerdict::Closed));
            let (first, reads1) = capture_query_reads(analyzer, || {
                js_ts_nested_module_member_mutation_free_key(
                    analyzer,
                    "node-forge",
                    "pki",
                    &CancellationToken::default(),
                )
            });
            let (second, reads2) = capture_query_reads(analyzer, || {
                js_ts_nested_module_member_mutation_free_key(
                    analyzer,
                    "node-forge",
                    "pki",
                    &CancellationToken::default(),
                )
            });
            assert!(first && second);
            let keys = reads1.keys();
            assert!(
                !keys
                    .iter()
                    .any(|key| matches!(key, crate::analyzer::ReadKey::Scope { .. }))
            );
            for language in [Language::JavaScript, Language::TypeScript] {
                assert_eq!(keys.iter().filter(|key| matches!(key,
                    crate::analyzer::ReadKey::Lookup { question: crate::analyzer::LookupQuestion::WorkspaceFact {
                        family: crate::analyzer::WorkspaceFactFamily::SelectedLanguageFileInventory,
                        language: found, subject: crate::analyzer::FactSubject::Whole }, .. } if *found == language
                )).count(), 1);
            }
            assert_eq!(
                keys.iter()
                    .filter(|key| matches!(key, crate::analyzer::ReadKey::File { .. }))
                    .count(),
                2
            );
            assert!(!reads1.keys().is_empty());
            assert_eq!(reads1.keys(), reads2.keys());
            assert_eq!(
                reads1.keys(),
                direct_reads.keys(),
                "the index preserves the cold scan read set"
            );
            assert_eq!(memo.fills.load(Ordering::Relaxed), 1);
        }
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = analyzer
                .owned_lookup_memo()
                .unwrap()
                .memo::<JsTsMutationRequestMemo>()
                .unwrap();
            assert!(js_ts_nested_module_member_mutation_free_key(
                analyzer,
                "node-forge",
                "pki",
                &CancellationToken::default()
            ));
            assert_eq!(
                memo.fills.load(Ordering::Relaxed),
                0,
                "the next request reused the completed index"
            );
        }
        _epoch.advance();
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = analyzer
                .owned_lookup_memo()
                .unwrap()
                .memo::<JsTsMutationRequestMemo>()
                .unwrap();
            assert!(js_ts_nested_module_member_mutation_free_key(
                analyzer,
                "node-forge",
                "pki",
                &CancellationToken::default()
            ));
            assert_eq!(
                memo.fills.load(Ordering::Relaxed),
                1,
                "an input epoch advance forces a new scan"
            );
        }
    }

    #[test]
    fn unavailable_selected_inventory_propagates_completion() {
        let project = InlineTestProject::new()
            .file("app.js", "const value = 1;")
            .build();
        let (_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let analyzer = workspace.analyzer();
        analyzer
            .test_hooks()
            .mark_workspace_inventory_unaccounted_for_test();
        let (result, receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, || {
                crate::analyzer::i_analyzer::selected_generation_inventory(
                    analyzer,
                    &[Language::JavaScript],
                )
            });
        assert!(result.is_none());
        assert!(receipt.channels().unattributed_reads > 0);
        assert!(receipt.incomplete_reasons().iter().any(|reason| matches!(
            reason,
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(_)
        )));
    }

    #[test]
    fn fixed_collector_cap_reuses_epoch_verdict_and_reads() {
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        // Each expression contributes two named nodes, exceeding the real 200,000-node cap.
        let oversized = "a;\n".repeat(100_100);
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file("large.js", &oversized)
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let analyzer = workspace.analyzer();
        let (direct, direct_reads) = capture_query_reads(analyzer, || {
            js_ts_module_member_mutation_scan(
                analyzer,
                "pkg",
                "value",
                &CancellationToken::default(),
                brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites::collect,
            )
        });
        assert!(
            matches!(direct, ModuleMemberMutationVerdict::CoverageLimited),
            "the generated file must reach the fixed cap"
        );
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let (answer, reads) = capture_query_reads(analyzer, || {
                js_ts_request_mutation_verdict(
                    analyzer,
                    "pkg",
                    "value",
                    &CancellationToken::default(),
                )
                .unwrap()
                .unwrap()
            });
            assert!(matches!(
                answer.verdict,
                ModuleMemberMutationVerdict::CoverageLimited
            ));
            assert_eq!(answer.verdict.digest(), direct.digest());
            assert_eq!(reads.keys(), direct_reads.keys());
        }
        let clone = workspace.clone();
        let analyzer = clone.analyzer();
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = analyzer
                .owned_lookup_memo()
                .unwrap()
                .memo::<JsTsMutationRequestMemo>()
                .unwrap();
            let (answer, reads) = capture_query_reads(analyzer, || {
                js_ts_request_mutation_verdict(
                    analyzer,
                    "pkg",
                    "value",
                    &CancellationToken::default(),
                )
                .unwrap()
                .unwrap()
            });
            assert!(matches!(
                answer.verdict,
                ModuleMemberMutationVerdict::CoverageLimited
            ));
            assert_eq!(answer.verdict.digest(), direct.digest());
            assert_eq!(reads.keys(), direct_reads.keys());
            assert_eq!(
                memo.fills.load(Ordering::Relaxed),
                0,
                "a fixed-cap answer should hit in the next request"
            );
        }
        assert!(
            js_ts_module_member_mutation_answer(analyzer, "pkg", "value").is_none(),
            "verification still refuses coverage-limited facts"
        );
    }

    #[test]
    fn unreadable_source_coverage_limit_is_not_retained_across_requests() {
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file("bad.js", "const value = 1;")
        .build();
        std::fs::write(project.file("bad.js").abs_path(), [0xff, 0x00]).unwrap();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        for view in [&workspace, &workspace.clone()] {
            let analyzer = view.analyzer();
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = analyzer
                .owned_lookup_memo()
                .unwrap()
                .memo::<JsTsMutationRequestMemo>()
                .unwrap();
            let answer = js_ts_request_mutation_verdict(
                analyzer,
                "pkg",
                "value",
                &CancellationToken::default(),
            )
            .unwrap()
            .unwrap();
            assert!(matches!(
                answer.verdict,
                ModuleMemberMutationVerdict::CoverageLimited
            ));
            assert_eq!(
                memo.fills.load(Ordering::Relaxed),
                1,
                "unreadable source must be scanned again in a new request"
            );
        }
    }

    #[test]
    fn error_recovered_syntax_reuses_epoch_answer_with_identical_receipt() {
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file(
            "app.js",
            "const forge = require('node-forge'); forge.pki.f();",
        )
        .file("broken.js", "const broken = ;")
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let analyzer = workspace.analyzer();
        let (direct_base, _) = capture_query_reads(analyzer, || {
            js_ts_module_member_mutation_scan(
                analyzer,
                "node-forge",
                "pki",
                &CancellationToken::default(),
                brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites::collect,
            )
        });
        assert!(matches!(
            direct_base,
            ModuleMemberMutationVerdict::IncompleteSyntax {
                mutation_free: true
            }
        ));
        let (_, direct_reads) = capture_query_reads(analyzer, || {
            js_ts_module_member_mutation_scan(
                analyzer,
                "node-forge",
                "pki",
                &CancellationToken::default(),
                brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites::collect_nested,
            )
        });
        let cold_digest;
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let (answer, reads) = capture_query_reads(analyzer, || {
                js_ts_request_mutation_verdict(
                    analyzer,
                    "node-forge",
                    "pki",
                    &CancellationToken::default(),
                )
                .unwrap()
                .unwrap()
            });
            cold_digest = answer.verdict.digest();
            assert_eq!(cold_digest, direct_base.digest());
            assert_eq!(reads.keys(), direct_reads.keys());
        }
        let clone = workspace.clone();
        let analyzer = clone.analyzer();
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            let memo = analyzer
                .owned_lookup_memo()
                .unwrap()
                .memo::<JsTsMutationRequestMemo>()
                .unwrap();
            let (answer, reads) = capture_query_reads(analyzer, || {
                js_ts_request_mutation_verdict(
                    analyzer,
                    "node-forge",
                    "pki",
                    &CancellationToken::default(),
                )
                .unwrap()
                .unwrap()
            });
            assert_eq!(answer.verdict.digest(), cold_digest);
            assert!(matches!(
                answer.verdict,
                ModuleMemberMutationVerdict::IncompleteSyntax {
                    mutation_free: true
                }
            ));
            assert_eq!(reads.keys(), direct_reads.keys());
            assert_eq!(
                memo.fills.load(Ordering::Relaxed),
                0,
                "error-recovered verdicts hit the epoch cache"
            );
        }
        assert!(
            js_ts_module_member_mutation_answer(analyzer, "node-forge", "pki").is_none(),
            "read verification still refuses incomplete syntax"
        );
    }

    #[test]
    fn analyzer_clones_reuse_the_same_epoch_answer_but_pinned_views_are_distinct() {
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file(
            "app.js",
            "const forge = require('node-forge'); forge.pki.f();",
        )
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let original = workspace.analyzer();
        {
            let _request = AnalyzerQueryScope::new(original);
            assert!(js_ts_nested_module_member_mutation_free_key(
                original,
                "node-forge",
                "pki",
                &CancellationToken::default()
            ));
        }
        let clone = workspace.clone();
        let cloned = clone.analyzer();
        assert_ne!(
            original.request_memo_owner_id(),
            cloned.request_memo_owner_id()
        );
        {
            let _request = AnalyzerQueryScope::new(cloned);
            let memo = cloned
                .owned_lookup_memo()
                .unwrap()
                .memo::<JsTsMutationRequestMemo>()
                .unwrap();
            assert!(js_ts_nested_module_member_mutation_free_key(
                cloned,
                "node-forge",
                "pki",
                &CancellationToken::default()
            ));
            assert_eq!(
                memo.fills.load(Ordering::Relaxed),
                0,
                "ordinary request clones share the epoch entry"
            );
        }
        let pinned = workspace
            .pin_current_view(&CancellationToken::default())
            .unwrap();
        let WorkspaceAnalyzer::Multi(original_multi) = &workspace else {
            panic!("fixture is composite")
        };
        let WorkspaceAnalyzer::Multi(pinned_multi) = pinned.analyzer() else {
            panic!("pinned view is composite")
        };
        let original_context = original_multi.workspace_build_context().unwrap();
        let pinned_context = pinned_multi.workspace_build_context().unwrap();
        assert!(
            !Arc::ptr_eq(&original_context, &pinned_context),
            "a pinned view must use a distinct epoch identity"
        );
    }

    #[test]
    fn analyzer_clones_share_request_mutation_index() {
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file("app.js", "const pkg = require('pkg'); pkg.value();")
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let clone = workspace.clone();
        let original = workspace.analyzer();
        let cloned = clone.analyzer();
        assert_ne!(
            original.request_memo_owner_id(),
            cloned.request_memo_owner_id()
        );
        let _request = AnalyzerQueryScope::new(original);
        let memo = original
            .owned_lookup_memo()
            .unwrap()
            .memo::<JsTsMutationRequestMemo>()
            .unwrap();
        let (_, first_reads) = capture_query_reads(original, || {
            js_ts_request_mutation_verdict(original, "pkg", "value", &CancellationToken::default())
                .unwrap()
                .unwrap()
        });
        assert_eq!(memo.fills.load(Ordering::Relaxed), 1);
        // A different member avoids the per-member epoch cache and exercises the request index.
        let (_, second_reads) = capture_query_reads(cloned, || {
            js_ts_request_mutation_verdict(cloned, "pkg", "other", &CancellationToken::default())
                .unwrap()
                .unwrap()
        });
        assert_eq!(memo.fills.load(Ordering::Relaxed), 1);
        assert_eq!(first_reads.keys(), second_reads.keys());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: selected inventory was recomputed for each mutation batch"
    )]
    fn mutation_inventory_is_recorded_once_across_batches() {
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let mut builder = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n");
        for i in 0..401 {
            builder = builder.file(format!("file{i:04}.js"), format!("const value{i} = {i};\n"));
        }
        let project = builder.build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let receipt_count =
            brokk_bifrost_core::analyzer::project_reads::file_set_receipt_call_count;
        JS_TS_INVENTORY_COMPUTATIONS.with(|count| count.set(0));
        let listings_before = workspace
            .analyzer()
            .project()
            .workspace_file_listing_count();
        let receipts_before = receipt_count();
        let (verdict, _) = js_ts_module_member_mutation_scan_with_work(
            workspace.analyzer(),
            "node-forge",
            "pki",
            &CancellationToken::default(),
            brokk_bifrost_js_ts::syntax::module_mutation_facts::fold_base,
        );
        assert!(matches!(verdict, ModuleMemberMutationVerdict::Closed));
        JS_TS_INVENTORY_COMPUTATIONS.with(|count| assert_eq!(count.get(), 1));
        assert_eq!(
            workspace
                .analyzer()
                .project()
                .workspace_file_listing_count()
                - listings_before,
            0
        );
        assert_eq!(receipt_count() - receipts_before, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: cancellation during the final mutation fold must not certify closure"
    )]
    fn cancellation_during_final_mutation_fold_is_recorded() {
        use crate::analyzer::AnalyzerQueryScope;
        thread_local! { static TOKEN: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) }; }
        fn cancel_fold(
            document: &brokk_bifrost_js_ts::syntax::module_mutation_facts::Document,
            owner: &str,
        ) -> brokk_bifrost_js_ts::syntax::module_mutation_facts::FoldOutcome {
            let result =
                brokk_bifrost_js_ts::syntax::module_mutation_facts::fold_base(document, owner);
            TOKEN.with(|token| token.borrow().as_ref().unwrap().cancel());
            result
        }
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file(
            "app.js",
            "const cp = require('child_process'); cp.execSync('true');",
        )
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let analyzer = workspace.analyzer();
        let token = CancellationToken::new();
        TOKEN.with(|slot| *slot.borrow_mut() = Some(token.clone()));
        let scope =
            AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(analyzer, &token);
        let (verdict, _) = js_ts_module_member_mutation_scan_with_work(
            analyzer,
            "child_process",
            "execSync",
            &CancellationToken::default(),
            cancel_fold,
        );
        assert!(matches!(
            verdict,
            ModuleMemberMutationVerdict::CoverageLimited
        ));
        assert!(
            scope
                .captured_read_incompleteness()
                .contains(&crate::analyzer::QueryReadIncomplete::Cancelled)
        );
        TOKEN.with(|slot| *slot.borrow_mut() = None);
    }

    #[test]
    fn cancelled_query_with_live_caller_never_falls_back_or_certifies() {
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file(
            "app.js",
            "const forge = require('node-forge'); forge.pki.f();",
        )
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let analyzer = workspace.analyzer();
        let request_token = CancellationToken::new();
        let caller_token = CancellationToken::new();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(
            analyzer,
            &request_token,
        );
        let memo = analyzer
            .owned_lookup_memo()
            .unwrap()
            .memo::<JsTsMutationRequestMemo>()
            .unwrap();
        JS_TS_DIRECT_MUTATION_SCANS.with(|count| count.set(0));
        request_token.cancel();
        assert!(!caller_token.is_cancelled());
        assert!(!js_ts_module_member_mutation_free_key(
            analyzer,
            "node-forge",
            "pki",
            &caller_token
        ));
        assert!(!js_ts_nested_module_member_mutation_free_key(
            analyzer,
            "node-forge",
            "pki",
            &caller_token
        ));
        assert_eq!(memo.fills.load(Ordering::Relaxed), 0);
        JS_TS_DIRECT_MUTATION_SCANS.with(|count| {
            assert_eq!(
                count.get(),
                0,
                "cancelled query must not run a fallback scan"
            )
        });
        assert!(
            scope
                .captured_read_incompleteness()
                .contains(&crate::analyzer::QueryReadIncomplete::Cancelled)
        );
        assert!(js_ts_module_member_mutation_answer(analyzer, "node-forge", "pki").is_none());
    }

    #[test]
    fn suppressed_scan_does_not_fill_an_unreplayable_index() {
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file(
            "app.js",
            "const forge = require('node-forge'); forge.pki.f();",
        )
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let analyzer = workspace.analyzer();
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = analyzer
            .owned_lookup_memo()
            .unwrap()
            .memo::<JsTsMutationRequestMemo>()
            .unwrap();
        let ask = || {
            js_ts_nested_module_member_mutation_free_key(
                analyzer,
                "node-forge",
                "pki",
                &CancellationToken::default(),
            )
        };
        assert!(brokk_bifrost_core::analyzer::project_reads::without_project_reads(ask));
        assert_eq!(memo.fills.load(Ordering::Relaxed), 0);
        let (answer, reads) = capture_query_reads(analyzer, ask);
        assert!(answer);
        assert!(
            !reads.keys().is_empty(),
            "the later consumer must capture the real inventory and sources"
        );
        assert_eq!(
            memo.fills.load(Ordering::Relaxed),
            1,
            "a suppressed call must not fill the memo"
        );
        let caches = analyzer.snapshot_caches().unwrap();
        let hits = caches.module_mutation_hits_for_test();
        let bypasses = caches.module_mutation_bypasses_for_test();
        let (suppressed, suppressed_reads) = capture_query_reads(analyzer, || {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(ask)
        });
        let (direct, direct_reads) = capture_query_reads(analyzer, || {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                js_ts_module_member_mutation_scan(
                    analyzer,
                    "node-forge",
                    "pki",
                    &CancellationToken::default(),
                    brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites::collect_nested,
                )
            })
        });
        assert!(suppressed && matches!(direct, ModuleMemberMutationVerdict::Closed));
        assert_eq!(suppressed_reads.keys(), direct_reads.keys());
        assert_eq!(caches.module_mutation_hits_for_test(), hits);
        assert_eq!(caches.module_mutation_bypasses_for_test(), bypasses + 1);
        assert_eq!(memo.fills.load(Ordering::Relaxed), 1);

        let slot = brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot::default();
        let getter = slot.inventory(analyzer.project());
        let (nested, nested_reads) = capture_query_reads(analyzer, ask);
        drop(getter);
        let getter = slot.inventory(analyzer.project());
        let (direct, direct_reads) = capture_query_reads(analyzer, || {
            js_ts_module_member_mutation_scan(
                analyzer,
                "node-forge",
                "pki",
                &CancellationToken::default(),
                brokk_bifrost_js_ts::syntax::JsTsModuleMemberWrites::collect_nested,
            )
        });
        drop(getter);
        assert!(nested && matches!(direct, ModuleMemberMutationVerdict::Closed));
        assert_eq!(nested_reads.keys(), direct_reads.keys());
        assert_eq!(caches.module_mutation_hits_for_test(), hits);
        assert_eq!(caches.module_mutation_bypasses_for_test(), bypasses + 2);
        assert_eq!(memo.fills.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn nested_mutation_fold_is_lazy_and_replays_work() {
        use crate::analyzer::AnalyzerQueryScope;
        use std::sync::atomic::Ordering;
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file("app.js", "const ns = require('pkg'); ns.value();")
        .build();
        let (_scan_rules, workspace) = super::generation_scan_test_support::workspace(&project);
        let analyzer = workspace.analyzer();
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = analyzer
            .owned_lookup_memo()
            .unwrap()
            .memo::<JsTsMutationRequestMemo>()
            .unwrap();
        let token = CancellationToken::default();
        let base = js_ts_module_member_closure_with_work(analyzer, "pkg", "value", false, &token);
        assert!(base.0 && base.1 > 0 && base.2.is_none());
        assert_eq!(memo.fills.load(Ordering::Relaxed), 1);
        let first = js_ts_module_member_closure_with_work(analyzer, "pkg", "value", true, &token);
        let warm = js_ts_module_member_closure_with_work(analyzer, "pkg", "value", true, &token);
        assert!(first.0 && first.2.is_some_and(|work| work > 0));
        assert_eq!((first.1, first.2), (warm.1, warm.2));
        assert_eq!(memo.fills.load(Ordering::Relaxed), 2);
        drop(_request);

        let refused_project = InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .file(
            "app.js",
            "const ns = require('pkg'); ns.value = replacement;",
        )
        .build();
        let (_refused_rules, refused_workspace) =
            super::generation_scan_test_support::workspace(&refused_project);
        let analyzer = refused_workspace.analyzer();
        let _request = AnalyzerQueryScope::new(analyzer);
        let memo = analyzer
            .owned_lookup_memo()
            .unwrap()
            .memo::<JsTsMutationRequestMemo>()
            .unwrap();
        let refused = js_ts_module_member_closure_with_work(analyzer, "pkg", "value", true, &token);
        assert!(!refused.0 && refused.1 > 0 && refused.2.is_none());
        assert_eq!(memo.fills.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn unimported_typescript_member_write_rejects_without_field_slot_keys() {
        let project = InlineTestProject::new()
            .file(
                "app.js",
                "const cp = require('child_process'); cp.execSync('true');\n",
            )
            .file("unimported.ts", "const marker = 0;\n")
            .build();
        let (_base_rules, base) = super::generation_scan_test_support::workspace(&project);
        let (before, reads) = capture(&base);
        assert!(before);
        assert!(verdict_without_field_slots(&base, &base, &reads.keys()).is_unchanged());
        project
            .file("unimported.ts")
            .write("import * as cp from 'child_process'; cp.execSync = replacement;\n")
            .unwrap();
        let (_head_rules, head) = super::generation_scan_test_support::workspace(&project);
        let (after, _) = capture(&head);
        assert!(!after);
        let verdict = verdict_without_field_slots(&base, &head, &reads.keys());
        assert!(verdict.changed().is_some(), "{verdict:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17736: nested module mutation closure used the modeled type name rather than the imported root"
    )]
    fn nested_module_closure_tracks_cross_file_writes_and_replay() {
        use crate::analyzer::read_verification::{
            ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
            verify_read_set,
        };
        let verify = |base: &WorkspaceAnalyzer,
                      head: &WorkspaceAnalyzer,
                      keys: &[crate::analyzer::ReadKey]| {
            let zero = StableDigest::sha256(b"unused verifier inputs");
            verify_read_set(
                head,
                &ChangedFacts::between(base, head),
                &HeadInputs {
                    models: zero,
                    policy_semantic_hash: zero,
                    policy_source: zero,
                    configuration: zero,
                    epoch: zero,
                },
                keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::default(),
            )
        };
        let caller =
            "const forge = require('node-forge'); forge.pki.verifyCertificateChain(ca, chain);\n";
        for changed in [
            "require('node-forge').pki.f = replacement;\n",
            "const {pki} = require('node-forge'); pki.f = replacement;\n",
            "function patch() { const {pki} = require('node-forge'); pki.f = replacement; }\n",
            "const {pki} = require('node-forge'); const {verifyCertificateChain} = pki; verifyCertificateChain.foo = replacement;\n",
            "const forge = require('node-forge'); const {pki} = forge; pki.f = replacement;\n",
            "Object.assign(require('node-forge'), { pki: replacement });\n",
        ] {
            let project = InlineTestProject::new()
                .file("app.js", caller)
                .file("other.js", "const marker = 0;\n")
                .build();
            let key = ("node-forge".to_owned(), "pki".to_owned());
            let (_base_rules, base) = super::generation_scan_test_support::workspace(&project);
            let (before, reads) = capture_query_reads(base.analyzer(), || {
                js_ts_nested_module_member_mutation_free_key(
                    base.analyzer(),
                    &key.0,
                    &key.1,
                    &CancellationToken::default(),
                )
            });
            assert!(before);
            assert_eq!(reads.unattributed_reads(), 0);
            project.file("other.js").write(changed).unwrap();
            let (_head_rules, head) = super::generation_scan_test_support::workspace(&project);
            let (after, _) = capture_query_reads(head.analyzer(), || {
                js_ts_nested_module_member_mutation_free_key(
                    head.analyzer(),
                    &key.0,
                    &key.1,
                    &CancellationToken::default(),
                )
            });
            assert!(!after, "{changed}");
            assert!(verify(&base, &head, &reads.keys()).changed().is_some());
            let (_fresh_rules, fresh) = super::generation_scan_test_support::workspace(&project);
            assert!(!js_ts_nested_module_member_mutation_free_key(
                fresh.analyzer(),
                &key.0,
                &key.1,
                &CancellationToken::default()
            ));
        }
        // A nested-only value escape must invalidate recorded nested reads while
        // leaving the one-level authority's master verdict unchanged.
        let project = InlineTestProject::new()
            .file("app.js", caller)
            .file("other.js", "const marker = 0;")
            .build();
        let (_base_rules, base) = super::generation_scan_test_support::workspace(&project);
        let (before, reads) = capture_query_reads(base.analyzer(), || {
            js_ts_nested_module_member_mutation_free_key(
                base.analyzer(),
                "node-forge",
                "pki",
                &CancellationToken::default(),
            )
        });
        assert!(before);
        assert!(js_ts_module_member_mutation_free_key(
            base.analyzer(),
            "node-forge",
            "pki",
            &CancellationToken::default()
        ));
        project
            .file("other.js")
            .write("const p = require('node-forge').pki; p.f = replacement;")
            .unwrap();
        let (_head_rules, head) = super::generation_scan_test_support::workspace(&project);
        assert!(!js_ts_nested_module_member_mutation_free_key(
            head.analyzer(),
            "node-forge",
            "pki",
            &CancellationToken::default()
        ));
        assert!(js_ts_module_member_mutation_free_key(
            head.analyzer(),
            "node-forge",
            "pki",
            &CancellationToken::default()
        ));
        assert!(verify(&base, &head, &reads.keys()).changed().is_some());

        // The one-level path asks the same authority and has the same cross-file rule.
        for other in [
            "require('node-forge').f = replacement;\n",
            "Object.assign(require('node-forge'), { f: replacement });\n",
        ] {
            let project = InlineTestProject::new()
                .file(
                    "app.js",
                    "const forge = require('node-forge'); forge.f();\n",
                )
                .file("other.js", other)
                .build();
            let (_workspace_rules, workspace) =
                super::generation_scan_test_support::workspace(&project);
            assert!(
                !js_ts_module_member_mutation_free_key(
                    workspace.analyzer(),
                    "node-forge",
                    "f",
                    &CancellationToken::default()
                ),
                "{other}"
            );
        }
    }

    #[test]
    fn error_recovered_module_scan_cannot_certify_reuse() {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("broken.js", "const = ;\n")
            .build();
        let (_workspace_rules, workspace) =
            super::generation_scan_test_support::workspace(&project);
        use crate::analyzer::Project as _;
        let source = project
            .project()
            .read_source(&project.file("broken.js"))
            .unwrap();
        let tree = brokk_bifrost_js_ts::syntax::parse_js_ts_tree(
            &project.file("broken.js"),
            &source,
            Language::JavaScript,
        )
        .unwrap();
        assert!(tree.root_node().has_error());
        let expected = brokk_bifrost_js_ts::syntax::module_member_is_mutation_free(
            tree.root_node(),
            &source,
            "child_process",
            "execSync",
        );
        let (closed, reads) = capture(&workspace);
        assert_eq!(
            closed, expected,
            "the cold scanner's bool behavior stays unchanged"
        );
        assert!(
            js_ts_module_member_mutation_answer(workspace.analyzer(), "child_process", "execSync")
                .is_none()
        );
        assert!(!js_ts_nested_module_member_mutation_free_key(
            workspace.analyzer(),
            "child_process",
            "execSync",
            &CancellationToken::default()
        ));
        assert!(!verdict_without_field_slots(&workspace, &workspace, &reads.keys()).is_unchanged());
    }

    #[test]
    fn repeated_member_mutation_scan_digests_equal() {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "app.js",
                "const cp = require('child_process'); cp.execSync('true');\n",
            )
            .file("unimported.js", "const marker = 0;\n")
            .build();
        let (_workspace_rules, workspace) =
            super::generation_scan_test_support::workspace(&project);
        let (first, reads) = capture(&workspace);
        let (second, again) = capture(&workspace);
        assert!(first && second);
        assert_eq!(reads.keys(), again.keys());
        assert_eq!(reads.digest(), again.digest());
    }

    #[test]
    fn comment_before_member_write_preserves_mutation_digest() {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "app.js",
                "const cp = require('child_process'); cp.execSync('true');\n",
            )
            .file(
                "unimported.js",
                "const cp = require('child_process'); cp.execSync = replacement;\n",
            )
            .build();
        let (_base_rules, base) = super::generation_scan_test_support::workspace(&project);
        let (before, reads) = capture(&base);
        assert!(!before);
        project.file("unimported.js").write("// comment above the first binding\nconst cp = require('child_process'); cp.execSync = replacement;\n").unwrap();
        let (_head_rules, head) = super::generation_scan_test_support::workspace(&project);
        let (after, again) = capture(&head);
        assert!(!after);
        assert_eq!(reads.digest(), again.digest());
        assert!(verdict_without_field_slots(&base, &head, &reads.keys()).is_unchanged());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14869: mutation-free dispatch scanned the ambient checkout instead of the selected view"
    )]
    fn mutation_scan_reads_the_selected_revision_not_the_physical_file() {
        const MUTATING: &str = "import * as cp from 'child_process'; cp.execSync = replacement;\n";
        const CLEAN: &str = "import * as cp from 'child_process'; cp.execSync('true');\n";
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("app.js");
        std::fs::write(&file, MUTATING).unwrap();
        let verdict = |project: Arc<dyn crate::analyzer::Project>| {
            let (_rules, workspace) =
                super::generation_scan_test_support::project_workspace(project);
            js_ts_module_member_mutation_verdict(
                workspace.analyzer(),
                "child_process",
                "execSync",
                &CancellationToken::default(),
            )
        };
        assert!(
            verdict(
                crate::revision_input::tree_builder::revision_project_with_edits(root.path(), &[],)
            ) == ModuleMemberMutationVerdict::MutationOrEscape
        );

        // The pinned view is clean while the disk bytes still mutate.
        assert!(
            verdict(
                crate::revision_input::tree_builder::revision_project_with_edits(
                    root.path(),
                    &[(file.as_path(), CLEAN)],
                )
            ) == ModuleMemberMutationVerdict::Closed
        );

        // And the reverse: a mutating pinned view over clean disk bytes.
        std::fs::write(&file, CLEAN).unwrap();
        assert!(
            verdict(
                crate::revision_input::tree_builder::revision_project_with_edits(
                    root.path(),
                    &[(file.as_path(), MUTATING)],
                )
            ) == ModuleMemberMutationVerdict::MutationOrEscape
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "owner_memo_tests.rs"]
pub mod owner_memo_tests;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "prefetch_memo_conformance.rs"]
pub mod prefetch_memo_conformance;
