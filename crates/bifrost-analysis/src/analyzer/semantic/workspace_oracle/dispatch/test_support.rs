use super::*;
use crate::analyzer::semantic::SemanticBudget;
use crate::cancellation::CancellationToken;
use crate::test_support::AnalyzerFixture;
use brokk_bifrost_analysis::analyzer::semantic::ir::artifact::SemanticArtifact;
use brokk_bifrost_analysis::analyzer::semantic::ir::model::EvidenceCompleteness;
use brokk_bifrost_analysis::analyzer::semantic::ir::model::ProofStatus;
use brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::DispatchResult;
use brokk_bifrost_analysis::analyzer::semantic::oracle::relation::CandidateCoverage;
use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticRequest;
use std::sync::Arc;

/// Exercise the constructed-origin producer inside the same kind of capture
/// used for a dispatch family receipt. Kept here so the JVM integration test
/// can install the real Java adapter before constructing the fixture.
#[doc(hidden)]
pub fn assert_constructed_origin_capture() {
    use crate::analyzer::semantic::local_value_origins::{
        LocalConstantOriginLimits, exact_local_constructed_origin,
    };
    use crate::analyzer::workspace_authority::{ReplayingMemoEntry, memo_attribution};

    let source =
        "class Origin { void target() {} void run() { Origin x = new Origin(); x.target(); } }";
    let fixture = AnalyzerFixture::new_for_language(Language::Java, &[("Origin.java", source)]);
    let file = ProjectFile::new(fixture.project_root(), "Origin.java");
    let token = CancellationToken::default();
    let mut materialization_budget = SemanticBudget::default();
    let artifact = fixture
        .analyzer
        .materialize_program_semantics(
            &file,
            &mut SemanticRequest::new(&mut materialization_budget, &token),
        )
        .expect("semantic materialization")
        .available_value()
        .cloned()
        .expect("semantic artifact");
    let call = calls_in_source_order(&artifact)
        .into_iter()
        .find(|call| {
            let row = call
                .procedure()
                .semantics()
                .call_site(call.id())
                .expect("call row");
            let span = call
                .procedure()
                .semantics()
                .source_mapping(row.source)
                .expect("call source")
                .locator
                .anchor()
                .span();
            source.get(span.start_byte() as usize..span.end_byte() as usize) == Some("x.target()")
        })
        .expect("instance call");
    let receiver = call
        .procedure()
        .semantics()
        .call_site(call.id())
        .unwrap()
        .receiver
        .unwrap();
    let analyzer = fixture.analyzer.analyzer();

    for case in ["work cap", "cancelled", "success"] {
        let cancellation = CancellationToken::default();
        if case == "cancelled" {
            cancellation.cancel();
        }
        let mut limits = LocalConstantOriginLimits::default();
        if case == "work cap" {
            limits.max_work = 1;
        }
        let mut budget = SemanticBudget::producer();
        let entry = ReplayingMemoEntry::capture(&memo_attribution(analyzer), || {
            let origin = exact_local_constructed_origin(
                &fixture.analyzer,
                call.procedure(),
                receiver,
                call.id(),
                limits,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            );
            // The dispatch consumer joins the producer's explicit verdict
            // before its family capture closes.
            analyzer.join_reuse_verdict(origin.reuse);
            origin
        });
        let dependent = entry.execution_dependent();
        let (origin, reads) = entry.into_parts();
        assert_eq!(dependent, case != "success", "{case}");
        assert_eq!(
            reads.channels.execution_dependences > 0,
            dependent,
            "{case}"
        );
        assert_eq!(reads.channels.budget_dependences, 0, "{case}");
        assert!(!reads.channels.reuse_refused, "{case}");
        assert_eq!(budget.refusal_count(), 0, "{case}");
        assert_eq!(origin.reuse.is_content(), case == "success", "{case}");
        assert_eq!(origin.budget_exhausted, case == "work cap", "{case}");
        assert_eq!(origin.cancelled, case == "cancelled", "{case}");
        assert_eq!(origin.allocation.is_some(), case == "success", "{case}");
    }
}

#[doc(hidden)]
pub fn semantic_call_fixture_for_language(
    language: Language,
    name: &str,
    source: &str,
) -> (AnalyzerFixture, crate::analyzer::semantic::CallSiteHandle) {
    let fixture = AnalyzerFixture::new_for_language(language, &[(name, source)]);
    if language == Language::Python {
        crate::test_support::prepare_python_resolution_for_test(&fixture.analyzer);
    }
    let file = ProjectFile::new(fixture.project_root(), name);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = fixture
        .analyzer
        .materialize_program_semantics(&file, &mut SemanticRequest::new(&mut budget, &cancellation))
        .expect("semantic materialization")
        .available_value()
        .cloned()
        .expect("semantic artifact");
    let call = first_call_in_artifact(&artifact);
    (fixture, call)
}

#[doc(hidden)]
pub fn first_call_in_artifact(
    artifact: &Arc<SemanticArtifact>,
) -> crate::analyzer::semantic::CallSiteHandle {
    let procedure = artifact
        .procedures()
        .iter()
        .find(|procedure| !procedure.call_sites().is_empty())
        .expect("caller procedure");
    artifact
        .procedure_handle(procedure.id())
        .and_then(|procedure| procedure.call_site_handle(procedure.semantics().call_sites()[0].id))
        .expect("scoped call handle")
}

#[doc(hidden)]
pub fn assert_proven_local_dispatch(
    result: &DispatchResult,
    declared_target: crate::analyzer::semantic::ProcedureId,
) {
    assert_eq!(result.coverage(), CandidateCoverage::Exhaustive);
    assert_eq!(result.candidates().len(), 1);
    assert_eq!(result.candidates()[0].target().id(), declared_target);
    assert_eq!(result.candidates()[0].proof(), &ProofStatus::Proven);
    assert_eq!(
        result.candidates()[0].completeness(),
        &EvidenceCompleteness::Complete
    );
}

/// A minted identity as `(owner FQN, member, arity, has_receiver)`, or
/// `None` when the call reached an external boundary that names no
/// bindable identity.
#[doc(hidden)]
pub type MintedIdentity = Option<(String, String, u32, bool)>;

#[doc(hidden)]
pub fn calls_in_source_order(
    artifact: &Arc<SemanticArtifact>,
) -> Vec<crate::analyzer::semantic::CallSiteHandle> {
    let mut calls = artifact
        .procedures()
        .iter()
        .flat_map(|procedure| {
            let handle = artifact
                .procedure_handle(procedure.id())
                .expect("artifact procedure has a scoped handle");
            procedure.call_sites().iter().map(move |call| {
                let handle = handle
                    .call_site_handle(call.id)
                    .expect("semantic call has a scoped handle");
                let range = exact_call_range(&handle).expect("semantic call has a source mapping");
                ((range.start_byte, range.end_byte), handle)
            })
        })
        .collect::<Vec<_>>();
    calls.sort_by_key(|(span, _)| *span);
    calls.into_iter().map(|(_, call)| call).collect()
}

/// The canonical external identity every call in `source` publishes, keyed
/// by the exact source text of the call.
#[doc(hidden)]
pub fn external_call_identities(
    language: Language,
    rel_path: &str,
    source: &str,
) -> Vec<(String, MintedIdentity)> {
    let fixture = AnalyzerFixture::new_for_language(language, &[(rel_path, source)]);
    if language == Language::Rust {
        let token = crate::CancellationToken::new();
        let outcome = fixture
            .analyzer
            .ensure_resolution_for_languages(&[language], &token, &token)
            .unwrap();
        assert!(
            matches!(outcome, crate::analyzer::ResolutionEnsureOutcome::Ready(_)),
            "{outcome:?}"
        );
    }
    external_call_identities_in(&fixture, rel_path, source)
}

/// The same identities, read through an already prepared fixture so a test
/// can activate the declaration model the resolver's identity proof needs
/// before asking.
#[doc(hidden)]
pub fn external_call_identities_in(
    fixture: &AnalyzerFixture,
    rel_path: &str,
    source: &str,
) -> Vec<(String, MintedIdentity)> {
    let file = ProjectFile::new(fixture.project_root(), rel_path);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = fixture
        .analyzer
        .materialize_program_semantics(&file, &mut SemanticRequest::new(&mut budget, &cancellation))
        .expect("semantic materialization")
        .available_value()
        .cloned()
        .expect("semantic artifact");
    let oracle = fixture.analyzer.semantic_oracle_provider();
    let mut identities = Vec::new();
    for procedure in artifact.procedures() {
        for call in procedure.call_sites() {
            let handle = artifact
                .procedure_handle(procedure.id())
                .and_then(|procedure| procedure.call_site_handle(call.id))
                .expect("scoped call handle");
            let span = procedure
                .source_mapping(call.source)
                .expect("call source mapping")
                .locator
                .anchor()
                .span();
            let text = source[span.start_byte() as usize..span.end_byte() as usize].to_owned();
            let mut budget = SemanticBudget::default();
            let outcome = oracle
                .resolve_call(
                    &handle,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("external dispatch runs");
            let result = outcome
                .available_value()
                .expect("external dispatch retains a result");
            let target = result
                .boundaries()
                .iter()
                .find_map(DispatchBoundary::unmaterialized_external_target)
                .map(|target| {
                    (
                        target.owner_fqn().to_owned(),
                        target.member().to_owned(),
                        target.arity(),
                        target.has_receiver(),
                    )
                });
            identities.push((text, target));
        }
    }
    identities.sort();
    identities
}

#[doc(hidden)]
pub fn dispatch_target_shape(outcome: &SemanticOutcome<DispatchResult>) -> Vec<String> {
    outcome
        .available_value()
        .expect("dispatch retains an answer")
        .candidates()
        .iter()
        .map(|candidate| format!("{:?}", candidate.target().semantics().locator()))
        .collect()
}

/// Dispatch must materialize an adapter-proven local target, whether the callee
/// is a lexical callable value binding or a callable written in place such as
/// an immediately invoked function expression. Returns the declared target so
/// the caller can assert the exact procedure.
#[doc(hidden)]
pub fn assert_declared_local_dispatch_is_used(
    language: Language,
    name: &str,
    source: &str,
) -> crate::analyzer::semantic::ProcedureId {
    let (fixture, call) = semantic_call_fixture_for_language(language, name, source);
    let declared_target = match &call
        .procedure()
        .semantics()
        .call_site(call.id())
        .expect("call belongs to its procedure")
        .declared_targets
    {
        CallableTargetResolution::Proven(CallableTarget::Local(target)) => *target,
        other => panic!("expected one adapter-proven local target, got {other:?}"),
    };
    let artifact = Arc::clone(call.procedure().artifact());
    let mut session = fixture
        .analyzer
        .semantic_oracle_provider()
        .prepare_call_dispatch_session_retained_across_calls(artifact);
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = session
        .resolve_declared_indirect_local_call(
            &call,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("declared local dispatch answer");
    let Some(SemanticOutcome::Complete { value, .. }) = outcome else {
        panic!("an adapter-proven local target must materialize: {outcome:?}");
    };
    assert_proven_local_dispatch(&value, declared_target);
    assert!(
        !value.candidates()[0].provenance().is_empty(),
        "a materialized local target retains dispatch provenance"
    );
    assert_eq!(budget.used().source_bytes, source.len());
    assert!(session.retained_bytes() >= source.len());
    declared_target
}

thread_local! {
    static INERT_DROP_COMPUTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INERT_DROP_PREDICATES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn note_inert_drop_predicate() {
    INERT_DROP_PREDICATES.with(|count| count.set(count.get() + 1));
}

#[doc(hidden)]
pub fn inert_drop_predicates() -> usize {
    INERT_DROP_PREDICATES.with(std::cell::Cell::get)
}

pub(super) fn note_inert_drop_computation() {
    INERT_DROP_COMPUTATIONS.with(|count| count.set(count.get() + 1));
}

/// Number of completed inert-Drop computations on this test thread.
#[doc(hidden)]
pub fn inert_drop_computations() -> usize {
    INERT_DROP_COMPUTATIONS.with(std::cell::Cell::get)
}

/// Opaque identities let integration tests distinguish replay from recomputation.
#[doc(hidden)]
pub fn inert_drop_query_proofs(
    workspace: &WorkspaceAnalyzer,
) -> Vec<brokk_bifrost_core::retention_budget::Retained<impl Send + Sync>> {
    let Some(region) = inert_drop_query_region(workspace) else {
        return Vec::new();
    };
    region
        .keys_for_test()
        .iter()
        .filter_map(|key| region.get(key))
        .collect()
}

/// Evict the request's proof entries through the ordinary region eviction path.
pub fn evict_inert_drop_query_proofs(workspace: &WorkspaceAnalyzer) {
    if let Some(region) = inert_drop_query_region(workspace) {
        region.evict_all_for_test();
    }
}

fn inert_drop_query_region(workspace: &WorkspaceAnalyzer) -> Option<InertDropQueryEntries> {
    use crate::analyzer::i_analyzer::{
        current_outer_request, current_request_cache_domain, in_quiet_read_verification,
    };
    use brokk_bifrost_core::analyzer::outer_request::RequestEntryKey;

    if current_request_cache_domain().is_some() || in_quiet_read_verification() {
        return None;
    }
    let memo = current_outer_request()?
        .resource_if_present::<RequestInertDropQueryMemo>(&RequestEntryKey::InertDropQueryMemo)?;
    let analyzer = workspace.analyzer();
    let registry = analyzer.owned_lookup_memo()?;
    let analyzer_id = analyzer.request_memo_owner_id();
    let regions = memo
        .regions
        .lock()
        .expect("request inert Drop memo poisoned");
    regions
        .as_ref()?
        .iter()
        .find(|(owner, id, _, _)| owner.ptr_eq(registry.owner()) && *id == analyzer_id)
        .map(|(_, _, region, _)| region.clone())
}

thread_local! {
    static INERT_DROP_ADMISSION_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run a publication just after a warm proof's dependencies have been restored.
#[doc(hidden)]
pub fn with_inert_drop_admission_hook_for_test<T>(
    hook: impl FnOnce() + 'static,
    read: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INERT_DROP_ADMISSION_HOOK.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    INERT_DROP_ADMISSION_HOOK.with(|slot| {
        assert!(slot.borrow_mut().replace(Box::new(hook)).is_none());
    });
    let _reset = Reset;
    let result = read();
    INERT_DROP_ADMISSION_HOOK.with(|slot| {
        assert!(
            slot.borrow().is_none(),
            "warm Drop proof never restored dependencies"
        );
    });
    result
}

pub(super) fn run_inert_drop_admission_hook() {
    if let Some(hook) = INERT_DROP_ADMISSION_HOOK.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
}

/// A query scope whose semantic-model overlay is pending, so that no request
/// fence can form while it is held.
#[doc(hidden)]
pub fn pending_semantic_model_scope(
    analyzer: &dyn crate::analyzer::IAnalyzer,
) -> crate::analyzer::AnalyzerQueryScope<'_> {
    use crate::analyzer::semantic_model::{
        SemanticModelActivationRead, SemanticModelInput, SemanticModelOverlayStatus,
        SemanticModelWarmStage,
    };
    crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        analyzer,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::Pending {
                stage: SemanticModelWarmStage::SelectedNotPublished,
                pending_acquisitions: Vec::new(),
                shipped_pack_acquisition: None,
            },
        )),
    )
}

thread_local! {
    static GAP_SWEEP_STATS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

pub fn gap_sweep_stats() -> (usize, usize) {
    GAP_SWEEP_STATS.with(std::cell::Cell::get)
}

pub(super) fn note_gap_sweep_hit() {
    GAP_SWEEP_STATS.with(|stats| {
        let (hits, admissions) = stats.get();
        stats.set((hits + 1, admissions));
    });
}

pub(super) fn note_gap_admission() {
    GAP_SWEEP_STATS.with(|stats| {
        let (hits, admissions) = stats.get();
        stats.set((hits, admissions + 1));
    });
}

thread_local! {
    static GAP_SWEEP_DISABLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn gap_sweep_disabled() -> bool {
    GAP_SWEEP_DISABLED.with(std::cell::Cell::get)
}

pub fn without_gap_sweep<T>(read: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            GAP_SWEEP_DISABLED.with(|slot| slot.set(self.0));
        }
    }
    let _restore = Restore(GAP_SWEEP_DISABLED.with(|slot| slot.replace(true)));
    read()
}

thread_local! {
    static GAP_SWEEP_SETUP_STATS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}
pub fn gap_sweep_setup_stats() -> (usize, usize) {
    GAP_SWEEP_SETUP_STATS.with(std::cell::Cell::get)
}
pub(super) fn note_gap_sweep_fence_capture() {
    GAP_SWEEP_SETUP_STATS.with(|s| {
        let (f, i) = s.get();
        s.set((f + 1, i));
    });
}
pub(super) fn note_gap_sweep_insert() {
    GAP_SWEEP_SETUP_STATS.with(|s| {
        let (f, i) = s.get();
        s.set((f, i + 1));
    });
}

#[doc(hidden)]
pub fn supplied_js_ts_direct_receiver(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    call: &crate::analyzer::semantic::CallSiteHandle,
) -> bool {
    super::js_ts_supplied_direct_receiver(analyzer, call)
}

#[doc(hidden)]
pub fn inert_drop_with_macro_for_test(
    gap: &SemanticGap,
    procedure: &ProcedureHandle,
    workspace: &WorkspaceAnalyzer,
    request: &mut SemanticRequest<'_>,
    macro_proofs: crate::analyzer::usages::call_conversion::NativeMacroProofSession<'_>,
    inert: &mut Option<
        brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::value_flow::InertDropGlueMemo,
    >,
) -> Result<GapDischargeVerdict, SemanticProviderError> {
    super::inert_drop_glue_discharges_gap_with_macro_proofs(
        gap,
        procedure,
        workspace,
        request,
        inert,
        Some(macro_proofs),
    )
}

thread_local! {
    static INERT_DROP_COLD_PROOFS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn inert_drop_cold_proofs() -> usize {
    INERT_DROP_COLD_PROOFS.with(std::cell::Cell::get)
}

pub(super) fn note_inert_drop_cold_proof() {
    INERT_DROP_COLD_PROOFS.with(|count| count.set(count.get() + 1));
}

thread_local! {
    static ALLOCATION_HOOK: std::cell::Cell<Option<&'static dyn crate::analyzer::languages::LanguageSupport>> = const { std::cell::Cell::new(None) };
}

pub struct AllocationHookGuard;
impl Drop for AllocationHookGuard {
    fn drop(&mut self) {
        ALLOCATION_HOOK.with(|slot| slot.set(None));
    }
}

pub fn override_allocation_hook(
    support: &'static dyn crate::analyzer::languages::LanguageSupport,
) -> AllocationHookGuard {
    ALLOCATION_HOOK.with(|slot| assert!(slot.replace(Some(support)).is_none()));
    AllocationHookGuard
}

pub(super) fn allocation_hook_override()
-> Option<&'static dyn crate::analyzer::languages::LanguageSupport> {
    ALLOCATION_HOOK.with(|slot| slot.get())
}

struct StoppedAllocationHook(u8);
impl crate::analyzer::store::StoreLanguageSupport for StoppedAllocationHook {}
impl crate::analyzer::languages::LanguageSupport for StoppedAllocationHook {
    fn build_analyzer(
        &self,
        _: Arc<dyn crate::analyzer::Project>,
        _: crate::analyzer::AnalyzerConfig,
        _: crate::analyzer::AnalyzerStoreContext,
        _: Option<crate::analyzer::BuildProgress>,
    ) -> Result<
        crate::analyzer::multi_analyzer::AnalyzerDelegate,
        brokk_bifrost_store_api::error::StoreError,
    > {
        unimplemented!()
    }
    fn forward_query_provider<'a>(
        &self,
        _: &'a dyn crate::analyzer::IAnalyzer,
    ) -> Option<&'a dyn crate::analyzer::ForwardQueryProvider> {
        None
    }
    fn declaration_ranges_limited(
        &self,
        _: &dyn crate::analyzer::IAnalyzer,
        _: &crate::analyzer::CodeUnit,
        _: usize,
    ) -> Option<brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<crate::analyzer::Range>>
    {
        None
    }
    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        unimplemented!()
    }
    fn ecosystem(&self) -> crate::analyzer::UsageEcosystem {
        unimplemented!()
    }
    fn reference_usage_strategy(&self) -> &'static dyn crate::analyzer::usages::GraphUsageAnalyzer {
        unimplemented!()
    }
    fn reference_graph_backend(&self) -> crate::analyzer::languages::LanguageGraphBackend {
        unimplemented!()
    }
    fn definition_allocation_selector_method(
        &self,
        _: &dyn crate::analyzer::IAnalyzer,
        _: crate::analyzer::QueryToken<'_>,
        _: &ProjectFile,
        _: &str,
        _: tree_sitter::Node<'_>,
        _: tree_sitter::Node<'_>,
        _: &str,
        _: usize,
        _: crate::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        _: Option<&CancellationToken>,
        _: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> BoundedResolution<Option<CodeUnit>> {
        ALLOCATION_HOOK_CALLS.with(|calls| calls.set(calls.get() + 1));
        let work = Default::default();
        match self.0 {
            0 => BoundedResolution::Complete { value: None, work },
            1 => BoundedResolution::Exceeded { limit: crate::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::ResolutionRounds, work },
            2 => BoundedResolution::Unavailable { reason: "provider_rows_incomplete", work },
            3 => BoundedResolution::Cancelled { work },
            _ => unreachable!(),
        }
    }
}
thread_local! { static ALLOCATION_HOOK_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
static ALLOCATION_HOOKS: [StoppedAllocationHook; 4] = [
    StoppedAllocationHook(0),
    StoppedAllocationHook(1),
    StoppedAllocationHook(2),
    StoppedAllocationHook(3),
];
pub fn stopped_allocation_hook(kind: usize) -> AllocationHookGuard {
    ALLOCATION_HOOK_CALLS.with(|calls| calls.set(0));
    override_allocation_hook(&ALLOCATION_HOOKS[kind])
}
pub fn allocation_hook_calls() -> usize {
    ALLOCATION_HOOK_CALLS.with(|calls| calls.get())
}
