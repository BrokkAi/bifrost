use super::*;
use crate::analyzer::semantic::SemanticBudget;

/// Exercise two real point lookups through the same retained scalar session.
pub fn scalar_provider_stop_recovery(
    analyzer: &dyn IAnalyzer,
    request: DefinitionLookupRequest,
    file: ProjectFile,
    source: Arc<str>,
    tree: &Tree,
) -> (
    Vec<CallTargetLookupOutcome>,
    Vec<CallTargetLookupOutcome>,
    bool,
) {
    let scope =
        AnalyzerQueryScope::with_outer_request(analyzer, crate::analyzer::OuterRequest::new());
    let mut session = ScalarCallTargetSession::new(analyzer);
    let first =
        brokk_bifrost_core::analyzer::carried_context::with_unprepared_provider_for_test(|| {
            session.resolve(
                scope.token(),
                vec![request.clone()],
                file.clone(),
                source.clone(),
                tree,
                None,
            )
        });
    let store_failed = scope.store_error().is_some();
    let second = session.resolve(scope.token(), vec![request], file, source, tree, None);
    (first, second, store_failed)
}

/// Explicit test-only access for cross-crate batch/cache regression tests.
pub fn resolve_definition_requests<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    requests: Vec<DefinitionLookupRequest>,
    cancellation: Option<&CancellationToken>,
    operation: Option<NavigationOperation>,
) -> Vec<DefinitionLookupOutcome> {
    super::resolve_definition_requests(analyzer, token, context, requests, cancellation, operation)
}

#[doc(hidden)]
pub fn navigation(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    definition: DefinitionLookupOutcome,
    operation: NavigationOperation,
) -> NavigationLookupOutcome {
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut context = DefinitionBatchContext::new(analyzer, scope.token());
    navigation_lookup_outcome(
        analyzer,
        scope.token(),
        &mut context,
        file,
        definition.into(),
        language_for_file(file),
        operation,
    )
}

thread_local! {
    static PREPARATION_WORK: std::cell::Cell<(usize, usize, usize, usize)> = const { std::cell::Cell::new((0, 0, 0, 0)) };
}

/// Parser invocations, line-start bytes, and prepared files on this query thread.
pub fn preparation_work() -> (usize, usize, usize, usize) {
    PREPARATION_WORK.with(std::cell::Cell::get)
}

thread_local! {
    static RESOLVER_BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Call-target resolver batches started on this query thread (one per
/// `resolve_call_target_batch_with_preparation` call).
pub fn resolver_batches() -> usize {
    RESOLVER_BATCHES.with(std::cell::Cell::get)
}

pub(super) fn count_resolver_batch() {
    RESOLVER_BATCHES.with(|count| count.set(count.get() + 1));
}

pub(super) fn count_preparation_work(parses: usize, bytes: usize, preparations: usize) {
    PREPARATION_WORK.with(|work| {
        let old = work.get();
        work.set((old.0 + parses, old.1 + bytes, old.2 + preparations, old.3));
    });
}

pub(super) fn count_source_validation_bytes(bytes: usize) {
    PREPARATION_WORK.with(|work| {
        let old = work.get();
        work.set((old.0, old.1, old.2, old.3 + bytes));
    });
}

// Wrap each real resolver construction without replacing its language hooks.
pub(super) type ResolverWrapper<'a> = Box<
    dyn FnMut(
            Box<dyn DefinitionBatchResolver<'a> + 'a>,
        ) -> Box<dyn DefinitionBatchResolver<'a> + 'a>
        + 'a,
>;

#[derive(Default)]
struct QueryFaultState {
    enabled: bool,
    inject: bool,
    content: bool,
    consulted: bool,
    execution: bool,
    budget: bool,
    cycle: bool,
    stale: bool,
    cancelled_truncated: bool,
    calls: usize,
}
thread_local! {
    static FAULT_STATE: std::cell::RefCell<QueryFaultState> = std::cell::RefCell::new(QueryFaultState::default());
}

/// Scope an injected selected lookup failure to this query thread.
pub fn with_selected_definition_fault<T>(inject: bool, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FAULT_STATE.with(|state| *state.borrow_mut() = QueryFaultState::default());
        }
    }
    FAULT_STATE.with(|state| {
        assert!(!state.borrow().enabled);
        *state.borrow_mut() = QueryFaultState {
            enabled: true,
            inject,
            content: false,
            consulted: false,
            execution: false,
            budget: false,
            cycle: false,
            stale: false,
            cancelled_truncated: false,
            calls: 0,
        };
    });
    let _reset = Reset;
    f()
}

/// Inject a deterministic content gap through the selected lookup.
pub fn with_selected_definition_content<T>(f: impl FnOnce() -> T) -> T {
    with_selected_definition_fault(true, || {
        FAULT_STATE.with(|state| state.borrow_mut().content = true);
        f()
    })
}

/// Inject a deterministic consulted-import gap.
pub fn with_selected_definition_consulted_gap<T>(f: impl FnOnce() -> T) -> T {
    with_selected_definition_content(|| {
        FAULT_STATE.with(|state| state.borrow_mut().consulted = true);
        f()
    })
}

/// Inject an evidenced operational incomplete selected lookup.
pub fn with_selected_definition_execution<T>(f: impl FnOnce() -> T) -> T {
    with_selected_definition_fault(true, || {
        FAULT_STATE.with(|state| state.borrow_mut().execution = true);
        f()
    })
}

/// Inject an operational stop alongside a consulted import gap.
pub fn with_selected_definition_execution_and_consulted_gap<T>(f: impl FnOnce() -> T) -> T {
    with_selected_definition_execution(|| {
        FAULT_STATE.with(|state| state.borrow_mut().consulted = true);
        f()
    })
}

/// Inject an exact selected-lookup budget stop.
pub fn with_selected_definition_budget<T>(f: impl FnOnce() -> T) -> T {
    with_selected_definition_fault(true, || {
        FAULT_STATE.with(|state| state.borrow_mut().budget = true);
        f()
    })
}

/// Inject an operation-local cyclic prefix stop.
pub fn with_selected_definition_cycle<T>(f: impl FnOnce() -> T) -> T {
    with_selected_definition_fault(true, || {
        FAULT_STATE.with(|state| state.borrow_mut().cycle = true);
        f()
    })
}

/// Inject a stale selected operation with its Snapshot execution cause.
pub fn with_selected_definition_stale<T>(f: impl FnOnce() -> T) -> T {
    with_selected_definition_fault(true, || {
        FAULT_STATE.with(|state| state.borrow_mut().stale = true);
        f()
    })
}

/// Inject a cancelled selected lookup with a truncated import inventory.
pub fn with_selected_definition_cancelled_truncated<T>(f: impl FnOnce() -> T) -> T {
    with_selected_definition_fault(true, || {
        FAULT_STATE.with(|state| state.borrow_mut().cancelled_truncated = true);
        f()
    })
}

pub fn selected_definition_fault_calls() -> usize {
    FAULT_STATE.with(|state| state.borrow().calls)
}

pub(super) fn wrap_selected_definition_fault<'a>(
    real: Box<dyn DefinitionBatchResolver<'a> + 'a>,
) -> Box<dyn DefinitionBatchResolver<'a> + 'a> {
    if FAULT_STATE.with(|state| state.borrow().enabled) {
        Box::new(QueryFault { real })
    } else {
        real
    }
}

struct QueryFault<'a> {
    real: Box<dyn DefinitionBatchResolver<'a> + 'a>,
}
impl<'a> DefinitionBatchResolver<'a> for QueryFault<'a> {
    fn retains_selected_operation(&self) -> bool {
        self.real.retains_selected_operation()
    }
    fn release_file_operation(&mut self) {
        self.real.release_file_operation();
    }
    fn enter_dependent_read_frame(
        &self,
    ) -> brokk_bifrost_store_api::error::Result<Option<OperationReadFrame<'_>>> {
        self.real.enter_dependent_read_frame()
    }
    fn with_dependent_dispatch(
        &mut self,
        continuation: &mut DependentDispatchContinuation<'_>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        self.real.with_dependent_dispatch(continuation)
    }
    fn expand_imported_external_callee(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        file: &ProjectFile,
        callee_text: &str,
        site: Option<&crate::analyzer::languages::ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<crate::analyzer::languages::ImportedExternalCallee>,
        crate::analyzer::read_ledger::DerivationExecutionCause,
    > {
        self.real
            .expand_imported_external_callee(analyzer, file, callee_text, site)
    }
    fn retain_file_operation(&mut self) {
        self.real.retain_file_operation();
    }
    fn make_file_operation_dormant(&mut self) {
        self.real.make_file_operation_dormant();
    }
    fn release_before_store_read(&mut self) {
        self.real.release_before_store_read();
    }
    fn prepare_conversion_proofs(
        &mut self,
        cancellation: &CancellationToken,
    ) -> crate::analyzer::store::Result<()> {
        self.real.prepare_conversion_proofs(cancellation)
    }
    fn standard_macro_identity(
        &mut self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        token: QueryToken<'_>,
        cancellation: &CancellationToken,
        budget: &mut SemanticBudget,
    ) -> Result<
        Option<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>,
        crate::analyzer::semantic::SemanticBudgetExceeded,
    > {
        self.real
            .standard_macro_identity(file, syntax, token, cancellation, budget)
    }
    fn precompute(
        &mut self,
        analyzer: &dyn IAnalyzer,
        context: &mut DefinitionBatchContext<'_, '_>,
        requests: &[DefinitionLookupRequest],
        cancellation: Option<&CancellationToken>,
    ) {
        self.real
            .precompute(analyzer, context, requests, cancellation);
    }
    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'_>,
        context: &mut DefinitionBatchContext<'a, '_>,
        request: &DefinitionLookupRequest,
        source: &Arc<str>,
        tree: &Option<Tree>,
        site: &ResolvedReferenceSite,
        operation: Option<NavigationOperation>,
        cancellation: Option<&CancellationToken>,
        go_session: Option<&ResolutionSession>,
        request_index: Option<usize>,
    ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution> {
        if let Some((content, consulted, execution, budget, cycle, stale, cancelled_truncated)) =
            FAULT_STATE.with(|state| {
                let mut state = state.borrow_mut();
                if state.enabled && (site.text == "g" || site.text == "bridge::g") {
                    state.calls += 1;
                    state.inject.then_some((
                        state.content,
                        state.consulted,
                        state.execution,
                        state.budget,
                        state.cycle,
                        state.stale,
                        state.cancelled_truncated,
                    ))
                } else {
                    None
                }
            })
        {
            assert!(tree.is_some(), "fault follows real source preparation");
            let outcome = if stale {
                diagnostic_outcome(
                    DefinitionLookupStatus::Unavailable,
                    "native_stale",
                    "injected stale selected operation",
                )
                .with_incomplete_reason(DefinitionLookupReason::Execution(
                    crate::analyzer::read_ledger::DerivationExecutionCause::Snapshot,
                ))
            } else if cancelled_truncated {
                diagnostic_outcome(
                    DefinitionLookupStatus::Cancelled,
                    IMPORT_BINDINGS_TRUNCATED_DIAGNOSTIC,
                    "injected cancellation with truncated dispatch",
                )
                .with_incomplete_reason(DefinitionLookupReason::Execution(
                    crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled,
                ))
            } else if content {
                diagnostic_outcome(
                    DefinitionLookupStatus::Incomplete,
                    "test_content_gap",
                    "injected content gap",
                )
                .with_incomplete_reason(if consulted {
                    DefinitionLookupReason::ConsultedImportGap
                } else {
                    DefinitionLookupReason::UnprojectedDefinition {
                        target_files: Vec::new(),
                    }
                })
            } else if cycle {
                let mut outcome = diagnostic_outcome(
                    DefinitionLookupStatus::Incomplete,
                    "test_cycle_stop",
                    "injected cyclic prefix stop",
                );
                outcome.incomplete_evidence = Some(DefinitionLookupEvidence {
                    completion: brokk_bifrost_store_api::resolution::ResolutionCompletion::incomplete([
                        brokk_bifrost_store_api::resolution::ResolutionIncompleteReason::CyclicPrefixDependency(
                            brokk_bifrost_store_api::resolution::SemanticId::for_test("17939 cyclic prefix"),
                        ),
                    ]),
                    reasons: Vec::new(), snapshot_stops: Vec::new(), frozen_reasons: Vec::new(),
                });
                outcome
            } else if budget {
                diagnostic_outcome(
                    DefinitionLookupStatus::ExceededBudget(brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork),
                    "test_budget_stop", "injected selected lookup budget stop",
                )
            } else if execution {
                diagnostic_outcome(
                    DefinitionLookupStatus::Incomplete,
                    "test_execution_gap",
                    "injected execution gap",
                )
                .with_incomplete_reason(DefinitionLookupReason::Execution(
                    crate::analyzer::read_ledger::DerivationExecutionCause::Provider,
                ))
            } else {
                diagnostic_outcome(
                    DefinitionLookupStatus::Unavailable,
                    "native_store_error",
                    "#17939 injected selected operation failure",
                )
            };
            let outcome = if execution && consulted {
                outcome.with_incomplete_reason(DefinitionLookupReason::ConsultedImportGap)
            } else {
                outcome
            };
            return std::ops::ControlFlow::Break(outcome.into());
        }
        self.real.resolve_definition_dispatch(
            analyzer,
            token,
            context,
            request,
            source,
            tree,
            site,
            operation,
            cancellation,
            go_session,
            request_index,
        )
    }
}

/// Real two-file definition/standard-macro dispatch across an injected fault.
pub fn assert_dispatch_failure_isolation(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    faults: &[Option<&'static str>],
) {
    use crate::analyzer::semantic::SemanticBudget;
    use crate::analyzer::semantic::workspace_oracle::dispatch::RequestDispatchOperations;
    use std::cell::Cell;
    use std::rc::Rc;

    struct Fault<'a> {
        real: Box<dyn DefinitionBatchResolver<'a> + 'a>,
        diagnostic: Option<&'static str>,
    }
    impl<'a> DefinitionBatchResolver<'a> for Fault<'a> {
        fn retain_file_operation(&mut self) {
            self.real.retain_file_operation();
        }
        fn make_file_operation_dormant(&mut self) {
            self.real.make_file_operation_dormant();
        }
        fn release_before_store_read(&mut self) {
            self.real.release_before_store_read();
        }
        fn prepare_conversion_proofs(
            &mut self,
            cancellation: &CancellationToken,
        ) -> crate::analyzer::store::Result<()> {
            self.real.prepare_conversion_proofs(cancellation)
        }
        fn standard_macro_identity(
            &mut self,
            file: &ProjectFile,
            syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
            token: QueryToken<'_>,
            cancellation: &CancellationToken,
            budget: &mut SemanticBudget,
        ) -> Result<
            Option<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>,
            crate::analyzer::semantic::SemanticBudgetExceeded,
        > {
            self.real
                .standard_macro_identity(file, syntax, token, cancellation, budget)
        }
        fn precompute(
            &mut self,
            analyzer: &dyn IAnalyzer,
            context: &mut DefinitionBatchContext<'_, '_>,
            requests: &[DefinitionLookupRequest],
            cancellation: Option<&CancellationToken>,
        ) {
            self.real
                .precompute(analyzer, context, requests, cancellation);
        }
        #[allow(clippy::too_many_arguments)]
        fn resolve_definition_dispatch(
            &mut self,
            analyzer: &'a dyn IAnalyzer,
            token: QueryToken<'_>,
            context: &mut DefinitionBatchContext<'a, '_>,
            request: &DefinitionLookupRequest,
            source: &Arc<str>,
            tree: &Option<Tree>,
            site: &ResolvedReferenceSite,
            operation: Option<NavigationOperation>,
            cancellation: Option<&CancellationToken>,
            go_session: Option<&ResolutionSession>,
            request_index: Option<usize>,
        ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution> {
            if let Some(kind) = self.diagnostic {
                assert!(tree.is_some(), "fault follows real source preparation");
                return std::ops::ControlFlow::Break(
                    diagnostic_outcome(
                        DefinitionLookupStatus::Unavailable,
                        kind,
                        "#15936 injected selected operation failure",
                    )
                    .into(),
                );
            }
            self.real.resolve_definition_dispatch(
                analyzer,
                token,
                context,
                request,
                source,
                tree,
                site,
                operation,
                cancellation,
                go_session,
                request_index,
            )
        }
    }

    let analyzer = workspace.analyzer();
    let cancellation = CancellationToken::default();
    let operations = RequestDispatchOperations::default();
    operations.begin(analyzer, &cancellation);
    let constructions = Rc::new(Cell::new(0));
    let count = Rc::clone(&constructions);
    let expected_sticky = faults[0] == Some("native_store_error");
    let expected_second_failure = faults.get(1).copied().flatten().is_some();
    let faults = faults.to_vec();
    let mut scalar = ScalarCallTargetSession::new(analyzer);
    scalar.resolver_wrapper = Some(Box::new(move |real| {
        let index = count.get();
        count.set(index + 1);
        Box::new(Fault {
            real,
            diagnostic: faults.get(index).copied().flatten(),
        })
    }));
    operations.install_definition_session_for_test(Language::Rust, Box::new(scalar));
    let mut prior_sticky = false;
    for index in 0..2 {
        let path = if index == 0 {
            "src/first.rs"
        } else {
            "src/second.rs"
        };
        let file = ProjectFile::new(analyzer.project().root(), path);
        let source: Arc<str> = std::fs::read_to_string(analyzer.project().root().join(path))
            .unwrap()
            .into();
        let tree = parse_tree_for_language(&file, Language::Rust, &source).unwrap();
        let root = tree.root_node();
        let function = root.named_child(1).unwrap();
        let body = function.child_by_field_name("body").unwrap();
        let call = body.named_child(0).unwrap().named_child(0).unwrap();
        let name = call.child_by_field_name("function").unwrap();
        let request = DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(name.start_byte()),
            end_byte: Some(name.end_byte()),
        };
        operations.with_definitions(analyzer, Language::Rust, &cancellation, |session, token| {
            let outcomes = session.resolve(
                token,
                vec![request],
                file.clone(),
                Arc::clone(&source),
                &tree,
                Some(&cancellation),
            );
            if index == 0 || expected_second_failure {
                assert!(
                    outcomes.iter().any(
                        |outcome| outcome.outcome.status == DefinitionLookupStatus::Unavailable
                    ),
                    "{outcomes:?}"
                );
            }
            if index == 1 {
                let invocation = body
                    .named_child(1)
                    .unwrap()
                    .child_by_field_name("value")
                    .unwrap();
                assert_eq!(invocation.kind(), "macro_invocation");
                let budget_owner =
                    brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                        1024 * 1024,
                    );
                let caches =
                    brokk_bifrost_rust::lexical_scope::RustLexicalCaches::new(&budget_owner);
                let syntax = brokk_bifrost_rust::macro_matcher::StandardMacroInvocation {
                    tree: &tree,
                    primary_tree: Some(&tree),
                    lexical_caches: &caches,
                    token: Some(token),
                    invocation,
                    source: &source,
                    exported: None,
                    lexical_context: invocation,
                    enclosing_fragments: &[],
                    import_inventories: &[],
                };
                let identity = session
                    .standard_macro_identity(
                        &file,
                        &syntax,
                        token,
                        &cancellation,
                        &mut SemanticBudget::default(),
                    )
                    .unwrap();
                assert_eq!(
                    identity.is_some(),
                    !expected_second_failure && !prior_sticky,
                    "healthy later file must retain selected standard macro identity"
                );
            }
        });
        prior_sticky |= expected_sticky;
    }
    assert_eq!(
        constructions.get(),
        if expected_sticky { 1 } else { 2 },
        "at most one resolver construction per file, including repeated macro proof"
    );
    operations.end();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_preparation_is_rejected() {
        // `/tmp` is not absolute on Windows, and `ProjectFile` requires an
        // absolute root.
        let file = ProjectFile::new(std::env::temp_dir(), "Sample.java");
        let source: Arc<str> = Arc::from("final class Sample {}");
        let tree = parse_tree_for_language(&file, Language::Java, &source).unwrap();
        let prepared = PreparedDefinitionSource::new(Arc::clone(&source), tree);
        let stale: Arc<str> = Arc::from("final class Other {}");
        assert!(
            std::panic::catch_unwind(|| assert_prepared_source_matches(&prepared, &stale)).is_err()
        );
    }
}

thread_local! {
    static CPP_CENSUSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CPP_INDEX_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CPP_OMITTED_SITE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static CPP_INDEX_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CPP_PREFETCH_CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static DISPATCH_PARSE_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DISPATCH_BATCH_SIZES: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn cpp_retained_censuses() -> usize {
    CPP_CENSUSES.with(|count| count.get())
}
pub(crate) fn record_cpp_retained_census() {
    CPP_CENSUSES.with(|count| count.set(count.get() + 1));
}

pub fn cpp_index_visits() -> usize {
    CPP_INDEX_VISITS.with(|count| count.get())
}
pub(crate) fn record_cpp_index_visit() {
    CPP_INDEX_VISITS.with(|count| count.set(count.get() + 1));
}

pub fn with_cpp_index_failure<T>(f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            CPP_INDEX_FAILURE.with(|slot| slot.set(false));
        }
    }
    CPP_INDEX_FAILURE.with(|slot| assert!(!slot.replace(true)));
    let _reset = Reset;
    f()
}

pub(crate) fn fail_cpp_index_if_requested(analyzer: &dyn IAnalyzer) {
    if CPP_INDEX_FAILURE.with(|slot| slot.replace(false)) {
        analyzer.record_query_incomplete(QueryReadIncomplete::StoreFailure(
            brokk_bifrost_store_api::error::StoreError::new("injected C++ index failure"),
        ));
    }
}

pub fn with_cpp_omitted_site<T>(start: usize, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            CPP_OMITTED_SITE.with(|slot| slot.set(None));
        }
    }
    CPP_OMITTED_SITE.with(|slot| assert!(slot.replace(Some(start)).is_none()));
    let _reset = Reset;
    f()
}

pub(crate) fn cpp_omits_site(start: usize) -> bool {
    CPP_OMITTED_SITE.with(|slot| slot.get() == Some(start))
}

pub fn with_cpp_prefetch_cap<T>(cap: usize, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            CPP_PREFETCH_CAP.with(|slot| slot.set(None));
        }
    }
    CPP_PREFETCH_CAP.with(|slot| assert!(slot.replace(Some(cap)).is_none()));
    let _reset = Reset;
    f()
}

pub(crate) fn cpp_prefetch_cap(default: usize) -> usize {
    CPP_PREFETCH_CAP.with(|slot| slot.get().unwrap_or(default))
}

pub fn dispatch_parse_count() -> usize {
    DISPATCH_PARSE_COUNT.with(|count| count.get())
}
pub(crate) fn record_dispatch_parse() {
    DISPATCH_PARSE_COUNT.with(|count| count.set(count.get() + 1));
}

/// Whole-call resolver batch sizes on the current thread.
pub fn dispatch_batch_sizes() -> Vec<usize> {
    DISPATCH_BATCH_SIZES.with(|sizes| sizes.borrow().clone())
}

type DispatchProbeEntries = Vec<(
    std::path::PathBuf,
    std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
)>;

static DISPATCH_PROBES: std::sync::Mutex<DispatchProbeEntries> = std::sync::Mutex::new(Vec::new());

/// A workspace-scoped probe also observes batches on worker threads.
pub struct DispatchBatchProbe {
    root: std::path::PathBuf,
    sizes: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
}

impl DispatchBatchProbe {
    pub fn new(root: &std::path::Path) -> Self {
        let sizes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        DISPATCH_PROBES
            .lock()
            .unwrap()
            .push((root.to_path_buf(), sizes.clone()));
        Self {
            root: root.to_path_buf(),
            sizes,
        }
    }

    pub fn sizes(&self) -> Vec<usize> {
        self.sizes.lock().unwrap().clone()
    }
}

impl Drop for DispatchBatchProbe {
    fn drop(&mut self) {
        DISPATCH_PROBES.lock().unwrap().retain(|(root, sizes)| {
            root != &self.root || !std::sync::Arc::ptr_eq(sizes, &self.sizes)
        });
    }
}

pub(crate) fn record_dispatch_batch_size(file: &ProjectFile, size: usize) {
    DISPATCH_BATCH_SIZES.with(|sizes| sizes.borrow_mut().push(size));
    for (root, sizes) in DISPATCH_PROBES.lock().unwrap().iter() {
        if root == file.root() {
            sizes.lock().unwrap().push(size);
        }
    }
}

thread_local! {
    static NAVIGATION_CANCEL: std::cell::RefCell<Option<(usize, brokk_bifrost_core::cancellation::CancellationToken)>> = const { std::cell::RefCell::new(None) };
    static NAVIGATION_FAILURE_BYTE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static NAVIGATION_GAP_BYTE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

pub fn with_navigation_gap<T>(start: usize, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            NAVIGATION_GAP_BYTE.with(|slot| slot.set(None));
        }
    }
    NAVIGATION_GAP_BYTE.with(|slot| {
        assert!(slot.replace(Some(start)).is_none());
    });
    let _reset = Reset;
    f()
}

pub fn with_navigation_failure<T>(start: usize, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            NAVIGATION_FAILURE_BYTE.with(|slot| slot.set(None));
        }
    }
    NAVIGATION_FAILURE_BYTE.with(|slot| assert!(slot.replace(Some(start)).is_none()));
    let _reset = Reset;
    f()
}

pub fn with_navigation_cancellation<T>(
    start: usize,
    token: &brokk_bifrost_core::cancellation::CancellationToken,
    f: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            NAVIGATION_CANCEL.with(|slot| *slot.borrow_mut() = None);
        }
    }
    NAVIGATION_CANCEL
        .with(|slot| assert!(slot.borrow_mut().replace((start, token.clone())).is_none()));
    let _reset = Reset;
    f()
}

pub(super) fn inject_navigation_gap(analyzer: &dyn IAnalyzer, request: &DefinitionLookupRequest) {
    NAVIGATION_CANCEL.with(|slot| {
        if let Some((start, token)) = slot.borrow().as_ref()
            && Some(*start) == request.start_byte
        {
            token.cancel();
        }
    });
    if NAVIGATION_FAILURE_BYTE
        .with(|slot| slot.get())
        .is_some_and(|start| Some(start) == request.start_byte)
    {
        analyzer.record_query_incomplete(QueryReadIncomplete::StoreFailure(
            brokk_bifrost_store_api::error::StoreError::new("injected C++ navigation failure"),
        ));
    }
    if NAVIGATION_GAP_BYTE
        .with(|slot| slot.get())
        .is_some_and(|start| Some(start) == request.start_byte)
    {
        analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
            "18728 sibling source read".into(),
        ));
    }
}
