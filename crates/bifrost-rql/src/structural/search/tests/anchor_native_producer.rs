use super::*;
use brokk_bifrost_rql_api::structural::search::scope::{
    NativeProducerObserver, NativeProducerProvenance,
};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
struct Observations(Mutex<Vec<(ProjectFile, NativeProducerProvenance)>>);

// Seed memory is charged by size_of::<SeedMatch>() and persisted peak work
// includes that charge. Check that the ephemeral byte fits existing padding.
#[allow(dead_code)]
struct SeedBeforeProvenance {
    language: Language,
    file: ProjectFile,
    facts: Arc<FileFacts>,
    fact_match: FactMatch,
    python_import: Option<CodeQueryPythonImportSite>,
    memory: SeedMatchMemory,
}

#[test]
fn native_producer_provenance_does_not_change_seed_charge() {
    assert_eq!(
        std::mem::size_of::<SeedMatch>(),
        std::mem::size_of::<SeedBeforeProvenance>()
    );
}

impl NativeProducerObserver for Observations {
    fn observe(
        &self,
        _: &dyn IAnalyzer,
        file: &ProjectFile,
        producer: NativeProducerProvenance,
        _: Option<&CancellationToken>,
    ) -> bool {
        self.0.lock().unwrap().push((file.clone(), producer));
        true
    }
}

#[derive(Debug)]
struct CancellingObserver {
    token: CancellationToken,
    observed: AtomicUsize,
    interrupted: AtomicUsize,
    after: usize,
}

impl NativeProducerObserver for CancellingObserver {
    fn observe(
        &self,
        _: &dyn IAnalyzer,
        _: &ProjectFile,
        _: NativeProducerProvenance,
        _: Option<&CancellationToken>,
    ) -> bool {
        if self.observed.fetch_add(1, Ordering::Relaxed) + 1 == self.after {
            self.token.cancel();
        }
        true
    }
    fn interrupted(&self) {
        self.interrupted.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn native_producer_is_not_the_primary_file_display_language() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("src/app.ts", "function target() { sink(1); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = workspace
        .analyzer()
        .analyzed_files()
        .into_iter()
        .next()
        .unwrap();
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::TypeScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "call" }
    }))
    .unwrap();
    let fact_match = super::super::super::matcher::match_query(query.seed().unwrap(), &facts, 1)
        .into_iter()
        .next()
        .unwrap();
    // The explicit language and the file's display language deliberately
    // differ. The callback must read the native seed, never classify the path.
    let replayed_seed =
        super::super::units::hydrated_seed(&mut HashMap::default(), &file, &facts, fact_match.node);
    assert_eq!(replayed_seed.language, Language::TypeScript);
    assert_eq!(replayed_seed.native_producer, None);
    let report = Arc::new(
        crate::analyzer::usages::call_shape::call_shape_for_call(
            &facts,
            &file,
            fact_match.node,
            None,
        )
        .expect("the selected call has a shape"),
    );
    let shape = CallShapeValue {
        report,
        seed: None,
        facts: Some(Arc::clone(&facts)),
        resolved_external_callee: None,
        fixed_array_invocation: None,
    };
    let seed = Arc::new(SeedMatch {
        language: Language::JavaScript,
        native_producer: Some(Language::JavaScript),
        file: file.clone(),
        facts,
        fact_match,
        python_import: None,
        memory: Default::default(),
    });
    let mut fresh_shape = shape.clone();
    fresh_shape.seed = Some(Arc::clone(&seed));
    let trace_only_shape = shape.clone();
    let mut replay_shape = shape;
    replay_shape.seed = Some(Arc::clone(&replayed_seed));
    let trace = PipelineTrace {
        window_order: None,
        branch: Vec::new(),
        seed: Arc::clone(&seed),
        steps: None,
        tracked_bytes: 0,
    };
    let replay_trace = PipelineTrace {
        window_order: None,
        branch: Vec::new(),
        seed: Arc::clone(&replayed_seed),
        steps: None,
        tracked_bytes: 0,
    };
    let row = |value, traces| PipelineRow {
        call_path_evidence: None,
        value,
        traces,
        provenance_truncated: false,
        row_projection: Vec::new(),
        tracked_bytes: 0,
    };
    let candidate = row(
        PipelineValue::StructuralMatch(Arc::clone(&seed)),
        Vec::new(),
    );
    let observations = Arc::new(Observations::default());
    let scope = CodeQueryExecutionScope::whole_workspace()
        .with_native_producer_observer(observations.clone());
    observe_native_primary_candidates(
        workspace.analyzer(),
        &scope,
        &[
            row(PipelineValue::StructuralMatch(seed), Vec::new()),
            row(PipelineValue::CallShape(fresh_shape), vec![trace.clone()]),
            row(
                PipelineValue::CallShape(trace_only_shape.clone()),
                vec![trace],
            ),
            row(PipelineValue::StructuralMatch(replayed_seed), Vec::new()),
            row(
                PipelineValue::CallShape(replay_shape),
                vec![replay_trace.clone()],
            ),
            row(
                PipelineValue::CallShape(trace_only_shape),
                vec![replay_trace],
            ),
        ],
        None,
    );
    assert_eq!(
        *observations.0.lock().unwrap(),
        vec![
            (
                file.clone(),
                NativeProducerProvenance::Observed(Language::JavaScript)
            ),
            (
                file.clone(),
                NativeProducerProvenance::Observed(Language::JavaScript)
            ),
            (
                file.clone(),
                NativeProducerProvenance::Observed(Language::JavaScript)
            ),
            (file.clone(), NativeProducerProvenance::Replayed),
            (file.clone(), NativeProducerProvenance::Replayed),
            (file, NativeProducerProvenance::Replayed),
        ]
    );
    let token = CancellationToken::new();
    let observer = Arc::new(CancellingObserver {
        token: token.clone(),
        observed: AtomicUsize::new(0),
        interrupted: AtomicUsize::new(0),
        after: 5,
    });
    let scope =
        CodeQueryExecutionScope::whole_workspace().with_native_producer_observer(observer.clone());
    let rows = vec![candidate; 100_000];
    assert!(!observe_native_primary_candidates(
        workspace.analyzer(),
        &scope,
        &rows,
        Some(&token)
    ));
    assert_eq!(observer.observed.load(Ordering::Relaxed), 5);
    assert_eq!(observer.interrupted.load(Ordering::Relaxed), 1);

    // Exercise the actual projection, whose completion must retain cancellation.
    let token = CancellationToken::new();
    let observer = Arc::new(CancellingObserver {
        token: token.clone(),
        observed: AtomicUsize::new(0),
        interrupted: AtomicUsize::new(0),
        after: 1,
    });
    let scope =
        CodeQueryExecutionScope::whole_workspace().with_native_producer_observer(observer.clone());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let result = super::super::units::execute_code_query_unit_only_in_scope_backend(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        Some(&token),
        scope,
    );
    assert_eq!(observer.observed.load(Ordering::Relaxed), 1);
    assert_eq!(result.completion, CodeQueryCompletion::Cancelled);
}
