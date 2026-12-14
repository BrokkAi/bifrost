use super::tests::inline_project::{BuiltInlineTestProject, InlineTestProject};
use super::*;
use crate::analyzer::AnalyzerConfig;
use brokk_bifrost_core::retention_budget::RetentionBudget;
use brokk_bifrost_test_macros::hardwon;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Weak;

type OperatorObserver =
    Box<dyn FnMut(PhysicalQueryOperator, &PlanExecution, &mut QueryExecutionState<'_>)>;

thread_local! {
    static OPERATOR_OBSERVER: RefCell<Option<OperatorObserver>> = RefCell::new(None);
}

pub(super) fn observe_operator(
    operator: PhysicalQueryOperator,
    execution: &PlanExecution,
    state: &mut QueryExecutionState<'_>,
) {
    OPERATOR_OBSERVER.with_borrow_mut(|observer| {
        if let Some(observer) = observer {
            observer(operator, execution, state);
        }
    });
}

type SeedFacts = (PathBuf, Weak<FileFacts>);

fn seed_facts(execution: &PlanExecution) -> Vec<SeedFacts> {
    execution
        .rows
        .iter()
        .flat_map(|row| &row.traces)
        .map(|trace| {
            (
                trace.seed.file.rel_path().to_path_buf(),
                Arc::downgrade(&trace.seed.facts),
            )
        })
        .collect()
}

fn live_paths(facts: &[SeedFacts]) -> Vec<PathBuf> {
    facts
        .iter()
        .filter(|(_, facts)| facts.strong_count() != 0)
        .map(|(path, _)| path.clone())
        .collect()
}

struct ObserveFinalizer<F>(F);

impl<F> QueryRowsFinalizer for ObserveFinalizer<F>
where
    F: FnOnce(&ExecutedQueryRows<'_>),
{
    type Output = DetailedCodeQueryResult;

    fn unexecuted(self, detailed: DetailedCodeQueryResult) -> Self::Output {
        panic!("expected to execute the query: {detailed:?}");
    }

    fn finish(
        self,
        rows: ExecutedQueryRows<'_>,
        context: QueryFinalizationContext<'_, '_>,
    ) -> Self::Output {
        self.0(&rows);
        PresentQueryRows.finish(rows, context)
    }
}

fn run(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    at_finalizer: impl FnOnce(&ExecutedQueryRows<'_>),
) -> DetailedCodeQueryResult {
    let read_scope = AnalyzerQueryScope::new(analyzer);
    execute_query_rows_with_finalizer(
        analyzer,
        read_scope.token(),
        None,
        None,
        None,
        None,
        0,
        query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        true,
        UnionExecutionStrategy::Sequential,
        1,
        StructuralAccessMode::ScanOnly,
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        None,
        CodeQueryExecutionScope::whole_workspace(),
        None,
        None,
        EdgeTraversalCache::default(),
        OwnerProofEligibility::QueryResult,
        ObserveFinalizer(at_finalizer),
    )
}

fn dispersed_project() -> BuiltInlineTestProject {
    (0..16)
        .fold(
            InlineTestProject::with_language(Language::Rust),
            |project, index| {
                project.file(
                    format!("part{index:02}.rs"),
                    format!("pub fn item{index:02}() {{}}\n"),
                )
            },
        )
        .build()
}

fn uncached_workspace(project: &BuiltInlineTestProject) -> WorkspaceAnalyzer {
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
        project.project_dyn(),
        AnalyzerConfig::default(),
        &RetentionBudget::retain_nothing(),
    )
    .expect("workspace without a facts cache");
    super::tests::prepare_rust_resolution_for_test(&workspace);
    workspace
}

const FILTERED: &str =
    r#"(enclosing-decl (filter :where ((name eq "item00")) (language rust (function))))"#;

#[test]
#[hardwon("#15255: the single-use seed memo pinned all rejected Rust FileFacts after filtering")]
fn single_seed_releases_facts_when_the_filter_discards_rows() {
    let project = dispersed_project();
    let workspace = uncached_workspace(&project);
    let query = CodeQuery::from_sexp(FILTERED).unwrap();
    let facts = Rc::new(RefCell::new(Vec::new()));
    let after_filter = Rc::new(RefCell::new(Vec::new()));
    let mut pipeline_steps = 0;
    OPERATOR_OBSERVER.set(Some(Box::new({
        let facts = facts.clone();
        let after_filter = after_filter.clone();
        move |operator, execution, _| match operator {
            PhysicalQueryOperator::SeedScan => {
                *facts.borrow_mut() = seed_facts(execution);
                assert_eq!(facts.borrow().len(), 16);
                assert_eq!(live_paths(&facts.borrow()).len(), 16);
            }
            PhysicalQueryOperator::PipelineStep => {
                if pipeline_steps == 0 {
                    assert_eq!(execution.rows.len(), 1);
                    *after_filter.borrow_mut() = live_paths(&facts.borrow());
                }
                pipeline_steps += 1;
            }
            _ => {}
        }
    })));
    let mut at_finalizer = Vec::new();
    let result = run(workspace.analyzer(), &query, |_| {
        at_finalizer = live_paths(&facts.borrow());
    });
    OPERATOR_OBSERVER.set(None);
    assert_eq!(result.result.results.len(), 1, "{result:?}");
    assert!(!result.result.truncated, "{result:?}");
    // Captured from the same query before seed memo admission was disabled.
    assert_eq!(
        serde_json::to_string(&result.result).unwrap(),
        concat!(
            r#"{"results":[{"result_type":"declaration","path":"part00.rs","language":"rust","kind":"function","fq_name":"item00","start_line":1,"end_line":1,"signature":"()","provenance":[{"seed":"#,
            r#"{"result_type":"structural_match","path":"part00.rs","kind":"function","start_line":1,"end_line":1},"steps":[{"op":"filter","result":"#,
            r#"{"result_type":"structural_match","path":"part00.rs","kind":"function","start_line":1,"end_line":1}},{"op":"enclosing_decl","result":"#,
            r#"{"result_type":"declaration","path":"part00.rs","kind":"function","fq_name":"item00","start_line":1,"end_line":1}}]}]}],"truncated":false}"#,
        )
    );

    let surviving = [PathBuf::from("part00.rs")];
    assert_eq!(
        &*after_filter.borrow(),
        &surviving,
        "live FileFacts immediately after filtering"
    );
    assert_eq!(at_finalizer, surviving, "live FileFacts at finalizer entry");
}

#[test]
#[hardwon(
    "#15255: interned seed rows are replayed within a set plan and discharged before finalization"
)]
fn shared_seed_replays_then_discharges_before_finalization() {
    use crate::analyzer::i_analyzer::capture_query_reads;

    let project = dispersed_project();
    let workspace = uncached_workspace(&project);
    let analyzer = workspace.analyzer();
    let query =
        CodeQuery::from_sexp(&format!("(limit 100 (union {FILTERED} {FILTERED}))")).unwrap();
    let facts = Rc::new(RefCell::new(Vec::new()));
    let before_finalizer = Rc::new(Cell::new(None));

    OPERATOR_OBSERVER.set(Some(Box::new({
        let facts = Rc::clone(&facts);
        let before_finalizer = Rc::clone(&before_finalizer);
        move |operator, execution, state| match operator {
            PhysicalQueryOperator::SeedScan if facts.borrow().is_empty() => {
                *facts.borrow_mut() = seed_facts(execution);
                assert_eq!(facts.borrow().len(), 16);
                assert_eq!(state.seed_cache.account(HashMap::len), 1);
            }
            PhysicalQueryOperator::Limit => {
                assert_eq!(live_paths(&facts.borrow()).len(), 16);
                let memo_bytes = state
                    .seed_cache
                    .account(|memo| memo.values().map(|entry| entry._reservation.bytes()).sum());
                assert!(memo_bytes > 0);
                before_finalizer.set(Some((state.memory_budget.local_live_bytes(), memo_bytes)));
            }
            _ => {}
        }
    })));
    let (replayed, replayed_reads) = capture_query_reads(analyzer, || {
        run(analyzer, &query, |rows| {
            assert_eq!(rows.state.seed_cache.account(HashMap::len), 0);
            assert_eq!(live_paths(&facts.borrow()), [PathBuf::from("part00.rs")]);
            let (before, memo_bytes) = before_finalizer.get().expect("observed outer limit");
            assert!(rows.state.memory_budget.local_live_bytes() <= before - memo_bytes);
        })
    });
    OPERATOR_OBSERVER.set(None);
    assert_eq!(replayed.result.results.len(), 1, "{replayed:?}");
    assert!(!replayed.result.truncated, "{replayed:?}");
    let profile = replayed.execution_profile().unwrap();
    let seeds = profile
        .operators
        .iter()
        .filter(|entry| entry.operator == PhysicalQueryOperator::SeedScan)
        .collect::<Vec<_>>();
    assert_eq!(seeds.len(), 2);
    assert_eq!(seeds[0].node, seeds[1].node);
    assert_eq!(seeds[0].cache.seed_result.complete_builds, 1);
    assert_eq!(seeds[1].cache.seed_result.complete_hits, 1);
    assert_eq!(seeds[1].cache.seed_result.replayed_items, 16);

    // A rescan of the same authored plan is the output and read-receipt control.
    OPERATOR_OBSERVER.set(Some(Box::new(|operator, _, state| {
        if operator == PhysicalQueryOperator::SeedScan {
            state.evict_seed_cache();
        }
    })));
    let (rescanned, rescanned_reads) =
        capture_query_reads(analyzer, || run(analyzer, &query, |_| {}));
    OPERATOR_OBSERVER.set(None);
    assert_eq!(
        rescanned
            .execution_profile()
            .unwrap()
            .cache
            .seed_result
            .misses,
        2
    );
    assert_eq!(
        rescanned
            .execution_profile()
            .unwrap()
            .cache
            .seed_result
            .hits,
        0
    );
    assert_eq!(
        serde_json::to_vec(&replayed.result).unwrap(),
        serde_json::to_vec(&rescanned.result).unwrap()
    );
    assert!(!replayed_reads.unordered_keys().is_empty());
    assert_eq!(replayed_reads.digest(), rescanned_reads.digest());
    assert_eq!(
        replayed_reads.ambient_verdict(),
        rescanned_reads.ambient_verdict()
    );
}
