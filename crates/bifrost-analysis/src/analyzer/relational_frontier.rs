use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::PackageRelationKind;
use rayon::prelude::*;

use crate::analyzer::{
    IAnalyzer, RelationalBatchOutcome, RelationalDefinitionFrontier, RelationalDefinitionQuestion,
    RelationalDefinitionRequest, RelationalDefinitionValue, RelationalFrontierOutcome,
};
use crate::hash::{HashMap, HashSet};

/// Owned read capability for graph builders whose frontier handles are static.
/// Constructed only in analysis; each invocation records at the actual ask.
pub type FrontierReadRecorder = Arc<dyn Fn(&RelationalDefinitionQuestion) + Send + Sync>;

pub(crate) fn unbound_frontier_read_recorder() -> FrontierReadRecorder {
    Arc::new(|_| {
        if let Some(ledger) = super::i_analyzer::innermost_read_ledger() {
            ledger.record_unattributed();
        }
    })
}

pub(crate) fn frontier_read_recorder(analyzer: Arc<dyn IAnalyzer>) -> FrontierReadRecorder {
    Arc::new(move |question| {
        if !super::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
            return;
        }
        let languages = match question.language_scope {
            super::DefinitionLanguageScope::Language(language) => vec![language],
            super::DefinitionLanguageScope::Workspace => analyzer.languages().into_iter().collect(),
        };
        super::workspace_authority::record_workspace_authority_read(
            analyzer.as_ref(),
            super::read_ledger::WorkspaceFactFamily::RelationalFrontierAnswers,
            super::workspace_authority::AuthorityInputs::SourceOf(&languages),
        );
        #[cfg(debug_assertions)]
        if let Some(ledger) = super::i_analyzer::innermost_read_ledger() {
            debug_assert!(ledger.contains_read_key(&analyzer.workspace_scope_read_key(&languages)));
        }
    })
}

const QUERY_SHAPE_COUNT: usize = 16;
const QUERY_SHAPE_NAMES: [&str; QUERY_SHAPE_COUNT] = [
    "exact_name",
    "normalized_name",
    "structural_children",
    "structural_members",
    "visible_members",
    "file_identifier",
    "identifier",
    "file_identifier_prefix",
    "identifier_prefix",
    "package_types",
    "package_types_in_package",
    "package_exists",
    "package_files",
    "package_children",
    "package_descendants",
    "callable_facts",
];

fn record_relational_question_miss(
    pending_set: &mut HashSet<RelationalDefinitionQuestion>,
    pending: &mut Vec<RelationalDefinitionQuestion>,
    question: &RelationalDefinitionQuestion,
) -> RelationalDefinitionValue {
    if pending_set.insert(question.clone()) {
        pending.push(question.clone());
    }
    RelationalDefinitionValue::empty_for(&question.query)
}

fn take_pending_questions(
    pending_set: &mut HashSet<RelationalDefinitionQuestion>,
    pending: &mut Vec<RelationalDefinitionQuestion>,
) -> Vec<RelationalDefinitionQuestion> {
    pending_set.clear();
    std::mem::take(pending)
}

fn query_shape(query: &crate::analyzer::RelationalDefinitionQuery) -> (&'static str, usize) {
    match query {
        crate::analyzer::RelationalDefinitionQuery::ExactName => (QUERY_SHAPE_NAMES[0], 0),
        crate::analyzer::RelationalDefinitionQuery::NormalizedName => (QUERY_SHAPE_NAMES[1], 1),
        crate::analyzer::RelationalDefinitionQuery::StructuralChildren => (QUERY_SHAPE_NAMES[2], 2),
        crate::analyzer::RelationalDefinitionQuery::StructuralMembers { .. } => {
            (QUERY_SHAPE_NAMES[3], 3)
        }
        crate::analyzer::RelationalDefinitionQuery::VisibleMembers { .. } => {
            (QUERY_SHAPE_NAMES[4], 4)
        }
        crate::analyzer::RelationalDefinitionQuery::Identifier { file: Some(_) } => {
            (QUERY_SHAPE_NAMES[5], 5)
        }
        crate::analyzer::RelationalDefinitionQuery::Identifier { file: None } => {
            (QUERY_SHAPE_NAMES[6], 6)
        }
        crate::analyzer::RelationalDefinitionQuery::IdentifierPrefix { file: Some(_) } => {
            (QUERY_SHAPE_NAMES[7], 7)
        }
        crate::analyzer::RelationalDefinitionQuery::IdentifierPrefix { file: None } => {
            (QUERY_SHAPE_NAMES[8], 8)
        }
        crate::analyzer::RelationalDefinitionQuery::PackageTypes { .. } => {
            (QUERY_SHAPE_NAMES[9], 9)
        }
        crate::analyzer::RelationalDefinitionQuery::PackageTypesInPackage => {
            (QUERY_SHAPE_NAMES[10], 10)
        }
        crate::analyzer::RelationalDefinitionQuery::PackageRelation(relation) => match relation {
            PackageRelationKind::Exists => (QUERY_SHAPE_NAMES[11], 11),
            PackageRelationKind::Files => (QUERY_SHAPE_NAMES[12], 12),
            PackageRelationKind::Children => (QUERY_SHAPE_NAMES[13], 13),
            PackageRelationKind::Descendants => (QUERY_SHAPE_NAMES[14], 14),
        },
        crate::analyzer::RelationalDefinitionQuery::CallableFacts => (QUERY_SHAPE_NAMES[15], 15),
    }
}

fn query_count_summary(counts: &[usize; QUERY_SHAPE_COUNT]) -> HashMap<&'static str, usize> {
    counts
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, count)| *count != 0)
        .map(|(index, count)| (QUERY_SHAPE_NAMES[index], count))
        .collect()
}

/// One cached frontier answer together with whether the backing batch
/// established complete coverage for it.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct FrontierAnswer {
    value: RelationalDefinitionValue,
    complete: bool,
}

impl FrontierAnswer {
    fn new(value: RelationalDefinitionValue, complete: bool) -> Self {
        Self { value, complete }
    }

    #[cfg(test)]
    fn complete(value: RelationalDefinitionValue) -> Self {
        Self {
            value,
            complete: true,
        }
    }

    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        std::mem::size_of::<Self>().saturating_add(
            self.value
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<RelationalDefinitionValue>()),
        )
    }
}

fn record_frontier_answer_gap(question: &RelationalDefinitionQuestion, complete: bool) {
    if !complete {
        use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
        super::i_analyzer::record_withheld_gap_on_current_contexts(
            QueryReadIncomplete::SemanticEvidenceGap(
                format!(
                    "relational frontier answer is partial for {:?} ({:?})",
                    question.query, question.language_scope
                )
                .into(),
            ),
        );
    }
}

#[derive(Default)]
struct FrontierState {
    answers: HashMap<RelationalDefinitionQuestion, Arc<FrontierAnswer>>,
    pending_set: HashSet<RelationalDefinitionQuestion>,
    pending: Vec<RelationalDefinitionQuestion>,
    ask_count: usize,
    answer_hit_count: usize,
    batch_count: usize,
}

#[derive(Clone, Copy)]
struct FrontierMetrics {
    answers: usize,
    asks: usize,
    answer_hits: usize,
    batches: usize,
}

impl FrontierMetrics {
    fn delta(self, earlier: Self) -> Self {
        Self {
            answers: self.answers - earlier.answers,
            asks: self.asks - earlier.asks,
            answer_hits: self.answer_hits - earlier.answer_hits,
            batches: self.batches - earlier.batches,
        }
    }
}

/// Request-local recording lookup used by [`resolve_relational_frontier_with`].
///
/// The owned recorder attributes each ask; only the runner executes SQL batches.
struct RecordingRelationalFrontier {
    state: Mutex<FrontierState>,
    record_read: FrontierReadRecorder,
}

impl Default for RecordingRelationalFrontier {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            record_read: unbound_frontier_read_recorder(),
        }
    }
}

impl RelationalDefinitionFrontier for RecordingRelationalFrontier {
    fn ask(&self, question: &RelationalDefinitionQuestion) -> RelationalDefinitionValue {
        (self.record_read)(question);
        let mut state = self.state.lock().expect("relational frontier poisoned");
        state.ask_count += 1;
        if let Some(answer) = state.answers.get(question).cloned() {
            state.answer_hit_count += 1;
            drop(state);
            record_frontier_answer_gap(question, answer.complete);
            return answer.value.clone();
        }
        let FrontierState {
            pending_set,
            pending,
            ..
        } = &mut *state;
        record_relational_question_miss(pending_set, pending, question)
    }
}

impl RecordingRelationalFrontier {
    fn take_pending(&self) -> Vec<RelationalDefinitionQuestion> {
        let mut state = self.state.lock().expect("relational frontier poisoned");
        let FrontierState {
            pending_set,
            pending,
            batch_count,
            ..
        } = &mut *state;
        let pending = take_pending_questions(pending_set, pending);
        if !pending.is_empty() {
            *batch_count += 1;
        }
        pending
    }

    #[cfg(test)]
    fn install(
        &self,
        questions: Vec<RelationalDefinitionQuestion>,
        values: Vec<RelationalDefinitionValue>,
    ) {
        self.install_answers(
            questions,
            values.into_iter().map(FrontierAnswer::complete).collect(),
        );
    }

    fn install_answers(
        &self,
        questions: Vec<RelationalDefinitionQuestion>,
        answers: Vec<FrontierAnswer>,
    ) {
        assert_eq!(questions.len(), answers.len());
        let mut state = self.state.lock().expect("relational frontier poisoned");
        for (question, answer) in questions.into_iter().zip(answers) {
            assert!(
                answer.value.matches_query(&question.query),
                "a relational frontier answer must match its query shape"
            );
            let previous = state.answers.insert(question, Arc::new(answer));
            assert!(previous.is_none(), "a frontier question is installed once");
        }
    }

    /// Copy answers another session already batched into this one, so a
    /// workspace-derived layer resolved once (the Scala hierarchy) does not
    /// have to be re-asked and re-batched by every later request.
    fn adopt_answers(&self, answers: &HashMap<RelationalDefinitionQuestion, Arc<FrontierAnswer>>) {
        let mut state = self.state.lock().expect("relational frontier poisoned");
        for (question, answer) in answers {
            state
                .answers
                .entry(question.clone())
                .or_insert_with(|| Arc::clone(answer));
        }
    }

    fn answer_snapshot(&self) -> FrontierAnswers {
        Arc::new(
            self.state
                .lock()
                .expect("relational frontier poisoned")
                .answers
                .clone(),
        )
    }

    fn metrics(&self) -> FrontierMetrics {
        let state = self.state.lock().expect("relational frontier poisoned");
        FrontierMetrics {
            answers: state.answers.len(),
            asks: state.ask_count,
            answer_hits: state.answer_hit_count,
            batches: state.batch_count,
        }
    }

    fn query_shape_counts(&self) -> HashMap<&'static str, usize> {
        let state = self.state.lock().expect("relational frontier poisoned");
        let mut counts = HashMap::default();
        for question in state.answers.keys() {
            let (shape, _) = query_shape(&question.query);
            *counts.entry(shape).or_insert(0) += 1;
        }
        counts
    }
}

#[derive(Default)]
struct PendingQuestions {
    set: HashSet<RelationalDefinitionQuestion>,
    ordered: Vec<RelationalDefinitionQuestion>,
}

/// One file worker's read-only view of a converged request answer set.
///
/// Hits never lock. A miss is recorded only in this worker's local recorder;
/// the worker cannot reach an analyzer, connection pool, or SQLite handle.
/// The owning runner executes all missing questions after the parallel barrier.
struct ImmutableRecordingFrontier {
    answers: FrontierAnswers,
    pending: Mutex<PendingQuestions>,
    record_read: FrontierReadRecorder,
    query_shape_counts: Option<Box<[AtomicUsize; QUERY_SHAPE_COUNT]>>,
}

impl ImmutableRecordingFrontier {
    fn new(answers: FrontierAnswers, record_read: FrontierReadRecorder) -> Self {
        Self {
            answers,
            pending: Mutex::new(PendingQuestions::default()),
            record_read,
            query_shape_counts: crate::profiling::enabled()
                .then(|| Box::new(std::array::from_fn(|_| AtomicUsize::new(0)))),
        }
    }

    fn take_pending(&self) -> Vec<RelationalDefinitionQuestion> {
        let mut pending = self.pending.lock().expect("relational frontier poisoned");
        let PendingQuestions { set, ordered } = &mut *pending;
        take_pending_questions(set, ordered)
    }

    fn query_shape_counts(&self) -> Option<[usize; QUERY_SHAPE_COUNT]> {
        self.query_shape_counts
            .as_ref()
            .map(|counts| std::array::from_fn(|index| counts[index].load(Ordering::Relaxed)))
    }
}

impl RelationalDefinitionFrontier for ImmutableRecordingFrontier {
    fn ask(&self, question: &RelationalDefinitionQuestion) -> RelationalDefinitionValue {
        (self.record_read)(question);
        if let Some(counts) = &self.query_shape_counts {
            counts[query_shape(&question.query).1].fetch_add(1, Ordering::Relaxed);
        }
        if let Some(answer) = self.answers.get(question) {
            record_frontier_answer_gap(question, answer.complete);
            return answer.value.clone();
        }
        let mut pending = self.pending.lock().expect("relational frontier poisoned");
        let PendingQuestions { set, ordered } = &mut *pending;
        record_relational_question_miss(set, ordered, question)
    }
}

#[doc(hidden)]
pub enum RelationalItemFrontierOutcome<T> {
    Complete(Vec<T>),
    Cancelled(Vec<Option<T>>),
    Failed(crate::analyzer::RelationalBatchError),
}

enum FrontierBatchResolution {
    Installed,
    Cancelled,
    Failed(crate::analyzer::RelationalBatchError),
}

fn execute_and_install_frontier_batch(
    frontier: &RecordingRelationalFrontier,
    questions: Vec<RelationalDefinitionQuestion>,
    execute: &mut impl FnMut(&[RelationalDefinitionRequest]) -> RelationalBatchOutcome,
    failure_context: &'static str,
    profiling_scope: Option<&'static str>,
) -> FrontierBatchResolution {
    let requests = questions
        .iter()
        .enumerate()
        .map(|(ordinal, question)| question.request(ordinal))
        .collect::<Vec<_>>();
    let _batch_scope = profiling_scope.and_then(|scope| {
        crate::profiling::enabled()
            .then(|| crate::profiling::scope(format!("{scope}[{}]", requests.len())))
    });
    let results = match execute(&requests) {
        RelationalBatchOutcome::Complete(results) => results,
        RelationalBatchOutcome::Cancelled => return FrontierBatchResolution::Cancelled,
        RelationalBatchOutcome::Failed(error) => {
            crate::profiling::note_with(|| {
                format!("{failure_context} batch failed: {}", error.message())
            });
            return FrontierBatchResolution::Failed(error);
        }
    };
    assert_eq!(results.len(), requests.len());
    let mut answers = std::iter::repeat_with(|| None)
        .take(requests.len())
        .collect::<Vec<_>>();
    for result in results {
        assert!(result.ordinal < answers.len());
        let slot = &mut answers[result.ordinal];
        assert!(
            slot.is_none(),
            "a relational batch returned an ordinal twice"
        );
        *slot = Some(FrontierAnswer::new(result.value, result.complete));
    }
    frontier.install_answers(
        questions,
        answers
            .into_iter()
            .map(|answer| answer.expect("a relational batch omitted an ordinal"))
            .collect(),
    );
    FrontierBatchResolution::Installed
}

/// Evaluate one finite graph-resolution frontier to a fixed point.
///
/// `evaluate` must return an owned provisional result and must not publish
/// side effects: it can run more than once. Every pass sees all answers from
/// earlier layers. Newly asked questions are deduplicated and executed in one
/// batch; complete empty answers are installed and therefore converge too.
/// The frontier and all hydrated rows are dropped when this function returns.
#[cfg(test)]
pub(crate) fn resolve_relational_frontier_with<T>(
    cancellation: &CancellationToken,
    execute: impl FnMut(&[RelationalDefinitionRequest]) -> RelationalBatchOutcome,
    mut evaluate: impl FnMut(&dyn RelationalDefinitionFrontier) -> T,
) -> RelationalFrontierOutcome<T> {
    resolve_relational_frontier_with_owned(cancellation, execute, |frontier| {
        evaluate(frontier.as_ref())
    })
}

/// [`resolve_relational_frontier_with`] with an owned frontier handle.
///
/// Language-crate adapters stored behind `Arc<dyn Trait>` cannot borrow the
/// recorder, but they may own this handle for one replay pass. The handle
/// carries an owned read recorder and remains request-local; the returned
/// computation must still be owned and side-effect free for the same reason as
/// the borrowed form.
#[cfg(test)]
pub(crate) fn resolve_relational_frontier_with_owned<T>(
    cancellation: &CancellationToken,
    execute: impl FnMut(&[RelationalDefinitionRequest]) -> RelationalBatchOutcome,
    evaluate: impl FnMut(Arc<dyn RelationalDefinitionFrontier>) -> T,
) -> RelationalFrontierOutcome<T> {
    let frontier = Arc::new(RecordingRelationalFrontier::default());
    resolve_relational_frontier_on(&frontier, cancellation, execute, evaluate)
}

fn resolve_relational_frontier_on<T>(
    frontier: &Arc<RecordingRelationalFrontier>,
    cancellation: &CancellationToken,
    mut execute: impl FnMut(&[RelationalDefinitionRequest]) -> RelationalBatchOutcome,
    mut evaluate: impl FnMut(Arc<dyn RelationalDefinitionFrontier>) -> T,
) -> RelationalFrontierOutcome<T> {
    loop {
        if cancellation.is_cancelled() {
            return RelationalFrontierOutcome::Cancelled;
        }
        let provisional = evaluate(frontier.clone());
        let questions = frontier.take_pending();
        if questions.is_empty() {
            return RelationalFrontierOutcome::Complete(provisional);
        }
        match execute_and_install_frontier_batch(
            frontier,
            questions,
            &mut execute,
            "relational_frontier",
            None,
        ) {
            FrontierBatchResolution::Installed => {}
            FrontierBatchResolution::Cancelled => return RelationalFrontierOutcome::Cancelled,
            FrontierBatchResolution::Failed(error) => {
                return RelationalFrontierOutcome::Failed(error);
            }
        }
    }
}

fn resolve_relational_items_with_barriers<I, T>(
    frontier: &Arc<RecordingRelationalFrontier>,
    cancellation: &CancellationToken,
    items: &[I],
    execute: impl FnMut(&[RelationalDefinitionRequest]) -> RelationalBatchOutcome,
    evaluate: impl Fn(&I, Arc<dyn RelationalDefinitionFrontier>) -> T + Sync,
) -> RelationalItemFrontierOutcome<T>
where
    I: Sync,
    T: Send,
{
    let groups: Vec<_> = items.iter().map(|item| vec![item]).collect();
    resolve_relational_item_groups_with_barriers(
        frontier,
        cancellation,
        &groups,
        execute,
        |items| {
            items
                .iter()
                .map(|(item, frontier)| evaluate(item, frontier.clone()))
                .collect()
        },
    )
}

/// Group the physical evaluation while each logical item records its own misses
/// and publishes only after its own dependencies converge.
fn resolve_relational_item_groups_with_barriers<I, T>(
    frontier: &Arc<RecordingRelationalFrontier>,
    cancellation: &CancellationToken,
    groups: &[Vec<I>],
    mut execute: impl FnMut(&[RelationalDefinitionRequest]) -> RelationalBatchOutcome,
    evaluate: impl Fn(&[(&I, Arc<dyn RelationalDefinitionFrontier>)]) -> Vec<T> + Sync,
) -> RelationalItemFrontierOutcome<T>
where
    I: Sync,
    T: Send,
{
    const MAX_PARALLEL_ITEM_EVALUATIONS: usize = 12;
    let items: Vec<_> = groups
        .iter()
        .enumerate()
        .flat_map(|(group, items)| items.iter().map(move |item| (group, item)))
        .collect();
    let mut completed = std::iter::repeat_with(|| None)
        .take(items.len())
        .collect::<Vec<Option<T>>>();
    let mut active = (0..items.len()).collect::<Vec<_>>();
    let mut evaluation_count = 0usize;
    let mut barrier_count = 0usize;
    let mut query_counts = [0usize; QUERY_SHAPE_COUNT];

    loop {
        if cancellation.is_cancelled() {
            crate::profiling::note_with(|| {
                format!(
                    "relational_item_frontier cancelled completed={} evaluations={evaluation_count} barriers={barrier_count}",
                    completed.iter().filter(|result| result.is_some()).count(),
                )
            });
            return RelationalItemFrontierOutcome::Cancelled(completed);
        }

        let answers = frontier.answer_snapshot();
        let mut active_groups: Vec<Vec<usize>> = (0..groups.len()).map(|_| Vec::new()).collect();
        for &index in &active {
            active_groups[items[index].0].push(index);
        }
        active_groups.retain(|group| !group.is_empty());
        let chunk_len = active_groups
            .len()
            .div_ceil(MAX_PARALLEL_ITEM_EVALUATIONS)
            .max(1);
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        let passes = active_groups
            .par_chunks(chunk_len)
            .flat_map_iter(|groups| {
                groups.iter().flat_map(|indices| {
                    let frontiers: Vec<_> = indices
                        .iter()
                        .map(|_| {
                            Arc::new(ImmutableRecordingFrontier::new(
                                Arc::clone(&answers),
                                Arc::clone(&frontier.record_read),
                            ))
                        })
                        .collect();
                    let inputs: Vec<_> = indices
                        .iter()
                        .zip(&frontiers)
                        .map(|(&index, frontier)| {
                            (
                                items[index].1,
                                frontier.clone() as Arc<dyn RelationalDefinitionFrontier>,
                            )
                        })
                        .collect();
                    let values = context.run(|| evaluate(&inputs));
                    assert_eq!(
                        values.len(),
                        indices.len(),
                        "one result per logical frontier item"
                    );
                    indices
                        .iter()
                        .copied()
                        .zip(values)
                        .zip(frontiers)
                        .map(|((index, provisional), frontier)| {
                            (
                                index,
                                provisional,
                                frontier.take_pending(),
                                frontier.query_shape_counts(),
                            )
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        evaluation_count += passes.len();
        for (_, _, _, counts) in &passes {
            if let Some(counts) = counts {
                for (total, count) in query_counts.iter_mut().zip(counts) {
                    *total += count;
                }
            }
        }
        crate::profiling::note_with(|| {
            format!(
                "relational_item_frontier pass={} active={} cumulative_query_counts={:?}",
                barrier_count + 1,
                passes.len(),
                query_count_summary(&query_counts),
            )
        });

        // A cancelled graph walk may have stopped inside an item. Do not
        // publish any result from that pass, even when it happened not to ask
        // a missing relational question.
        if cancellation.is_cancelled() {
            crate::profiling::note_with(|| {
                format!(
                    "relational_item_frontier cancelled completed={} evaluations={evaluation_count} barriers={barrier_count}",
                    completed.iter().filter(|result| result.is_some()).count(),
                )
            });
            return RelationalItemFrontierOutcome::Cancelled(completed);
        }

        let mut unique_questions = HashSet::default();
        let mut questions = Vec::new();
        let mut next_active = Vec::new();
        for (index, provisional, pending, _) in passes {
            if pending.is_empty() {
                assert!(
                    completed[index].is_none(),
                    "a relational item is published once"
                );
                completed[index] = Some(provisional);
                continue;
            }
            next_active.push(index);
            for question in pending {
                if unique_questions.insert(question.clone()) {
                    questions.push(question);
                }
            }
        }

        if questions.is_empty() {
            assert!(next_active.is_empty());
            crate::profiling::note_with(|| {
                format!(
                    "relational_item_frontier complete items={} evaluations={evaluation_count} barriers={barrier_count} query_counts={:?}",
                    completed.len(),
                    query_count_summary(&query_counts),
                )
            });
            return RelationalItemFrontierOutcome::Complete(
                completed
                    .into_iter()
                    .map(|result| result.expect("every relational item converged"))
                    .collect(),
            );
        }

        barrier_count += 1;
        if crate::profiling::enabled() {
            let mut pending_counts = [0usize; QUERY_SHAPE_COUNT];
            for question in &questions {
                pending_counts[query_shape(&question.query).1] += 1;
            }
            crate::profiling::note_with(|| {
                format!(
                    "relational_item_frontier barrier={barrier_count} questions={} replay_items={} pending_shapes={:?}",
                    questions.len(),
                    next_active.len(),
                    query_count_summary(&pending_counts),
                )
            });
        }
        match execute_and_install_frontier_batch(
            frontier,
            questions,
            &mut execute,
            "relational_item_frontier",
            Some("relational_item_frontier::barrier_sql"),
        ) {
            FrontierBatchResolution::Installed => {}
            FrontierBatchResolution::Cancelled => {
                return RelationalItemFrontierOutcome::Cancelled(completed);
            }
            FrontierBatchResolution::Failed(error) => {
                return RelationalItemFrontierOutcome::Failed(error);
            }
        }
        active = next_active;
    }
}

/// Request-scoped relational answers shared by several dependent graph
/// computations.
///
/// Each call still evaluates into fresh owned state and replays until its new
/// questions converge. Only immutable, generation-validated SQL answers are
/// retained between calls. The session therefore avoids repeating the same
/// indexed lookup for every file without becoming analyzer-lifetime state or
/// rebuilding a workspace-wide definition materialization.
/// Batched answers a session can hand to another.
#[doc(hidden)]
pub type FrontierAnswers = Arc<HashMap<RelationalDefinitionQuestion, Arc<FrontierAnswer>>>;

/// Allocator-aware retained-byte estimate of one shared [`FrontierAnswers`] map.
#[doc(hidden)]
pub fn estimated_frontier_answers_retained_bytes(answers: &FrontierAnswers) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    use brokk_bifrost_core::retention_budget::RetainedBytes;
    type Entry = (RelationalDefinitionQuestion, Arc<FrontierAnswer>);
    let map_shell = allocation_size(
        std::mem::size_of::<HashMap<RelationalDefinitionQuestion, Arc<FrontierAnswer>>>()
            + 2 * std::mem::size_of::<usize>(),
    );
    let table = if answers.capacity() == 0 {
        0
    } else {
        allocation_size(
            answers
                .capacity()
                .saturating_mul(std::mem::size_of::<Entry>() + 1),
        )
    };
    let entries: usize = answers
        .iter()
        .map(|(question, answer)| {
            question
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<RelationalDefinitionQuestion>())
                .saturating_add(allocation_size(
                    std::mem::size_of::<FrontierAnswer>() + 2 * std::mem::size_of::<usize>(),
                ))
                .saturating_add(
                    answer
                        .retained_bytes()
                        .saturating_sub(std::mem::size_of::<FrontierAnswer>()),
                )
        })
        .fold(0usize, usize::saturating_add);
    map_shell.saturating_add(table).saturating_add(entries)
}

#[doc(hidden)]
pub struct RelationalFrontierSession<'a> {
    analyzer: &'a dyn IAnalyzer,
    cancellation: &'a CancellationToken,
    frontier: Arc<RecordingRelationalFrontier>,
}

impl<'a> RelationalFrontierSession<'a> {
    #[doc(hidden)]
    pub fn new(analyzer: &'a dyn IAnalyzer, cancellation: &'a CancellationToken) -> Self {
        Self {
            analyzer,
            cancellation,
            frontier: Arc::new(RecordingRelationalFrontier {
                record_read: analyzer.relational_frontier_read_recorder(),
                ..RecordingRelationalFrontier::default()
            }),
        }
    }

    #[doc(hidden)]
    /// The answers this session has batched so far, shareable with sessions
    /// that ask the same workspace-derived questions.
    pub fn answer_snapshot(&self) -> FrontierAnswers {
        self.frontier.answer_snapshot()
    }

    #[doc(hidden)]
    /// Start from answers another session already batched.
    pub fn adopt_answers(&self, answers: &FrontierAnswers) {
        self.frontier.adopt_answers(answers);
    }

    #[doc(hidden)]
    pub fn resolve_owned<T>(
        &self,
        phase: &'static str,
        evaluate: impl FnMut(Arc<dyn RelationalDefinitionFrontier>) -> T,
    ) -> RelationalFrontierOutcome<T> {
        let before = self.frontier.metrics();
        let outcome = resolve_relational_frontier_on(
            &self.frontier,
            self.cancellation,
            |requests| {
                self.analyzer
                    .relational_definition_batch(requests, self.cancellation)
            },
            evaluate,
        );
        let after = self.frontier.metrics();
        let delta = after.delta(before);
        crate::profiling::note_with(|| {
            format!(
                "relational_frontier phase={phase} new_answers={} asks={} answer_hits={} batches={} total_answers={} shapes={:?}",
                delta.answers,
                delta.asks,
                delta.answer_hits,
                delta.batches,
                after.answers,
                self.frontier.query_shape_counts(),
            )
        });
        outcome
    }

    #[doc(hidden)]
    /// Resolve ordered independent items over immutable answer snapshots.
    ///
    /// File workers can only read already converged answers and record misses.
    /// The caller thread executes one deduplicated relational batch after each
    /// parallel barrier, then only the items that observed a miss are replayed.
    /// This restores pure semantic file concurrency without multiplying SQLite
    /// readers or publishing provisional empty answers.
    pub fn resolve_owned_items<I, T>(
        &self,
        phase: &'static str,
        items: &[I],
        evaluate: impl Fn(&I, Arc<dyn RelationalDefinitionFrontier>) -> T + Sync,
    ) -> RelationalItemFrontierOutcome<T>
    where
        I: Sync,
        T: Send,
    {
        let _scope = crate::profiling::scope(format!("relational_item_frontier::{phase}"));
        resolve_relational_items_with_barriers(
            &self.frontier,
            self.cancellation,
            items,
            |requests| {
                self.analyzer
                    .relational_definition_batch(requests, self.cancellation)
            },
            evaluate,
        )
    }
    /// Evaluate same-file targets together, replaying only the targets with misses.
    #[doc(hidden)]
    pub fn resolve_owned_item_groups<I, T>(
        &self,
        phase: &'static str,
        groups: &[Vec<I>],
        evaluate: impl Fn(&[(&I, Arc<dyn RelationalDefinitionFrontier>)]) -> Vec<T> + Sync,
    ) -> RelationalItemFrontierOutcome<T>
    where
        I: Sync,
        T: Send,
    {
        let _scope = crate::profiling::scope(format!("relational_item_frontier::{phase}"));
        resolve_relational_item_groups_with_barriers(
            &self.frontier,
            self.cancellation,
            groups,
            |requests| {
                self.analyzer
                    .relational_definition_batch(requests, self.cancellation)
            },
            evaluate,
        )
    }
}

#[doc(hidden)]
pub fn resolve_relational_frontier<T>(
    analyzer: &dyn IAnalyzer,
    cancellation: &CancellationToken,
    evaluate: impl FnMut(&dyn RelationalDefinitionFrontier) -> T,
) -> RelationalFrontierOutcome<T> {
    let mut evaluate = evaluate;
    RelationalFrontierSession::new(analyzer, cancellation)
        .resolve_owned("borrowed", |frontier| evaluate(frontier.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::fq_name::{SegmentKind, segment_interner};
    use crate::analyzer::{
        DefinitionLanguageScope, FqName, Language, RelationalDefinitionQuery,
        RelationalDefinitionResult,
    };
    use brokk_bifrost_core::analyzer::{PackageRelationKind, PackageRelationValue, RelationalName};
    use std::cell::Cell;

    fn package_question(name: &str) -> RelationalDefinitionQuestion {
        let mut fq = FqName::new();
        fq.push(segment_interner().intern(name, SegmentKind::Package));
        RelationalDefinitionQuestion {
            language_scope: DefinitionLanguageScope::Language(Language::Java),
            name: RelationalName::stable(fq),
            query: RelationalDefinitionQuery::PackageRelation(PackageRelationKind::Exists),
        }
    }

    fn exists(
        frontier: &dyn RelationalDefinitionFrontier,
        question: &RelationalDefinitionQuestion,
    ) -> bool {
        match frontier.ask(question) {
            RelationalDefinitionValue::PackageRelation(PackageRelationValue::Exists(value)) => {
                value
            }
            _ => panic!("package existence question returned the wrong shape"),
        }
    }

    #[test]
    fn frontier_hits_record_the_question_scope_in_each_capture() {
        use crate::analyzer::{MultiAnalyzer, capture_query_reads};
        let analyzer = MultiAnalyzer::default();
        let frontier = RecordingRelationalFrontier {
            record_read: analyzer.relational_frontier_read_recorder(),
            ..RecordingRelationalFrontier::default()
        };
        let question = package_question("absent");
        frontier.install(
            vec![question.clone()],
            vec![RelationalDefinitionValue::PackageRelation(
                PackageRelationValue::Exists(false),
            )],
        );
        let immutable = ImmutableRecordingFrontier::new(
            frontier.answer_snapshot(),
            Arc::clone(&frontier.record_read),
        );
        let expected = analyzer.workspace_scope_read_key(&[Language::Java]);
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, || {
                assert!(!exists(&frontier, &question));
                assert!(!exists(&immutable, &question));
            });
            assert_eq!(reads.keys(), vec![expected.clone()]);
            assert_eq!(reads.unattributed_reads(), 0);
        }
        assert_eq!(frontier.metrics().answer_hits, 2);
        assert!(immutable.take_pending().is_empty());
        // The capability was created before this capture. Broadcast must see
        // the original live registry, rather than a clone's empty registry.
        let (_, reads) = capture_query_reads(&analyzer, || {
            let _broadcast = crate::analyzer::ReadAttribution::broadcast().install();
            assert!(!exists(&frontier, &question));
            assert!(!exists(&immutable, &question));
        });
        assert_eq!(reads.keys(), vec![expected]);
        assert_eq!(reads.unattributed_reads(), 0);
    }

    #[test]
    fn layered_questions_batch_once_per_discovered_frontier_and_converge_on_empty() {
        let first = package_question("first");
        let second = package_question("second");
        let evaluations = Cell::new(0usize);
        let batches = Cell::new(0usize);
        let outcome = resolve_relational_frontier_with(
            &CancellationToken::new(),
            |requests| {
                batches.set(batches.get() + 1);
                RelationalBatchOutcome::Complete(
                    requests
                        .iter()
                        .map(|request| RelationalDefinitionResult {
                            ordinal: request.ordinal,
                            value: RelationalDefinitionValue::PackageRelation(
                                PackageRelationValue::Exists(batches.get() == 1),
                            ),
                            complete: true,
                        })
                        .collect(),
                )
            },
            |frontier| {
                evaluations.set(evaluations.get() + 1);
                let first_exists = exists(frontier, &first);
                let second_exists = first_exists && exists(frontier, &second);
                (first_exists, second_exists)
            },
        );
        assert_eq!(outcome, RelationalFrontierOutcome::Complete((true, false)));
        assert_eq!(batches.get(), 2);
        assert_eq!(evaluations.get(), 3);
    }

    #[test]
    fn failed_item_batch_never_returns_the_provisional_result() {
        use crate::analyzer::RelationalBatchError;

        let question = package_question("failed");
        let frontier = Arc::new(RecordingRelationalFrontier::default());
        let outcome = resolve_relational_items_with_barriers(
            &frontier,
            &CancellationToken::new(),
            &["failed"],
            |_requests| RelationalBatchOutcome::Failed(RelationalBatchError::new("injected")),
            |_item, answers| exists(answers.as_ref(), &question),
        );

        assert!(matches!(
            outcome,
            RelationalItemFrontierOutcome::Failed(error) if error.message() == "injected"
        ));
    }

    #[test]
    fn retry_after_failed_batch_matches_a_fresh_frontier() {
        use crate::analyzer::RelationalBatchError;

        let question = package_question("retry");
        let frontier = Arc::new(RecordingRelationalFrontier::default());
        let cancellation = CancellationToken::new();
        let failed = resolve_relational_frontier_on(
            &frontier,
            &cancellation,
            |_| RelationalBatchOutcome::Failed(RelationalBatchError::new("injected")),
            |answers| exists(answers.as_ref(), &question),
        );
        assert!(
            matches!(failed, RelationalFrontierOutcome::Failed(error) if error.message() == "injected")
        );
        let batches = Cell::new(0);
        let execute = |requests: &[RelationalDefinitionRequest]| {
            batches.set(batches.get() + 1);
            RelationalBatchOutcome::Complete(
                requests
                    .iter()
                    .map(|request| RelationalDefinitionResult {
                        ordinal: request.ordinal,
                        value: RelationalDefinitionValue::PackageRelation(
                            PackageRelationValue::Exists(true),
                        ),
                        complete: true,
                    })
                    .collect(),
            )
        };
        let retried =
            resolve_relational_frontier_on(&frontier, &cancellation, execute, |answers| {
                exists(answers.as_ref(), &question)
            });
        assert_eq!(batches.get(), 1, "retry must execute a new batch");
        let fresh = resolve_relational_frontier_on(
            &Arc::new(RecordingRelationalFrontier::default()),
            &cancellation,
            execute,
            |answers| exists(answers.as_ref(), &question),
        );
        assert_eq!(fresh, RelationalFrontierOutcome::Complete(true));
        assert_eq!(retried, fresh);
        assert_eq!(batches.get(), 2);
    }

    #[test]
    fn one_request_session_reuses_installed_answers_across_computations() {
        let first = package_question("first");
        let second = package_question("second");
        let frontier = Arc::new(RecordingRelationalFrontier::default());
        let cancellation = CancellationToken::new();
        let batches = Cell::new(0usize);
        let execute = |requests: &[RelationalDefinitionRequest]| {
            batches.set(batches.get() + 1);
            RelationalBatchOutcome::Complete(
                requests
                    .iter()
                    .map(|request| RelationalDefinitionResult {
                        ordinal: request.ordinal,
                        value: RelationalDefinitionValue::PackageRelation(
                            PackageRelationValue::Exists(true),
                        ),
                        complete: true,
                    })
                    .collect(),
            )
        };

        let first_result =
            resolve_relational_frontier_on(&frontier, &cancellation, execute, |answers| {
                exists(answers.as_ref(), &first)
            });
        assert_eq!(first_result, RelationalFrontierOutcome::Complete(true));
        assert_eq!(batches.get(), 1);

        let second_result =
            resolve_relational_frontier_on(&frontier, &cancellation, execute, |answers| {
                (
                    exists(answers.as_ref(), &first),
                    exists(answers.as_ref(), &second),
                )
            });
        assert_eq!(
            second_result,
            RelationalFrontierOutcome::Complete((true, true))
        );
        assert_eq!(
            batches.get(),
            2,
            "the second computation must query only its newly discovered question"
        );
    }

    #[test]
    fn immutable_item_frontier_batches_at_the_caller_barrier_and_preserves_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let frontier = Arc::new(RecordingRelationalFrontier::default());
        let cancellation = CancellationToken::new();
        let common = package_question("common");
        let seed = resolve_relational_frontier_on(
            &frontier,
            &cancellation,
            |requests| {
                RelationalBatchOutcome::Complete(
                    requests
                        .iter()
                        .map(|request| RelationalDefinitionResult {
                            ordinal: request.ordinal,
                            value: RelationalDefinitionValue::PackageRelation(
                                PackageRelationValue::Exists(true),
                            ),
                            complete: true,
                        })
                        .collect(),
                )
            },
            |answers| exists(answers.as_ref(), &common),
        );
        assert_eq!(seed, RelationalFrontierOutcome::Complete(true));

        let caller = std::thread::current().id();
        let batches = AtomicUsize::new(0);
        let evaluations = AtomicUsize::new(0);
        let items = ["third", "first", "second"];
        let outcome = resolve_relational_items_with_barriers(
            &frontier,
            &cancellation,
            &items,
            |requests| {
                assert_eq!(std::thread::current().id(), caller);
                assert_eq!(requests.len(), items.len());
                batches.fetch_add(1, Ordering::Relaxed);
                RelationalBatchOutcome::Complete(
                    requests
                        .iter()
                        .map(|request| RelationalDefinitionResult {
                            ordinal: request.ordinal,
                            value: RelationalDefinitionValue::PackageRelation(
                                PackageRelationValue::Exists(true),
                            ),
                            complete: true,
                        })
                        .collect(),
                )
            },
            |item, answers| {
                evaluations.fetch_add(1, Ordering::Relaxed);
                (
                    item.to_string(),
                    exists(answers.as_ref(), &common),
                    exists(answers.as_ref(), &package_question(item)),
                )
            },
        );
        let RelationalItemFrontierOutcome::Complete(results) = outcome else {
            panic!("item frontiers must converge")
        };
        assert_eq!(
            results,
            vec![
                ("third".to_string(), true, true),
                ("first".to_string(), true, true),
                ("second".to_string(), true, true),
            ]
        );
        assert_eq!(batches.load(Ordering::Relaxed), 1);
        assert_eq!(evaluations.load(Ordering::Relaxed), 2 * items.len());
    }

    #[test]
    fn immutable_item_frontier_replays_only_items_that_observed_a_miss() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let frontier = Arc::new(RecordingRelationalFrontier::default());
        let cancellation = CancellationToken::new();
        let ready = package_question("ready");
        let seeded = resolve_relational_frontier_on(
            &frontier,
            &cancellation,
            |requests| {
                RelationalBatchOutcome::Complete(
                    requests
                        .iter()
                        .map(|request| RelationalDefinitionResult {
                            ordinal: request.ordinal,
                            value: RelationalDefinitionValue::PackageRelation(
                                PackageRelationValue::Exists(true),
                            ),
                            complete: true,
                        })
                        .collect(),
                )
            },
            |answers| exists(answers.as_ref(), &ready),
        );
        assert_eq!(seeded, RelationalFrontierOutcome::Complete(true));

        let ready_evaluations = AtomicUsize::new(0);
        let missing_evaluations = AtomicUsize::new(0);
        let batches = AtomicUsize::new(0);
        let items = ["ready", "missing", "missing"];
        let outcome = resolve_relational_items_with_barriers(
            &frontier,
            &cancellation,
            &items,
            |requests| {
                assert_eq!(requests.len(), 1, "equal misses batch once");
                batches.fetch_add(1, Ordering::Relaxed);
                RelationalBatchOutcome::Complete(vec![RelationalDefinitionResult {
                    ordinal: 0,
                    value: RelationalDefinitionValue::PackageRelation(
                        PackageRelationValue::Exists(false),
                    ),
                    complete: true,
                }])
            },
            |item, answers| {
                if *item == "ready" {
                    ready_evaluations.fetch_add(1, Ordering::Relaxed);
                } else {
                    missing_evaluations.fetch_add(1, Ordering::Relaxed);
                }
                exists(answers.as_ref(), &package_question(item))
            },
        );
        let RelationalItemFrontierOutcome::Complete(results) = outcome else {
            panic!("item frontiers must converge")
        };
        assert_eq!(results, vec![true, false, false]);
        assert_eq!(batches.load(Ordering::Relaxed), 1);
        assert_eq!(ready_evaluations.load(Ordering::Relaxed), 1);
        assert_eq!(missing_evaluations.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn cancelled_batch_never_publishes_the_provisional_result() {
        let question = package_question("cancelled");
        let outcome = resolve_relational_frontier_with(
            &CancellationToken::new(),
            |_requests| RelationalBatchOutcome::Cancelled,
            |frontier| exists(frontier, &question),
        );
        assert_eq!(outcome, RelationalFrontierOutcome::Cancelled);
    }

    #[test]
    fn incomplete_frontier_answer_replays_gap_across_captures_workers_and_adopted_sessions() {
        use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

        let analyzer = MultiAnalyzer::default();
        let partial = package_question("withheld_pkg");
        let complete = package_question("healthy_pkg");
        let frontier = Arc::new(RecordingRelationalFrontier {
            record_read: analyzer.relational_frontier_read_recorder(),
            ..RecordingRelationalFrontier::default()
        });
        let cancellation = CancellationToken::new();
        let resolved = resolve_relational_frontier_on(
            &frontier,
            &cancellation,
            |requests| {
                RelationalBatchOutcome::Complete(
                    requests
                        .iter()
                        .map(|request| {
                            let is_complete = request.name == complete.name;
                            RelationalDefinitionResult {
                                ordinal: request.ordinal,
                                value: RelationalDefinitionValue::PackageRelation(
                                    PackageRelationValue::Exists(false),
                                ),
                                complete: is_complete,
                            }
                        })
                        .collect(),
                )
            },
            |answers| {
                (
                    exists(answers.as_ref(), &partial),
                    exists(answers.as_ref(), &complete),
                )
            },
        );
        assert_eq!(
            resolved,
            RelationalFrontierOutcome::Complete((false, false))
        );

        let snapshot = frontier.answer_snapshot();
        let immutable = ImmutableRecordingFrontier::new(
            Arc::clone(&snapshot),
            Arc::clone(&frontier.record_read),
        );
        let adopted = RecordingRelationalFrontier {
            record_read: analyzer.relational_frontier_read_recorder(),
            ..RecordingRelationalFrontier::default()
        };
        adopted.adopt_answers(&snapshot);

        // Every later capture hitting the incomplete answer observes the gap,
        // across direct frontier hits, worker snapshots, and adopted sessions.
        let before = crate::analyzer::i_analyzer::withheld_gap_without_query_count();
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(!exists(&*frontier, &partial));
            assert!(!scope.captured_read_incompleteness().is_empty());

            let worker_scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(!exists(&immutable, &partial));
            assert!(!worker_scope.captured_read_incompleteness().is_empty());

            let adopted_scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(!exists(&adopted, &partial));
            assert!(!adopted_scope.captured_read_incompleteness().is_empty());
        }
        // Complete answers do not record spurious gaps on reuse.
        let healthy_scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert!(!exists(&*frontier, &complete));
        assert!(!exists(&immutable, &complete));
        assert!(!exists(&adopted, &complete));
        assert!(healthy_scope.captured_read_incompleteness().is_empty());
        assert_eq!(
            crate::analyzer::i_analyzer::withheld_gap_without_query_count() - before,
            0
        );
    }
}
