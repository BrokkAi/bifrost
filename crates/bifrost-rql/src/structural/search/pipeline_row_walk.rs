//! Iterative traversal of native row sides and their shared trace nodes.
use super::*;

pub(super) enum PipelineWalkEvent<'a> {
    Value(&'a PipelineValue),
    TraceValue(&'a PipelineTraceValue),
    // Pairs are yielded after their descendants, for budget rebinding.
    Pair(&'a BudgetedArc<PipelinePair>),
}

enum Task<'a> {
    Row(&'a PipelineRow),
    Traces(&'a [PipelineTrace]),
    TraceNode(&'a PipelineTraceStepNode),
    Value(&'a PipelineValue),
    TraceValue(&'a PipelineTraceValue),
    Pair(&'a BudgetedArc<PipelinePair>),
    PairExit(&'a BudgetedArc<PipelinePair>),
}

pub(super) struct PipelineRowWalk<'a, 'b> {
    pending: Vec<Task<'a>>,
    pairs: HashSet<*const PipelinePair>,
    nodes: HashSet<*const PipelineTraceStepNode>,
    bound_nodes:
        Option<&'b HashMap<*const PipelineTraceStepNode, BudgetedArc<PipelineTraceStepNode>>>,
    bound_pairs: Option<&'b HashMap<*const PipelinePair, BudgetedArc<PipelinePair>>>,
}

impl<'a, 'b> PipelineRowWalk<'a, 'b> {
    pub(super) fn new() -> Self {
        Self {
            pending: Vec::new(),
            pairs: HashSet::default(),
            nodes: HashSet::default(),
            bound_nodes: None,
            bound_pairs: None,
        }
    }

    pub(super) fn unbound_pair(
        pair: &'a BudgetedArc<PipelinePair>,
        nodes: &'b HashMap<*const PipelineTraceStepNode, BudgetedArc<PipelineTraceStepNode>>,
        pairs: &'b HashMap<*const PipelinePair, BudgetedArc<PipelinePair>>,
    ) -> Self {
        let mut walk = Self::new();
        walk.bound_nodes = Some(nodes);
        walk.bound_pairs = Some(pairs);
        walk.pending.push(Task::Pair(pair));
        walk
    }

    #[cfg(test)]
    pub(super) fn visited_counts(&self) -> (usize, usize) {
        (self.nodes.len(), self.pairs.len())
    }

    pub(super) fn push_pair(&mut self, pair: &'a BudgetedArc<PipelinePair>) {
        let key = std::ptr::from_ref(pair.as_ref());
        if !self
            .bound_pairs
            .is_some_and(|pairs| pairs.contains_key(&key))
            && self.pairs.insert(key)
        {
            self.pending.push(Task::PairExit(pair));
            self.pending.push(Task::Row(&pair.right));
            self.pending.push(Task::Row(&pair.left));
        }
    }

    fn push_cross_domain(&mut self, value: &'a CrossDomainValue) {
        match value {
            CrossDomainValue::Correlated { pair, .. } => self.push_pair(pair),
            _ => {
                if let Some(code) = value.code() {
                    self.pending.push(Task::Value(code));
                }
            }
        }
    }
}

impl<'a> Iterator for PipelineRowWalk<'a, '_> {
    type Item = PipelineWalkEvent<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(task) = self.pending.pop() {
            match task {
                Task::Row(row) => {
                    self.pending.push(Task::Value(&row.value));
                    self.pending.push(Task::Traces(&row.traces));
                }
                Task::Traces(traces) => {
                    for trace in traces {
                        if let Some(node) = trace.steps.as_deref() {
                            self.pending.push(Task::TraceNode(node));
                        }
                    }
                }
                Task::TraceNode(node) => {
                    let key = std::ptr::from_ref(node);
                    if !self
                        .bound_nodes
                        .is_some_and(|nodes| nodes.contains_key(&key))
                        && self.nodes.insert(key)
                    {
                        if let Some(parent) = node.parent.as_deref() {
                            self.pending.push(Task::TraceNode(parent));
                        }
                        self.pending.push(Task::TraceValue(&node.step.value));
                    }
                }
                Task::Value(value) => {
                    match value {
                        PipelineValue::CrossDomain(value) => self.push_cross_domain(value),
                        PipelineValue::Pair(pair) => self.push_pair(pair),
                        _ => {}
                    }
                    return Some(PipelineWalkEvent::Value(value));
                }
                Task::TraceValue(value) => {
                    if let PipelineTraceValue::CrossDomain(value) = value {
                        self.push_cross_domain(value);
                    }
                    return Some(PipelineWalkEvent::TraceValue(value));
                }
                Task::Pair(pair) => self.push_pair(pair),
                Task::PairExit(pair) => return Some(PipelineWalkEvent::Pair(pair)),
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(value: PipelineValue) -> PipelineRow {
        let mut row = PipelineRow {
            call_path_evidence: None,
            value,
            traces: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
            tracked_bytes: 0,
        };
        refresh_pipeline_row_bytes(&mut row);
        row
    }

    fn wrapped(pair: BudgetedArc<PipelinePair>) -> PipelineRow {
        row(PipelineValue::CrossDomain(Box::new(
            CrossDomainValue::Correlated {
                pair,
                key: "key".to_owned(),
                binding: cross_domain::CrossDomainBinding::Unique,
            },
        )))
    }

    fn pair(
        budget: &Arc<ExecutionMemoryBudget>,
        left: PipelineRow,
        right: PipelineRow,
    ) -> BudgetedArc<PipelinePair> {
        let pair = PipelinePair { left, right };
        let heap = pair.heap_bytes();
        BudgetedArc::try_new_without_seed_cache(budget, pair, heap).unwrap()
    }

    fn contained(row: &PipelineRow) -> &BudgetedArc<PipelinePair> {
        let PipelineValue::CrossDomain(value) = &row.value else {
            panic!("pair row")
        };
        let CrossDomainValue::Correlated { pair, .. } = value.as_ref() else {
            panic!("pair")
        };
        pair
    }

    #[test]
    fn nested_shared_pairs_rebind_once_and_release_the_old_budget() {
        let source = ExecutionMemoryBudget::unlimited();
        let target = ExecutionMemoryBudget::unlimited();
        let file = ProjectFile::new(std::env::temp_dir(), "pair.txt");
        let inner = pair(
            &source,
            row(PipelineValue::File(file.clone())),
            row(PipelineValue::File(file)),
        );
        let outer = pair(&source, wrapped(inner.clone()), wrapped(inner.clone()));
        let input = vec![vec![wrapped(outer.clone()), wrapped(outer.clone())]];
        let expected_pair_bytes = BudgetedArc::<PipelinePair>::allocation_bytes(inner.heap_bytes())
            + BudgetedArc::<PipelinePair>::allocation_bytes(outer.heap_bytes());
        assert_eq!(source.local_live_bytes(), expected_pair_bytes);
        let (bound, reservation) = units::bind_pipeline_rows_to_budget(&input, &target).unwrap();
        let first = contained(&bound[0][0]);
        let second = contained(&bound[0][1]);
        assert!(std::ptr::eq(first.as_ref(), second.as_ref()));
        assert!(std::ptr::eq(
            contained(&first.left).as_ref(),
            contained(&first.right).as_ref()
        ));
        assert_eq!(
            target.local_live_bytes(),
            expected_pair_bytes + reservation.bytes()
        );
        drop(input);
        drop(outer);
        drop(inner);
        assert_eq!(source.local_live_bytes(), 0);
        drop(bound);
        drop(reservation);
        assert_eq!(target.local_live_bytes(), 0);
    }
}
