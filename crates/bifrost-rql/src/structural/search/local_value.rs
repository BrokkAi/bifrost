//! Shared query-local projection from language proofs to normalized fact IDs.

use super::*;
use crate::cancellation::CancellationToken;
use brokk_bifrost_core::analyzer::tree_walk::{
    CancellableNamedTreeWalk, walk_named_tree_preorder_cancellable,
};
use std::collections::HashMap;
use std::sync::Arc;
use tree_sitter::Node;

#[derive(Debug, Clone)]
pub(super) enum LocalValueAnswer {
    Unknown,
    Known(Vec<u32>),
}

#[derive(Debug, Default)]
pub(super) struct FileLocalValueOracle {
    answers: HashMap<(usize, usize), LocalValueAnswer>,
}

impl super::super::matcher::LocalValueOracle for FileLocalValueOracle {
    fn lookup(&self, range: Range) -> Option<&[u32]> {
        match self.answers.get(&(range.start_byte, range.end_byte))? {
            LocalValueAnswer::Unknown => None,
            LocalValueAnswer::Known(targets) => Some(targets),
        }
    }
}

pub(super) struct OracleWork<'a> {
    pub diagnostics: &'a mut Vec<CodeQueryDiagnostic>,
    pub admit: &'a mut dyn FnMut(usize, usize) -> bool,
}

/// Project the standard whole-file structural work charge.
pub(super) fn project_work(
    budget: CodeQueryExecutionBudget,
    work: usize,
    source_bytes: usize,
) -> CodeQueryExecutionBudget {
    let mut projected = budget;
    projected.fact_nodes = projected.fact_nodes.saturating_add(work);
    projected.scanned_source_bytes = projected.scanned_source_bytes.saturating_add(source_bytes);
    projected
}

pub(super) fn work_fits(
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
) -> bool {
    brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
        budget.fact_nodes.saturating_add(budget.examined_references),
        limits.max_fact_nodes,
    )
    .try_allow(0)
    .is_ok()
        && brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            budget
                .scanned_source_bytes
                .saturating_add(budget.call_scanned_source_bytes),
            limits.max_scanned_source_bytes,
        )
        .try_allow(0)
        .is_ok()
}

/// Build the supported language's oracle for this exact facts snapshot.
pub(super) fn file_local_value_oracle(
    analyzer: &dyn IAnalyzer,
    cache: &mut super::environment::EnvironmentTraversalCache,
    file: &ProjectFile,
    facts: &Arc<super::super::facts::FileFacts>,
    language: Language,
    attribute_file: bool,
    work: OracleWork<'_>,
) -> Option<Arc<FileLocalValueOracle>> {
    match language {
        Language::Python => super::python_variables::file_local_value_oracle(
            analyzer,
            cache,
            file,
            facts,
            attribute_file,
            work.diagnostics,
        )
        .map(Arc::new),
        Language::Php => cache.php_local_value_oracle_for(analyzer, file, facts, work.admit),
        _ => None,
    }
}

/// Projects exact source spans to nodes in the same normalized fact snapshot.
pub(super) struct LocalValueProjection {
    expression_nodes: HashMap<(usize, usize), Vec<u32>>,
    oracle: FileLocalValueOracle,
}

impl LocalValueProjection {
    pub(super) fn new(facts: &super::super::facts::FileFacts) -> Self {
        let mut expression_nodes = HashMap::<(usize, usize), Vec<u32>>::new();
        for (index, node) in facts.nodes().iter().enumerate() {
            expression_nodes
                .entry((node.range.start_byte, node.range.end_byte))
                .or_default()
                .push(u32::try_from(index).expect("normalized node ids fit in u32"));
        }
        Self {
            expression_nodes,
            oracle: FileLocalValueOracle::default(),
        }
    }

    pub(super) fn insert_answer(&mut self, read: (usize, usize), answer: LocalValueAnswer) {
        self.oracle.answers.insert(read, answer);
    }

    pub(super) fn finish(self) -> FileLocalValueOracle {
        self.oracle
    }

    pub(super) fn answer(&self, rhs: Option<(usize, usize)>) -> LocalValueAnswer {
        match rhs {
            None => LocalValueAnswer::Known(Vec::new()),
            Some(span) => match self.expression_nodes.get(&span).map(Vec::as_slice) {
                Some([target]) => LocalValueAnswer::Known(vec![*target]),
                _ => LocalValueAnswer::Unknown,
            },
        }
    }
}

pub(super) fn php_local_value_oracle(
    root: Node<'_>,
    source: &str,
    facts: &super::super::facts::FileFacts,
    cancellation: Option<&CancellationToken>,
) -> Option<FileLocalValueOracle> {
    if root.has_error()
        || !facts.recovered_regions().is_empty()
        || crate::cancellation::optional_is_cancelled(cancellation)
    {
        return None;
    }
    let mut projection = LocalValueProjection::new(facts);
    // The adapter normalizes these PHP path and scope forms as identifiers,
    // but only variable_name (and its name child) can be a local read. Keep
    // the latter open for the collector to prove or leave unresolved.
    if walk_named_tree_preorder_cancellable(root, true, cancellation, |node| {
        let definite_non_read = match node.kind() {
            "namespace_name" | "qualified_name" | "relative_scope" => true,
            "name" => !node
                .parent()
                .is_some_and(|parent| parent.kind() == "variable_name"),
            _ => false,
        };
        if definite_non_read {
            projection.oracle.answers.insert(
                (node.start_byte(), node.end_byte()),
                LocalValueAnswer::Known(Vec::new()),
            );
        }
    }) == CancellableNamedTreeWalk::Cancelled
    {
        return None;
    }
    let complete = super::php_local_value::collect_php_local_values(
        root,
        source,
        cancellation,
        |read, rhs| {
            let answer = projection.answer(rhs);
            projection.oracle.answers.insert(read, answer);
        },
    );
    (complete && !crate::cancellation::optional_is_cancelled(cancellation))
        .then_some(projection.oracle)
}
