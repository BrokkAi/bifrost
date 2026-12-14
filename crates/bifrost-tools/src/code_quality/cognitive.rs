//! MCP `compute_cognitive_complexity` handler. Walks the language's
//! tree-sitter AST via [`IAnalyzer::compute_cognitive_complexities`] and
//! flags functions whose score exceeds the threshold. The Markdown report
//! mirrors brokk-core's `CodeQualityToolsMcp.computeCognitiveComplexity`
//! (`- <fqName>: <complexity>`, no source-path suffix); the structured rows
//! and paging live in [`crate::code_quality::complexity_rows`].

use crate::code_quality::complexity_rows::{
    ComplexityParams, ComplexityResult, ComplexitySkipReason, ComplexityTool, FileInventory,
    FunctionComplexityRow, ScoredUnit, complexity_report,
};
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_core::analyzer::model::{CodeUnit, ProjectFile};
use std::collections::HashMap;

const DEFAULT_COGNITIVE_THRESHOLD: i32 = 15;

pub type ComputeCognitiveComplexityParams = ComplexityParams;
pub type ComputeCognitiveComplexityResult = ComplexityResult;

/// `Err` is an invalid argument (`limit: 0`).
pub fn compute_cognitive_complexity(
    analyzer: &dyn IAnalyzer,
    params: ComputeCognitiveComplexityParams,
) -> Result<ComputeCognitiveComplexityResult, String> {
    compute_cognitive_complexity_with_cancellation(analyzer, params, None)
}

pub fn compute_cognitive_complexity_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: ComputeCognitiveComplexityParams,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Result<ComputeCognitiveComplexityResult, String> {
    crate::result_incomplete::retry_rust_placement(
        analyzer,
        cancellation,
        || {
            complexity_report(
                analyzer,
                params.clone(),
                &ComplexityTool {
                    label: "Cognitive complexity",
                    none_noun: "cognitive complexity",
                    default_threshold: DEFAULT_COGNITIVE_THRESHOLD,
                    score_file,
                    report_line,
                },
                cancellation,
            )
        },
        |outcome, _| {
            if let Ok(result) = outcome {
                crate::searchtools::summaries::ReadCompleted::mark_read_incomplete(
                    result,
                    crate::searchtools::summaries::SummaryIncompleteReason::StructureUnavailable,
                );
            }
        },
    )
}

/// Scores the placed functions of `inventory`, as cyclomatic does. The
/// analyzer returns one physical score per declaration, so a function mounted
/// at several module paths is scored once and reported under each placed
/// identity. The analyzer returns no score, and no reason, for a file it cannot
/// read, parse or configure: a placed function without a score is "not
/// computed" (reported per unit, so test exclusion can drop it first), never a
/// complexity of zero.
fn score_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    inventory: &FileInventory,
) -> Vec<ScoredUnit> {
    if inventory.functions.is_empty() {
        return Vec::new();
    }
    let mut physical_scores: HashMap<CodeUnit, u32> = HashMap::new();
    for (unit, score) in analyzer.compute_cognitive_complexities(file) {
        physical_scores
            .entry(unit.physical_unit().clone())
            .or_insert(score);
    }
    inventory
        .functions
        .iter()
        .map(|unit| match physical_scores.get(unit.physical_unit()) {
            Some(&score) => ScoredUnit {
                unit: unit.clone(),
                score: Some(score),
                issue: None,
            },
            None => ScoredUnit {
                unit: unit.clone(),
                score: None,
                issue: Some(ComplexitySkipReason::NotComputed),
            },
        })
        .collect()
}

fn report_line(row: &FunctionComplexityRow) -> String {
    format!("- {}: {}", row.fqn, row.score)
}
