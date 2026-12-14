//! MCP `compute_cyclomatic_complexity` handler. Flags any function whose
//! heuristic cyclomatic complexity (counts of `if`/`while`/`for`/`switch`/
//! `case`/`catch` keywords plus `&&`/`||`/`?` operators, plus a base of 1)
//! exceeds the supplied threshold. The Markdown report mirrors brokk-core's
//! `CodeQualityToolsMcp.computeCyclomaticComplexity`; the structured rows and
//! paging live in [`crate::code_quality::complexity_rows`].

use crate::code_quality::complexity_rows::{
    ComplexityParams, ComplexityResult, ComplexityTool, FileInventory, FunctionComplexityRow,
    ScoredUnit, complexity_report,
};
use crate::code_quality::cyclomatic_scores_for_file;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_core::analyzer::model::ProjectFile;

const DEFAULT_CYCLOMATIC_THRESHOLD: i32 = 10;

pub type ComputeCyclomaticComplexityParams = ComplexityParams;
pub type ComputeCyclomaticComplexityResult = ComplexityResult;

/// `Err` is an invalid argument (`limit: 0`).
pub fn compute_cyclomatic_complexity(
    analyzer: &dyn IAnalyzer,
    params: ComputeCyclomaticComplexityParams,
) -> Result<ComputeCyclomaticComplexityResult, String> {
    compute_cyclomatic_complexity_with_cancellation(analyzer, params, None)
}

pub fn compute_cyclomatic_complexity_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: ComputeCyclomaticComplexityParams,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Result<ComputeCyclomaticComplexityResult, String> {
    crate::result_incomplete::retry_rust_placement(
        analyzer,
        cancellation,
        || {
            complexity_report(
                analyzer,
                params.clone(),
                &ComplexityTool {
                    label: "Cyclomatic complexity",
                    none_noun: "complexity",
                    default_threshold: DEFAULT_CYCLOMATIC_THRESHOLD,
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

fn score_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    inventory: &FileInventory,
) -> Vec<ScoredUnit> {
    cyclomatic_scores_for_file(analyzer, file, inventory.projection.as_deref())
        .into_iter()
        .filter(|score| !score.unit.is_synthetic())
        .map(|score| ScoredUnit {
            unit: score.unit,
            // A score that is not a faithful scan is no score: it is reported
            // in `skipped_files`, not as a row.
            score: score.issue.is_none().then_some(score.score),
            issue: score.issue,
        })
        .collect()
}

fn report_line(row: &FunctionComplexityRow) -> String {
    format!("- {}: {} (in {})", row.fqn, row.score, row.path)
}

#[cfg(test)]
mod tests {

    use crate::code_quality::cyclomatic::*;

    use crate::code_quality::MAX_SOURCE_BYTES;

    use crate::code_quality::cyclomatic_complexity_for_sources;

    use crate::searchtools::summaries::SummaryIncompleteReason;
    use brokk_bifrost_analysis::test_support::AnalyzerFixture;

    #[test]
    fn absolute_paths_outside_the_workspace_are_not_read() {
        // Source complex enough to be reported: 1 base + 1 `if` + 2 `&&` = 4.
        const COMPLEX: &str = "fn outside(a: bool, b: bool, c: bool) -> i32 {\n    if a && b && c { 1 } else { 0 }\n}\n";

        // Control: the same bytes inside the workspace *are* flagged, so an empty
        // report below can only mean the outside path was refused -- not that
        // there was nothing to find. The old `/etc/passwd` input could not tell
        // "rejected" apart from "read and found no functions".
        let control = AnalyzerFixture::new(&[("src/lib.rs", COMPLEX)]);
        let flagged = compute_cyclomatic_complexity(
            control.analyzer.analyzer(),
            ComputeCyclomaticComplexityParams {
                file_paths: vec!["src/lib.rs".to_string()],
                threshold: 2,
                ..Default::default()
            },
        )
        .expect("valid complexity arguments");
        assert_eq!(
            flagged.report,
            "Cyclomatic complexity (threshold: 2):\n- outside: 4 (in src/lib.rs)"
        );

        let outside = tempfile::TempDir::new().expect("outside tempdir");
        let outside_path = outside.path().join("outside.rs");
        std::fs::write(&outside_path, COMPLEX).expect("write outside source");
        assert!(
            outside_path.exists(),
            "fixture must be a real readable file"
        );

        let fix = AnalyzerFixture::new(&[("src/lib.rs", "fn x() {}\n")]);
        let result = compute_cyclomatic_complexity(
            fix.analyzer.analyzer(),
            ComputeCyclomaticComplexityParams {
                file_paths: vec![outside_path.to_string_lossy().into_owned()],
                threshold: 2,
                ..Default::default()
            },
        )
        .expect("valid complexity arguments");
        // The outside path selected nothing, so the result says it is
        // incomplete rather than that the workspace has no complex method.
        assert!(!result.complete, "{result:?}");
        assert_eq!(
            result.incomplete_reason,
            Some(SummaryIncompleteReason::SourceUnavailable),
            "{result:?}"
        );
        assert!(
            result
                .report
                .contains("No methods exceeded the complexity threshold of 2."),
            "{}",
            result.report
        );
        assert!(result.report.contains("Incomplete"), "{}", result.report);
        // The absolute spelling is read as a workspace-relative path, which
        // names no workspace file: unmatched, and never read.
        assert_eq!(
            result.scope.unmatched_paths,
            [outside_path.to_string_lossy().into_owned()]
        );
        assert!(result.scope.refused_paths.is_empty(), "{result:?}");
        assert!(result.functions.is_empty(), "{result:?}");
    }

    #[test]
    fn oversize_source_falls_back_to_base_complexity() {
        // Keep the source shape small while exceeding MAX_SOURCE_BYTES.
        // Repeating statement nodes and recovering their declaration through
        // an analyzer would test independent indexing budgets instead of this
        // byte guard. A few decision nodes ensure an uncapped scan would
        // return more than the base complexity.
        let body = format!(
            "fn huge() -> i32 {{\n{}{}    0\n}}\n",
            "    if true {}\n".repeat(11),
            " ".repeat(MAX_SOURCE_BYTES + 1),
        );
        assert_eq!(
            cyclomatic_complexity_for_sources(std::iter::once(body.as_str())),
            1
        );
    }
}
