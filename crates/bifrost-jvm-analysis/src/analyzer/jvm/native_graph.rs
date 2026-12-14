//! Trial-only JVM graph provider over the shared selected forward closer.
use crate::analyzer::{java::JavaAnalyzer, kotlin::KotlinAnalyzer, scala::ScalaAnalyzer};
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::languages::{
    EdgePassId, LanguageEdgeFailure, NativeWorkspaceGraphProvider,
};
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::store::Result;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::*;
use brokk_bifrost_analysis::analyzer::store_bridge::jvm_graph::JvmGraphStageExt;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;
use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::SelectedWorkspaceUsageGraphProjectionOutcome as Outcome;
use brokk_bifrost_core::analyzer::common::language_for_file;
use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashSet;

/// The native JVM graph is an unreleased trial route, so only test builds
/// may select it; a production process ignores the variable.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn native_jvm_graph_selected() -> bool {
    static SELECTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SELECTED.get_or_init(|| {
        std::env::var("BIFROST_TRIAL_NATIVE_JVM_GRAPH").is_ok_and(|value| value == "1")
    })
}
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) fn native_jvm_graph_selected() -> bool {
    false
}
#[doc(hidden)]
pub struct JvmNativeWorkspaceGraphProvider;
pub(crate) static JVM_NATIVE_GRAPH: JvmNativeWorkspaceGraphProvider =
    JvmNativeWorkspaceGraphProvider;
impl NativeWorkspaceGraphProvider for JvmNativeWorkspaceGraphProvider {
    fn id(&self) -> EdgePassId {
        // All JVM hooks share this provider ID so mixed callers enter one
        // selected operation instead of three independent language passes.
        EdgePassId::Java
    }
    fn project(
        &self,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<Outcome> {
        if let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) {
            build(analyzer, java.inner(), files, cancellation)
        } else if let Some(kotlin) = resolve_analyzer::<KotlinAnalyzer>(analyzer) {
            build(analyzer, kotlin.tree_sitter_analyzer(), files, cancellation)
        } else if let Some(scala) = resolve_analyzer::<ScalaAnalyzer>(analyzer) {
            build(analyzer, scala.tree_sitter_analyzer(), files, cancellation)
        } else {
            Ok(Outcome::Unavailable(
                "selected JVM analyzer is unavailable".into(),
            ))
        }
    }
    /// One provider serves Java, Kotlin and Scala, so it names the refusals
    /// of every JVM analyzer present: a mixed workspace must not lose the
    /// Kotlin refusals because a Java analyzer was found first.
    fn excluded_sources(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Vec<(ProjectFile, String)>> {
        let mut excluded = Vec::new();
        if let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) {
            excluded.extend(java.inner().selected_graph_source_exclusions()?);
        }
        if let Some(kotlin) = resolve_analyzer::<KotlinAnalyzer>(analyzer) {
            excluded.extend(
                kotlin
                    .tree_sitter_analyzer()
                    .selected_graph_source_exclusions()?,
            );
        }
        if let Some(scala) = resolve_analyzer::<ScalaAnalyzer>(analyzer) {
            excluded.extend(
                scala
                    .tree_sitter_analyzer()
                    .selected_graph_source_exclusions()?,
            );
        }
        Ok(excluded)
    }
    fn input_failure(
        &self,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
    ) -> Option<LanguageEdgeFailure> {
        let missing = files
            .iter()
            .filter(|file| {
                matches!(
                    language_for_file(file),
                    Language::Java | Language::Kotlin | Language::Scala
                ) && !analyzer.is_analyzed(file)
            })
            .cloned()
            .collect::<Vec<_>>();
        (!missing.is_empty()).then_some(LanguageEdgeFailure {
            reason: "selected JVM source publication is unavailable",
            files: missing,
        })
    }
}
fn build(
    analyzer: &dyn IAnalyzer,
    inner: &TreeSitterAnalyzerCore,
    files: &[ProjectFile],
    cancellation: &CancellationToken,
) -> Result<Outcome> {
    if cancellation.is_cancelled() {
        return Ok(Outcome::Cancelled);
    }
    let generation = analyzer.project().analysis_generation();
    let recipe = super::selected_operation::SelectedJvmRecipe::new(inner)?;
    let mut operation = match recipe.open(cancellation)? {
        super::selected_operation::SelectedJvmOperationOutcome::Ready(operation) => operation,
        super::selected_operation::SelectedJvmOperationOutcome::Cancelled => {
            return Ok(Outcome::Cancelled);
        }
        super::selected_operation::SelectedJvmOperationOutcome::Stale(_) => {
            return Ok(Outcome::Stale);
        }
        super::selected_operation::SelectedJvmOperationOutcome::Unavailable(reason) => {
            return Ok(Outcome::Unavailable(format!("{reason:?}")));
        }
    };
    let admitted = HashSet::from_iter(files.iter().cloned());
    let projection = brokk_bifrost_analysis::analyzer::store_bridge::native_graph::project_native_workspace_graph(
        analyzer, &mut *operation, &admitted, UsageEcosystem::Jvm, cancellation,
        |operation, builder| {
    operation.stage_jvm_graph_units(
        analyzer,
        files,
        brokk_bifrost_resolution::resolution::batch::MAX_REFERENCE_SEEDS_PER_BATCH,
        inner.analyzer_config().parallelism(),
        cancellation,
        &mut SelectedResolutionContextMetrics,
        None,
        &mut |source, edges| {
            if !builder.stage_batch(
                analyzer,
                source,
                edges,
                edges.edges().iter().cloned(),
                cancellation,
            ) {
                return Ok(());
            }
            Ok(())
        },
    )
        },
    )?;
    brokk_bifrost_analysis::analyzer::root_presence::record_consumed_root_presence(
        analyzer,
        &*operation,
    );
    if cancellation.is_cancelled() {
        return Ok(Outcome::Cancelled);
    }
    if analyzer.project().analysis_generation() != generation {
        return Ok(Outcome::Stale);
    }
    Ok(projection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::java::JavaAnalyzer;
    use crate::analyzer::jvm::selected_operation::{
        SelectedJvmOperationOutcome, SelectedJvmRecipe,
    };
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    use brokk_bifrost_analysis::test_support::ensure_analyzer_resolution;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

    #[test]
    fn default_override_chain_is_incomplete_for_jvm() {
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph::canonical_workspace_graph::target_override_chain;

        let fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "C.java",
                "class Base { void run() {} } class Sub extends Base { void run() {} }",
            )
            .build();
        let analyzer = JavaAnalyzer::new(fixture.project_dyn());
        let method = analyzer
            .declarations(&fixture.file("C.java"))
            .into_iter()
            .find(|unit| unit.short_name() == "Sub.run")
            .expect("subclass method");
        let (chain, failure) = target_override_chain(
            &analyzer,
            &JvmNativeWorkspaceGraphProvider,
            &method,
            &CancellationToken::new(),
        );
        assert!(chain.is_empty());
        assert_eq!(
            failure,
            Some((
                "method_override_incomplete",
                "override relation is not modeled by this provider".into(),
            ))
        );
    }

    #[derive(Debug)]
    struct StageProbe {
        outcome: String,
        completion: String,
        enumeration_completion: String,
        reference_count: usize,
        staged_batches: usize,
        caller_cancelled: bool,
        explicit_verdict: String,
        ambient_verdict: String,
    }

    fn run_stage(
        budget: Option<ReceiverAnalysisBudget>,
        cancel_after_first_stage: bool,
    ) -> StageProbe {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "pom.xml",
                "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>native-point</artifactId><version>1</version></project>",
            )
            .file(
                "src/main/java/dep/Target.java",
                "package dep; public class Target { public String greet() { return \"hi\"; } }",
            )
            .file(
                "src/main/java/use/Use.java",
                "package use; import dep.Target; class Use { String call() { return new Target().greet(); } }",
            )
            .build();
        let analyzer = JavaAnalyzer::new(fixture.project_dyn());
        ensure_analyzer_resolution(&analyzer);
        let cancellation = CancellationToken::new();
        let recipe = SelectedJvmRecipe::new(analyzer.inner()).unwrap();
        let operation = match recipe.open(&cancellation).unwrap() {
            SelectedJvmOperationOutcome::Ready(operation) => operation,
            SelectedJvmOperationOutcome::Cancelled => {
                panic!("selected JVM operation cancelled")
            }
            SelectedJvmOperationOutcome::Stale(reason) => {
                panic!("selected JVM operation stale: {reason:?}")
            }
            SelectedJvmOperationOutcome::Unavailable(reason) => {
                panic!("selected JVM operation unavailable: {reason:?}")
            }
        };
        let files = [
            fixture.file("src/main/java/dep/Target.java"),
            fixture.file("src/main/java/use/Use.java"),
        ];
        let mut staged_batches = 0_usize;
        let (outcome, ledger) = capture_query_reads(&analyzer, || {
            operation.stage_jvm_graph_units(
                &analyzer,
                &files,
                brokk_bifrost_resolution::resolution::batch::MAX_REFERENCE_SEEDS_PER_BATCH,
                1,
                &cancellation,
                &mut SelectedResolutionContextMetrics,
                budget,
                &mut |_source, _edges| {
                    staged_batches += 1;
                    if cancel_after_first_stage && staged_batches == 1 {
                        cancellation.cancel();
                    }
                    Ok(())
                },
            )
        });
        let outcome = outcome.unwrap();
        let caller_cancelled = cancellation.is_cancelled();
        let (outcome_name, completion, enumeration_completion, reference_count) = match &outcome {
            SelectedResolutionOperationOutcome::Native(result) => (
                "Native".to_owned(),
                format!("{:?}", result.summary.completion),
                format!("{:?}", result.summary.reference_enumeration_completion),
                result.summary.reference_count,
            ),
            SelectedResolutionOperationOutcome::Cancelled(_) => {
                ("Cancelled".to_owned(), String::new(), String::new(), 0)
            }
            SelectedResolutionOperationOutcome::Unavailable(_) => {
                ("Unavailable".to_owned(), String::new(), String::new(), 0)
            }
            SelectedResolutionOperationOutcome::Stale(_) => {
                ("Stale".to_owned(), String::new(), String::new(), 0)
            }
        };
        StageProbe {
            outcome: outcome_name,
            completion,
            enumeration_completion,
            reference_count,
            staged_batches,
            caller_cancelled,
            explicit_verdict: format!("{:?}", ledger.explicit_verdict()),
            ambient_verdict: format!("{:?}", ledger.ambient_verdict()),
        }
    }

    #[test]
    fn jvm_graph_stage_tiny_session_budget_exhausts_as_incomplete_summary() {
        let unbounded = run_stage(None, false);
        assert_eq!(unbounded.outcome, "Native", "{unbounded:?}");
        assert_eq!(unbounded.completion, "Complete", "{unbounded:?}");
        assert_eq!(unbounded.enumeration_completion, "Complete");
        assert!(unbounded.reference_count > 0, "{unbounded:?}");
        assert!(unbounded.staged_batches > 0, "{unbounded:?}");
        assert!(!unbounded.caller_cancelled);

        let exhausted = run_stage(Some(ReceiverAnalysisBudget::tiny()), false);
        assert_eq!(exhausted.outcome, "Native", "{exhausted:?}");
        assert!(
            exhausted.completion.starts_with("Incomplete(")
                && exhausted.completion.contains("Cancelled"),
            "{exhausted:?}"
        );
        assert!(
            exhausted.enumeration_completion.starts_with("Incomplete(")
                && exhausted.enumeration_completion.contains("Cancelled"),
            "{exhausted:?}"
        );
        assert_eq!(exhausted.staged_batches, 0, "{exhausted:?}");
        assert!(!exhausted.caller_cancelled, "{exhausted:?}");
    }

    #[test]
    fn jvm_graph_stage_caller_cancel_yields_cancelled_outcome() {
        let cancelled = run_stage(None, true);
        assert_eq!(cancelled.outcome, "Cancelled", "{cancelled:?}");
        assert!(cancelled.caller_cancelled, "{cancelled:?}");
        assert_eq!(cancelled.staged_batches, 1, "{cancelled:?}");
    }

    #[test]
    fn jvm_graph_stage_bounded_exhaustion_joins_reuse_verdict() {
        let unbounded = run_stage(None, false);
        assert_eq!(unbounded.explicit_verdict, "Content", "{unbounded:?}");
        assert_eq!(unbounded.ambient_verdict, "Content", "{unbounded:?}");

        let exhausted = run_stage(Some(ReceiverAnalysisBudget::tiny()), false);
        assert_eq!(exhausted.outcome, "Native", "{exhausted:?}");
        assert!(
            exhausted
                .explicit_verdict
                .starts_with("ExecutionDependent("),
            "{exhausted:?}"
        );
        assert!(
            exhausted.ambient_verdict.starts_with("ExecutionDependent("),
            "{exhausted:?}"
        );
        assert!(!exhausted.caller_cancelled, "{exhausted:?}");
    }
}
