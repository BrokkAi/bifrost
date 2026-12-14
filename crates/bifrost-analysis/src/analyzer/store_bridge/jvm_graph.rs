//! JVM language-unit staging through the shared forward graph kernel.
use super::graph_workers::run_analyzer_graph_stages;

use super::graph_unit::{
    GraphUnitFile, GraphUnitRules, ProjectionRefusal, project_native_graph_definitions,
    projection_refusal, stage_unit_reference_edges,
};
use crate::CancellationToken;
use crate::analyzer::operation::stage::{
    GraphStageOperation, JvmForwardOperationContext, JvmGraphFileContext, JvmImportContextGap,
};
use crate::analyzer::resolution::*;
use crate::analyzer::store::resolution_operation::graph_stage::*;
use crate::analyzer::store::resolution_operation::*;
use crate::analyzer::store::*;
use crate::analyzer::{IAnalyzer, Language, ProjectFile};
use crate::hash::HashMap;
use brokk_bifrost_core::analyzer::common::language_for_file;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_resolution_api::resolution::snapshot_api::{
    SelectedFactResolutionBlueprintApi, SelectedFactResolutionBlueprintHandle,
};
use brokk_bifrost_store_api::selection::SelectedResolutionUnavailable;
use std::collections::BTreeMap;

type JvmBatchStager<'a> =
    dyn FnMut(&FactReferenceBatchAnswer, &FactReferenceEdgeBatch) -> Result<()> + 'a;

use super::native_graph::NativeGraphBatch as JvmGraphBatch;

struct JvmGraphStageAdapter<'a> {
    analyzer: &'a dyn IAnalyzer,
    session_budget: Option<ReceiverAnalysisBudget>,
}
/// Expose the adapter contract so the same golden pass checks future activation.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn jvm_graph_file_chunks_reproduce_unit_for_test() -> bool {
    JvmGraphStageAdapter::FILE_CHUNKS_REPRODUCE_UNIT
}

impl GraphStageAdapter for JvmGraphStageAdapter<'_> {
    // #6797: explicit-receiver forward admission depends on the caller set.
    const FILE_CHUNKS_REPRODUCE_UNIT: bool = false;

    type Unit = &'static str;
    type Payload = GraphStageBatches<JvmGraphBatch>;
    type HelperTables<'stage> = Box<dyn GraphStageHelperTables + 'stage>;
    fn units(
        &self,
        operation: &dyn GraphStageOperation<'_>,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<GraphStageAdmission<Self::Unit>>> {
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for file in files {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            let language = language_for_file(file);
            assert!(matches!(
                language,
                Language::Java | Language::Kotlin | Language::Scala
            ));
            let storage = language.config_label();
            let path = selected_path_key(file.rel_path());
            if operation
                .mount_table()
                .mount_for_path(storage, &path)?
                .is_none()
            {
                return Ok(SelectedResolutionOperationOutcome::Unavailable(
                    SelectedResolutionUnavailable::MissingInterior {
                        storage_language: storage.to_owned(),
                        persisted_relative_path: path,
                    },
                ));
            }
            groups.entry(storage).or_default().push(file.clone());
        }
        for group in groups.values_mut() {
            group.sort();
            group.dedup();
        }
        Ok(SelectedResolutionOperationOutcome::Native(
            GraphStageAdmission {
                units: groups.into_iter().collect(),
                skipped: BTreeMap::new(),
            },
        ))
    }
    fn helper_tables<'stage>(
        &self,
        operation: &'stage dyn GraphStageOperation<'_>,
        _unit: &Self::Unit,
    ) -> Result<Self::HelperTables<'stage>> {
        Ok(operation.jvm_graph_stage_tables())
    }
    #[allow(clippy::too_many_arguments)]
    fn run_unit<'operation, 'input>(
        &self,
        operation: &'operation dyn GraphStageOperation<'input>,
        unit: &Self::Unit,
        files: &[ProjectFile],
        _guard: &mut GraphStageGuard<'operation, Self::HelperTables<'operation>>,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        _metrics: &mut GraphStageMetrics,
    ) -> Result<SelectedResolutionOperationOutcome<(Self::Payload, FactResolutionBatchSummary)>>
    {
        let language = match *unit {
            "java" => Language::Java,
            "kotlin" => Language::Kotlin,
            "scala" => Language::Scala,
            _ => unreachable!("a JVM unit has a JVM storage language"),
        };
        let mut rules = JvmGraphUnitRules {
            storage: unit,
            language,
            import_gaps: HashMap::default(),
        };
        let mut batches = Vec::new();
        let outcome = stage_unit_reference_edges(
            operation,
            &mut rules,
            files,
            maximum_batch_size.min(MAX_GRAPH_STAGE_READ_BATCH_SIZE),
            self.session_budget,
            cancellation,
            context_metrics,
            &mut NativeReferenceEdgeBatchProjector::new(self.analyzer),
            |projector, definitions, session, missing| {
                project_native_graph_definitions(
                    operation,
                    projector,
                    definitions,
                    cancellation,
                    session,
                    missing,
                )
            },
            |_file, batch, projected, _projector| {
                batches.push(JvmGraphBatch {
                    source: batch.clone(),
                    edges: projected.clone(),
                });
                Ok(!cancellation.is_cancelled())
            },
        )?;
        Ok(GraphStageBatches(batches).finish(outcome))
    }
}
struct JvmGraphUnitRules {
    storage: &'static str,
    language: Language,
    import_gaps: HashMap<String, Vec<JvmImportContextGap>>,
}
impl GraphUnitRules for JvmGraphUnitRules {
    fn storage_language(&self) -> &'static str {
        self.storage
    }
    fn prepare_file_context(
        &mut self,
        operation: &dyn GraphStageOperation<'_>,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<Option<SelectedResolutionContextSet>>> {
        Ok(
            match operation.jvm_graph_file_context(self.language, path, cancellation)? {
                JvmGraphFileContext::Ready {
                    context,
                    scoped_gaps,
                } => {
                    self.import_gaps.insert(path.to_owned(), scoped_gaps);
                    SelectedResolutionOperationOutcome::Native(Some(*context))
                }
                JvmGraphFileContext::Cancelled => {
                    SelectedResolutionOperationOutcome::Cancelled(cancelled_completion())
                }
                JvmGraphFileContext::Unavailable => {
                    SelectedResolutionOperationOutcome::Unavailable(
                        SelectedResolutionUnavailable::JvmContextUnavailable {
                            storage_language: self.storage.to_owned(),
                            persisted_relative_path: path.to_owned(),
                        },
                    )
                }
            },
        )
    }
    fn publish_context(
        &self,
        operation: &dyn GraphStageOperation<'_>,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<SelectedFactResolutionBlueprintHandle>> {
        operation.publish_jvm_graph_context(context, cancellation, session)
    }
    #[allow(clippy::too_many_arguments)]
    fn stage_unit_batches(
        &self,
        operation: &dyn GraphStageOperation<'_>,
        blueprint: &dyn SelectedFactResolutionBlueprintApi,
        files: &[GraphUnitFile<'_>],
        _lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        session: &ResolutionSession,
        cancellation: &CancellationToken,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary> {
        let mut summary = FactResolutionBatchSummary::empty();
        for file in files {
            let fragments = crate::hash::HashSet::from_iter([file.fragment]);
            if cancellation.is_cancelled() {
                break;
            }
            // A bounded session exhausted by an earlier file must not open
            // forward operations (and their first seed-page reads) for
            // later files; the accumulated incomplete summary stands.
            if projection_refusal(cancellation, session) == ProjectionRefusal::BudgetExceeded {
                break;
            }
            let lexical = operation.forward_lexical_source(&fragments);
            let lexical = SeamProfiled::observing(&*lexical);
            summary.accumulate(
                operation.stage_jvm_reference_batches(
                    JvmForwardOperationContext {
                        storage_language: self.storage,
                        blueprint,
                        caller_path: &file.path,
                        import_gaps: self
                            .import_gaps
                            .get(&file.path)
                            .expect("every staged JVM file prepared its context"),
                        lexical: &lexical,
                        typed,
                        session,
                        cancellation,
                    },
                    maximum_batch_size,
                    sink,
                )?,
            );
        }
        Ok(summary)
    }
}
#[doc(hidden)]
pub trait JvmGraphStageExt {
    /// Stage JVM graph units. `session_budget` is a per-unit cap on the
    /// forward staging resolution session's receiver analysis (definition
    /// projection only observes a stop the session already reached):
    /// `None` is unbounded and byte-identical to the historical behavior;
    /// `Some(budget)` gives each staged unit its own bounded session.
    /// Context publication stays unbounded in both cases. Exhaustion
    /// surfaces as a `Native` outcome whose summary and enumeration
    /// completions are `Incomplete` carrying the `Cancelled` reason
    /// (verified by the JVM graph staging test); it is not reported
    /// as a `Cancelled` outcome.
    #[allow(clippy::too_many_arguments)]
    fn stage_jvm_graph_units(
        &self,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
        maximum_batch_size: usize,
        worker_count: usize,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        session_budget: Option<ReceiverAnalysisBudget>,
        stage: &mut JvmBatchStager<'_>,
    ) -> Result<SelectedResolutionOperationOutcome<GraphStageResult>>;
}
impl JvmGraphStageExt for dyn FullSelectedOperation<'_> + '_ {
    #[allow(clippy::too_many_arguments)]
    fn stage_jvm_graph_units(
        &self,
        analyzer: &dyn IAnalyzer,
        files: &[ProjectFile],
        maximum_batch_size: usize,
        worker_count: usize,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        session_budget: Option<ReceiverAnalysisBudget>,
        stage: &mut JvmBatchStager<'_>,
    ) -> Result<SelectedResolutionOperationOutcome<GraphStageResult>> {
        run_analyzer_graph_stages(
            self,
            analyzer,
            &JvmGraphStageAdapter {
                analyzer,
                session_budget,
            },
            files,
            maximum_batch_size,
            worker_count,
            cancellation,
            context_metrics,
            |payload| payload.replay(cancellation, |batch| stage(&batch.source, &batch.edges)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store_bridge::graph_unit::tests::{
        KernelFakeBlueprint, KernelFakeLexical, KernelFakeOperation, KernelFakeTyped,
    };
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

    fn run_jvm_batches(
        budget: Option<ReceiverAnalysisBudget>,
        exhaust_on_call: Option<usize>,
        pre_exhaust: bool,
        pre_cancelled: bool,
    ) -> (usize, FactResolutionBatchSummary) {
        let root = tempfile::tempdir().unwrap();
        let files = ["a.java", "b.java", "c.java"].map(|name| ProjectFile::new(root.path(), name));
        let unit_files: Vec<GraphUnitFile<'_>> = files
            .iter()
            .map(|file| GraphUnitFile {
                file,
                path: selected_path_key(file.rel_path()),
                fragment: BindingFragmentId::at_ordinal(0),
            })
            .collect();
        let mut import_gaps = HashMap::default();
        for unit_file in &unit_files {
            import_gaps.insert(unit_file.path.clone(), Vec::new());
        }
        let rules = JvmGraphUnitRules {
            storage: "java",
            language: Language::Java,
            import_gaps,
        };
        let mut operation = KernelFakeOperation::new();
        operation.exhaust_on_jvm_call = exhaust_on_call;
        let cancellation = CancellationToken::new();
        if pre_cancelled {
            cancellation.cancel();
        }
        let session = match budget {
            Some(budget) => ResolutionSession::bounded(budget, Some(&cancellation)),
            None => ResolutionSession::unbounded(),
        };
        if pre_exhaust {
            assert!(!session.summary_step(), "zero allowance must refuse");
        }
        let blueprint = KernelFakeBlueprint::new();
        let lexical = KernelFakeLexical;
        let typed = KernelFakeTyped;
        let summary = rules
            .stage_unit_batches(
                &operation,
                &blueprint,
                &unit_files,
                &lexical,
                &typed,
                &session,
                &cancellation,
                1,
                &mut |_batch| Ok(()),
            )
            .unwrap();
        (operation.jvm_stage_calls.get(), summary)
    }

    #[test]
    fn jvm_batches_stop_opening_files_after_budget_exhaustion() {
        let budget = ReceiverAnalysisBudget {
            max_summary_expansions: 2,
            ..ReceiverAnalysisBudget::default()
        };
        let (calls, summary) = run_jvm_batches(Some(budget), Some(1), false, false);
        assert_eq!(calls, 1, "later files must not be opened");
        let completion = format!("{:?}", summary.completion);
        assert!(completion.starts_with("Incomplete("), "{completion}");
        let enumeration = format!("{:?}", summary.reference_enumeration_completion);
        assert!(enumeration.starts_with("Incomplete("), "{enumeration}");
        assert_eq!(summary.reference_count, 1);
    }

    #[test]
    fn jvm_batches_open_no_file_when_session_already_exhausted() {
        let budget = ReceiverAnalysisBudget {
            max_summary_expansions: 0,
            ..ReceiverAnalysisBudget::default()
        };
        let (calls, summary) = run_jvm_batches(Some(budget), None, true, false);
        assert_eq!(calls, 0, "no file may be opened");
        assert_eq!(summary.reference_count, 0);
        assert_eq!(format!("{:?}", summary.completion), "Complete");
    }

    #[test]
    fn jvm_batches_caller_cancel_still_opens_no_file() {
        let (calls, summary) =
            run_jvm_batches(Some(ReceiverAnalysisBudget::default()), None, false, true);
        assert_eq!(calls, 0, "caller cancellation behaviour unchanged");
        assert_eq!(summary.reference_count, 0);
    }

    #[test]
    fn jvm_batches_open_every_file_without_exhaustion() {
        let (calls, summary) = run_jvm_batches(None, None, false, false);
        assert_eq!(calls, 3);
        assert_eq!(summary.reference_count, 3);
        assert_eq!(format!("{:?}", summary.completion), "Complete");
    }
}
