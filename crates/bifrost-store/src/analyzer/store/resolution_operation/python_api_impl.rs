//! Forward Python capability calls to the selected store operation.
use super::native_units::NativeReferenceTypesOutcome;
use super::*;
use crate::analyzer::resolution::{FactBatchedReferenceAnswer, ForwardCandidateArtifactCache};
use crate::analyzer::semantic_model::SemanticModelSymbol;
use crate::analyzer::usages::inverted_edges::RelativeImportRouteEvidence;
use crate::analyzer::usages::scan_scope::UsageScanScope;
use brokk_bifrost_resolution::operation::python::*;
use brokk_bifrost_store_api::python_unit_summaries::PythonSummaryCoverage;
impl SelectedResolutionOperation<'_, '_> {
    pub(super) fn require_python_summary_readiness(&self) -> Result<()> {
        let ready = self.captured_input.python_summaries_ready();
        if !ready {
            return Err(StoreError::stale_resolution(
                "Python environment summaries are not prepared",
            ));
        }
        Ok(())
    }
}
impl<'store, 'input> PythonSelectedOperation<'input>
    for SelectedResolutionOperation<'store, 'input>
{
    fn python_parent_write_opens(
        &self,
        environment: &PythonSelectedEnvironment,
        session: &ResolutionSession,
    ) -> Result<Option<(bool, bool)>> {
        self.require_python_summary_readiness()?;
        self.python_parent_write_opens(environment, session)
    }
    fn python_model_value_owner(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticModelSymbol>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_model_value_owner(self, identity, cancellation)
    }
    fn python_exact_model_type_owner(
        &self,
        fqn: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticModelSymbol>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_exact_model_type_owner(self, fqn, cancellation)
    }
    fn resolve_native_reference_types_bounded_for_python_request(
        &mut self,
        environment: &PythonSelectedEnvironment,
        locator: &SelectedSemanticLocator,
        definition: Option<SemanticId>,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut brokk_bifrost_resolution::operation::cache::ForwardCandidateArtifactCacheHandle,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::resolve_native_reference_types_bounded_for_python_request(
            self,
            environment,
            locator,
            definition,
            budget,
            cancellation,
            context_metrics,
            artifacts.get_or_insert_with(ForwardCandidateArtifactCache::default)?,
        )
    }
    fn python_definition_at(
        &mut self,
        environment: &PythonSelectedEnvironment,
        file: &ProjectFile,
        range: std::ops::Range<usize>,
        session: &ResolutionSession,
    ) -> Result<
        BoundedResolution<
            SelectedResolutionOperationOutcome<SelectedResolutionLocated<PythonDefinitionAnswer>>,
        >,
    > {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_definition_at(self, environment, file, range, session)
    }
    fn python_class_hierarchy(
        &mut self,
        environment: &PythonSelectedEnvironment,
        definition: SemanticId,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<PythonClassHierarchy>>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_class_hierarchy(self, environment, definition, session)
    }
    fn python_direct_bases(
        &mut self,
        environment: &PythonSelectedEnvironment,
        definition: SemanticId,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<PythonClassHierarchy>>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_direct_bases(self, environment, definition, session)
    }
    fn python_graph_input_evidence(
        &self,
        environment: &PythonSelectedEnvironment,
        cancellation: &CancellationToken,
    ) -> Result<Option<(Vec<String>, Vec<String>)>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_graph_input_evidence(self, environment, cancellation)
    }
    fn python_graph_relative_import_routes(
        &self,
        environment: &PythonSelectedEnvironment,
        answers: &[FactBatchedReferenceAnswer],
    ) -> Result<Vec<RelativeImportRouteEvidence>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_graph_relative_import_routes(self, environment, answers)
    }
    #[cfg(any(test, feature = "test-support"))]
    fn python_reverse_targets(
        &self,
        environment: &PythonSelectedEnvironment,
        targets: &[CodeUnit],
        scope: &UsageScanScope<'_>,
        limits: PythonReverseLimits,
        session: &ResolutionSession,
    ) -> Result<PythonNativeReverseResult> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_reverse_targets(
            self,
            environment,
            targets,
            scope,
            limits,
            session,
        )
    }
    fn python_reverse_targets_in_scope(
        &self,
        environment: &PythonSelectedEnvironment,
        targets: &[CodeUnit],
        scope: &UsageScanScope<'_>,
        limits: PythonReverseLimits,
    ) -> Result<PythonNativeReverseResult> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_reverse_targets_in_scope(
            self,
            environment,
            targets,
            scope,
            limits,
        )
    }
    fn python_reverse_exclude_open_sites(
        &self,
        environment: &PythonSelectedEnvironment,
        targets: &[CodeUnit],
        open_sites: &[(std::path::PathBuf, usize, usize, Box<str>)],
        cancellation: &CancellationToken,
    ) -> Result<Option<std::collections::HashSet<CodeUnit>>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_reverse_exclude_open_sites(
            self,
            environment,
            targets,
            open_sites,
            cancellation,
        )
    }
    fn python_selected_external_imports(
        &self,
        summary: i64,
        python_version: Option<brokk_bifrost_python::intrinsics::PythonVersion>,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<PythonSelectedImportBoundary>>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_selected_external_imports(
            self,
            summary,
            python_version,
            caller_path,
            cancellation,
        )
    }
    fn python_summary_coverage(&self, summary: i64) -> Result<PythonSummaryCoverage> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::python_summary_coverage(self, summary)
    }
    fn with_python_direct_bases_callback(
        &mut self,
        environment: &PythonSelectedEnvironment,
        cancellation: &CancellationToken,
        run: &mut dyn FnMut(&mut dyn FnMut(&CodeUnit) -> Result<PythonHierarchyRead>),
    ) -> Result<SelectedResolutionOperationOutcome<()>> {
        self.require_python_summary_readiness()?;
        SelectedResolutionOperation::with_python_direct_bases(self, environment, cancellation, run)
    }
}

// Compile-time witness that the language facade remains object safe.
const _: () = {
    fn borrowed<'a, 'store: 'a, 'input>(
        operation: &'a SelectedResolutionOperation<'store, 'input>,
    ) -> &'a dyn PythonSelectedOperation<'input> {
        operation
    }
    let _ = borrowed;
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::{
        AnalyzerStore,
        resolution_selection::{SelectedResolutionLanguage, tests},
    };

    #[test]
    fn dyn_python_direct_bases_round_trip() {
        let (store, workspace, snapshots) = tests::qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Python,
        );
        // A callback that does not demand a class needs only the selected
        // environment header. Keep unrelated source-publication setup out of
        // this vtable/extension round-trip test.
        store.conn.execute(|conn| {
            conn.execute_batch("INSERT INTO resolution_unit_summaries
                (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state,output_digest)
                VALUES(1,'python','python_environment',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'complete',zeroblob(32));
                INSERT INTO python_unit_summary_roots
                (summary_id,root_slot,root_path,authority,ordered,observation,target_digest)
                VALUES(1,0,'.','supplied_analysis',0,'runtime',zeroblob(32));").unwrap();
        });
        let summary = 1;
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        struct Refusals(std::sync::atomic::AtomicUsize);
        impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal for Refusals {
            fn refuse_read_reuse(&self) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let refusals = Refusals(std::sync::atomic::AtomicUsize::new(0));
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_read_reuse(&refusals)
                .with_python_summaries_ready(),
                &CancellationToken::new(),
            )
            .unwrap()
        else {
            panic!("fixture selects a Python operation")
        };
        let operation: &mut dyn PythonSelectedOperation<'_> = &mut *operation;
        let environment = PythonSelectedEnvironment {
            summary,
            python_version: None,
            coverage: PythonSummaryCoverage::new(Vec::new(), Vec::new()),
        };
        let mut calls = 0;
        let answer = operation
            .with_python_direct_bases(&environment, &CancellationToken::new(), |_| {
                calls += 1;
                String::from("projected")
            })
            .unwrap();
        assert!(
            matches!(answer, SelectedResolutionOperationOutcome::Native(value) if value == "projected")
        );
        assert_eq!(calls, 1);
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let answer = operation
            .with_python_direct_bases(&environment, &cancellation, |_| {
                panic!("cancelled operation must not project")
            })
            .unwrap();
        assert!(matches!(
            answer,
            SelectedResolutionOperationOutcome::Cancelled(_)
        ));
    }
}
