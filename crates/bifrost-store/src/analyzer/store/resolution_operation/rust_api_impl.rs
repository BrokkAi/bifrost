//! Forward Rust capability calls to the selected store operation.
//!
//! Every method calls the inherent method of the same name on
//! `SelectedResolutionOperation`. The code written here is the adaptation an
//! object-safe signature needs: consuming methods take `self: Box<Self>`, the
//! generic query runners take callbacks over trait objects, and the retained
//! frame, the installers and the worker seam are erased.
use super::rust_reverse_rows::confirm_rust_reverse_references;
use super::*;
use crate::analyzer::resolution::{ResolutionBatchMetrics, SelectedSemanticLocator};
use crate::analyzer::store::worker_transport::{TransportedAnswer, run_selected_worker};
use crate::analyzer::store::{AnalyzerStore, Result};
use crate::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_resolution::operation::OperationScope;
use brokk_bifrost_resolution::operation::rust::*;
use brokk_bifrost_resolution::operation::stage::{ErasedWorkerAnswer, GraphStageOperation};
use brokk_bifrost_store_api::Oid;

impl OperationScope for RetainedRustOperationFrame {}

/// The worker readers of one Rust request: the store and the captured input
/// every worker opens its own operation from. Neither holds operation state,
/// so the seam is `Sync`.
struct StoreRustWorkers<'a, 'store, 'input> {
    store: &'store AnalyzerStore,
    input: &'a CapturedSelectedResolutionInput<'input>,
}

impl<'store: 'input, 'input> RustSelectedWorkers<'input> for StoreRustWorkers<'_, 'store, 'input> {
    fn run_worker<'worker>(
        &self,
        cancellation: &CancellationToken,
        work: &mut dyn FnMut(
            &mut dyn RustSelectedOperation<'worker>,
        )
            -> Result<SelectedResolutionOperationOutcome<ErasedWorkerAnswer>>,
    ) -> Result<SelectedResolutionOperationOutcome<RustWorkerDelivery>>
    where
        'input: 'worker,
    {
        Ok(
            match run_selected_worker(self.store, self.input, cancellation, |operation| {
                work(operation)
            })? {
                SelectedResolutionOperationOutcome::Native(answer) => {
                    SelectedResolutionOperationOutcome::Native(RustWorkerDelivery::new(answer))
                }
                SelectedResolutionOperationOutcome::Unavailable(reason) => {
                    SelectedResolutionOperationOutcome::Unavailable(reason)
                }
                SelectedResolutionOperationOutcome::Stale(reason) => {
                    SelectedResolutionOperationOutcome::Stale(reason)
                }
                SelectedResolutionOperationOutcome::Cancelled(completion) => {
                    SelectedResolutionOperationOutcome::Cancelled(completion)
                }
            },
        )
    }
}

impl<'store: 'input, 'input> RustSelectedOperation<'input>
    for SelectedResolutionOperation<'store, 'input>
{
    #[cfg(any(test, feature = "test-support"))]
    fn selected_type_heads_for_test(
        &self,
    ) -> Option<&dyn crate::analyzer::store::language_support::SelectedTypeHeadSource> {
        Some(self.ready())
    }

    #[cfg(any(test, feature = "test-support"))]
    fn resolve_rust_assignment_value_bounded(
        &mut self,
        caller: &std::path::Path,
        locator: &SelectedSemanticLocator,
        budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
            brokk_bifrost_resolution::operation::native::NativeAssignmentValueOutcome,
        >,
    > {
        SelectedResolutionOperation::resolve_rust_assignment_value_bounded(
            self,
            caller,
            locator,
            budget,
            cancellation,
        )
    }

    fn release_rust_operation_activity(&mut self) {
        SelectedResolutionOperation::release_rust_operation_activity(self)
    }

    fn enter_retained_rust_operation_frame(&self) -> Box<dyn OperationScope> {
        Box::new(SelectedResolutionOperation::enter_retained_rust_operation_frame(self))
    }

    fn enter_retained_rust_operation_frame_if_released(&self) -> Option<Box<dyn OperationScope>> {
        SelectedResolutionOperation::enter_retained_rust_operation_frame_if_released(self)
            .map(|frame| Box::new(frame) as Box<dyn OperationScope>)
    }

    fn prune_dormant_operation_memos(&mut self) {
        SelectedResolutionOperation::prune_dormant_operation_memos(self)
    }

    fn standard_macro_identity(
        &self,
        file: &std::path::Path,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        cancellation: &CancellationToken,
        charge: &mut dyn FnMut(usize) -> bool,
        root_prelude: &mut dyn FnMut(
            &std::path::Path,
            brokk_bifrost_store_api::Oid,
        ) -> std::result::Result<
            brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
        >,
        rootless_prelude: &mut dyn FnMut(
        ) -> brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
    ) -> Result<
        SelectedResolutionOperationOutcome<
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentity,
        >,
    > {
        SelectedResolutionOperation::standard_macro_identity(
            self,
            file,
            syntax,
            cancellation,
            charge,
            root_prelude,
            rootless_prelude,
        )
    }

    fn install_macro_frontier_reads(
        &mut self,
        reads: Box<dyn SelectedMacroFrontierReads + 'input>,
    ) {
        self.macro_frontier_reads = Some(reads.into());
    }

    fn share_macro_frontier_reads_with_workers(&mut self) {
        SelectedResolutionOperation::share_macro_frontier_reads_with_workers(self)
    }

    fn observe_macro_retention_result(&self, complete: bool) {
        SelectedResolutionOperation::observe_macro_retention_result(self, complete)
    }

    fn operation_local_memo_stamp(
        &self,
        project_analysis_generation: u64,
    ) -> Option<brokk_bifrost_store_api::resolution::memo::OperationLocalMemoStamp> {
        SelectedResolutionOperation::operation_local_memo_stamp(self, project_analysis_generation)
    }

    fn read_snapshot_epochs(&self) -> (u64, u64) {
        SelectedResolutionOperation::read_snapshot_epochs(self)
    }

    fn promoted_publication_remains_current(
        &self,
        expected_data_version: i64,
        expected_snapshot_epochs: (u64, u64),
    ) -> bool {
        SelectedResolutionOperation::promoted_publication_remains_current(
            self,
            expected_data_version,
            expected_snapshot_epochs,
        )
    }

    fn request_memo_caller_macro_stage_state(
        &self,
        caller: &std::path::Path,
    ) -> Option<brokk_bifrost_store_api::resolution::memo::RequestMemoCallerStageKey> {
        SelectedResolutionOperation::request_memo_caller_macro_stage_state(self, caller)
    }

    fn prepare_selected_macro_frontiers_for_files(
        &self,
        files: &[&std::path::Path],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionStageOutcome> {
        SelectedResolutionOperation::prepare_selected_macro_frontiers_for_files(
            self,
            files,
            cancellation,
        )
    }

    fn rust_workers(&self) -> Box<dyn RustSelectedWorkers<'input> + '_> {
        Box::new(StoreRustWorkers {
            store: self.worker_store(),
            input: self.worker_input(),
        })
    }

    fn reintern_rust_worker_answer(
        &self,
        delivery: RustWorkerDelivery,
        cancellation: &CancellationToken,
    ) -> Result<ErasedWorkerAnswer> {
        delivery
            .into_inner::<TransportedAnswer<ErasedWorkerAnswer>>()
            .reintern(self, [], cancellation)
    }

    fn rust_context_for_file(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustFileContextOutcome> {
        SelectedResolutionOperation::rust_context_for_file(self, caller, cancellation)
    }

    fn rust_file_configuration_targets(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<RustFileConfigurationTargets> {
        SelectedResolutionOperation::rust_file_configuration_targets(self, caller, cancellation)
    }

    fn rust_absolute_root(
        &self,
        file: &ProjectFile,
        name: &str,
        namespace: ResolutionNamespace,
        cancellation: &CancellationToken,
    ) -> Result<RustAbsoluteRoot> {
        SelectedResolutionOperation::rust_absolute_root(self, file, name, namespace, cancellation)
    }

    fn rust_callers_reaching(
        &self,
        callers: &[ProjectFile],
        targets: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<Vec<ProjectFile>> {
        SelectedResolutionOperation::rust_callers_reaching(self, callers, targets, cancellation)
    }

    fn selected_rust_import_infos(
        &self,
        file: &ProjectFile,
        cfg_contexts: Option<&[BTreeSet<String>]>,
        cancellation: &CancellationToken,
    ) -> Result<Option<(Oid, Vec<ImportInfo>)>> {
        SelectedResolutionOperation::selected_rust_import_infos(
            self,
            file,
            cfg_contexts,
            cancellation,
        )
    }

    fn selected_rust_imports_have_cfg(
        &self,
        file: &ProjectFile,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        SelectedResolutionOperation::selected_rust_imports_have_cfg(self, file, cancellation)
    }

    fn rust_blob_placement_activity(&self, blobs: &[i64]) -> Result<Vec<(i64, RustBlobActivity)>> {
        SelectedResolutionOperation::rust_blob_placement_activity(self, blobs)
    }

    fn rust_prelude_for_caller(
        &self,
        caller: &Path,
        cancellation: &CancellationToken,
    ) -> Result<Option<(String, String)>> {
        SelectedResolutionOperation::rust_prelude_for_caller(self, caller, cancellation)
    }

    fn rust_row_binding_candidates(
        &self,
        target: &SelectedRustBindingDefinition,
        extra_names: &[String],
        seeds: &[SelectedSemanticLocator],
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustRowBindingCandidatesOutcome> {
        SelectedResolutionOperation::rust_row_binding_candidates(
            self,
            target,
            extra_names,
            seeds,
            cancellation,
        )
    }

    fn rust_binding_definition_units(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustBindingDefinitionUnitsOutcome> {
        SelectedResolutionOperation::rust_binding_definition_units(self, cancellation)
    }

    fn locate_rust_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustDefinitionSemanticOutcome> {
        SelectedResolutionOperation::locate_rust_definition(self, target, cancellation)
    }

    fn locate_rust_binding_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustBindingDefinitionOutcome> {
        SelectedResolutionOperation::locate_rust_binding_definition(self, target, cancellation)
    }

    fn match_selected_textual_macro(
        &self,
        caller: &Path,
        invocation_start: usize,
        arguments_start: usize,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            std::result::Result<
                brokk_bifrost_rust::macro_matcher::MacroArmMatch,
                brokk_bifrost_rust::macro_matcher::MacroMatchError,
            >,
        >,
    > {
        SelectedResolutionOperation::match_selected_textual_macro(
            self,
            caller,
            invocation_start,
            arguments_start,
            name,
            cancellation,
        )
    }

    fn rust_cfg_activation_for_caller_under_site_cfg(
        &self,
        caller: &Path,
        condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            brokk_bifrost_rust::selected_context::RustSelectedActivation,
            bool,
        )>,
    > {
        SelectedResolutionOperation::rust_cfg_activation_for_caller_under_site_cfg(
            self,
            caller,
            condition,
            cancellation,
        )
    }

    fn resolve_rust_reference_for_caller_bounded(
        &mut self,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<SelectedRustCallerReferenceOutcome>> {
        SelectedResolutionOperation::resolve_rust_reference_for_caller_bounded(
            self,
            caller,
            locator,
            budget,
            cancellation,
            context_metrics,
            point_metrics,
        )
    }

    fn resolve_rust_references_for_caller_bounded_per_locator(
        &mut self,
        caller: &Path,
        locators: &[&SelectedSemanticLocator],
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<Vec<BoundedResolution<SelectedRustCallerReferenceOutcome>>> {
        SelectedResolutionOperation::resolve_rust_references_for_caller_bounded_per_locator(
            self,
            caller,
            locators,
            budget,
            cancellation,
        )
    }

    fn resolve_rust_type_for_caller_bounded(
        &mut self,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        point_metrics: &mut ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<SelectedRustCallerReferenceOutcome<SelectedRustTypeProjection>>>
    {
        SelectedResolutionOperation::resolve_rust_type_for_caller_bounded(
            self,
            caller,
            locator,
            budget,
            cancellation,
            context_metrics,
            point_metrics,
        )
    }

    fn resolve_rust_binding_site_for_caller(
        self: Box<Self>,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<SelectedRustCallerReferenceOutcome<SelectedRustBindingSite>> {
        SelectedResolutionOperation::resolve_rust_binding_site_for_caller(
            *self,
            caller,
            locator,
            cancellation,
        )
    }

    fn rust_declaration_at_range_bounded(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            BoundedResolution<
                SelectedResolutionOperationOutcome<SelectedRustSourceDefinitionProjection>,
            >,
        >,
    > {
        self.declaration_at_range_with_operation(
            locator,
            budget,
            cancellation,
            |operation, definitions, cancellation, session| {
                project_rust_source_definitions(
                    &operation.ready,
                    SelectedMountTable::new(&operation.ready.inventory),
                    definitions,
                    cancellation,
                    session,
                )
            },
            SelectedRustSourceDefinitionProjection::Cancelled,
        )
    }

    fn confirm_rust_reverse_references(
        &mut self,
        root: &Path,
        locators: &[&SelectedSemanticLocator],
        cancellation: &CancellationToken,
    ) -> Result<RustReverseConfirmation> {
        confirm_rust_reverse_references(self, root, locators, cancellation)
    }

    fn finish_rust_row_binding_world(
        self: Box<Self>,
        target: SelectedRustBindingDefinition,
        sites: Vec<SelectedRustBindingSite>,
        completion: ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedRustBindingWorld>> {
        SelectedResolutionOperation::finish_rust_row_binding_world(
            *self,
            target,
            sites,
            completion,
            cancellation,
        )
    }

    fn with_rust_forward_queries_in_session_callback(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        crate_keys: &[[u8; 32]],
        files: &[&Path],
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        session: &ResolutionSession,
        run: &mut dyn FnMut(&mut dyn SelectedRustForwardQueries) -> Result<()>,
    ) -> Result<SelectedResolutionOperationOutcome<()>> {
        SelectedResolutionOperation::with_rust_forward_queries_in_session(
            *self,
            context,
            crate_keys,
            files,
            cancellation,
            context_metrics,
            session,
            run,
        )
    }

    fn with_rust_row_reverse_queries_callback<'a>(
        self: Box<Self>,
        admitted: Option<&'a HashSet<ProjectFile>>,
        advisory_admitted: Option<&'a HashSet<ProjectFile>>,
        cancellation: &'a CancellationToken,
        confirm: &RustReverseConfirm<'_>,
        frame: &mut dyn FnMut(
            &dyn RustSelectedOperation<'input>,
        ) -> Result<Box<dyn OperationScope + 'input>>,
        run: &mut dyn FnMut(&mut dyn SelectedRustReverseQueries) -> Result<()>,
    ) -> Result<SelectedResolutionOperationOutcome<()>> {
        SelectedResolutionOperation::with_rust_row_reverse_queries(
            *self,
            admitted,
            advisory_admitted,
            cancellation,
            |operation, root, locators| confirm(operation, root, locators),
            |operation| frame(operation),
            run,
        )
    }
}

// Compile-time witnesses that the language facade stays object safe and that
// its consuming and callback methods are callable through a box.
const _: () = {
    fn borrowed<'a, 'store: 'a, 'input>(
        operation: &'a SelectedResolutionOperation<'store, 'input>,
    ) -> &'a dyn RustSelectedOperation<'input> {
        operation
    }
    fn owned<'store: 'input, 'input>(
        operation: Box<SelectedResolutionOperation<'store, 'input>>,
    ) -> Box<dyn RustSelectedOperation<'input> + 'input> {
        operation
    }
    fn upcast<'a, 'input>(
        operation: &'a dyn RustSelectedOperation<'input>,
    ) -> &'a dyn GraphStageOperation<'input> {
        operation
    }
    fn consume<'input>(
        operation: Box<dyn RustSelectedOperation<'input> + 'input>,
        target: SelectedRustBindingDefinition,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedRustBindingWorld>> {
        operation.finish_rust_row_binding_world(
            target,
            Vec::new(),
            ResolutionCompletion::Complete,
            cancellation,
        )
    }
    let _ = (borrowed, owned, upcast, consume);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::{
        AnalyzerStore,
        resolution_selection::{SelectedResolutionLanguage, tests},
    };
    use brokk_bifrost_resolution::resolution::worker_answer::WorkerAnswer;

    struct Marker(u32);

    impl WorkerAnswer for Marker {
        fn translate(
            self,
            _: &impl crate::analyzer::resolution::ResolutionIdentityTranslation,
        ) -> Self {
            self
        }
    }

    /// The Box-consuming finish and the erased worker seam, through the trait
    /// object every Rust consumer holds. The store cannot select a Rust
    /// operation without a Rust analyzer's parsed blobs, so the fixture is a
    /// Python selection: neither method reads the selected language.
    #[test]
    fn dyn_rust_operation_finishes_and_runs_a_worker() {
        let (store, workspace, snapshots) = tests::qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Python,
        );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let opened = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &CancellationToken::new(),
            )
            .unwrap();
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = opened else {
            panic!(
                "fixture selects a Python operation: {}",
                match opened {
                    SelectedResolutionOperationOpenOutcome::Unavailable(r) => format!("{r:?}"),
                    SelectedResolutionOperationOpenOutcome::Stale(r) => format!("{r:?}"),
                    _ => "cancelled".into(),
                }
            );
        };
        let operation: Box<dyn RustSelectedOperation<'_> + '_> = operation;
        let cancellation = CancellationToken::new();
        let delivery = {
            let workers = operation.rust_workers();
            let mut calls = 0;
            let outcome = workers
                .run_worker(&cancellation, &mut |worker| {
                    calls += 1;
                    assert!(worker.inventory().fingerprint() != [0; 32]);
                    Ok(SelectedResolutionOperationOutcome::Native(
                        ErasedWorkerAnswer::new(Marker(7)),
                    ))
                })
                .unwrap();
            assert_eq!(calls, 1);
            let SelectedResolutionOperationOutcome::Native(delivery) = outcome else {
                panic!("an uncancelled worker answers natively");
            };
            delivery
        };
        let answer = operation
            .reintern_rust_worker_answer(delivery, &cancellation)
            .unwrap();
        assert_eq!(answer.into_inner::<Marker>().0, 7);

        let target = SelectedRustBindingDefinition::Stable(SemanticId::operation_local(1));
        let SelectedResolutionOperationOutcome::Native(world) = operation
            .finish_rust_row_binding_world(
                target.clone(),
                Vec::new(),
                ResolutionCompletion::Complete,
                &cancellation,
            )
            .unwrap()
        else {
            panic!("an uncancelled finish authorizes its world");
        };
        assert_eq!(world.target(), &target);
        assert!(world.sites().is_empty());
    }
}
