//! Forward JVM capability calls to the selected store operation.
use super::*;
use crate::analyzer::store::resolution_typed::JvmHierarchyCandidateRows;
use brokk_bifrost_resolution::operation::jvm::*;
use brokk_bifrost_resolution::operation::stage::{GraphStageOperation, JvmForwardOperationContext};

impl<'store: 'input, 'input> JvmSelectedOperation<'input>
    for SelectedResolutionOperation<'store, 'input>
{
    fn compilation_global_using_digest(
        &self,
        label: &str,
    ) -> Result<Option<brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest>> {
        super::csharp_access::compilation_global_using_digest(self, label)
    }
    fn jvm_import_context(
        &self,
        source_language: Language,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<JvmImportContext> {
        SelectedResolutionOperation::jvm_import_context(
            self,
            source_language,
            caller_path,
            cancellation,
        )
    }

    fn jvm_import_context_for_name(
        &self,
        source_language: Language,
        caller_path: &str,
        lookup: &str,
        cancellation: &CancellationToken,
    ) -> Result<JvmImportContext> {
        SelectedResolutionOperation::jvm_import_context_for_name(
            self,
            source_language,
            caller_path,
            lookup,
            cancellation,
        )
    }

    fn jvm_import_context_snapshot_key(
        &self,
        source_language: Language,
        caller_path: &str,
    ) -> Result<
        std::result::Result<
            JvmImportContextSnapshotKey,
            brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
        >,
    > {
        SelectedResolutionOperation::jvm_import_context_snapshot_key(
            self,
            source_language,
            caller_path,
        )
    }

    fn jvm_import_context_with_snapshot(
        &self,
        source_language: Language,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<(
        JvmImportContext,
        std::result::Result<JvmImportContextSnapshot, JvmImportContextSnapshotRefusal>,
    )> {
        SelectedResolutionOperation::jvm_import_context_with_snapshot(
            self,
            source_language,
            caller_path,
            cancellation,
        )
    }

    fn restore_jvm_import_context_snapshot(
        &self,
        snapshot: &JvmImportContextSnapshot,
    ) -> Result<std::result::Result<JvmImportContext, JvmImportContextSnapshotRefusal>> {
        SelectedResolutionOperation::restore_jvm_import_context_snapshot(self, snapshot)
    }

    fn profile_jvm_import_context_snapshot(&self, outcome: &dyn std::fmt::Debug) {
        SelectedResolutionOperation::profile_jvm_import_context_snapshot(self, outcome)
    }

    fn with_jvm_forward_operation_callback(
        &self,
        context: JvmForwardOperationContext<'_>,
        run: &mut dyn FnMut(
            &mut dyn brokk_bifrost_resolution::operation::jvm::JvmForwardReadApi,
        ) -> Result<()>,
    ) -> Result<()> {
        self.with_jvm_forward_operation(
            context.storage_language,
            super::concrete_fact_blueprint(context.blueprint)?,
            context.lexical,
            context.typed,
            context.caller_path,
            Some(context.import_gaps),
            context.cancellation,
            context.session,
            None,
            |facts| run(facts),
        )
    }

    fn project_hydrated_source_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedNativeDefinitions> {
        super::native_units::project_hydrated_source_definition_units(
            &self.ready,
            definitions,
            cancellation,
            session,
        )
    }

    fn jvm_supertype_candidate_mounts(
        &self,
        names: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<Vec<SelectedResolutionMountOrdinal>>> {
        self.ready
            .typed_source()
            .jvm_supertype_candidate_mounts(names, cancellation, session)
    }

    fn jvm_candidate_hierarchy_rows(
        &self,
        mounts: &[SelectedResolutionMountOrdinal],
        producer_language: Language,
        names: &[String],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<JvmHierarchyCandidateRows>> {
        self.ready.typed_source().jvm_candidate_hierarchy_rows(
            mounts,
            producer_language,
            names,
            cancellation,
            session,
        )
    }

    fn lookup_semantic_sites(
        &self,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedSemanticLookupOutcome> {
        self.ready
            .lexical_source()
            .lookup_semantic_sites(locator, cancellation, session)
    }

    fn jvm_descendant_index_incomplete(&self) -> Result<bool> {
        let inventory = &self.ready.inventory;
        let expected: usize = inventory
            .languages()?
            .iter()
            .map(|language| language.expected_unmasked_mount_count())
            .sum();
        Ok(expected != inventory.persisted_mount_count()
            || inventory.expected_transient_replacement_count() != 0)
    }
}

// Compile-time witness that the JVM facade remains object safe and upcasts to
// the graph-stage and core facades.
const _: () = {
    fn borrowed<'a, 'store: 'a, 'input>(
        operation: &'a SelectedResolutionOperation<'store, 'input>,
    ) -> &'a dyn JvmSelectedOperation<'input> {
        operation
    }
    fn upcast<'a, 'input>(
        operation: &'a dyn JvmSelectedOperation<'input>,
    ) -> (
        &'a dyn GraphStageOperation<'input>,
        &'a dyn SelectedOperation<'input>,
    ) {
        (operation, operation)
    }
    let _ = (borrowed, upcast);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::resolution::SelectedResolutionContextValidationOutcome;
    use crate::analyzer::store::{
        AnalyzerStore,
        resolution_selection::{SelectedResolutionLanguage, tests},
    };

    #[derive(Default)]
    struct CountingReceipts {
        captured: usize,
    }

    impl JvmHierarchyReadReceipts for CountingReceipts {
        type Receipt = ();
        fn capture<T>(&mut self, read: impl FnOnce() -> T) -> (T, ()) {
            self.captured += 1;
            (read(), ())
        }
        fn replay(&mut self, _: &()) {}
    }

    struct ForeignSnapshot;

    impl JvmImportContextSnapshotState for ForeignSnapshot {
        fn retained_bytes(&self) -> usize {
            0
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn first_minted_digest(&self) -> Option<[u8; 32]> {
            None
        }
    }

    /// A snapshot another implementation built is refused with an error, not a
    /// panic.
    #[test]
    fn foreign_snapshot_restore_is_an_error() {
        let (store, workspace, snapshots) = tests::qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Java,
        );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Java);
        let languages = [SelectedResolutionLanguage::new("java", Language::Java)];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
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
            .unwrap()
        else {
            panic!("fixture selects a Java operation")
        };
        let operation: &dyn JvmSelectedOperation<'_> = &*operation;
        let foreign = JvmImportContextSnapshot::new(Box::new(ForeignSnapshot));
        assert!(
            operation
                .restore_jvm_import_context_snapshot(&foreign)
                .is_err()
        );
    }

    /// The receipt generic never reaches the vtable: the extension builds the
    /// engine over a `&dyn JvmSelectedOperation`.
    #[test]
    fn dyn_jvm_hierarchy_query_receipts_round_trip() {
        let (store, workspace, snapshots) = tests::qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Java,
        );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Java);
        let languages = [SelectedResolutionLanguage::new("java", Language::Java)];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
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
            .unwrap()
        else {
            panic!("fixture selects a Java operation")
        };
        let operation: &dyn JvmSelectedOperation<'_> = &*operation;
        let cancellation = CancellationToken::new();
        let context = operation
            .empty_contexts(&ResolutionCompletion::Complete)
            .unwrap();
        let SelectedResolutionContextValidationOutcome::Ready(context) = operation
            .prepare_context(context, &cancellation, &SelectedResolutionContextMetrics)
            .unwrap()
        else {
            panic!("the fixture context validates")
        };
        let brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactOperationBlueprintConstruction::Ready(blueprint) =
            operation.collect_blueprint(context, &cancellation).unwrap()
        else {
            panic!("the fixture blueprint is ready")
        };
        let lexical = operation.lexical_source();
        let typed = operation.typed_source();
        let session = ResolutionSession::unbounded();
        let mut receipts = CountingReceipts::default();
        let mut runs = 0;
        let answer = operation
            .with_jvm_hierarchy_query_receipts(
                JvmForwardOperationContext {
                    storage_language: "java",
                    blueprint: blueprint.as_ref(),
                    caller_path: "fixture.java",
                    import_gaps: &[],
                    lexical: &*lexical,
                    typed: &*typed,
                    cancellation: &cancellation,
                    session: &session,
                },
                &mut receipts,
                |_| {
                    runs += 1;
                    Ok("queried")
                },
            )
            .unwrap();
        assert_eq!((answer, runs, receipts.captured), ("queried", 1, 0));
        assert!(!operation.jvm_descendant_index_incomplete().unwrap());
    }
}
