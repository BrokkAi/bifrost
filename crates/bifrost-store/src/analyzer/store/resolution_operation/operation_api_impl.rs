//! Forwarding implementations of the core operation capabilities of
//! `brokk-bifrost-resolution`.
//!
//! Every method calls the inherent method of the same name on
//! `SelectedResolutionOperation` (or on its `ReadySelectedResolution`), so a
//! consumer that holds `&dyn SelectedOperation<'_>` sees exactly the inherent
//! behavior. The only code written here is the adaptation an object-safe
//! signature needs: the consuming methods take `self: Box<Self>`, and the
//! declaration route hands its callback the operation instead of its concrete
//! ready state.

use super::file_context::FileContextPeerMemoGuard;
use super::graph_stage::{StoreGraphStageWorkers, begin_graph_stage_scope};
use super::jvm_context::JvmImportContext;
use super::native_units::{
    NativeReferenceTypesOutcome, NativeReferenceUnitsOutcome, SelectedDiagnosticIdentity,
    SelectedNativeDefinitions,
};
use super::rust_crate_context::ForwardCrateScope;
use super::{
    ConsumedJvmRootPresence, JvmRootPresenceReadHandle, LocatedSemantic,
    SelectedResolutionContextMetrics, SelectedResolutionOperation,
    SelectedResolutionOperationMount, SelectedResolutionOperationOutcome,
    SelectedRustSourceDefinition, SelectedRustSourceDefinitionProjection,
};
use crate::CancellationToken;
use crate::analyzer::resolution::{
    BatchResolutionFragmentSource, BindingFragmentId, FactReferenceBatchAnswer,
    FactReferenceSiteMetadata, FactResolutionBatchSummary, NormalizedDirectParents,
    ResolutionCompletion, SelectedContextIdentities, SelectedResolutionContextInputs,
    SelectedResolutionContextSet, SelectedResolutionContextValidationOutcome,
    SelectedResolutionMountOrdinal, SelectedSemanticLocator, SelectedSemanticProvenance,
    SelectedTypedFactSource, SemanticId,
};
use crate::analyzer::semantic::read_ledger::{
    SelectedReceiverProofAnswer, SelectedReceiverProofQuestion,
};
use crate::analyzer::store::Result;
use crate::analyzer::store::python_unit_summaries::PythonSelectedEnvironment;
use crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory;
use crate::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use crate::analyzer::usages::resolution_session::{BoundedResolution, ResolutionSession};
use crate::analyzer::{CodeUnit, Language, ProjectFile};
use crate::hash::HashSet;
use brokk_bifrost_resolution::graph_stage::{
    GraphFileSkipReason, GraphStageHelperTables, GraphStageReadScope,
};
use brokk_bifrost_resolution::inventory::SelectedMountInventory;
use brokk_bifrost_resolution::operation::stage::{
    GoForwardOperationContext, GoGraphFileContext, GoPackageStageUnit, GraphStageOperation,
    GraphStageWorkers, JvmForwardOperationContext, JvmGraphFileContext, RustGraphDefinition,
};
use brokk_bifrost_resolution::operation::{
    DeclarationProjection, OperationScope, SelectedMountLookup, SelectedOperation,
};
use brokk_bifrost_store_api::go_package_context::GoContextIdentity;
use std::path::Path;
use std::rc::Rc;

impl SelectedMountLookup for SelectedResolutionOperation<'_, '_> {
    fn mount_count(&self) -> usize {
        SelectedResolutionOperation::mount_table(self).mount_count()
    }

    fn mounts(&self) -> Result<Vec<SelectedResolutionOperationMount>> {
        SelectedResolutionOperation::mount_table(self).mounts()
    }

    fn mount_by_ordinal(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<SelectedResolutionOperationMount> {
        SelectedResolutionOperation::mount_table(self).mount_by_ordinal(ordinal)
    }

    fn mount_for_fragment(
        &self,
        fragment: BindingFragmentId,
    ) -> Result<Option<SelectedResolutionOperationMount>> {
        SelectedResolutionOperation::mount_table(self).mount_for_fragment(fragment)
    }

    fn blob_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<i64>> {
        SelectedResolutionOperation::mount_table(self)
            .blob_for_path(storage_language, persisted_relative_path)
    }

    fn blob_oid_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<brokk_bifrost_store_api::Oid>> {
        SelectedResolutionOperation::mount_table(self)
            .blob_oid_for_path(storage_language, persisted_relative_path)
    }

    fn path_selected(&self, storage_language: &str, persisted_relative_path: &str) -> Result<bool> {
        SelectedResolutionOperation::mount_table(self)
            .path_selected(storage_language, persisted_relative_path)
    }

    fn mount_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<SelectedResolutionOperationMount>> {
        SelectedResolutionOperation::mount_table(self)
            .mount_for_path(storage_language, persisted_relative_path)
    }
}

impl OperationScope for FileContextPeerMemoGuard<'_> {}

impl<'store: 'input, 'input> SelectedOperation<'input>
    for SelectedResolutionOperation<'store, 'input>
{
    #[cfg(any(test, feature = "test-support"))]
    fn install_point_read_memos_for_test(&mut self, memos: Rc<dyn std::any::Any>) {
        self.ready.point_read_memos = memos
            .downcast::<super::SelectedPointReadMemos>()
            .expect("point batch supplies store memos");
    }
    #[cfg(any(test, feature = "test-support"))]
    fn resolve_native_assignment_value_bounded(
        &mut self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<
        BoundedResolution<
            brokk_bifrost_resolution::operation::native::NativeAssignmentValueOutcome,
        >,
    > {
        SelectedResolutionOperation::resolve_native_assignment_value_bounded(
            self,
            context,
            locator,
            budget,
            cancellation,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    fn read_selected_receiver_proofs_after_transfer_batch_for_test(
        &self,
        questions: &[SelectedReceiverProofQuestion],
        cancellation: &CancellationToken,
    ) -> Result<Vec<Option<SelectedReceiverProofAnswer>>> {
        SelectedResolutionOperation::read_selected_receiver_proofs_after_transfer_batch_for_test(
            self,
            questions,
            cancellation,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    fn register_context(
        &self,
        blueprint: &dyn brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactResolutionBlueprintApi,
        cancellation: &CancellationToken,
    ) -> Result<super::ContextRegistrationOutcome> {
        self.ready
            .register_context(super::concrete_fact_blueprint(blueprint)?, cancellation)
    }
    fn inventory(&self) -> &dyn SelectedMountInventory {
        &*self.ready.inventory
    }

    fn inventory_handle(&self) -> Rc<dyn SelectedMountInventory + 'input> {
        Rc::<SelectedResolutionMountInventory<'store>>::clone(&self.ready.inventory)
    }

    fn context_identities(&self) -> &SelectedContextIdentities {
        &self.ready.context_identities
    }

    fn mount_table(&self) -> &dyn SelectedMountLookup {
        self
    }

    fn empty_contexts(
        &self,
        reverse_inventory_completion: &ResolutionCompletion,
    ) -> Result<SelectedResolutionContextSet> {
        SelectedResolutionOperation::empty_contexts(self, reverse_inventory_completion)
    }

    fn prepare_context(
        &self,
        context: SelectedResolutionContextSet,
        cancellation: &CancellationToken,
        metrics: &SelectedResolutionContextMetrics,
    ) -> Result<SelectedResolutionContextValidationOutcome> {
        SelectedResolutionOperation::prepare_context(self, context, cancellation, metrics)
    }

    fn collect_blueprint(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
    ) -> Result<brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactOperationBlueprintConstruction>{
        Ok(self
            .ready
            .collect_blueprint(context, cancellation)?
            .into_api())
    }

    fn lexical_source(&self) -> Box<dyn BatchResolutionFragmentSource + '_> {
        Box::new(self.ready.lexical_source())
    }

    fn typed_source(&self) -> Box<dyn SelectedTypedFactSource + '_> {
        Box::new(self.ready.typed_source())
    }

    fn selected_normalized_direct_parents(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<NormalizedDirectParents>>>
    {
        SelectedResolutionOperation::selected_normalized_direct_parents(
            self,
            target,
            cancellation,
            session,
        )
    }

    fn finish_native_status(
        &mut self,
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<()>> {
        self.ready.finish((), completion, cancellation)
    }

    fn read_selected_receiver_proof(
        &self,
        question: &SelectedReceiverProofQuestion,
        cancellation: &CancellationToken,
    ) -> Result<Option<SelectedReceiverProofAnswer>> {
        SelectedResolutionOperation::read_selected_receiver_proof(self, question, cancellation)
    }

    fn diagnostic_definitions(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<SelectedDiagnosticIdentity>>> {
        SelectedResolutionOperation::diagnostic_definitions(self, definitions, cancellation)
    }

    fn selected_hierarchy_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<LocatedSemantic> {
        SelectedResolutionOperation::selected_hierarchy_definition(
            self,
            target,
            cancellation,
            session,
        )
    }

    fn selected_hierarchy_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedNativeDefinitions> {
        SelectedResolutionOperation::selected_hierarchy_definition_units(
            self,
            definitions,
            cancellation,
            session,
        )
    }

    fn resolve_native_type_site_bounded(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
        SelectedResolutionOperation::resolve_native_type_site_bounded(
            *self,
            context,
            locator,
            budget,
            cancellation,
            context_metrics,
        )
    }

    fn resolve_native_reference_units_bounded_with_import_gap(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        selected_import_gap: Option<(SemanticId, SemanticId)>,
    ) -> Result<BoundedResolution<NativeReferenceUnitsOutcome>> {
        SelectedResolutionOperation::resolve_native_reference_units_bounded_with_import_gap(
            *self,
            context,
            locator,
            budget,
            cancellation,
            context_metrics,
            selected_import_gap,
        )
    }

    fn declaration_at_range_bounded_callback(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        project: &mut DeclarationProjection<'_, 'input>,
    ) -> Result<Option<BoundedResolution<SelectedResolutionOperationOutcome<()>>>> {
        self.declaration_at_range_with_operation(
            locator,
            budget,
            cancellation,
            |operation, definitions, cancellation, session| {
                project(operation, definitions, cancellation, session)
            },
            (),
        )
    }

    fn root_presence_read_handle(&self) -> JvmRootPresenceReadHandle {
        SelectedResolutionOperation::root_presence_read_handle(self)
    }

    fn consumed_root_presence(&self) -> ConsumedJvmRootPresence {
        SelectedResolutionOperation::consumed_root_presence(self)
    }

    fn file_context_peer_memo_scope(&self) -> Box<dyn OperationScope + '_> {
        Box::new(SelectedResolutionOperation::file_context_peer_memo_scope(
            self,
        ))
    }

    fn begin_graph_stage(&self) -> Result<Box<dyn GraphStageReadScope + '_>> {
        begin_graph_stage_scope(self)
    }
}

/// The Rust forward crate scope, or none when the crate set is empty or the
/// request was cancelled before it narrowed.
struct RustCrateScope<'a, 'store>(#[allow(dead_code)] Option<ForwardCrateScope<'a, 'store>>);

impl OperationScope for RustCrateScope<'_, '_> {}

impl<'store: 'input, 'input> GraphStageOperation<'input>
    for SelectedResolutionOperation<'store, 'input>
{
    fn publish_graph_context(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactResolutionBlueprintHandle>>{
        let ready = &self.ready;
        Ok(ready
            .publish_prepared_context(context, cancellation, session, None, |blueprint| {
                ready.register_context(blueprint, cancellation)
            })?
            .map(|blueprint| std::sync::Arc::new(blueprint) as _))
    }

    fn publish_jvm_graph_context(
        &self,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactResolutionBlueprintHandle>>{
        let ready = &self.ready;
        Ok(ready
            .publish_prepared_context(
                context,
                cancellation,
                session,
                Some(&self.jvm_context_blueprints),
                |blueprint| ready.register_context(blueprint, cancellation),
            )?
            .map(|blueprint| std::sync::Arc::new(blueprint) as _))
    }

    fn forward_lexical_source<'a>(
        &'a self,
        fragments: &'a HashSet<BindingFragmentId>,
    ) -> Box<dyn BatchResolutionFragmentSource + 'a> {
        Box::new(
            self.ready
                .lexical_source()
                .with_forward_reference_fragments(fragments),
        )
    }

    fn forward_lexical_source_for_starts<'a>(
        &'a self,
        fragments: &'a HashSet<BindingFragmentId>,
        starts: &'a [std::ops::Range<usize>],
    ) -> Box<dyn BatchResolutionFragmentSource + 'a> {
        Box::new(
            self.ready
                .lexical_source()
                .with_forward_reference_fragments(fragments)
                .with_forward_reference_starts(starts),
        )
    }

    fn reference_projection_facts(
        &self,
        batch: &FactReferenceBatchAnswer,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(SemanticId, String, FactReferenceSiteMetadata)>> {
        self.ready
            .lexical_source()
            .reference_projection_facts(batch, cancellation)
    }

    fn binding_declaration_projection_facts(
        &self,
        batch: &FactReferenceBatchAnswer,
        cancellation: &CancellationToken,
    ) -> Result<Vec<(SemanticId, SemanticId)>> {
        self.ready
            .lexical_source()
            .binding_declaration_projection_facts(batch, cancellation)
    }

    fn semantic_provenances(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<SelectedSemanticProvenance>>> {
        let lexical = self.ready.lexical_source();
        let mut provenances = Vec::with_capacity(definitions.len());
        for &definition in definitions {
            let Some(provenance) = lexical.semantic_provenance(definition, cancellation)? else {
                return Ok(None);
            };
            provenances.push(provenance);
        }
        Ok(Some(provenances))
    }

    fn project_native_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedNativeDefinitions> {
        super::native_units::project_native_definition_units(
            &self.ready,
            definitions,
            cancellation,
            session,
        )
    }

    fn graph_stage_workers(&self) -> Box<dyn GraphStageWorkers + '_> {
        Box::new(StoreGraphStageWorkers { operation: self })
    }

    fn file_context_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_> {
        Box::new(SelectedResolutionOperation::file_context_peer_memo_scope(
            self,
        ))
    }

    fn initialize_go_base_profile(&self, base: &[u8; 32]) {
        SelectedResolutionOperation::initialize_go_base_profile(self, base)
    }

    fn go_context_for_file(
        &self,
        base: &[u8; 32],
        path: &str,
    ) -> Result<Option<GoContextIdentity>> {
        SelectedResolutionOperation::go_context_for_file(self, base, path)
    }

    fn go_package_stage_unit_for_path(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoPackageStageUnit>> {
        SelectedResolutionOperation::go_package_stage_unit_for_path(
            self,
            context_id,
            path,
            cancellation,
        )
    }

    fn go_graph_file_exclusion_for_domain(
        &self,
        base: &[u8; 32],
        path: &str,
        placement_context: Option<i64>,
        module_dir: Option<&Path>,
        module_path: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<GraphFileSkipReason> {
        SelectedResolutionOperation::go_graph_file_exclusion_for_domain(
            self,
            base,
            path,
            placement_context,
            module_dir,
            module_path,
            cancellation,
        )
    }

    fn go_graph_file_context(
        &self,
        context_id: i64,
        path: &str,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoGraphFileContext> {
        Ok(
            SelectedResolutionOperation::go_file_import_context_with_role(
                self,
                context_id,
                path,
                source_role,
                cancellation,
            )?
            .into(),
        )
    }

    fn bound_go_context_publications(&self) -> Vec<GoContextIdentity> {
        SelectedResolutionOperation::bound_go_context_publications(self)
    }

    fn stage_go_reference_batches(
        &self,
        context: GoForwardOperationContext<'_>,
        maximum_batch_size: usize,
        stager: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary> {
        SelectedResolutionOperation::stage_go_reference_batches(
            self,
            context,
            maximum_batch_size,
            stager,
        )
    }

    fn jvm_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_> {
        Box::new(SelectedResolutionOperation::jvm_graph_stage_tables(self))
    }

    fn jvm_graph_file_context(
        &self,
        source_language: Language,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<JvmGraphFileContext> {
        Ok(
            match SelectedResolutionOperation::jvm_import_context(
                self,
                source_language,
                caller_path,
                cancellation,
            )? {
                JvmImportContext::Ready {
                    context,
                    scoped_gaps,
                    ..
                } => JvmGraphFileContext::Ready {
                    context,
                    scoped_gaps,
                },
                JvmImportContext::Unavailable => JvmGraphFileContext::Unavailable,
                JvmImportContext::Cancelled => JvmGraphFileContext::Cancelled,
            },
        )
    }

    fn stage_jvm_reference_batches(
        &self,
        context: JvmForwardOperationContext<'_>,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary> {
        SelectedResolutionOperation::stage_jvm_reference_batches(
            self,
            context,
            maximum_batch_size,
            sink,
        )
    }

    fn stage_python_reference_batches(
        &self,
        environment: &PythonSelectedEnvironment,
        blueprint: &dyn brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactResolutionBlueprintApi,
        fragments: &HashSet<BindingFragmentId>,
        session: &ResolutionSession,
        cancellation: &CancellationToken,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary> {
        SelectedResolutionOperation::stage_python_reference_batches(
            self,
            environment,
            super::concrete_fact_blueprint(blueprint)?,
            fragments,
            session,
            cancellation,
            maximum_batch_size,
            sink,
        )
    }

    fn rust_crate_keys_for_files(
        &self,
        files: &[&Path],
        cancellation: &CancellationToken,
    ) -> Result<Vec<[u8; 32]>> {
        SelectedResolutionOperation::rust_crate_keys_for_files(
            self,
            files.iter().copied(),
            cancellation,
        )
    }

    fn rust_crate_member_paths(
        &self,
        crate_key: [u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>> {
        SelectedResolutionOperation::rust_crate_member_paths(self, crate_key, cancellation)
    }

    fn rust_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_> {
        Box::new(SelectedResolutionOperation::rust_graph_stage_tables(self))
    }

    fn prepare_rust_unit_macro_overlay_and_context(
        &self,
        crate_keys: Vec<[u8; 32]>,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionContextSet>> {
        SelectedResolutionOperation::prepare_rust_unit_macro_overlay_and_context(
            self,
            crate_keys,
            files,
            cancellation,
        )
    }

    fn enter_rust_forward_crate_scope(
        &self,
        crate_keys: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Result<Box<dyn OperationScope + '_>> {
        Ok(Box::new(RustCrateScope(
            self.ready
                .narrow_forward_scope_to_crates(crate_keys, cancellation)?,
        )))
    }

    fn project_rust_graph_definitions(
        &self,
        crate_keys: &[[u8; 32]],
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<Vec<(SemanticId, RustGraphDefinition)>>> {
        let closure = self.ready.rust_graph_unit_closure(crate_keys)?;
        Ok(
            match super::project_rust_source_definitions_in_context(
                &self.ready,
                SelectedResolutionOperation::mount_table(self),
                definitions,
                cancellation,
                session,
                super::RustDeclarationProjectionContext::GraphUnit(&closure),
            )? {
                SelectedRustSourceDefinitionProjection::Complete(definitions) => Some(
                    definitions
                        .into_iter()
                        .map(|(semantic, definition)| {
                            (
                                semantic,
                                match definition {
                                    Ok(SelectedRustSourceDefinition::Unit(unit, _)) => {
                                        RustGraphDefinition::Unit(unit)
                                    }
                                    Ok(
                                        SelectedRustSourceDefinition::Lexical(_)
                                        | SelectedRustSourceDefinition::UniverseEntry
                                        | SelectedRustSourceDefinition::WithoutUnit { .. },
                                    ) => RustGraphDefinition::OutOfGraph,
                                    Err(_) => RustGraphDefinition::Unprojected,
                                },
                            )
                        })
                        .collect(),
                ),
                SelectedRustSourceDefinitionProjection::Cancelled => None,
            },
        )
    }

    fn stage_rust_workspace_reference_batches(
        &self,
        crate_keys: &[[u8; 32]],
        blueprint: &dyn brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactResolutionBlueprintApi,
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        cancellation: &CancellationToken,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary> {
        self.ready.with_workspace_fact_operation(
            super::RustDemandPreparation::for_graph_unit(
                self.ready.rust_graph_unit_closure(crate_keys)?,
            ),
            super::concrete_fact_blueprint(blueprint)?,
            lexical,
            typed,
            cancellation,
            &ResolutionSession::unbounded(),
            |facts| facts.stage_all_reference_batches(maximum_batch_size, sink),
        )
    }
}

// Object safety, lifetime elaboration and unsized coercions, checked at
// compile time. The owned form keeps the input and store lifetimes explicit.
const _: () = {
    fn borrowed<'a, 'store: 'input, 'input>(
        operation: &'a SelectedResolutionOperation<'store, 'input>,
    ) -> &'a dyn SelectedOperation<'input> {
        operation
    }
    fn staged<'a, 'store: 'input, 'input>(
        operation: &'a SelectedResolutionOperation<'store, 'input>,
    ) -> &'a dyn GraphStageOperation<'input> {
        operation
    }
    fn upcast<'a, 'input>(
        operation: &'a dyn GraphStageOperation<'input>,
    ) -> &'a dyn SelectedOperation<'input> {
        operation
    }
    fn workers<'a, 'store, 'input>(
        operation: &'a SelectedResolutionOperation<'store, 'input>,
    ) -> Box<dyn GraphStageWorkers + 'a> {
        Box::new(StoreGraphStageWorkers { operation })
    }
    fn owned<'store: 'input, 'input>(
        operation: Box<SelectedResolutionOperation<'store, 'input>>,
    ) -> Box<dyn SelectedOperation<'input> + 'input> {
        operation
    }
    fn mounts<'a, 'store: 'a, 'input>(
        operation: &'a SelectedResolutionOperation<'store, 'input>,
    ) -> &'a dyn SelectedMountLookup {
        operation
    }
    fn scope<'a>(guard: FileContextPeerMemoGuard<'a>) -> Box<dyn OperationScope + 'a> {
        Box::new(guard)
    }
    let _ = (borrowed, staged, upcast, workers, owned, mounts, scope);
};

use super::{
    AnalyzerStore, SelectedOperationOpenOutcome, SelectedResolutionOperationInput,
    SelectedResolutionOperationOpenApi, SelectedResolutionOperationOpenOutcome,
};
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_resolution::operation::open::SelectedMountInventoryOpenOutcome;
use brokk_bifrost_resolution::operation::publication::{
    ResolutionContentInput, ResolutionContentPublicationOutcome,
};
use brokk_bifrost_resolution::operation::selection::{
    SelectedResolutionContentMountRequest, SelectedResolutionLanguage,
};
use brokk_bifrost_store_api::{
    selection::SelectedResolutionOverlayMask,
    snapshot::{WorkspaceId, WorkspaceSnapshotId, WorkspaceSnapshots},
};
impl SelectedResolutionOperationOpenApi for AnalyzerStore {
    fn admit_cached_selected_content(
        &self,
        owner: &WorkspaceSnapshotId,
        persisted_relative_path: &str,
        key: &BlobKey,
        expected_input: &ResolutionContentInput,
        cancellation: &CancellationToken,
    ) -> Result<ResolutionContentPublicationOutcome> {
        AnalyzerStore::admit_cached_selected_content(
            self,
            owner,
            persisted_relative_path,
            key,
            expected_input,
            cancellation,
        )
    }
    fn admit_cached_selected_content_for_epoch(
        &self,
        owner: &WorkspaceSnapshotId,
        persisted_relative_path: &str,
        key: &BlobKey,
        expected_input: &ResolutionContentInput,
        expected_epoch: &str,
        cancellation: &CancellationToken,
    ) -> Result<ResolutionContentPublicationOutcome> {
        AnalyzerStore::admit_cached_selected_content_for_epoch(
            self,
            owner,
            persisted_relative_path,
            key,
            expected_input,
            expected_epoch,
            cancellation,
        )
    }
    fn open_selected_mount_inventory_with_content_mounts(
        &self,
        workspace_id: &WorkspaceId,
        snapshots: &WorkspaceSnapshots,
        languages: &[SelectedResolutionLanguage],
        overlay_masks: &[SelectedResolutionOverlayMask],
        content_mounts: &[SelectedResolutionContentMountRequest],
        cancellation: &CancellationToken,
    ) -> Result<SelectedMountInventoryOpenOutcome<'_>> {
        use crate::analyzer::store::resolution_selection::SelectedResolutionMountInventoryOutcome as Old;
        Ok(
            match self.open_selected_resolution_mount_inventory_with_content_mounts(
                workspace_id,
                snapshots,
                languages,
                overlay_masks,
                content_mounts,
                cancellation,
            )? {
                Old::Ready(inventory) => SelectedMountInventoryOpenOutcome::Ready(inventory),
                Old::Unavailable(reason) => SelectedMountInventoryOpenOutcome::Unavailable(reason),
                Old::Stale(reason) => SelectedMountInventoryOpenOutcome::Stale(reason),
                Old::Cancelled => SelectedMountInventoryOpenOutcome::Cancelled,
            },
        )
    }

    fn open_selected_operation<'store, 'project, 'selection>(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedOperationOpenOutcome<'project>>
    where
        'store: 'project,
    {
        Ok(
            match self.open_selected_resolution_operation(input, cancellation)? {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => {
                    SelectedOperationOpenOutcome::Ready(operation)
                }
                SelectedResolutionOperationOpenOutcome::Unavailable(reason) => {
                    SelectedOperationOpenOutcome::Unavailable(reason)
                }
                SelectedResolutionOperationOpenOutcome::Stale(reason) => {
                    SelectedOperationOpenOutcome::Stale(reason)
                }
                SelectedResolutionOperationOpenOutcome::Cancelled => {
                    SelectedOperationOpenOutcome::Cancelled
                }
            },
        )
    }

    fn open_deferred_rust_selected_operation<'store, 'project, 'selection>(
        &'store self,
        frame: &dyn brokk_bifrost_resolution::backend::RetainedRustOperationFrame,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedOperationOpenOutcome<'project>>
    where
        'store: 'project,
    {
        assert!(
            input
                .languages()
                .iter()
                .any(|language| language.storage_language() == "rust")
        );
        if cancellation.is_cancelled() {
            return Ok(SelectedOperationOpenOutcome::Cancelled);
        }
        let Some(frame) = frame
            .as_store_frame()
            .downcast_ref::<super::RetainedRustOperationFrame>()
        else {
            return Ok(SelectedOperationOpenOutcome::Unavailable(
                brokk_bifrost_store_api::selection::SelectedResolutionUnavailable::NestedRustOperation,
            ));
        };
        Ok(match frame.open_deferred(self, input, cancellation)? {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => {
                SelectedOperationOpenOutcome::Ready(operation)
            }
            SelectedResolutionOperationOpenOutcome::Unavailable(reason) => {
                SelectedOperationOpenOutcome::Unavailable(reason)
            }
            SelectedResolutionOperationOpenOutcome::Stale(reason) => {
                SelectedOperationOpenOutcome::Stale(reason)
            }
            SelectedResolutionOperationOpenOutcome::Cancelled => {
                SelectedOperationOpenOutcome::Cancelled
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::Language;
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use crate::analyzer::store::resolution_selection::{SelectedResolutionLanguage, tests};
    use brokk_bifrost_resolution::graph_stage::{GraphStageGuard, GraphStageHelperTables};
    use brokk_bifrost_resolution::operation::SelectedOperationExt;
    use std::cell::Cell;

    /// Open a Go selected operation over the one-file fixture and hand it over
    /// as a trait object, the form every consumer holds.
    fn with_dyn_operation(
        check: impl for<'a> FnOnce(Box<dyn GraphStageOperation<'a> + 'a>, usize, [u8; 32]),
    ) {
        let (store, workspace, snapshots) = tests::qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Go,
        );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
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
            panic!("the fixture selects a Go operation");
        };
        let mount_count = operation.mount_table().mount_count();
        let fingerprint = operation.ready.inventory.fingerprint();
        check(operation, mount_count, fingerprint);
    }

    #[test]
    fn dyn_operation_answers_inventory_mounts_context_and_finish() {
        with_dyn_operation(|mut operation, mount_count, fingerprint| {
            let cancellation = CancellationToken::new();
            assert_eq!(operation.inventory().fingerprint(), fingerprint);
            assert_eq!(operation.mount_table().mount_count(), mount_count);
            assert!(mount_count > 0, "the fixture mounts its file");
            let mounts = operation.mount_table().mounts().unwrap();
            assert_eq!(mounts.len(), mount_count);
            for mount in &mounts {
                assert_eq!(
                    operation
                        .mount_table()
                        .mount_by_ordinal(mount.ordinal())
                        .unwrap(),
                    *mount
                );
                assert_eq!(
                    operation
                        .mount_table()
                        .mount_for_path(mount.storage_language(), mount.persisted_relative_path())
                        .unwrap(),
                    Some(mount.clone())
                );
            }
            assert!(operation.consumed_root_presence().is_empty());
            assert!(operation.root_presence_read_handle().consumed().is_empty());
            let _ = (operation.lexical_source(), operation.typed_source());
            let _ = operation.context_identities();

            // The same path every blueprint consumer takes: empty contexts,
            // validation, blueprint.
            let context = operation
                .empty_contexts(&ResolutionCompletion::Complete)
                .unwrap();
            let SelectedResolutionContextValidationOutcome::Ready(context) = operation
                .prepare_context(context, &cancellation, &SelectedResolutionContextMetrics)
                .unwrap()
            else {
                panic!("an uncancelled validation is ready");
            };
            assert!(matches!(
                operation.collect_blueprint(context, &cancellation).unwrap(),
                brokk_bifrost_resolution::resolution::snapshot_api::SelectedFactOperationBlueprintConstruction::Ready(_)
            ));

            // The generic wrapper maps a native status onto the caller's
            // value and passes every other outcome through.
            assert!(matches!(
                operation
                    .finish_native(41, &ResolutionCompletion::Complete, &cancellation)
                    .unwrap(),
                SelectedResolutionOperationOutcome::Native(41)
            ));
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            assert!(matches!(
                operation
                    .finish_native(41, &ResolutionCompletion::Complete, &cancelled)
                    .unwrap(),
                SelectedResolutionOperationOutcome::Cancelled(_)
            ));
        });
    }

    #[test]
    fn declaration_route_without_declaration_never_runs_the_projection() {
        with_dyn_operation(|mut operation, _, _| {
            let ran = Cell::new(false);
            let outcome = operation
                .declaration_at_range_bounded(
                    &SelectedSemanticLocator::for_declaration_range("go", "absent.go", 0, 1),
                    ReceiverAnalysisBudget::default(),
                    &CancellationToken::new(),
                    |_, _, _, _| {
                        ran.set(true);
                        Ok(1_u8)
                    },
                    0_u8,
                )
                .unwrap();
            assert!(outcome.is_none());
            assert!(!ran.get());
        });
    }

    /// Records what the stage's read looked like when the helper tables died.
    struct ObservesStageRead<'a> {
        inventory: &'a dyn SelectedMountInventory,
        autocommit_at_drop: &'a Cell<Option<bool>>,
    }

    impl GraphStageHelperTables for ObservesStageRead<'_> {}

    impl Drop for ObservesStageRead<'_> {
        fn drop(&mut self) {
            self.autocommit_at_drop
                .set(Some(self.inventory.reader_is_autocommit()));
        }
    }

    #[test]
    fn graph_stage_guard_drops_helpers_inside_the_stage_read() {
        with_dyn_operation(|operation, _, _| {
            let autocommit_at_drop = Cell::new(None);
            assert!(operation.inventory().reader_is_autocommit());
            let guard = GraphStageGuard::install(
                &*operation,
                ObservesStageRead {
                    inventory: operation.inventory(),
                    autocommit_at_drop: &autocommit_at_drop,
                },
            )
            .unwrap();
            assert!(
                !operation.inventory().reader_is_autocommit(),
                "installing the guard opens the stage's read"
            );
            assert_eq!(guard.shared_memo_stats().hits, 0);
            assert_eq!(guard.reader_stats(), Default::default());
            drop(guard);
            assert_eq!(
                autocommit_at_drop.get(),
                Some(false),
                "helper tables drop while the stage read is still open"
            );
            assert!(
                operation.inventory().reader_is_autocommit(),
                "the shared scope ends the read after the helper tables"
            );
            // A peer-plan memo scope opens and closes through the same erased
            // handle.
            drop(operation.file_context_peer_memo_scope());
        });
    }

    struct EmptyPayload;

    impl brokk_bifrost_resolution::resolution::worker_answer::WorkerAnswer for EmptyPayload {
        fn translate(
            self,
            _: &impl brokk_bifrost_resolution::resolution::ResolutionIdentityTranslation,
        ) -> Self {
            self
        }
    }

    /// A stage with no files whose helper tables are boxed behind the engine's
    /// trait, the shape the stage capabilities of the language crates take.
    struct EmptyStage;

    impl brokk_bifrost_resolution::graph_stage::GraphStageAdapter for EmptyStage {
        const FILE_CHUNKS_REPRODUCE_UNIT: bool = true;
        type Payload = EmptyPayload;
        type Unit = u32;
        type HelperTables<'stage> = Box<dyn GraphStageHelperTables + 'stage>;

        fn units(
            &self,
            _: &dyn GraphStageOperation<'_>,
            _: &[crate::analyzer::ProjectFile],
            _: &CancellationToken,
        ) -> Result<
            SelectedResolutionOperationOutcome<
                brokk_bifrost_resolution::graph_stage::GraphStageAdmission<u32>,
            >,
        > {
            unimplemented!("the item driver does not admit units")
        }

        fn helper_tables<'stage>(
            &self,
            _: &'stage dyn GraphStageOperation<'_>,
            _: &u32,
        ) -> Result<Self::HelperTables<'stage>> {
            struct NoTables;
            impl GraphStageHelperTables for NoTables {}
            Ok(Box::new(NoTables))
        }

        fn run_unit<'operation, 'input>(
            &self,
            operation: &'operation dyn GraphStageOperation<'input>,
            _: &u32,
            _: &[crate::analyzer::ProjectFile],
            guard: &mut GraphStageGuard<'operation, Self::HelperTables<'operation>>,
            _: usize,
            _: &CancellationToken,
            _: &mut SelectedResolutionContextMetrics,
            _: &mut brokk_bifrost_resolution::graph_stage::GraphStageMetrics,
        ) -> Result<
            SelectedResolutionOperationOutcome<(
                EmptyPayload,
                crate::analyzer::resolution::FactResolutionBatchSummary,
            )>,
        > {
            assert!(
                !operation.inventory().reader_is_autocommit(),
                "a unit runs inside the stage read"
            );
            assert_eq!(guard.helper_tables().memo_stats(), Default::default());
            Ok(SelectedResolutionOperationOutcome::Native((
                EmptyPayload,
                crate::analyzer::resolution::FactResolutionBatchSummary::empty(),
            )))
        }
    }

    #[test]
    fn generic_stage_item_driver_runs_on_a_dyn_operation() {
        with_dyn_operation(|operation, _, _| {
            let outcome = brokk_bifrost_resolution::graph_stage::run_graph_stage_item(
                &*operation,
                &EmptyStage,
                &7,
                &[],
                8,
                &CancellationToken::new(),
            )
            .unwrap();
            let SelectedResolutionOperationOutcome::Native(item) = outcome else {
                panic!("an uncancelled stage item is native");
            };
            assert_eq!((item.metrics.units, item.metrics.files), (1, 0));
            assert_eq!(item.metrics.readers, Default::default());
            assert!(
                operation.inventory().reader_is_autocommit(),
                "the item ends its stage read"
            );
        });
    }
}

#[cfg(test)]
mod foreign_frame_regression {
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#15556: a foreign retained frame must not authorize a deferred Rust selected operation"
    )]
    fn foreign_retained_frame_refuses_deferred_operation() {
        use brokk_bifrost_resolution::backend::RetainedRustOperationFrame;
        use brokk_bifrost_resolution::operation::open::{
            SelectedOperationOpenOutcome, SelectedResolutionOperationInput,
            SelectedResolutionOperationOpenApi,
        };
        use brokk_bifrost_resolution::operation::selection::SelectedResolutionLanguage;
        use brokk_bifrost_store_api::selection::SelectedResolutionUnavailable;
        use brokk_bifrost_store_api::snapshot::{WorkspaceId, WorkspaceSnapshots};
        struct ForeignFrame;
        impl RetainedRustOperationFrame for ForeignFrame {
            fn as_store_frame(&self) -> &dyn std::any::Any {
                self
            }
        }
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(
            root.path(),
            crate::analyzer::Language::Rust,
        );
        let workspace = WorkspaceId::for_session();
        let snapshots = WorkspaceSnapshots::default();
        let languages = [SelectedResolutionLanguage::new(
            "rust",
            crate::analyzer::Language::Rust,
        )];
        let outcome = store
            .open_deferred_rust_selected_operation(
                &ForeignFrame,
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &crate::CancellationToken::new(),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            SelectedOperationOpenOutcome::Unavailable(
                SelectedResolutionUnavailable::NestedRustOperation
            )
        ));
    }
}
