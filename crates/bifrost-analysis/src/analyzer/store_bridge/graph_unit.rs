//! Query-local graph unit assembly, publication and edge projection.

use crate::CancellationToken;
use crate::analyzer::IAnalyzer;
use crate::analyzer::ProjectFile;
use crate::analyzer::i_analyzer::join_session_verdict;
use crate::analyzer::operation::stage::GraphStageOperation;
use crate::analyzer::resolution::*;
use crate::analyzer::resolution::{FactReferenceEdgeBatch, NativeReferenceEdgeBatchProjector};
use crate::analyzer::store::resolution_operation::*;
use crate::analyzer::store::*;
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use brokk_bifrost_resolution_api::resolution::snapshot_api::{
    SelectedFactResolutionBlueprintApi, SelectedFactResolutionBlueprintHandle,
};

pub(crate) struct GraphUnitFile<'a> {
    pub file: &'a ProjectFile,
    pub path: String,
    pub fragment: BindingFragmentId,
}

/// Hooks retain language authority and forward-operation lifetime. The shared
/// kernel owns context assembly, publication and the projection lifecycle.
pub(crate) trait GraphUnitRules {
    fn storage_language(&self) -> &'static str;

    fn before_unit(
        &mut self,
        _operation: &dyn GraphStageOperation<'_>,
        _files: &[ProjectFile],
        _cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<()>> {
        Ok(SelectedResolutionOperationOutcome::Native(()))
    }

    /// None means this file contributes to an already prepared unit context.
    fn prepare_file_context(
        &mut self,
        operation: &dyn GraphStageOperation<'_>,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionOperationOutcome<Option<SelectedResolutionContextSet>>>;

    /// Collect and register the unit's blueprint. JVM units collect through
    /// their context-blueprint projection memo.
    fn publish_context(
        &self,
        operation: &dyn GraphStageOperation<'_>,
        context: SelectedResolutionContextInputs,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<SelectedFactResolutionBlueprintHandle>> {
        operation.publish_graph_context(context, cancellation, session)
    }

    fn with_unit_scope<T>(
        &self,
        _operation: &dyn GraphStageOperation<'_>,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        run()
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_unit_batches(
        &self,
        operation: &dyn GraphStageOperation<'_>,
        blueprint: &dyn SelectedFactResolutionBlueprintApi,
        files: &[GraphUnitFile<'_>],
        lexical: &dyn BatchResolutionFragmentSource,
        typed: &dyn SelectedTypedFactSource,
        session: &ResolutionSession,
        cancellation: &CancellationToken,
        maximum_batch_size: usize,
        sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
    ) -> Result<FactResolutionBatchSummary>;
}

/// Why definition projection refused a batch. The store projection reports
/// both caller cancellation and budget refusal as `Cancelled`
/// (`project_native_definition_units` fails on `!session.scope_step()`), so
/// the kernel reclassifies from the caller token and the session stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProjectionRefusal {
    /// Real caller cancellation (or any non-budget stop): the historical
    /// operation-level `Cancelled` outcome.
    Cancelled,
    /// The bounded unit session refused for budget while the caller token
    /// is live: the batch is omitted and the outcome stays `Native` with
    /// an incomplete completion.
    BudgetExceeded,
}

pub(crate) fn projection_refusal(
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> ProjectionRefusal {
    if cancellation.is_cancelled() {
        return ProjectionRefusal::Cancelled;
    }
    match session.current_stop() {
        Some(BoundedResolution::Exceeded { .. }) => ProjectionRefusal::BudgetExceeded,
        _ => ProjectionRefusal::Cancelled,
    }
}

/// Joins the unit session's reuse verdict into the still-open capture when
/// the unit scope ends, including `?` early returns. The kernel created
/// the session, so it owns the join (see the crate AGENTS.md ambient
/// execution marks rule); an unbounded session's verdict is `Content`
/// and the join is a no-op.
struct SessionVerdictJoin<'a> {
    analyzer: &'a dyn IAnalyzer,
    session: &'a ResolutionSession,
}

impl Drop for SessionVerdictJoin<'_> {
    fn drop(&mut self) {
        join_session_verdict(self.analyzer, self.session);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_unit_reference_edges(
    operation: &dyn GraphStageOperation<'_>,
    rules: &mut impl GraphUnitRules,
    files: &[ProjectFile],
    maximum_batch_size: usize,
    session_budget: Option<ReceiverAnalysisBudget>,
    cancellation: &CancellationToken,
    context_metrics: &mut SelectedResolutionContextMetrics,
    projector: &mut NativeReferenceEdgeBatchProjector<'_>,
    mut project_definitions: impl FnMut(
        &mut NativeReferenceEdgeBatchProjector<'_>,
        &[SemanticId],
        &ResolutionSession,
    ) -> Result<bool>,
    mut stage: impl FnMut(
        &ProjectFile,
        &FactReferenceBatchAnswer,
        &FactReferenceEdgeBatch,
        &mut NativeReferenceEdgeBatchProjector<'_>,
    ) -> Result<bool>,
) -> Result<SelectedResolutionOperationOutcome<FactResolutionBatchSummary>> {
    assert!((1..=MAX_REFERENCE_SEEDS_PER_BATCH).contains(&maximum_batch_size));
    macro_rules! native {
        ($value:expr) => {
            match $value? {
                SelectedResolutionOperationOutcome::Native(value) => value,
                SelectedResolutionOperationOutcome::Cancelled(reason) => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(reason))
                }
                SelectedResolutionOperationOutcome::Unavailable(reason) => {
                    return Ok(SelectedResolutionOperationOutcome::Unavailable(reason))
                }
                SelectedResolutionOperationOutcome::Stale(reason) => {
                    return Ok(SelectedResolutionOperationOutcome::Stale(reason))
                }
            }
        };
    }
    native!(rules.before_unit(operation, files, cancellation));
    let mounts = operation.mount_table();
    let mut context: Option<SelectedResolutionContextSet> = None;
    for file in files {
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        let path = selected_path_key(file.rel_path());
        if let Some(prepared) = native!(rules.prepare_file_context(operation, &path, cancellation))
        {
            context = Some(if let Some(existing) = context.take() {
                let Some(merged) = existing.merge(prepared, cancellation, &|fragment| {
                    Ok(mounts
                        .mount_for_fragment(fragment)?
                        .map(|mount| (mount.ordinal(), mount.semantic_language())))
                })?
                else {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                };
                merged
            } else {
                prepared
            });
        }
    }
    let context = match operation.prepare_context(
        context.expect("a graph stage has an admitted context"),
        cancellation,
        context_metrics,
    )? {
        SelectedResolutionContextValidationOutcome::Ready(context) => context,
        SelectedResolutionContextValidationOutcome::Cancelled => {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
    };
    rules.with_unit_scope(operation, || {
        // Publication keeps its own derivation session, as the old collect +
        // register chain did; projection and forward staging share a unit session.
        let Some(blueprint) = rules.publish_context(
            operation,
            context,
            cancellation,
            &ResolutionSession::unbounded(),
        )?
        else {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        };
        let mut unit_files = Vec::with_capacity(files.len());
        for file in files {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            let path = selected_path_key(file.rel_path());
            let Some(mount) = mounts.mount_for_path(rules.storage_language(), &path)? else {
                return Err(StoreError::new(format!(
                    "admitted graph file lacks selected {} mount: {file:?}",
                    rules.storage_language()
                )));
            };
            let fragment = mount.fragment();
            projector
                .catalog_mut()
                .insert_file(fragment, file.clone())?;
            unit_files.push(GraphUnitFile {
                file,
                path,
                fragment,
            });
        }
        let files_by_fragment = unit_files
            .iter()
            .map(|file| (file.fragment, file.file))
            .collect::<HashMap<_, _>>();
        let fragments = unit_files
            .iter()
            .map(|file| file.fragment)
            .collect::<HashSet<_>>();
        let lexical = operation.forward_lexical_source(&fragments);
        let typed = operation.typed_source();
        let observed_lexical = SeamProfiled::observing(&*lexical);
        let observed_typed = SeamProfiled::observing(&*typed);
        // The unit session is per staged item: `None` is unbounded (today's
        // behavior for every existing caller); `Some(budget)` charges this
        // unit's forward receiver analysis only. Definition projection does
        // not charge the session; it only observes a stop already reached
        // (store `scope_step`), and that refusal is reclassified below. The
        // publication session above stays unbounded: publication has no
        // budget-stop channel, and mapping a stop there to cancellation
        // would misreport exhaustion.
        let session = match session_budget {
            Some(budget) => ResolutionSession::bounded(budget, Some(cancellation)),
            None => ResolutionSession::unbounded(),
        };
        let _verdict_join = SessionVerdictJoin {
            analyzer: projector.analyzer(),
            session: &session,
        };
        let mut budget_omitted_definitions: Vec<SemanticId> = Vec::new();
        let mut projection_cancelled = false;
        let mut summary = rules.stage_unit_batches(
            operation,
            blueprint.as_ref(),
            &unit_files,
            &observed_lexical,
            &observed_typed,
            &session,
            cancellation,
            maximum_batch_size,
            &mut |batch| {
                if cancellation.is_cancelled() {
                    projection_cancelled = true;
                    return Ok(());
                }
                let projection_facts = operation.reference_projection_facts(batch, cancellation)?;
                if cancellation.is_cancelled() {
                    projection_cancelled = true;
                    return Ok(());
                }
                let binding_declarations =
                    operation.binding_declaration_projection_facts(batch, cancellation)?;
                if cancellation.is_cancelled() {
                    projection_cancelled = true;
                    return Ok(());
                }
                projector
                    .catalog_mut()
                    .replace_binding_declarations(binding_declarations)?;
                projector
                    .catalog_mut()
                    .replace_reference_facts(projection_facts);
                let definitions = projector.pending_definitions(batch);
                if !project_definitions(projector, &definitions, &session)? {
                    // A budget refusal omits this batch from an otherwise
                    // native result; only a real caller cancellation (or a
                    // non-budget stop) cancels the whole unit.
                    if projection_refusal(cancellation, &session)
                        == ProjectionRefusal::BudgetExceeded
                    {
                        budget_omitted_definitions.extend(definitions.iter().copied());
                    } else {
                        projection_cancelled = true;
                    }
                    return Ok(());
                }
                let projected = projector.project_batch(batch, cancellation)?;
                let file = files_by_fragment
                    .get(&batch.fragment())
                    .expect("a staged reference batch belongs to an admitted unit file");
                if !stage(file, batch, &projected, projector)? {
                    projection_cancelled = true;
                }
                Ok(())
            },
        )?;
        let cancelled_summary = summary
            .completion
            .contains_reason(ResolutionIncompleteReason::Cancelled)
            || summary
                .reference_enumeration_completion
                .contains_reason(ResolutionIncompleteReason::Cancelled);
        // A bounded unit session reports budget exhaustion by cancelling its
        // child token, which forward staging surfaces as `Cancelled` in the
        // incomplete summary. That is a native incomplete result, not an
        // operation-level cancellation: the caller token is live and the
        // session stop is `Exceeded`. Selected-read cancellation with a live
        // caller and no budget stop keeps the cancelled outcome.
        let budget_exhausted =
            projection_refusal(cancellation, &session) == ProjectionRefusal::BudgetExceeded;
        if projection_cancelled
            || cancellation.is_cancelled()
            || (cancelled_summary && !budget_exhausted)
        {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        if !budget_omitted_definitions.is_empty() {
            let completion = ResolutionCompletion::incomplete(
                budget_omitted_definitions
                    .into_iter()
                    .map(ResolutionIncompleteReason::ReceiverBudgetExhausted),
            );
            summary.include_completion(&completion);
            summary.reference_enumeration_completion = summary
                .reference_enumeration_completion
                .combine(&completion);
        }
        Ok(SelectedResolutionOperationOutcome::Native(summary))
    })
}

pub(crate) fn project_native_graph_definitions(
    operation: &dyn GraphStageOperation<'_>,
    edge_projector: &mut NativeReferenceEdgeBatchProjector<'_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
    projection_session: &ResolutionSession,
) -> Result<bool> {
    let Some(provenances) = operation.semantic_provenances(definitions, cancellation)? else {
        return Ok(false);
    };
    let mut source_definitions = Vec::new();
    for (&definition, provenance) in definitions.iter().zip(provenances) {
        if matches!(provenance, SelectedSemanticProvenance::FragmentLocal(_)) {
            source_definitions.push(definition);
        } else {
            edge_projector
                .catalog_mut()
                .insert_out_of_graph_declaration(definition);
            edge_projector.mark_projected(definition);
        }
    }
    if !source_definitions.is_empty() {
        match operation.project_native_definition_units(
            &source_definitions,
            cancellation,
            projection_session,
        )? {
            SelectedNativeDefinitions::Ready(definitions) => {
                for (semantic, definition) in definitions {
                    match definition {
                        SelectedNativeDefinition::Unit(unit) => edge_projector
                            .catalog_mut()
                            .insert_graph_declaration(semantic, unit)?,
                        SelectedNativeDefinition::Lexical(_)
                        | SelectedNativeDefinition::Intrinsic { .. }
                        | SelectedNativeDefinition::ExternalOwner { .. } => edge_projector
                            .catalog_mut()
                            .insert_out_of_graph_declaration(semantic),
                    }
                    edge_projector.mark_projected(semantic);
                }
            }
            SelectedNativeDefinitions::Unavailable => {
                for semantic in source_definitions {
                    match operation.project_native_definition_units(
                        std::slice::from_ref(&semantic),
                        cancellation,
                        projection_session,
                    )? {
                        SelectedNativeDefinitions::Ready(definitions) => {
                            for (semantic, definition) in definitions {
                                match definition {
                                    SelectedNativeDefinition::Unit(unit) => edge_projector
                                        .catalog_mut()
                                        .insert_graph_declaration(semantic, unit)?,
                                    SelectedNativeDefinition::Lexical(_)
                                    | SelectedNativeDefinition::Intrinsic { .. }
                                    | SelectedNativeDefinition::ExternalOwner { .. } => {
                                        edge_projector
                                            .catalog_mut()
                                            .insert_out_of_graph_declaration(semantic)
                                    }
                                }
                                edge_projector.mark_projected(semantic);
                            }
                        }
                        SelectedNativeDefinitions::Unavailable => {
                            edge_projector
                                .catalog_mut()
                                .insert_out_of_graph_declaration(semantic);
                            edge_projector.mark_projected(semantic);
                        }
                        SelectedNativeDefinitions::Cancelled => {
                            return Ok(false);
                        }
                    }
                }
            }
            SelectedNativeDefinitions::Cancelled => {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
    use brokk_bifrost_test_macros::hardwon;

    fn budget_exhausted_session(caller: &CancellationToken) -> ResolutionSession {
        let session = ResolutionSession::bounded(
            ReceiverAnalysisBudget {
                max_summary_expansions: 0,
                ..ReceiverAnalysisBudget::default()
            },
            Some(caller),
        );
        assert!(!session.summary_step(), "zero allowance must refuse");
        assert!(matches!(
            session.current_stop(),
            Some(BoundedResolution::Exceeded { .. })
        ));
        session
    }

    #[test]
    fn projection_refusal_budget_exceeded_with_live_caller() {
        let caller = CancellationToken::new();
        let session = budget_exhausted_session(&caller);
        assert_eq!(
            projection_refusal(&caller, &session),
            ProjectionRefusal::BudgetExceeded
        );
    }

    #[test]
    fn projection_refusal_caller_cancel_dominates_budget_stop() {
        let caller = CancellationToken::new();
        let session = budget_exhausted_session(&caller);
        caller.cancel();
        assert_eq!(
            projection_refusal(&caller, &session),
            ProjectionRefusal::Cancelled
        );
    }

    #[test]
    fn projection_refusal_without_budget_stop_stays_cancelled() {
        let caller = CancellationToken::new();
        let live_bounded =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&caller));
        assert_eq!(
            projection_refusal(&caller, &live_bounded),
            ProjectionRefusal::Cancelled
        );
        assert_eq!(
            projection_refusal(&caller, &ResolutionSession::unbounded()),
            ProjectionRefusal::Cancelled
        );
    }

    // ---- Kernel-level staging harness (fake operation/rules) ----
    //
    // Exercises stage_unit_reference_edges end to end through the real
    // kernel and projector: fake forward staging emits one batch after
    // charging the bounded session, then the definition-projection step
    // charges once more and is refused. This is the reachable shape of
    // "exhaustion during definition projection" at the kernel seam: the
    // store projection reports that refusal as `Cancelled`, and the
    // kernel must reclassify it from the session stop.

    use crate::analyzer::Language;
    use crate::analyzer::operation::stage::{
        GoForwardOperationContext, GoGraphFileContext, GoPackageStageUnit,
        JvmForwardOperationContext, JvmGraphFileContext, RustGraphDefinition,
    };
    use crate::analyzer::resolution::batch::{
        BatchCandidateOutcome, BatchCandidateRequest, BatchEndpointClassification, ReferenceSeed,
        ReferenceSeedBatch, ReverseReferenceSeedRequest, SeedReadAuthority,
    };
    use crate::analyzer::resolution::model::TypeTransferRule;
    use crate::analyzer::resolution::{
        BatchCandidateCompletionOutcome, CandidatePathIdentity, PartialPath,
    };
    use crate::analyzer::store::go_package_context::GoContextIdentity;
    use brokk_bifrost_core::analyzer::model::CodeUnit;
    use brokk_bifrost_resolution_api::graph_stage::GraphFileSkipReason;
    use brokk_bifrost_resolution_api::graph_stage::{GraphStageHelperTables, GraphStageReadScope};
    use brokk_bifrost_resolution_api::inventory::SelectedMountInventory;
    use brokk_bifrost_resolution_api::operation::stage::GraphStageWorkers;
    use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
        SelectedReceiverProofAnswer, SelectedReceiverProofQuestion,
    };
    use brokk_bifrost_store_api::Oid;
    use brokk_bifrost_store_api::error::Result as StoreResult;
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::Arc;

    fn kernel_mount() -> SelectedResolutionOperationMount {
        SelectedResolutionOperationMount {
            ordinal: SelectedResolutionMountOrdinal::new(0),
            storage_language: "ruby".to_owned(),
            persisted_relative_path: "fixture.rb".to_owned(),
            semantic_language: Language::Ruby,
            fragment: BindingFragmentId::at_ordinal(0),
        }
    }

    fn kernel_empty_context() -> SelectedResolutionContextSet {
        SelectedResolutionContextSet::new(SelectedContextIdentities::new(), Vec::new(), 1, &|_| {
            Ok(None)
        })
        .unwrap()
    }

    fn kernel_batch(fragment: BindingFragmentId, target: SemanticId) -> FactReferenceBatchAnswer {
        let answer = FactResolutionAnswer {
            query_obligations: QueryObligations::empty(),
            site_metadata: None,
            callable_receiver_dispositions: Box::new([]),
            callable_candidate_applicability: Box::new([]),
            call_target_boundary: ResolutionCompletion::Complete,
            application_completion: None,
            external_argument_reasons: Box::new([]),
            external_call_binding_reasons: Box::new([]),
            external_constructor_hierarchy_reasons: Box::new([]),
            member_owners: Box::new([]),
            member_rejections: Box::new([]),
            model_member_selection: None,
            absent_member: None,
            type_bound_receiver: false,
            external_unindexed_receiver: false,
            untyped_receiver: false,
            observed_type_identity: None,
            binding: ResolutionAnswer::new([target], [], ResolutionCompletion::Complete),
            root_projections: Box::new([]),
            projected_frontiers: Box::new([]),
            projected_type_shapes: None,
            completion: ResolutionCompletion::Complete,
        };
        FactReferenceBatchAnswer {
            fragment,
            answers: Box::new([FactBatchedReferenceAnswer {
                dispatch_extensibility: None,
                reference: SemanticId::for_test(b"kernel-projection-reference"),
                answer,
                scoped_withheld_targets: None,
            }]),
            completion: ResolutionCompletion::Complete,
        }
    }

    struct KernelFakeMounts;

    impl brokk_bifrost_resolution_api::operation::SelectedMountLookup for KernelFakeMounts {
        fn mount_count(&self) -> usize {
            1
        }
        fn mounts(&self) -> Result<Vec<SelectedResolutionOperationMount>> {
            Ok(vec![kernel_mount()])
        }
        fn mount_by_ordinal(
            &self,
            _ordinal: SelectedResolutionMountOrdinal,
        ) -> Result<SelectedResolutionOperationMount> {
            Ok(kernel_mount())
        }
        fn mount_for_fragment(
            &self,
            _fragment: BindingFragmentId,
        ) -> Result<Option<SelectedResolutionOperationMount>> {
            Ok(Some(kernel_mount()))
        }
        fn blob_for_path(&self, _storage: &str, _path: &str) -> Result<Option<i64>> {
            Ok(None)
        }
        fn blob_oid_for_path(&self, _storage: &str, _path: &str) -> Result<Option<Oid>> {
            Ok(None)
        }
        fn path_selected(&self, _storage: &str, _path: &str) -> Result<bool> {
            Ok(true)
        }
        fn mount_for_path(
            &self,
            _storage: &str,
            _path: &str,
        ) -> Result<Option<SelectedResolutionOperationMount>> {
            Ok(Some(kernel_mount()))
        }
    }

    pub(crate) struct KernelFakeLexical;

    impl BatchResolutionFragmentSource for KernelFakeLexical {
        fn jvm_selected_root_presence(
            &self,
            _root_fqn: &str,
            _cancellation: &CancellationToken,
        ) -> Result<JvmSelectedRootPresence> {
            Ok(JvmSelectedRootPresence::NotReady)
        }
        fn selection_authority(&self) -> Option<SeedReadAuthority> {
            None
        }
        fn reference_seed(
            &self,
            _: ResolutionQuery,
            _: &CancellationToken,
        ) -> Result<Option<ReferenceSeed>> {
            unreachable!()
        }
        fn lookup_definition_node(
            &self,
            _: SemanticId,
            _: &CancellationToken,
        ) -> Result<Option<BindingNodeId>> {
            unreachable!()
        }
        fn issue_reverse_reference_seeds(
            &self,
            _: &[ReverseReferenceSeedRequest],
            _: &CancellationToken,
        ) -> Result<Vec<ReferenceSeed>> {
            unreachable!()
        }
        fn visit_reference_seed_batches(
            &self,
            _: usize,
            _: &CancellationToken,
            _: &mut dyn FnMut(&ReferenceSeedBatch) -> Result<bool>,
        ) -> Result<ResolutionCompletion> {
            unreachable!()
        }
        fn classify_endpoint_nodes(
            &self,
            _: &[BindingNodeId],
            _: &CancellationToken,
        ) -> Result<Vec<BatchEndpointClassification>> {
            unreachable!()
        }
        fn match_forward_candidates(
            &self,
            _: &[BatchCandidateRequest],
            _: &CancellationToken,
        ) -> Result<BatchCandidateOutcome> {
            unreachable!()
        }
        fn match_reverse_candidates(
            &self,
            _: &[BatchCandidateRequest],
            _: &CancellationToken,
        ) -> Result<BatchCandidateOutcome> {
            unreachable!()
        }
        fn visit_reverse_candidate_match_pages(
            &self,
            _: &[BatchCandidateRequest],
            _: &CancellationToken,
            _: &mut dyn FnMut(&[BatchCandidateMatch]) -> Result<bool>,
        ) -> Result<BatchCandidateCompletionOutcome> {
            unreachable!()
        }
        fn hydrate_candidate_paths(
            &self,
            _: &[CandidatePathIdentity],
            _: &CancellationToken,
        ) -> Result<Vec<(CandidatePathIdentity, PartialPath)>> {
            unreachable!()
        }
        fn visit_type_transfer_rules(
            &self,
            _: SemanticId,
            _: &CancellationToken,
            _: &mut dyn FnMut(&TypeTransferRule) -> Result<bool>,
        ) -> Result<ResolutionCompletion> {
            unreachable!()
        }
    }

    pub(crate) struct KernelFakeTyped;

    #[allow(unused_variables)]
    impl SelectedTypedFactSource for KernelFakeTyped {
        fn implicit_appended_base(
            &self,
            owner: SemanticId,
            written_targets: &[SemanticId],
            cancellation: &CancellationToken,
        ) -> StoreResult<Option<ImplicitAppendedBase>> {
            unimplemented!()
        }
        fn hierarchy_terminal_nodes(
            &self,
            gaps: &[SelectedGapReasonProvenance],
            cancellation: &CancellationToken,
        ) -> StoreResult<Option<Vec<(SemanticId, BindingNodeId)>>> {
            unimplemented!()
        }
        fn visit_selected_fragment_pages(
            &self,
            cancellation: &CancellationToken,
            visitor: &mut FactPageVisitor<'_, BindingFragmentId>,
        ) -> StoreResult<FactReadOutcome> {
            unimplemented!()
        }
        fn read_selected_reverse_inventory_completion(
            &self,
            cancellation: &CancellationToken,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_rust_reference_context_pages(
            &self,
            references: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredRustReferenceContext>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_rust_declaration_authority_pages(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredRustDeclarationAuthority>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_typed_frontier_pages(
            &self,
            slots: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypedFrontier>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_type_identity_observation_pages_for_references(
            &self,
            references: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypedFrontier>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_type_frontier_completion_pages(
            &self,
            frontiers: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypeFrontierCompletion>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_type_transfer_pages_from_sources(
            &self,
            source_slots: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeTransfer>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_type_transfer_pages_to_targets(
            &self,
            target_slots: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeTransfer>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_binary_operation_pages_for_outputs(
            &self,
            outputs: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBinaryOperation>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_type_production_pages_for_outputs(
            &self,
            outputs: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeProduction>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_type_component_pages_for_containers(
            &self,
            containers: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeComponent>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_declared_type_argument_pages_for_owners(
            &self,
            owners: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeclaredTypeArgument>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_type_argument_pages_for_applications(
            &self,
            applications: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeArgument>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_generic_type_alias_parameter_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredGenericTypeAliasParameter>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_generic_formal_pages_for_owners(
            &self,
            owners: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredGenericFormal>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_generic_formal_default_pages_for_owners(
            &self,
            owners: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredGenericFormalDefault>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_underlying_type_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredUnderlyingType>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_intrinsic_seed_pages_for_slots(
            &self,
            slots: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredIntrinsicSeed>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_intrinsic_seed_pages_for_type_identities(
            &self,
            type_identities: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredIntrinsicSeed>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_intrinsic_type_descriptor_pages_for_type_identities(
            &self,
            type_identities: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredIntrinsicTypeDescriptor>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_binding_projection_pages_for_references(
            &self,
            references: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBindingProjection>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_binding_projection_pages_for_outputs(
            &self,
            output_slots: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBindingProjection>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_qualified_route_pages_for_references(
            &self,
            references: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_qualified_route_pages_for_slot_lookups(
            &self,
            requests: TypedFactRequest<'_, QualifiedRouteSlotLookup>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_qualified_route_pages_for_qualifier_slots(
            &self,
            qualifier_slots: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_qualified_route_pages_for_lookups(
            &self,
            lookups: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_qualified_route_pages_for_gap_reasons(
            &self,
            reasons: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_qualified_route_inventory_pages(
            &self,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_declaration_type_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredDeclarationTypeProperty>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_declaration_type_pages_for_slots(
            &self,
            slots: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredDeclarationTypeProperty>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_declaration_visibility_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredDeclarationVisibilityProperty>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_member_scope_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberScopeProperty>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_member_scope_pages_for_heads(
            &self,
            heads: TypedFactRequest<'_, BindingNodeId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberScopeProperty>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_member_owner_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberOwnerProperty>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_member_owner_pages_for_owners(
            &self,
            owner_definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberOwnerProperty>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_deferred_member_owner_pages_for_lookup_names(
            &self,
            lookups: TypedFactRequest<'_, DeferredMemberOwnerLookupName>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeferredMemberOwner>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_construction_requirement_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredConstructionRequirementProperty>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_supertype_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_supertype_pages_for_references(
            &self,
            references: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_supertype_pages_for_frontiers(
            &self,
            frontiers: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_definition_property_gap_pages_for_reasons(
            &self,
            reasons: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDefinitionPropertyGap>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_definition_property_gap_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDefinitionPropertyGap>>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_call_applicability_pages_for_callee_references(
            &self,
            callee_references: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredCallApplicabilityObligation>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_call_applicability_pages_for_gap_reasons(
            &self,
            reasons: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredCallApplicabilityObligation>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_callable_signature_pages_for_definitions(
            &self,
            definitions: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<
                '_,
                SelectedTypedRow<LoweredCallableSignatureProperty>,
            >,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
        fn visit_gap_reason_provenance_pages_for_reasons(
            &self,
            reasons: TypedFactRequest<'_, SemanticId>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, SelectedGapReasonProvenance>,
        ) -> StoreResult<TypedFactReadOutcome> {
            unimplemented!()
        }
    }

    pub(crate) struct KernelFakeBlueprint {
        boundary_nodes: Vec<BindingNodeId>,
        gap_identities: std::collections::BTreeSet<SemanticId>,
        shared: Vec<ResolutionSemanticIdentity>,
        local: Vec<(BindingFragmentId, ResolutionSemanticIdentity)>,
        completion: ResolutionCompletion,
    }

    impl KernelFakeBlueprint {
        pub(crate) fn new() -> Self {
            Self {
                boundary_nodes: Vec::new(),
                gap_identities: std::collections::BTreeSet::new(),
                shared: Vec::new(),
                local: Vec::new(),
                completion: ResolutionCompletion::Complete,
            }
        }
    }

    impl SelectedFactResolutionBlueprintApi for KernelFakeBlueprint {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn context_token(&self) -> SelectedContextPathToken {
            SelectedContextPathToken::new(1)
        }
        fn boundary_nodes(&self) -> &[BindingNodeId] {
            &self.boundary_nodes
        }
        fn context_owned_gap_identities(&self) -> &std::collections::BTreeSet<SemanticId> {
            &self.gap_identities
        }
        fn context_owned_semantic_digest(
            &self,
            _semantic: SemanticId,
        ) -> brokk_bifrost_store_api::error::Result<[u8; 32]> {
            Ok([0; 32])
        }
        fn shared_semantic_identities(&self) -> &[ResolutionSemanticIdentity] {
            &self.shared
        }
        fn fragment_local_semantic_identities(
            &self,
        ) -> &[(BindingFragmentId, ResolutionSemanticIdentity)] {
            &self.local
        }
        fn contextual_reverse_inventory_completion(&self) -> &ResolutionCompletion {
            &self.completion
        }
    }

    pub(crate) struct KernelFakeOperation {
        mounts: KernelFakeMounts,
        identities: SelectedContextIdentities,
        pub(crate) jvm_stage_calls: std::cell::Cell<usize>,
        pub(crate) exhaust_on_jvm_call: Option<usize>,
    }

    impl KernelFakeOperation {
        pub(crate) fn new() -> Self {
            Self {
                mounts: KernelFakeMounts,
                identities: SelectedContextIdentities::new(),
                jvm_stage_calls: std::cell::Cell::new(0),
                exhaust_on_jvm_call: None,
            }
        }
    }

    impl SelectedOperation<'static> for KernelFakeOperation {
        fn inventory(&self) -> &dyn SelectedMountInventory {
            unimplemented!()
        }
        fn inventory_handle(&self) -> Rc<dyn SelectedMountInventory + 'static> {
            unimplemented!()
        }
        fn context_identities(&self) -> &SelectedContextIdentities {
            &self.identities
        }
        fn mount_table(&self) -> &dyn brokk_bifrost_resolution_api::operation::SelectedMountLookup {
            &self.mounts
        }
        fn empty_contexts(
            &self,
            _reverse_inventory_completion: &ResolutionCompletion,
        ) -> Result<SelectedResolutionContextSet> {
            Ok(kernel_empty_context())
        }
        fn prepare_context(
            &self,
            context: SelectedResolutionContextSet,
            cancellation: &CancellationToken,
            _metrics: &SelectedResolutionContextMetrics,
        ) -> Result<SelectedResolutionContextValidationOutcome> {
            context.validate_exact_mounts(
                1,
                &|_fragment| Ok(Some((SelectedResolutionMountOrdinal::new(0), Language::Go))),
                cancellation,
            )
        }
        fn collect_blueprint(
            &self,
            _context: SelectedResolutionContextInputs,
            _cancellation: &CancellationToken,
        ) -> Result<SelectedFactOperationBlueprintConstruction> {
            Ok(SelectedFactOperationBlueprintConstruction::Ready(Arc::new(
                KernelFakeBlueprint::new(),
            )))
        }
        fn lexical_source(&self) -> Box<dyn BatchResolutionFragmentSource + '_> {
            Box::new(KernelFakeLexical)
        }
        fn typed_source(&self) -> Box<dyn SelectedTypedFactSource + '_> {
            Box::new(KernelFakeTyped)
        }
        fn selected_normalized_direct_parents(
            &self,
            _target: &CodeUnit,
            _cancellation: &CancellationToken,
            _session: &ResolutionSession,
        ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<NormalizedDirectParents>>>
        {
            unimplemented!()
        }
        fn finish_native_status(
            &mut self,
            _completion: &ResolutionCompletion,
            _cancellation: &CancellationToken,
        ) -> Result<SelectedResolutionOperationOutcome<()>> {
            unimplemented!()
        }
        fn read_selected_receiver_proof(
            &self,
            _question: &SelectedReceiverProofQuestion,
            _cancellation: &CancellationToken,
        ) -> Result<Option<SelectedReceiverProofAnswer>> {
            unimplemented!()
        }
        fn diagnostic_definitions(
            &self,
            _definitions: &[SemanticId],
            _cancellation: &CancellationToken,
        ) -> Result<Option<Vec<SelectedDiagnosticIdentity>>> {
            unimplemented!()
        }
        fn selected_hierarchy_definition(
            &self,
            _target: &CodeUnit,
            _cancellation: &CancellationToken,
            _session: &ResolutionSession,
        ) -> Result<LocatedSemantic> {
            unimplemented!()
        }
        fn selected_hierarchy_definition_units(
            &self,
            _definitions: &[SemanticId],
            _cancellation: &CancellationToken,
            _session: &ResolutionSession,
        ) -> Result<SelectedNativeDefinitions> {
            unimplemented!()
        }
        fn resolve_native_type_site_bounded(
            self: Box<Self>,
            _context: SelectedResolutionContextSet,
            _locator: &SelectedSemanticLocator,
            _budget: ReceiverAnalysisBudget,
            _cancellation: &CancellationToken,
            _context_metrics: &mut SelectedResolutionContextMetrics,
        ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
            unimplemented!()
        }
        fn resolve_native_reference_units_bounded_with_import_gap(
            self: Box<Self>,
            _context: SelectedResolutionContextSet,
            _locator: &SelectedSemanticLocator,
            _budget: ReceiverAnalysisBudget,
            _cancellation: &CancellationToken,
            _context_metrics: &mut SelectedResolutionContextMetrics,
            _selected_import_gap: Option<(SemanticId, SemanticId)>,
        ) -> Result<BoundedResolution<NativeReferenceUnitsOutcome>> {
            unimplemented!()
        }
        fn declaration_at_range_bounded_callback(
            &mut self,
            _locator: &SelectedSemanticLocator,
            _budget: ReceiverAnalysisBudget,
            _cancellation: &CancellationToken,
            _project: &mut DeclarationProjection<'_, 'static>,
        ) -> Result<Option<BoundedResolution<SelectedResolutionOperationOutcome<()>>>> {
            unimplemented!()
        }
        fn root_presence_read_handle(&self) -> JvmRootPresenceReadHandle {
            unimplemented!()
        }
        fn consumed_root_presence(&self) -> ConsumedJvmRootPresence {
            unimplemented!()
        }
        fn file_context_peer_memo_scope(&self) -> Box<dyn OperationScope + '_> {
            unimplemented!()
        }
        fn begin_graph_stage(&self) -> Result<Box<dyn GraphStageReadScope + '_>> {
            unimplemented!()
        }
    }

    impl GraphStageOperation<'static> for KernelFakeOperation {
        fn publish_graph_context(
            &self,
            _context: SelectedResolutionContextInputs,
            _cancellation: &CancellationToken,
            _session: &ResolutionSession,
        ) -> Result<Option<SelectedFactResolutionBlueprintHandle>> {
            Ok(Some(Arc::new(KernelFakeBlueprint::new())))
        }
        fn publish_jvm_graph_context(
            &self,
            _context: SelectedResolutionContextInputs,
            _cancellation: &CancellationToken,
            _session: &ResolutionSession,
        ) -> Result<Option<SelectedFactResolutionBlueprintHandle>> {
            unimplemented!()
        }
        fn forward_lexical_source<'a>(
            &'a self,
            _fragments: &'a HashSet<BindingFragmentId>,
        ) -> Box<dyn BatchResolutionFragmentSource + 'a> {
            Box::new(KernelFakeLexical)
        }
        fn forward_lexical_source_for_starts<'a>(
            &'a self,
            _fragments: &'a HashSet<BindingFragmentId>,
            _starts: &'a [std::ops::Range<usize>],
        ) -> Box<dyn BatchResolutionFragmentSource + 'a> {
            unimplemented!()
        }
        fn reference_projection_facts(
            &self,
            _batch: &FactReferenceBatchAnswer,
            _cancellation: &CancellationToken,
        ) -> Result<Vec<(SemanticId, String, FactReferenceSiteMetadata)>> {
            Ok(Vec::new())
        }
        fn binding_declaration_projection_facts(
            &self,
            _batch: &FactReferenceBatchAnswer,
            _cancellation: &CancellationToken,
        ) -> Result<Vec<(SemanticId, SemanticId)>> {
            Ok(Vec::new())
        }
        fn semantic_provenances(
            &self,
            _definitions: &[SemanticId],
            _cancellation: &CancellationToken,
        ) -> Result<Option<Vec<SelectedSemanticProvenance>>> {
            unimplemented!()
        }
        fn project_native_definition_units(
            &self,
            _definitions: &[SemanticId],
            _cancellation: &CancellationToken,
            _session: &ResolutionSession,
        ) -> Result<SelectedNativeDefinitions> {
            unimplemented!()
        }
        fn graph_stage_workers(&self) -> Box<dyn GraphStageWorkers + '_> {
            unimplemented!()
        }
        fn file_context_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_> {
            unimplemented!()
        }
        fn initialize_go_base_profile(&self, _base: &[u8; 32]) {
            unimplemented!()
        }
        fn go_context_for_file(
            &self,
            _base: &[u8; 32],
            _path: &str,
        ) -> Result<Option<GoContextIdentity>> {
            unimplemented!()
        }
        fn go_package_stage_unit_for_path(
            &self,
            _context_id: i64,
            _path: &str,
            _cancellation: &CancellationToken,
        ) -> Result<Option<GoPackageStageUnit>> {
            unimplemented!()
        }
        fn go_graph_file_exclusion_for_domain(
            &self,
            _base: &[u8; 32],
            _path: &str,
            _placement_context: Option<i64>,
            _module_dir: Option<&Path>,
            _module_path: Option<&str>,
            _cancellation: &CancellationToken,
        ) -> Result<GraphFileSkipReason> {
            unimplemented!()
        }
        fn go_graph_file_context(
            &self,
            _context_id: i64,
            _path: &str,
            _source_role: &str,
            _cancellation: &CancellationToken,
        ) -> Result<GoGraphFileContext> {
            unimplemented!()
        }
        fn bound_go_context_publications(&self) -> Vec<GoContextIdentity> {
            unimplemented!()
        }
        fn stage_go_reference_batches(
            &self,
            _context: GoForwardOperationContext<'_>,
            _maximum_batch_size: usize,
            _stager: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
        ) -> Result<FactResolutionBatchSummary> {
            unimplemented!()
        }
        fn jvm_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_> {
            unimplemented!()
        }
        fn jvm_graph_file_context(
            &self,
            _source_language: Language,
            _caller_path: &str,
            _cancellation: &CancellationToken,
        ) -> Result<JvmGraphFileContext> {
            unimplemented!()
        }
        fn stage_jvm_reference_batches(
            &self,
            context: JvmForwardOperationContext<'_>,
            _maximum_batch_size: usize,
            _sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
        ) -> Result<FactResolutionBatchSummary> {
            let calls = self.jvm_stage_calls.get() + 1;
            self.jvm_stage_calls.set(calls);
            let mut summary = FactResolutionBatchSummary::empty();
            summary.reference_count = 1;
            summary.batch_count = 1;
            if self.exhaust_on_jvm_call == Some(calls) {
                while context.session.summary_step() {}
                let completion =
                    ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]);
                summary.completion = completion.clone();
                summary.reference_enumeration_completion = completion;
            }
            Ok(summary)
        }
        fn stage_python_reference_batches(
            &self,
            _environment: &PythonSelectedEnvironment,
            _blueprint: &dyn SelectedFactResolutionBlueprintApi,
            _fragments: &HashSet<BindingFragmentId>,
            _session: &ResolutionSession,
            _cancellation: &CancellationToken,
            _maximum_batch_size: usize,
            _sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
        ) -> Result<FactResolutionBatchSummary> {
            unimplemented!()
        }
        fn rust_crate_keys_for_files(
            &self,
            _files: &[&Path],
            _cancellation: &CancellationToken,
        ) -> Result<Vec<[u8; 32]>> {
            unimplemented!()
        }
        fn rust_crate_member_paths(
            &self,
            _crate_key: [u8; 32],
            _cancellation: &CancellationToken,
        ) -> Result<Vec<String>> {
            unimplemented!()
        }
        fn rust_graph_stage_tables(&self) -> Box<dyn GraphStageHelperTables + '_> {
            unimplemented!()
        }
        fn prepare_rust_unit_macro_overlay_and_context(
            &self,
            _crate_keys: Vec<[u8; 32]>,
            _files: &[ProjectFile],
            _cancellation: &CancellationToken,
        ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionContextSet>> {
            unimplemented!()
        }
        fn enter_rust_forward_crate_scope(
            &self,
            _crate_keys: &[[u8; 32]],
            _cancellation: &CancellationToken,
        ) -> Result<Box<dyn OperationScope + '_>> {
            unimplemented!()
        }
        fn project_rust_graph_definitions(
            &self,
            _crate_keys: &[[u8; 32]],
            _definitions: &[SemanticId],
            _cancellation: &CancellationToken,
            _session: &ResolutionSession,
        ) -> Result<Option<Vec<(SemanticId, RustGraphDefinition)>>> {
            unimplemented!()
        }
        fn stage_rust_workspace_reference_batches(
            &self,
            _crate_keys: &[[u8; 32]],
            _blueprint: &dyn SelectedFactResolutionBlueprintApi,
            _lexical: &dyn BatchResolutionFragmentSource,
            _typed: &dyn SelectedTypedFactSource,
            _cancellation: &CancellationToken,
            _maximum_batch_size: usize,
            _sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
        ) -> Result<FactResolutionBatchSummary> {
            unimplemented!()
        }
    }

    struct KernelFakeRules {
        context: Option<SelectedResolutionContextSet>,
        batch: FactReferenceBatchAnswer,
        forward_charges: usize,
        forward_cancel: Option<KernelForwardCancel>,
    }

    #[derive(Clone, Copy)]
    enum KernelForwardCancel {
        /// A bounded session's forward staging exhausts its budget and reports
        /// the stop as `Cancelled` in the incomplete summary.
        BudgetExhausted,
        /// A selected-read cancellation occurs after a batch is staged while
        /// the caller token stays live.
        SelectedRead,
    }

    impl GraphUnitRules for KernelFakeRules {
        fn storage_language(&self) -> &'static str {
            "ruby"
        }
        fn prepare_file_context(
            &mut self,
            _operation: &dyn GraphStageOperation<'_>,
            _path: &str,
            _cancellation: &CancellationToken,
        ) -> Result<SelectedResolutionOperationOutcome<Option<SelectedResolutionContextSet>>>
        {
            Ok(SelectedResolutionOperationOutcome::Native(Some(
                self.context.take().expect("one prepared context"),
            )))
        }
        fn publish_context(
            &self,
            _operation: &dyn GraphStageOperation<'_>,
            _context: SelectedResolutionContextInputs,
            _cancellation: &CancellationToken,
            _session: &ResolutionSession,
        ) -> Result<Option<SelectedFactResolutionBlueprintHandle>> {
            Ok(Some(Arc::new(KernelFakeBlueprint::new())))
        }
        #[allow(clippy::too_many_arguments)]
        fn stage_unit_batches(
            &self,
            _operation: &dyn GraphStageOperation<'_>,
            _blueprint: &dyn SelectedFactResolutionBlueprintApi,
            _files: &[GraphUnitFile<'_>],
            _lexical: &dyn BatchResolutionFragmentSource,
            _typed: &dyn SelectedTypedFactSource,
            session: &ResolutionSession,
            _cancellation: &CancellationToken,
            _maximum_batch_size: usize,
            sink: &mut dyn FnMut(&FactReferenceBatchAnswer) -> Result<()>,
        ) -> Result<FactResolutionBatchSummary> {
            let mut summary = FactResolutionBatchSummary::empty();
            match self.forward_cancel {
                None => {
                    for _ in 0..self.forward_charges {
                        assert!(session.summary_step(), "forward charge within budget");
                    }
                    sink(&self.batch)?;
                    summary.reference_count = 1;
                    summary.batch_count = 1;
                }
                Some(KernelForwardCancel::BudgetExhausted) => {
                    assert!(!session.summary_step(), "zero allowance must refuse");
                    let completion =
                        ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]);
                    summary.completion = completion.clone();
                    summary.reference_enumeration_completion = completion;
                }
                Some(KernelForwardCancel::SelectedRead) => {
                    sink(&self.batch)?;
                    summary.reference_count = 1;
                    summary.batch_count = 1;
                    let completion =
                        ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]);
                    summary.completion = completion.clone();
                    summary.reference_enumeration_completion = completion;
                }
            }
            Ok(summary)
        }
    }

    fn run_kernel_case(
        budget: Option<ReceiverAnalysisBudget>,
        forward_charges: usize,
        forward_cancel: Option<KernelForwardCancel>,
        cancel_in_projection: bool,
    ) -> (
        SelectedResolutionOperationOutcome<FactResolutionBatchSummary>,
        bool,
        bool,
    ) {
        let _epoch = brokk_bifrost_core::analyzer::project::IsolatedInputEpochForTest::new();
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = crate::inline_project::InlineTestProject::with_language(
            crate::analyzer::test_support::pinned_view_fixture::FIXTURE_LANGUAGE,
        )
        .file("fixture.rb", "def fixture; end\n")
        .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        crate::test_support::ensure_analyzer_resolution(analyzer);
        let file = project.file("fixture.rb");
        let target = SemanticId::for_test(b"kernel-projection-target");
        let operation = KernelFakeOperation::new();
        let mut rules = KernelFakeRules {
            context: Some(kernel_empty_context()),
            batch: kernel_batch(BindingFragmentId::at_ordinal(0), target),
            forward_charges,
            forward_cancel,
        };
        let mut projector = NativeReferenceEdgeBatchProjector::new(analyzer);
        let cancellation = CancellationToken::new();
        let projection_cancellation = cancellation.clone();
        let mut staged = false;
        let outcome = stage_unit_reference_edges(
            &operation,
            &mut rules,
            std::slice::from_ref(&file),
            1,
            budget,
            &cancellation,
            &mut SelectedResolutionContextMetrics,
            &mut projector,
            |projector, definitions, session| {
                assert_eq!(definitions, &[target]);
                if cancel_in_projection {
                    projection_cancellation.cancel();
                    return Ok(false);
                }
                if !session.summary_step() {
                    return Ok(false);
                }
                for definition in definitions {
                    projector
                        .catalog_mut()
                        .insert_out_of_graph_declaration(*definition);
                    projector.mark_projected(*definition);
                }
                Ok(true)
            },
            |_file, _batch, _projected, _projector| {
                staged = true;
                Ok(true)
            },
        )
        .unwrap();
        (outcome, staged, cancellation.is_cancelled())
    }

    #[test]
    fn kernel_projection_budget_refusal_stays_native_incomplete() {
        let budget = ReceiverAnalysisBudget {
            max_summary_expansions: 2,
            ..ReceiverAnalysisBudget::default()
        };
        let (outcome, staged, caller_cancelled) = run_kernel_case(Some(budget), 2, None, false);
        assert!(!staged, "refused batch must be omitted from staging");
        assert!(!caller_cancelled, "{caller_cancelled:?}");
        let SelectedResolutionOperationOutcome::Native(summary) = outcome else {
            panic!("budget projection refusal must stay Native");
        };
        let completion = format!("{:?}", summary.completion);
        assert!(
            completion.starts_with("Incomplete(") && completion.contains("ReceiverBudgetExhausted"),
            "{completion}"
        );
        let enumeration = format!("{:?}", summary.reference_enumeration_completion);
        assert!(
            enumeration.starts_with("Incomplete(")
                && enumeration.contains("ReceiverBudgetExhausted"),
            "{enumeration}"
        );
        assert_eq!(summary.reference_count, 1);
    }

    #[test]
    fn kernel_projection_caller_cancel_yields_cancelled() {
        let (outcome, staged, caller_cancelled) =
            run_kernel_case(Some(ReceiverAnalysisBudget::default()), 0, None, true);
        assert!(caller_cancelled, "{caller_cancelled:?}");
        assert!(!staged, "{staged:?}");
        assert!(
            matches!(outcome, SelectedResolutionOperationOutcome::Cancelled(_)),
            "real caller cancellation must yield Cancelled"
        );
    }

    #[test]
    #[hardwon(
        "1ce9851fce69: JVM bounded-session budget exhaustion reports Cancelled in its incomplete summary but must stay a Native outcome"
    )]
    fn kernel_budget_exhaustion_summary_stays_native_while_selected_read_cancel_is_cancelled() {
        let (budget_outcome, budget_staged, budget_caller_cancelled) = run_kernel_case(
            Some(ReceiverAnalysisBudget {
                max_summary_expansions: 0,
                ..ReceiverAnalysisBudget::default()
            }),
            0,
            Some(KernelForwardCancel::BudgetExhausted),
            false,
        );
        assert!(!budget_staged, "forward-stopped budget stages no batch");
        assert!(!budget_caller_cancelled, "{budget_caller_cancelled:?}");
        let SelectedResolutionOperationOutcome::Native(summary) = budget_outcome else {
            panic!("bounded unit budget exhaustion must stay Native");
        };
        for completion in [
            &summary.completion,
            &summary.reference_enumeration_completion,
        ] {
            let rendered = format!("{completion:?}");
            assert!(
                rendered.starts_with("Incomplete(") && rendered.contains("Cancelled"),
                "{rendered}"
            );
        }

        let (selected_read_outcome, selected_read_staged, selected_read_caller_cancelled) =
            run_kernel_case(None, 0, Some(KernelForwardCancel::SelectedRead), false);
        assert!(
            selected_read_staged,
            "selected-read cancellation follows a staged batch"
        );
        assert!(
            !selected_read_caller_cancelled,
            "{selected_read_caller_cancelled:?}"
        );
        assert!(
            matches!(
                selected_read_outcome,
                SelectedResolutionOperationOutcome::Cancelled(_)
            ),
            "selected-read cancellation with a live caller must yield Cancelled"
        );
    }
}
