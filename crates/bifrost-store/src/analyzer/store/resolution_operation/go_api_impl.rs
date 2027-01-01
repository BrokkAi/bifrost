//! Forward Go capability calls to the selected store operation.
use super::*;
use brokk_bifrost_core::analyzer::reuse_verdict::Judged;
use brokk_bifrost_resolution::operation::go::*;

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
impl<'store, 'input> GoSelectedOperation<'input> for SelectedResolutionOperation<'store, 'input> {
    #[cfg(any(test, feature = "test-support"))]
    fn resolve_go_assignment_value_bounded(
        &mut self,
        prepared: GoPreparedImportContext,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<
        BoundedResolution<
            brokk_bifrost_resolution::operation::native::NativeAssignmentValueOutcome,
        >,
    > {
        SelectedResolutionOperation::resolve_go_assignment_value_bounded(
            self,
            prepared,
            locator,
            budget,
            cancellation,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    fn go_request_derived_state_empty_for_test(&self) -> bool {
        SelectedResolutionOperation::go_request_derived_state_empty_for_test(self)
    }
    #[cfg(any(test, feature = "test-support"))]
    fn assert_go_demand_deadline_at_preparation_boundary_for_test(
        &self,
        context_id: i64,
        caller_path: &str,
    ) -> Result<()> {
        SelectedResolutionOperation::assert_go_demand_deadline_at_preparation_boundary_for_test(
            self,
            context_id,
            caller_path,
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    fn captured_input_for_test(&self) -> CapturedSelectedResolutionInput<'input> {
        self.worker_input().clone()
    }
    fn go_point_reference_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        SelectedResolutionOperation::go_point_reference_at(
            self,
            caller_path,
            start_byte,
            end_byte,
            cancellation,
        )
    }
    fn go_point_call_reference_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        SelectedResolutionOperation::go_point_call_reference_at(
            self,
            caller_path,
            start_byte,
            end_byte,
            cancellation,
        )
    }
    fn go_point_expression_value_slot_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        SelectedResolutionOperation::go_point_expression_value_slot_at(
            self,
            caller_path,
            start_byte,
            end_byte,
            cancellation,
        )
    }
    fn go_selected_callable_result_types(
        &self,
        member: &crate::analyzer::semantic_model::overlay::ModelSymbolRef,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            Vec<Option<crate::analyzer::resolution::CanonicalTypeIdentity>>,
            usize,
        )>,
    > {
        SelectedResolutionOperation::go_selected_callable_result_types(self, member, cancellation)
    }
    fn go_point_callable_result_slot(
        &self,
        caller_path: &str,
        reference: SemanticId,
        result_ordinal: u32,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        SelectedResolutionOperation::go_point_callable_result_slot(
            self,
            caller_path,
            reference,
            result_ordinal,
            cancellation,
        )
    }
    fn go_point_callable_result_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>> {
        SelectedResolutionOperation::go_point_callable_result_anchor(
            self,
            context_id,
            caller_path,
            reference,
            cancellation,
        )
    }
    fn go_point_type_name(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        SelectedResolutionOperation::go_point_type_name(self, identity, cancellation)
    }
    fn go_point_receiver_slot(
        &self,
        context_id: i64,
        caller_path: &str,
        focus_start_byte: usize,
        focus_end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        SelectedResolutionOperation::go_point_receiver_slot(
            self,
            context_id,
            caller_path,
            focus_start_byte,
            focus_end_byte,
            cancellation,
        )
    }
    fn go_point_receiver_type_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        anchor_kind: u8,
        owner_type_name: &str,
        anchor_name: &str,
        member_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>> {
        SelectedResolutionOperation::go_point_receiver_type_anchor(
            self,
            context_id,
            caller_path,
            anchor_kind,
            owner_type_name,
            anchor_name,
            member_name,
            cancellation,
        )
    }
    fn go_point_spelled_receiver_type_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        anchor_kind: u8,
        owner_type_name: &str,
        type_start_byte: usize,
        type_end_byte: usize,
        anchor_name: &str,
        member_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>> {
        SelectedResolutionOperation::go_point_spelled_receiver_type_anchor(
            self,
            context_id,
            caller_path,
            anchor_kind,
            owner_type_name,
            type_start_byte,
            type_end_byte,
            anchor_name,
            member_name,
            cancellation,
        )
    }
    fn go_point_binding_type_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        declaration_start_byte: usize,
        declaration_end_byte: usize,
        member_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>> {
        SelectedResolutionOperation::go_point_binding_type_anchor(
            self,
            context_id,
            caller_path,
            declaration_start_byte,
            declaration_end_byte,
            member_name,
            cancellation,
        )
    }
    fn resolve_go_receiver_anchor_member(
        &self,
        context_id: i64,
        package_id: i64,
        source_role: &str,
        anchor: &GoReceiverTypeAnchor,
        cancellation: &CancellationToken,
    ) -> Result<GoReceiverAnchorMember> {
        SelectedResolutionOperation::resolve_go_receiver_anchor_member(
            self,
            context_id,
            package_id,
            source_role,
            anchor,
            cancellation,
        )
    }
    fn go_receiver_anchor_types(
        &self,
        context_id: i64,
        package_id: i64,
        source_role: &str,
        anchor: &GoReceiverTypeAnchor,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoReceiverAnchorTypes>> {
        SelectedResolutionOperation::go_receiver_anchor_types(
            self,
            context_id,
            package_id,
            source_role,
            anchor,
            cancellation,
        )
    }
    fn go_static_member_lookup(&self, member_name: &str) -> SemanticId {
        SelectedResolutionOperation::go_static_member_lookup(self, member_name)
    }
    fn go_hierarchy_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoHierarchyHydration> {
        SelectedResolutionOperation::go_hierarchy_definition_units(
            self,
            definitions,
            cancellation,
            session,
        )
    }
    fn go_hierarchy_definition_match(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoHierarchyDefinitionMatch> {
        SelectedResolutionOperation::go_hierarchy_definition_match(
            self,
            target,
            cancellation,
            session,
        )
    }
    fn resolve_go_unindexed_import_bounded(
        &mut self,
        prepared: GoPreparedImportContext,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedGoUnindexedImportOutcome>> {
        SelectedResolutionOperation::resolve_go_unindexed_import_bounded(
            self,
            prepared,
            locator,
            budget,
            cancellation,
        )
    }
    fn resolve_local_declaration_bounded(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedLocalDeclarationOutcome>> {
        SelectedResolutionOperation::resolve_local_declaration_bounded(
            self,
            locator,
            budget,
            cancellation,
        )
    }
    fn resolve_source_declaration_candidate_bounded(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedSourceDeclarationCandidateOutcome>> {
        SelectedResolutionOperation::resolve_source_declaration_candidate_bounded(
            self,
            locator,
            budget,
            cancellation,
        )
    }
    fn resolve_native_reference_types_bounded_for_go_request(
        &mut self,
        prepared: GoPreparedImportContext,
        query_result_slot: Option<SemanticId>,
        selected_receiver_override: Option<
            crate::analyzer::resolution::SelectedReceiverSlotOverride,
        >,
        locator: &SelectedSemanticLocator,
        definition: Option<SemanticId>,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut brokk_bifrost_resolution::operation::go::ForwardCandidateArtifactCacheHandle,
        point_metrics: &mut crate::analyzer::resolution::ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
        SelectedResolutionOperation::resolve_native_reference_types_bounded_for_go_request(
            self,
            prepared,
            query_result_slot,
            selected_receiver_override,
            locator,
            definition,
            budget,
            cancellation,
            context_metrics,
            artifacts.get_or_insert_with(
                crate::analyzer::resolution::ForwardCandidateArtifactCache::default,
            )?,
            point_metrics,
        )
    }
    fn resolve_native_reference_units_bounded_for_go_request(
        &mut self,
        prepared: GoPreparedImportContext,
        selected_receiver_override: Option<
            crate::analyzer::resolution::SelectedReceiverSlotOverride,
        >,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut brokk_bifrost_resolution::operation::go::ForwardCandidateArtifactCacheHandle,
        point_metrics: &mut crate::analyzer::resolution::ResolutionBatchMetrics,
    ) -> Result<Judged<BoundedResolution<NativeReferenceUnitsOutcome>>> {
        SelectedResolutionOperation::resolve_native_reference_units_bounded_for_go_request(
            self,
            prepared,
            selected_receiver_override,
            locator,
            budget,
            cancellation,
            context_metrics,
            artifacts.get_or_insert_with(
                crate::analyzer::resolution::ForwardCandidateArtifactCache::default,
            )?,
            point_metrics,
        )
    }
    fn resolve_native_reference_units_bounded_for_go_request_with_reader(
        &mut self,
        prepared: GoPreparedImportContext,
        selected_receiver_override: Option<
            crate::analyzer::resolution::SelectedReceiverSlotOverride,
        >,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut brokk_bifrost_resolution::operation::go::ForwardCandidateArtifactCacheHandle,
        point_metrics: &mut crate::analyzer::resolution::ResolutionBatchMetrics,
        selected_reader: &mut SelectedNativeReferenceReader<'_>,
    ) -> Result<Judged<BoundedResolution<NativeReferenceUnitsOutcome>>> {
        SelectedResolutionOperation::resolve_native_reference_units_bounded_for_go_request_with_reader(self, prepared, selected_receiver_override, locator, budget, cancellation, context_metrics, artifacts.get_or_insert_with(crate::analyzer::resolution::ForwardCandidateArtifactCache::default)?, point_metrics, selected_reader)
    }
    fn go_selected_external_imports(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<GoSelectedExternalImport>> {
        SelectedResolutionOperation::go_selected_external_imports(
            self,
            context_id,
            caller_path,
            cancellation,
        )
    }
    fn go_selected_unresolved_imports(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>> {
        SelectedResolutionOperation::go_selected_unresolved_imports(
            self,
            context_id,
            caller_path,
            cancellation,
        )
    }
    fn go_import_diagnostic_view(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoImportDiagnosticView>> {
        SelectedResolutionOperation::go_import_diagnostic_view(self, context_id, path, cancellation)
    }
    fn go_file_import_context(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoPreparedImportContextOutcome> {
        SelectedResolutionOperation::go_file_import_context(self, context_id, path, cancellation)
    }
    fn go_source_role_for_mount(
        &self,
        context_id: i64,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        SelectedResolutionOperation::go_source_role_for_mount(self, context_id, mount, cancellation)
    }
    fn go_rename_conflict(
        &self,
        rename_context: &GoReverseRenameContext,
        target: &CodeUnit,
        edited_sites: &[(u32, u32)],
        edited_files: &[(u32, &str)],
        new_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        SelectedResolutionOperation::go_rename_conflict(
            self,
            rename_context,
            target,
            edited_sites,
            edited_files,
            new_name,
            cancellation,
        )
    }
    fn go_reverse_candidate_sites(
        &self,
        target: &CodeUnit,
        context_id: i64,
        include_tests: bool,
        profile: &[u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<GoReverseCandidateOutcome> {
        SelectedResolutionOperation::go_reverse_candidate_sites(
            self,
            target,
            context_id,
            include_tests,
            profile,
            cancellation,
        )
    }
    fn go_point_package_with_unselected_source(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        SelectedResolutionOperation::go_point_package_with_unselected_source(
            self,
            context_id,
            caller_path,
            cancellation,
        )
    }
    fn go_direct_subtypes(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<brokk_bifrost_resolution::operation::go::GoDirectSubtypeAnswer> {
        let answer = SelectedResolutionOperation::go_direct_subtypes(
            self,
            context_id,
            source_role,
            target,
            cancellation,
            session,
        )?;
        Ok(
            brokk_bifrost_resolution::operation::go::GoDirectSubtypeAnswer {
                edges: answer.edges,
                ambiguous: answer.ambiguous,
                open: answer.open,
                open_reasons: answer.open_reasons,
                read_keys: (),
            },
        )
    }
    fn go_forward_empty_interface_scan(
        &self,
        context_id: i64,
        source_role: &str,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoForwardEmptyInterfaceScan> {
        SelectedResolutionOperation::go_forward_empty_interface_scan(
            self,
            context_id,
            source_role,
            cancellation,
            session,
        )
    }
    fn go_direct_supertypes_with_scan(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        scan: &GoForwardEmptyInterfaceScan,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDirectSupertypeAnswer> {
        SelectedResolutionOperation::go_direct_supertypes_with_scan(
            self,
            context_id,
            source_role,
            definition,
            scan,
            cancellation,
            session,
        )
    }
    fn go_type_supports(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<GoTypeSupport> {
        SelectedResolutionOperation::go_type_supports(
            self,
            context_id,
            source_role,
            definition,
            cancellation,
        )
    }
    fn go_domain_discovery_failure(
        &self,
        context_id: i64,
    ) -> Result<Option<brokk_bifrost_resolution::graph_stage::GraphDomainDiscoveryFailure>> {
        SelectedResolutionOperation::go_domain_discovery_failure(self, context_id)
    }
    fn go_import_discovery_failures(
        &self,
        context_id: i64,
        caller_files: &[ProjectFile],
    ) -> Result<Vec<brokk_bifrost_resolution::graph_stage::GraphDomainDiscoveryFailure>> {
        SelectedResolutionOperation::go_import_discovery_failures(self, context_id, caller_files)
    }
    fn go_contexts_for_file(
        &self,
        base: &[u8; 32],
        path: &str,
    ) -> Result<
        Vec<(
            brokk_bifrost_store_api::go_package_context::GoContextIdentity,
            [u8; 32],
        )>,
    > {
        SelectedResolutionOperation::go_contexts_for_file(self, base, path)
    }
    fn go_outside_build_files(
        &self,
        target: &CodeUnit,
        destination: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>> {
        SelectedResolutionOperation::go_outside_build_files(self, target, destination, cancellation)
    }
    fn go_static_type_member(
        &mut self,
        prepared: GoPreparedImportContext,
        caller_path: &str,
        receiver: ResolutionTypeRef,
        lookup: SemanticId,
        receiver_addressable: bool,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<GoStaticTypeMember>>> {
        SelectedResolutionOperation::go_static_type_member(
            self,
            prepared,
            caller_path,
            receiver,
            lookup,
            receiver_addressable,
            cancellation,
            session,
        )
    }
    fn discard_go_request_derived_state(&mut self) {
        SelectedResolutionOperation::discard_go_request_derived_state(self)
    }
    fn go_point_candidate_read_stats(&self) -> Option<(usize, usize)> {
        SelectedResolutionOperation::go_point_candidate_read_stats(self)
    }
    fn bind_go_context_publication(
        &self,
        publication: brokk_bifrost_store_api::go_package_context::GoContextIdentity,
    ) {
        SelectedResolutionOperation::bind_go_context_publication(self, publication)
    }

    fn resolve_reference(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionLocated<FactResolutionAnswer>>>
    {
        SelectedResolutionOperation::resolve_reference(
            *self,
            context,
            locator,
            cancellation,
            context_metrics,
        )
    }

    fn visit_go_native_method_family_callback(
        &self,
        context_id: i64,
        source_role: &str,
        method: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        publish_inverse: &mut dyn FnMut(&dyn GoSelectedOperation<'_>, &[SemanticId]) -> Result<()>,
    ) -> Result<GoNativeMethodFamilyAnswer> {
        let answer = SelectedResolutionOperation::visit_go_native_method_family(
            self,
            context_id,
            source_role,
            method,
            cancellation,
            session,
            |operation, methods| publish_inverse(operation, methods),
        )?;
        Ok(GoNativeMethodFamilyAnswer {
            implements: GoMethodFamilyDirection {
                methods: answer.implements.methods,
                open_reasons: answer.implements.open_reasons,
                read_keys: (),
            },
            implemented_by: GoMethodFamilyDirection {
                methods: answer.implemented_by.methods,
                open_reasons: answer.implemented_by.open_reasons,
                read_keys: (),
            },
        })
    }
    fn confirm_go_reverse_candidates_with_memo_callback(
        &mut self,
        context_id: i64,
        candidates: GoReverseCandidateSet,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        memo: &mut GoReverseConfirmationMemoHandle,
        confirm_member_access: &mut dyn FnMut(
            &dyn GoSelectedOperation<'_>,
            &GoReverseCandidate,
            FactReferenceSiteMetadata,
        ) -> Result<
            BoundedResolution<GoReverseMemberConfirmation>,
        >,
    ) -> Result<SelectedResolutionOperationOutcome<GoReverseConfirmed>> {
        SelectedResolutionOperation::confirm_go_reverse_candidates_with_memo(
            self,
            context_id,
            candidates,
            cancellation,
            context_metrics,
            memo.try_backend_mut::<go_reverse_rows::GoReverseConfirmationMemo>()
                .ok_or_else(|| {
                    StoreError::corrupt("Go reverse memo belongs to a different backend")
                })?,
            |operation, candidate, metadata| confirm_member_access(operation, candidate, metadata),
        )
    }
}
#[allow(dead_code)]
fn assert_go_operation_object_safe<'store: 'input, 'input>(
    operation: &SelectedResolutionOperation<'store, 'input>,
) {
    let _: &dyn GoSelectedOperation<'input> = operation;
}

use brokk_bifrost_resolution::operation::go::{
    GoDirectSupertypeAnswer, GoForwardEmptyInterfaceScan, GoTypeSupport,
};
use brokk_bifrost_resolution::operation::native::*;

use crate::analyzer::resolution::{
    ResolutionTypeRef, go_external_authority::GoSelectedExternalImport,
    go_static_members::GoStaticTypeMember,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::resolution::LoweredSemanticRole;
    use crate::analyzer::store::resolution_selection::{SelectedResolutionLanguage, tests};
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionNamespace, ResolutionSiteId, ResolutionSiteKind,
    };

    #[test]
    fn go_callback_bridge_preserves_selected_reader_metadata_and_errors() {
        let (store, workspace, snapshots) = tests::qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Go,
        );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_go_summaries_ready(),
                &CancellationToken::new(),
            )
            .unwrap()
        else {
            panic!("fixture opens a Go operation");
        };
        let op: &dyn GoSelectedOperation<'_> = &*operation;
        let metadata = FactReferenceSiteMetadata::new(
            ResolutionSiteId::new(7),
            ResolutionNamespace::Value,
            ResolutionSiteKind::MemberReference,
            3,
            9,
            false,
            None,
            None,
        );
        let candidate = GoReverseCandidate {
            additional_worlds: std::sync::Arc::from([]),
            world: brokk_bifrost_resolution::operation::go::GoWorldCandidate::Attested(
                brokk_bifrost_resolution::operation::go::GoWorldCandidateKey {
                    world: brokk_bifrost_resolution::operation::go::GoWorldKey {
                        context_id: 0,
                        world: brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld::Production,
                    },
                    package_id: 0, mount_ordinal: 0, file_version_id: None,
                    source_role: "go".into(), mode: brokk_bifrost_resolution::operation::go::GoCandidateMode::Saved, overlay_masked: false,
                }
            ),
            locator: SelectedSemanticLocator::new(
                "go",
                "fixture.go",
                ResolutionSiteId::new(7),
                LoweredSemanticRole::Reference,
            ),
            source_role: "go".into(),
            unit_key: Some([0; 32]),
            package_id: 0,
            summary_role: "go".into(),
            mount_ordinal: 0,
            blob_id: 0,
            transient: false,
            overlay_masked: false,
        };

        let expected_fingerprint = op.inventory().fingerprint();
        let mut memo = GoReverseConfirmationMemoHandle::default();
        let candidates = go_reverse_rows::prepare_callback_bridge_test(
            &operation,
            candidate.clone(),
            metadata,
            memo.try_backend_mut().expect("Go reverse memo"),
        );
        let op: &mut dyn GoSelectedOperation<'_> = &mut *operation;
        let mut calls = 0;
        let result = op.confirm_go_reverse_candidates_with_memo(
            0,
            candidates,
            &CancellationToken::new(),
            &mut SelectedResolutionContextMetrics,
            &mut memo,
            |reader, seen, site| {
                assert_eq!(reader.inventory().fingerprint(), expected_fingerprint);
                assert_eq!(seen, &candidate);
                assert_eq!(site, metadata);
                calls += 1;
                Err(StoreError::new("callback failure"))
            },
        );
        assert_eq!(result.err().unwrap().to_string(), "callback failure");
        assert_eq!(calls, 1);
    }

    #[test]
    fn go_callback_bridge_rejects_foreign_memo_without_running_callback() {
        let (store, workspace, snapshots) = tests::qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Go,
        );
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_go_summaries_ready(),
                &CancellationToken::new(),
            )
            .unwrap()
        else {
            panic!("fixture opens a Go operation");
        };
        let op: &mut dyn GoSelectedOperation<'_> = &mut *operation;
        let mut memo = GoReverseConfirmationMemoHandle::default();
        assert!(memo.try_backend_mut::<()>().is_some());
        let candidates = GoReverseCandidateSet {
            proof_budget: None,
            target: SemanticId::local(0, 0),
            target_is_package_function: false,
            family: Default::default(),
            target_declarations: vec![],
            target_surfaces: vec![],
            target_in_standard_package: false,
            summary_context: GoReverseSummaryContext {
                context_id: 0,
                workspace_id: String::new(),
                generation: 0,
                revision: 0,
                producer_epoch: String::new(),
                profile: [0; 32],
            },
            candidates: vec![],
            candidate_inventory_complete: true,
            linkname: false,
            callable_only_in_package: false,
        };
        let error = op
            .confirm_go_reverse_candidates_with_memo(
                0,
                candidates,
                &CancellationToken::new(),
                &mut SelectedResolutionContextMetrics,
                &mut memo,
                |_, _, _| panic!("a foreign memo must not run confirmation"),
            )
            .err()
            .expect("a foreign memo returns an error");
        assert_eq!(
            error,
            StoreError::corrupt("Go reverse memo belongs to a different backend")
        );
        assert!(
            memo.try_backend_mut::<go_reverse_rows::GoReverseConfirmationMemo>()
                .is_none()
        );
        assert!(memo.try_backend_mut::<()>().is_some());
    }
}
