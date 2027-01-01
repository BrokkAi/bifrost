//! SQL-free Go selected-operation capability and request-local answers.
use super::native::*;
use super::stage::GoDemandContext;
use super::stage::GraphStageOperation;
use super::*;
use crate::resolution::go_external_authority::GoSelectedExternalImport;
use crate::resolution::go_external_authority::{GoExternalPackageProvenance, GoPreparationStage};
use crate::resolution::go_static_members::GoStaticTypeMember;
use crate::resolution::lexical_definition::LexicalDefinition;
use crate::resolution::selected_context::{
    PreparedContextIdentityField, PreparedContextIdentityPolicy, PreparedContextPayload,
    PreparedContextSnapshot,
};
use crate::resolution::*;
use crate::resolution::{ResolutionSlotValue, ResolutionTypeRef};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::reuse_verdict::Judged;
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_store_api::error::StoreError;
use brokk_bifrost_store_api::selection::SelectedResolutionLocated;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum GoReceiverAnchorRole {
    FieldType,
    BindingValue,
    BindingParameter,
    CallableResult,
}

/// A selected Go field or concrete callable whose declared type anchors a
/// receiver. The declaration is already selected in its owning blob; callers
/// can share the following keyed declared-type/member reads.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct GoReceiverTypeAnchor {
    #[doc(hidden)]
    pub mount: SelectedResolutionMountOrdinal,
    #[doc(hidden)]
    pub definition: SemanticId,
    #[doc(hidden)]
    pub role: GoReceiverAnchorRole,
    #[doc(hidden)]
    pub member_name: String,
}

impl GoReceiverTypeAnchor {
    #[doc(hidden)]
    pub fn field_type(member: SemanticId, member_name: String) -> Self {
        let mount = SelectedResolutionMountOrdinal::new(
            member
                .ordinal()
                .expect("a selected Go member has a mount ordinal"),
        );
        Self {
            mount,
            definition: member,
            role: GoReceiverAnchorRole::FieldType,
            member_name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct GoReceiverReferenceBinding {
    #[doc(hidden)]
    pub reference: SemanticId,
    #[doc(hidden)]
    pub definition: SemanticId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct GoReceiverAnchorTypes {
    #[doc(hidden)]
    pub receiver_type: ResolutionTypeRef,
    #[doc(hidden)]
    pub reference_bindings: Box<[GoReceiverReferenceBinding]>,
    #[doc(hidden)]
    pub typed_slots: Box<[(SemanticId, ResolutionSlotValue)]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoReceiverAnchorMember {
    Known {
        receiver_type: ResolutionTypeRef,
        member: SemanticId,
        member_result_type: Option<ResolutionTypeRef>,
        reference_bindings: Box<[GoReceiverReferenceBinding]>,
        typed_slots: Box<[(SemanticId, ResolutionSlotValue)]>,
    },
    Unknown,
}

/// Go questions answered within one selected operation.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait GoSelectedOperation<'input>: GraphStageOperation<'input> {
    #[cfg(any(test, feature = "test-support"))]
    fn resolve_go_assignment_value_bounded(
        &mut self,
        _prepared: GoPreparedImportContext,
        _locator: &SelectedSemanticLocator,
        _budget: ReceiverAnalysisBudget,
        _cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<super::native::NativeAssignmentValueOutcome>> {
        unimplemented!()
    }
    #[cfg(any(test, feature = "test-support"))]
    fn go_request_derived_state_empty_for_test(&self) -> bool {
        unimplemented!()
    }
    #[cfg(any(test, feature = "test-support"))]
    fn assert_go_demand_deadline_at_preparation_boundary_for_test(
        &self,
        _context_id: i64,
        _caller_path: &str,
    ) -> Result<()> {
        unimplemented!()
    }
    #[cfg(any(test, feature = "test-support"))]
    fn captured_input_for_test(&self) -> super::open::CapturedSelectedResolutionInput<'input> {
        unimplemented!()
    }

    fn go_point_reference_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>>;
    fn go_point_call_reference_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>>;
    fn go_point_expression_value_slot_at(
        &self,
        caller_path: &str,
        start_byte: usize,
        end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>>;
    fn go_selected_callable_result_types(
        &self,
        member: &brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::ModelSymbolRef,
        cancellation: &CancellationToken,
    ) -> Result<Option<(Vec<Option<crate::resolution::CanonicalTypeIdentity>>, usize)>>;
    fn go_point_callable_result_slot(
        &self,
        caller_path: &str,
        reference: SemanticId,
        result_ordinal: u32,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>>;
    fn go_point_callable_result_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>>;
    fn go_point_type_name(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>>;
    fn go_point_receiver_slot(
        &self,
        context_id: i64,
        caller_path: &str,
        focus_start_byte: usize,
        focus_end_byte: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>>;
    fn go_point_receiver_type_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        anchor_kind: u8,
        owner_type_name: &str,
        anchor_name: &str,
        member_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>>;
    /// The receiver type anchor for an owner type the caller spelled at
    /// `type_start_byte..type_end_byte`, admitted only when that spelling is
    /// a package-scope type reference.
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
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>>;
    fn go_point_binding_type_anchor(
        &self,
        context_id: i64,
        caller_path: &str,
        declaration_start_byte: usize,
        declaration_end_byte: usize,
        member_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(i64, String, GoReceiverTypeAnchor)>>;
    fn resolve_go_receiver_anchor_member(
        &self,
        context_id: i64,
        package_id: i64,
        source_role: &str,
        anchor: &GoReceiverTypeAnchor,
        cancellation: &CancellationToken,
    ) -> Result<GoReceiverAnchorMember>;
    fn go_receiver_anchor_types(
        &self,
        context_id: i64,
        package_id: i64,
        source_role: &str,
        anchor: &GoReceiverTypeAnchor,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoReceiverAnchorTypes>>;
    fn go_static_member_lookup(&self, member_name: &str) -> SemanticId;
    fn go_hierarchy_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoHierarchyHydration>;
    fn go_hierarchy_definition_match(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoHierarchyDefinitionMatch>;
    fn resolve_go_unindexed_import_bounded(
        &mut self,
        prepared: GoPreparedImportContext,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedGoUnindexedImportOutcome>>;
    fn resolve_local_declaration_bounded(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedLocalDeclarationOutcome>>;
    fn resolve_source_declaration_candidate_bounded(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedSourceDeclarationCandidateOutcome>>;
    fn resolve_native_reference_types_bounded_for_go_request(
        &mut self,
        prepared: GoPreparedImportContext,
        query_result_slot: Option<SemanticId>,
        selected_receiver_override: Option<crate::resolution::SelectedReceiverSlotOverride>,
        locator: &SelectedSemanticLocator,
        definition: Option<SemanticId>,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut ForwardCandidateArtifactCacheHandle,
        point_metrics: &mut crate::resolution::ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>>;
    fn resolve_native_reference_units_bounded_for_go_request(
        &mut self,
        prepared: GoPreparedImportContext,
        selected_receiver_override: Option<crate::resolution::SelectedReceiverSlotOverride>,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut ForwardCandidateArtifactCacheHandle,
        point_metrics: &mut crate::resolution::ResolutionBatchMetrics,
    ) -> Result<Judged<BoundedResolution<NativeReferenceUnitsOutcome>>>;
    fn resolve_native_reference_units_bounded_for_go_request_with_reader(
        &mut self,
        prepared: GoPreparedImportContext,
        selected_receiver_override: Option<crate::resolution::SelectedReceiverSlotOverride>,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut ForwardCandidateArtifactCacheHandle,
        point_metrics: &mut crate::resolution::ResolutionBatchMetrics,
        selected_reader: &mut SelectedNativeReferenceReader<'_>,
    ) -> Result<Judged<BoundedResolution<NativeReferenceUnitsOutcome>>>;
    fn go_selected_external_imports(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<GoSelectedExternalImport>>;
    fn go_selected_unresolved_imports(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>>;
    fn go_import_diagnostic_view(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoImportDiagnosticView>>;
    fn go_file_import_context(
        &self,
        context_id: i64,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoPreparedImportContextOutcome>;
    fn go_source_role_for_mount(
        &self,
        context_id: i64,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>>;
    fn go_rename_conflict(
        &self,
        rename_context: &GoReverseRenameContext,
        target: &CodeUnit,
        edited_sites: &[(u32, u32)],
        edited_files: &[(u32, &str)],
        new_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>>;
    fn go_reverse_candidate_sites(
        &self,
        target: &CodeUnit,
        context_id: i64,
        include_tests: bool,
        profile: &[u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<GoReverseCandidateOutcome>;
    fn go_point_package_with_unselected_source(
        &self,
        context_id: i64,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>>;
    fn go_direct_subtypes(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDirectSubtypeAnswer>;
    fn go_forward_empty_interface_scan(
        &self,
        context_id: i64,
        source_role: &str,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoForwardEmptyInterfaceScan>;
    fn go_direct_supertypes_with_scan(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        scan: &GoForwardEmptyInterfaceScan,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDirectSupertypeAnswer>;
    fn go_type_supports(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<GoTypeSupport>;
    fn go_domain_discovery_failure(
        &self,
        context_id: i64,
    ) -> Result<Option<crate::graph_stage::GraphDomainDiscoveryFailure>>;
    fn go_import_discovery_failures(
        &self,
        context_id: i64,
        caller_files: &[ProjectFile],
    ) -> Result<Vec<crate::graph_stage::GraphDomainDiscoveryFailure>>;
    fn go_contexts_for_file(
        &self,
        base: &[u8; 32],
        path: &str,
    ) -> Result<
        Vec<(
            brokk_bifrost_store_api::go_package_context::GoContextIdentity,
            [u8; 32],
        )>,
    >;
    fn go_outside_build_files(
        &self,
        target: &CodeUnit,
        destination: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>>;
    fn go_static_type_member(
        &mut self,
        prepared: GoPreparedImportContext,
        caller_path: &str,
        receiver: ResolutionTypeRef,
        lookup: SemanticId,
        receiver_addressable: bool,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<GoStaticTypeMember>>>;
    fn discard_go_request_derived_state(&mut self);
    fn go_point_candidate_read_stats(&self) -> Option<(usize, usize)>;
    fn bind_go_context_publication(
        &self,
        publication: brokk_bifrost_store_api::go_package_context::GoContextIdentity,
    );
    fn resolve_reference(
        self: Box<Self>,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<SelectedResolutionOperationOutcome<SelectedResolutionLocated<FactResolutionAnswer>>>;

    fn visit_go_native_method_family_callback(
        &self,
        context_id: i64,
        source_role: &str,
        method: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        publish_inverse: &mut dyn FnMut(&dyn GoSelectedOperation<'_>, &[SemanticId]) -> Result<()>,
    ) -> Result<GoNativeMethodFamilyAnswer>;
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
    ) -> Result<SelectedResolutionOperationOutcome<GoReverseConfirmed>>;
}

#[derive(Clone, Default)]
#[doc(hidden)]
pub struct GoPackageInventoryState {
    pub complete: bool,
    pub fragments: HashMap<BindingFragmentId, bool>,
}

impl GoPackageInventoryState {
    pub fn merge(&mut self, other: Self) {
        self.complete |= other.complete;
        for (fragment, is_complete) in other.fragments {
            *self.fragments.entry(fragment).or_insert(true) &= is_complete;
        }
    }
}

#[derive(Clone)]
#[doc(hidden)]
pub struct GoPreparedImportContext {
    #[doc(hidden)]
    pub stage: GoPreparationStage,
    #[doc(hidden)]
    pub context: SelectedResolutionContextSet,
    #[doc(hidden)]
    pub demand: GoDemandContext,
    #[doc(hidden)]
    pub source_import_refusals: Vec<GoSourceImportRefusal>,
    pub package_inventory: GoPackageInventoryState,
    // Validated paths belong to this request's SQL token. Snapshots explicitly
    // discard this projection before crossing the request boundary.
    pub blueprint: Option<crate::resolution::snapshot_api::SelectedFactResolutionBlueprintHandle>,
    // Canonical diagnostic evidence shares the prepared context snapshot lifetime.
    #[doc(hidden)]
    pub diagnostic_view: Option<GoImportDiagnosticView>,
}

/// Read-only projection of the import authority sealed by native preparation.
/// This file-sized value shares the bounded prepared-context cache and its key.
#[derive(Clone, Debug, Default)]
#[doc(hidden)]
pub struct GoImportDiagnosticView {
    pub bindings: Vec<GoImportDiagnosticBinding>,
    pub source_authority_gaps: Vec<GoSourceAuthorityGap>,
}

#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct GoSourceAuthorityGap {
    pub code: String,
    pub file: std::path::PathBuf,
}

#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct GoImportDiagnosticBinding {
    /// Explicit alias, selected declared identifier, or incomplete presumed name.
    /// Dot and blank imports retain their literal binder forms.
    pub local_name: String,
    pub source_spelling: String,
    pub provider_package_id: Option<i64>,
    pub provider_path: Option<String>,
    pub has_source_declarations: bool,
    pub completion: ResolutionCompletion,
    /// Stable content rendering for diagnostics; raw Debug exposes request IDs.
    pub completion_display: String,
    pub named_reasons: Vec<(&'static str, Arc<str>)>,
}

/// Navigation evidence for one native-selected import. Never retained in a cache.
#[derive(Debug)]
#[doc(hidden)]
pub struct GoSelectedImportNamespace {
    pub import_start_byte: usize,
    pub import_end_byte: usize,
    pub provider: GoSelectedImportNamespaceProvider,
}

#[derive(Debug)]
#[doc(hidden)]
pub enum GoSelectedImportNamespaceProvider {
    Source,
    External,
    UnindexedExternal { provider_path: Arc<str> },
}

#[doc(hidden)]
pub enum GoPreparedImportContextOutcome {
    Ready(Box<GoPreparedImportContext>),
    Unavailable,
    Cancelled,
}

impl GoPreparedImportContext {
    /// Project an already resolved binder through this file's prepared authority.
    /// A missing value projection never establishes namespace authority.
    #[doc(hidden)]
    pub fn selected_import_namespace(
        &self,
        answer: &crate::resolution::answer_dto::FactResolutionAnswer,
        session: &ResolutionSession,
    ) -> Option<GoSelectedImportNamespace> {
        if !session.observe_cancellation() {
            return None;
        }
        let [binder] = answer.binding().targets() else {
            return None;
        };
        let mount = SelectedResolutionMountOrdinal::new(binder.ordinal()?);
        let source = self.demand.import_packages.get(&(mount, *binder));
        let modeled = self.demand.modeled_imports.get(&(mount, *binder));
        // A selected source package or model/tool provider must have completed
        // its import resolution before it can name a projection. An import
        // spelling with no provider row is different: its unindexed frontier is
        // the external-boundary evidence, and a binder presumed from the path's
        // last segment is still the selected lexical import.
        let known_provider = source.is_some() || modeled.is_some();
        if known_provider && answer.binding().completion() != &ResolutionCompletion::Complete {
            return None;
        }
        let mut selected: Option<
            &crate::resolution::selected_context::SelectedGoImportBindingDescriptor,
        > = None;
        // Charge for every descriptor of this binder before deciding, so the
        // charged work depends only on how many descriptors the binder has,
        // never on their publication order in the merged context slice.
        let mut conflict = false;
        if !session.scope_step() {
            return None;
        }
        for descriptor in self.context.go_import_bindings_for_binder(mount, *binder) {
            if let Some(previous) = selected {
                if !session.scope_step() {
                    return None;
                }
                conflict |= previous.import() != descriptor.import()
                    || previous.completion() != descriptor.completion()
                    || previous.unindexed_provider() != descriptor.unindexed_provider();
            } else {
                selected = Some(descriptor);
            }
        }
        if conflict {
            return None;
        }
        let descriptor = selected?;
        if known_provider && descriptor.completion() != &ResolutionCompletion::Complete {
            return None;
        }
        let mut source_provider = None;
        if let Some(package) = source {
            for row in &self.diagnostic_view.as_ref()?.bindings {
                if !session.scope_step() {
                    return None;
                }
                if row.provider_package_id != Some(*package) {
                    continue;
                }
                let provider = row.provider_path.as_ref()?;
                if row.completion != ResolutionCompletion::Complete
                    || provider.is_empty()
                    || source_provider.is_some_and(|(path, indexed)| {
                        path != provider || indexed != row.has_source_declarations
                    })
                {
                    return None;
                }
                source_provider = Some((provider, row.has_source_declarations));
            }
            source_provider?;
        }
        let provider = if source_provider.is_some_and(|(_, indexed)| indexed) {
            GoSelectedImportNamespaceProvider::Source
        } else {
            let unindexed = descriptor.unindexed_provider()?;
            if let Some(modeled) = modeled {
                if !modeled.has_authoritative_provenance()
                    || modeled.source_spelling != unindexed.provider_path.as_ref()
                {
                    return None;
                }
                GoSelectedImportNamespaceProvider::External
            } else if source.is_some() {
                // A resolved package clause without indexed declarations keeps
                // the existing import-alias projection.
                GoSelectedImportNamespaceProvider::External
            } else {
                GoSelectedImportNamespaceProvider::UnindexedExternal {
                    provider_path: unindexed.provider_path.clone(),
                }
            }
        };
        Some(GoSelectedImportNamespace {
            import_start_byte: descriptor.import().start_byte,
            import_end_byte: descriptor.import().end_byte,
            provider,
        })
    }

    /// Keep the snapshot's identity allow-list exhaustive, including projections.
    /// Scalar fields have explicit types so they cannot silently become tokens.
    fn assert_go_snapshot_safe(&self) {
        let Self {
            stage: _,
            context,
            demand: _,
            source_import_refusals: _,
            package_inventory: _,
            blueprint: _,
            diagnostic_view,
        } = self;
        let identities = context.identity_space();
        for completion in self.demand.import_name_completions.values() {
            assert!(
                match completion {
                    ResolutionCompletion::Complete => true,
                    ResolutionCompletion::Incomplete(reasons) => reasons.iter().all(|reason| {
                        matches!(reason, ResolutionIncompleteReason::UnsupportedSemantic(id)
                        if identities.named_reason(*id).is_some())
                    }),
                },
                "import-name snapshots retain only canonical named reasons: {completion:?}"
            );
        }
        identities.assert_snapshot_fields(|field| {
            use PreparedContextIdentityField::*;
            match field {
                Numbers | NamedReasons => PreparedContextIdentityPolicy::Allow,
                RustPreludeReferences
                | ExternalTypeImportPaths
                | JavaImportRouteGapReasons
                | JavaImportMemberScopes
                | JvmExternalTypeIdentities
                | GoExternalTypeWitnesses
                | JvmExternalTypeIdentitiesByReference
                | JvmExternalTypeBoundaries
                | JvmExternalOwners
                | ModelMembers
                | JvmSupertypeNames
                | JvmExternalMembers
                | JavaExplicitImportBoundaries
                | JavaTypeNameOwners => PreparedContextIdentityPolicy::Refuse,
            }
        });
        let Some(GoImportDiagnosticView {
            bindings,
            source_authority_gaps,
        }) = diagnostic_view
        else {
            return;
        };
        for GoSourceAuthorityGap { code, file } in source_authority_gaps {
            let _: &String = code;
            let _: &std::path::PathBuf = file;
        }
        for GoImportDiagnosticBinding {
            local_name,
            source_spelling,
            provider_package_id,
            provider_path,
            has_source_declarations,
            completion,
            completion_display,
            named_reasons,
        } in bindings
        {
            let _: &String = local_name;
            let _: &String = source_spelling;
            let _: &Option<i64> = provider_package_id;
            let _: &Option<String> = provider_path;
            let _: &bool = has_source_declarations;
            let _: &Vec<(&'static str, Arc<str>)> = named_reasons;
            let _: &String = completion_display;
            // go_dot_import_context_for_selection builds inventory completion only
            // from canonical named reasons; go_import_completion_for adds the same.
            // go_import_binding_context_for_selection returns cancellation separately,
            // and go_file_import_context_with_role snapshots only Ready preparations.
            // This preparation path does not run a budgeted resolution session.
            if let ResolutionCompletion::Incomplete(reasons) = completion {
                for reason in reasons.iter() {
                    match reason {
                        ResolutionIncompleteReason::UnsupportedSemantic(identity)
                        | ResolutionIncompleteReason::RustUnownedReverseCaller(identity)
                        | ResolutionIncompleteReason::ReceiverSubclassObligation(identity) => {
                            assert!(
                                identities.named_reason(*identity).is_some(),
                                "diagnostic snapshot retains only canonical named reasons: {identity:?}"
                            )
                        }
                        ResolutionIncompleteReason::Cancelled
                        | ResolutionIncompleteReason::CyclicExpansion(_)
                        | ResolutionIncompleteReason::CyclicPrefixDependency(_)
                        | ResolutionIncompleteReason::ProviderPublicationChanged(_)
                        | ResolutionIncompleteReason::InconsistentPrecedence(_)
                        | ResolutionIncompleteReason::OpenBoundary { .. }
                        | ResolutionIncompleteReason::ReceiverBudgetExhausted(_)
                        | ResolutionIncompleteReason::TimeBudgetExceeded(_)
                        | ResolutionIncompleteReason::UnmountedFile { .. }
                        | ResolutionIncompleteReason::OverlayFrontierUnknown(_)
                        | ResolutionIncompleteReason::InactiveCfgTarget(_)
                        | ResolutionIncompleteReason::StoredGap { .. }
                        | ResolutionIncompleteReason::Unclassified(_) => panic!(
                            "request-only completion cannot enter a diagnostic snapshot: {reason:?}"
                        ),
                    }
                }
            }
        }
    }

    /// Allowed snapshot identities are canonical numbers and named reasons. GoPreparedContextCacheKey covers
    /// their routing digest, publication identity, caller file/role, derivation
    /// version and active model-set hash. They travel through cache_snapshot,
    /// insert_go_prepared_context and restored_for_request under that key.
    /// Request-minted model owners, members and slots cannot travel this route.
    pub fn cache_snapshot(
        &self,
        source: &dyn BatchResolutionFragmentSource,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoPreparedImportContextSnapshot>> {
        if let Some(view) = &self.diagnostic_view {
            for binding in &view.bindings {
                if let ResolutionCompletion::Incomplete(reasons) = &binding.completion
                    && reasons
                        .iter()
                        .any(|reason| matches!(reason, ResolutionIncompleteReason::Unclassified(_)))
                {
                    return Err(StoreError::new(
                        "reader-local Unclassified completion cannot enter a prepared-context snapshot",
                    ));
                }
            }
        }
        PreparedContextSnapshot::capture(self, source, cancellation)
    }
}

impl PreparedContextPayload for GoPreparedImportContext {
    fn identity_space(&self) -> SelectedContextIdentities {
        self.context.identity_space()
    }

    fn isolated_payload(&self, identities: SelectedContextIdentities) -> Self {
        Self {
            stage: self.stage,
            context: self.context.clone().with_identity_space(identities),
            demand: self.demand.clone(),
            source_import_refusals: self.source_import_refusals.clone(),
            package_inventory: self.package_inventory.clone(),
            blueprint: None,
            diagnostic_view: self.diagnostic_view.clone(),
        }
    }

    fn with_identity_space(mut self, identities: SelectedContextIdentities) -> Self {
        self.context = self.context.with_identity_space(identities);
        self
    }

    fn assert_snapshot_safe(&self) {
        self.assert_go_snapshot_safe();
    }

    fn remap_shared_names(
        &mut self,
        remap: &mut dyn FnMut(SemanticId) -> Result<SemanticId>,
    ) -> Result<()> {
        // Import-name completions contain only the context-local named reasons
        // checked at capture. Snapshot restore copies that isolated identity
        // space into an empty request; only bridge shared names need rebinding.
        self.context.remap_shared_names(remap)
    }

    fn charge_retained_snapshot(
        &self,
        heap: &mut brokk_bifrost_store_api::cache_budget::RetainedHeap,
    ) {
        assert!(
            self.blueprint.is_none(),
            "a cached context retains no request blueprint"
        );
        self.context.charge_retained(heap);
        let demand = &self.demand;
        heap.map(&demand.import_packages);
        heap.map(&demand.context_completions);
        for completion in demand.context_completions.values() {
            completion.charge_retained(heap);
        }
        heap.map(&demand.import_name_completions);
        for completion in demand.import_name_completions.values() {
            completion.charge_retained(heap);
        }
        heap.map(&demand.modeled_imports);
        for provider in demand.modeled_imports.values() {
            heap.add(
                heap.allocation_bytes(provider.source_spelling.capacity())
                    + heap.allocation_bytes(provider.import_path.capacity())
                    + heap.allocation_bytes(provider.package_name.capacity()),
            );
            match &provider.provenance {
                GoExternalPackageProvenance::GoTool {
                    provider_kind,
                    module_path,
                    module_version,
                } => {
                    heap.add(
                        heap.allocation_bytes(provider_kind.capacity())
                            + module_path
                                .as_ref()
                                .map_or(0, |value| heap.allocation_bytes(value.capacity()))
                            + module_version
                                .as_ref()
                                .map_or(0, |value| heap.allocation_bytes(value.capacity())),
                    );
                }
                GoExternalPackageProvenance::SemanticModel {
                    symbol_id,
                    pack_id,
                    pack_digest,
                    record_id,
                } => {
                    heap.add(
                        heap.allocation_bytes(symbol_id.capacity())
                            + heap.allocation_bytes(pack_id.capacity())
                            + heap.allocation_bytes(pack_digest.capacity())
                            + heap.allocation_bytes(record_id.capacity()),
                    );
                }
            }
        }
        heap.vec(&self.source_import_refusals);
        for refusal in &self.source_import_refusals {
            heap.add(
                heap.allocation_bytes(refusal.importer.capacity())
                    + heap.allocation_bytes(refusal.spelling.capacity())
                    + heap.allocation_bytes(refusal.role.capacity())
                    + refusal
                        .directory
                        .as_ref()
                        .map_or(0, |value| heap.allocation_bytes(value.capacity()))
                    + refusal
                        .module_manifest
                        .as_ref()
                        .map_or(0, |value| heap.allocation_bytes(value.capacity())),
            );
            heap.vec(&refusal.candidates);
            heap.vec(&refusal.declared_names);
            heap.add(
                refusal
                    .candidates
                    .iter()
                    .chain(&refusal.declared_names)
                    .map(|value| heap.allocation_bytes(value.capacity()))
                    .sum(),
            );
        }
        heap.map(&self.package_inventory.fragments);
        if let Some(view) = &self.diagnostic_view {
            heap.vec(&view.bindings);
            for binding in &view.bindings {
                heap.add(
                    heap.allocation_bytes(binding.local_name.capacity())
                        + heap.allocation_bytes(binding.source_spelling.capacity())
                        + heap.allocation_bytes(binding.completion_display.capacity())
                        + binding
                            .provider_path
                            .as_ref()
                            .map_or(0, |value| heap.allocation_bytes(value.capacity())),
                );
                binding.completion.charge_retained(heap);
                heap.vec(&binding.named_reasons);
                for (_, reason) in &binding.named_reasons {
                    heap.arc(reason, |_, _| {});
                }
            }
            heap.vec(&view.source_authority_gaps);
            for gap in &view.source_authority_gaps {
                heap.add(
                    heap.allocation_bytes(gap.code.capacity())
                        + heap.allocation_bytes(gap.file.capacity()),
                );
            }
        }
    }
}

impl From<GoPreparedImportContextOutcome> for super::stage::GoGraphFileContext {
    /// The file-local context and demand a graph stage reads from a prepared
    /// import context.
    fn from(outcome: GoPreparedImportContextOutcome) -> Self {
        match outcome {
            GoPreparedImportContextOutcome::Ready(prepared) => {
                let prepared = *prepared;
                Self::Ready {
                    context: Box::new(prepared.context),
                    demand: Box::new(prepared.demand),
                }
            }
            GoPreparedImportContextOutcome::Unavailable => Self::Unavailable,
            GoPreparedImportContextOutcome::Cancelled => Self::Cancelled,
        }
    }
}

/// Identity of one compilation world within a selected publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct GoWorldKey {
    pub context_id: i64,
    pub world: crate::resolution::go_external_authority::GoBuildWorld,
}

#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct GoFamilyInterface {
    pub world: GoWorldKey,
    pub selection_witnesses: Vec<crate::resolution::answer_dto::GoMethodSelectionWitness>,
    pub owner: SemanticId,
    #[doc(hidden)]
    pub name: String,
    pub package_id: i64,
    pub methods: Vec<SemanticId>,
    /// The interface declares the queried name itself, rather than reaching
    /// the family only through its embedding clause.
    pub declares_target: bool,
    #[doc(hidden)]
    pub outcome: GoMethodSatisfaction,
}

impl GoFamilyInterface {
    /// Whether this interface has a known route to the queried method: it
    /// declares the name itself, or a resolved embedding promoted it.
    #[doc(hidden)]
    pub fn has_known_target_route(&self) -> bool {
        self.declares_target || !self.methods.is_empty()
    }
}

#[derive(Clone, Debug, Default)]
#[doc(hidden)]
pub struct GoMethodFamily {
    #[doc(hidden)]
    pub family_incomplete: bool,
    #[doc(hidden)]
    pub include_tests: bool,
    #[doc(hidden)]
    pub interfaces: Vec<GoFamilyInterface>,
}

impl GoMethodFamily {
    #[doc(hidden)]
    pub fn contains(&self, method: SemanticId) -> bool {
        self.interfaces.iter().any(|interface| {
            interface.outcome == GoMethodSatisfaction::Satisfies
                && interface.methods.contains(&method)
        })
    }

    /// Match one complete contract and method selection in the same world.
    #[doc(hidden)]
    pub fn contains_in(
        &self,
        world: GoWorldKey,
        contract: SemanticId,
        required: SemanticId,
        selected: SemanticId,
    ) -> bool {
        self.interfaces.iter().any(|interface| {
            interface.world == world
                && interface.outcome == GoMethodSatisfaction::Satisfies
                && interface.selection_witnesses.iter().any(|witness| {
                    witness.contract == contract
                        && witness.required_method == required
                        && witness.selected_method == selected
                })
        })
    }

    pub fn packages(&self) -> Vec<i64> {
        let mut packages = self
            .interfaces
            .iter()
            .filter(|interface| interface.outcome == GoMethodSatisfaction::Satisfies)
            .map(|interface| interface.package_id)
            .collect::<Vec<_>>();
        packages.sort_unstable();
        packages.dedup();
        packages
    }

    #[doc(hidden)]
    pub fn rename_refusal(&self) -> Option<(&'static str, String)> {
        if self.family_incomplete {
            return Some((
                "incomplete_interface_method_family",
                "native Go rename cannot establish the complete interface method family".to_owned(),
            ));
        }
        if self.interfaces.is_empty() {
            return None;
        }
        let proven = self
            .interfaces
            .iter()
            .any(|interface| interface.outcome == GoMethodSatisfaction::Satisfies);
        Some((
            if proven {
                "interface_method_coupling"
            } else {
                "unknown_interface_method_coupling"
            },
            format!(
                "native Go rename cannot rename one member of an interface method family: {:?}",
                self.interfaces
            ),
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum GoCandidateMode {
    Saved,
    Transient,
    RecompiledGoOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct GoWorldCandidateKey {
    pub world: GoWorldKey,
    pub package_id: i64,
    pub mount_ordinal: u32,
    pub file_version_id: Option<i64>,
    pub source_role: String,
    pub mode: GoCandidateMode,
    pub overlay_masked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum GoWorldCandidate {
    Attested(GoWorldCandidateKey),
    SourceInventory {
        context_id: i64,
        package_id: i64,
        mount_ordinal: u32,
        source_role: String,
    },
}

#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct GoReverseCandidate {
    pub world: GoWorldCandidate,
    pub additional_worlds: std::sync::Arc<[GoWorldKey]>,
    #[doc(hidden)]
    pub locator: SelectedSemanticLocator,
    #[doc(hidden)]
    pub source_role: String,
    pub unit_key: Option<[u8; 32]>,
    #[doc(hidden)]
    pub package_id: i64,
    pub summary_role: String,
    pub mount_ordinal: u32,
    pub blob_id: i64,
    pub transient: bool,
    pub overlay_masked: bool,
}

impl PartialEq for GoReverseCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.world == other.world
            && self.locator == other.locator
            && self.source_role == other.source_role
            && self.unit_key == other.unit_key
            && self.package_id == other.package_id
            && self.summary_role == other.summary_role
            && self.mount_ordinal == other.mount_ordinal
            && self.blob_id == other.blob_id
            && self.transient == other.transient
            && self.overlay_masked == other.overlay_masked
            && (std::sync::Arc::ptr_eq(&self.additional_worlds, &other.additional_worlds)
                || self.additional_worlds == other.additional_worlds)
    }
}

impl Eq for GoReverseCandidate {}

impl std::hash::Hash for GoReverseCandidate {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.world, state);
        std::hash::Hash::hash(&self.locator, state);
        std::hash::Hash::hash(&self.source_role, state);
        std::hash::Hash::hash(&self.unit_key, state);
        std::hash::Hash::hash(&self.package_id, state);
        std::hash::Hash::hash(&self.summary_role, state);
        std::hash::Hash::hash(&self.mount_ordinal, state);
        std::hash::Hash::hash(&self.blob_id, state);
        std::hash::Hash::hash(&self.transient, state);
        std::hash::Hash::hash(&self.overlay_masked, state);
        std::hash::Hash::hash(&self.additional_worlds.len(), state);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct GoReverseTargetSurface {
    #[doc(hidden)]
    pub identity_id: i64,
    #[doc(hidden)]
    pub namespace: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct GoReverseProofBudgetSnapshot {
    pub enumeration_steps: usize,
    pub max_enumeration_steps: usize,
    pub enumeration_exhausted: bool,
    pub owner_proof_attempts: usize,
    pub max_owner_proof_attempts: usize,
    pub owner_attempts_exhausted: bool,
    pub retained_weight: usize,
    pub max_retained_weight: usize,
    pub weight_exhausted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct GoReverseSummaryContext {
    #[doc(hidden)]
    pub context_id: i64,
    #[doc(hidden)]
    pub workspace_id: String,
    #[doc(hidden)]
    pub generation: i64,
    #[doc(hidden)]
    pub revision: i64,
    #[doc(hidden)]
    pub producer_epoch: String,
    #[doc(hidden)]
    pub profile: [u8; 32],
}

#[doc(hidden)]
pub struct GoReverseCandidateSet {
    #[doc(hidden)]
    pub proof_budget: Option<GoReverseProofBudgetSnapshot>,
    pub target: SemanticId,
    /// The target is a function declared at package level, not a method.
    #[doc(hidden)]
    pub target_is_package_function: bool,
    #[doc(hidden)]
    pub family: GoMethodFamily,
    #[doc(hidden)]
    pub target_declarations: Vec<(u32, i64)>,
    #[doc(hidden)]
    pub target_surfaces: Vec<GoReverseTargetSurface>,
    #[doc(hidden)]
    pub target_in_standard_package: bool,
    #[doc(hidden)]
    pub summary_context: GoReverseSummaryContext,
    pub candidates: Vec<GoReverseCandidate>,
    #[doc(hidden)]
    pub candidate_inventory_complete: bool,
    #[doc(hidden)]
    pub linkname: bool,
    /// The target is an unexported method that no interface can require, so
    /// every call of it is a site in its own package.
    #[doc(hidden)]
    pub callable_only_in_package: bool,
}

#[doc(hidden)]
pub enum GoReverseMemberConfirmation {
    /// The keyed receiver helper found the member declaration directly.
    ReceiverAnchor(SemanticId),
    /// The selector's operand is not an identifier, so it selects a field or
    /// method and cannot name a package-level function. Carries the member
    /// declaration when the keyed receiver helper also found it.
    ValueSelector(Option<SemanticId>),
    /// The receiver helper needs the caller file's shared forward demand batch.
    Unknown,
}

#[doc(hidden)]
pub struct GoReverseRenameContext {
    #[doc(hidden)]
    pub family: GoMethodFamily,
    #[doc(hidden)]
    pub summary_context: GoReverseSummaryContext,
    #[doc(hidden)]
    pub target_declarations: Vec<(u32, i64)>,
}

#[doc(hidden)]
#[expect(
    clippy::large_enum_variant,
    reason = "the ready candidate set carries its bounded proof state inline"
)]
pub enum GoReverseCandidateOutcome {
    Ready(GoReverseCandidateSet),
    TargetUncovered(String),
    Unavailable(String),
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoReverseDispatchDecision {
    Direct,
    WitnessedInterfaceDispatch { evidence_complete: bool },
    NoInterfaceDispatch,
    Unresolved,
}

#[doc(hidden)]
pub struct GoReverseConfirmedReference {
    pub world: GoWorldCandidate,
    pub dispatch: GoReverseDispatchDecision,
    #[doc(hidden)]
    pub locator: SelectedSemanticLocator,
    #[doc(hidden)]
    pub answer: FactResolutionAnswer,
    #[doc(hidden)]
    pub owner: Option<CodeUnit>,
    #[doc(hidden)]
    pub binding_targets: Vec<GoReverseBindingTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoReverseBindingTarget {
    Unit(CodeUnit),
    Lexical {
        source_file: ProjectFile,
        name_range: brokk_bifrost_core::analyzer::Range,
    },
}

#[doc(hidden)]
pub struct GoReverseConfirmed {
    /// Concrete members checked against the queried interface contract.
    pub implementations: Vec<GoFamilyInterface>,
    #[doc(hidden)]
    pub family: GoMethodFamily,
    #[doc(hidden)]
    pub target: SemanticId,
    #[doc(hidden)]
    pub references: Vec<GoReverseConfirmedReference>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
    #[doc(hidden)]
    pub candidate_inventory_complete: bool,
    #[doc(hidden)]
    pub linkname: bool,
    /// See [`GoReverseCandidateSet::callable_only_in_package`].
    #[doc(hidden)]
    pub callable_only_in_package: bool,
}

impl GoReverseCandidateSet {
    #[doc(hidden)]
    pub fn rename_context(&self) -> GoReverseRenameContext {
        GoReverseRenameContext {
            family: self.family.clone(),
            summary_context: self.summary_context.clone(),
            target_declarations: self.target_declarations.clone(),
        }
    }
}

/// A Go definition crosswalk preserves authoritative absence and operational
/// failure separately from a unique selected identity.
#[derive(Debug, PartialEq, Eq)]
pub enum GoHierarchyDefinitionMatch {
    Missing,
    Found(SemanticId),
    Ambiguous(Vec<SemanticId>),
    Stopped {
        budget_limit:
            Option<brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit>,
    },
    Unavailable,
}

/// Completed Go projections remain available if a later identity fails.
pub enum GoHierarchyHydration {
    Complete(Vec<(SemanticId, SelectedNativeDefinition)>),
    Stopped(Vec<(SemanticId, SelectedNativeDefinition)>),
    Unavailable(Vec<(SemanticId, SelectedNativeDefinition)>),
}

/// Query-local projection reader that runs before the selected fact operation ends.
pub type SelectedNativeReferenceReader<'a> = dyn FnMut(&mut dyn SelectedNativeReferenceReadApi, &SelectedNativeReferenceUnits) -> Result<()>
    + 'a;

/// A selected local binder, with selected-inventory admission preserved.
#[doc(hidden)]
pub type SelectedLocalDeclarationOutcome =
    SelectedResolutionOperationOutcome<Option<(SemanticId, LexicalDefinition)>>;

/// A certified lexical candidate, without package-wide binding authority.
#[doc(hidden)]
pub type SelectedSourceDeclarationCandidateOutcome =
    SelectedResolutionOperationOutcome<Option<(SemanticId, SelectedNativeDefinition)>>;

/// The canonical path of one selected unindexed Go import, if unique.
#[doc(hidden)]
pub type SelectedGoUnindexedImportOutcome =
    SelectedResolutionOperationOutcome<SelectedResolutionLocated<Option<std::sync::Arc<str>>>>;

#[derive(Debug)]
pub struct GoDirectSupertype {
    pub origin: GoSupertypeOrigin,
    pub targets: Vec<SemanticId>,
    pub completion: ResolutionCompletion,
    pub open_reason: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoSupertypeOrigin {
    Embedding { reference: SemanticId },
    UnresolvedEmbedding,
    Structural,
}

#[derive(Debug)]
pub struct GoDirectSupertypeAnswer {
    pub parents: Vec<GoDirectSupertype>,
    pub open_reasons: Vec<&'static str>,
    pub forward_open_reasons: Vec<&'static str>,
    /// Whether the interfaces this type satisfies structurally, without
    /// embedding them, were enumerated under the selected context and role.
    /// All candidate, inventory, publication and stop obligations must close.
    pub forward_satisfaction_enumerated: bool,
}

/// One selected (context, role) forward interface-inventory scan. The owning walk keeps
/// this alongside its captured read receipt; no store-global cache retains it.
#[derive(Debug)]
pub struct GoForwardEmptyInterfaceScan {
    #[doc(hidden)]
    pub context_id: i64,
    #[doc(hidden)]
    pub source_role: String,
    #[doc(hidden)]
    pub open_reasons: Vec<&'static str>,
    #[doc(hidden)]
    pub complete: bool,
}

#[derive(Debug)]
pub struct GoDirectSubtypeAnswer<Keys = ()> {
    pub edges: Vec<SemanticId>,
    pub ambiguous: Vec<SemanticId>,
    pub open: Vec<SemanticId>,
    pub open_reasons: Vec<&'static str>,
    pub read_keys: Keys,
}

/// Authority for one selected Go type declaration. An alias needs a separate
/// target proof before it can be used as a hierarchy endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GoTypeSupport {
    Supported,
    Unsupported,
    Open,
}

impl GoDirectSupertypeAnswer {
    pub fn is_complete(&self) -> bool {
        self.forward_satisfaction_enumerated && self.embeddings_complete()
    }

    /// Completeness of the embedded parents alone.
    pub fn embeddings_complete(&self) -> bool {
        self.open_reasons.is_empty()
            && self
                .parents
                .iter()
                .all(|parent| parent.open_reason.is_none())
    }
}

impl GoForwardEmptyInterfaceScan {
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn has_open_reasons(&self) -> bool {
        !self.open_reasons.is_empty()
    }
}

impl<Keys> GoDirectSubtypeAnswer<Keys> {
    pub fn is_complete(&self) -> bool {
        self.open.is_empty() && self.open_reasons.is_empty()
    }
}

/// Opaque request-local physical confirmation memo; only its backend interprets the payload.
#[derive(Default)]
pub struct GoReverseConfirmationMemoHandle {
    backend: Option<Box<dyn std::any::Any>>,
}
impl GoReverseConfirmationMemoHandle {
    #[doc(hidden)]
    pub fn try_backend_mut<T: std::any::Any + Default>(&mut self) -> Option<&mut T> {
        self.backend
            .get_or_insert_with(|| Box::<T>::default())
            .downcast_mut()
    }
}

type GoPreparedImportContextSnapshot = PreparedContextSnapshot<GoPreparedImportContext>;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GoSourceImportRefusal {
    pub importer: String,
    pub spelling: String,
    pub role: String,
    pub reason: GoSourceImportRefusalReason,
    pub directory: Option<String>,
    pub candidates: Vec<String>,
    pub module_manifest: Option<String>,
    pub declared_names: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoSourceImportRefusalReason {
    RelativeImportInModuleMode,
    RelativeImportOutsideWorkspace,
    SourcePackageDirectoryUnavailable,
    ConflictingSourcePackageNames,
}

/// Generic callback convenience over the object-safe confirmation capability.
pub trait GoSelectedOperationExt<'input>: GoSelectedOperation<'input> {
    #[allow(clippy::too_many_arguments)]
    fn visit_go_native_method_family(
        &self,
        context_id: i64,
        source_role: &str,
        method: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        mut publish_inverse: impl FnMut(&dyn GoSelectedOperation<'_>, &[SemanticId]) -> Result<()>,
    ) -> Result<GoNativeMethodFamilyAnswer> {
        self.visit_go_native_method_family_callback(
            context_id,
            source_role,
            method,
            cancellation,
            session,
            &mut publish_inverse,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn confirm_go_reverse_candidates_with_memo<F>(
        &mut self,
        context_id: i64,
        candidates: GoReverseCandidateSet,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        memo: &mut GoReverseConfirmationMemoHandle,
        mut confirm_member_access: F,
    ) -> Result<SelectedResolutionOperationOutcome<GoReverseConfirmed>>
    where
        F: FnMut(
            &dyn GoSelectedOperation<'_>,
            &GoReverseCandidate,
            FactReferenceSiteMetadata,
        ) -> Result<BoundedResolution<GoReverseMemberConfirmation>>,
    {
        self.confirm_go_reverse_candidates_with_memo_callback(
            context_id,
            candidates,
            cancellation,
            context_metrics,
            memo,
            &mut confirm_member_access,
        )
    }
}
impl<'input, T: GoSelectedOperation<'input> + ?Sized> GoSelectedOperationExt<'input> for T {}

#[derive(Debug, Default)]
pub struct GoMethodFamilyDirection<Keys = ()> {
    pub methods: Vec<SemanticId>,
    pub open_reasons: Vec<&'static str>,
    pub read_keys: Keys,
}

#[derive(Debug, Default)]
pub struct GoNativeMethodFamilyAnswer<Keys = ()> {
    pub implements: GoMethodFamilyDirection<Keys>,
    pub implemented_by: GoMethodFamilyDirection<Keys>,
}

impl<Keys> GoMethodFamilyDirection<Keys> {
    pub fn is_complete(&self) -> bool {
        self.open_reasons.is_empty()
    }
}

/// The selected reads a callback may perform before its fact session ends.
pub trait SelectedNativeReferenceReadApi {
    fn selected_callable_signature_result_counts(
        &mut self,
        definitions: &[SemanticId],
    ) -> Result<Option<crate::resolution::answer_dto::SelectedCallableSignatureResultCounts>>;
}

pub use super::cache::{ForwardCandidateArtifactCacheHandle, ForwardCandidateArtifactPayload};

/// Classify package binders through the selected Go namespace metadata.
///
/// Stateless: staged publication and scope changes on the selected inventory
/// can change which package binders are visible, so every call reads current
/// namespace metadata rather than retaining answers across calls.
pub fn go_namespace_definition_provider()
-> Box<dyn crate::language_support::NamespaceDefinitionClassifier> {
    struct GoNamespaces;
    impl crate::language_support::NamespaceDefinitionClassifier for GoNamespaces {
        fn definitions(
            &self,
            selection: &dyn crate::inventory::SelectedMountInventory,
            definitions: &[SemanticId],
            cancellation: &CancellationToken,
        ) -> Result<Vec<SemanticId>> {
            selection.go_package_definitions(definitions, cancellation)
        }
    }
    Box::new(GoNamespaces)
}
