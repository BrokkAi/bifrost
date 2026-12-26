//! Immutable incomplete-read causes and lookup attribution.

use super::ProjectFile;
use super::store_error::StoreError;
use std::sync::Arc;

/// Plain source provenance for one incomplete lookup (#10984).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryLookupProvenance {
    pub file: ProjectFile,
    pub byte_span: std::ops::Range<usize>,
    pub name: Box<str>,
    pub tier: &'static str,
}

/// Immutable data only; no query capability is retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributedQueryReadIncomplete {
    lookup: QueryLookupProvenance,
    cause: QueryReadIncomplete,
}

impl AttributedQueryReadIncomplete {
    pub fn lookup(&self) -> &QueryLookupProvenance {
        &self.lookup
    }

    pub fn cause(&self) -> &QueryReadIncomplete {
        &self.cause
    }
}

/// The selected Rust formal alias walk has a fixed code-defined bound.
pub const SELECTED_PATTERN_ALIAS_LIMIT_REASON: &str = "formal type exceeds the alias budget";

/// The Rust Drop proof could not acquire the selected inventory.
pub const RUST_DROP_INVENTORY_UNAVAILABLE_REASON: &str = "drop_inventory_unavailable";

/// A callable stored in a field has no enumerated target set.
pub const FIELD_CALLABLE_TARGETS_NOT_ENUMERATED: &str = "field_callable_targets_not_enumerated";

/// A Python receiver prefix exceeded the shared exact-origin step bound.
///
/// The bound is a property of the source expression, not of the request's
/// work budget: the same prefix is refused on every rerun.
pub const PYTHON_RECEIVER_PREFIX_BOUND_REASON: &str = "python_receiver_prefix_bound";

/// A Provider proof stop. Each variant requires an explicit request-stability
/// decision; labels are retained exactly for diagnostics and identity hashes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProviderProofStop {
    ResolutionUnsupportedSemantic,
    ResolutionReceiverSubclassObligation,
    ResolutionCyclicPrefixDependency,
    ResolutionOpenBoundary,
    ResolutionCyclicExpansion,
    ResolutionInconsistentPrecedence,
    ResolutionOverlayFrontierUnknown,
    ResolutionUnmountedFile,
    ResolutionMacroExpansionContextRequired,
    ResolutionUnknownActivation,
    ResolutionMacroFragmentNoNamespace,
    ResolutionMacroModuleHeadUnbound,
    ResolutionUnprojectedTypeFrontier,
    ResolutionUnprovedClosedWorld,
    ResolutionLexicalBindingUnproven,
    ResolutionInactiveCfgTarget,
    ResolutionConsultedImportGap,
    /// A missing route in the request-fenced selected Rust inventory.
    SelectedGlobRouteMissing,
    RustLocalGlobNameAbsenceBridgeUnavailable,
    RustMembershipOverlaid,
    RustRouteAuthorityUnavailable,
    RustRouteUnavailable,
    AnalyzerUnavailable,
    ConversionSelectionUnavailable,
    DropInventoryFailed,
    DropInventoryUnavailable,
    ExecutableAcquisitionInputsChangedDuringReceiptVerification,
    ExecutableBodyHasNoAcquiringRequestReceipt,
    ExecutableCandidateMacroSelectionInputsChangedDuringReceiptVerification,
    Incomplete,
    OwnershipMacroRouteProofUnavailable,
    PythonHierarchyRequestStopped,
    ResolutionUnclassified,
    RustPlacementUnpublished,
    SemanticModelViewShiftedDuringUnpinnedCandidateMacroSelection,
    SemanticModelViewShiftedDuringUnpinnedOwnershipAcquisition,
    SourceMismatch,
    SourceUnavailable,
    RustPlacementGap,
    RustPlacementIncomplete,
    RustHierarchyEvidenceUnavailable,
    RustAncestorAnchorPlacementUnavailable,
    TestRegionSourceUnavailable,
    OwnershipLexicalGuardAcquisitionStopped,
    CleanupMemberStopped,
    HeapRecursionCut,
    HeapNestingCap,
    ConversionMacroStopped,
    ModelOwnerDeclaration,
    SemanticModelLookupOpen,
    ModelCallableFamilyDeclaration,
    ModelCatalogOpen,
    ModelMemberDeclaration,
    ModelSharedReceiverAdjustment,
    ModelOwnerInventory,
    ModelCallableDeclaration,
    ExternalModelUnavailable,
    ModelTraitMember,
    ModelReceiverPassing,
    ModelReceiverDerefOwner,
    ResolverDeclarationSelectorMember,
    ResolverDeclarationSelectorOwner,
    CppLibcResultObligations,
    PythonHierarchyBaseFactsUnavailable,
    GoFunctionValueBindingProofStopped,
    CppSourceUnavailable,
    ConfigurationOverlaid,
    RustMainRouteBridgeUnavailable,
    RustSelectedInventoryStale,
    RustSelectedInventoryUnavailable,
    RustPackageTopologyBridgeUnavailable,
    AbsoluteExternalCrateIdentityUnavailable,
    AbsoluteRootContentUnavailable,
    AbsoluteRootEditionHasNoManifestAuthority,
    AbsoluteRootInputsUnavailable,
    AbsoluteRootRouteFrameUnavailable,
    AbsoluteRootRoutesIncomplete,
    AbsoluteRootRoutesUnavailable,
    AbsoluteRootStoreUnavailable,
    AbsoluteRootTopologyUnavailable,
    AliasReceiverModelUnavailable,
    AllocCfgUnavailable,
    AllocRootSourceUnavailable,
    AmbiguousAbsoluteRoot,
    AmbiguousExternCrateBinder,
    AsyncCaptureCleanupUnknown,
    CrateRootImportCfgUnavailable,
    CrateRootImportHasNoSingleCrateRoot,
    CrateRootImportNamespaceUnavailable,
    CrateRootSyntaxUnavailable,
    DetachedStandardRootHasNoCompilationAuthority,
    DropInventorySnapshotsUnavailable,
    DropInventoryStoreUnavailable,
    ExternCrateBinderCfgUnavailable,
    InputUnavailable,
    InternalInvariant,
    LocalRustDependencyHasNoAdmissibleSelectedPublication,
    ModeledMemberRouteFrameUnavailable,
    NeverReturnSignatureFactsUnavailable,
    OperationReadFrameUnavailable,
    PrimitiveGlobExportProofUnavailable,
    SelectedImportsUnavailable,
    SourceTraitScopeUnknown,
    StandardRootAcquisitionUnavailable,
    StandardRootAttributesInvalid,
    StandardRootAttributesUnavailable,
    StandardRootBinderSourceUnavailable,
    StandardRootConfigurationFrameUnavailable,
    StandardRootConfigurationTargetsEmpty,
    StandardRootConfigurationTargetsUnavailable,
    StandardRootConfigurationUnavailable,
    StandardRootProofUnavailable,
    StandardRootReachabilityUnavailable,
    StandardRootReadFenceChanged,
    StandardRootReadFenceUnavailable,
    StandardRootSourceUnavailable,
    StandardRootSyntaxUnavailable,
    StandardRootUnitLacksConfigurationAuthority,
    StoreError,
    Unavailable,
    WorkspaceImplInventoryUnavailable,
    UnavailableCapital,
    /// The same glob absence label with an explicit request-stability certificate.
    CertifiedRustLocalGlobNameAbsenceBridgeUnavailable,
}

impl std::fmt::Debug for ProviderProofStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl ProviderProofStop {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResolutionUnsupportedSemantic => "resolution_unsupported_semantic",
            Self::ResolutionReceiverSubclassObligation => "resolution_receiver_subclass_obligation",
            Self::ResolutionCyclicPrefixDependency => "resolution_cyclic_prefix_dependency",
            Self::ResolutionOpenBoundary => "resolution_open_boundary",
            Self::ResolutionCyclicExpansion => "resolution_cyclic_expansion",
            Self::ResolutionInconsistentPrecedence => "resolution_inconsistent_precedence",
            Self::ResolutionOverlayFrontierUnknown => "resolution_overlay_frontier_unknown",
            Self::ResolutionUnmountedFile => "resolution_unmounted_file",
            Self::ResolutionMacroExpansionContextRequired => {
                "resolution_macro_expansion_context_required"
            }
            Self::ResolutionUnknownActivation => "resolution_unknown_activation",
            Self::ResolutionMacroFragmentNoNamespace => "resolution_macro_fragment_no_namespace",
            Self::ResolutionMacroModuleHeadUnbound => "resolution_macro_module_head_unbound",
            Self::ResolutionUnprojectedTypeFrontier => "resolution_unprojected_type_frontier",
            Self::ResolutionUnprovedClosedWorld => "resolution_unproved_closed_world",
            Self::ResolutionLexicalBindingUnproven => "resolution_lexical_binding_unproven",
            Self::ResolutionInactiveCfgTarget => "resolution_inactive_cfg_target",
            Self::ResolutionConsultedImportGap => "resolution_consulted_import_gap",
            Self::RustLocalGlobNameAbsenceBridgeUnavailable => {
                "RustLocalGlobNameAbsenceBridgeUnavailable"
            }
            Self::RustMembershipOverlaid => "RustMembershipOverlaid",
            Self::RustRouteAuthorityUnavailable => "RustRouteAuthorityUnavailable",
            Self::RustRouteUnavailable => "RustRouteUnavailable",
            Self::AnalyzerUnavailable => "analyzer_unavailable",
            Self::ConversionSelectionUnavailable => "conversion_selection_unavailable",
            Self::DropInventoryFailed => "drop_inventory_failed",
            Self::DropInventoryUnavailable => "drop_inventory_unavailable",
            Self::ExecutableAcquisitionInputsChangedDuringReceiptVerification => {
                "executable acquisition inputs changed during receipt verification"
            }
            Self::ExecutableBodyHasNoAcquiringRequestReceipt => {
                "executable body has no acquiring request receipt"
            }
            Self::ExecutableCandidateMacroSelectionInputsChangedDuringReceiptVerification => {
                "executable candidate macro selection inputs changed during receipt verification"
            }
            Self::Incomplete | Self::SelectedGlobRouteMissing => "incomplete",
            Self::OwnershipMacroRouteProofUnavailable => "ownership macro route proof unavailable",
            Self::PythonHierarchyRequestStopped => "python_hierarchy_request_stopped",
            Self::ResolutionUnclassified => "resolution_unclassified",
            Self::RustPlacementUnpublished => "rust_placement_unpublished",
            Self::SemanticModelViewShiftedDuringUnpinnedCandidateMacroSelection => {
                "semantic model view shifted during unpinned candidate macro selection"
            }
            Self::SemanticModelViewShiftedDuringUnpinnedOwnershipAcquisition => {
                "semantic model view shifted during unpinned ownership acquisition"
            }
            Self::SourceMismatch => "source_mismatch",
            Self::SourceUnavailable => "source_unavailable",
            Self::RustPlacementGap => "rust_placement_gap",
            Self::RustPlacementIncomplete => "rust_placement_incomplete",
            Self::RustHierarchyEvidenceUnavailable => "rust_hierarchy_evidence_unavailable",
            Self::RustAncestorAnchorPlacementUnavailable => {
                "rust_ancestor_anchor_placement_unavailable"
            }
            Self::TestRegionSourceUnavailable => "test_region_source_unavailable",
            Self::OwnershipLexicalGuardAcquisitionStopped => {
                "ownership lexical guard acquisition stopped"
            }
            Self::CleanupMemberStopped => "cleanup_member_stopped",
            Self::HeapRecursionCut => "heap_recursion_cut",
            Self::HeapNestingCap => "heap_nesting_cap",
            Self::ConversionMacroStopped => "conversion_macro_stopped",
            Self::ModelOwnerDeclaration => "model_owner_declaration",
            Self::SemanticModelLookupOpen => "semantic_model_lookup_open",
            Self::ModelCallableFamilyDeclaration => "model_callable_family_declaration",
            Self::ModelCatalogOpen => "model_catalog_open",
            Self::ModelMemberDeclaration => "model_member_declaration",
            Self::ModelSharedReceiverAdjustment => "model_shared_receiver_adjustment",
            Self::ModelOwnerInventory => "model_owner_inventory",
            Self::ModelCallableDeclaration => "model_callable_declaration",
            Self::ExternalModelUnavailable => "external_model_unavailable",
            Self::ModelTraitMember => "model_trait_member",
            Self::ModelReceiverPassing => "model_receiver_passing",
            Self::ModelReceiverDerefOwner => "model_receiver_deref_owner",
            Self::ResolverDeclarationSelectorMember => "resolver_declaration_selector_member",
            Self::ResolverDeclarationSelectorOwner => "resolver_declaration_selector_owner",
            Self::CppLibcResultObligations => "cpp_libc_result_obligations",
            Self::PythonHierarchyBaseFactsUnavailable => "python_hierarchy_base_facts_unavailable",
            Self::GoFunctionValueBindingProofStopped => "Go function-value binding proof stopped",
            Self::CppSourceUnavailable => "cpp_source_unavailable",
            Self::ConfigurationOverlaid => "ConfigurationOverlaid",
            Self::RustMainRouteBridgeUnavailable => "RustMainRouteBridgeUnavailable",
            Self::RustSelectedInventoryStale => "RustSelectedInventoryStale",
            Self::RustSelectedInventoryUnavailable => "RustSelectedInventoryUnavailable",
            Self::RustPackageTopologyBridgeUnavailable => "RustPackageTopologyBridgeUnavailable",
            Self::AbsoluteExternalCrateIdentityUnavailable => {
                "absolute external crate identity unavailable"
            }
            Self::AbsoluteRootContentUnavailable => "absolute root content unavailable",
            Self::AbsoluteRootEditionHasNoManifestAuthority => {
                "absolute root edition has no manifest authority"
            }
            Self::AbsoluteRootInputsUnavailable => "absolute root inputs unavailable",
            Self::AbsoluteRootRouteFrameUnavailable => "absolute root route frame unavailable",
            Self::AbsoluteRootRoutesIncomplete => "absolute root routes incomplete",
            Self::AbsoluteRootRoutesUnavailable => "absolute root routes unavailable",
            Self::AbsoluteRootStoreUnavailable => "absolute root store unavailable",
            Self::AbsoluteRootTopologyUnavailable => "absolute root topology unavailable",
            Self::AliasReceiverModelUnavailable => "alias_receiver_model_unavailable",
            Self::AllocCfgUnavailable => "alloc cfg unavailable",
            Self::AllocRootSourceUnavailable => "alloc root source unavailable",
            Self::AmbiguousAbsoluteRoot => "ambiguous absolute root",
            Self::AmbiguousExternCrateBinder => "ambiguous extern crate binder",
            Self::AsyncCaptureCleanupUnknown => "async_capture_cleanup_unknown",
            Self::CrateRootImportCfgUnavailable => "crate-root import cfg unavailable",
            Self::CrateRootImportHasNoSingleCrateRoot => {
                "crate-root import has no single crate root"
            }
            Self::CrateRootImportNamespaceUnavailable => "crate-root import namespace unavailable",
            Self::CrateRootSyntaxUnavailable => "crate_root_syntax_unavailable",
            Self::DetachedStandardRootHasNoCompilationAuthority => {
                "detached standard root has no compilation authority"
            }
            Self::DropInventorySnapshotsUnavailable => "drop_inventory_snapshots_unavailable",
            Self::DropInventoryStoreUnavailable => "drop_inventory_store_unavailable",
            Self::ExternCrateBinderCfgUnavailable => "extern crate binder cfg unavailable",
            Self::InputUnavailable => "input unavailable",
            Self::InternalInvariant => "internal_invariant",
            Self::LocalRustDependencyHasNoAdmissibleSelectedPublication => {
                "local Rust dependency has no admissible selected publication"
            }
            Self::ModeledMemberRouteFrameUnavailable => "modeled_member_route_frame_unavailable",
            Self::NeverReturnSignatureFactsUnavailable => {
                "never_return_signature_facts_unavailable"
            }
            Self::OperationReadFrameUnavailable => "operation_read_frame_unavailable",
            Self::PrimitiveGlobExportProofUnavailable => "primitive glob export proof unavailable",
            Self::SelectedImportsUnavailable => "selected_imports_unavailable",
            Self::SourceTraitScopeUnknown => "source_trait_scope_unknown",
            Self::StandardRootAcquisitionUnavailable => "standard root acquisition unavailable",
            Self::StandardRootAttributesInvalid => "standard root attributes invalid",
            Self::StandardRootAttributesUnavailable => "standard root attributes unavailable",
            Self::StandardRootBinderSourceUnavailable => "standard root binder source unavailable",
            Self::StandardRootConfigurationFrameUnavailable => {
                "standard root configuration frame unavailable"
            }
            Self::StandardRootConfigurationTargetsEmpty => {
                "standard root configuration targets empty"
            }
            Self::StandardRootConfigurationTargetsUnavailable => {
                "standard root configuration targets unavailable"
            }
            Self::StandardRootConfigurationUnavailable => "standard root configuration unavailable",
            Self::StandardRootProofUnavailable => "standard root proof unavailable",
            Self::StandardRootReachabilityUnavailable => "standard root reachability unavailable",
            Self::StandardRootReadFenceChanged => "standard root read fence changed",
            Self::StandardRootReadFenceUnavailable => "standard root read fence unavailable",
            Self::StandardRootSourceUnavailable => "standard root source unavailable",
            Self::StandardRootSyntaxUnavailable => "standard root syntax unavailable",
            Self::StandardRootUnitLacksConfigurationAuthority => {
                "standard root unit lacks configuration authority"
            }
            Self::StoreError => "store_error",
            Self::Unavailable => "unavailable",
            Self::WorkspaceImplInventoryUnavailable => "workspace_impl_inventory_unavailable",
            Self::UnavailableCapital => "Unavailable",
            Self::CertifiedRustLocalGlobNameAbsenceBridgeUnavailable => {
                "RustLocalGlobNameAbsenceBridgeUnavailable"
            }
        }
    }

    pub const fn request_reusable(self) -> bool {
        match self {
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionUnsupportedSemantic => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionReceiverSubclassObligation => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionCyclicPrefixDependency => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionOpenBoundary => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionCyclicExpansion => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionInconsistentPrecedence => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionOverlayFrontierUnknown => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionUnmountedFile => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionMacroExpansionContextRequired => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionUnknownActivation => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionMacroFragmentNoNamespace => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionMacroModuleHeadUnbound => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionUnprojectedTypeFrontier => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionUnprovedClosedWorld => true,
            // Selected resolution gap is pinned by the request fence.
            Self::ResolutionLexicalBindingUnproven => true,
            // Selected target cfg and workspace are pinned by the request fence.
            Self::ResolutionInactiveCfgTarget => true,
            // Consulted import gaps come from the pinned selected resolution inventory.
            Self::ResolutionConsultedImportGap => true,
            // Selected route gaps come from the pinned selected resolution inventory.
            Self::SelectedGlobRouteMissing => true,
            // Not yet admitted by the current request-stability policy.
            Self::RustLocalGlobNameAbsenceBridgeUnavailable => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::RustMembershipOverlaid => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::RustRouteAuthorityUnavailable => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::RustRouteUnavailable => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::AnalyzerUnavailable => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::ConversionSelectionUnavailable => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::DropInventoryFailed => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::DropInventoryUnavailable => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::ExecutableAcquisitionInputsChangedDuringReceiptVerification => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::ExecutableBodyHasNoAcquiringRequestReceipt => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::ExecutableCandidateMacroSelectionInputsChangedDuringReceiptVerification => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::Incomplete => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::OwnershipMacroRouteProofUnavailable => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::PythonHierarchyRequestStopped => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::ResolutionUnclassified => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::RustPlacementUnpublished => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::SemanticModelViewShiftedDuringUnpinnedCandidateMacroSelection => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::SemanticModelViewShiftedDuringUnpinnedOwnershipAcquisition => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::SourceMismatch => false,
            // This stop can reflect unavailable or unclassified evidence.
            Self::SourceUnavailable => false,
            // Acquisition or open model evidence can be transient.
            Self::RustPlacementGap => false,
            Self::RustPlacementIncomplete => false,
            Self::RustHierarchyEvidenceUnavailable => false,
            // Acquisition or open model evidence can be transient.
            Self::RustAncestorAnchorPlacementUnavailable => false,
            // Acquisition or open model evidence can be transient.
            Self::TestRegionSourceUnavailable => false,
            // Acquisition or open model evidence can be transient.
            Self::OwnershipLexicalGuardAcquisitionStopped => false,
            // Acquisition or open model evidence can be transient.
            Self::CleanupMemberStopped => false,
            Self::HeapRecursionCut => false,
            Self::HeapNestingCap => false,
            // Acquisition or open model evidence can be transient.
            Self::ConversionMacroStopped => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelOwnerDeclaration => false,
            // Acquisition or open model evidence can be transient.
            Self::SemanticModelLookupOpen => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelCallableFamilyDeclaration => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelCatalogOpen => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelMemberDeclaration => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelSharedReceiverAdjustment => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelOwnerInventory => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelCallableDeclaration => false,
            // Acquisition or open model evidence can be transient.
            Self::ExternalModelUnavailable => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelTraitMember => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelReceiverPassing => false,
            // Acquisition or open model evidence can be transient.
            Self::ModelReceiverDerefOwner => false,
            // Acquisition or open model evidence can be transient.
            Self::ResolverDeclarationSelectorMember => false,
            // Acquisition or open model evidence can be transient.
            Self::ResolverDeclarationSelectorOwner => false,
            // Acquisition or open model evidence can be transient.
            Self::CppLibcResultObligations => false,
            // Source or operation acquisition can be transient.
            Self::PythonHierarchyBaseFactsUnavailable => false,
            // Source or operation acquisition can be transient.
            Self::GoFunctionValueBindingProofStopped => false,
            // Source or operation acquisition can be transient.
            Self::CppSourceUnavailable => false,
            // Selected state or route acquisition can be transient.
            Self::ConfigurationOverlaid => false,
            // Selected state or route acquisition can be transient.
            Self::RustMainRouteBridgeUnavailable => false,
            // Selected state or route acquisition can be transient.
            Self::RustSelectedInventoryStale => false,
            // Selected state or route acquisition can be transient.
            Self::RustSelectedInventoryUnavailable => false,
            // Selected state or route acquisition can be transient.
            Self::RustPackageTopologyBridgeUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteExternalCrateIdentityUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteRootContentUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteRootEditionHasNoManifestAuthority => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteRootInputsUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteRootRouteFrameUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteRootRoutesIncomplete => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteRootRoutesUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteRootStoreUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AbsoluteRootTopologyUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AliasReceiverModelUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AllocCfgUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AllocRootSourceUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AmbiguousAbsoluteRoot => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AmbiguousExternCrateBinder => false,
            // Input or operation acquisition is not certified request-stable.
            Self::AsyncCaptureCleanupUnknown => false,
            // Input or operation acquisition is not certified request-stable.
            Self::CrateRootImportCfgUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::CrateRootImportHasNoSingleCrateRoot => false,
            // Input or operation acquisition is not certified request-stable.
            Self::CrateRootImportNamespaceUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::CrateRootSyntaxUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::DetachedStandardRootHasNoCompilationAuthority => false,
            // Input or operation acquisition is not certified request-stable.
            Self::DropInventorySnapshotsUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::DropInventoryStoreUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::ExternCrateBinderCfgUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::InputUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::InternalInvariant => false,
            // Input or operation acquisition is not certified request-stable.
            Self::LocalRustDependencyHasNoAdmissibleSelectedPublication => false,
            // Input or operation acquisition is not certified request-stable.
            Self::ModeledMemberRouteFrameUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::NeverReturnSignatureFactsUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::OperationReadFrameUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::PrimitiveGlobExportProofUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::SelectedImportsUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::SourceTraitScopeUnknown => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootAcquisitionUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootAttributesInvalid => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootAttributesUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootBinderSourceUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootConfigurationFrameUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootConfigurationTargetsEmpty => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootConfigurationTargetsUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootConfigurationUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootProofUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootReachabilityUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootReadFenceChanged => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootReadFenceUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootSourceUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootSyntaxUnavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StandardRootUnitLacksConfigurationAuthority => false,
            // Input or operation acquisition is not certified request-stable.
            Self::StoreError => false,
            // Input or operation acquisition is not certified request-stable.
            Self::Unavailable => false,
            // Input or operation acquisition is not certified request-stable.
            Self::WorkspaceImplInventoryUnavailable => false,
            // Cargo route acquisition can fail transiently.
            Self::UnavailableCapital => false,
            // The scoped certificate establishes request-stable glob absence.
            Self::CertifiedRustLocalGlobNameAbsenceBridgeUnavailable => true,
        }
    }
}

/// A proof stopped on a resolution gap whose origin is certified content.
pub const CERTIFIED_GAP_ORIGIN_STOP: &str = "resolution_certified_gap_origin";

/// Registered deterministic proof-stop labels, shared by producers and receipt replay.
pub const DETERMINISTIC_PROOF_STOP_LABELS: &[&str] = &[
    "standard_root_extern_names_unproven",
    "standard_root_alloc_binder_unproven",
    "rust_target_edition_not_provable",
    "standard_root_rustflags_extern",
    "standard_root_configuration_unmodeled",
    SELECTED_PATTERN_ALIAS_LIMIT_REASON,
    CERTIFIED_GAP_ORIGIN_STOP,
    "candidate-access-denied",
    "resolution_unprojected_definition",
    "resolution_workspace_method_rival",
    "resolution_unowned_caller",
    "fixed_limit",
    "resolution_cyclic_expansion",
    "depth_limit",
    "unsupported_language",
    "invalid_location",
    "not_found",
    "external_receiver_type_arguments_unknown",
    "rust_reference_method_rival_unresolved",
    "external_inherent_impl_bound_unproved",
    "drop_review_scope_admission_pending",
    // The selected stdlib release and the resulting withdrawal are part of
    // the active-model identity, rather than a failed provider read.
    "approximate_std_drop_authority_withdrawn",
    "drop_inventory_not_absent",
    RUST_DROP_INVENTORY_UNAVAILABLE_REASON,
    "overlay_inventory_unavailable",
    "semantic_model_content_open",
    "binding_value_may_be_replaced",
    "external_receiver_generic_arity_mismatch",
    "supertrait_hierarchy_open",
    "lexical_bound_hierarchy_unknown",
    "model_alias_missing_target",
    "model_alias_unresolvable_target",
    "model_alias_cycle",
    "model_alias_arity_mismatch",
    "closure_capture_unresolved",
    "closure_macro_environment",
    FIELD_CALLABLE_TARGETS_NOT_ENUMERATED,
    PYTHON_RECEIVER_PREFIX_BOUND_REASON,
];

/// The typed cause and diagnostic label of a stopped proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofStop {
    Provider(ProviderProofStop),
    Content(&'static str),
    Cancelled(&'static str),
    /// An operational limit stopped the proof. Producers include wall-clock
    /// deadlines, fixed work limits, charges against shared process or request
    /// state, and causes forwarded from `DerivationExecutionCause::Budget`.
    /// It reports `DerivationExecutionCause::Budget`, but it is not a claim
    /// that a rerun repeats the refusal, so the reuse verdict treats it as
    /// `ExecutionCause::Other`. Only `QueryReadIncomplete::BudgetRefusal`
    /// makes that claim.
    Budget(&'static str),
    Snapshot(&'static str),
}

impl ProofStop {
    /// Preserve a provider label across alternative execution causes.
    pub const fn with_cause(
        reason: ProviderProofStop,
        cause: crate::analyzer::derivation_cause::DerivationExecutionCause,
    ) -> Self {
        use crate::analyzer::derivation_cause::DerivationExecutionCause as Cause;
        match cause {
            Cause::Provider => Self::Provider(reason),
            Cause::Cancelled => Self::Cancelled(reason.as_str()),
            Cause::Budget => Self::Budget(reason.as_str()),
            Cause::Snapshot => Self::Snapshot(reason.as_str()),
        }
    }

    pub const fn reason(self) -> &'static str {
        match self {
            Self::Provider(reason) => reason.as_str(),
            Self::Content(reason)
            | Self::Cancelled(reason)
            | Self::Budget(reason)
            | Self::Snapshot(reason) => reason,
        }
    }

    pub const fn cause(
        self,
    ) -> Option<crate::analyzer::derivation_cause::DerivationExecutionCause> {
        use crate::analyzer::derivation_cause::DerivationExecutionCause as Cause;
        match self {
            Self::Provider(_) => Some(Cause::Provider),
            Self::Content(_) => None,
            Self::Cancelled(_) => Some(Cause::Cancelled),
            Self::Budget(_) => Some(Cause::Budget),
            Self::Snapshot(_) => Some(Cause::Snapshot),
        }
    }
}

/// How far a proof stop reaches. The scope is in-memory evidence for the
/// consumer that decides what else the stop invalidates. It is never part of a
/// replay key, an answer-order key or a persisted receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofStopScope {
    /// The stop says nothing about other sites: the query, its budget or its
    /// provider stopped, or the producer did not classify the stop.
    Global,
    /// Global Provider stop for a local-glob bridge's Incomplete(Answer).
    /// Only request fences may trust this marker; presentation, persisted
    /// receipts and answer digests treat it exactly like Global.
    GlobalRequestStableGlobAbsence,
    /// One native resolution exceeded its own per-site receiver budget. The
    /// stop is a property of that site's resolution, so the declaration that
    /// owns the site is incomplete and unrelated declarations are unaffected.
    PerSiteResolutionLimit,
}

/// Presentation metadata for a native reason. `json` remains the identity text.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeReason {
    pub json: Box<str>,
    pub metadata: NativeReasonMetadata,
}

/// Bounded-output fields selected from a native reason.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeReasonMetadata {
    pub determinism: &'static str,
    pub request_cause: Option<&'static str>,
    pub operation: Option<Box<str>>,
    pub operands: Box<[Box<str>]>,
    pub producer: Option<Box<str>>,
    pub evidence: Option<Box<str>>,
    pub lowering: Option<Box<NativeReasonLowering>>,
    pub type_transfer: Option<Box<NativeReasonTransfer>>,
    pub snapshot_inputs: Option<&'static str>,
}

/// A source location retained from the selected diagnostic source.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct NativeReasonSite {
    pub path: Box<str>,
    pub line: usize,
    pub column: usize,
    pub spelling: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spelling_omitted_bytes: Option<usize>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NativeReasonLowering {
    pub origin: &'static str,
    pub path: Box<str>,
    pub site: Option<NativeReasonSite>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NativeReasonTransfer {
    pub kind: &'static str,
    pub path: Box<str>,
    pub indirection_delta: i64,
    pub reference_indirection_delta: i64,
}

impl NativeReasonMetadata {
    fn retained_heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.dynamic_bytes()
    }

    fn dynamic_bytes(&self) -> usize {
        self.evidence.as_ref().map_or(0, |x| x.len())
            + self.operation.as_ref().map_or(0, |x| x.len())
            + self.producer.as_ref().map_or(0, |x| x.len())
            + std::mem::size_of_val(self.operands.as_ref())
            + self.operands.iter().map(|x| x.len()).sum::<usize>()
            + self.lowering.as_ref().map_or(0, |x| {
                std::mem::size_of::<NativeReasonLowering>()
                    + x.path.len()
                    + x.site.as_ref().map_or(0, |site| {
                        site.path.len()
                            + site.spelling.as_ref().map_or(0, |spelling| spelling.len())
                    })
            })
            + self.type_transfer.as_ref().map_or(0, |x| {
                std::mem::size_of::<NativeReasonTransfer>() + x.path.len()
            })
    }
    fn allocated_dynamic_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size as alloc;
        self.evidence.as_ref().map_or(0, |x| alloc(x.len()))
            + self.operation.as_ref().map_or(0, |x| alloc(x.len()))
            + self.producer.as_ref().map_or(0, |x| alloc(x.len()))
            + alloc(std::mem::size_of_val(self.operands.as_ref()))
            + self.operands.iter().map(|x| alloc(x.len())).sum::<usize>()
            + self.lowering.as_ref().map_or(0, |x| {
                alloc(std::mem::size_of::<NativeReasonLowering>())
                    + alloc(x.path.len())
                    + x.site.as_ref().map_or(0, |site| {
                        alloc(site.path.len())
                            + site
                                .spelling
                                .as_ref()
                                .map_or(0, |spelling| alloc(spelling.len()))
                    })
            })
            + self.type_transfer.as_ref().map_or(0, |x| {
                alloc(std::mem::size_of::<NativeReasonTransfer>()) + alloc(x.path.len())
            })
    }
}

/// Typed cause for [`QueryReadIncomplete::SemanticEvidenceUnavailable`].
#[derive(Clone, PartialEq, Eq)]
pub enum SemanticEvidenceUnavailableCause {
    /// Semantic-pack activation settled in a terminal unavailable state.
    PackActivationFailed(Box<str>),
    /// Go's selected package inventory has incomplete source membership.
    GoPackageInventoryIncomplete,
    /// A selected file has an incomplete retained parse.
    CppParseIncomplete(Box<str>),
    /// Native reason with its original canonical identity text.
    NativeReason(Box<NativeReason>),
    /// Other provider or semantic-evidence unavailability.
    Detail(Box<str>),
}

impl SemanticEvidenceUnavailableCause {
    pub fn as_str(&self) -> &str {
        match self {
            Self::PackActivationFailed(cause)
            | Self::CppParseIncomplete(cause)
            | Self::Detail(cause) => cause,
            Self::NativeReason(reason) => &reason.json,
            Self::GoPackageInventoryIncomplete => "Go package inventory is incomplete",
        }
    }

    pub fn into_string(self) -> String {
        match self {
            Self::PackActivationFailed(cause)
            | Self::CppParseIncomplete(cause)
            | Self::Detail(cause) => cause.into_string(),
            Self::NativeReason(reason) => reason.json.into_string(),
            Self::GoPackageInventoryIncomplete => "Go package inventory is incomplete".to_owned(),
        }
    }
}

impl std::ops::Deref for SemanticEvidenceUnavailableCause {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for SemanticEvidenceUnavailableCause {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<Box<str>> for SemanticEvidenceUnavailableCause {
    fn from(detail: Box<str>) -> Self {
        Self::Detail(detail)
    }
}

impl From<String> for SemanticEvidenceUnavailableCause {
    fn from(detail: String) -> Self {
        Self::Detail(detail.into_boxed_str())
    }
}

impl From<&str> for SemanticEvidenceUnavailableCause {
    fn from(detail: &str) -> Self {
        Self::Detail(detail.into())
    }
}

impl std::fmt::Display for SemanticEvidenceUnavailableCause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::fmt::Debug for SemanticEvidenceUnavailableCause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PackActivationFailed(cause) => formatter
                .debug_tuple("PackActivationFailed")
                .field(cause)
                .finish(),
            Self::Detail(detail) | Self::CppParseIncomplete(detail) => {
                std::fmt::Debug::fmt(detail, formatter)
            }
            Self::NativeReason(reason) => std::fmt::Debug::fmt(&reason.json, formatter),
            Self::GoPackageInventoryIncomplete => std::fmt::Debug::fmt(self.as_str(), formatter),
        }
    }
}

/// A nonempty, canonical set of selected unit keys.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RustRouteUnits(Box<[[u8; 32]]>);

impl<'de> serde::Deserialize<'de> for RustRouteUnits {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let units = <Vec<[u8; 32]> as serde::Deserialize>::deserialize(deserializer)?;
        if units.is_empty() || units.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(serde::de::Error::custom(
                "route units must be nonempty and canonical",
            ));
        }
        Ok(Self(units.into_boxed_slice()))
    }
}

impl RustRouteUnits {
    pub fn new(units: &[[u8; 32]]) -> Self {
        assert!(!units.is_empty(), "route unit evidence must be nonempty");
        let mut units = units.to_vec();
        units.sort_unstable();
        units.dedup();
        Self(units.into_boxed_slice())
    }
}

/// The source of an incomplete Rust route or package answer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RustRouteEvidenceGap {
    Units(RustRouteUnits),
    SelectedUnitInventory,
    FileUnitListing(Box<str>),
    BroadFileUnitListing(Box<str>),
    OverlayFileOwnership(Box<str>),
    RootUnitListing(Box<str>),
    PackageUnitListing(Box<str>),
    CrateNameUnitListing(Box<str>),
    AddedEdgeMembership(Box<str>),
    InactivePlacement(Box<str>),
    UnrootedReachability(Box<str>),
    CfgRoutes(Box<str>),
    CfgTargetMembership(Box<str>),
    CfgNoTargets(Box<str>),
    CfgBuildScript(Box<str>),
    CfgConfigurationIncomplete(Box<str>),
    CfgConfigurationUnavailable(Box<str>),
}

impl RustRouteEvidenceGap {
    pub fn units(units: &[[u8; 32]]) -> Self {
        Self::Units(RustRouteUnits::new(units))
    }

    /// Lossless canonical payload for replay and evidence identity, never bounded prose.
    pub fn canonical_encoding(&self) -> String {
        serde_json::to_string(self).expect("route evidence gap serializes")
    }

    pub fn decode_canonical(value: &str) -> Option<Self> {
        let gap: Self = serde_json::from_str(value).ok()?;
        (gap.canonical_encoding() == value).then_some(gap)
    }

    pub fn render(&self) -> String {
        match self {
            Self::Units(units) => crate::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "Rust route evidence is incomplete for units {:02x?}",
                    units.0
                ),
                format_args!("Rust route evidence is incomplete for units; detail_kind=UnitKey"),
                units.0.iter(),
            )
            .into_string(),
            _ => format!("{}", RouteGapDisplay(self)),
        }
    }

    pub fn payload_bytes(&self) -> usize {
        use RustRouteEvidenceGap::*;
        match self {
            Units(units) => std::mem::size_of_val(units.0.as_ref()),
            SelectedUnitInventory => 0,
            FileUnitListing(x)
            | BroadFileUnitListing(x)
            | OverlayFileOwnership(x)
            | RootUnitListing(x)
            | PackageUnitListing(x)
            | CrateNameUnitListing(x)
            | AddedEdgeMembership(x)
            | InactivePlacement(x)
            | UnrootedReachability(x)
            | CfgRoutes(x)
            | CfgTargetMembership(x)
            | CfgNoTargets(x)
            | CfgBuildScript(x)
            | CfgConfigurationIncomplete(x)
            | CfgConfigurationUnavailable(x) => x.len(),
        }
    }
}

/// Countable category of deterministic semantic evidence gaps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SemanticEvidenceGapKind {
    Detail,
    NativeReason,
    UnresolvedImport,
    UnanalyzedImportTarget,
    CrossLanguageImportTarget,
}

/// A deterministic semantic gap and its human-readable context.
#[derive(Clone, Eq, PartialEq)]
pub struct SemanticEvidenceGap {
    pub kind: SemanticEvidenceGapKind,
    pub detail: Box<str>,
    native_reason: Option<Box<NativeReasonMetadata>>,
}

impl SemanticEvidenceGap {
    /// Preserve the native reason's identity text with its presentation metadata.
    pub fn native_reason(reason: NativeReason) -> Self {
        Self {
            kind: SemanticEvidenceGapKind::NativeReason,
            detail: reason.json,
            native_reason: Some(Box::new(reason.metadata)),
        }
    }

    pub fn unresolved_import(detail: impl Into<Box<str>>) -> Self {
        Self {
            kind: SemanticEvidenceGapKind::UnresolvedImport,
            detail: detail.into(),
            native_reason: None,
        }
    }

    pub fn unanalyzed_import_target(detail: impl Into<Box<str>>) -> Self {
        Self {
            kind: SemanticEvidenceGapKind::UnanalyzedImportTarget,
            detail: detail.into(),
            native_reason: None,
        }
    }

    pub fn cross_language_import_target(detail: impl Into<Box<str>>) -> Self {
        Self {
            kind: SemanticEvidenceGapKind::CrossLanguageImportTarget,
            detail: detail.into(),
            native_reason: None,
        }
    }

    pub fn into_string(self) -> String {
        self.detail.into_string()
    }
}

impl From<Box<str>> for SemanticEvidenceGap {
    fn from(detail: Box<str>) -> Self {
        Self {
            kind: SemanticEvidenceGapKind::Detail,
            detail,
            native_reason: None,
        }
    }
}
impl From<String> for SemanticEvidenceGap {
    fn from(detail: String) -> Self {
        detail.into_boxed_str().into()
    }
}
impl From<&str> for SemanticEvidenceGap {
    fn from(detail: &str) -> Self {
        Box::<str>::from(detail).into()
    }
}

impl crate::retention_budget::RetainedBytes for SemanticEvidenceGap {
    fn retained_bytes(&self) -> usize {
        self.detail.len()
            + self
                .native_reason
                .as_ref()
                .map_or(0, |reason| reason.retained_heap_bytes())
    }
}

impl std::ops::Deref for SemanticEvidenceGap {
    type Target = str;
    fn deref(&self) -> &str {
        &self.detail
    }
}
impl AsRef<str> for SemanticEvidenceGap {
    fn as_ref(&self) -> &str {
        &self.detail
    }
}
impl std::fmt::Display for SemanticEvidenceGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.detail.fmt(f)
    }
}
impl std::fmt::Debug for SemanticEvidenceGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            SemanticEvidenceGapKind::Detail | SemanticEvidenceGapKind::NativeReason => {
                std::fmt::Debug::fmt(&self.detail, f)
            }
            SemanticEvidenceGapKind::UnresolvedImport => f
                .debug_struct("UnresolvedImport")
                .field("detail", &self.detail)
                .finish(),
            SemanticEvidenceGapKind::UnanalyzedImportTarget => f
                .debug_struct("UnanalyzedImportTarget")
                .field("detail", &self.detail)
                .finish(),
            SemanticEvidenceGapKind::CrossLanguageImportTarget => f
                .debug_struct("CrossLanguageImportTarget")
                .field("detail", &self.detail)
                .finish(),
        }
    }
}

/// A typed reason a request could not establish a complete read.
///
/// `Debug` renders into public diagnostic text, so it omits a `Global` proof
/// stop scope: an unclassified stop prints exactly as it did before the scope
/// existed, and only a per-site stop names its scope.
#[derive(Clone, PartialEq, Eq)]
pub enum QueryReadIncomplete {
    /// One source provenance layer around the original cause.
    Attributed(Arc<AttributedQueryReadIncomplete>),
    /// Cooperative cancellation stopped a read before it could establish a
    /// complete answer.
    Cancelled,
    /// A carried budget refusal stopped execution.
    BudgetRefusal,
    /// An engine producer violated an internal contract. Never content or reusable.
    InternalInvariant(&'static str),
    /// An external provider is not prepared for this execution.
    ProviderNotPrepared,
    /// A language proof stopped before establishing its result. The optional
    /// cause distinguishes operational failure from a deterministic semantic gap.
    ProofStopped {
        stop: ProofStop,
        scope: ProofStopScope,
    },
    /// The structured source needed by a read was unavailable.
    StructureUnavailable(ProjectFile),
    /// Structured semantic evidence required for a complete answer was
    /// unavailable or incomplete.
    SemanticEvidenceUnavailable(SemanticEvidenceUnavailableCause),
    /// Semantic models were selected but their overlay has not been published.
    SemanticModelsPending,
    /// A dependency's content or declared configuration deterministically
    /// prevents a complete external surface. Retained entries replay this gap.
    ArtifactUnavailable(Box<str>),
    /// Snapshot-deterministic unknown or unsupported semantics. The partial
    /// answer remains incomplete, but its named inputs can be replayed.
    SemanticEvidenceGap(SemanticEvidenceGap),
    /// Structured, deterministic Rust route evidence.
    RouteEvidenceGap(Box<RustRouteEvidenceGap>),
    /// A store failure prevented a read from establishing a complete answer.
    StoreFailure(StoreError),
    /// A persisted resolution gap read with its typed producer origin. Only an
    /// origin certified by `gap_origin_is_deterministic` is content-determined;
    /// every other origin stays an operational Provider stop.
    ///
    /// Built only from a persisted resolution-gap row (the `Native::StoredGap`
    /// fallback of native definition resolution) or from a certified replay of
    /// one. The request-local inert-Drop memo relies on this: it treats every
    /// origin as a function of the inputs its key pins. A producer that
    /// derives an origin from transient state must use another variant.
    GapOrigin(crate::analyzer::structural::resolution::ResolutionGapOrigin),
}

// The boxed route gap must not grow the baseline's five-word receipt layout.
const _: () =
    assert!(std::mem::size_of::<QueryReadIncomplete>() <= 5 * std::mem::size_of::<usize>());

impl std::fmt::Debug for QueryReadIncomplete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Attributed(data) => f.debug_tuple("Attributed").field(data).finish(),
            Self::Cancelled => f.write_str("Cancelled"),
            Self::ProviderNotPrepared => f.write_str("ProviderNotPrepared"),
            Self::BudgetRefusal => f.write_str("BudgetRefusal"),
            Self::InternalInvariant(detail) => {
                f.debug_tuple("InternalInvariant").field(detail).finish()
            }
            Self::ProofStopped { stop, scope } => {
                let mut rendered = f.debug_struct("ProofStopped");
                rendered
                    .field("reason", &stop.reason())
                    .field("cause", &stop.cause());
                if *scope == ProofStopScope::PerSiteResolutionLimit {
                    rendered.field("scope", scope);
                }
                rendered.finish()
            }
            Self::StructureUnavailable(file) => {
                f.debug_tuple("StructureUnavailable").field(file).finish()
            }
            Self::SemanticEvidenceUnavailable(detail) => f
                .debug_tuple("SemanticEvidenceUnavailable")
                .field(detail)
                .finish(),
            Self::SemanticModelsPending => f.write_str("SemanticModelsPending"),
            Self::ArtifactUnavailable(detail) => {
                f.debug_tuple("ArtifactUnavailable").field(detail).finish()
            }
            Self::SemanticEvidenceGap(detail) => {
                f.debug_tuple("SemanticEvidenceGap").field(detail).finish()
            }
            Self::RouteEvidenceGap(gap) => f
                .debug_tuple("SemanticEvidenceGap")
                .field(&gap.render())
                .finish(),
            Self::StoreFailure(error) => f.debug_tuple("StoreFailure").field(error).finish(),
            Self::GapOrigin(origin) => f.debug_tuple("GapOrigin").field(origin).finish(),
        }
    }
}

/// A borrowed, streaming presentation of a read cause for bounded diagnostics.
pub struct ReadCauseDisplay<'a>(pub &'a QueryReadIncomplete);

impl std::fmt::Debug for ReadCauseDisplay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for ReadCauseDisplay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use QueryReadIncomplete::*;
        match self.0 {
            Attributed(data) => {
                let lookup = &data.lookup;
                write!(
                    f,
                    "attributed(file={:?}, span={}..{}, name={:?}, tier={}, cause={})",
                    lookup.file,
                    lookup.byte_span.start,
                    lookup.byte_span.end,
                    lookup.name,
                    lookup.tier,
                    ReadCauseDisplay(&data.cause)
                )
            }
            Cancelled => f.write_str("cancelled"),
            BudgetRefusal => f.write_str("budget_refusal"),
            InternalInvariant(detail) => write!(f, "internal_invariant(detail={detail:?})"),
            ProofStopped { stop, scope } => {
                write!(f, "proof_stopped(reason={:?}, cause=", stop.reason())?;
                match stop.cause() {
                    Some(cause) => write!(f, "{cause:?}")?,
                    None => f.write_str("none")?,
                }
                if *scope == ProofStopScope::PerSiteResolutionLimit {
                    f.write_str(", scope=per_site_resolution_limit")?;
                }
                f.write_str(")")
            }
            StructureUnavailable(file) => write!(f, "structure_unavailable(file={file:?})"),
            SemanticEvidenceUnavailable(cause) => {
                f.write_str("semantic_evidence_unavailable(")?;
                match cause {
                    SemanticEvidenceUnavailableCause::NativeReason(reason) => {
                        write_native_reason(f, &reason.metadata)?
                    }
                    SemanticEvidenceUnavailableCause::PackActivationFailed(text) => {
                        write!(f, "pack_activation_failed, detail={text:?}")?
                    }
                    SemanticEvidenceUnavailableCause::CppParseIncomplete(text) => {
                        write!(f, "cpp_parse_incomplete, detail={text:?}")?
                    }
                    SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete => {
                        f.write_str("go_package_inventory_incomplete, detail=\"Go package inventory is incomplete\"")?
                    }
                    SemanticEvidenceUnavailableCause::Detail(text) => write!(f, "detail={text:?}")?,
                }
                f.write_str(")")
            }
            ProviderNotPrepared => f.write_str("provider_not_prepared"),
            SemanticModelsPending => f.write_str("semantic_models_pending"),
            ArtifactUnavailable(text) => write!(f, "artifact_unavailable(detail={text:?})"),
            SemanticEvidenceGap(gap) => {
                f.write_str("semantic_evidence_gap(")?;
                if let Some(reason) = &gap.native_reason {
                    write_native_reason(f, reason)?;
                } else {
                    let kind = match gap.kind {
                        SemanticEvidenceGapKind::Detail => "detail",
                        SemanticEvidenceGapKind::UnresolvedImport => "unresolved_import",
                        SemanticEvidenceGapKind::UnanalyzedImportTarget => {
                            "unanalyzed_import_target"
                        }
                        SemanticEvidenceGapKind::CrossLanguageImportTarget => {
                            "cross_language_import_target"
                        }
                        SemanticEvidenceGapKind::NativeReason => {
                            unreachable!("native reason requires metadata")
                        }
                    };
                    write!(f, "kind={kind}, detail={:?}", gap.detail)?;
                }
                f.write_str(")")
            }
            RouteEvidenceGap(gap) => {
                write!(
                    f,
                    "route_evidence_gap(detail={})",
                    DebugText(RouteGapDisplay(gap))
                )
            }
            StoreFailure(error) => write!(
                f,
                "store_failure(message={:?}, kind={:?}, missing_required_source_facts={})",
                error.message(),
                error.kind,
                error.missing_required_source_facts
            ),
            GapOrigin(origin) => {
                use crate::analyzer::structural::resolution::ResolutionGapOrigin::*;
                match origin {
                    Extracted(kind) => write!(f, "gap_origin(extracted, kind={})", kind.label()),
                    UnsupportedActivation(hoisting) => write!(
                        f,
                        "gap_origin(unsupported_activation, hoisting={})",
                        hoisting.label()
                    ),
                    QualifiedReference => f.write_str("gap_origin(qualified_reference)"),
                    MissingBinder => f.write_str("gap_origin(missing_binder)"),
                    ExternalPreludeBoundary => f.write_str("gap_origin(external_prelude_boundary)"),
                }
            }
        }
    }
}

fn write_native_reason(
    f: &mut std::fmt::Formatter<'_>,
    reason: &NativeReasonMetadata,
) -> std::fmt::Result {
    write!(f, "native_reason, determinism={}", reason.determinism)?;
    if let Some(cause) = reason.request_cause {
        write!(f, ", request_cause={cause}")?;
    }
    if let Some(producer) = &reason.producer {
        write!(f, ", producer={producer:?}")?;
    }
    if reason.producer.is_some() {
        match &reason.evidence {
            Some(evidence) => {
                f.write_str(", evidence=")?;
                crate::bounded_output::write_bounded_single_line(
                    f,
                    evidence,
                    MAX_NATIVE_REASON_EVIDENCE_BYTES,
                )?;
            }
            None => f.write_str(", evidence=omitted")?,
        }
    }
    if let Some(operation) = &reason.operation {
        write!(f, ", operation={operation:?}, operands=[")?;
        for (index, operand) in reason.operands.iter().enumerate() {
            if index != 0 {
                f.write_str(", ")?;
            }
            write!(f, "{operand:?}")?;
        }
        f.write_str("]")?;
    }
    if let Some(lowering) = &reason.lowering {
        write!(
            f,
            ", lowering(origin={}, path={:?}, site=",
            lowering.origin, lowering.path
        )?;
        if let Some(site) = &lowering.site {
            write!(
                f,
                "site(path={:?}, line={}, column={}, spelling=",
                site.path, site.line, site.column
            )?;
            match &site.spelling {
                Some(spelling) => write!(f, "{spelling:?}")?,
                None => f.write_str("none")?,
            }
            if let Some(bytes) = site.spelling_omitted_bytes {
                write!(f, ", spelling_omitted_bytes={bytes}")?;
            }
            f.write_str(")")?;
        } else {
            f.write_str("none")?;
        }
        f.write_str(")")?;
    }
    if let Some(transfer) = &reason.type_transfer {
        write!(
            f,
            ", type_transfer(kind={}, path={:?}, indirection_delta={}, reference_indirection_delta={})",
            transfer.kind,
            transfer.path,
            transfer.indirection_delta,
            transfer.reference_indirection_delta
        )?;
    }
    if let Some(inputs) = reason.snapshot_inputs {
        write!(f, ", snapshot_inputs={inputs}")?;
    }
    Ok(())
}

const MAX_NATIVE_REASON_EVIDENCE_BYTES: usize = 1024;

/// Streams a `Display` value the way `Debug` writes a `str`: quoted and escaped.
pub struct DebugText<T>(pub T);
impl<T: std::fmt::Display> std::fmt::Display for DebugText<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Escape<'a, 'b>(&'a mut std::fmt::Formatter<'b>);
        impl std::fmt::Write for Escape<'_, '_> {
            fn write_str(&mut self, text: &str) -> std::fmt::Result {
                for c in text.chars() {
                    match c {
                        // `str` Debug leaves a single quote bare; `char` Debug escapes it.
                        '\'' => self.0.write_char(c)?,
                        _ => write!(self.0, "{}", c.escape_debug())?,
                    }
                }
                Ok(())
            }
        }
        use std::fmt::Write as _;
        f.write_char('"')?;
        write!(Escape(f), "{}", self.0)?;
        f.write_char('"')
    }
}

struct RouteGapDisplay<'a>(&'a RustRouteEvidenceGap);
impl std::fmt::Display for RouteGapDisplay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use RustRouteEvidenceGap::*;
        match self.0 {
            // The bounded rendering, as before: total, retained sample and omitted count.
            Units(_) => f.write_str(&self.0.render()),
            SelectedUnitInventory => f.write_str(
                "Rust route evidence is incomplete: selected unit inventory is incomplete",
            ),
            InactivePlacement(x) => write!(
                f,
                "Rust route evidence is incomplete for a file placed only under an inactive or unknown cfg: {x:?}"
            ),
            UnrootedReachability(x) => write!(
                f,
                "Rust route reachability is incomplete for a file with no Cargo target roots: {x:?}"
            ),
            FileUnitListing(x) => write!(
                f,
                "Rust route evidence is incomplete: file unit listing for {x:?}"
            ),
            BroadFileUnitListing(x) => write!(
                f,
                "Rust route evidence is incomplete: broad file placement unit listing for {x:?}"
            ),
            OverlayFileOwnership(x) => write!(
                f,
                "Rust route evidence is incomplete: overlay file ownership for {x:?}"
            ),
            RootUnitListing(x) => write!(
                f,
                "Rust route evidence is incomplete: root unit listing for {x:?}"
            ),
            PackageUnitListing(x) => write!(
                f,
                "Rust route evidence is incomplete: package unit listing for {x:?}"
            ),
            CrateNameUnitListing(x) => write!(
                f,
                "Rust route evidence is incomplete: crate name unit listing for {x:?}"
            ),
            AddedEdgeMembership(x) => write!(
                f,
                "Rust route evidence is incomplete: added edge membership for {x:?}"
            ),
            CfgRoutes(x) => write!(f, "Rust route evidence is incomplete: cfg routes for {x:?}"),
            CfgTargetMembership(x) => write!(
                f,
                "Rust route evidence is incomplete: cfg target membership for {x:?}"
            ),
            CfgNoTargets(x) => write!(
                f,
                "Rust route evidence is incomplete: no cfg targets for {x:?}"
            ),
            CfgBuildScript(x) => write!(
                f,
                "Rust route evidence is incomplete: build-script cfg for {x}"
            ),
            CfgConfigurationIncomplete(x) => write!(
                f,
                "Rust route evidence is incomplete: cfg configuration incomplete for {x}"
            ),
            CfgConfigurationUnavailable(x) => write!(
                f,
                "Rust route evidence is incomplete: cfg configuration unavailable for {x}"
            ),
        }
    }
}

impl QueryReadIncomplete {
    /// The scope of every proof stop that is not a per-site resolution limit.
    /// A construction site names it explicitly so no stop becomes per-site by
    /// omission.
    pub const GLOBAL_STOP: ProofStopScope = ProofStopScope::Global;

    /// The analyzer generation's own bytes for `file` cannot be read now: the
    /// working tree holds another revision and no retained or object-database
    /// copy exists, or the generation's membership cannot prove whether it
    /// selected the path at all. That is execution state, not a property of
    /// the generation's content, so the gap carries a provider cause and an
    /// answer that consumed it is never persisted under unchanged inputs.
    pub fn generation_source_unavailable(file: &ProjectFile) -> Self {
        Self::SemanticEvidenceUnavailable(
            format!(
                "generation source unavailable for {}",
                file.rel_path().display()
            )
            .into(),
        )
    }

    /// Whether a read gap invalidates positive evidence as well as absence.
    pub fn invalidates_positive_evidence(&self) -> bool {
        self.execution_cause().is_some()
            || matches!(self.base_cause(), Self::StructureUnavailable(_))
    }

    /// Attach one layer, rejecting accidental nested annotations.
    pub fn attributed(self, lookup: QueryLookupProvenance) -> Self {
        assert!(
            !matches!(self, Self::Attributed(_)),
            "nested lookup provenance"
        );
        Self::Attributed(Arc::new(AttributedQueryReadIncomplete {
            lookup,
            cause: self,
        }))
    }

    pub fn lookup_provenance(&self) -> Option<&QueryLookupProvenance> {
        match self {
            Self::Attributed(data) => Some(&data.lookup),
            _ => None,
        }
    }

    /// Inspect classification without discarding provenance from receipts.
    pub fn base_cause(&self) -> &Self {
        match self {
            Self::Attributed(data) => &data.cause,
            _ => self,
        }
    }

    /// Requested retained payload layout, excluding this inline enum value.
    pub fn retained_payload_bytes(&self) -> usize {
        use crate::retention_budget::RetainedBytes;
        match self {
            Self::Attributed(data) => {
                // Follow RetainedBytes for Arc<str>: payload plus both counters.
                2 * std::mem::size_of::<usize>()
                    + std::mem::size_of::<AttributedQueryReadIncomplete>()
                    + data.lookup.file.retained_heap_bytes()
                    + data.lookup.name.len()
                    + data.cause.retained_payload_bytes()
            }
            Self::ArtifactUnavailable(text) => text.len(),
            Self::SemanticEvidenceGap(text) => text.retained_bytes(),
            Self::RouteEvidenceGap(gap) => {
                std::mem::size_of::<RustRouteEvidenceGap>() + gap.payload_bytes()
            }
            Self::SemanticEvidenceUnavailable(SemanticEvidenceUnavailableCause::NativeReason(
                reason,
            )) => {
                reason.json.len()
                    + std::mem::size_of::<NativeReason>()
                    + reason.metadata.dynamic_bytes()
            }
            Self::SemanticEvidenceUnavailable(cause) => cause.as_str().len(),
            Self::StructureUnavailable(file) => file.retained_heap_bytes(),
            Self::StoreFailure(error) => error.retained_bytes() - std::mem::size_of::<StoreError>(),
            Self::Cancelled
            | Self::ProviderNotPrepared
            | Self::BudgetRefusal
            | Self::InternalInvariant(_)
            | Self::SemanticModelsPending
            | Self::ProofStopped { .. }
            | Self::GapOrigin(_) => 0,
        }
    }

    /// [`Self::retained_payload_bytes`] with every owned buffer rounded to its
    /// allocation, for pure evictable caches. Refusing admission checks keep
    /// the requested-byte form.
    pub fn allocated_payload_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        match self {
            Self::Attributed(data) => {
                allocation_size(
                    2 * std::mem::size_of::<usize>()
                        + std::mem::size_of::<AttributedQueryReadIncomplete>(),
                ) + data.lookup.file.allocated_heap_bytes()
                    + allocation_size(data.lookup.name.len())
                    + data.cause.allocated_payload_bytes()
            }
            Self::ArtifactUnavailable(text) => allocation_size(text.len()),
            Self::SemanticEvidenceGap(text) => {
                allocation_size(text.len())
                    + text.native_reason.as_ref().map_or(0, |reason| {
                        allocation_size(std::mem::size_of::<NativeReasonMetadata>())
                            + reason.allocated_dynamic_bytes()
                    })
            }
            Self::RouteEvidenceGap(gap) => {
                allocation_size(std::mem::size_of::<RustRouteEvidenceGap>())
                    + allocation_size(gap.payload_bytes())
            }
            Self::SemanticEvidenceUnavailable(SemanticEvidenceUnavailableCause::NativeReason(
                reason,
            )) => {
                allocation_size(reason.json.len())
                    + allocation_size(std::mem::size_of::<NativeReason>())
                    + reason.metadata.allocated_dynamic_bytes()
            }
            Self::SemanticEvidenceUnavailable(cause) => allocation_size(cause.as_str().len()),
            Self::StructureUnavailable(file) => file.allocated_heap_bytes(),
            Self::StoreFailure(error) => allocation_size(error.retained_message_capacity()),
            Self::Cancelled
            | Self::ProviderNotPrepared
            | Self::BudgetRefusal
            | Self::InternalInvariant(_)
            | Self::SemanticModelsPending
            | Self::ProofStopped { .. }
            | Self::GapOrigin(_) => 0,
        }
    }

    /// Lossless identity of a returned deterministic cause, including lookup
    /// attribution. Operational or unregistered stops cannot authorize reuse.
    #[doc(hidden)]
    pub fn canonical_replay_key(&self) -> Option<Vec<u8>> {
        let (cause, lookup) = match self {
            Self::Attributed(data) => {
                let AttributedQueryReadIncomplete { lookup, cause } = data.as_ref();
                let QueryLookupProvenance {
                    file,
                    byte_span,
                    name,
                    tier,
                } = lookup;
                let lookup = (
                    // Memory-only identity: preserve native root and relative
                    // path bytes, including Unix non-UTF-8 and Windows WTF-8.
                    file.root().as_os_str().as_encoded_bytes(),
                    file.rel_path().as_os_str().as_encoded_bytes(),
                    byte_span.start as u64,
                    byte_span.end as u64,
                    name.as_ref(),
                    *tier,
                );
                (cause, Some(lookup))
            }
            cause => (cause, None),
        };
        let gap_origin;
        let route_gap;
        let (kind, body) = match cause {
            Self::GapOrigin(origin) if self.has_stable_replay_reason() => {
                gap_origin = format!("{origin:?}");
                ("gap-origin", gap_origin.as_str())
            }
            Self::RouteEvidenceGap(gap) => {
                route_gap = gap.canonical_encoding();
                ("route-gap", route_gap.as_str())
            }
            Self::ArtifactUnavailable(body) => ("artifact", body.as_ref()),
            Self::SemanticEvidenceGap(body) => (
                match body.kind {
                    SemanticEvidenceGapKind::Detail | SemanticEvidenceGapKind::NativeReason => {
                        "gap"
                    }
                    SemanticEvidenceGapKind::UnresolvedImport => "unresolved-import",
                    SemanticEvidenceGapKind::UnanalyzedImportTarget => "unanalyzed-import-target",
                    SemanticEvidenceGapKind::CrossLanguageImportTarget => {
                        "cross-language-import-target"
                    }
                },
                body.as_ref(),
            ),
            Self::ProofStopped {
                stop: ProofStop::Content(reason),
                ..
            } if DETERMINISTIC_PROOF_STOP_LABELS.contains(reason) => ("proof", *reason),
            Self::Attributed(_)
            | Self::Cancelled
            | Self::ProviderNotPrepared
            | Self::BudgetRefusal
            | Self::InternalInvariant(_)
            | Self::ProofStopped { .. }
            | Self::StructureUnavailable(_)
            | Self::SemanticEvidenceUnavailable(_)
            | Self::SemanticModelsPending
            | Self::GapOrigin(_)
            | Self::StoreFailure(_) => return None,
        };
        Some(serde_json::to_vec(&(kind, body, lookup)).expect("typed cause fields serialize"))
    }

    /// The one precedence every merge, completion and presentation order
    /// shares; the lower rank is reported. Independent of variant and reason:
    /// 0 an execution-dependent cause that reaches beyond one site, 1 a
    /// per-site resolution-limit stop (execution-dependent, Budget), 2 a
    /// deterministic content gap. A per-site stop must not hide a global one,
    /// and a content gap must not hide a per-site stop: its cause would turn a
    /// stopped proof into a content answer (#16074).
    #[doc(hidden)]
    pub fn precedence_rank(&self) -> u8 {
        match self.base_cause() {
            Self::ProofStopped {
                scope: ProofStopScope::PerSiteResolutionLimit,
                ..
            } => 1,
            _ if self.is_execution_dependent() => 0,
            _ => 2,
        }
    }

    /// Stable presentation order for completion reasons, independent of capture
    /// and memo replay order. Execution failures sort before content gaps, as in
    /// `merge_optional`. Specific causes precede registered empty-unit gaps;
    /// content and lookup provenance then break ties without changing the cause.
    /// This is an answer presentation key, never a cache-admission certificate.
    #[doc(hidden)]
    pub fn answer_order_key(&self) -> Vec<u8> {
        // These registered empty-unit causes carry less evidence than a
        // concrete lookup, unit identity or other specific refusal. Classify
        // exact producer values only: never parse IDs out of diagnostic prose.
        // Keep this specificity order here, shared by selection and rendering.
        const EMPTY_UNIT_GAPS: &[&str] = &["selected Rust crate membership is incomplete: []"];
        let specificity = match self.base_cause() {
            Self::SemanticEvidenceGap(body) if EMPTY_UNIT_GAPS.contains(&body.as_ref()) => 1,
            Self::RouteEvidenceGap(gap)
                if matches!(gap.as_ref(), RustRouteEvidenceGap::SelectedUnitInventory) =>
            {
                1
            }
            _ => 0,
        };
        let (kind, body) = match self.base_cause() {
            Self::Attributed(_) => unreachable!("lookup provenance cannot nest"),
            Self::Cancelled => ("cancelled", String::new()),
            Self::ProviderNotPrepared => ("provider_not_prepared", String::new()),
            Self::BudgetRefusal => ("budget_refusal", String::new()),
            Self::InternalInvariant(detail) => ("internal_invariant", (*detail).to_owned()),
            Self::ProofStopped { stop, .. } => {
                ("proof", format!("{}\0{:?}", stop.reason(), stop.cause()))
            }
            Self::StructureUnavailable(file) => ("structure", format!("{file:?}")),
            Self::SemanticEvidenceUnavailable(cause) => match cause {
                SemanticEvidenceUnavailableCause::PackActivationFailed(text) => {
                    ("pack_activation_failed", text.to_string())
                }
                SemanticEvidenceUnavailableCause::Detail(text)
                | SemanticEvidenceUnavailableCause::CppParseIncomplete(text) => {
                    ("unavailable", text.to_string())
                }
                SemanticEvidenceUnavailableCause::NativeReason(_)
                | SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete => {
                    ("unavailable", cause.as_str().to_owned())
                }
            },
            Self::SemanticModelsPending => ("models_pending", String::new()),
            Self::ArtifactUnavailable(text) => ("artifact", text.to_string()),
            Self::SemanticEvidenceGap(text) => ("gap", text.to_string()),
            Self::RouteEvidenceGap(gap) => ("gap", gap.render()),
            Self::StoreFailure(error) => ("store", format!("{error:?}")),
            Self::GapOrigin(origin) => ("gap-origin", format!("{origin:?}")),
        };
        let lookup = self.lookup_provenance().map(|lookup| {
            (
                // Debug renders both root and relative path, including
                // non-UTF-8 path bytes. Equal display keys must not hide a
                // different file when completion is rendered with Debug.
                format!("{:?}", lookup.file),
                lookup.byte_span.start as u64,
                lookup.byte_span.end as u64,
                lookup.name.as_ref(),
                lookup.tier,
            )
        });
        let route_tiebreaker = match self.base_cause() {
            Self::RouteEvidenceGap(gap) => Some(gap.canonical_encoding()),
            _ => None,
        };
        serde_json::to_vec(&(
            self.precedence_rank(),
            specificity,
            kind,
            body,
            lookup,
            route_tiebreaker,
        ))
        .expect("typed presentation fields serialize")
    }

    /// Stable replay representation. Unknown typed stops fail closed.
    pub fn stable_replay_reason(&self) -> Option<String> {
        if let Self::RouteEvidenceGap(gap) = self.base_cause() {
            return Some(format!("route-gap-v1\0{}", gap.canonical_encoding()));
        }
        if let Self::GapOrigin(origin) = self.base_cause() {
            return crate::analyzer::structural::resolution::gap_origin_is_deterministic(origin)
                .then(|| {
                    debug_assert!(
                        crate::analyzer::structural::resolution::CERTIFIED_GAP_ORIGINS
                            .contains(origin)
                    );
                    format!("gap-origin\0{origin:?}")
                });
        }
        self.replay_reason_parts()
            .map(|(kind, reason)| format!("{kind}\0{reason}"))
    }

    /// Inspect registered replay provenance without allocating rendered prose.
    pub fn has_stable_replay_reason(&self) -> bool {
        match self.base_cause() {
            Self::GapOrigin(origin) => {
                crate::analyzer::structural::resolution::gap_origin_is_deterministic(origin)
            }
            Self::RouteEvidenceGap(_) => true,
            _ => self.replay_reason_parts().is_some(),
        }
    }

    fn replay_reason_parts(&self) -> Option<(&'static str, &str)> {
        match self.base_cause() {
            Self::ArtifactUnavailable(value) => Some(("artifact", value)),
            Self::SemanticEvidenceGap(value) => Some((
                match value.kind {
                    SemanticEvidenceGapKind::Detail | SemanticEvidenceGapKind::NativeReason => {
                        "gap"
                    }
                    SemanticEvidenceGapKind::UnresolvedImport => "unresolved-import",
                    SemanticEvidenceGapKind::UnanalyzedImportTarget => "unanalyzed-import-target",
                    SemanticEvidenceGapKind::CrossLanguageImportTarget => {
                        "cross-language-import-target"
                    }
                },
                value.as_ref(),
            )),
            Self::ProofStopped {
                stop: ProofStop::Content(reason),
                ..
            } if DETERMINISTIC_PROOF_STOP_LABELS.contains(reason) => Some(("proof", reason)),
            _ => None,
        }
    }

    /// Registered reason label shared by query consumers.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Attributed(data) => data.cause.label(),
            Self::ProofStopped { .. } => match self.execution_cause() {
                None => "semantic_evidence_gap",
                Some(crate::analyzer::derivation_cause::DerivationExecutionCause::Cancelled) => {
                    "cancelled"
                }
                Some(_) => "semantic_evidence_unavailable",
            },
            Self::ProviderNotPrepared => "semantic_evidence_unavailable",
            Self::SemanticModelsPending => "semantic_models_pending",
            Self::Cancelled => "cancelled",
            Self::BudgetRefusal => "semantic_evidence_unavailable",
            Self::InternalInvariant(_) => "internal_invariant",
            Self::StructureUnavailable(_) => "structure_unavailable",
            Self::SemanticEvidenceUnavailable(_) => "semantic_evidence_unavailable",
            Self::ArtifactUnavailable(_) => "artifact_unavailable",
            Self::SemanticEvidenceGap(_) | Self::RouteEvidenceGap(_) => "semantic_evidence_gap",
            Self::StoreFailure(_) => "store_failure",
            Self::GapOrigin(origin) => {
                if crate::analyzer::structural::resolution::gap_origin_is_deterministic(origin) {
                    "semantic_evidence_gap"
                } else {
                    "semantic_evidence_unavailable"
                }
            }
        }
    }

    /// Combine two reasons observed for one lookup. An execution-dependent
    /// reason (cancellation, a store failure, or a provider failure) is not
    /// hidden by an earlier stable content gap.
    pub fn merge_optional(first: Option<Self>, second: Option<Self>) -> Option<Self> {
        match (first, second) {
            (Some(first), Some(second)) => Some(
                if first == second
                    || (first.precedence_rank(), first.answer_order_key())
                        <= (second.precedence_rank(), second.answer_order_key())
                {
                    first
                } else {
                    second
                },
            ),
            (first, second) => first.or(second),
        }
    }

    /// Structural admission refusals and typed semantic gaps are properties of
    /// recorded inputs. Unclassified semantic failures remain conservative;
    /// typed producers use SemanticEvidenceGap only for deterministic gaps.
    pub fn is_execution_dependent(&self) -> bool {
        self.execution_cause().is_some()
    }

    /// Whether this reason concerns the request that recorded it, not the
    /// question that request asked (cancellation). Another request sharing the
    /// answer must not adopt it; it recomputes.
    pub fn belongs_to_leader_request(&self) -> bool {
        self.execution_cause()
            == Some(crate::analyzer::derivation_cause::DerivationExecutionCause::Cancelled)
    }

    /// Operational provenance of an incomplete read, independent of its value.
    pub fn execution_cause(
        &self,
    ) -> Option<crate::analyzer::derivation_cause::DerivationExecutionCause> {
        use crate::analyzer::derivation_cause::DerivationExecutionCause;
        match self {
            Self::Attributed(data) => data.cause.execution_cause(),
            Self::ProofStopped { stop, .. } => stop.cause().or_else(|| {
                (!DETERMINISTIC_PROOF_STOP_LABELS.contains(&stop.reason()))
                    .then_some(DerivationExecutionCause::Provider)
            }),
            Self::StructureUnavailable(_)
            | Self::ArtifactUnavailable(_)
            | Self::SemanticEvidenceGap(_)
            | Self::RouteEvidenceGap(_) => None,
            Self::Cancelled => Some(DerivationExecutionCause::Cancelled),
            Self::BudgetRefusal => Some(DerivationExecutionCause::Budget),
            Self::StoreFailure(_)
            | Self::ProviderNotPrepared
            | Self::InternalInvariant(_)
            | Self::SemanticEvidenceUnavailable(_)
            | Self::SemanticModelsPending => Some(DerivationExecutionCause::Provider),
            Self::GapOrigin(origin) => {
                (!crate::analyzer::structural::resolution::gap_origin_is_deterministic(origin))
                    .then_some(DerivationExecutionCause::Provider)
            }
        }
    }
}

/// A lookup distinguishes established absence from an incomplete read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupOutcome<T> {
    Found(T),
    NotFound,
    Incomplete(QueryReadIncomplete),
}

impl<T> LookupOutcome<T> {
    /// Convert a set-valued inventory answer. Even an empty inventory is Found;
    /// NotFound is a contract violation at this boundary.
    pub fn into_inventory_result(self) -> Result<T, QueryReadIncomplete> {
        match self {
            Self::Found(value) => Ok(value),
            Self::Incomplete(reason) => Err(reason),
            Self::NotFound => unreachable!("an inventory always has a set answer"),
        }
    }
}

/// Converts a lookup's plain answer, treating None as established absence.
/// Sound only where read failures cannot hide behind None: inside
/// `capture_lookup_answer`, which turns any captured read failure into
/// Incomplete, or for a fixed in-memory index that is complete by
/// construction. Never use it to wrap an uncaptured store-backed lookup.
impl<T> From<Option<T>> for LookupOutcome<T> {
    fn from(value: Option<T>) -> Self {
        match value {
            Some(value) => Self::Found(value),
            None => Self::NotFound,
        }
    }
}

impl From<StoreError> for QueryReadIncomplete {
    fn from(error: StoreError) -> Self {
        Self::StoreFailure(error)
    }
}

impl std::fmt::Display for QueryReadIncomplete {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for QueryReadIncomplete {}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn readable_causes_keep_provenance_and_bound_large_store_errors() {
        use crate::bounded_output::{MAX_DIAGNOSTIC_MESSAGE_BYTES, bounded_diagnostic_items};
        let file = ProjectFile::new(std::env::temp_dir(), "src/lib.rs");
        let lookup = |start| QueryLookupProvenance {
            file: file.clone(),
            byte_span: start..start + 1,
            name: "thing".into(),
            tier: "lexical",
        };
        let gap = QueryReadIncomplete::ArtifactUnavailable("missing".into());
        let reads = [gap.clone().attributed(lookup(1)), gap.attributed(lookup(2))];
        let text = format!(
            "{:?}",
            reads.iter().map(ReadCauseDisplay).collect::<Vec<_>>()
        );
        assert_eq!(text.matches("artifact_unavailable").count(), 2);
        assert!(text.contains("span=1..2") && text.contains("span=2..3"));
        let native = QueryReadIncomplete::SemanticEvidenceUnavailable(
            SemanticEvidenceUnavailableCause::NativeReason(Box::new(NativeReason {
                json: "{\"lowering\":\"secret\"}".into(),
                metadata: NativeReasonMetadata {
                    determinism: "unaudited",
                    request_cause: None,
                    operation: Some("lookup".into()),
                    operands: vec![Box::<str>::from("Result")].into_boxed_slice(),
                    producer: Some("prelude".into()),
                    evidence: Some(r#"[{"invocation":{"path":"src/lib.rs","column":5}}]"#.into()),
                    lowering: Some(Box::new(NativeReasonLowering {
                        origin: "unexpanded_item_macro",
                        path: "src/lib.rs".into(),
                        site: Some(NativeReasonSite {
                            path: "src/lib.rs".into(),
                            line: 4,
                            column: 7,
                            spelling: Some("item".into()),
                            spelling_omitted_bytes: None,
                        }),
                    })),
                    type_transfer: Some(Box::new(NativeReasonTransfer {
                        kind: "unwrap",
                        path: "src/lib.rs".into(),
                        indirection_delta: -1,
                        reference_indirection_delta: 0,
                    })),
                    snapshot_inputs: None,
                },
            })),
        );
        let original = QueryReadIncomplete::SemanticEvidenceUnavailable(
            SemanticEvidenceUnavailableCause::Detail("{\"lowering\":\"secret\"}".into()),
        );
        assert_eq!(native.answer_order_key(), original.answer_order_key());
        let text = format!("{}", ReadCauseDisplay(&native));
        assert!(text.contains("producer=\"prelude\""));
        assert!(text.contains("operands=[\"Result\"]"));
        assert!(text.contains("lowering(origin=unexpanded_item_macro, path=\"src/lib.rs\", site=site(path=\"src/lib.rs\", line=4, column=7, spelling=\"item\"))"));
        assert!(text.contains("type_transfer(kind=unwrap, path=\"src/lib.rs\", indirection_delta=-1, reference_indirection_delta=0)"));
        assert!(
            text.contains("invocation") && text.contains("column") && text.contains("src/lib.rs")
        );
        assert!(
            !text.contains("member_blob")
                && !text.contains("declaration_site")
                && !text.contains("invocation_occurrence")
        );
        assert!(!text.contains("secret"));
        let large = QueryReadIncomplete::StoreFailure(StoreError::new("x".repeat(100_000)));
        let units: Vec<[u8; 32]> = (0..2_000u16)
            .map(|index| {
                let mut key = [0; 32];
                key[..2].copy_from_slice(&index.to_be_bytes());
                key
            })
            .collect();
        let route =
            QueryReadIncomplete::RouteEvidenceGap(Box::new(RustRouteEvidenceGap::units(&units)));
        let route_text = format!("{}", ReadCauseDisplay(&route));
        assert!(route_text.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(route_text.contains("total_items=2000"));
        assert!(route_text.contains("omitted_items="));
        let build_script = QueryReadIncomplete::RouteEvidenceGap(Box::new(
            RustRouteEvidenceGap::CfgBuildScript("a\nb".into()),
        ));
        assert!(format!("{}", ReadCauseDisplay(&build_script)).ends_with("for a\\nb\")"));
        let items = [native, large];
        let output = bounded_diagnostic_items(
            format_args!(
                "read causes: {:?}",
                items.iter().map(ReadCauseDisplay).collect::<Vec<_>>()
            ),
            format_args!("read causes"),
            items.iter().map(ReadCauseDisplay),
        );
        assert!(output.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(output.contains("native_reason"));
        assert!(output.contains("omitted_items=1"));
    }

    #[test]
    fn native_evidence_budget_preserves_following_causes() {
        use crate::bounded_output::bounded_diagnostic_items;
        let evidence = format!("{}\né{}", "x".repeat(941), "z".repeat(10000));
        let native = QueryReadIncomplete::SemanticEvidenceUnavailable(
            SemanticEvidenceUnavailableCause::NativeReason(Box::new(NativeReason {
                json: "{}".into(),
                metadata: NativeReasonMetadata {
                    determinism: "unaudited",
                    request_cause: None,
                    operation: Some("lookup".into()),
                    operands: Box::new([]),
                    producer: Some("producer-name".into()),
                    evidence: Some(evidence.clone().into()),
                    lowering: None,
                    type_transfer: None,
                    snapshot_inputs: None,
                },
            })),
        );
        let other = QueryReadIncomplete::ArtifactUnavailable("later-cause".into());
        let items = [native, other];
        let display = items.iter().map(ReadCauseDisplay).collect::<Vec<_>>();
        let output = bounded_diagnostic_items(
            format_args!("read causes: {display:?}"),
            format_args!("read causes"),
            items.iter().map(ReadCauseDisplay),
        );
        assert!(output.contains("producer-name") && output.contains("lookup"));
        assert!(output.contains("later-cause"));
        assert!(output.contains("\\n"));
        assert!(output.contains(&format!("context_bytes={}", evidence.len())));
        assert!(output.contains("\\n... (context_bytes=10944, context_digest=5483ddd4e7661645)"));
        assert!(!output.contains('é'));
        assert_eq!(&*output, format!("read causes: {display:?}"));
        let mut separators = String::new();
        crate::bounded_output::write_bounded_single_line(
            &mut separators,
            "a\u{2028}b\u{2029}c",
            MAX_NATIVE_REASON_EVIDENCE_BYTES,
        )
        .unwrap();
        assert_eq!(separators, "a\\u{2028}b\\u{2029}c");
    }

    #[test]
    #[hardwon("#8560: typed C++ parse gaps retain operational classification and accounting")]
    fn cpp_parse_gap_preserves_provider_semantics() {
        use crate::analyzer::derivation_cause::DerivationExecutionCause;
        let text = "parse incomplete";
        let cause = SemanticEvidenceUnavailableCause::CppParseIncomplete(text.into());
        assert_eq!(cause.as_str(), text);
        assert_eq!(cause.to_string(), text);
        let typed = QueryReadIncomplete::SemanticEvidenceUnavailable(cause);
        let prior = QueryReadIncomplete::SemanticEvidenceUnavailable(text.into());
        assert_eq!(
            typed.execution_cause(),
            Some(DerivationExecutionCause::Provider)
        );
        assert!(typed.is_execution_dependent());
        assert!(typed.canonical_replay_key().is_none());
        assert!(!typed.has_stable_replay_reason());
        assert_eq!(typed.label(), "semantic_evidence_unavailable");
        assert_eq!(typed.to_string(), prior.to_string());
        assert_eq!(
            typed.retained_payload_bytes(),
            prior.retained_payload_bytes()
        );
        assert_eq!(
            typed.allocated_payload_bytes(),
            prior.allocated_payload_bytes()
        );
    }

    #[test]
    #[hardwon("#17936: route gaps must name the open evidence rather than an empty unit list")]
    fn route_gap_is_typed_stable_and_canonical() {
        let gap = QueryReadIncomplete::RouteEvidenceGap(Box::new(RustRouteEvidenceGap::units(&[
            [2; 32], [1; 32], [2; 32],
        ])));
        let canonical =
            QueryReadIncomplete::RouteEvidenceGap(Box::new(RustRouteEvidenceGap::units(&[
                [1; 32], [2; 32],
            ])));
        assert_eq!(gap, canonical);
        assert_eq!(gap.label(), "semantic_evidence_gap");
        assert_eq!(gap.execution_cause(), None);
        assert!(!gap.invalidates_positive_evidence());
        assert!(gap.has_stable_replay_reason());
        assert!(gap.stable_replay_reason().is_some());
        assert_eq!(gap.canonical_replay_key(), canonical.canonical_replay_key());
        assert!(std::panic::catch_unwind(|| RustRouteEvidenceGap::units(&[])).is_err());
        let selected = QueryReadIncomplete::RouteEvidenceGap(Box::new(
            RustRouteEvidenceGap::SelectedUnitInventory,
        ));
        assert!(gap.answer_order_key() < selected.answer_order_key());
        assert!(gap.retained_payload_bytes() > selected.retained_payload_bytes());
        assert!(gap.allocated_payload_bytes() >= gap.retained_payload_bytes());
    }

    #[test]
    fn route_gap_codec_round_trips_all_causes_and_rejects_invalid_units() {
        use RustRouteEvidenceGap as Gap;
        let payload = || "a\0\"\n/path".into();
        for gap in [
            Gap::units(&[[2; 32], [1; 32]]),
            Gap::SelectedUnitInventory,
            Gap::FileUnitListing(payload()),
            Gap::BroadFileUnitListing(payload()),
            Gap::OverlayFileOwnership(payload()),
            Gap::RootUnitListing(payload()),
            Gap::PackageUnitListing(payload()),
            Gap::CrateNameUnitListing(payload()),
            Gap::AddedEdgeMembership(payload()),
            Gap::InactivePlacement(payload()),
            Gap::UnrootedReachability(payload()),
            Gap::CfgRoutes(payload()),
            Gap::CfgTargetMembership(payload()),
            Gap::CfgNoTargets(payload()),
            Gap::CfgBuildScript(payload()),
            Gap::CfgConfigurationIncomplete(payload()),
            Gap::CfgConfigurationUnavailable(payload()),
        ] {
            assert_eq!(Gap::decode_canonical(&gap.canonical_encoding()), Some(gap));
        }
        assert!(Gap::decode_canonical(r#"{"Units":[]}"#).is_none());
        let duplicate = format!(
            "{{\"Units\":[{0},{0}]}}",
            serde_json::to_string(&[1u8; 32]).unwrap()
        );
        assert!(Gap::decode_canonical(&duplicate).is_none());
        assert!(Gap::decode_canonical("\"SelectedUnitInventory\" ").is_none());
    }

    #[test]
    #[hardwon(
        "#14377: typed activation-failure payload must preserve Debug/Display bytes for general gaps"
    )]
    fn semantic_evidence_unavailable_cause_preserves_detail_rendering_and_distinguishes_pack_failure()
     {
        let detail =
            QueryReadIncomplete::SemanticEvidenceUnavailable("incomplete owner hierarchy".into());
        assert_eq!(
            detail.to_string(),
            "SemanticEvidenceUnavailable(\"incomplete owner hierarchy\")"
        );
        let failed = QueryReadIncomplete::SemanticEvidenceUnavailable(
            SemanticEvidenceUnavailableCause::PackActivationFailed(
                "incomplete owner hierarchy".into(),
            ),
        );
        assert_ne!(detail, failed);
        assert_ne!(detail.answer_order_key(), failed.answer_order_key());
        assert_eq!(
            failed.to_string(),
            "SemanticEvidenceUnavailable(PackActivationFailed(\"incomplete owner hierarchy\"))"
        );
    }
}
