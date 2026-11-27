//! Language capabilities needed by the store and resolution layers.

pub use crate::analyzer::resolution::registry_vocabulary::{
    TypeComponentProjection, TypeComponentSelection,
};
use crate::analyzer::{Language, ProjectFile};

/// One language's bounded classification of selected module declarations.
pub type ModuleDefinitionProvider =
    fn(
        &dyn crate::analyzer::resolution::SelectedTypedFactSource,
        &[crate::analyzer::resolution::SemanticId],
        &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<Vec<crate::analyzer::resolution::SemanticId>>;

/// Operation-owned namespace classification; implementations retain only bounded
/// exact-read memos for the lifetime of the selected typed source.
pub trait NamespaceDefinitionClassifier {
    fn definitions(
        &self,
        selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<
            '_,
        >,
        definitions: &[crate::analyzer::resolution::SemanticId],
        cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<Vec<crate::analyzer::resolution::SemanticId>>;
}

pub type NamespaceDefinitionProvider = fn() -> Box<dyn NamespaceDefinitionClassifier>;

pub use brokk_bifrost_store_api::selection::{BinaryOperationTypeProof, SelectedTypeOwner};

/// Operation-owned language typing. Languages without a provider retain an
/// unproven result; absence never certifies an empty complete value set.
pub trait BinaryOperationTypeProvider: Send + Sync {
    /// Selected references needed by this proof. The enclosing scheduler owns
    /// their evaluation; a prover must never start another evaluation itself.
    #[allow(clippy::too_many_arguments)]
    fn prerequisites(
        &self,
        _source: &dyn SelectedTypeHeadSource,
        _operator: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryOperator,
        _output: crate::analyzer::resolution::SemanticId,
        _left: crate::analyzer::resolution::ResolutionSlotValue,
        _right: crate::analyzer::resolution::ResolutionSlotValue,
        _right_reference: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryReference,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<Vec<crate::analyzer::resolution::SemanticId>> {
        Ok(Vec::new())
    }
    #[allow(clippy::too_many_arguments)]
    fn prove(
        &self,
        source: &mut dyn SelectedTypeHeadSource,
        operator: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryOperator,
        output: crate::analyzer::resolution::SemanticId,
        left: crate::analyzer::resolution::ResolutionSlotValue,
        right: crate::analyzer::resolution::ResolutionSlotValue,
        right_reference: brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinaryReference,
        cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<BinaryOperationTypeProof>;
}

/// A selected reader must distinguish an unavailable inventory from an
/// exhausted inventory containing no matching row.
pub enum SelectedTypeProofRead<T> {
    Available(T),
    Unavailable,
}

/// Safety questions distinguish a negative proof from missing selected authority.
pub enum SelectedTypeEvaluationRead<T> {
    Available(T),
    Unavailable(SelectedTypeEvaluationUnavailable),
}

#[derive(Clone, Copy, Debug)]
pub enum SelectedTypeEvaluationUnavailable {
    SelectedAuthorityUnavailable,
    IdentityUnavailable,
    Cancelled,
}

pub type SelectedExternalTypeRootRead = SelectedTypeProofRead<Option<([u8; 32], String)>>;

/// Complete operator inventory after the macro-occurrence guard, including
/// the recursive import-alias closure. Ephemeral proof input, not retained.
pub struct SelectedOperatorCandidates {
    pub files: Vec<ProjectFile>,
    pub spellings: Vec<String>,
}

pub enum SelectedNominalHead<'a> {
    Reference {
        file: &'a ProjectFile,
        range: std::ops::Range<usize>,
    },
    Declaration(crate::analyzer::resolution::SemanticId),
}

/// A selected declaration head, without any instantiation or type proof.
pub struct SelectedNominalHeadDeclaration {
    /// Request-local selected producer kind. Missing evidence never implies a struct.
    pub rust_declaration_kind:
        Option<brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind>,
    pub identity: brokk_bifrost_core::analyzer::model::DeclarationId,
    pub declaration: brokk_bifrost_core::analyzer::model::CodeUnit,
}

/// Coverage of a committed, request-owned direct external-route read.
/// This is independent of lexical binding completion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedExternalRouteCoverage {
    #[default]
    Unrecorded,
    KnownComplete,
    Incomplete,
}

impl SelectedExternalRouteCoverage {
    pub(crate) fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Incomplete, _) | (_, Self::Incomplete) => Self::Incomplete,
            (Self::KnownComplete, _) | (_, Self::KnownComplete) => Self::KnownComplete,
            _ => Self::Unrecorded,
        }
    }
}

/// One atomic snapshot of the existing selected external-route association.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedExternalTypeRoutes {
    pub paths: Vec<Vec<String>>,
    pub coverage: SelectedExternalRouteCoverage,
}

/// Generic operation accessors; language hooks interpret the selected values.
pub trait SelectedTypeHeadSource {
    /// Forward selected typed-read certification to the operation's recorded
    /// derivation bridge. Standalone proof sources have no retained receipts.
    fn record_selected_derivation(
        &self,
        _kind: crate::analyzer::semantic::derivation::DerivationKindId,
        _question: &crate::analyzer::semantic::derivation::DerivationQuestion,
    ) {
    }

    fn nominal_head_identity(
        &self,
        _head: SelectedNominalHead<'_>,
    ) -> crate::analyzer::store::Result<SelectedTypeEvaluationRead<SelectedNominalHeadDeclaration>>
    {
        Ok(SelectedTypeEvaluationRead::Unavailable(
            SelectedTypeEvaluationUnavailable::IdentityUnavailable,
        ))
    }
    fn nominal_is_union(
        &self,
        _symbol: &str,
    ) -> crate::analyzer::store::Result<SelectedTypeEvaluationRead<bool>> {
        Ok(SelectedTypeEvaluationRead::Unavailable(
            SelectedTypeEvaluationUnavailable::SelectedAuthorityUnavailable,
        ))
    }
    fn evaluated_call_is_bit_reinterpretation(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
        _site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<SelectedTypeEvaluationRead<bool>> {
        Ok(SelectedTypeEvaluationRead::Unavailable(
            if cancellation.is_cancelled() {
                SelectedTypeEvaluationUnavailable::Cancelled
            } else {
                SelectedTypeEvaluationUnavailable::SelectedAuthorityUnavailable
            },
        ))
    }
    fn glob_may_bind_name(
        &self,
        _file: &ProjectFile,
        _binding: &brokk_bifrost_core::analyzer::usages::model::ImportBinding,
        _name: &str,
    ) -> crate::analyzer::store::Result<SelectedTypeProofRead<bool>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn model_type_owner(
        &self,
        _file: &ProjectFile,
        _range: std::ops::Range<usize>,
    ) -> crate::analyzer::store::Result<SelectedTypeProofRead<SelectedTypeOwner>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn prelude_type(
        &self,
        _file: &ProjectFile,
        _name: &str,
    ) -> crate::analyzer::store::Result<SelectedTypeProofRead<bool>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    /// Identity of the exact selected scope, for existing request-local memos.
    /// An unavailable identity must never share analysis-source memo entries.
    fn proof_selection_key(&self) -> Option<(u64, u64, [u8; 32])> {
        None
    }
    fn standard_type_root(
        &self,
        _file: &ProjectFile,
        _name: &str,
    ) -> crate::analyzer::store::Result<SelectedTypeProofRead<bool>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn external_type_root(
        &self,
        _file: &ProjectFile,
        _name: &str,
    ) -> crate::analyzer::store::Result<SelectedExternalTypeRootRead> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn type_declaration(
        &self,
        _file: &ProjectFile,
        _range: std::ops::Range<usize>,
    ) -> crate::analyzer::store::Result<
        SelectedTypeProofRead<brokk_bifrost_core::analyzer::model::CodeUnit>,
    > {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    fn operator_candidate_files(
        &self,
        _trait_name: &str,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<SelectedTypeProofRead<SelectedOperatorCandidates>> {
        Ok(SelectedTypeProofRead::Unavailable)
    }
    /// Locate a reference in the pinned selection, without resolving it.
    fn type_reference(
        &self,
        _file: &ProjectFile,
        _range: std::ops::Range<usize>,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<Option<crate::analyzer::resolution::SemanticId>> {
        Ok(None)
    }
    /// Consume only an answer already produced by the enclosing scheduler.
    /// Absence, incompleteness, and ambiguity all remain unavailable.
    fn resolved_type_owner(
        &self,
        _reference: crate::analyzer::resolution::SemanticId,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<Option<SelectedTypeOwner>> {
        Ok(None)
    }
    fn selected_owner(
        &self,
        _identity: crate::analyzer::resolution::SemanticId,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<Option<SelectedTypeOwner>> {
        Ok(None)
    }
    fn intern_owner(
        &self,
        _owner: &SelectedTypeOwner,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<Option<crate::analyzer::resolution::SemanticId>> {
        Ok(None)
    }
    fn slot_file(
        &self,
        _slot: crate::analyzer::resolution::SemanticId,
    ) -> crate::analyzer::store::Result<Option<ProjectFile>> {
        Ok(None)
    }
    fn named_reason(
        &self,
        semantic: crate::analyzer::resolution::SemanticId,
    ) -> Option<(&'static str, std::sync::Arc<str>)>;
    fn external_type_import_routes(
        &self,
        semantic: crate::analyzer::resolution::SemanticId,
    ) -> SelectedExternalTypeRoutes {
        SelectedExternalTypeRoutes {
            paths: self.cached_external_type_import_paths(semantic),
            coverage: SelectedExternalRouteCoverage::Unrecorded,
        }
    }
    // Raw data only. Authority consumers use the atomic coverage-aware row.
    fn cached_external_type_import_paths(
        &self,
        semantic: crate::analyzer::resolution::SemanticId,
    ) -> Vec<Vec<String>>;
    fn external_type_import_path(
        &mut self,
        semantic: crate::analyzer::resolution::SemanticId,
    ) -> crate::analyzer::store::Result<Option<Vec<String>>>;
}

/// Substitution provenance for one operation-local receiver step. Slots keep
/// nested generic arguments in the existing typed evaluator rather than copying
/// their type trees into the controller.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SelectedReceiverInstantiation {
    pub application_slot: crate::analyzer::resolution::SemanticId,
    pub substitutions: Vec<(
        crate::analyzer::resolution::SemanticId,
        crate::analyzer::resolution::SemanticId,
    )>,
}

/// The language interprets one receiver; the shared controller owns ordering.
pub struct SelectedReceiverStepRequest<'a> {
    pub reference: crate::analyzer::resolution::SemanticId,
    pub call: Option<crate::analyzer::resolution::SemanticId>,
    pub qualifier_slot: crate::analyzer::resolution::SemanticId,
    pub value: crate::analyzer::resolution::ResolutionSlotValue,
    pub instantiation: &'a SelectedReceiverInstantiation,
}

/// A language may evaluate a Target frontier. The controller admits exactly
/// one value; several values stop that cursor with incomplete evidence.
pub struct SelectedReceiverStep {
    pub values: Vec<crate::analyzer::resolution::ResolutionSlotValue>,
    pub instantiation: SelectedReceiverInstantiation,
    pub completion: crate::analyzer::resolution::ResolutionCompletion,
    /// A language-specific conservative stop, named by the shared controller.
    pub stop_reason: Option<&'static str>,
}

pub enum SelectedReceiverStepRead {
    ReadyNone,
    ReadyStep(SelectedReceiverStep),
    Pending,
    Cancelled,
}

/// Bounded operation-owned reads and demands, never an evaluator or SQL handle.
pub trait SelectedReceiverStepSource {
    fn rust_impl_targets(
        &mut self,
        owner: crate::analyzer::resolution::SemanticId,
    ) -> crate::analyzer::store::Result<Vec<crate::analyzer::resolution::SemanticId>>;
    fn impl_owner(
        &mut self,
        target: crate::analyzer::resolution::SemanticId,
    ) -> crate::analyzer::store::Result<
        Option<crate::analyzer::resolution::LoweredDeferredMemberOwner>,
    >;
    fn applicability(
        &mut self,
        owner: crate::analyzer::resolution::LoweredDeferredMemberOwner,
        request: &SelectedReceiverStepRequest<'_>,
    ) -> crate::analyzer::store::Result<Option<crate::analyzer::resolution::ResolutionCompletion>>;
    fn activation(
        &mut self,
        reference: crate::analyzer::resolution::SemanticId,
        target: crate::analyzer::resolution::SemanticId,
    ) -> crate::analyzer::store::Result<crate::analyzer::resolution::DeclarationAccessDecision>;
    fn target(
        &mut self,
        target: crate::analyzer::resolution::SemanticId,
        request: &SelectedReceiverStepRequest<'_>,
    ) -> crate::analyzer::store::Result<SelectedReceiverSlotRead>;
    fn has_type_arguments(
        &mut self,
        application: crate::analyzer::resolution::SemanticId,
        nominal: crate::analyzer::resolution::SemanticId,
    ) -> crate::analyzer::store::Result<Option<bool>>;
    fn type_head_source(&mut self) -> &mut dyn SelectedTypeHeadSource;
    fn poll_cancelled(&mut self) -> bool;
    /// Missing state demands the slot and returns Pending on this round.
    fn slot(
        &mut self,
        slot: crate::analyzer::resolution::SemanticId,
    ) -> crate::analyzer::store::Result<SelectedReceiverSlotRead>;
    fn gap_origins(
        &mut self,
        reasons: &[crate::analyzer::resolution::SemanticId],
    ) -> crate::analyzer::store::Result<
        Option<Vec<crate::analyzer::resolution::SelectedGapReasonProvenance>>,
    >;
    fn declared_types(
        &mut self,
        definition: crate::analyzer::resolution::SemanticId,
    ) -> crate::analyzer::store::Result<
        Option<Vec<crate::analyzer::resolution::LoweredDeclarationTypeProperty>>,
    >;
}

pub enum SelectedReceiverSlotRead {
    Ready(crate::analyzer::resolution::TypedFrontierState),
    Pending,
    Cancelled,
}

/// One selected route and its language-owned wrapper classification.
pub struct SelectedWrapperPath {
    pub path: Vec<String>,
    pub projection: Option<WrapperPayloadProjection>,
}

/// Evidence for one boundary; canonical proven routes also discharge prefixes.
pub struct SelectedWrapperBoundary {
    pub coverage: SelectedExternalRouteCoverage,
    pub semantic: crate::analyzer::resolution::SemanticId,
    pub canonical_proven_paths: Vec<Vec<String>>,
    pub paths: Vec<SelectedWrapperPath>,
}

/// The payload position and extra unproven indirection of a proven wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WrapperPayloadProjection {
    pub ordinal: u32,
    pub indirection_delta: i8,
}

pub trait StoreLanguageSupport: Send + Sync {
    /// Whether a complete producer inventory certifies reference absence.
    fn certifies_reference_inventory(&self, _producer_epoch: &str) -> bool {
        false
    }

    /// Select the persisted site that owns an expression result slot.
    fn uses_point_expression_value_slot(&self) -> bool {
        false
    }

    /// A call result shares its persisted reference site with the callee.
    fn call_result_requires_query_marker(&self) -> bool {
        false
    }

    /// Install a language-owned provider on native point operations.
    fn demand_installer(&self) -> Option<super::resolution_operation::NativeDemandInstaller> {
        None
    }

    /// Selected declaration-placement provider for languages whose files can be
    /// mounted at a module path outside their physical path.
    fn declaration_placement_provider(
        &self,
    ) -> Option<&'static dyn super::declaration_placements::DeclarationPlacementProvider> {
        None
    }

    /// Whether field values depend on the selected receiver. The default
    /// bypasses member-value projection entirely.
    fn projects_member_values_through_receiver(&self) -> bool {
        false
    }

    /// Project a selected field's declared value through its receiver. A
    /// language that needs receiver evidence returns None until it is known.
    /// Other languages preserve the declared value, including unqualified fields.
    fn member_value(
        &self,
        _receiver: Option<crate::analyzer::resolution::ResolutionSlotValue>,
        value: crate::analyzer::resolution::ResolutionSlotValue,
    ) -> Option<crate::analyzer::resolution::ResolutionSlotValue> {
        Some(value)
    }

    /// Binding precedence data and the file-local import lowering form.
    fn precedence_rules(
        &self,
    ) -> &'static dyn crate::analyzer::resolution::precedence::PrecedenceRules {
        &crate::analyzer::resolution::precedence::DefaultPrecedenceRules
    }

    /// File publications retain their canonical OwnModule identity for hydration.
    fn publishes_own_module_file_anchors(&self) -> bool {
        false
    }

    /// False means the existing producer's concrete stored parent roles are
    /// authoritative. Deferred authored parents always require selected kinds.
    fn requires_selected_nominal_parent_kind(&self) -> bool {
        false
    }

    /// Rules for declaration-owned, selected implicit root candidates.
    fn selected_implicit_root_rules(
        &self,
    ) -> Option<&'static brokk_bifrost_core::analyzer::capabilities::ImplicitInterfaceMembers> {
        None
    }

    /// Whether the shared native type projector should publish direct
    /// constructor shapes for this language's selected type components.
    fn supports_direct_type_shapes(&self) -> bool {
        false
    }

    /// Java preserves a written exact type across selected value links.
    fn supports_exact_type_argument_links(&self) -> bool {
        false
    }

    /// Selected module authority for an OwnModule definition anchor. A language
    /// without this policy cannot have persisted module-anchored declarations.
    fn selected_definition_module_anchor(
        &self,
        _selection: &super::resolution_selection::SelectedResolutionMountInventory<'_>,
        _mount: crate::analyzer::resolution::SelectedResolutionMountOrdinal,
        _project: &dyn crate::analyzer::project::Project,
        _file: &ProjectFile,
    ) -> super::Result<Option<crate::analyzer::fq_name::FqName>> {
        Err(super::StoreError::corrupt(
            "source declaration has an unsupported package anchor",
        ))
    }

    /// Project only a nameless module declaration from its selected source file.
    /// Other nameless declaration kinds must not enter this hook.
    fn selected_module_definition(
        &self,
        _project: &dyn crate::analyzer::project::Project,
        _file: &ProjectFile,
        _module_anchor: Option<&crate::analyzer::fq_name::FqName>,
    ) -> super::Result<Option<crate::analyzer::CodeUnit>> {
        Err(super::StoreError::corrupt(
            "unsupported nameless declaration kind: module",
        ))
    }

    /// Default languages have no derived receiver and perform no source reads.
    fn selected_receiver_step(
        &self,
        _request: SelectedReceiverStepRequest<'_>,
        _source: &mut dyn SelectedReceiverStepSource,
    ) -> crate::analyzer::store::Result<SelectedReceiverStepRead> {
        Ok(SelectedReceiverStepRead::ReadyNone)
    }

    /// Whether the unindexed external type boundaries of one written trait
    /// head are the standard `Fn`, `FnMut` or `FnOnce` trait, decided from
    /// the selected identity evidence and never from the written spelling.
    /// A qualified head may also carry the boundaries of its path prefixes.
    /// The outer `None` reports cancellation. Default languages certify
    /// nothing, so no closure takes a contextual signature from them.
    fn standard_function_trait(
        &self,
        _boundaries: &[crate::analyzer::resolution::SemanticId],
        _source: &mut dyn SelectedTypeHeadSource,
    ) -> crate::analyzer::store::Result<Option<bool>> {
        Ok(Some(false))
    }

    /// Callable result formals can be substituted inside constructed types.
    /// The default keeps languages without the required formal facts out.
    fn callable_results_instantiate_nested_generic_projections(&self) -> bool {
        false
    }

    /// The external-owner family whose selected model callables supply this
    /// language's call-result types. Only a language that lowers model
    /// callable signatures reports one; the default keeps every other
    /// language out of the modeled-result route.
    fn model_callable_owner_language(
        &self,
    ) -> Option<crate::analyzer::resolution::ExternalOwnerLanguage> {
        None
    }

    /// Default languages never classify a head as a wrapper. The shared
    /// evaluator excludes ConditionalPayload from both ordinary rule paths
    /// and owns candidate union, demand, traversal and completion.
    fn selected_wrapper_payload(
        &self,
        boundaries: &[crate::analyzer::resolution::SemanticId],
        _source: &mut dyn SelectedTypeHeadSource,
    ) -> crate::analyzer::store::Result<Option<Vec<SelectedWrapperBoundary>>> {
        Ok(Some(
            boundaries
                .iter()
                .map(|&semantic| SelectedWrapperBoundary {
                    coverage: SelectedExternalRouteCoverage::Unrecorded,
                    semantic,
                    canonical_proven_paths: Vec::new(),
                    paths: vec![SelectedWrapperPath {
                        path: Vec::new(),
                        projection: None,
                    }],
                })
                .collect(),
        ))
    }

    /// Go member lookup keeps these namespaces without blocking lexical
    /// names in other namespaces. Other member kinds retain lexical authority.
    fn go_member_definition_namespaces(
        &self,
        _kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
    ) -> Option<crate::analyzer::resolution::GoDefinitionNamespaces> {
        None
    }

    /// No provider means typed evaluation never reads module rows for this language.
    fn module_definition_provider(&self) -> Option<ModuleDefinitionProvider> {
        None
    }

    /// No provider means namespace classification performs no language reads.
    fn namespace_definition_provider(&self) -> Option<NamespaceDefinitionProvider> {
        None
    }

    fn has_conditional_type_seeds(&self) -> bool {
        false
    }

    /// Selected, bounded conditional type evidence for one slot. The default
    /// deliberately performs no SQL or identity interning.
    fn selected_conditional_type_seed(
        &self,
        _selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<
            '_,
        >,
        _slot: crate::analyzer::resolution::SemanticId,
        _context: &crate::analyzer::resolution::ConditionalTypeSeedContext<'_>,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<crate::analyzer::resolution::ConditionalTypeSeedRead> {
        Ok(crate::analyzer::resolution::ConditionalTypeSeedRead::NotProvided)
    }

    /// Structural locator for a deferred `base`-style receiver. Intent only;
    /// the default performs no reads.
    fn selected_deferred_base_receiver_intent(
        &self,
        _slot: crate::analyzer::resolution::SemanticId,
        _reader: &dyn crate::analyzer::resolution::fact_source::DeferredBaseReceiverIntentReader,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<
        crate::analyzer::resolution::fact_source::DeferredBaseReceiverIntentRead,
    > {
        Ok(crate::analyzer::resolution::fact_source::DeferredBaseReceiverIntentRead::NotProvided)
    }

    /// Static member capabilities; the selected source exposes this same table.
    /// Actual hierarchy/access hooks are borrowed from the opted-in provider.
    fn qualified_member_registrations(
        &self,
    ) -> &'static [crate::analyzer::resolution::fact_source::QualifiedMemberRegistration] {
        &[]
    }

    /// Whether retained language-owned resolution products use the current
    /// format. A stale product is republished with the resolution interior.
    fn native_resolution_rows_current(
        &self,
        _conn: &rusqlite::Connection,
        _blob: i64,
    ) -> crate::analyzer::store::Result<bool> {
        Ok(true)
    }

    /// Retire language-owned resolution products that do not cascade from the
    /// resolution header. Called before that header is replaced; canonical
    /// source facts remain sealed and unchanged.
    fn retire_native_resolution_rows(
        &self,
        _tx: &rusqlite::Transaction<'_>,
        _blob: i64,
    ) -> crate::analyzer::store::Result<()> {
        Ok(())
    }

    /// Publish language-owned resolution products in the same blob transaction.
    fn publish_native_resolution_rows(
        &self,
        _tx: &rusqlite::Transaction<'_>,
        _blob: i64,
        _facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
        _cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::Result<()> {
        Ok(())
    }

    /// Bounded language-owned inputs for an implicit hierarchy edge.
    /// The default performs no reads.
    #[allow(clippy::too_many_arguments)]
    fn selected_implicit_base_inputs(
        &self,
        _selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<
            '_,
        >,
        _identities: &crate::analyzer::resolution::SelectedContextIdentities,
        _environment: i64,
        _declared_version: Option<(u16, u16)>,
        _owner: crate::analyzer::resolution::SemanticId,
        _cancellation: &crate::CancellationToken,
        _mutations: &crate::analyzer::store::resolution_operation::PythonMutationQuery<'_, '_>,
    ) -> crate::analyzer::store::Result<Option<crate::analyzer::resolution::ImplicitBaseInputs>>
    {
        Ok(None)
    }

    /// Admission-only acquisition. Implementations may add contained local
    /// includes and attach typed external facts to this request's capture.
    /// Pure selected-evidence hooks below must never call this method.
    fn acquire_configuration_inputs(
        &self,
        _project: &dyn crate::analyzer::Project,
        _inputs: &mut Vec<super::WorkspaceConfigurationInput>,
    ) -> std::io::Result<()> {
        Ok(())
    }

    fn selected_dependency_file_evidence_with_rust_config(
        &self,
        root: &std::path::Path,
        selected: &[(
            ProjectFile,
            crate::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        _acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
        limits: &crate::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> crate::analyzer::semantic_model::DependencyFileEvidence {
        self.selected_dependency_file_evidence(root, selected, limits)
    }

    /// Prepare bounded static dependency evidence from already selected snapshots.
    /// The third field records configuration presence (None is an unvalidated legacy row).
    fn selected_dependency_file_evidence(
        &self,
        _root: &std::path::Path,
        _selected: &[(
            ProjectFile,
            crate::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        _limits: &crate::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> crate::analyzer::semantic_model::DependencyFileEvidence {
        crate::analyzer::semantic_model::DependencyFileEvidence::default()
    }
    /// Whether a workspace-relative path is a build configuration input this
    /// language captures by exact bytes (for example go.mod or a Gradle build
    /// file), for the selected configuration and its overlay guards.
    fn is_configuration_input_path(&self, _path: &std::path::Path) -> bool {
        false
    }
    /// Whether capture retains an absent input as empty bytes, so its later
    /// appearance changes the configuration identity.
    fn retains_absent_configuration_input(&self, _path: &std::path::Path) -> bool {
        false
    }
    /// Add language-owned metadata inputs found beside selected source files.
    fn include_native_metadata_paths(
        &self,
        _project: &dyn crate::analyzer::Project,
        _files: &std::collections::BTreeSet<ProjectFile>,
        _inputs: &mut std::collections::BTreeSet<ProjectFile>,
    ) -> std::io::Result<()> {
        Ok(())
    }
    /// Additional workspace-relative inputs selected from already retained bytes.
    fn configuration_paths_from_retained_inputs(
        &self,
        _inputs: &[super::WorkspaceConfigurationInput],
    ) -> Vec<std::path::PathBuf> {
        Vec::new()
    }
    /// Derive C# compilation membership rules from one revision's selected
    /// MSBuild configuration inputs, ordered by path. `None` bytes mark an
    /// input the publisher could not admit (over a byte cap). `None` means
    /// this language derives no compilation membership.
    fn csharp_compilation_facts(
        &self,
        _inputs: &[crate::analyzer::store::csharp_compilation::CSharpConfigurationInput],
    ) -> Option<crate::analyzer::store::csharp_compilation::CSharpCompilationFacts> {
        None
    }
    /// This language's reader of the macro rows its producer sealed into a
    /// selected blob, or `None` when the language publishes no macro rows.
    ///
    /// Selected resolution replays macro invocations from persisted rows, and
    /// the rows belong to the producing language, so the operation asks the
    /// mount's support for this reader instead of calling a language module's
    /// storage directly.
    fn selected_macro_source_rows(
        &self,
    ) -> Option<&'static dyn crate::analyzer::store::resolution_operation::SelectedMacroSourceRows>
    {
        None
    }
    /// Provenance of the root anchor proves the complete source-half horizon
    /// for this language. Shared code retains a universal horizon for transient
    /// sources and limits source discovery only, never declaration visibility.
    fn root_source_horizon_follows_provenance(&self) -> bool {
        false
    }
    /// The language-owned argument mapping, applicability, and specificity rules
    /// used by selected call resolution. `None` uses positional mapping only.
    fn call_applicability_adapter(
        &self,
    ) -> Option<&'static dyn crate::analyzer::resolution::CallApplicabilityAdapter> {
        None
    }
    /// Canonical spelling for a constructor over a resolved builtin element.
    /// Shared evaluation owns completion and identity interning.
    fn intrinsic_sequence_type(
        &self,
        _element: crate::analyzer::resolution::universe::UniverseEntry,
        _constructor: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind,
        _length: Option<&str>,
    ) -> Option<(
        brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind,
        String,
    )> {
        None
    }
    /// Select a component from a structurally identified operand. Shared code
    /// owns named-type traversal, demand, completion and result assembly.
    fn type_component_projection(
        &self,
        transfer: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind,
        constructor: Option<
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind,
        >,
        _intrinsic: Option<crate::analyzer::resolution::universe::UniverseEntry>,
        operand: crate::analyzer::resolution::ResolutionSlotValue,
    ) -> Option<TypeComponentProjection> {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionTypeComponentKind as Component, ResolutionTypeConstructorKind as Constructor,
            ResolutionTypeTransferKind as Transfer,
        };
        if operand.ty().indirection() != 0 {
            return None;
        }
        let kind = match (transfer, constructor) {
            (
                Transfer::ComponentValue,
                Some(
                    Constructor::Array
                    | Constructor::Slice
                    | Constructor::Sequence
                    | Constructor::Channel
                    | Constructor::ChannelBoth
                    | Constructor::ChannelSend
                    | Constructor::ChannelReceive,
                ),
            )
            | (
                Transfer::ComponentKey,
                Some(
                    Constructor::Channel
                    | Constructor::ChannelBoth
                    | Constructor::ChannelSend
                    | Constructor::ChannelReceive,
                ),
            ) => Component::Element,
            (Transfer::ComponentElement | Transfer::ComponentKey | Transfer::ComponentValue, _) => {
                transfer.component_kind().expect("component transfer")
            }
            _ => return None,
        };
        Some(TypeComponentProjection {
            selection: TypeComponentSelection::Component(kind),
            addressable: None,
        })
    }
}

/// Link-time language capabilities indexed in the canonical analyzable order.
#[doc(hidden)]
pub type StoreLanguageTable =
    [Option<&'static dyn StoreLanguageSupport>; crate::analyzer::Language::ANALYZABLE.len()];

#[doc(hidden)]
pub fn language_index(language: Language) -> Option<usize> {
    Some(match language {
        Language::None => return None,
        Language::Java => 0,
        Language::Go => 1,
        Language::Cpp => 2,
        Language::JavaScript => 3,
        Language::TypeScript => 4,
        Language::Python => 5,
        Language::Rust => 6,
        Language::Php => 7,
        Language::Scala => 8,
        Language::CSharp => 9,
        Language::Ruby => 10,
        Language::Kotlin => 11,
    })
}

/// One immutable projection of the linked language supports, never an owner or
/// workspace index. Language supports are the only registration authority.
/// Query-local neutral fixture overlays must never seed the immutable table.
pub(crate) fn qualified_member_registrations()
-> &'static [crate::analyzer::resolution::fact_source::QualifiedMemberRegistration] {
    static TABLE: std::sync::OnceLock<
        Box<[crate::analyzer::resolution::fact_source::QualifiedMemberRegistration]>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        Language::ANALYZABLE
            .iter()
            .flat_map(|&language| {
                super::linked_store_language_support(language)
                    .into_iter()
                    .flat_map(move |support| {
                        support
                            .qualified_member_registrations()
                            .iter()
                            .copied()
                            .inspect(move |entry| {
                                assert_eq!(
                                    entry.language, language,
                                    "registration belongs to its language support"
                                );
                                assert!(
                                    entry.hierarchy_identity != 0 || entry.member_access,
                                    "default member semantics need no registration"
                                );
                            })
                    })
            })
            .collect()
    })
}

/// Explicit neutral rules for shared-algorithm tests using parsed fixture syntax.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod neutral_fixture {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static OVERLAYS: RefCell<Vec<StoreLanguageTable>> = const { RefCell::new(Vec::new()) };
    }

    pub struct NeutralFakeStoreLanguageSupport(
        &'static dyn crate::analyzer::resolution::precedence::PrecedenceRules,
        Option<crate::analyzer::resolution::ExternalOwnerLanguage>,
    );
    impl StoreLanguageSupport for NeutralFakeStoreLanguageSupport {
        fn precedence_rules(
            &self,
        ) -> &'static dyn crate::analyzer::resolution::precedence::PrecedenceRules {
            self.0
        }
        /// Store-only Go fixtures keep the capability the linked Go support reports.
        fn model_callable_owner_language(
            &self,
        ) -> Option<crate::analyzer::resolution::ExternalOwnerLanguage> {
            self.1
        }
        fn call_applicability_adapter(
            &self,
        ) -> Option<&'static dyn crate::analyzer::resolution::CallApplicabilityAdapter> {
            Some(&NeutralFakeCallApplicabilityAdapter)
        }
    }

    /// Store-only fixtures have no linked language assembly. Register the
    /// existing precedence tables explicitly, without importing adapters or
    /// replacing the other neutral hooks with language algorithms.
    pub(crate) fn precedence_fixture_supports() -> StoreLanguageTable {
        use crate::analyzer::resolution::precedence::*;
        static DEFAULT: NeutralFakeStoreLanguageSupport =
            NeutralFakeStoreLanguageSupport(&DefaultPrecedenceRules, None);
        static JAVA: NeutralFakeStoreLanguageSupport =
            NeutralFakeStoreLanguageSupport(JAVA_PRECEDENCE_RULES, None);
        static KOTLIN: NeutralFakeStoreLanguageSupport =
            NeutralFakeStoreLanguageSupport(KOTLIN_PRECEDENCE_RULES, None);
        static SCALA: NeutralFakeStoreLanguageSupport =
            NeutralFakeStoreLanguageSupport(SCALA_PRECEDENCE_RULES, None);
        static RUST: NeutralFakeStoreLanguageSupport =
            NeutralFakeStoreLanguageSupport(&RustPrecedenceRules, None);
        static CSHARP: NeutralFakeStoreLanguageSupport =
            NeutralFakeStoreLanguageSupport(CSHARP_PRECEDENCE_RULES, None);
        static GO: NeutralFakeStoreLanguageSupport = NeutralFakeStoreLanguageSupport(
            &GoPrecedenceRules,
            Some(crate::analyzer::resolution::ExternalOwnerLanguage::Go),
        );
        let mut table: StoreLanguageTable = [Some(&DEFAULT); Language::ANALYZABLE.len()];
        for (language, support) in [
            (Language::Java, &JAVA),
            (Language::Kotlin, &KOTLIN),
            (Language::Scala, &SCALA),
            (Language::Rust, &RUST),
            (Language::Go, &GO),
            (Language::CSharp, &CSHARP),
        ] {
            table[language_index(language).expect("fixture language")] = Some(support);
        }
        table
    }

    pub struct NeutralFakeCallApplicabilityAdapter;
    impl crate::analyzer::resolution::CallApplicabilityAdapter for NeutralFakeCallApplicabilityAdapter {
        fn map_arguments(
            &self,
            call: &crate::analyzer::resolution::typed_fact_lowering::LoweredCallApplicabilityObligation,
            signature: &crate::analyzer::resolution::typed_fact_lowering::LoweredCallableSignatureProperty,
        ) -> crate::analyzer::resolution::fact_resolution::call_applicability::MappingAssessment
        {
            use crate::analyzer::resolution::fact_resolution::call_applicability::map_call_shape;
            map_call_shape(call, signature, false, false,
                brokk_bifrost_core::analyzer::structural::callable::CallableRejectionReason::ArityBelowRequired)
        }
    }

    #[cfg(test)]
    struct KotlinImplicitFixtureAdapter;
    #[cfg(test)]
    impl crate::analyzer::resolution::CallApplicabilityAdapter for KotlinImplicitFixtureAdapter {
        fn map_arguments(
            &self,
            call: &crate::analyzer::resolution::typed_fact_lowering::LoweredCallApplicabilityObligation,
            signature: &crate::analyzer::resolution::typed_fact_lowering::LoweredCallableSignatureProperty,
        ) -> crate::analyzer::resolution::fact_resolution::call_applicability::MappingAssessment
        {
            crate::analyzer::resolution::CallApplicabilityAdapter::map_arguments(
                &NeutralFakeCallApplicabilityAdapter,
                call,
                signature,
            )
        }

        fn implicit_receiver_lookup(
            &self,
        ) -> Option<crate::analyzer::resolution::fact_resolution::call_applicability::ImplicitReceiverLookup>{
            use crate::analyzer::resolution::fact_resolution::call_applicability::ImplicitReceiverLookup;
            Some(ImplicitReceiverLookup::FirstApplicable)
        }

        fn implicit_receiver_value_lookup(&self) -> bool {
            true
        }

        fn implicit_receiver_scope_kind(
            &self,
            kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeKind,
        ) -> Option<crate::analyzer::resolution::fact_resolution::call_applicability::ImplicitReceiverScopeKind>{
            use crate::analyzer::resolution::fact_resolution::call_applicability::ImplicitReceiverScopeKind;
            match kind {
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeKind::TypeBody => {
                    Some(ImplicitReceiverScopeKind::Dispatch)
                }
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeKind::Executable => {
                    Some(ImplicitReceiverScopeKind::Extension)
                }
                _ => None,
            }
        }
    }

    #[cfg(test)]
    struct KotlinImplicitFixtureSupport;
    #[cfg(test)]
    impl StoreLanguageSupport for KotlinImplicitFixtureSupport {
        fn precedence_rules(
            &self,
        ) -> &'static dyn crate::analyzer::resolution::precedence::PrecedenceRules {
            crate::analyzer::resolution::precedence::KOTLIN_PRECEDENCE_RULES
        }

        fn call_applicability_adapter(
            &self,
        ) -> Option<&'static dyn crate::analyzer::resolution::CallApplicabilityAdapter> {
            Some(&KotlinImplicitFixtureAdapter)
        }
    }

    #[cfg(test)]
    pub(crate) fn kotlin_implicit_rules_fixture() -> NeutralRulesFixture {
        let fixture = neutral_rules_fixture(&[Language::Kotlin]);
        static SUPPORT: KotlinImplicitFixtureSupport = KotlinImplicitFixtureSupport;
        OVERLAYS.with(|overlays| {
            overlays.borrow_mut().last_mut().unwrap()[language_index(Language::Kotlin).unwrap()] =
                Some(&SUPPORT);
        });
        fixture
    }

    #[cfg(test)]
    struct DischargingCallApplicabilityAdapter;
    #[cfg(test)]
    impl crate::analyzer::resolution::CallApplicabilityAdapter for DischargingCallApplicabilityAdapter {
        fn discharges_known_head_external_arguments(&self) -> bool {
            true
        }

        fn map_arguments(
            &self,
            call: &crate::analyzer::resolution::typed_fact_lowering::LoweredCallApplicabilityObligation,
            signature: &crate::analyzer::resolution::typed_fact_lowering::LoweredCallableSignatureProperty,
        ) -> crate::analyzer::resolution::fact_resolution::call_applicability::MappingAssessment
        {
            crate::analyzer::resolution::CallApplicabilityAdapter::map_arguments(
                &NeutralFakeCallApplicabilityAdapter,
                call,
                signature,
            )
        }
    }

    #[cfg(test)]
    struct DischargingJavaFixtureSupport;
    #[cfg(test)]
    impl StoreLanguageSupport for DischargingJavaFixtureSupport {
        fn precedence_rules(
            &self,
        ) -> &'static dyn crate::analyzer::resolution::precedence::PrecedenceRules {
            crate::analyzer::resolution::precedence::JAVA_PRECEDENCE_RULES
        }

        fn call_applicability_adapter(
            &self,
        ) -> Option<&'static dyn crate::analyzer::resolution::CallApplicabilityAdapter> {
            Some(&DischargingCallApplicabilityAdapter)
        }
    }

    #[cfg(test)]
    pub(crate) fn discharging_java_rules_fixture() -> NeutralRulesFixture {
        let fixture = neutral_rules_fixture(&[Language::Java]);
        static SUPPORT: DischargingJavaFixtureSupport = DischargingJavaFixtureSupport;
        OVERLAYS.with(|overlays| {
            overlays.borrow_mut().last_mut().unwrap()[language_index(Language::Java).unwrap()] =
                Some(&SUPPORT);
        });
        fixture
    }

    #[cfg(test)]
    struct ExactTypeLinksJavaFixtureSupport;
    #[cfg(test)]
    impl StoreLanguageSupport for ExactTypeLinksJavaFixtureSupport {
        fn precedence_rules(
            &self,
        ) -> &'static dyn crate::analyzer::resolution::precedence::PrecedenceRules {
            crate::analyzer::resolution::precedence::JAVA_PRECEDENCE_RULES
        }

        fn call_applicability_adapter(
            &self,
        ) -> Option<&'static dyn crate::analyzer::resolution::CallApplicabilityAdapter> {
            Some(&NeutralFakeCallApplicabilityAdapter)
        }

        fn supports_direct_type_shapes(&self) -> bool {
            true
        }

        fn supports_exact_type_argument_links(&self) -> bool {
            true
        }
    }

    /// Java rules plus the two hooks the Java analyzer enables for projected shapes.
    #[cfg(test)]
    pub(crate) fn exact_type_links_java_rules_fixture() -> NeutralRulesFixture {
        let fixture = neutral_rules_fixture(&[Language::Java]);
        static SUPPORT: ExactTypeLinksJavaFixtureSupport = ExactTypeLinksJavaFixtureSupport;
        OVERLAYS.with(|overlays| {
            overlays.borrow_mut().last_mut().unwrap()[language_index(Language::Java).unwrap()] =
                Some(&SUPPORT);
        });
        fixture
    }

    /// Drops on the creating thread and restores the enclosing fixture's overlay.
    pub struct NeutralRulesFixture {
        depth: usize,
        _thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }

    /// Register only the fixture languages, without changing the linked table.
    pub fn neutral_rules_fixture(languages: &[Language]) -> NeutralRulesFixture {
        let mut table: StoreLanguageTable = [None; Language::ANALYZABLE.len()];
        let precedence_supports = precedence_fixture_supports();
        for &language in languages {
            let index = language_index(language).expect("neutral fixture requires a language");
            table[index] = precedence_supports[index];
        }
        let depth = OVERLAYS.with(|overlays| {
            let mut overlays = overlays.borrow_mut();
            overlays.push(table);
            overlays.len()
        });
        NeutralRulesFixture {
            depth,
            _thread: std::marker::PhantomData,
        }
    }

    #[cfg(test)]
    pub(in crate::analyzer::store) fn demand_installer_fixture(
        language: Language,
        support: &'static dyn StoreLanguageSupport,
    ) -> NeutralRulesFixture {
        let fixture = neutral_rules_fixture(&[language]);
        OVERLAYS.with(|overlays| {
            overlays.borrow_mut().last_mut().unwrap()[language_index(language).unwrap()] =
                Some(support);
        });
        fixture
    }

    #[cfg(test)]
    pub(in crate::analyzer::store) fn dependency_overlay_fixture(
        support: &'static dyn StoreLanguageSupport,
    ) -> NeutralRulesFixture {
        let fixture = neutral_rules_fixture(&[Language::Rust]);
        OVERLAYS.with(|overlays| {
            overlays.borrow_mut().last_mut().unwrap()[language_index(Language::Rust).unwrap()] =
                Some(support);
        });
        fixture
    }

    impl Drop for NeutralRulesFixture {
        fn drop(&mut self) {
            OVERLAYS.with(|overlays| {
                let mut overlays = overlays.borrow_mut();
                assert_eq!(
                    overlays.len(),
                    self.depth,
                    "neutral fixture guards must drop in nesting order"
                );
                overlays.pop().expect("live neutral fixture overlay");
            });
        }
    }

    pub(in crate::analyzer::store) fn support(
        language: Language,
    ) -> Option<&'static dyn StoreLanguageSupport> {
        let index = language_index(language)?;
        OVERLAYS.with(|overlays| {
            overlays
                .borrow()
                .iter()
                .rev()
                .find_map(|table| table[index])
        })
    }
}

/// Shared bound for explicit receiver adjustment selection, including models.
pub const MAX_EXPLICIT_RECEIVER_STEPS: usize = 8;
