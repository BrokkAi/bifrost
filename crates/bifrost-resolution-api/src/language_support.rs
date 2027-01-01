//! Language capabilities needed by the store and resolution layers.

pub use crate::resolution::registry_vocabulary::{TypeComponentProjection, TypeComponentSelection};
use brokk_bifrost_core::analyzer::{Language, ProjectFile};

pub use crate::resolution::language_hooks::{
    ContextualFunctionTypeRead, ContextualFunctionTypeRequest, ContextualFunctionTypeSource,
    NamespaceDefinitionClassifier, NamespaceDefinitionProvider,
};

/// One language's bounded classification of selected module declarations.
pub type ModuleDefinitionProvider =
    fn(
        &dyn crate::resolution::SelectedTypedFactSource,
        &[crate::resolution::SemanticId],
        &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Vec<crate::resolution::SemanticId>>;

pub use crate::resolution::selected_type_reads::{
    BinaryOperationTypeProvider, MAX_EXPLICIT_RECEIVER_STEPS, RustCrateEdition,
    SelectedExternalRouteCoverage, SelectedExternalTypeRootRead, SelectedExternalTypeRoutes,
    SelectedNominalHead, SelectedNominalHeadDeclaration, SelectedOperatorCandidates,
    SelectedReceiverArguments, SelectedReceiverInstantiation, SelectedReceiverModelMemberRead,
    SelectedReceiverSlotRead, SelectedReceiverStep, SelectedReceiverStepRead,
    SelectedReceiverStepRequest, SelectedReceiverStepSource, SelectedTypeEvaluationRead,
    SelectedTypeEvaluationUnavailable, SelectedTypeHeadSource, SelectedTypeProofRead,
    SelectedWrapperBoundary, SelectedWrapperPath, StandardIterationElement,
    StandardIterationElementRequest, WrapperPayloadProjection,
};
pub use brokk_bifrost_store_api::selection::{BinaryOperationTypeProof, SelectedTypeOwner};

use brokk_bifrost_semantic_model::analyzer::semantic_model::DependencyFileEvidenceLimits;

/// Bounded unavailable configuration inputs for dependency evidence.
#[derive(Clone, Copy, Debug, Default)]
pub struct SelectedUnavailableDependencyInputs<'a> {
    pub paths: &'a [(
        std::path::PathBuf,
        brokk_bifrost_semantic_model::analyzer::semantic_model::DependencyEvidenceGapKind,
    )],
    /// Relevant unavailable paths exceeded the file cap.
    pub truncated: bool,
}

/// Optional metadata probed above each source and unconditionally at the root.
/// The domain includes absent candidates, even when capture stores no row.
#[derive(Clone, Copy)]
pub struct AncestorMetadata {
    pub is_source: fn(&std::path::Path) -> bool,
    pub names: &'static [&'static str],
    pub root_names: &'static [&'static str],
}

impl AncestorMetadata {
    pub fn paths<'a>(
        self,
        files: impl Iterator<Item = &'a ProjectFile>,
    ) -> impl Iterator<Item = std::path::PathBuf> {
        let directories = crate::workspace_inputs::metadata_ancestor_directories(
            files.filter(|file| (self.is_source)(file.rel_path())),
        );
        directories
            .into_iter()
            .flat_map(move |directory| self.names.iter().map(move |name| directory.join(name)))
            .chain(self.root_names.iter().map(std::path::PathBuf::from))
    }
}

pub trait StoreLanguageSupport: Send + Sync {
    /// Whether the producer publishes shared closure literal rows.
    fn publishes_closure_literals(&self) -> bool {
        false
    }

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
    fn demand_installer(&self) -> Option<NativeDemandInstaller> {
        None
    }

    /// Selected declaration-placement provider for languages whose files can be
    /// mounted at a module path outside their physical path.
    fn declaration_placement_provider(
        &self,
    ) -> Option<&'static dyn crate::declaration_placements::DeclarationPlacementProvider> {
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
        _receiver: Option<crate::resolution::ResolutionSlotValue>,
        value: crate::resolution::ResolutionSlotValue,
    ) -> Option<crate::resolution::ResolutionSlotValue> {
        Some(value)
    }

    /// Binding precedence data and the file-local import lowering form.
    fn precedence_rules(&self) -> &'static dyn crate::resolution::precedence::PrecedenceRules {
        &crate::resolution::precedence::DefaultPrecedenceRules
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

    /// Whether a variable (runtime value) reading of a qualified name
    /// obscures the type reading of the same spelling, so a proved runtime
    /// qualifier value discharges the direct type route. Java obscures a
    /// type name by a variable of the same name (JLS 6.4.2); other
    /// languages keep both readings.
    fn variable_obscures_type_name(&self) -> bool {
        false
    }

    /// Selected module authority for an OwnModule definition anchor. A language
    /// without this policy cannot have persisted module-anchored declarations.
    fn selected_definition_module_anchor(
        &self,
        _selection: &dyn crate::inventory::SelectedMountInventory,
        _mount: crate::resolution::SelectedResolutionMountOrdinal,
        _project: &dyn brokk_bifrost_core::analyzer::project::Project,
        _file: &ProjectFile,
    ) -> brokk_bifrost_store_api::error::Result<Option<brokk_bifrost_core::analyzer::fq_name::FqName>>
    {
        Err(brokk_bifrost_store_api::error::StoreError::corrupt(
            "source declaration has an unsupported package anchor",
        ))
    }

    /// Project only a nameless module declaration from its selected source file.
    /// Other nameless declaration kinds must not enter this hook.
    fn selected_module_definition(
        &self,
        _project: &dyn brokk_bifrost_core::analyzer::project::Project,
        _file: &ProjectFile,
        _module_anchor: Option<&brokk_bifrost_core::analyzer::fq_name::FqName>,
    ) -> brokk_bifrost_store_api::error::Result<Option<brokk_bifrost_core::analyzer::CodeUnit>>
    {
        Err(brokk_bifrost_store_api::error::StoreError::corrupt(
            "unsupported nameless declaration kind: module",
        ))
    }

    /// Default languages have no derived receiver and perform no source reads.
    fn selected_receiver_step(
        &self,
        _request: SelectedReceiverStepRequest<'_>,
        _source: &mut dyn SelectedReceiverStepSource,
    ) -> brokk_bifrost_store_api::error::Result<SelectedReceiverStepRead> {
        Ok(SelectedReceiverStepRead::ReadyNone)
    }

    /// Probe a model receiver before the shared walk advances to another level.
    fn selected_receiver_model_members(
        &self,
        _request: SelectedReceiverStepRequest<'_>,
        _site: crate::resolution::FactReferenceSiteMetadata,
        _context: Option<&crate::resolution::selected_type_reads::SelectedLanguageCallContext>,
        _source: &mut dyn SelectedReceiverStepSource,
    ) -> brokk_bifrost_store_api::error::Result<SelectedReceiverModelMemberRead> {
        Ok(SelectedReceiverModelMemberRead::NotApplicable)
    }

    fn contextual_function_type(
        &self,
        _request: ContextualFunctionTypeRequest<'_>,
        _source: &mut dyn ContextualFunctionTypeSource,
    ) -> brokk_bifrost_store_api::error::Result<ContextualFunctionTypeRead> {
        Ok(ContextualFunctionTypeRead::Unknown)
    }

    fn contextual_external_identities(
        &self,
        _boundary: crate::resolution::SemanticId,
        _source: &mut dyn ContextualFunctionTypeSource,
    ) -> brokk_bifrost_store_api::error::Result<Option<Option<Vec<crate::resolution::SemanticId>>>>
    {
        Ok(Some(None))
    }

    /// Select declaration-backed callable targets for nested result instantiation.
    /// `members` carries declaration metadata read only by declaration-backed languages.
    fn nested_result_declaration_targets(
        &self,
        _definitions: &[crate::resolution::SemanticId],
        _members: &[(
            crate::resolution::SemanticId,
            &crate::resolution::fact_source::GoMemberDeclaration,
        )],
    ) -> Vec<crate::resolution::SemanticId> {
        Default::default()
    }

    /// Whether source signatures supply nested-result callable membership.
    fn nested_result_uses_source_signatures(&self) -> bool {
        true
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
    fn model_callable_owner_language(&self) -> Option<crate::resolution::ExternalOwnerLanguage> {
        None
    }

    /// Default languages never classify a head as a wrapper. The shared
    /// evaluator excludes ConditionalPayload from both ordinary rule paths
    /// and owns candidate union, demand, traversal and completion.
    fn selected_wrapper_payload(
        &self,
        boundaries: &[crate::resolution::SemanticId],
        _source: &mut dyn SelectedTypeHeadSource,
    ) -> brokk_bifrost_store_api::error::Result<Option<Vec<SelectedWrapperBoundary>>> {
        Ok(crate::resolution::language_hooks::default_selected_wrapper_payload(boundaries))
    }

    /// Go member lookup keeps these namespaces without blocking lexical
    /// names in other namespaces. Other member kinds retain lexical authority.
    fn go_member_definition_namespaces(
        &self,
        _kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
    ) -> Option<crate::resolution::GoDefinitionNamespaces> {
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
        _selection: &dyn crate::inventory::SelectedMountInventory,
        _slot: crate::resolution::SemanticId,
        _context: &crate::resolution::ConditionalTypeSeedContext<'_>,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<crate::resolution::ConditionalTypeSeedRead> {
        Ok(crate::resolution::ConditionalTypeSeedRead::NotProvided)
    }

    /// Structural locator for a deferred `base`-style receiver. Intent only;
    /// the default performs no reads.
    fn selected_deferred_base_receiver_intent(
        &self,
        _slot: crate::resolution::SemanticId,
        _reader: &dyn crate::resolution::fact_source::DeferredBaseReceiverIntentReader,
        _cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<
        crate::resolution::fact_source::DeferredBaseReceiverIntentRead,
    > {
        Ok(crate::resolution::fact_source::DeferredBaseReceiverIntentRead::NotProvided)
    }

    /// Static member capabilities; the selected source exposes this same table.
    /// Actual hierarchy/access hooks are borrowed from the opted-in provider.
    fn qualified_member_registrations(
        &self,
    ) -> &'static [crate::resolution::fact_source::QualifiedMemberRegistration] {
        &[]
    }

    /// Bounded language-owned inputs for an implicit hierarchy edge.
    /// The default performs no reads.
    #[allow(clippy::too_many_arguments)]
    fn selected_implicit_base_inputs(
        &self,
        _selection: &dyn crate::inventory::SelectedMountInventory,
        _identities: &crate::resolution::SelectedContextIdentities,
        _environment: i64,
        _declared_version: Option<(u16, u16)>,
        _owner: crate::resolution::SemanticId,
        _cancellation: &brokk_bifrost_core::CancellationToken,
        _mutations: &dyn PythonMutationQueryApi,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::resolution::ImplicitBaseInputs>> {
        Ok(None)
    }

    /// Admission-only acquisition. Implementations may add contained local
    /// includes and attach typed external facts to this request's capture.
    /// Pure selected-evidence hooks below must never call this method.
    fn acquire_configuration_inputs(
        &self,
        _project: &dyn brokk_bifrost_core::analyzer::project::Project,
        _inputs: &mut Vec<crate::workspace_inputs::WorkspaceConfigurationInput>,
    ) -> std::io::Result<()> {
        Ok(())
    }

    /// Acquire request-owned configuration metadata for a complete capture.
    fn acquire_configuration_inputs_for_capture(
        &self,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        capture: &mut crate::workspace_inputs::WorkspaceConfigurationCapture,
    ) -> std::io::Result<()> {
        self.acquire_configuration_inputs(project, &mut capture.inputs)
    }

    /// Select unavailable paths used as barriers by this language's producer.
    fn tracks_dependency_evidence_unavailable_path(&self, _path: &std::path::Path) -> bool {
        false
    }

    /// Select listing omissions that could hide dependency inputs.
    fn configuration_listing_selector(
        &self,
    ) -> Option<crate::workspace_inputs::ConfigurationListingSelector> {
        None
    }

    fn selected_dependency_file_evidence_with_unavailable(
        &self,
        root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot,
            Option<bool>,
        )],
        _unavailable: SelectedUnavailableDependencyInputs<'_>,
        limits: &DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_semantic_model::analyzer::semantic_model::DependencyFileEvidence {
        self.selected_dependency_file_evidence(root, selected, limits)
    }

    fn selected_dependency_file_evidence_with_rust_config(
        &self,
        root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot,
            Option<bool>,
        )],
        _acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
        unavailable: SelectedUnavailableDependencyInputs<'_>,
        limits: &brokk_bifrost_semantic_model::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_semantic_model::analyzer::semantic_model::DependencyFileEvidence {
        self.selected_dependency_file_evidence_with_unavailable(root, selected, unavailable, limits)
    }

    /// Prepare bounded static dependency evidence from already selected snapshots.
    /// The third field records configuration presence (None is an unvalidated legacy row).
    fn selected_dependency_file_evidence(
        &self,
        _root: &std::path::Path,
        _selected: &[(
            ProjectFile,
            brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot,
            Option<bool>,
        )],
        _limits: &brokk_bifrost_semantic_model::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_semantic_model::analyzer::semantic_model::DependencyFileEvidence {
        brokk_bifrost_semantic_model::analyzer::semantic_model::DependencyFileEvidence::default()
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
    /// A simple source-ancestor domain with no retained absent rows.
    fn ancestor_metadata(&self) -> Option<AncestorMetadata> {
        None
    }
    /// Add language-owned metadata inputs found beside selected source files.
    fn include_native_metadata_paths(
        &self,
        _project: &dyn brokk_bifrost_core::analyzer::project::Project,
        _files: &std::collections::BTreeSet<ProjectFile>,
        _inputs: &mut std::collections::BTreeSet<ProjectFile>,
    ) -> std::io::Result<()> {
        Ok(())
    }
    /// Whether capture records configuration inputs it cannot read or prove
    /// absent (a refused, non-regular or indeterminate path) as typed
    /// unavailable evidence at the selected revision. A language that does not
    /// opt in keeps its strict capture errors and runs no SQL against the
    /// unavailable-input relation.
    fn captures_unavailable_configuration_inputs(&self) -> bool {
        false
    }
    /// Maximum raw byte length admitted when capturing one workspace
    /// configuration input for this language, or `None` when capture is
    /// unbounded for `rel_path`.
    fn configuration_input_max_bytes(&self, _rel_path: &std::path::Path) -> Option<usize> {
        None
    }
    /// As [`Self::include_native_metadata_paths`] for a language that opts in
    /// to [`Self::captures_unavailable_configuration_inputs`]: an unavailable
    /// path is recorded in `unavailable`, keyed by its typed file, instead of
    /// failing discovery.
    fn include_native_metadata_paths_capturing_unavailable(
        &self,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
        _unavailable: &mut std::collections::BTreeMap<
            ProjectFile,
            crate::workspace_inputs::UnavailableConfigurationCause,
        >,
    ) -> std::io::Result<()> {
        self.include_native_metadata_paths(project, files, inputs)
    }
    /// Additional workspace-relative inputs selected from already retained bytes.
    fn configuration_paths_from_retained_inputs(
        &self,
        _inputs: &[crate::workspace_inputs::WorkspaceConfigurationInput],
    ) -> Vec<std::path::PathBuf> {
        Vec::new()
    }
    /// Derive C# compilation membership rules from one revision's selected
    /// MSBuild configuration inputs, ordered by path. `None` bytes mark an
    /// input the publisher could not admit (over a byte cap). `None` means
    /// this language derives no compilation membership.
    fn csharp_compilation_facts(
        &self,
        _inputs: &[crate::csharp_compilation::CSharpConfigurationInput],
    ) -> Option<crate::csharp_compilation::CSharpCompilationFacts> {
        None
    }
    /// This language's reader of the macro rows its producer sealed into a
    /// selected blob, or `None` when the language publishes no macro rows.
    ///
    /// Selected resolution replays macro invocations from persisted rows, and
    /// the rows belong to the producing language, so the operation asks the
    /// mount's support for this reader instead of calling a language module's
    /// storage directly.
    fn selected_macro_source_rows(&self) -> Option<SelectedMacroSourceRowsHandle> {
        None
    }
    /// Provenance of the root anchor proves the complete source-half horizon
    /// for this language. Shared code retains a universal horizon for transient
    /// sources and limits source discovery only, never declaration visibility.
    fn root_source_horizon_follows_provenance(&self) -> bool {
        false
    }
    /// Meaning of a type name used as a callee.
    fn type_in_call_position(&self) -> crate::resolution::language_hooks::TypeInCallPosition {
        crate::resolution::language_hooks::TypeInCallPosition::Nothing
    }

    fn no_applicable_call_diagnostic(&self) -> Option<&'static str> {
        None
    }
    /// Canonical spelling for a constructor over a resolved builtin element.
    /// Shared evaluation owns completion and identity interning.
    fn intrinsic_sequence_type(
        &self,
        _element: crate::resolution::universe::UniverseEntry,
        _constructor: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind,
        _length: Option<&str>,
    ) -> Option<(
        brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind,
        String,
    )> {
        None
    }
    /// Certify one iteration element from selected identity evidence. The
    /// shared walk supplies the source head's boundaries and written argument
    /// ordinals; the language returns the projection or `None`, so an
    /// uncertified or locally shadowed type contributes no element.
    fn standard_iteration_element(
        &self,
        _request: StandardIterationElementRequest<'_>,
        _source: &mut dyn SelectedTypeHeadSource,
    ) -> brokk_bifrost_store_api::error::Result<Option<StandardIterationElement>> {
        Ok(None)
    }

    /// Select a component from a structurally identified operand. Shared code
    /// owns named-type traversal, demand, completion and result assembly.
    fn type_component_projection(
        &self,
        transfer: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind,
        constructor: Option<
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind,
        >,
        _intrinsic: Option<crate::resolution::universe::UniverseEntry>,
        operand: crate::resolution::ResolutionSlotValue,
    ) -> Option<TypeComponentProjection> {
        crate::resolution::language_hooks::default_type_component_projection(
            transfer,
            constructor,
            operand,
        )
    }
}

/// Link-time language capabilities indexed in the canonical analyzable order.
#[doc(hidden)]
pub type StoreLanguageTable = [Option<&'static dyn StoreLanguageSupport>;
    brokk_bifrost_core::analyzer::Language::ANALYZABLE.len()];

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
pub fn qualified_member_registrations()
-> &'static [crate::resolution::fact_source::QualifiedMemberRegistration] {
    static TABLE: std::sync::OnceLock<
        Box<[crate::resolution::fact_source::QualifiedMemberRegistration]>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        Language::ANALYZABLE
            .iter()
            .flat_map(|&language| {
                linked_store_language_support(language)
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

/// Thread-local plumbing for solver-owned fixture overlays.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod fixture_overlay {
    use super::*;
    use std::cell::RefCell;
    pub type Table =
        [Option<&'static &'static dyn StoreLanguageSupport>; Language::ANALYZABLE.len()];
    thread_local! { static OVERLAYS: RefCell<Vec<Table>> = const { RefCell::new(Vec::new()) }; }
    pub struct Guard {
        depth: usize,
        _thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }
    pub fn push(table: Table) -> Guard {
        let depth = OVERLAYS.with(|overlays| {
            let mut overlays = overlays.borrow_mut();
            overlays.push(table);
            overlays.len()
        });
        Guard {
            depth,
            _thread: std::marker::PhantomData,
        }
    }
    pub fn set(language: Language, support: &'static &'static dyn StoreLanguageSupport) {
        let index = super::language_index(language).expect("fixture language");
        OVERLAYS.with(|overlays| {
            overlays.borrow_mut().last_mut().expect("live fixture")[index] = Some(support)
        });
    }
    pub fn support_ref(language: Language) -> Option<&'static &'static dyn StoreLanguageSupport> {
        let index = super::language_index(language)?;
        OVERLAYS.with(|overlays| {
            overlays
                .borrow()
                .iter()
                .rev()
                .find_map(|table| table[index])
        })
    }
    impl Drop for Guard {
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
}

/// Explicit neutral rules for shared-algorithm tests using parsed fixture syntax.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_fixture {
    use super::*;
    pub struct NeutralFakeStoreLanguageSupport(
        &'static dyn crate::resolution::precedence::PrecedenceRules,
        Option<crate::resolution::ExternalOwnerLanguage>,
    );
    impl StoreLanguageSupport for NeutralFakeStoreLanguageSupport {
        fn precedence_rules(&self) -> &'static dyn crate::resolution::precedence::PrecedenceRules {
            self.0
        }
        /// Store-only Go fixtures keep the capability the linked Go support reports.
        fn model_callable_owner_language(
            &self,
        ) -> Option<crate::resolution::ExternalOwnerLanguage> {
            self.1
        }
    }

    /// Store-only fixtures have no linked language assembly. Register the
    /// existing precedence tables explicitly, without importing adapters or
    /// replacing the other neutral hooks with language algorithms.
    pub fn precedence_fixture_supports() -> StoreLanguageTable {
        use crate::resolution::precedence::*;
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
            Some(crate::resolution::ExternalOwnerLanguage::Go),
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
}

/// Store and resolution capabilities for a registered language.
#[doc(hidden)]
pub fn store_language_support(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn StoreLanguageSupport> {
    store_language_support_ref(language).copied()
}

fn store_language_support_ref(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static &'static dyn StoreLanguageSupport> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(support) = fixture_overlay::support_ref(language) {
        return Some(support);
    }
    linked_store_language_support_ref(language)
}

/// Linked capability metadata is independent of query-local test overlays.
pub fn linked_store_language_support(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn StoreLanguageSupport> {
    linked_store_language_support_ref(language).copied()
}

fn linked_store_language_support_ref(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static &'static dyn StoreLanguageSupport> {
    #[cfg(not(test))]
    unsafe extern "Rust" {
        safe fn __brokk_bifrost_store_language_supports_v1() -> &'static StoreLanguageTable;
    }

    let index = language_index(language)?;
    #[cfg(not(test))]
    {
        __brokk_bifrost_store_language_supports_v1()[index].as_ref()
    }
    #[cfg(test)]
    {
        static TABLE: StoreLanguageTable = [None; Language::ANALYZABLE.len()];
        TABLE[index].as_ref()
    }
}

/// The engine's view of the registered language supports.
#[cfg(not(test))]
#[unsafe(no_mangle)]
fn __brokk_bifrost_resolution_language_hooks_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn StoreLanguageSupport> {
    store_language_support(language)
}

/// Resolve hook support, distinguishing an absent language from default hooks.
#[doc(hidden)]
pub fn store_language_support_for_hook(
    language: brokk_bifrost_core::analyzer::Language,
    hook: &str,
) -> Option<&'static dyn StoreLanguageSupport> {
    if language == brokk_bifrost_core::analyzer::Language::None {
        return None;
    }
    Some(
        store_language_support(language)
            .unwrap_or_else(|| panic!("unregistered language {language:?} for hook {hook}")),
    )
}

#[doc(hidden)]
pub trait PythonMutationQueryApi {
    fn implicit_inputs(
        &self,
        identities: &crate::resolution::selected_context::SelectedContextIdentities,
        environment: i64,
        owner: crate::resolution::SemanticId,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::resolution::ImplicitBaseInputs>>;
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct NativeDemandInstaller(&'static (dyn std::any::Any + Send + Sync));
impl NativeDemandInstaller {
    #[doc(hidden)]
    pub const fn new_opaque(inner: &'static (dyn std::any::Any + Send + Sync)) -> Self {
        Self(inner)
    }
    #[doc(hidden)]
    pub fn as_any(&self) -> &'static (dyn std::any::Any + Send + Sync) {
        self.0
    }
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct SelectedMacroSourceRowsHandle(&'static (dyn std::any::Any + Send + Sync));
impl SelectedMacroSourceRowsHandle {
    #[doc(hidden)]
    pub const fn new_opaque(inner: &'static (dyn std::any::Any + Send + Sync)) -> Self {
        Self(inner)
    }
    #[doc(hidden)]
    pub fn as_any(&self) -> &'static (dyn std::any::Any + Send + Sync) {
        self.0
    }
}
