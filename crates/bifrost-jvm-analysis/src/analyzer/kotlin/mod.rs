//! Kotlin analyzer: parsing, declaration indexing, persistence, and name
//! resolution.
//!
//! `KotlinAnalyzer` is a thin wrapper over the shared
//! [`TreeSitterAnalyzer`] engine: file enumeration, incremental updates,
//! persisted store round-trips, and every declaration-oriented query delegate
//! to the engine, with Kotlin-specific behavior isolated in
//! [`adapter::KotlinAdapter`] and [`declarations`] (issue #1236).
//!
//! Name resolution is split across [`imports`] (structured import facts and
//! the file relationships they create), [`supertypes`] (what a class-like
//! declaration extends), [`types`] (the resolution ladder), and [`hierarchy`]
//! (ancestors and descendants). Kotlin also joins the shared JVM realm here:
//! it reads the same jar-backed dependency index Java and Scala use, and
//! `MultiAnalyzer` widens its import and hierarchy resolution across Java and
//! Scala sources through `brokk_bifrost_jvm::realm` (issue #1237).
//!
//! Deliberate boundaries within Kotlin/JVM name resolution: Kotlin/JS and
//! Kotlin/Native default imports are not modelled, `expect`/`actual` pairs are
//! indexed as ordinary declarations with no link asserted between them, and a
//! type reachable only through an unconfigured classpath stays explicitly
//! unknown.
//!
//! Definition, declaration, type, hover, and signature navigation are live
//! (#1238); definition and type points use the shared selected native JVM
//! resolver in `crate::analyzer::jvm::native_points`. The usage graph retains
//! its existing Kotlin edge pass.
//!
//! Structural CodeQuery/RQL is live too (#1240): [`structural`] supplies the
//! [`brokk_bifrost_analysis::analyzer::structural::StructuralSpec`] the shared engine needs, so
//! `query_code` and `(language kotlin …)` search Kotlin files like any other
//! registered language.
//!
//! Executable-semantics lowering is live (#1241): [`semantic`] publishes a
//! versioned `ProgramSemanticsProvider`, and its module header documents the
//! source-level constructs that stay capability-scoped.
//!
//! Reference, usage, and call graphs are live (#1239). Both usage paths answer
//! for Kotlin: `crate::analyzer::usages::kotlin_graph` resolves "who uses this
//! declaration?" for `scan_usages`, LSP references, and reference-rewriting
//! rename, and builds the whole-workspace `caller -> callee` edge set behind
//! `usage_graph`, `callers`/`callees`, relevance ranking, and dead-code
//! detection. The shared JVM realm is symmetric for Kotlin: a Kotlin reference
//! resolves onto Java and Scala declarations, and a Java or Scala reference onto
//! Kotlin ones, in both usage paths.
//!
//! One realm asymmetry is *not* Kotlin's and is not closed here: Scala's own
//! edge builder resolves type names against the Scala-only declaration index, so
//! Scala source contributes no edges onto Java or Kotlin declarations. Java had
//! the same gap until #1239 milestone 4 gave its builder the realm-aware index;
//! Scala's resolver is structured differently and needs its own change.

#[doc(hidden)]
pub mod adapter;
mod clones;
pub(crate) mod diagnostics;
mod hierarchy;
pub(crate) mod imports;
pub(crate) mod language;
mod scalar;
mod semantic;
mod structural;
pub(crate) mod types;

pub use crate::analyzer::kotlin::scalar::kotlin_declared_scalar_types;
pub use brokk_bifrost_jvm::kotlin::resolution::kotlin_declaration_has_annotation;

use brokk_bifrost_analysis::analyzer::structural::identity::wrapper_content;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::delegate_inner_test_hook_methods;
use brokk_bifrost_analysis::{
    delegate_inner_methods, delegate_inner_procedure_fact_methods,
    forward_file_identity_invalidation, forward_relational_definition_batch,
    impl_forward_query_provider,
};

use brokk_bifrost_core::analyzer::model::Range;
use brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching;

use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
use brokk_bifrost_jvm::kotlin::graph_support::KotlinSource;
mod workspace_facts;

use brokk_bifrost_analysis::analyzer::clone_detection::detect_language_structural_clone_smells;

use brokk_bifrost_core::analyzer::common::language_for_file as file_language;

use crate::analyzer::jvm::external::JvmExternalDeclarationIndex;

use crate::analyzer::jvm::external::JvmExternalDeclarations;
use crate::analyzer::jvm::external::{LadderMisses, QueryGapRecorder};

use crate::analyzer::jvm::external::jvm_external_qualified_name_exists;

pub(crate) mod binary_operation;
mod call_applicability;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkEdges;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkPreflight;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkProof;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeRouting;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeSupport;

use brokk_bifrost_analysis::analyzer::languages::EdgePassId;

use brokk_bifrost_analysis::analyzer::languages::EdgeSiteScanCtx;

use brokk_bifrost_analysis::analyzer::languages::EdgeWeightScanCtx;

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite;

use brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgePass;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeSites;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeWeights;

use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;

use brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver;

use brokk_bifrost_analysis::analyzer::languages::fqn_has_multiple_function_definitions;

use brokk_bifrost_analysis::analyzer::languages::ready_preflight;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::UsageEdgesCache;

use crate::analyzer::usages::kotlin_graph::KotlinUsageGraphStrategy;

use crate::analyzer::usages::kotlin_graph::build_inbound_kotlin_usage_edges_with_completeness;

use crate::analyzer::usages::kotlin_graph::build_kotlin_usage_edge_weights;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress;

use brokk_bifrost_core::analyzer::model::CloneSmell;

use brokk_bifrost_core::analyzer::model::CloneSmellWeights;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::SignatureMetadata;

use brokk_bifrost_core::analyzer::model::TestAssertionSmell;

use brokk_bifrost_core::analyzer::model::TestAssertionWeights;

use brokk_bifrost_core::analyzer::capabilities::TestDetectionProvider;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_jvm::kotlin::test_detection::detect_kotlin_test_assertion_smells;
use brokk_bifrost_jvm::proof::JvmRetainedExternalIndex;
use std::collections::BTreeSet;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

#[doc(hidden)]
pub use crate::analyzer::kotlin::adapter::KotlinAdapter;

use crate::analyzer::kotlin::clones::build_kotlin_clone_candidate_data;

#[derive(Clone)]
pub struct KotlinAnalyzer {
    inner: TreeSitterAnalyzer<KotlinAdapter>,
    /// Kotlin's share of the JVM dependency realm: the same jar-backed index
    /// Java and Scala consult, built from the same discovered Maven/Gradle
    /// artifacts. Built lazily because opening jars is expensive and many
    /// workspaces never ask a question that needs it.
    jvm_config: JvmAnalyzerConfig,
    selection_authority: Arc<crate::analyzer::jvm::catalog_reader::JvmSelectionAuthority>,
    external_index: crate::analyzer::jvm::authority::JvmExternalIndexSlot,
    memo_budget: u64,
    imported_code_units:
        crate::analyzer::jvm::hierarchy::DerivedMemo<ProjectFile, HashSet<CodeUnit>>,
    referencing_files: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        HashSet<ProjectFile>,
    >,
    reverse_import_index: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    >,
    /// Coarse import targets projected directly to files. Built before the
    /// parallel file-graph walk so that a large Kotlin workspace does not run
    /// one bounded definition query per import.
    file_dependency_index: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<
            imports::KotlinFileDependencyIndex,
        >,
    >,
    same_package_reference_index: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    >,
    top_level_declarations_by_package: Arc<
        brokk_bifrost_analysis::analyzer::WorkspaceAuthorityMemo<
            brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<
                workspace_facts::TopLevelInventory,
            >,
        >,
    >,
    dead_code_usage_edges: UsageEdgesCache,
    /// The type names each parsed file binds, so scalar-condition search reads
    /// one whole-file index for every procedure of a file instead of walking
    /// the file again per procedure. The key carries the SHA-256 of the exact
    /// source the index was built from, so a prepared tree whose bytes differ
    /// from an earlier one never reads its entry. Every update builds a new
    /// analyzer through `from_inner`, which starts this cache empty.
    type_names_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        (ProjectFile, [u8; 32]),
        semantic::TypeNames,
    >,
}

impl_forward_query_provider!(KotlinAnalyzer);

#[cfg(test)]
mod hierarchy_tests;

impl KotlinAnalyzer {
    /// The slot of a new generation: it holds this generation's external index
    /// as a candidate until the first read there finds its inputs unchanged
    /// (#12745). Called for every generation, including one in which no file of
    /// this language changed.
    fn renew_external_index(&mut self) {
        self.external_index = self.external_index.updated(
            self.inner.analyzer_store().retention_budget(),
            self.memo_budget,
        );
    }

    pub(crate) fn read_capability(
        &self,
    ) -> brokk_bifrost_core::analyzer::project_reads::ReadCapability {
        self.inner.read_capability()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn tree_sitter_analyzer_for_test(&self) -> &TreeSitterAnalyzer<KotlinAdapter> {
        &self.inner
    }

    pub(crate) fn tree_sitter_analyzer(&self) -> &TreeSitterAnalyzer<KotlinAdapter> {
        &self.inner
    }

    pub(crate) fn update_all_with_progress(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            Self::from_inner(
                self.inner.update_all_with_progress(progress),
                self.memo_budget,
                self.jvm_config.clone(),
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn relational_batch_reader_checkouts_for_test(&self) -> usize {
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            self.inner.analyzer_store().as_ref(),
        )
        .relational_batch_counts_for_test()
        .0
    }

    #[cfg(test)]
    pub(crate) fn reset_authoritative_file_state_reads_for_test(&self) {
        self.inner.reset_authoritative_file_state_reads_for_test();
    }

    #[cfg(test)]
    pub(crate) fn authoritative_file_state_reads_for_test(&self) -> usize {
        self.inner.authoritative_file_state_reads_for_test()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    /// Hydrate many files' indexed state in one store round-trip.
    ///
    /// The whole-workspace usage-edge builder needs every Kotlin file's
    /// declarations and ranges at once. Pulling them one file at a time would go
    /// through the per-file LRU and evict the entries a user's interactive
    /// queries depend on, so the build would leave every subsequent `scan_usages`
    /// cold. Mirrors Java's and Scala's builders for the same reason.
    pub(crate) fn bulk_file_states(
        &self,
        files: impl IntoIterator<Item = ProjectFile>,
        source_mode: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BulkFileStateSource,
    ) -> brokk_bifrost_core::hash::HashMap<
        ProjectFile,
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState,
    > {
        self.inner.bulk_file_states(files, source_mode)
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn reset_full_hydration_count_for_test(&self);
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn full_hydration_count_for_test(&self) -> usize;
    }

    #[doc(hidden)]
    pub fn bulk_hydration_count_for_test(&self) -> usize {
        self.inner.bulk_hydration_count_for_test()
    }

    #[cfg(test)]
    pub(crate) fn clear_retained_file_states_for_test(&mut self) {
        self.inner.clear_retained_file_states_for_test();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        let jvm_config = config.jvm.clone();
        TreeSitterAnalyzer::wrap_with_config(
            config,
            |config| TreeSitterAnalyzer::new_with_config(project, KotlinAdapter, config),
            |inner, memo_budget| Self::from_inner(inner, memo_budget, jvm_config),
        )
    }

    fn from_inner(
        inner: TreeSitterAnalyzer<KotlinAdapter>,
        memo_budget: u64,
        jvm_config: JvmAnalyzerConfig,
    ) -> Self {
        let selection_authority = crate::analyzer::jvm::catalog_reader::JvmSelectionAuthority::new(
            jvm_config.clone(),
            inner.shared_project(),
            inner.analyzer_store(),
        );
        let budget = inner.analyzer_store().retention_budget().clone();
        Self {
            selection_authority,
            inner,
            jvm_config,
            external_index: crate::analyzer::jvm::authority::JvmExternalIndexSlot::new(&budget, memo_budget),
            memo_budget,
            imported_code_units: crate::analyzer::jvm::hierarchy::derived_memo(&budget, "kotlin-imported-code-units", memo_budget / 8),
            referencing_files: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget,
                "kotlin-referencing-files",
                memo_budget / 8,
                crate::analyzer::jvm::hierarchy::retained_referencing_file_bytes,
                crate::analyzer::jvm::hierarchy::retained_referencing_file_set_bytes,
            ),
            reverse_import_index: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(&budget, "kotlin-reverse-imports", memo_budget / 16, crate::analyzer::jvm::hierarchy::retained_referencing_file_map_bytes)),
            file_dependency_index: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(&budget, "kotlin-file-dependencies", memo_budget / 16, imports::KotlinFileDependencyIndex::retained_bytes)),
            same_package_reference_index: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(&budget, "kotlin-same-package", memo_budget / 16, crate::analyzer::jvm::hierarchy::retained_referencing_file_map_bytes)),
            top_level_declarations_by_package: Arc::new(brokk_bifrost_analysis::analyzer::WorkspaceAuthorityMemo::new(
                brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinTopLevelDeclarations, brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(&budget, "kotlin-top-level-inventory", memo_budget / 16, workspace_facts::retained_top_level_inventory_bytes))),
            dead_code_usage_edges: UsageEdgesCache::new(&budget, "kotlin.dead_code_usage_edges", memo_budget / 8),
            type_names_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget,
                "kotlin.type_names",
                memo_budget / 32,
                |(file, _): &(ProjectFile, [u8; 32])| file.allocated_heap_bytes().saturating_add(std::mem::size_of::<[u8; 32]>() + 128),
                semantic::TypeNames::retained_bytes,
            ),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_project<P>(project: P) -> Self
    where
        P: Project + 'static,
    {
        Self::new(Arc::new(project))
    }

    pub(crate) fn new_with_config_store_context(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: AnalyzerStoreContext,
        progress: Option<BuildProgress>,
    ) -> Result<Self, brokk_bifrost_analysis::analyzer::store::StoreError> {
        let jvm_config = config.jvm.clone();
        TreeSitterAnalyzer::try_wrap_with_config(
            config,
            |config| {
                TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    project,
                    KotlinAdapter,
                    config,
                    store_context,
                    progress,
                )
            },
            |inner, memo_budget| Self::from_inner(inner, memo_budget, jvm_config),
        )
    }

    /// Kotlin's view of the shared JVM dependency realm.
    ///
    /// Kotlin's tiers are not stated per lookup, so every read of the index
    /// reports every gap it carries. The index cell is filled by whichever
    /// language reads first and holds no gaps itself, so this does not depend
    /// on which builder ran (#10470).
    pub(crate) fn jvm_selection_config(&self) -> &JvmAnalyzerConfig {
        &self.jvm_config
    }

    pub(crate) fn jvm_gap_inputs_registered(
        &self,
        inputs: &crate::analyzer::jvm::authority::JvmGapInputs,
    ) -> bool {
        inputs.registration_current_for_owner(
            self,
            &self.external_index,
            self.inner.analyzer_store().as_ref(),
        )
    }

    pub(crate) fn jvm_gap_inputs_current(
        &self,
        inputs: &crate::analyzer::jvm::authority::JvmGapInputs,
    ) -> bool {
        inputs.current_for_owner(
            self,
            &self.external_index,
            &self.jvm_config,
            self.inner.analyzer_store().as_ref(),
        )
    }

    pub(crate) fn external_declaration_acquisition(
        &self,
    ) -> Result<
        crate::analyzer::jvm::authority::JvmExternalAcquisition,
        brokk_bifrost_jvm::ExternalDataStop,
    > {
        let acquisition = crate::analyzer::jvm::external::acquire_external_declaration_index(
            self,
            &self.external_index,
            (
                Language::Kotlin,
                brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinExternalDeclarations,
            ),
            &self.jvm_config,
            self.inner.analyzer_store().as_ref(),
        )?;
        crate::analyzer::jvm::external::QueryGapRecorder::new(self).whole_index(&acquisition.index);
        Ok(acquisition)
    }

    pub(crate) fn external_declaration_index(
        &self,
    ) -> Result<Arc<JvmExternalDeclarationIndex>, brokk_bifrost_jvm::ExternalDataStop> {
        let index = crate::analyzer::jvm::external::get_or_build_external_declaration_index(
            self,
            &self.external_index,
            (
                Language::Kotlin,
                brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinExternalDeclarations,
            ),
            &self.jvm_config,
            self.inner.analyzer_store().as_ref(),
        )?;
        crate::analyzer::jvm::external::QueryGapRecorder::new(self).whole_index(&index);
        Ok(index)
    }

    /// The external declaration surface Kotlin resolution reads: the shared
    /// jar-backed index plus the declaration facts the activated semantic packs
    /// publish (#1893).
    ///
    /// `packs` is the *dispatching* analyzer's overlay; see
    /// [`crate::analyzer::JavaAnalyzer::resolve_type_name_with_external`] on
    /// why activation state arrives as a parameter.
    pub(crate) fn external_declarations(
        &self,
        packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    ) -> Result<JvmExternalDeclarations<'_>, brokk_bifrost_jvm::ExternalDataStop> {
        Ok(JvmExternalDeclarations::acquired(
            self.external_declaration_acquisition()?,
            packs,
        ))
    }

    /// How far a lookup for `name` from `file` could see past the workspace,
    /// and the external type it landed on when it landed on one.
    ///
    /// The JVM half of boundary refinement, mirroring
    /// `JavaAnalyzer::external_boundary_evidence`: the name is resolved through
    /// Kotlin's own import ladder against the shared external declaration
    /// surface, so the trace classifies a spelling exactly as the
    /// resolver would see it. A hit is [`BoundaryStatus::ExternalIndexed`] with
    /// the resolved external type; a miss against an index whose producers
    /// reported truncation is [`BoundaryStatus::ExternalDeclaredUnindexed`],
    /// because the build declared artifacts the index never finished reading.
    #[doc(hidden)]
    pub fn external_boundary_evidence(
        &self,
        token: QueryToken<'_>,
        packs: Option<Arc<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlay>>,
        file: &ProjectFile,
        name: &str,
    ) -> (BoundaryStatus, Option<String>) {
        self.external_boundary_evidence_with_models(
            token,
            crate::analyzer::jvm::external::ConsumedJvmModels::unowned(packs),
            file,
            name,
        )
    }

    pub(crate) fn external_boundary_evidence_with_models(
        &self,
        token: QueryToken<'_>,
        packs: crate::analyzer::jvm::external::ConsumedJvmModels,
        file: &ProjectFile,
        name: &str,
    ) -> (BoundaryStatus, Option<String>) {
        use brokk_bifrost_jvm::kotlin::types::{
            KotlinNameScope, KotlinTypeName, resolve_kotlin_type_name,
        };

        let external = match self.external_declarations(packs.clone()) {
            Ok(external) => external,
            Err(_) => return (BoundaryStatus::ExternalUnknown, None),
        };
        let recorder = QueryGapRecorder::new(self);
        let package_name = self.inner.package_name_of(file).unwrap_or_default();
        let imports = self.inner.import_info_of(token, file);
        let scope = KotlinNameScope {
            package_name: &package_name,
            imports: &imports,
            // The trace hands over a reference spelling without its enclosing
            // declaration; a file-level scope is the resolution every import
            // tier still sees.
            scope_owners: Vec::new(),
        };
        let misses = LadderMisses::default();
        let declares = |candidate: &str| {
            misses
                .probe(external.resolve_qualified_name(&recorder, candidate, &package_name))
                .is_some()
        };
        let resolution = resolve_kotlin_type_name(name, &scope, declares);
        external.finish_ladder(
            &recorder,
            &misses,
            matches!(resolution, KotlinTypeName::Resolved(_)),
        );
        let type_evidence = match resolution {
            KotlinTypeName::Resolved(fqn) => {
                brokk_bifrost_analysis::analyzer::languages::ExternalTypeBoundaryEvidence::Indexed(Some(fqn))
            }
            // Two star imports both name an indexed external type: the name is
            // certainly indexed, but no single target can be reported.
            KotlinTypeName::Ambiguous => {
                brokk_bifrost_analysis::analyzer::languages::ExternalTypeBoundaryEvidence::Indexed(None)
            }
            KotlinTypeName::Unresolved => {
                brokk_bifrost_analysis::analyzer::languages::ExternalTypeBoundaryEvidence::Unresolved
            }
        };
        // A member spelling leaves the workspace exactly as its owner type
        // does, so the member tier runs where the type tier found nothing
        // (#1900). A member the surface does not declare changes nothing.
        // One ladder answers here and in the resolver's own boundary gate, so
        // a trace and a definition cannot disagree about a spelling (#2287).
        if let brokk_bifrost_analysis::analyzer::languages::ExternalTypeBoundaryEvidence::Indexed(
            fqn,
        ) = type_evidence
        {
            return (BoundaryStatus::ExternalIndexed, fqn);
        }
        let member = match self.resolve_member_name_with_external(token, packs, file, name) {
            Ok(Some(member)) => {
                return (
                    BoundaryStatus::ExternalIndexed,
                    Some(member.fqn().to_owned()),
                );
            }
            Ok(None) => None,
            Err(_) => return (BoundaryStatus::ExternalUnknown, None),
        };
        let index = match self.external_declaration_index() {
            Ok(index) => index,
            Err(_) => return (BoundaryStatus::ExternalUnknown, None),
        };
        brokk_bifrost_analysis::analyzer::languages::classify_jvm_external_boundary_evidence(
            type_evidence,
            || member,
            || index.production_diagnostic_count() > 0,
        )
    }

    /// Resolve `raw_name` in `file` as a member spelling -- a written
    /// `Owner.member` whose head is a type Kotlin's import ladder reaches
    /// outside the workspace and whose last segment is a member the external
    /// declaration surface declares (#1900).
    ///
    /// This is the Kotlin counterpart of
    /// `JavaAnalyzer::resolve_member_name_with_external`, and it is what lets
    /// Kotlin's own unresolved-receiver paths reach the shared import-boundary
    /// gate (#2287) instead of dying with a plain miss. The owner runs through
    /// `resolve_kotlin_type_name`, so an aliased import (`import a.b.C as D`,
    /// written `D.member`) reaches the same declaration the alias names, and a
    /// name two star imports both bind stays unresolved rather than guessing.
    ///
    /// Only the external surface can answer here: a workspace owner's members
    /// are indexed, and the resolver either found them or did not.
    pub(crate) fn resolve_member_name_with_external(
        &self,
        token: QueryToken<'_>,
        packs: crate::analyzer::jvm::external::ConsumedJvmModels,
        file: &ProjectFile,
        raw_name: &str,
    ) -> Result<
        Option<crate::analyzer::jvm::external::JvmExternalMember>,
        brokk_bifrost_jvm::ExternalDataStop,
    > {
        use brokk_bifrost_jvm::kotlin::types::{
            KotlinNameScope, KotlinTypeName, resolve_kotlin_type_name,
        };

        let normalized = raw_name.trim();
        if normalized.is_empty() {
            return Ok(None);
        }
        let external = self.external_declarations(packs)?;
        let recorder = QueryGapRecorder::new(self);
        if external.empty_surface(&recorder) {
            return Ok(None);
        }
        let package_name = self.inner.package_name_of(file).unwrap_or_default();
        let imports = self.inner.import_info_of(token, file);
        let scope = KotlinNameScope {
            package_name: &package_name,
            imports: &imports,
            // A reference spelling arrives without its enclosing declaration;
            // a file-level scope is the resolution every import tier still
            // sees, and it is the same scope the trace's evidence tier uses.
            scope_owners: Vec::new(),
        };
        Ok(external.resolve_member_spelling(
            &recorder,
            normalized,
            &package_name,
            |owner_spelling| {
                let misses = LadderMisses::default();
                let declares = |candidate: &str| {
                    misses
                        .probe(external.resolve_qualified_name(&recorder, candidate, &package_name))
                        .is_some()
                };
                let resolution = resolve_kotlin_type_name(owner_spelling, &scope, declares);
                external.finish_ladder(
                    &recorder,
                    &misses,
                    matches!(resolution, KotlinTypeName::Resolved(_)),
                );
                match resolution {
                    KotlinTypeName::Resolved(fqn) => external.or_record_miss(
                        &recorder,
                        external.resolve_qualified_name(&recorder, &fqn, &package_name),
                    ),
                    KotlinTypeName::Ambiguous | KotlinTypeName::Unresolved => None,
                }
            },
        ))
    }

    /// Row-capped projections for bounded receiver queries (issue #1242).
    ///
    /// A bounded query must be able to observe exhaustion before an unbounded
    /// row set is cloned, which the unbounded `IAnalyzer` accessors cannot
    /// report.
    pub(crate) fn signature_metadata_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<SignatureMetadata> {
        self.inner.signature_metadata_limited(code_unit, limit)
    }

    pub(crate) fn signatures_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<String> {
        self.inner.signatures_limited(code_unit, limit)
    }

    pub(crate) fn ranges_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<
        brokk_bifrost_core::analyzer::model::Range,
    > {
        self.inner.ranges_limited(code_unit, limit)
    }
}

impl TypeAliasProvider for KotlinAnalyzer {
    fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
        self.inner.is_type_alias(code_unit)
    }
}

impl KotlinSource for KotlinAnalyzer {
    fn all_files(&self) -> Vec<ProjectFile> {
        self.inner.all_files()
    }

    fn package_name_of(&self, file: &ProjectFile) -> Option<String> {
        self.inner.package_name_of(file)
    }

    fn with_usage_definitions(
        &self,
        _token: QueryToken<'_>,
        read: &mut dyn FnMut(
            &dyn brokk_bifrost_core::analyzer::definition_lookup::BoundedDefinitionLookup,
        ),
    ) {
        brokk_bifrost_analysis::analyzer::with_analyzer_usage_definitions(
            self,
            Language::Kotlin,
            read,
        );
    }

    fn type_identifiers_of(&self, file: &ProjectFile) -> Option<HashSet<String>> {
        self.inner.type_identifiers_of(file)
    }

    delegate_inner_methods! {
        fn raw_supertypes_of(&self, code_unit: &CodeUnit) -> Vec<String>;
    }

    /// Built once per analyzer generation: a star import has to widen to a
    /// whole package, and repeating that scan per file would be quadratic in
    /// workspace size.
    fn top_level_declarations_by_package(&self) -> Arc<HashMap<String, Arc<Vec<CodeUnit>>>> {
        Arc::new(
            self.top_level_inventory()
                .by_package
                .iter()
                .map(|(name, units)| (name.clone(), Arc::new((**units).clone())))
                .collect(),
        )
    }

    fn external_index_is_empty(&self) -> Result<bool, brokk_bifrost_jvm::ExternalDataStop> {
        Ok(self.external_declaration_index()?.is_empty())
    }

    fn external_qualified_name_exists(
        &self,
        fqn: &str,
        access_package: &str,
    ) -> Result<bool, brokk_bifrost_jvm::ExternalDataStop> {
        Ok(jvm_external_qualified_name_exists(
            self.external_declaration_index()?.as_ref(),
            fqn,
            access_package,
        ))
    }

    fn retained_external_index(&self) -> JvmRetainedExternalIndex {
        self.external_index.retained_state(self)
    }

    fn retained_external_qualified_name_exists(&self, fqn: &str, access_package: &str) -> bool {
        self.external_index.retained(self).is_some_and(|external| {
            jvm_external_qualified_name_exists(&external, fqn, access_package)
        })
    }
}

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

impl CodeUnitIndex for KotlinAnalyzer {
    delegate_inner_methods! {
        /// Forwarded so the request-scoped memo on the inner analyzer answers
        /// (#2679); the trait default would rebuild uncached per call.
        fn class_range_index(
        &self,
        file: &ProjectFile,
    ) -> std::sync::Arc<brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex>;
    }

    delegate_inner_methods! {
        fn enclosing_code_unit(
        &self,
        file: &ProjectFile,
        range: &brokk_bifrost_analysis::analyzer::Range,
    ) -> Option<CodeUnit>;
    }

    delegate_inner_methods! {
        fn enclosing_code_unit_for_lines(
            &self,
            file: &ProjectFile,
            start_line: usize,
            end_line: usize,
        ) -> Option<CodeUnit>;
    }

    delegate_inner_methods! {
        fn top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit>;
    }

    fn summary_file_projection(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::model::SummaryFileProjection>> {
        self.inner
            .summary_file_projection(file)
            .map(brokk_bifrost_analysis::analyzer::common::non_synthetic_summary_projection)
    }

    delegate_inner_methods! {
        fn analyzed_files(&self) -> Vec<ProjectFile>;
    }

    delegate_inner_methods! {
        fn indexed_source(&self, file: &ProjectFile) -> Option<String>;
        fn shared_usage_parse(
            &self,
            file: &ProjectFile,
            source: std::borrow::Cow<'_, str>,
            spec_id: &'static str,
            spec: brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec<'_>,
            cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        ) -> Result<Arc<dyn brokk_bifrost_core::analyzer::usages::parsed_tree::ParsedTreeHandle>, brokk_bifrost_core::analyzer::usages::parsed_tree::UsageParseFailure>;
    }

    delegate_inner_methods! {
        fn owns_source_file(&self, file: &ProjectFile) -> bool;
        fn indexed_source_files(&self) -> brokk_bifrost_analysis::analyzer::QueryBatch<ProjectFile>;
        fn known_refused_sources(&self) -> Vec<(Language, brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile)>;
    }

    delegate_inner_methods! {
        fn indexed_blob_oid(&self, file: &ProjectFile) -> Option<brokk_bifrost_analysis::analyzer::Oid>;
    }

    delegate_inner_methods! {
        fn location_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit>;
    }

    delegate_inner_methods! {
        fn location_ranges(&self, code_unit: &CodeUnit) -> Vec<brokk_bifrost_analysis::analyzer::Range>;
    }

    delegate_inner_methods! {
        fn indexed_source_matches(&self, file: &ProjectFile, source: &str) -> bool;
    }

    delegate_inner_methods! {
        fn is_analyzed(&self, file: &ProjectFile) -> bool;
    }

    delegate_inner_methods! {
        fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile>;
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        self.inner.all_declarations()
    }

    // Declaration identity uses the selected file's facts and the inner
    // package/name authority check. No sibling declaration inventory is read.
    fn declarations_for_files_answer(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<
        brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory,
    > {
        self.inner.declarations_for_files_answer(files)
    }

    delegate_inner_methods! {
        fn declarations_sharing_name(&self, unit: &CodeUnit) -> Vec<CodeUnit>;
    }

    delegate_inner_methods! {
        fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit>;
        fn declares(&self, file: &ProjectFile, unit: &CodeUnit) -> bool;
    }

    fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        self.inner.definitions(fq_name)
    }

    fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        brokk_bifrost_analysis::analyzer::common::non_synthetic_children(
            self.inner.direct_children(code_unit),
        )
    }

    fn parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        CodeUnitIndex::parent_of(&self.inner, code_unit)
    }

    delegate_inner_methods! {
        fn ranges(&self, code_unit: &CodeUnit) -> Vec<brokk_bifrost_analysis::analyzer::Range>;
        fn ranges_with_body_normalized_token_counts(&self, code_unit: &CodeUnit) -> Vec<(brokk_bifrost_analysis::analyzer::Range, Option<u32>)>;
    }

    fn ranges_with_limit(
        &self,
        code_unit: &CodeUnit,
        max_ranges: usize,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> (Vec<brokk_bifrost_core::analyzer::model::Range>, usize, bool) {
        self.inner
            .ranges_with_limit(code_unit, max_ranges, cancellation)
    }

    fn signatures(&self, code_unit: &CodeUnit) -> Vec<String> {
        self.inner.signatures(code_unit)
    }

    delegate_inner_methods! {
        fn signature_metadata(&self, code_unit: &CodeUnit) -> Vec<SignatureMetadata>;
    }

    delegate_inner_methods! {
        fn languages(&self) -> BTreeSet<Language>;
    }

    delegate_inner_methods! {
        fn project(&self) -> &dyn Project;
    }

    delegate_inner_methods! {
        fn get_all_declarations(&self) -> Vec<CodeUnit>;
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        let rendered =
            brokk_bifrost_analysis::analyzer::common::render_skeleton(self, code_unit, false);
        brokk_bifrost_analysis::analyzer::common::normalize_skeleton(rendered)
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        let rendered =
            brokk_bifrost_analysis::analyzer::common::render_skeleton(self, code_unit, true);
        brokk_bifrost_analysis::analyzer::common::normalize_skeleton(rendered)
    }

    delegate_inner_methods! {
        fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String>;
    }

    delegate_inner_methods! {
        fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String>;
    }

    delegate_inner_methods! {
        fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit>;
    }

    delegate_inner_methods! {
        fn search_definitions_by_suffix_pattern(
        &self,
        pattern: &str,
        terminal_identifiers: &[String],
        language: Language,
    ) -> BTreeSet<CodeUnit>;
    }

    delegate_inner_methods! {
        fn lookup_candidates_by_short_name(&self, symbol: &str) -> BTreeSet<CodeUnit>;
    }

    delegate_inner_methods! {
        fn has_complete_symbol_lookup_index(&self) -> bool;
    }

    fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<CodeUnit> {
        self.inner.lookup_declarations_by_identifier(identifier)
    }

    delegate_inner_methods! {
        fn lookup_candidates_by_identifiers_for_language(
            &self,
            language: Language,
            identifiers: &brokk_bifrost_core::hash::HashSet<String>,
            cancellation: Option<&brokk_bifrost_core::CancellationToken>,
        ) -> brokk_bifrost_core::hash::HashMap<String, BTreeSet<CodeUnit>>;
    }
}

impl IAnalyzer for KotlinAnalyzer {
    delegate_inner_methods! {
        fn indexed_source_files_of(&self, language: Language) -> brokk_bifrost_analysis::analyzer::QueryBatch<ProjectFile>;
        fn selected_generation_ignore_rules(&self, language: Language) -> Option<[u8; 32]>;
        fn selected_generation_source(&self, file: &ProjectFile, max_source_bytes: Option<usize>) -> Result<Option<(git2::Oid, brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot)>, brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSourceFailure>;
    }

    fn ensure_resolution_for_tool(
        &self,
        build: &brokk_bifrost_analysis::CancellationToken,
        wait: &brokk_bifrost_analysis::CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        self.inner.ensure_resolution_for_tool(build, wait)
    }

    fn file_declared_scalar_types(
        &self,
        file: &ProjectFile,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Option<brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarBindings> {
        let names = self
            .type_names_by_file
            .get_or_insert_with((file.clone(), prepared.source_sha256()), || {
                semantic::TypeNames::collect(prepared)
            });
        Some(scalar::kotlin_declared_scalar_types_with(
            procedure, prepared, &names,
        ))
    }

    delegate_inner_procedure_fact_methods!();

    forward_relational_definition_batch!();

    forward_file_identity_invalidation!();

    fn working_tree_identity(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_core::gitblob::WorkingTreeIdentity>> {
        self.inner.working_tree_identity()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn test_hooks(&self) -> &dyn brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks {
        self
    }

    brokk_bifrost_analysis::forward_query_read_ledger!();

    fn dependency_file_evidence(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence,
    > {
        self.inner.dependency_file_evidence()
    }

    fn dependency_file_locations(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Vec<(
            String,
            brokk_bifrost_analysis::analyzer::semantic_model::DependencyEvidenceLocation,
        )>,
    > {
        self.inner.dependency_file_locations()
    }

    fn begin_query(
        &self,
        context: &Arc<brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext>,
    ) {
        self.inner.begin_query(context);
    }

    fn end_query(
        &self,
        context: &Arc<brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext>,
    ) {
        self.inner.end_query(context);
    }

    delegate_inner_methods! {
        fn prefetch_definitions(&self, fq_names: &[String]);
    }

    delegate_inner_methods! {
        fn workspace_file_index_cell(&self) -> Option<brokk_bifrost_analysis::analyzer::WorkspaceFileIndexCell>;
        fn workspace_file_inventory_cell(&self) -> Option<brokk_bifrost_analysis::analyzer::WorkspaceFileInventoryCell>;
    }

    delegate_inner_methods! {
        fn definition_lookup_memo(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_analysis::analyzer::DefinitionLookupMemo>>;
    }

    delegate_inner_methods! {
        fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn brokk_bifrost_analysis::analyzer::structural::StructuralFactProvider>;
    }

    fn generation_membership(
        &self,
    ) -> &Arc<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>
    {
        IAnalyzer::generation_membership(&self.inner)
    }

    fn snapshot_caches(
        &self,
    ) -> Option<&brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerSnapshotCaches> {
        Some(self.inner.snapshot_caches())
    }

    delegate_inner_methods! {
        fn workspace_scope_read_key(&self, languages: &[Language]) -> brokk_bifrost_analysis::analyzer::ReadKey;
        fn workspace_content_identities(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentities>;
    }

    fn external_selection_authorities(
        &self,
    ) -> Vec<&dyn brokk_bifrost_core::analyzer::external_selection::ExternalSelectionAuthority>
    {
        vec![self.selection_authority.as_ref()]
    }

    fn request_row_reader_source(
        &self,
        catalog: &brokk_bifrost_analysis::analyzer::semantic_model::catalog::PinnedCatalogSource,
    ) -> Option<
        Arc<dyn brokk_bifrost_analysis::analyzer::store::model_catalog::RequestRowReaderSource>,
    > {
        Some(
            self.selection_authority
                .request_row_reader_source(catalog, self.inner.analyzer_store()),
        )
    }

    delegate_inner_methods! {
        fn workspace_fact_indexes(
        &self,
    ) -> Vec<&dyn brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex>;
    }

    delegate_inner_methods! {
        fn import_statements(&self, file: &ProjectFile) -> Vec<String>;
    }

    delegate_inner_methods! {
        fn compute_cognitive_complexities(&self, file: &ProjectFile) -> Vec<(CodeUnit, u32)>;
    }

    fn semantic_diagnostics(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        diagnostics::collect_kotlin_semantic_diagnostics(self, token, file, source, None)
    }

    /// Build the jar-backed external declaration index off the request path.
    /// See `JavaAnalyzer::warm_query_indexes`; the three JVM analyzers share
    /// one dependency universe and one reason not to build it under a
    /// diagnostic.
    fn warm_jvm_external_inventory(&self) {
        self.warm_query_indexes();
    }

    fn warm_query_indexes(&self) {
        match self.external_declaration_index() {
            Ok(_) => (),
            Err(brokk_bifrost_jvm::ExternalDataStop::NotPrepared) => (),
        }
    }

    fn query_indexes_warm(&self) -> bool {
        self.external_index.is_built()
    }

    fn external_dispatch_behavior_identity(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(self);
        Some(
            crate::analyzer::jvm::external::external_identity_or_unprepared(
                self.external_declaration_index(),
                Language::Kotlin,
            ),
        )
    }

    fn update_with_listing(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        IAnalyzer::update_with_listing_report(self, changed_files, listing).0
    }

    fn update_with_listing_report(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> (
        Self,
        brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects,
    ) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let (inner, effects) = self
                .inner
                .update_with_listing_report(changed_files, listing);
            // Every import- and package-derived index is rebuilt from the new
            // generation: an edit anywhere can add, remove, or rename a
            // declaration that some other file's import resolves to.
            let mut updated = Self::from_inner(inner, self.memo_budget, self.jvm_config.clone());
            updated.external_index = self.external_index.updated(
                self.inner.analyzer_store().retention_budget(),
                self.memo_budget,
            );
            (updated, effects.no_changes_or_unreported(changed_files))
        })
    }

    fn update_all(&self) -> Self {
        self.update_all_with_progress(None)
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_alias_provider(&self) -> Option<&dyn TypeAliasProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        Some(self)
    }

    /// Kotlin answers the external-root half of the member-family capability
    /// (workspace implementors of one exact JDK member, #2580) and reports
    /// `unsupported` for a workspace member's own family; see the provider impl
    /// in `analyzer/kotlin/hierarchy.rs`.
    fn member_family_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider>
    {
        Some(self)
    }

    fn parse_errors(
        &self,
        file: &ProjectFile,
    ) -> Option<Vec<brokk_bifrost_core::analyzer::model::ParseError>> {
        self.inner.parse_errors(file)
    }

    delegate_inner_methods! {
        fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool;
    }

    delegate_inner_methods! {
        fn find_nearest_declaration(
            &self,
            file: &ProjectFile,
            start_byte: usize,
            end_byte: usize,
            ident: &str,
        ) -> Option<brokk_bifrost_analysis::analyzer::DeclarationInfo>;
    }

    fn search_symbol_candidates(
        &self,
        patterns: &brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolCandidates {
        self.inner.search_symbol_candidates(patterns, cancellation)
    }

    delegate_inner_methods! {
        fn contains_tests(&self, file: &ProjectFile) -> bool;
    }

    fn contains_tests_for_changed_file(&self, file: &ProjectFile) -> bool {
        let contains_tests = self.contains_tests(file);
        if contains_tests || file_language(file) != Language::Kotlin {
            return contains_tests;
        }
        let Ok(source) = self.inner.project().read_source(file) else {
            return false;
        };
        brokk_bifrost_jvm::kotlin::test_detection::kotlin_changed_file_contains_tests(file, &source)
    }

    fn in_test_region(
        &self,
        code_unit: &CodeUnit,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
        self.inner.in_test_region(code_unit)
    }

    fn find_structural_clone_smells(
        &self,
        file: &ProjectFile,
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        self.find_structural_clone_smells_for_files(std::slice::from_ref(file), weights)
    }

    fn find_structural_clone_smells_for_files(
        &self,
        files: &[ProjectFile],
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        detect_language_structural_clone_smells(
            self,
            files,
            weights,
            Language::Kotlin,
            |code_unit| build_kotlin_clone_candidate_data(self, code_unit, weights),
        )
    }

    fn find_test_assertion_smells(
        &self,
        file: &ProjectFile,
        weights: TestAssertionWeights,
    ) -> Vec<TestAssertionSmell> {
        brokk_bifrost_analysis::analyzer::test_assertion_smells_for_file(
            self,
            file,
            Language::Kotlin,
            |source| detect_kotlin_test_assertion_smells(self, file, source, &weights),
        )
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks for KotlinAnalyzer {
    delegate_inner_test_hook_methods! {
        fn reset_relational_definition_batch_call_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn relational_definition_batch_call_count_for_test(&self) -> usize;
    }

    delegate_inner_test_hook_methods! {
        fn reset_definition_candidates_query_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn definition_candidates_query_count_for_test(&self) -> usize;
    }

    delegate_inner_test_hook_methods! {
        fn reset_definition_prefetch_batch_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn definition_prefetch_batch_count_for_test(&self) -> usize;
    }

    delegate_inner_test_hook_methods! {
        fn reset_full_declaration_scan_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn full_declaration_scan_count_for_test(&self) -> usize;
    }

    fn reset_candidate_hydration_count_for_test(&self) {
        self.inner.reset_full_hydration_count_for_test();
    }

    delegate_inner_test_hook_methods! {
        fn full_candidate_hydration_count_for_test(&self) -> usize;
    }

    delegate_inner_test_hook_methods! {
        fn bulk_candidate_hydration_count_for_test(&self) -> usize;
    }

    delegate_inner_test_hook_methods! {
        fn reset_workspace_path_scan_count_for_test(&self);
    }

    fn workspace_path_scan_count_for_test(&self) -> usize {
        self.inner.test_hooks().workspace_path_scan_count_for_test()
    }
}

impl TestDetectionProvider for KotlinAnalyzer {}

static KOTLIN_USAGE_STRATEGY: KotlinUsageGraphStrategy = KotlinUsageGraphStrategy::new();

/// Kotlin point consumers use the selected native JVM resolver in every build.
pub(crate) fn native_kotlin_selected() -> bool {
    true
}

impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for KotlinAnalyzer {
    fn resolution_backfill_provider(
        &self,
    ) -> Option<
        &dyn brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider,
    > {
        Some(&self.inner)
    }

    fn set_pinned_jvm_workspace_snapshots(
        &mut self,
        snapshots: Option<Arc<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>>,
        identities: Option<
            Arc<brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentities>,
        >,
    ) {
        self.inner
            .set_pinned_jvm_workspace_snapshots(snapshots, identities);
    }

    fn analyzer(&self) -> &dyn IAnalyzer {
        self
    }

    fn program_semantics_provider(
        &self,
    ) -> &dyn brokk_bifrost_analysis::analyzer::semantic::ProgramSemanticsProvider {
        self
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider> {
        IAnalyzer::type_hierarchy_provider(self)
    }

    fn type_alias_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider> {
        IAnalyzer::type_alias_provider(self)
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }

    fn update(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(IAnalyzer::update_with_listing(self, changed_files, listing))
    }

    fn update_all_with_progress(
        &self,
        progress: Option<BuildProgress>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(KotlinAnalyzer::update_all_with_progress(self, progress))
    }

    brokk_bifrost_analysis::delegate_generation_membership_updates!(
        KotlinAnalyzer,
        |next: &mut KotlinAnalyzer| next.renew_external_index()
    );

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn clone_box(
        &self,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(Clone::clone(self))
    }
}

#[doc(hidden)]
pub struct KotlinSupport;

static KOTLIN_DEAD_CODE_BULK: KotlinDeadCodeBulk = KotlinDeadCodeBulk;

struct KotlinDeadCodeBulk;

#[derive(Default)]
struct KotlinDeadCodeMemo {
    overloaded_fqns: HashMap<String, bool>,
}

impl DeadCodeBulkProof for KotlinDeadCodeBulk {
    fn id(&self) -> EdgePassId {
        EdgePassId::Kotlin
    }

    fn new_memo(&self) -> Box<dyn std::any::Any + Send> {
        Box::new(KotlinDeadCodeMemo::default())
    }

    fn needs_precise_scan(&self, routing: DeadCodeRouting<'_>) -> bool {
        let KotlinDeadCodeMemo { overloaded_fqns } =
            routing.memo.downcast_mut().expect("Kotlin bulk memo");
        // Kotlin properties are represented as fields in the analyzer index,
        // while the inverted Kotlin resolver's complete target model is for
        // classes and callable declarations. Keep fields on the existing
        // precise path until the property accessor contract is explicit.
        if !routing.candidate.is_function() && !routing.candidate.is_class() {
            return true;
        }
        if !routing.candidate.is_function() {
            return false;
        }
        let fqn = routing.candidate.fq_name();
        *overloaded_fqns.entry(fqn.clone()).or_insert_with(|| {
            fqn_has_multiple_function_definitions(routing.analyzer, Language::Kotlin, &fqn)
        })
    }

    fn preflight(&self, analyzer: &dyn IAnalyzer) -> DeadCodeBulkPreflight {
        ready_preflight(analyzer, Language::Kotlin, "Kotlin")
    }

    fn build(
        &self,
        analyzer: &dyn IAnalyzer,
        candidates: &[CodeUnit],
    ) -> Option<DeadCodeBulkEdges> {
        let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
        if cancellation.is_cancelled() {
            return None;
        }
        let _scope = AnalyzerQueryScope::with_cancellation(analyzer, &cancellation);
        let kotlin = resolve_analyzer::<KotlinAnalyzer>(analyzer)?;
        crate::analyzer::jvm::authority::source_read(
            analyzer,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinDeadCodeEdges,
        );
        // A warm inbound graph bypasses resolver reads of the dependency realm
        // and selected model set. Name them before consulting its bounded cache.
        kotlin.external_index.record_read(kotlin);
        drop(crate::analyzer::jvm::external::ConsumedJvmModels::read(
            analyzer,
        ));
        drop(analyzer.active_semantic_models());
        brokk_bifrost_analysis::analyzer::languages::build_fqn_dead_code_edges(
            analyzer,
            &kotlin.dead_code_usage_edges,
            candidates,
            |token, callees| {
                build_inbound_kotlin_usage_edges_with_completeness(analyzer, token, callees)
            },
        )
    }
}

impl KotlinSupport {
    /// The Kotlin delegate, together with a view of the whole JVM source realm,
    /// when this workspace has Kotlin alongside at least one other JVM
    /// language.
    ///
    /// A Kotlin analyzer only indexes `.kt` files, so on its own it cannot see
    /// that the interface a Kotlin class implements is declared in a Java file
    /// next door. `MultiAnalyzer` is the only place that holds every delegate,
    /// so the realm view is built from it. `None` means the widening
    /// would add nothing and the delegate's own answer already stands.
    fn kotlin_realm(
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
    ) -> Option<(
        &KotlinAnalyzer,
        brokk_bifrost_jvm::realm::JvmSourceRealm<'_>,
    )> {
        let kotlin = workspace
            .delegates()
            .get(&Language::Kotlin)?
            .as_any()
            .downcast_ref::<KotlinAnalyzer>()?;
        let realm = crate::analyzer::jvm::realm_builder::jvm_source_realm(workspace);
        realm
            .has_peers_of(Language::Kotlin)
            .then_some((kotlin, realm))
    }
}

struct KotlinWorkspaceImportResolver<'a> {
    kotlin: &'a KotlinAnalyzer,
    realm: brokk_bifrost_jvm::realm::JvmSourceRealm<'a>,
}

impl brokk_bifrost_analysis::analyzer::languages::WorkspaceImportResolver
    for KotlinWorkspaceImportResolver<'_>
{
    fn resolve(
        &self,
        token: QueryToken<'_>,
        _file: &ProjectFile,
        imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
    ) -> brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedUnits {
        brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedUnits {
            units: brokk_bifrost_jvm::kotlin::imports::resolve_kotlin_import_infos(
                self.kotlin,
                token,
                imports,
                Some(&self.realm),
            ),
            gaps: Vec::new(),
        }
    }
}

impl LanguageSupport for KotlinSupport {
    fn directory_link_entry_requires_coverage(&self, file: &ProjectFile) -> bool {
        self.default_reads_directory_link_entry(file)
    }

    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &["value_arguments"]
    }

    fn identity_keeps_child_wrapper(&self, node: tree_sitter::Node<'_>) -> Option<bool> {
        if node.kind() != "call_expression" {
            return Some(false);
        }
        Some(
            wrapper_content(
                first_named_child_matching(node, |child| !child.is_extra()),
                self.identity_transparent_wrapper_kinds(),
            )?
            .is_some_and(|content| content.kind() == "navigation_expression"),
        )
    }

    fn identity_literal_text_kinds(&self) -> &'static [&'static str] {
        &[
            "character_literal",
            "character_escape_seq",
            "unsigned_literal",
            "string_literal",
        ]
    }

    fn identity_literal_code_delimiters(&self) -> &'static [(&'static str, &'static str)] {
        &[(
            "interpolation_expression_start",
            "interpolation_expression_end",
        )]
    }

    fn binary_operation_type_provider(
        &self,
    ) -> Option<std::sync::Arc<dyn brokk_bifrost_analysis::analyzer::store::language_support::BinaryOperationTypeProvider>>{
        Some(binary_operation::provider())
    }
    fn declaration_has_annotation(
        &self,
        declaration: tree_sitter::Node<'_>,
        simple_name: &str,
        source: &str,
    ) -> bool {
        kotlin_declaration_has_annotation(declaration, simple_name, source)
    }

    fn supports_light_adapter(&self) -> bool {
        true
    }

    fn light_adapter(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter>>
    {
        Some(Box::new(self::adapter::KotlinAdapter))
    }

    /// The member after `.` or `?.` in a navigation suffix names a member of
    /// the receiver's type, never a lexical binding, so `val stored =
    /// holder.stored` must not answer with the local being declared (#10020).
    /// Kotlin spells no fields here: the member is the suffix's identifier.
    fn focus_resolves_lexically(&self, focus: tree_sitter::Node<'_>) -> bool {
        !focus
            .parent()
            .is_some_and(|parent| parent.kind() == "navigation_suffix")
    }

    fn identity_current_object_owner(
        &self,
        node: tree_sitter::Node<'_>,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::identity::CurrentObjectOwner> {
        use brokk_bifrost_analysis::analyzer::structural::identity::CurrentObjectOwner;
        semantic::declaration_container_kind(node).map(|_| {
            if node.kind() == "object_declaration" {
                CurrentObjectOwner::NamedSelfType
            } else {
                CurrentObjectOwner::Other
            }
        })
    }

    fn identity_receiver_lookup(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy {
        brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy::KotlinExtensions
    }

    fn branch_current_object_fields(
        &self,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::structural::branch_relations::BranchCurrentObjectFields,
    > {
        Some(brokk_bifrost_analysis::analyzer::structural::branch_relations::BranchCurrentObjectFields {
            access_kind: "navigation_expression",
            receiver_field: "",
            member_field: "",
            current_kind: "this_expression",
            parent_kind: "super_expression",
            invocation_kind: "call_expression",
            invocation_target_field: "function",
            storage_ancestors: &["property_declaration"],
        })
    }

    fn policy_lowering_identity(
        &self,
        _models: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity> {
        Some(
            brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer::identity(
                &semantic::KotlinSemanticLowerer,
            ),
        )
    }

    fn workspace_fact_answer(
        &self,
        analyzer: &dyn IAnalyzer,
        family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily,
        language: Language,
        subject: &brokk_bifrost_analysis::analyzer::FactSubject,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        workspace_facts::answer(analyzer, family, language, subject)
    }

    fn supports_selected_resolution_overlays(&self) -> bool {
        true
    }

    fn call_reference_candidate_override(&self, node: tree_sitter::Node<'_>) -> Option<bool> {
        Some(crate::analyzer::usages::get_definition::kotlin::kotlin_call_reference_candidate(node))
    }

    /// A Kotlin file can import a Java or Scala declaration from the same
    /// workspace, and only the workspace dispatcher can see both sides.
    fn workspace_import_resolver<'a>(
        &self,
        workspace: &'a brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::languages::WorkspaceImportResolver + 'a>>
    {
        let (kotlin, realm) = Self::kotlin_realm(workspace)?;
        Some(Box::new(KotlinWorkspaceImportResolver { kotlin, realm }))
    }
    fn workspace_additional_direct_descendants(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        _token: QueryToken<'_>,
        unit: &CodeUnit,
        scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    ) -> Result<
        brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        if matches!(
            brokk_bifrost_core::analyzer::common::language_for_file(unit.source()),
            Language::Java | Language::Scala
        ) && let Some((kotlin, _)) = Self::kotlin_realm(workspace)
        {
            return kotlin.kotlin_direct_descendants_within(unit, scope);
        }
        Ok(brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(Vec::new()))
    }
    fn default_definition_points(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        self.structural_receiver()
    }
    fn workspace_external_member_family(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        identity: &brokk_bifrost_jvm::realm::JvmExternalMemberIdentity,
        max_visits: usize,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::usages::member_family::ExternalMemberFamilyAnswer {
        if let Some(language) = [Language::Java, Language::Scala]
            .into_iter()
            .find(|language| workspace.languages().contains(language))
        {
            return brokk_bifrost_analysis::analyzer::usages::member_family::ExternalMemberFamilyAnswer::incomplete(
                    brokk_bifrost_analysis::analyzer::usages::member_family::ExternalMemberFamilyIncompleteReason::MixedJvmRealmUnsupported(
                        language,
                    ),
                    0,
                );
        }
        let Some(kotlin) = resolve_analyzer::<KotlinAnalyzer>(workspace) else {
            return brokk_bifrost_analysis::analyzer::usages::member_family::ExternalMemberFamilyAnswer::unsupported();
        };
        kotlin.resolve_external_member_family(workspace, identity, max_visits, cancellation)
    }
    fn workspace_semantic_diagnostics(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> Option<brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport> {
        // JVM diagnostics must see the same wider JVM source realm that import
        // and hierarchy resolution see: otherwise a type declared in a Java or
        // Scala sibling file would be misreported as unrecognized.
        //
        // Every Kotlin file routes here, not only one with Java or Scala
        // peers: the realm widens resolution, but the active dependency model
        // that decides whether a miss is provable is published on the
        // dispatcher either way. Falling through to the delegate for a
        // Kotlin-only workspace would read its empty overlay and suppress
        // every unknown name.
        //
        // The workspace, not the Kotlin delegate, for the same reason, plus
        // the enclosing-declaration lookup, which crosses languages. The shim
        // downcasts to the Kotlin analyzer itself.
        let realm = Self::kotlin_realm(workspace).map(|(_, realm)| realm);
        Some(diagnostics::collect_kotlin_semantic_diagnostics(
            workspace,
            token,
            file,
            source,
            realm.as_ref(),
        ))
    }
    fn definition_boundary_evidence(
        &self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        name: &str,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<(
        brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus,
        Option<String>,
    )> {
        resolve_analyzer::<KotlinAnalyzer>(analyzer).map(|kotlin| {
            kotlin.external_boundary_evidence_with_models(
                token,
                crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer),
                file,
                name,
            )
        })
    }
    #[cfg(any(test, feature = "test-support"))]
    fn probe_assignment_value(
        &self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
        _request: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
        _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        Option<
            brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
                brokk_bifrost_analysis::analyzer::native_points::NativeAssignmentValueProbe,
            >,
        >,
        String,
    > {
        Ok(Some(
            brokk_bifrost_analysis::analyzer::native_points::probe_jvm_assignment_value(
                resolve_analyzer::<KotlinAnalyzer>(query.analyzer)
                    .ok_or("assignment-value probe has no Kotlin analyzer")?
                    .tree_sitter_analyzer(),
                query,
            ),
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn selected_reverse_reference_file<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
        _target_analyzer: &'a dyn IAnalyzer,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedReferenceFileProjection<'a>,
    >{
        let caller = resolve_analyzer::<KotlinAnalyzer>(analyzer).ok_or_else(|| {
            brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                "selected reverse caller analyzer is unavailable: {file}"
            ))
        })?;
        brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedReferenceFileProjection::new(
            caller,
            analyzer,
            file,
            |source| {
                caller
                    .inner
                    .source_matches_selected_native_content(file, source)
            },
        )
    }

    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_jvm::KotlinKnowledge
    }

    fn build_analyzer(
        &self,
        project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
        config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        store_context: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        Ok(
            brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate::new(
                KotlinAnalyzer::new_with_config_store_context(
                    project,
                    config,
                    store_context,
                    progress,
                )?,
            ),
        )
    }

    fn is_configuration_input(&self, file: &ProjectFile) -> bool {
        crate::analyzer::jvm::dependency_discovery::is_jvm_dependency_input(file)
    }

    fn definition_site_for_focus(
        &self,
        site: brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        tree: &tree_sitter::Tree,
        source: &str,
        _start: Option<usize>,
        _end: Option<usize>,
    ) -> brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
        crate::analyzer::usages::get_definition::kotlin::kotlin_site_for_focus(site, tree, source)
    }

    fn native_member_attribution(
        &self,
        _analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        context: &brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::ProjectedNativeMemberContext,
        _outcome: brokk_bifrost_core::analyzer::structural::resolution::CandidateOutcome,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::NativeMemberAttribution> {
        use brokk_bifrost_analysis::analyzer::languages::supertype_member_attribution;
        use brokk_bifrost_resolution::resolution::fact_resolution::FactMemberRouteKind;

        use brokk_bifrost_core::analyzer::structural::resolution::HierarchyRelation;

        use brokk_bifrost_core::analyzer::structural::resolution::MemberDispatchTier;

        use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
        let depth = context.owner_path.len() - 1;
        let (dispatch_tier, relation, precedence_tier) = match context.route_kind {
            FactMemberRouteKind::Member | FactMemberRouteKind::KotlinCandidate => {
                return Some(supertype_member_attribution(context));
            }
            FactMemberRouteKind::Extension => {
                assert_eq!(depth, 0, "an exact extension receiver is its owner");
                (
                    MemberDispatchTier::Extension,
                    HierarchyRelation::Supertype,
                    PrecedenceTier::OwnMember,
                )
            }
            FactMemberRouteKind::TypeQualified => (
                MemberDispatchTier::StaticOrCompanion,
                HierarchyRelation::Embedded,
                PrecedenceTier::OwnMember,
            ),
        };
        Some(
            brokk_bifrost_analysis::analyzer::languages::NativeMemberAttribution {
                dispatch_tier,
                relations: vec![relation; depth],
                precedence_tier,
            },
        )
    }

    fn external_inventory_providers(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        models: &brokk_bifrost_analysis::analyzer::semantic_model::ResolvedActiveSemanticModels,
    ) -> Result<Vec<String>, brokk_bifrost_resolution::operation::services::ExternalInventoryStop>
    {
        crate::analyzer::jvm::external::kotlin_inventory_providers(analyzer, models)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn native_rollout_points(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver>
    {
        self.structural_receiver()
    }

    fn procedure_syntax_roles(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles> {
        Some(semantic::PROCEDURE_SYNTAX_ROLES)
    }

    fn expand_imported_external_callee(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        callee_text: &str,
        _site: Option<&ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<ImportedExternalCallee>,
        brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
    > {
        let scope = AnalyzerQueryScope::new(analyzer);
        let Some(kotlin) = resolve_analyzer::<KotlinAnalyzer>(analyzer) else {
            return Ok(None);
        };
        Ok(kotlin
            .resolve_member_name_with_external(
                scope.token(),
                crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer),
                file,
                callee_text,
            )
            .map_err(|_| {
                brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider
            })?
            .map(|member| ImportedExternalCallee::text(member.fqn())))
    }

    fn signature_metadata_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<SignatureMetadata>> {
        resolve_analyzer::<KotlinAnalyzer>(analyzer)
            .map(|kotlin| kotlin.signature_metadata_limited(unit, limit))
    }

    fn signatures_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        resolve_analyzer::<KotlinAnalyzer>(analyzer)
            .map(|kotlin| kotlin.signatures_limited(unit, limit))
    }

    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>> {
        brokk_bifrost_analysis::analyzer::languages::with_resolved_analyzer::<KotlinAnalyzer, _>(
            analyzer,
            |kotlin| kotlin.ranges_limited(unit, limit),
        )
    }

    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider> {
        brokk_bifrost_analysis::analyzer::multi_analyzer::forward_query_provider::<KotlinAnalyzer>(
            analyzer,
        )
    }

    fn ecosystem(&self) -> UsageEcosystem {
        UsageEcosystem::Jvm
    }

    fn reference_usage_strategy(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
        &KOTLIN_USAGE_STRATEGY
    }

    fn reference_graph_backend(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
        if super::jvm::native_graph::native_jvm_graph_selected() {
            brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Native(
                &super::jvm::native_graph::JVM_NATIVE_GRAPH,
            )
        } else {
            brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Legacy(
                &KotlinEdgePass,
            )
        }
    }

    fn dead_code(&self) -> DeadCodeSupport {
        DeadCodeSupport {
            strategy: Some(&KOTLIN_USAGE_STRATEGY),
            bulk: Some(&KOTLIN_DEAD_CODE_BULK),
        }
    }

    fn dead_code_coverage(
        &self,
        analyzer: &dyn IAnalyzer,
        candidates: &[CodeUnit],
        file_cap: usize,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::languages::DeadCodeCoverage,
    > {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

        let _ = resolve_analyzer::<KotlinAnalyzer>(analyzer).ok_or_else(|| {
            brokk_bifrost_analysis::analyzer::store::StoreError::new(
                "resolved Kotlin analyzer unavailable for dead-code vetoes",
            )
        })?;
        crate::analyzer::jvm::dead_code_vetoes::coverage(analyzer, candidates, file_cap)
    }

    fn structural_receiver(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        native_kotlin_selected().then_some(
            &crate::analyzer::jvm::native_points::JVM_NATIVE_ROLLOUT_POINTS
                as &dyn StructuralReceiverResolver,
        )
    }
}
impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for KotlinSupport {
    fn precedence_rules(
        &self,
    ) -> &'static dyn brokk_bifrost_resolution::resolution::precedence::PrecedenceRules {
        use brokk_bifrost_resolution::resolution::precedence;
        precedence::KOTLIN_PRECEDENCE_RULES
    }

    fn root_source_horizon_follows_provenance(&self) -> bool {
        // Local identities stay in their host mount, including nonshared stage
        // allocations. Selected root and JVM bridges cannot classify as Import
        // or Reference source halves in another mount.
        true
    }

    fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
        crate::analyzer::jvm::is_jvm_configuration_input_path(path)
    }

    /// JDK version-manager pins apply from a project's directory upward and
    /// are dotfiles a listing may omit.
    fn include_native_metadata_paths(
        &self,
        project: &dyn brokk_bifrost_analysis::analyzer::Project,
        _files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
    ) -> std::io::Result<()> {
        crate::analyzer::jvm::dependency_evidence::include_runtime_pins(project, inputs)?;
        Ok(())
    }

    fn captures_unavailable_configuration_inputs(&self) -> bool {
        true
    }

    fn configuration_input_max_bytes(&self, rel_path: &std::path::Path) -> Option<usize> {
        crate::analyzer::jvm::jvm_configuration_input_max_bytes(rel_path)
    }

    fn include_native_metadata_paths_capturing_unavailable(
        &self,
        project: &dyn brokk_bifrost_analysis::analyzer::Project,
        _files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
        unavailable: &mut std::collections::BTreeMap<
            ProjectFile,
            brokk_bifrost_analysis::analyzer::store::UnavailableConfigurationCause,
        >,
    ) -> std::io::Result<()> {
        crate::analyzer::jvm::dependency_evidence::include_runtime_pins_capturing_unavailable(
            project,
            inputs,
            unavailable,
        );
        Ok(())
    }

    fn tracks_dependency_evidence_unavailable_path(&self, path: &std::path::Path) -> bool {
        crate::analyzer::jvm::dependency_evidence::is_dependency_evidence_input(path)
    }

    fn selected_dependency_file_evidence(
        &self,
        _root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        let selected = selected
            .iter()
            .map(|(file, source, _)| (file.clone(), source.clone()))
            .collect::<Vec<_>>();
        crate::analyzer::jvm::dependency_evidence::collect_jvm_dependency_evidence_with_unavailable(
            &selected,
            Default::default(),
            limits,
        )
    }

    fn selected_dependency_file_evidence_with_unavailable(
        &self,
        _root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_analysis::analyzer::ProjectSourceSnapshot,
            Option<bool>,
        )],
        unavailable: brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs<
            '_,
        >,
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        let selected = selected
            .iter()
            .map(|(file, source, _)| (file.clone(), source.clone()))
            .collect::<Vec<_>>();
        crate::analyzer::jvm::dependency_evidence::collect_jvm_dependency_evidence_with_unavailable(
            &selected,
            unavailable,
            limits,
        )
    }
    fn type_in_call_position(
        &self,
    ) -> brokk_bifrost_resolution::resolution::language_hooks::TypeInCallPosition {
        brokk_bifrost_resolution::resolution::language_hooks::TypeInCallPosition::Constructors
    }
}

/// One of three distinct JVM passes. Java, Scala and Kotlin resolve over the same
/// candidate space but scan only files of their own language, so the three passes cover
/// disjoint call sites and merge without double counting.
struct KotlinEdgePass;

impl LanguageEdgePass for KotlinEdgePass {
    fn id(&self) -> EdgePassId {
        EdgePassId::Kotlin
    }

    fn excluded_sources(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Vec<(brokk_bifrost_core::analyzer::model::ProjectFile, String)>,
    > {
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<KotlinAnalyzer>(
            analyzer,
        )
        .map_or_else(
            || Ok(Vec::new()),
            |kotlin| {
                kotlin
                    .tree_sitter_analyzer()
                    .selected_graph_source_exclusions()
            },
        )
    }

    fn edge_sites(&self, ctx: &EdgeSiteScanCtx<'_>) -> Option<LanguageEdgeSites> {
        brokk_bifrost_analysis::analyzer::languages::fqn_edge_sites(ctx, |token| {
            crate::analyzer::usages::kotlin_graph::build_rooted_kotlin_usage_edges(
                ctx.analyzer,
                token,
                ctx.fqns,
                ctx.keep_file,
            )
        })
    }

    fn edge_weights(&self, ctx: &EdgeWeightScanCtx<'_>) -> Option<LanguageEdgeWeights> {
        brokk_bifrost_analysis::analyzer::languages::fqn_edge_weights(ctx, |token| {
            build_kotlin_usage_edge_weights(ctx.analyzer, token, ctx.fqns, ctx.keep_file)
        })
    }
}

impl crate::analyzer::jvm::hierarchy::JvmDerivedAnalyzer for KotlinAnalyzer {
    fn request_memos(&self) -> Option<Arc<brokk_bifrost_core::domain_memo::DomainMemoRegistry>> {
        self.inner.active_query_request_registry()
    }
}

impl brokk_bifrost_resolution::resolution::solver_language_hooks::SolverLanguageHooks
    for KotlinSupport
{
    fn call_applicability_adapter(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::CallApplicabilityAdapter>{
        Some(&call_applicability::KOTLIN_CALL_APPLICABILITY_ADAPTER)
    }
}

#[cfg(test)]
mod dead_code_cache_tests {

    use crate::analyzer::kotlin::*;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges;

    #[test]
    fn update_all_update_and_overlay_clone_start_with_empty_dead_code_caches() {
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file("A.kt", "class A")
            .build();
        let analyzer = KotlinAnalyzer::from_project(fixture.project().clone());
        let key: Arc<[String]> = vec!["A".to_string()].into();
        analyzer
            .dead_code_usage_edges
            .insert(key.clone(), Arc::new(UsageEdges::default()));

        brokk_bifrost_analysis::analyzer::test_support::assert_dead_code_cache_reset_after_update_paths(
            &analyzer,
            &key,
            |analyzer| &analyzer.dead_code_usage_edges,
            |analyzer| analyzer.update(&std::collections::BTreeSet::new()),
            |analyzer| analyzer.update_all(),
        );
    }
}

#[cfg(test)]
mod retention_cache_tests {
    use super::*;

    #[test]
    fn referencing_file_cache_releases_its_charge_with_the_analyzer() {
        let project = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
            .file("Example.kt", "class Example\n")
            .build();
        let analyzer = KotlinAnalyzer::new(project.project_arc());
        let budget = analyzer.inner.analyzer_store().retention_budget().clone();
        let baseline = budget.accounted_bytes();
        let file = project.file("Example.kt");
        let mut files = HashSet::default();
        files.insert(file.clone());
        let entry = analyzer.referencing_files.insert(file, files);
        assert!(budget.accounted_bytes() > baseline);
        analyzer.referencing_files.invalidate_all();
        assert!(
            budget.accounted_bytes() > baseline,
            "the live value keeps its charge after eviction"
        );
        drop(analyzer);
        budget.run_pending_tasks();
        assert!(budget.accounted_bytes() > 0);
        drop(entry);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }
}
