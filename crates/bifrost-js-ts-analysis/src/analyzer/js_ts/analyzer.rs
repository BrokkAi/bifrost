use brokk_bifrost_analysis::delegate_inner_methods;
use brokk_bifrost_analysis::{
    delegate_inner_procedure_fact_methods, forward_file_identity_invalidation,
    forward_relational_definition_batch,
};

use crate::analyzer::js_ts::cache::JsTsMemoCaches;
use crate::analyzer::js_ts::clones::build_js_ts_clone_candidate_data;
use crate::analyzer::js_ts::providers;
use crate::analyzer::js_ts::providers::JsTsMemoSource;
use crate::analyzer::js_ts::source_storage::CanonicalJsTsSourceFacts;
use brokk_bifrost_analysis::analyzer::clone_detection::detect_language_structural_clone_smells;
use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
use brokk_bifrost_core::analyzer::capabilities::TestDetectionProvider;
use brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider;
use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::model::CloneSmell;
use brokk_bifrost_core::analyzer::model::CloneSmellWeights;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::model::TestAssertionSmell;
use brokk_bifrost_core::analyzer::model::TestAssertionWeights;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_js_ts::graph::resolver::JsTsUsageIndex;
use brokk_bifrost_js_ts::model::module_scoped_field_uses_file_name;
use brokk_bifrost_js_ts::providers::JsTsSource;
use brokk_bifrost_js_ts::test_detection::detect_js_ts_test_assertion_smells;
use brokk_bifrost_js_ts::tsconfig::AliasResolver;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Language-specific behavior used by the shared JavaScript and TypeScript analyzer.
pub trait JsTsAdapterKind: LanguageAdapter + Default + Clone {
    /// The language used for resolution and path-based grammar selection.
    const LANGUAGE: Language;

    /// Reproject the analyzer onto a project with the same root.
    fn clone_with_project(
        analyzer: &JsTsAnalyzer<Self>,
        project: Arc<dyn Project>,
    ) -> JsTsAnalyzer<Self>;

    /// Collect semantic diagnostics for this language.
    fn diagnostics(
        analyzer: &JsTsAnalyzer<Self>,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport;

    /// Extract type identifiers using the language grammar.
    fn extract_type_identifiers(source: &str) -> BTreeSet<String>;

    /// Return the language-specific skeleton override, if any.
    fn skeleton(analyzer: &JsTsAnalyzer<Self>, unit: &CodeUnit) -> Option<String>;

    /// Return signatures using the language-specific rendering.
    fn signatures(analyzer: &JsTsAnalyzer<Self>, unit: &CodeUnit) -> Vec<String>;

    /// Return bounded signatures using the same rendering.
    fn signatures_limited(
        analyzer: &JsTsAnalyzer<Self>,
        unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<String>;

    /// Expose type-alias support when provided by this language.
    fn type_alias_provider(analyzer: &JsTsAnalyzer<Self>) -> Option<&dyn TypeAliasProvider>;

    /// Reset the analyzed-listing derivation counter, when supported.
    #[cfg(any(test, feature = "test-support"))]
    fn reset_listing(analyzer: &JsTsAnalyzer<Self>);

    /// Read the analyzed-listing derivation counter, when supported.
    #[cfg(any(test, feature = "test-support"))]
    fn listing_count(analyzer: &JsTsAnalyzer<Self>) -> usize;
}

/// Shared analyzer for JavaScript and TypeScript, specialized by its adapter.
#[derive(Clone)]
pub struct JsTsAnalyzer<A: JsTsAdapterKind> {
    pub(crate) inner: TreeSitterAnalyzer<A>,
    memo_budget: u64,
    pub(crate) memo_caches: Arc<JsTsMemoCaches>,
    /// Shared jsconfig/tsconfig path-alias resolver (parsed configs cached) so the
    /// import/reference graph resolves `@/`-style aliases like the scan_usages graph.
    alias_resolver: Arc<AliasResolver>,
}

impl<A: JsTsAdapterKind> JsTsSource for JsTsAnalyzer<A> {
    fn capture_receiver_memo(
        &self,
        build: &mut dyn FnMut(),
    ) -> Option<Arc<dyn brokk_bifrost_js_ts::providers::JsTsReceiverMemoReceipt>> {
        crate::analyzer::js_ts::providers::capture_receiver_memo(&self.inner, build)
    }

    fn source_file_inventory(
        &self,
    ) -> brokk_bifrost_core::analyzer::query_batch::QueryBatch<ProjectFile> {
        crate::analyzer::js_ts::providers::jsts_source_inventory(&self.inner)
    }

    fn source_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
            >,
        >,
    > {
        self.inner
            .canonical_js_ts_source_facts(file, &self.memo_caches.source_facts)
    }

    fn alias_resolver(&self) -> &Arc<AliasResolver> {
        &self.alias_resolver
    }

    fn language(&self) -> Language {
        A::LANGUAGE
    }

    fn all_files(&self) -> Vec<ProjectFile> {
        self.inner.all_files()
    }

    fn bulk_import_infos(&self, files: &[ProjectFile]) -> HashMap<ProjectFile, Vec<ImportInfo>> {
        self.inner.bulk_import_infos_for_files(files)
    }

    delegate_inner_methods! {
        fn declared_raw_supertypes(&self, code_unit: &CodeUnit) -> Option<Vec<String>>;
    }

    delegate_inner_methods! {
        fn import_statements(&self, file: &ProjectFile) -> Vec<String>;
    }

    fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
        self.inner.is_type_alias(code_unit)
    }

    fn raw_signatures(&self, code_unit: &CodeUnit) -> Vec<String> {
        self.inner.signatures_vec_of(code_unit)
    }

    fn with_usage_definitions(
        &self,
        _token: QueryToken<'_>,
        read: &mut dyn FnMut(&dyn brokk_bifrost_core::analyzer::BoundedDefinitionLookup),
    ) {
        brokk_bifrost_analysis::analyzer::with_analyzer_usage_definitions(self, A::LANGUAGE, read);
    }

    fn usage_index(
        &self,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>> {
        cancellation.map_or_else(
            || providers::jsts_usage_index(self),
            |token| providers::jsts_usage_index_with_cancellation(self, token),
        )
    }

    fn record_read_gap(&self, reason: brokk_bifrost_analysis::analyzer::QueryReadIncomplete) {
        self.inner.record_query_incomplete(reason);
    }
}

impl<A: JsTsAdapterKind> JsTsMemoSource for JsTsAnalyzer<A> {
    fn usage_failure_memo(&self) -> Option<Arc<providers::UsageFailureMemo>> {
        self.inner.active_query_request_memo()
    }

    fn usage_cancelled(&self) -> bool {
        self.inner
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
    }

    fn memo_caches(&self) -> &JsTsMemoCaches {
        &self.memo_caches
    }

    fn analyzer(&self) -> &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer {
        &self.inner
    }
}

impl<A: JsTsAdapterKind> JsTsAnalyzer<A> {
    pub(crate) fn update_all_with_progress(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let inner = self.inner.update_all_with_progress(progress);
            let alias_resolver = crate::analyzer::js_ts::providers::alias_resolver(&inner);
            Self {
                memo_caches: Arc::new(JsTsMemoCaches::new(
                    self.memo_budget,
                    inner.analyzer_store().retention_budget(),
                )),
                inner,
                memo_budget: self.memo_budget,
                alias_resolver,
            }
        })
    }

    pub(crate) fn clone_with_project_impl(&self, project: Arc<dyn Project>) -> Self {
        // Reprojection preserves the root, but the recording callback must
        // read the clone's selected project rather than the original handle.
        debug_assert_eq!(
            self.inner.project().root(),
            project.root(),
            "re-projecting a JS/TS analyzer must not change its root"
        );
        let mut clone = self.clone();
        clone.inner = clone.inner.clone_with_project(project);
        clone.alias_resolver = crate::analyzer::js_ts::providers::alias_resolver(&clone.inner);
        clone
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        let memo_budget = config.memo_cache_budget_bytes();
        let inner = TreeSitterAnalyzer::new_with_config(project, A::default(), config);
        let alias_resolver = crate::analyzer::js_ts::providers::alias_resolver(&inner);
        Self {
            memo_caches: Arc::new(JsTsMemoCaches::new(
                memo_budget,
                inner.analyzer_store().retention_budget(),
            )),
            inner,
            memo_budget,
            alias_resolver,
        }
    }

    pub(crate) fn new_with_config_store_context(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: AnalyzerStoreContext,
        progress: Option<BuildProgress>,
    ) -> Result<Self, brokk_bifrost_analysis::analyzer::store::StoreError> {
        TreeSitterAnalyzer::try_wrap_with_config(
            config,
            |config| {
                TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    project,
                    A::default(),
                    config,
                    store_context,
                    progress,
                )
            },
            |inner, memo_budget| {
                let alias_resolver = crate::analyzer::js_ts::providers::alias_resolver(&inner);
                Self {
                    memo_caches: Arc::new(JsTsMemoCaches::new(
                        memo_budget,
                        inner.analyzer_store().retention_budget(),
                    )),
                    inner,
                    memo_budget,
                    alias_resolver,
                }
            },
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_project<P>(project: P) -> Self
    where
        P: Project + 'static,
    {
        Self::new(Arc::new(project))
    }

    pub fn inner(&self) -> &TreeSitterAnalyzer<A> {
        &self.inner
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

    pub(crate) fn signatures_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<String> {
        A::signatures_limited(self, code_unit, limit)
    }

    pub fn extract_type_identifiers(&self, source: &str) -> BTreeSet<String> {
        A::extract_type_identifiers(source)
    }
}

impl<A: JsTsAdapterKind> ImportAnalysisProvider for JsTsAnalyzer<A> {
    fn file_dependency_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            brokk_bifrost_core::analyzer::capabilities::FileDependencyFacts,
        >,
    > {
        Some(self.inner.bulk_file_dependency_facts(files.iter().cloned()))
    }

    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        {
            let scope = AnalyzerQueryScope::new(self);
            let token = scope.token();
            providers::imported_code_units_of(self, token, file)
        }
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        providers::referencing_files_of(self, token, file)
    }

    fn import_target_paths(
        &self,
        file: &ProjectFile,
        import: &ImportInfo,
        is_file: &dyn Fn(&std::path::Path) -> bool,
    ) -> Option<Vec<std::path::PathBuf>> {
        brokk_bifrost_js_ts::imports::relative_import_target_paths(file, import, is_file)
    }

    fn import_info_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<ImportInfo> {
        self.inner.import_info_of(token, file)
    }

    fn import_info_of_checked(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Vec<ImportInfo>> {
        self.inner.import_info_of_checked(token, file)
    }

    fn import_infos_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<ImportInfo>>> {
        providers::import_infos_for_files(self, files)
    }

    fn imported_code_units_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<Arc<HashSet<CodeUnit>>> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        providers::imported_code_units_from_infos(self, token, file, imports)
    }

    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        providers::imported_files_from_infos(self, file, imports)
    }

    fn could_import_file(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> bool {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        providers::could_import_file(self, token, source_file, imports, target)
    }
}

impl<A: JsTsAdapterKind> TypeHierarchyProvider for JsTsAnalyzer<A> {
    fn get_direct_ancestors(
        &self,
        code_unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        providers::get_direct_ancestors(self, code_unit)
    }

    fn get_direct_descendants(
        &self,
        code_unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        providers::get_direct_descendants(self, code_unit)
    }

    fn get_direct_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope<'_>,
    ) -> Result<
        brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        providers::get_direct_descendants_within(self, code_unit, scope)
    }
}

impl<A: JsTsAdapterKind> TestDetectionProvider for JsTsAnalyzer<A> {}

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

impl<A: JsTsAdapterKind> CodeUnitIndex for JsTsAnalyzer<A> {
    brokk_bifrost_analysis::forward_tree_sitter_wrapper!(CodeUnitIndex {
        all_declarations,
        analyzed_files,
        class_range_index,
        declarations,
        declarations_sharing_name,
        declares,
        definitions,
        direct_children,
        enclosing_code_unit,
        enclosing_code_unit_for_lines,
        get_source,
        get_sources,
        indexed_blob_oid,
        indexed_source,
        indexed_source_files,
        indexed_source_matches,
        is_analyzed,
        known_refused_sources,
        languages,
        location_declarations,
        location_ranges,
        lookup_candidates_by_identifier,
        lookup_candidates_by_short_name,
        materialization_records,
        owns_source_file,
        project,
        ranges,
        ranges_with_limit,
        retain_analyzed,
        search_definitions,
        search_definitions_by_suffix_pattern,
        shared_usage_parse,
        signature_metadata,
        summary_file_projection,
        top_level_declarations,
    });

    // Declaration identity uses the selected file's facts and the inner
    // package/name authority check. No sibling declaration inventory is read.
    // JS path-module membership also reads this file's selected imports; the
    // module identity is path-derived, without enumerating other modules.
    fn declarations_for_files_answer(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<
        brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory,
    > {
        self.inner.declarations_for_files_answer(files)
    }

    fn signatures(&self, code_unit: &CodeUnit) -> Vec<String> {
        A::signatures(self, code_unit)
    }

    fn parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        self.inner.structural_parent_of(code_unit).or_else(|| {
            module_scoped_field_uses_file_name(code_unit)
                .then(|| self.inner.top_level_file_scope_parent_of(code_unit))
                .flatten()
        })
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        A::skeleton(self, code_unit).or_else(|| self.inner.get_skeleton(code_unit))
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        A::skeleton(self, code_unit).or_else(|| self.inner.get_skeleton_header(code_unit))
    }

    // #1088: every other language wrapper (TypeScript, Ruby, PHP, Go, Python,
    // C#, C++, Java, Rust, Scala) forwards this to the shared
    // `lookup_declarations_by_identifier`; JavaScript never did, so bare-name
    // identifier resolution silently returned nothing for JS delegates and
    // fell through to whatever another language/analyzer's `definitions()`
    // exact-match happened to find (dayjs's `formats`: a JS locale field's
    // bare identifier lookup returned empty, so the TypeScript `ILocale`
    // interface member won by default with no ambiguity ever reported).
    fn has_complete_symbol_lookup_index(&self) -> bool {
        self.inner.has_complete_symbol_lookup_index()
    }
}

impl<A: JsTsAdapterKind> IAnalyzer for JsTsAnalyzer<A> {
    brokk_bifrost_analysis::forward_tree_sitter_wrapper!(IAnalyzer {
        begin_query,
        compute_cognitive_complexities,
        contains_tests,
        definition_lookup_memo,
        dependency_file_evidence,
        dependency_file_locations,
        end_query,
        ensure_resolution_for_tool,
        find_nearest_declaration,
        generation_membership,
        import_statements,
        in_test_region,
        is_access_expression,
        parse_errors,
        prefetch_definitions,
        search_symbol_candidates,
        snapshot_caches,
        structural_fact_providers,
        test_hooks,
        update_with_listing,
        working_tree_identity,
        workspace_content_identities,
        workspace_fact_indexes,
        workspace_file_index_cell,
        workspace_file_inventory_cell,
    });

    brokk_bifrost_analysis::forward_query_read_ledger!();
    delegate_inner_procedure_fact_methods!();

    forward_relational_definition_batch!();

    forward_file_identity_invalidation!();

    fn update_with_listing_report(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> (
        Self,
        brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects,
    ) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            // An `extends` target is a configuration input even when its file
            // name does not look like one; the alias resolver records exactly
            // the config paths it read. Keep those out of the inner source
            // update so its inventory accounting never validates them as
            // source bytes. Named config inputs stay: the inner update handles
            // their parse and package identity changes.
            let source_changes: BTreeSet<_> = changed_files
                .iter()
                .filter(|file| {
                    !self.alias_resolver.read_config_path(file) || super::is_js_ts_config_file(file)
                })
                .cloned()
                .collect();
            let (inner, effects) = self
                .inner
                .update_with_listing_report(&source_changes, listing);
            // Rebuild from root so a changed jsconfig/tsconfig drops its stale parse cache.
            // Configuration reads are recorded by the alias resolver's recorder,
            // so the inner effects cover them.
            let alias_resolver = crate::analyzer::js_ts::providers::alias_resolver(&inner);
            (
                Self {
                    memo_caches: Arc::new(JsTsMemoCaches::new(
                        self.memo_budget,
                        inner.analyzer_store().retention_budget(),
                    )),
                    inner,
                    memo_budget: self.memo_budget,
                    alias_resolver,
                },
                effects.no_changes_or_unreported(changed_files),
            )
        })
    }

    fn update_all(&self) -> Self {
        self.update_all_with_progress(None)
    }

    fn semantic_diagnostics(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        A::diagnostics(self, file, source)
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_alias_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider> {
        A::type_alias_provider(self)
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        Some(self)
    }

    fn find_test_assertion_smells(
        &self,
        file: &ProjectFile,
        weights: TestAssertionWeights,
    ) -> Vec<TestAssertionSmell> {
        brokk_bifrost_analysis::analyzer::test_assertion_smells_for_file(
            self,
            file,
            A::LANGUAGE,
            |source| {
                let Some(grammar) = brokk_bifrost_analysis::analyzer::parser_language_for_path(
                    A::LANGUAGE,
                    file.rel_path(),
                ) else {
                    return Vec::new();
                };
                detect_js_ts_test_assertion_smells(file, source, grammar, &weights)
            },
        )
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
        detect_language_structural_clone_smells(self, files, weights, A::LANGUAGE, |code_unit| {
            // The grammar is the one this unit's own file is parsed with,
            // not the language's default: `.jsx` is read by the TSX
            // grammar (#3322), and parsing it with tree-sitter-javascript
            // would compare an ERROR-recovery candidate against real trees.
            let grammar = brokk_bifrost_analysis::analyzer::parser_language_for_path(
                A::LANGUAGE,
                code_unit.source().rel_path(),
            )?;
            build_js_ts_clone_candidate_data(self, code_unit, weights, grammar)
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<A: JsTsAdapterKind> brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks
    for JsTsAnalyzer<A>
{
    fn reset_analyzed_listing_cold_derivation_count_for_test(&self) {
        A::reset_listing(self);
    }
    fn analyzed_listing_cold_derivation_count_for_test(&self) -> usize {
        A::listing_count(self)
    }

    brokk_bifrost_analysis::forward_tree_sitter_wrapper!(AnalyzerTestHooks {
        bulk_candidate_hydration_count_for_test,
        definition_candidates_query_count_for_test,
        definition_prefetch_batch_count_for_test,
        full_candidate_hydration_count_for_test,
        full_declaration_scan_count_for_test,
        relational_definition_batch_call_count_for_test,
        reset_candidate_hydration_count_for_test,
        reset_definition_candidates_query_count_for_test,
        reset_definition_prefetch_batch_count_for_test,
        reset_full_declaration_scan_count_for_test,
        reset_relational_definition_batch_call_count_for_test,
        reset_workspace_path_scan_count_for_test,
        workspace_path_scan_count_for_test,
    });
}

impl<A: JsTsAdapterKind> brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer
    for JsTsAnalyzer<A>
where
    JsTsAnalyzer<A>: brokk_bifrost_analysis::analyzer::semantic::ProgramSemanticsProvider,
{
    fn dependency_inputs_changed(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer>> {
        let mut next = self.clone();
        next.memo_caches = Arc::new(self.memo_caches.fresh_dependencies(
            self.memo_budget,
            self.inner.analyzer_store().retention_budget(),
        ));
        next.alias_resolver = crate::analyzer::js_ts::providers::alias_resolver(&next.inner);
        Some(Box::new(next))
    }

    fn resolution_backfill_provider(
        &self,
    ) -> Option<
        &dyn brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider,
    > {
        Some(&self.inner)
    }

    fn analyzer(&self) -> &dyn IAnalyzer {
        self
    }

    fn program_semantics_provider(
        &self,
    ) -> &dyn brokk_bifrost_analysis::analyzer::semantic::ProgramSemanticsProvider {
        self
    }

    fn clone_with_project(
        &self,
        project: Arc<dyn Project>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(A::clone_with_project(self, project))
    }

    fn clone_for_index_warm(
        &self,
        project: Arc<dyn Project>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(A::clone_with_project(self, project))
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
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

    fn read_configuration_file(&self, file: &ProjectFile) -> bool {
        self.alias_resolver.read_config_path(file)
    }

    fn update_all_with_progress(
        &self,
        progress: Option<BuildProgress>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(JsTsAnalyzer::update_all_with_progress(self, progress))
    }

    brokk_bifrost_analysis::delegate_generation_membership_updates!(JsTsAnalyzer<A>);

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn clone_box(
        &self,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(Clone::clone(self))
    }
}
