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

#[derive(Debug, PartialEq, Eq)]
enum UnanalyzedImportDecision {
    EmitTargets,
    CompetingGap(Vec<String>),
    Partial,
}

fn classify_unanalyzed_import(
    target: &brokk_bifrost_js_ts::imports::UnanalyzedImportTarget,
    import_targets: &[ProjectFile],
    possible: Option<&[ProjectFile]>,
) -> UnanalyzedImportDecision {
    use UnanalyzedImportDecision::{CompetingGap, EmitTargets, Partial};
    if target.indeterminate_later_probe {
        return Partial;
    }
    if target.competing_source.is_none()
        && !matches!(
            target.target.language(),
            Language::JavaScript | Language::TypeScript
        )
        && !import_targets.iter().any(|file| file != &target.target)
    {
        return EmitTargets;
    }
    let Some(possible) = possible else {
        return Partial;
    };
    let candidates = std::iter::once(&target.target)
        .chain(target.competing_source.iter())
        .chain(import_targets.iter())
        .chain(possible.iter())
        .map(|file| brokk_bifrost_core::analyzer::capabilities::import_gap_path(file.rel_path()))
        .collect::<Option<Vec<_>>>();
    let Some(mut candidates) = candidates else {
        return Partial;
    };
    candidates.sort_unstable();
    candidates.dedup();
    if candidates.len() > 1 {
        CompetingGap(candidates)
    } else if target.competing_source.is_some() && import_targets.is_empty() {
        Partial
    } else {
        EmitTargets
    }
}

#[cfg(test)]
mod competition_tests {
    use super::{UnanalyzedImportDecision, classify_unanalyzed_import};
    use brokk_bifrost_core::analyzer::model::ProjectFile;
    use brokk_bifrost_js_ts::imports::UnanalyzedImportTarget;
    use std::path::Path;

    #[test]
    fn degenerate_unanalyzed_competition_is_partial() {
        let root = Path::new("/workspace");
        let first = ProjectFile::new(root, "one.js");
        let second = ProjectFile::new(root, "two.ts");
        let mut target = UnanalyzedImportTarget {
            target: first.clone(),
            competing_source: Some(first.clone()),
            indeterminate_later_probe: false,
        };
        assert_eq!(
            classify_unanalyzed_import(&target, &[], Some(&[])),
            UnanalyzedImportDecision::Partial
        );
        target.competing_source = None;
        assert_eq!(
            classify_unanalyzed_import(&target, &[], Some(&[])),
            UnanalyzedImportDecision::EmitTargets
        );
        target.competing_source = Some(second);
        assert_eq!(
            classify_unanalyzed_import(&target, &[], Some(&[])),
            UnanalyzedImportDecision::CompetingGap(vec!["one.js".to_owned(), "two.ts".to_owned()])
        );
    }
}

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
    fn assemble(
        inner: TreeSitterAnalyzer<A>,
        memo_budget: u64,
        memo_caches: Arc<JsTsMemoCaches>,
    ) -> Self {
        let inner = inner.with_workspace_identity_extension(Arc::new(
            super::cache::JsTsIdentityExtension {
                memo_caches: Arc::clone(&memo_caches),
            },
        ));
        let alias_resolver =
            crate::analyzer::js_ts::providers::alias_resolver(&inner, Arc::clone(&memo_caches));
        Self {
            inner,
            memo_budget,
            memo_caches,
            alias_resolver,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn evict_resolution_inputs_for_test(&self) {
        self.memo_caches.js_ts_resolution_inputs.invalidate_all();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn warm_resolution_inputs_for_test(&self) -> bool {
        self.memo_caches
            .js_ts_resolution_inputs
            .get_or_build_pool_independent(|| {
                super::cache::resolution_inputs(&self.inner, self.inner.project())
            })
            .as_ref()
            .is_some()
    }

    pub(crate) fn update_all_with_progress(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let inner = self.inner.update_all_with_progress(progress);
            let memo_caches = Arc::new(JsTsMemoCaches::new(
                self.memo_budget,
                inner.analyzer_store().retention_budget(),
            ));
            Self::assemble(inner, self.memo_budget, memo_caches)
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
        let inner = self.inner.clone_with_project(project);
        let memo_caches = Arc::new(
            self.memo_caches
                .fresh_dependencies(self.memo_budget, inner.analyzer_store().retention_budget()),
        );
        Self::assemble(inner, self.memo_budget, memo_caches)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        let memo_budget = config.memo_cache_budget_bytes();
        let inner = TreeSitterAnalyzer::new_with_config(project, A::default(), config);
        let memo_caches = Arc::new(JsTsMemoCaches::new(
            memo_budget,
            inner.analyzer_store().retention_budget(),
        ));
        Self::assemble(inner, memo_budget, memo_caches)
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
                let memo_caches = Arc::new(JsTsMemoCaches::new(
                    memo_budget,
                    inner.analyzer_store().retention_budget(),
                ));
                Self::assemble(inner, memo_budget, memo_caches)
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

    fn for_each_import_edge_facts_from_infos_with_gaps(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        selected_ordinals: &HashMap<ProjectFile, Vec<u32>>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        visit: &mut dyn FnMut(
            &ProjectFile,
            Vec<brokk_bifrost_core::analyzer::capabilities::ImportedFileEdgeFacts>,
            Vec<brokk_bifrost_core::analyzer::capabilities::ImportSourceGap>,
            brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness,
        ) -> bool,
    ) -> brokk_bifrost_core::analyzer::capabilities::ImportEdgeFactsVisit {
        use brokk_bifrost_core::analyzer::capabilities::{
            ImportEdgeFactsVisit, ImportFileCompleteness, ImportSourceGap, ImportSourceGapKind,
            ImportedFileEdgeFacts,
        };
        use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};
        use brokk_bifrost_js_ts::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        fn push_gap(
            gaps: &mut Vec<ImportSourceGap>,
            charges: &mut Vec<AllocationCharge>,
            budget: &RetentionBudget,
            gap: ImportSourceGap,
        ) -> bool {
            let bytes = gap.candidates.as_ref().map_or(0, |paths| {
                paths.iter().fold(
                    paths
                        .capacity()
                        .saturating_mul(std::mem::size_of::<String>()),
                    |bytes, path| bytes.saturating_add(path.capacity()),
                )
            });
            let charge = AllocationCharge::acquire(
                budget,
                bytes
                    .saturating_add(std::mem::size_of::<ImportSourceGap>())
                    .saturating_add(256),
            );
            if charge.resident_refused() {
                return false;
            }
            charges.push(charge);
            gaps.push(gap);
            true
        }
        if !selected_ordinals.is_empty() {
            return ImportEdgeFactsVisit::Unsupported;
        }
        let scope = AnalyzerQueryScope::new(self);
        // The direct import topology is a whole-language derived layer whose
        // language scope already covers its sources and resolution inputs. Do
        // not turn the resolver's internal probes (binder admission's
        // WorkspaceFileListing lookup and candidate-file inventory) into
        // whole-workspace dependencies of every consuming unit; unattributed
        // crossings and execution channels still propagate.
        let (outcome, _) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_subsumed_query_reads(
                self,
                || {
                    let mut any_partial = false;
                    for (index, file) in files.iter().enumerate() {
                        #[cfg(any(test, feature = "test-support"))]
                        IMPORT_VISITOR_FILES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if cancellation.is_some_and(|token| token.is_cancelled()) {
                            return ImportEdgeFactsVisit::Incomplete {
                                first_unfinished: index,
                            };
                        }
                        let owned;
                        let imports =
                            if let Some(imports) = import_infos.and_then(|map| map.get(file)) {
                                imports.as_slice()
                            } else {
                                let Some(imports) =
                                    self.inner.import_info_of_checked(scope.token(), file)
                                else {
                                    return ImportEdgeFactsVisit::Incomplete {
                                        first_unfinished: index,
                                    };
                                };
                                owned = imports;
                                &owned
                            };
                        let mut targets = HashSet::default();
                        let mut gaps = Vec::new();
                        let mut gap_charges = Vec::new();
                        let budget = self.inner.analyzer_store().retention_budget();
                        let config = self.alias_resolver.import_config_state(file);
                        let mut partial =
                            config == brokk_bifrost_js_ts::tsconfig::ImportConfigState::Unavailable;
                        let manifest = if imports
                            .iter()
                            .filter_map(|import| import.path.as_ref())
                            .any(|path| {
                                let specifier = path.render_segments("/");
                                !specifier.starts_with('.')
                                    && !std::path::Path::new(&specifier).is_absolute()
                            }) {
                            self.alias_resolver.import_manifest_state(file)
                        } else {
                            brokk_bifrost_js_ts::tsconfig::ImportConfigState::Complete
                        };
                        partial |= manifest
                            == brokk_bifrost_js_ts::tsconfig::ImportConfigState::Unavailable;
                        if !imports.is_empty()
                            && (config
                                == brokk_bifrost_js_ts::tsconfig::ImportConfigState::Malformed
                                || manifest
                                    == brokk_bifrost_js_ts::tsconfig::ImportConfigState::Malformed)
                        {
                            partial |= !push_gap(
                                &mut gaps,
                                &mut gap_charges,
                                budget,
                                ImportSourceGap {
                                    kind: ImportSourceGapKind::ConfigIndeterminate,
                                    candidates: None,
                                },
                            );
                        }
                        for import in imports {
                            if cancellation.is_some_and(|token| token.is_cancelled()) {
                                return ImportEdgeFactsVisit::Incomplete {
                                    first_unfinished: index,
                                };
                            }
                            let Some(path) = &import.path else {
                                continue;
                            };
                            let import_targets = providers::imported_files_from_infos(
                                self,
                                file,
                                std::slice::from_ref(import),
                            )
                            .unwrap_or_default();
                            let specifier = path.render_segments("/");
                            match resolve_js_ts_binder_module(
                    self.alias_resolver.project(),
                    file,
                    &specifier,
                    A::LANGUAGE,
                    Some(&self.alias_resolver),
                ) {
                    JsTsModuleResolution::Unanalyzed(target) => {
                        let import_files: Vec<_> = import_targets.iter().cloned().collect();
                        let initial = classify_unanalyzed_import(&target, &import_files, None);
                        let decision = if initial == UnanalyzedImportDecision::EmitTargets || target.indeterminate_later_probe {
                            initial
                        } else {
                            let possible = brokk_bifrost_js_ts::imports::js_ts_module_specifier_candidate_files(
                                self.alias_resolver.project(), file, &specifier, A::LANGUAGE, Some(&self.alias_resolver),
                            );
                            classify_unanalyzed_import(&target, &import_files, possible.as_deref())
                        };
                        match decision {
                            UnanalyzedImportDecision::EmitTargets => {}
                            UnanalyzedImportDecision::Partial => { partial = true; continue; }
                            UnanalyzedImportDecision::CompetingGap(candidates) => {
                                if !push_gap(&mut gaps, &mut gap_charges, budget, ImportSourceGap {
                                    kind: ImportSourceGapKind::CompetingTarget,
                                    candidates: Some(candidates),
                                }) {
                                    partial = true;
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                    JsTsModuleResolution::InventoryUnavailable
                        if config != brokk_bifrost_js_ts::tsconfig::ImportConfigState::Malformed
                            || !brokk_bifrost_js_ts::imports::unsupported_module_resolution_is_deterministic(self.alias_resolver.project(), file, &specifier, A::LANGUAGE, &self.alias_resolver) =>
                    {
                        partial = true;
                    }
                    _ => {}
                }
                            targets.extend(import_targets);
                        }
                        gaps.sort_unstable();
                        gaps.dedup();
                        if !gaps.is_empty()
                && (brokk_bifrost_core::analyzer::capabilities::import_gap_path(file.rel_path())
                    .is_none()
                    || !brokk_bifrost_core::analyzer::capabilities::validate_import_source_gaps(
                        &gaps,
                    ))
            {
                partial = true;
            }
                        if partial {
                            gaps.clear();
                            gap_charges.clear();
                        }
                        any_partial |= partial;
                        let completeness = if partial {
                            ImportFileCompleteness::Partial
                        } else if gaps.is_empty() {
                            ImportFileCompleteness::Complete
                        } else {
                            ImportFileCompleteness::CompleteWithGaps
                        };
                        let provenance =
                            serde_json::json!({"kind":"structured_import_facts","facts":imports});
                        let edges = targets
                            .into_iter()
                            .map(|target| (target, vec![provenance.clone()]))
                            .collect();
                        if !visit(
                            file,
                            vec![ImportedFileEdgeFacts {
                                import_ordinal: u32::MAX,
                                edges,
                            }],
                            gaps,
                            completeness,
                        ) {
                            return ImportEdgeFactsVisit::Complete;
                        }
                    }
                    if any_partial {
                        ImportEdgeFactsVisit::Partial
                    } else {
                        ImportEdgeFactsVisit::Complete
                    }
                },
            );
        outcome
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
        ranges_with_body_normalized_token_counts,
        lookup_candidates_by_identifier,
        lookup_candidates_by_identifiers_for_language,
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
            let memo_caches = Arc::new(JsTsMemoCaches::new(
                self.memo_budget,
                inner.analyzer_store().retention_budget(),
            ));
            (
                Self::assemble(inner, self.memo_budget, memo_caches),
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
        let memo_caches = Arc::new(self.memo_caches.fresh_dependencies(
            self.memo_budget,
            self.inner.analyzer_store().retention_budget(),
        ));
        Some(Box::new(Self::assemble(
            self.inner.clone(),
            self.memo_budget,
            memo_caches,
        )))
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

    fn detach_selected_workspace_snapshots(&mut self) {
        self.inner.detach_selected_workspace_snapshots();
    }
    fn clone_pinned_view(
        &self,
        allow_resolution_backfill: bool,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        // Every other field is a content-keyed cache or an immutable
        // receipt this generation already published, so the ordinary clone
        // shares exactly what a pin may share. Only `inner` owns the
        // mutable snapshot cell and the build abort that must be detached.
        let mut next = std::clone::Clone::clone(self);
        next.inner = self
            .inner
            .clone_pinned_view_with_resolution_backfill(allow_resolution_backfill);
        Box::new(next)
    }
    fn pin_source_bytes_for_view(
        &mut self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        paths: &std::sync::Arc<brokk_bifrost_analysis::analyzer::PinnedPathIndex>,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
    ) -> Result<(), brokk_bifrost_core::analyzer::store_error::StoreError> {
        self.inner
            .pin_source_bytes_for_view(budget, paths, cancellation)?;
        let caches = Arc::new(JsTsMemoCaches::new(
            self.memo_budget,
            self.inner.analyzer_store().retention_budget(),
        ));
        *self = Self::assemble(self.inner.clone(), self.memo_budget, caches);
        Ok(())
    }
    fn pinned_source_bytes(
        &self,
    ) -> Option<&brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PinnedSourceBytes> {
        self.inner.pinned_source_bytes()
    }
    fn pins_source_against_live_disk(&self) -> bool {
        self.inner.pins_source_against_live_disk()
    }
    fn pinned_project_view(
        &self,
    ) -> Option<std::sync::Arc<dyn brokk_bifrost_analysis::analyzer::Project>> {
        self.inner.pinned_project_view()
    }
    fn pinned_delegate_sources(
        &self,
    ) -> Option<(
        std::sync::Arc<brokk_bifrost_analysis::analyzer::store::liveness::LiveSnapshot>,
        std::sync::Arc<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PinnedSourceBytes>,
    )> {
        self.inner.pinned_delegate_sources()
    }
    fn source_publication_error(
        &self,
    ) -> Option<&brokk_bifrost_analysis::analyzer::store::StoreError> {
        self.inner.source_publication_error()
    }
    fn require_matching_build_epochs(
        &self,
    ) -> Result<(), brokk_bifrost_analysis::analyzer::store::StoreError> {
        self.inner.require_matching_build_epochs()
    }
    fn seed_epochs(&self) -> Vec<brokk_bifrost_analysis::analyzer::store::SeedWorkspaceEpochs> {
        self.inner.seed_epochs()
    }
    fn paired_stamp_producers(
        &self,
    ) -> Vec<brokk_bifrost_analysis::analyzer::multi_analyzer::PairedStampProducer> {
        self.inner.paired_stamp_producers()
    }
    fn primary_storage_language(
        &self,
        file: &brokk_bifrost_analysis::analyzer::ProjectFile,
    ) -> Option<&'static str> {
        Some(
                brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter::storage_language_key_for_file(
                    self.inner.adapter(),
                    file,
                ),
            )
    }
    fn ignore_inputs_verified(&self) -> bool {
        self.inner.ignore_inputs_verified()
    }
    fn update_report(
        &self,
        changed_files: &std::collections::BTreeSet<brokk_bifrost_analysis::analyzer::ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> (
        Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer>,
        brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects,
    ) {
        let (next, effects) =
            brokk_bifrost_analysis::analyzer::IAnalyzer::update_with_listing_report(
                self,
                changed_files,
                listing,
            );
        (Box::new(next), effects)
    }
    fn is_configuration_input(&self, file: &brokk_bifrost_analysis::analyzer::ProjectFile) -> bool {
        self.inner.is_configuration_input(file)
    }
    fn import_resolution_inputs_digest(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::multi_analyzer::ImportResolutionInputsDigest {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::ImportResolutionInputsDigest;
        match self
            .memo_caches
            .resolution_inputs_digest(&self.inner, self.inner.project())
        {
            Some(digest) => ImportResolutionInputsDigest::Inputs(digest),
            None => ImportResolutionInputsDigest::Indeterminate,
        }
    }
    fn should_receive_changed_file(&self, language: Language, file: &ProjectFile) -> bool {
        brokk_bifrost_core::analyzer::common::language_for_file(file) == language
            || self.inner.is_analyzed(file)
            || self.inner.is_configuration_input(file)
            || self.alias_resolver.read_config_path(file)
            || self.inner.has_probed_path(file)
    }
    fn has_probed_path(&self, file: &ProjectFile) -> bool {
        self.inner.has_probed_path(file)
            || self.alias_resolver.read_config_path(file)
            || brokk_bifrost_js_ts::imports::is_js_ts_module_candidate(file.rel_path())
            || file.rel_path().extension().is_none()
            || self
                .memo_caches
                .js_ts_resolution_inputs
                .get()
                .is_some_and(|inputs| {
                    inputs
                        .as_ref()
                        .as_ref()
                        .is_some_and(|inputs| inputs.matches_path(file.rel_path()))
                })
    }
    fn update_all_with_membership(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::BuildProgress>,
        membership: std::sync::Arc<
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership,
        >,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        let mut next = self.clone();
        next.inner = self.inner.prepare_generation_rebuild(membership);
        Box::new(<JsTsAnalyzer<A>>::update_all_with_progress(&next, progress))
    }
    fn with_generation_membership(
        &self,
        membership: std::sync::Arc<
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership,
        >,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        let mut next = self.clone();
        let changed = !std::sync::Arc::ptr_eq(
            brokk_bifrost_analysis::analyzer::IAnalyzer::generation_membership(&self.inner),
            &membership,
        );
        next.inner = self.inner.with_generation_membership(membership);
        if changed {
            let memo_caches = Arc::new(self.memo_caches.fresh_dependencies(
                self.memo_budget,
                next.inner.analyzer_store().retention_budget(),
            ));
            next = JsTsAnalyzer::assemble(next.inner, self.memo_budget, memo_caches);
        }
        Box::new(next)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn clone_box(
        &self,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(Clone::clone(self))
    }
}

#[cfg(any(test, feature = "test-support"))]
static IMPORT_VISITOR_FILES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn import_visitor_files_for_test() -> usize {
    IMPORT_VISITOR_FILES.load(std::sync::atomic::Ordering::Relaxed)
}
