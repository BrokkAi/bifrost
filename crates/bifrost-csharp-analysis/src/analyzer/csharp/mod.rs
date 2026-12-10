//! The analyzer-owned shim over [`brokk_bifrost_csharp`].
//!
//! What lives here is everything the language crate cannot name: the
//! [`CSharpAnalyzer`] newtype and its generation-owned bounded caches and lazy
//! cells; the accessors that implement
//! [`graph_support::CSharpSource`] out of them; the `CSharpAdapter`
//! forwarding shell; the `IAnalyzer`/`CodeUnitIndex` impls; and the
//! `LanguageSupport` SPI block.

use brokk_bifrost_analysis::analyzer::read_ledger::{FactSubject, WorkspaceFactFamily};
use brokk_bifrost_analysis::analyzer::structural::identity::wrapper_content;
use brokk_bifrost_analysis::analyzer::workspace_authority::record_workspace_authority_read;
use brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest;

use brokk_bifrost_analysis::analyzer::workspace_authority::{AuthorityInputs, memo_attribution};

use brokk_bifrost_analysis::{
    delegate_inner_methods, delegate_inner_procedure_fact_methods,
    forward_file_identity_invalidation, forward_relational_definition_batch,
    impl_forward_query_provider,
};

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::delegate_inner_test_hook_methods;

#[doc(hidden)]
pub mod adapter;
mod attribute_type;
mod base_receiver_intent;
mod cache;
pub(crate) mod call_conversion;
mod catch_facts;
mod clones;
mod compilation;
mod dependency_discovery;
pub mod dependency_evidence;
pub(crate) mod diagnostics;
pub mod external;
mod hierarchy_provider;
mod imports;
mod input_identity;
mod member_identity;
mod receiver_seed;
mod residual_conversion;
mod semantic;
mod structural;
mod test_classification;
#[cfg(test)]
mod trial_certification_controls;
#[cfg(test)]
mod workspace_facts;

use brokk_bifrost_core::analyzer::model::Range;
use brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;

// The language halves of the type-resolution and hierarchy logic moved to
// `brokk-bifrost-csharp`; re-exporting the modules keeps every
// `crate::analyzer::csharp::{graph_support,hierarchy}::` call site in the
// definition route, the type route and the usage graph pointing at the same
// paths.
pub(crate) use brokk_bifrost_csharp::graph_support;

// C# language knowledge lives in `brokk-bifrost-csharp`; these keep their
// historical `crate::analyzer::csharp::` paths for the analysis-side consumers
// (the re-export hub in `analyzer/mod.rs`, the definition and type routes, the
// usage graph, and this crate's own C# modules).
use brokk_bifrost_csharp::syntax::csharp_normalize_full_name;
pub use brokk_bifrost_csharp::syntax::{csharp_source_name_segment, strip_csharp_generic_arity};

use brokk_bifrost_analysis::analyzer::clone_detection::detect_language_structural_clone_smells;

use brokk_bifrost_analysis::analyzer::common::limited_known_rows;

use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkEdges;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkPreflight;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkProof;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeRouting;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeSupport;

use brokk_bifrost_analysis::analyzer::languages::EdgePassId;

use brokk_bifrost_analysis::analyzer::languages::EdgeSiteScanCtx;

use brokk_bifrost_analysis::analyzer::languages::EdgeWeightScanCtx;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgePass;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeSites;

use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeWeights;

use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;

use brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver;

use brokk_bifrost_analysis::analyzer::languages::analyzable_file_count;

use brokk_bifrost_analysis::analyzer::languages::fqn_has_multiple_function_definitions;

use brokk_bifrost_analysis::analyzer::languages::ready_preflight;

use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;

use crate::analyzer::usages::csharp_graph::CSharpUsageGraphStrategy;

use crate::analyzer::usages::csharp_graph::build_csharp_usage_edge_weights;

use crate::analyzer::usages::csharp_graph::build_inbound_csharp_usage_edges_with_completeness;

use crate::analyzer::usages::csharp_graph::build_rooted_csharp_usage_edges;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

use crate::analyzer::usages::get_definition::csharp::resolve_csharp_bounded;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome;

use crate::analyzer::usages::get_type::resolve_csharp_type_bounded;

use brokk_bifrost_analysis::analyzer::usages::receiver_sites::ReceiverSiteInputMode;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext;

use brokk_bifrost_core::analyzer::definition_lookup::BoundedDefinitionLookup;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress;

use brokk_bifrost_core::analyzer::config::CSharpAnalyzerConfig;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::SignatureMetadata;

use brokk_bifrost_core::analyzer::model::TestAssertionSmell;

use brokk_bifrost_core::analyzer::model::TestAssertionWeights;

use brokk_bifrost_core::analyzer::capabilities::TestDetectionProvider;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_core::analyzer::model::CloneSmell;

use brokk_bifrost_core::analyzer::model::CloneSmellWeights;
use std::collections::BTreeSet;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

#[doc(hidden)]
pub use crate::analyzer::csharp::adapter::CSharpAdapter;
use brokk_bifrost_csharp::dead_code::{
    csharp_constructor_candidate, csharp_unsafe_using_member_forms_present,
};
use brokk_bifrost_csharp::test_detection::detect_csharp_test_assertion_smells;

use crate::analyzer::csharp::cache::CSharpMemoCaches;

use crate::analyzer::csharp::cache::PersistedFqnLookup;

use crate::analyzer::csharp::clones::build_csharp_clone_candidate_data;

use crate::analyzer::csharp::external::CSharpExternalDeclarationIndex;

use crate::analyzer::csharp::external::CSharpExternalDeclarations;

use brokk_bifrost_csharp::graph_support::CSharpSource;

pub use crate::analyzer::csharp::attribute_type::{
    CSharpAttributeTypeResolution, CSharpAttributeTypeStatus, resolve_csharp_attribute_type,
};

pub use crate::analyzer::csharp::catch_facts::CSharpCatchFacts;

pub use crate::analyzer::csharp::catch_facts::CSharpCatchTypeRelation;

pub use crate::analyzer::csharp::catch_facts::csharp_catch_facts;

pub(crate) use crate::analyzer::csharp::dependency_discovery::is_csharp_dependency_input;

pub(crate) use crate::analyzer::csharp::dependency_discovery::is_csharp_dependency_input_path;

fn cached_file_value<T: Clone + Send + Sync + 'static>(
    analyzer: &dyn IAnalyzer,
    cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<ProjectFile, T>,
    file: &ProjectFile,
    compute: impl FnOnce() -> T,
) -> T {
    if let Some(cached) = cache.get(file) {
        return (**cached).clone();
    }
    let fill = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(analyzer);
    let value = compute();
    if fill.is_complete() {
        cache.insert(file.clone(), value.clone());
    }
    value
}

fn cached_limited_query_rows<T>(
    analyzer: &dyn IAnalyzer,
    cached: impl FnOnce() -> Option<LimitedQueryRows<T>>,
    compute: impl FnOnce() -> LimitedQueryRows<T>,
    cache_complete: impl FnOnce(&[T]),
) -> LimitedQueryRows<T> {
    if let Some(rows) = cached() {
        return rows;
    }
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let batch = compute();
    if batch.complete && scope.captured_read_incompleteness().is_empty() {
        cache_complete(&batch.rows);
    }
    batch
}

fn project_global_using_rows<T>(
    len: usize,
    values: impl IntoIterator<Item = T>,
    limit: usize,
    continue_query: &mut dyn FnMut() -> bool,
) -> LimitedQueryRows<T> {
    if limit == 0 {
        return LimitedQueryRows::incomplete(Vec::new(), 0);
    }
    let mut rows = Vec::new();
    for value in values.into_iter().take(limit) {
        if !continue_query() {
            let inspected = rows.len();
            return LimitedQueryRows::incomplete(rows, inspected);
        }
        rows.push(value);
    }
    let inspected = rows.len();
    if len > limit {
        LimitedQueryRows::incomplete(rows, inspected)
    } else {
        LimitedQueryRows::complete(rows, inspected)
    }
}

/// A fill retains only its scalar facts, never a discovery census. Reads of
/// the cell and the carry name these original answers rather than sampling a
/// new receipt for an old declaration index.
#[derive(Clone, PartialEq, Eq)]
struct CSharpExternalInputs {
    carry: [u8; 32],
    dependency: StableDigest,
    artifact: StableDigest,
    reusable: bool,
}

type CSharpExternalFill = brokk_bifrost_analysis::analyzer::external_carry::ExternalFill<
    Arc<CSharpExternalDeclarationIndex>,
    CSharpExternalInputs,
>;
type CSharpExternalCarry = brokk_bifrost_analysis::analyzer::external_carry::ExternalCarry<
    Arc<CSharpExternalDeclarationIndex>,
    CSharpExternalInputs,
>;
type CSharpExternalIndexMemo = brokk_bifrost_analysis::analyzer::common::QueryCacheCell<
    brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<Arc<CSharpExternalFill>>,
>;

#[derive(Clone)]
pub struct CSharpAnalyzer {
    inner: TreeSitterAnalyzer<CSharpAdapter>,
    memo_caches: Arc<CSharpMemoCaches>,
    csharp_config: CSharpAnalyzerConfig,
    external_index: Arc<CSharpExternalIndexMemo>,
    external_carry: CSharpExternalCarry,
    shared_external_indexes: Arc<external::SharedExternalIndexes>,
}

impl_forward_query_provider!(CSharpAnalyzer);

impl CSharpAnalyzer {
    pub(crate) fn prepared_syntax_for_path(
        &self,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        let prepared = self.inner.prepared_syntax(token, file)?;
        debug_assert_ne!(
            prepared.parse_variant(),
            brokk_bifrost_core::gitblob::ParseVariant::Empty,
            "an indexed C# prepared tree carries its decision variant"
        );
        Some(prepared)
    }

    pub(crate) fn has_conditional_compilation(
        &self,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> bool {
        use brokk_bifrost_csharp::preprocessor::{PreprocessorScan, scan_preprocessor};

        // Keep stop variants explicit so new operational failures require review.
        #[allow(clippy::manual_unwrap_or_default)]
        let prepared = match self.inner.prepared_syntax_limited(token, file, source.len()) {
            Ok(prepared) => prepared,
            Err(brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedStop::Exceeded(_)
                | brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedStop::Stopped(_)) => None,
        };
        if let Some((_, prepared)) = prepared
            && (std::ptr::eq(prepared.source(), source) || prepared.source() == source)
            && let Some(scan) = prepared
                .preprocessor()
                .and_then(|scan| scan.as_any().downcast_ref::<PreprocessorScan>())
        {
            // The owners can change decisions only after a conditional
            // directive has been seen. Branch presence is independent of
            // configured symbols, even though branch selection is not.
            return !scan.branches.is_empty();
        }
        // Some callers supply source outside the indexed snapshot.
        !scan_preprocessor(source).branches.is_empty()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn identifier_candidate_query_executions_for_test(&self) -> usize {
        self.inner
            .query_read_cache_lock()
            .identifier_candidate_query_executions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn update_all_with_progress(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            Self::assemble(
                self.inner.update_all_with_progress(progress),
                Arc::new(CSharpMemoCaches::new(
                    self.inner.analyzer_store().retention_budget(),
                    self.memo_caches.budget_bytes(),
                )),
                self.csharp_config.clone(),
                Self::empty_external_index(self.inner.analyzer_store().retention_budget()),
                CSharpExternalCarry::default(),
            )
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn observe_build_tiers_for_test(
        &mut self,
        observer: Arc<brokk_bifrost_analysis::analyzer::AnalyzerBuildTierAccess>,
    ) {
        self.inner.store_context.build_tier_access = observer;
    }

    pub(crate) fn clone_with_project(&self, project: Arc<dyn Project>) -> Self {
        let clone = self.clone_for_index_warm(project);
        Self::assemble(
            clone.inner,
            Arc::new(CSharpMemoCaches::new(
                self.inner.analyzer_store().retention_budget(),
                self.memo_caches.budget_bytes(),
            )),
            clone.csharp_config,
            Self::empty_external_index(self.inner.analyzer_store().retention_budget()),
            CSharpExternalCarry::default(),
        )
    }

    pub(crate) fn clone_for_index_warm(&self, project: Arc<dyn Project>) -> Self {
        let mut clone = self.clone();
        clone.inner = clone.inner.clone_with_project(project);
        clone
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        let memo_budget = config.memo_cache_budget_bytes();
        let csharp_config = config.csharp.clone();
        let inner = TreeSitterAnalyzer::new_with_config(
            project,
            CSharpAdapter::from_config(&config.csharp),
            config,
        );
        Self::from_inner(inner, csharp_config, memo_budget)
    }

    fn from_inner(
        inner: TreeSitterAnalyzer<CSharpAdapter>,
        csharp_config: CSharpAnalyzerConfig,
        memo_budget: u64,
    ) -> Self {
        let memo_caches = Arc::new(CSharpMemoCaches::new(
            inner.analyzer_store().retention_budget(),
            memo_budget,
        ));
        let external_index = Self::empty_external_index(inner.analyzer_store().retention_budget());
        Self::assemble(
            inner,
            memo_caches,
            csharp_config,
            external_index,
            CSharpExternalCarry::default(),
        )
    }

    /// The one place a generation's memo is paired with its inner analyzer: the
    /// inner analyzer folds the compilation configuration from this same memo
    /// into the identity of every scope read it records (#13307).
    fn assemble(
        inner: TreeSitterAnalyzer<CSharpAdapter>,
        memo_caches: Arc<CSharpMemoCaches>,
        csharp_config: CSharpAnalyzerConfig,
        external_index: Arc<CSharpExternalIndexMemo>,
        external_carry: CSharpExternalCarry,
    ) -> Self {
        let inner = inner.with_workspace_identity_extension(Arc::new(
            compilation::CSharpIdentityExtension {
                memo_caches: Arc::clone(&memo_caches),
            },
        ));
        let shared_external_indexes =
            external::SharedExternalIndexes::for_budget(inner.analyzer_store().retention_budget());
        Self {
            inner,
            memo_caches,
            csharp_config,
            external_index,
            external_carry,
            shared_external_indexes,
        }
    }

    pub(crate) fn new_with_config_store_context(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: AnalyzerStoreContext,
        progress: Option<BuildProgress>,
    ) -> Result<Self, brokk_bifrost_analysis::analyzer::store::StoreError> {
        let memo_budget = config.memo_cache_budget_bytes();
        let csharp_config = config.csharp.clone();
        let inner = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
            project,
            CSharpAdapter::from_config(&config.csharp),
            config,
            store_context,
            progress,
        )?;
        Ok(Self::from_inner(inner, csharp_config, memo_budget))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_project<P>(project: P) -> Self
    where
        P: Project + 'static,
    {
        Self::new(Arc::new(project))
    }

    /// Drop every retained in-memory file state so the next read goes through
    /// the live source, the way a freshly started process would.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn clear_retained_file_states_for_test(&mut self) {
        self.inner.clear_retained_file_states_for_test();
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn reset_full_hydration_count_for_test(&self);
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn full_hydration_count_for_test(&self) -> usize;
    }

    pub(crate) fn declaration_candidates_by_identifier(
        &self,
        identifier: &str,
    ) -> BTreeSet<CodeUnit> {
        self.inner.lookup_declarations_by_identifier(identifier)
    }

    pub(crate) fn declaration_candidates_by_identifier_limited(
        &self,
        identifier: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_declarations_by_identifier_limited(identifier, limit, continue_query)
    }

    pub(crate) fn member_candidates_for_owner(
        &self,
        owner_fqn: &str,
        name: &str,
    ) -> BTreeSet<CodeUnit> {
        self.inner.lookup_members_for_owner_name(owner_fqn, name)
    }

    pub(crate) fn member_candidates_for_owner_limited(
        &self,
        owner_fqn: &str,
        name: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_members_for_owner_name_limited(owner_fqn, name, limit, continue_query)
    }

    pub(crate) fn workspace_namespace_exists(&self, namespace: &str) -> bool {
        self.memo_caches.namespace_exists.read(
            &memo_attribution(self),
            |namespace_exists_memo| {
                let key = namespace.to_string();
                namespace_exists_memo
                    .get_or_try_build(self, &key, || {
                        #[cfg(any(test, feature = "test-support"))]
                        self.memo_caches
                            .namespace_exists_build_count
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        self.inner.try_persisted_package_may_exist(namespace)
                    })
                    .is_none_or(|exists| **exists)
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    fn persisted_declaration_candidates_by_fqn_cached(
        &self,
        fqn: &str,
        normalized: bool,
    ) -> BTreeSet<CodeUnit> {
        self.memo_caches.persisted_fqn_candidates.read(
            &memo_attribution(self),
            |persisted_fqn_candidates_memo| {
                let key = PersistedFqnLookup {
                    name: if normalized {
                        csharp_normalize_full_name(fqn)
                    } else {
                        fqn.to_string()
                    },
                    normalized,
                };
                persisted_fqn_candidates_memo
                    .get_or_try_build(self, &key, || {
                        #[cfg(any(test, feature = "test-support"))]
                        self.memo_caches
                            .persisted_fqn_candidate_build_count
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        self.inner
                            .try_lookup_declarations_by_persisted_fqn(&key.name, key.normalized)
                    })
                    .map_or_else(BTreeSet::new, |candidates| (**candidates).clone())
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reset_visible_type_store_build_counts_for_test(&self) {
        use std::sync::atomic::Ordering;

        self.memo_caches
            .namespace_exists_build_count
            .store(0, Ordering::Relaxed);
        self.memo_caches
            .persisted_fqn_candidate_build_count
            .store(0, Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn visible_type_store_build_counts_for_test(&self) -> (usize, usize) {
        use std::sync::atomic::Ordering;

        (
            self.memo_caches
                .namespace_exists_build_count
                .load(Ordering::Relaxed),
            self.memo_caches
                .persisted_fqn_candidate_build_count
                .load(Ordering::Relaxed),
        )
    }

    pub fn namespace_of_file(&self, file: &ProjectFile) -> String {
        self.memo_caches.namespace_by_file.read(
            &memo_attribution(self),
            |namespace_by_file_memo| {
                cached_file_value(self, namespace_by_file_memo, file, || {
                    graph_support::compute_namespace_of_file(self, file)
                })
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    /// The bounded twin of [`Self::namespace_of_file`], sharing its memo cell.
    /// Public because the two spellings are required to agree and the #1726
    /// regression test calls both against one analyzer in both orders.
    pub fn namespace_of_file_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> LimitedQueryRows<String> {
        self.memo_caches.namespace_by_file.read(
            &memo_attribution(self),
            |namespace_by_file_memo| {
                if let Some(cached) = namespace_by_file_memo.get(file) {
                    return limited_known_rows(1, std::iter::once((**cached).clone()), limit);
                }
                let cache_fill =
                    brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                let batch = graph_support::compute_namespace_of_file_limited(self, file, limit);
                if batch.complete {
                    let namespace = batch.rows.first().cloned().unwrap_or_default();
                    if cache_fill.is_complete() {
                        namespace_by_file_memo.insert(file.clone(), namespace);
                    }
                }
                batch
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    fn record_external_inputs(&self, inputs: &CSharpExternalInputs) {
        if !inputs.reusable {
            self.record_unattributed_read();
            self.refuse_read_reuse();
            return;
        }
        for (family, answer) in [
            (
                WorkspaceFactFamily::CSharpDependencyInputs,
                inputs.dependency,
            ),
            (WorkspaceFactFamily::CSharpArtifactInputs, inputs.artifact),
        ] {
            record_workspace_authority_read(
                self,
                family,
                AuthorityInputs::Fact {
                    language: Language::CSharp,
                    subject: FactSubject::Whole,
                    answer,
                },
            );
        }
    }

    /// Every hit names the scalar facts bound to this fill. An unrelated
    /// source file is not an input of external assembly declarations.
    pub fn external_declaration_index(&self) -> Arc<CSharpExternalDeclarationIndex> {
        self.external_declaration_index_with(CSharpExternalDeclarationIndex::build_from_sample)
    }

    /// The build step is a parameter so the race regression can change an input
    /// between sampling and decoding (the boundary the JVM race test uses).
    fn external_declaration_index_with(
        &self,
        build: impl FnOnce(&mut input_identity::Sample) -> (CSharpExternalDeclarationIndex, bool),
    ) -> Arc<CSharpExternalDeclarationIndex> {
        let fill = brokk_bifrost_analysis::analyzer::common::replayable_query_cache_cell(
            self,
            &self.external_index,
            || {
                let project = brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(self);
                let mut sample =
                    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                        input_identity::sample(self, &self.csharp_config, project.as_ref())
                    });
                let inputs = CSharpExternalInputs {
                    carry: sample.carry,
                    dependency: sample.dependency,
                    artifact: sample.artifact,
                    reusable: sample.reusable,
                };
                self.record_external_inputs(&inputs);
                let fill = self.external_carry.resolve(inputs, sample.reusable, || {
                    let cache_fill =
                        brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                    let _guard = self.shared_external_indexes.lock_build();
                    let key = external::ExternalIndexKey {
                        dependency: sample.dependency,
                        artifact: sample.artifact,
                        producer: external::csharp_pack_producer_version(),
                    };
                    if sample.reusable
                        && let Some(index) = self.shared_external_indexes.get(&key)
                    {
                        let after =
                            brokk_bifrost_core::analyzer::project_reads::without_project_reads(
                                || {
                                    input_identity::fresh_sample(
                                        self,
                                        &self.csharp_config,
                                        project.as_ref(),
                                    )
                                },
                            );
                        if !sample.same_inputs(&after) {
                            self.record_unattributed_read();
                            self.refuse_read_reuse();
                        }
                        return index;
                    }
                    let (index, exact) = build(&mut sample);
                    let after =
                        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                            input_identity::fresh_sample(
                                self,
                                &self.csharp_config,
                                project.as_ref(),
                            )
                        });
                    let reusable = exact && sample.same_inputs(&after);
                    if !reusable {
                        self.record_unattributed_read();
                        self.refuse_read_reuse();
                    }
                    if !index
                        .ensure_retention_charge(self.inner.analyzer_store().retention_budget())
                    {
                        self.record_unattributed_read();
                        self.refuse_read_reuse();
                    }
                    let index = Arc::new(index);
                    let has_execution_dependent =
                        index.production_diagnostics().iter().any(|diagnostic| {
                            brokk_bifrost_analysis::analyzer::common::external_index_incompleteness(
                                diagnostic,
                            )
                            .is_execution_dependent()
                        });
                    if reusable && cache_fill.is_complete() && !has_execution_dependent {
                        self.shared_external_indexes.insert(key, Arc::clone(&index));
                    }
                    index
                });
                for diagnostic in fill.value().production_diagnostics() {
                    self.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::common::external_index_incompleteness(
                            diagnostic,
                        ),
                    );
                }
                fill
            },
        );
        self.record_external_inputs(fill.inputs());
        if self
            .external_index
            .get_cloned()
            .is_some_and(|entry| Arc::ptr_eq(entry.value(), &fill))
        {
            self.external_carry.settle();
        }
        Arc::clone(fill.value())
    }

    /// The diagnostic ladder peeks without discovering or decoding assemblies.
    pub(crate) fn retained_external_index(&self) -> Option<Arc<CSharpExternalDeclarationIndex>> {
        let Some(entry) = self.external_index.get_cloned() else {
            // Readiness is operational, not a fact about assembly content.
            // A diagnostic that consumes the unbuilt state has no certificate.
            self.record_unattributed_read();
            return None;
        };
        let fill = entry.replay();
        self.record_external_inputs(fill.inputs());
        Some(Arc::clone(fill.value()))
    }

    pub fn external_type_candidates(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        reference: &str,
    ) -> external::CSharpTypeCandidates {
        external::CSharpTypeCandidates::new(
            self.external_declaration_index(),
            reference.to_owned(),
            self.namespace_of_file(file),
            self.using_namespaces_of(token, file),
            self.using_aliases_of(token, file),
        )
    }

    /// How far a lookup for `name` from `file` could see past the workspace,
    /// and the external type it landed on when it landed on one.
    ///
    /// The C# half of boundary refinement, mirroring
    /// `JavaAnalyzer::external_boundary_evidence`: the reference is resolved
    /// against the assembly declaration index with the same file inputs
    /// [`Self::external_type_candidates`] uses. One distinct identity is
    /// [`BoundaryStatus::ExternalIndexed`] with that identity; several distinct
    /// identities are still indexed -- the name certainly exists in the
    /// compiled references -- but no single target can be reported. A miss
    /// against an index that could not read everything the build declared
    /// (incomplete discovery, or an assembly whose decode gave up part way) is
    /// [`BoundaryStatus::ExternalDeclaredUnindexed`], the same collapse the C#
    /// diagnostics pass renders as its typed suppression reasons.
    pub(crate) fn external_boundary_evidence(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        name: &str,
    ) -> (BoundaryStatus, Option<String>) {
        let candidates = self.external_type_candidates(token, file, name);
        // Two assemblies publishing the same identity are one type as far as a
        // name lookup is concerned; only distinct identities are an ambiguity.
        let distinct: HashSet<&str> = candidates.iter().map(|ty| ty.fqn()).collect();
        let mut identities = distinct.into_iter();
        match (identities.next(), identities.len()) {
            (Some(fqn), 0) => return (BoundaryStatus::ExternalIndexed, Some(fqn.to_owned())),
            (Some(_), _) => return (BoundaryStatus::ExternalIndexed, None),
            (None, _) => {}
        }
        let index = candidates.index();
        if !index.is_complete() || !index.production_diagnostics().is_empty() {
            return (BoundaryStatus::ExternalDeclaredUnindexed, None);
        }
        (BoundaryStatus::ExternalUnknown, None)
    }

    pub(crate) fn type_forward_boundary(
        &self,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        token: QueryToken<'_>,
        file: &ProjectFile,
        reference: &str,
    ) -> Option<String> {
        self.external_declarations(packs).forward_boundary_in_file(
            reference,
            &self.namespace_of_file(file),
            &self.using_namespaces_of(token, file),
            &self.using_aliases_of(token, file),
        )
    }

    pub fn external_member_candidates(
        &self,
        owner: &str,
        name: &str,
    ) -> external::CSharpMemberCandidates {
        external::CSharpMemberCandidates::new(
            self.external_declaration_index(),
            owner.to_owned(),
            name.to_owned(),
        )
    }

    /// The external declaration surface C# resolution reads: this analyzer's
    /// assembly-backed index plus the declaration facts the activated semantic
    /// packs publish (#3461).
    pub(crate) fn external_declarations(
        &self,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
    ) -> CSharpExternalDeclarations<'_> {
        CSharpExternalDeclarations::new(self.external_declaration_index(), packs)
    }

    /// The canonical external identity a C# member call names, or `None` when
    /// the external declaration surface decides no single one (#3461).
    ///
    /// `candidate_owners` is what the C# receiver ladder already produced for
    /// the call: the receiver's written type plus the expansion of every
    /// `using` namespace in scope, which is the same tier walk a type spelling
    /// takes. Only a candidate the external surface actually declares -- and
    /// that declares the member -- can answer, so a bogus expansion such as
    /// `System.Threading.Tasks.HttpClient` drops out on evidence rather than on
    /// spelling. More than one surviving owner is honest ambiguity, not a
    /// choice to make, so it publishes nothing. The owners are compared as the
    /// identities the surface keyed on, so two spellings of one declaration are
    /// one answer rather than an ambiguity.
    ///
    /// The returned identity is `<owner FQN>.<member>` -- the canonical
    /// publication Java adopted in #3466 -- not the receiver *variable*
    /// spelling the reference site wrote. That is what lets a reviewed summary
    /// bind the exact member without any name matching.
    pub(crate) fn external_member_identity(
        &self,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        candidate_owners: &[String],
        member: &str,
    ) -> Option<String> {
        if member.is_empty() {
            return None;
        }
        let external = self.external_declarations(packs);
        if external.is_empty() {
            return None;
        }
        let mut owners = candidate_owners
            .iter()
            .filter_map(|owner| external.declaring_owner(owner, member))
            .collect::<Vec<_>>();
        owners.sort();
        owners.dedup();
        let [owner] = owners.as_slice() else {
            return None;
        };
        Some(format!("{owner}.{member}"))
    }

    /// The type a value read from the external member `member` holds, when
    /// the receiver ladder's `candidate_owners` name exactly one external owner
    /// that declares it (#8299). `arity` is `None` for a field or property
    /// read and the argument count for a method call. Like
    /// [`Self::external_member_identity`], a bogus `using` expansion drops out
    /// because no surface declares the member on it, and more than one
    /// surviving owner answers nothing.
    pub(crate) fn external_member_value_type(
        &self,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        candidate_owners: &[String],
        member: &str,
        arity: Option<usize>,
    ) -> Option<String> {
        if member.is_empty() {
            return None;
        }
        let external = self.external_declarations(packs);
        if external.is_empty() {
            return None;
        }
        let mut owners = candidate_owners
            .iter()
            .filter_map(|owner| external.declaring_owner(owner, member))
            .collect::<Vec<_>>();
        owners.sort();
        owners.dedup();
        let [owner] = owners.as_slice() else {
            return None;
        };
        external.member_value_type(owner, member, arity)
    }

    /// The canonical external identity of one applicable C# constructor, or
    /// `None` when the owner ladder remains empty, ambiguous, or lacks an
    /// exact declaration at this arity.
    pub(crate) fn external_constructor_identity(
        &self,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        candidate_owners: &[String],
        parameter_count: u32,
    ) -> Option<(String, String)> {
        let external = self.external_declarations(packs);
        if external.is_empty() {
            return None;
        }
        let mut targets = candidate_owners
            .iter()
            .filter_map(|owner| external.constructor(owner, parameter_count))
            .collect::<Vec<_>>();
        targets.sort();
        targets.dedup();
        let [target] = targets.as_slice() else {
            return None;
        };
        Some(target.clone())
    }

    /// Whether the exact external C# member identity is static, using the
    /// same activated declaration surface that published the identity.
    pub(crate) fn external_member_is_static(
        &self,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        owner: &str,
        member: &str,
    ) -> Option<bool> {
        self.external_declarations(packs)
            .member_is_static(owner, member)
    }

    /// Whether the exact external C# type identity is sealed according to the
    /// active declaration surface.
    pub(crate) fn external_type_is_sealed(
        &self,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        owner: &str,
    ) -> Option<bool> {
        self.external_declarations(packs).type_is_sealed(owner)
    }

    pub fn using_namespaces_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<String> {
        self.memo_caches.using_namespaces.read(
            &memo_attribution(self),
            |using_namespaces_memo| {
                if let Some(cached) = using_namespaces_memo.get(file) {
                    return (**cached).clone();
                }
                let cache_fill =
                    brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                let namespaces = graph_support::compute_using_namespaces_of(self, token, file);
                if cache_fill.is_complete() {
                    using_namespaces_memo.insert(file.clone(), namespaces.clone());
                }
                namespaces
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    pub(crate) fn using_namespaces_of_limited(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        limit: usize,
        mut continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        self.memo_caches.using_namespaces.read(
            &memo_attribution(self),
            |using_namespaces_memo| {
                if let Some(cached) = using_namespaces_memo.get(file) {
                    return limited_known_rows(cached.len(), cached.iter().cloned(), limit);
                }
                let cache_fill =
                    brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                let batch = graph_support::compute_using_namespaces_of_limited(
                    self,
                    token,
                    file,
                    limit,
                    &mut continue_query,
                );
                if batch.complete && cache_fill.is_complete() {
                    using_namespaces_memo.insert(file.clone(), batch.rows.clone());
                }
                batch
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    pub fn using_aliases_of(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>> {
        self.memo_caches.using_aliases.read(
            &memo_attribution(self),
            |using_aliases_memo| {
                if let Some(cached) = using_aliases_memo.get(file) {
                    return cached;
                }
                let cache_fill =
                    brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                let aliases = graph_support::compute_using_aliases_of(self, token, file);
                if cache_fill.is_complete() {
                    return using_aliases_memo.insert(file.clone(), aliases);
                }
                cache::charge_global_using(self, using_aliases_memo.budget(), aliases)
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    pub(crate) fn using_aliases_of_limited(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        limit: usize,
        mut continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<(String, String)> {
        self.memo_caches.using_aliases.read(
            &memo_attribution(self),
            |using_aliases_memo| {
                let cache = using_aliases_memo;
                cached_limited_query_rows(
                    self,
                    || {
                        cache.get(file).map(|cached| {
                            limited_known_rows(
                                cached.len(),
                                cached
                                    .iter()
                                    .map(|(alias, target)| (alias.clone(), target.clone())),
                                limit,
                            )
                        })
                    },
                    || {
                        graph_support::compute_using_aliases_of_limited(
                            self,
                            token,
                            file,
                            limit,
                            &mut continue_query,
                        )
                    },
                    |rows| {
                        cache.insert(file.clone(), rows.iter().cloned().collect());
                    },
                )
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    fn fenced_global_using_full<T>(&self, compute: impl FnOnce() -> T) -> T {
        let value = compute();
        self.inner.record_cold_compute_generation_fence();
        value
    }

    pub(crate) fn global_using_namespaces(
        &self,
        token: QueryToken<'_>,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<String>>> {
        self.memo_caches.global_using_namespaces.read(
            &memo_attribution(self),
            |global_using_namespaces_memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    self,
                    global_using_namespaces_memo,
                    || {
                        #[cfg(test)]
                        self.memo_caches.global_using_build_counts[0]
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        cache::charge_global_using(
                            self,
                            global_using_namespaces_memo.budget(),
                            self.fenced_global_using_full(|| {
                                graph_support::compute_global_using_namespaces(self, token)
                            }),
                        )
                    },
                )
                .value()
                .clone()
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    pub(crate) fn global_using_namespaces_limited(
        &self,
        limit: usize,
        mut continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        self.memo_caches.global_using_namespaces.read(
            &memo_attribution(self),
            |global_using_namespaces_memo| {
                if let Some(cached) = global_using_namespaces_memo.get() {
                    let cached = cached.replay();
                    project_global_using_rows(
                        cached.len(),
                        cached.iter().cloned(),
                        limit,
                        &mut continue_query,
                    )
                } else {
                    graph_support::compute_global_using_namespaces_limited(
                        self,
                        limit,
                        &mut continue_query,
                    )
                }
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    /// The index memo and carry of the next generation: an empty cell, and this
    /// generation's retained fill (or the candidate it never settled) as the
    /// candidate that the next generation's first read compares against its
    /// own discovery sample (#12745).
    fn successor_external_index(&self) -> (Arc<CSharpExternalIndexMemo>, CSharpExternalCarry) {
        let filled = self
            .external_index
            .get_cloned()
            .map(|entry| Arc::clone(entry.value()));
        (
            Self::empty_external_index(self.inner.analyzer_store().retention_budget()),
            self.external_carry.successor(filled.as_ref()),
        )
    }

    /// Give a generation that no update touched an index slot of its own.
    fn renew_external_index(&mut self) {
        let (external_index, external_carry) = self.successor_external_index();
        self.external_index = external_index;
        self.external_carry = external_carry;
    }

    fn empty_external_index(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Arc<CSharpExternalIndexMemo> {
        Arc::new(CSharpExternalIndexMemo::new_budgeted_replayable(
            budget,
            "csharp.external_index.view",
            |_| {
                brokk_bifrost_core::allocation_size::allocation_size(
                    std::mem::size_of::<CSharpExternalFill>() + 2 * std::mem::size_of::<usize>(),
                )
            },
        ))
    }

    fn global_alias_inputs(aliases: &HashMap<String, String>) -> AuthorityInputs<'static> {
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
        let mut rows: Vec<_> = aliases.iter().collect();
        rows.sort_unstable();
        let mut digest = CanonicalHasher::new(b"csharp-global-using-aliases-v1");
        for (alias, target) in rows {
            digest.value(alias.as_bytes());
            digest.value(target.as_bytes());
        }
        AuthorityInputs::Fact {
            language: Language::CSharp,
            subject: FactSubject::Whole,
            answer: StableDigest::from_array(digest.finish()),
        }
    }

    fn complete_global_alias_inputs(&self) -> AuthorityInputs<'static> {
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(self);
        Self::global_alias_inputs(&self.global_using_aliases(scope.token()))
    }

    /// Membership also depends on the complete MSBuild input inventory. The
    /// configuration fact detects new and removed project/props/targets paths,
    /// including previously absent implicit imports; source Scope alone cannot.
    fn compilation_authority_inputs(&self) -> AuthorityInputs<'static> {
        if let Some(answer) = self.compilation_config_digest() {
            record_workspace_authority_read(
                self,
                WorkspaceFactFamily::CSharpCompilationConfiguration,
                AuthorityInputs::Fact {
                    language: Language::CSharp,
                    subject: FactSubject::Whole,
                    answer,
                },
            );
        } else {
            record_workspace_authority_read(
                self,
                WorkspaceFactFamily::CSharpCompilationConfiguration,
                AuthorityInputs::Unnamed,
            );
        }
        AuthorityInputs::SourceOf(&[Language::CSharp])
    }

    fn membership_authority_inputs(&self) -> AuthorityInputs<'static> {
        self.compilation_membership_completeness();
        self.compilation_authority_inputs()
    }

    fn global_using_aliases(
        &self,
        token: QueryToken<'_>,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>>
    {
        self.memo_caches.global_using_aliases.read(
            &memo_attribution(self),
            |global_using_aliases_memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    self,
                    global_using_aliases_memo,
                    || {
                        #[cfg(test)]
                        self.memo_caches.global_using_build_counts[1]
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        cache::charge_global_using(
                            self,
                            global_using_aliases_memo.budget(),
                            self.fenced_global_using_full(|| {
                                graph_support::compute_global_using_aliases(self, token)
                            }),
                        )
                    },
                )
                .value()
                .clone()
            },
            |answer| Self::global_alias_inputs(answer),
        )
    }

    pub(crate) fn global_using_aliases_limited(
        &self,
        limit: usize,
        mut continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<(String, String)> {
        self.memo_caches.global_using_aliases.read(
            &memo_attribution(self),
            |global_using_aliases_memo| {
                if let Some(cached) = global_using_aliases_memo.get() {
                    let cached = cached.replay();
                    project_global_using_rows(
                        cached.len(),
                        cached
                            .iter()
                            .map(|(alias, target)| (alias.clone(), target.clone())),
                        limit,
                        &mut continue_query,
                    )
                } else {
                    graph_support::compute_global_using_aliases_limited(
                        self,
                        limit,
                        &mut continue_query,
                    )
                }
            },
            |_| self.complete_global_alias_inputs(),
        )
    }

    pub(crate) fn global_static_using_type_names(
        &self,
        token: QueryToken<'_>,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<String>>> {
        self.memo_caches.global_static_using_type_names.read(
            &memo_attribution(self),
            |global_static_using_type_names_memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    self,
                    global_static_using_type_names_memo,
                    || {
                        cache::charge_global_using(
                            self,
                            global_static_using_type_names_memo.budget(),
                            self.fenced_global_using_full(|| {
                                graph_support::compute_global_static_using_type_names(self, token)
                            }),
                        )
                    },
                )
                .value()
                .clone()
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    pub(crate) fn global_static_using_type_names_limited(
        &self,
        limit: usize,
        mut continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        self.memo_caches.global_static_using_type_names.read(
            &memo_attribution(self),
            |global_static_using_type_names_memo| {
                if let Some(cached) = global_static_using_type_names_memo.get() {
                    let cached = cached.replay();
                    project_global_using_rows(
                        cached.len(),
                        cached.iter().cloned(),
                        limit,
                        &mut continue_query,
                    )
                } else {
                    graph_support::compute_global_static_using_type_names_limited(
                        self,
                        limit,
                        &mut continue_query,
                    )
                }
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    pub(crate) fn global_static_using_types(
        &self,
        token: QueryToken<'_>,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>> {
        self.memo_caches.global_static_using_types.read(
            &memo_attribution(self),
            |global_static_using_types_memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    self,
                    global_static_using_types_memo,
                    || {
                        cache::charge_global_using(
                            self,
                            global_static_using_types_memo.budget(),
                            self.fenced_global_using_full(|| {
                                graph_support::compute_global_static_using_types(self, token)
                            }),
                        )
                    },
                )
                .value()
                .clone()
            },
            |_| self.membership_authority_inputs(),
        )
    }

    pub(crate) fn usage_global_static_using_types(
        &self,
        token: QueryToken<'_>,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>> {
        self.memo_caches.usage_global_static_using_types.read(
            &memo_attribution(self),
            |usage_global_static_using_types_memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    self,
                    usage_global_static_using_types_memo,
                    || {
                        cache::charge_global_using(
                            self,
                            usage_global_static_using_types_memo.budget(),
                            self.fenced_global_using_full(|| {
                                graph_support::compute_usage_global_static_using_types(self, token)
                            }),
                        )
                    },
                )
                .value()
                .clone()
            },
            |_| self.membership_authority_inputs(),
        )
    }
}

impl CSharpSource for CSharpAnalyzer {
    fn record_pack_open(&self, reason: &'static str) {
        self.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                format!("csharp extension lookup is open: {reason}").into(),
            ),
        );
    }
    fn fenced_pack_owner_exists(&self, owner_fqn: &str) -> bool {
        self.inner
            .semantic_model_overlay_read()
            .published()
            .is_some_and(|overlay| overlay.fenced_csharp_owner_exists(owner_fqn))
    }
    fn fenced_pack_active(&self) -> bool {
        self.inner
            .semantic_model_overlay_read()
            .published()
            .is_some_and(|overlay| overlay.fenced_csharp_pack_active())
    }
    fn pack_open_reason(&self, owner_fqn: &str, member: Option<&str>) -> Option<&'static str> {
        self.inner
            .semantic_model_overlay_read()
            .published()
            .and_then(|overlay| overlay.csharp_pack_open_reason(owner_fqn, member))
    }
    fn model_extension_methods(
        &self,
        member: &str,
    ) -> brokk_bifrost_csharp::graph::resolver::CSharpModelExtensionMethods {
        self.external_declarations(self.inner.semantic_model_overlay_read().published())
            .pack_extension_methods(member)
    }

    fn read_capability(&self) -> brokk_bifrost_core::analyzer::project_reads::ReadCapability {
        self.inner.read_capability()
    }

    fn persisted_declaration_candidates_by_fqn(
        &self,
        fqn: &str,
        normalized: bool,
    ) -> BTreeSet<CodeUnit> {
        self.persisted_declaration_candidates_by_fqn_cached(fqn, normalized)
    }

    fn persisted_declaration_candidates_by_fqn_limited(
        &self,
        fqn: &str,
        normalized: bool,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner.lookup_declarations_by_persisted_fqn_limited(
            fqn,
            normalized,
            limit,
            continue_query,
        )
    }

    fn declaration_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<CodeUnit> {
        CSharpAnalyzer::declaration_candidates_by_identifier(self, identifier)
    }

    fn declaration_candidates_by_identifier_limited(
        &self,
        identifier: &str,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        CSharpAnalyzer::declaration_candidates_by_identifier_limited(
            self,
            identifier,
            limit,
            continue_query,
        )
    }

    fn member_candidates_for_owner(&self, owner_fqn: &str, name: &str) -> BTreeSet<CodeUnit> {
        CSharpAnalyzer::member_candidates_for_owner(self, owner_fqn, name)
    }

    fn member_candidates_for_owner_limited(
        &self,
        owner_fqn: &str,
        name: &str,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        CSharpAnalyzer::member_candidates_for_owner_limited(
            self,
            owner_fqn,
            name,
            limit,
            continue_query,
        )
    }

    fn workspace_namespace_exists(&self, namespace: &str) -> bool {
        CSharpAnalyzer::workspace_namespace_exists(self, namespace)
    }

    fn compilation_visibility(
        &self,
        reference: &ProjectFile,
        candidate: &ProjectFile,
    ) -> Option<graph_support::CSharpCompilationVisibility> {
        CSharpAnalyzer::compilation_visibility(self, reference, candidate)
    }

    fn direct_ancestors_through(
        &self,
        view: &dyn graph_support::CSharpSource,
        code_unit: &CodeUnit,
    ) -> Vec<CodeUnit> {
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(self);
        brokk_bifrost_csharp::hierarchy::logical_direct_ancestors(
            view,
            scope.token(),
            code_unit,
            false,
        )
        .resolved
    }

    fn with_usage_definitions(
        &self,
        _token: QueryToken<'_>,
        read: &mut dyn FnMut(&dyn BoundedDefinitionLookup),
    ) {
        brokk_bifrost_analysis::analyzer::with_analyzer_usage_definitions(
            self,
            Language::CSharp,
            read,
        );
    }

    fn all_files(&self) -> Vec<ProjectFile> {
        self.inner.all_files()
    }

    fn package_name_of(&self, file: &ProjectFile) -> Option<String> {
        self.inner.package_name_of(file)
    }

    fn file_namespace_hint_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> LimitedQueryRows<String> {
        self.inner.file_namespace_hint_limited(file, limit)
    }

    fn import_info_of_limited(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        limit: usize,
    ) -> LimitedQueryRows<brokk_bifrost_core::analyzer::model::ImportInfo> {
        self.inner.import_info_of_limited(token, file, limit)
    }

    fn workspace_import_info_limited(
        &self,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<brokk_bifrost_core::analyzer::model::ImportInfo> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        self.inner
            .workspace_import_info_limited(token, limit, continue_query)
    }

    delegate_inner_methods! {
        fn declared_raw_supertypes(&self, code_unit: &CodeUnit) -> Option<Vec<String>>;
    }

    fn raw_supertypes_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<String> {
        CSharpAnalyzer::raw_supertypes_limited(self, code_unit, limit)
    }

    fn signature_metadata_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<SignatureMetadata> {
        CSharpAnalyzer::signature_metadata_limited(self, code_unit, limit)
    }

    fn type_identifiers_of(&self, file: &ProjectFile) -> Option<HashSet<String>> {
        self.inner.type_identifiers_of(file)
    }

    fn namespace_of_file(&self, file: &ProjectFile) -> String {
        CSharpAnalyzer::namespace_of_file(self, file)
    }

    fn namespace_of_file_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> LimitedQueryRows<String> {
        CSharpAnalyzer::namespace_of_file_limited(self, file, limit)
    }

    fn using_namespaces_of(&self, file: &ProjectFile) -> Vec<String> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::using_namespaces_of(self, token, file)
    }

    fn using_namespaces_of_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::using_namespaces_of_limited(self, token, file, limit, continue_query)
    }

    fn using_aliases_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::using_aliases_of(self, token, file)
    }

    fn using_aliases_of_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<(String, String)> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::using_aliases_of_limited(self, token, file, limit, continue_query)
    }

    fn global_static_using_type_names(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<String>>> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::global_static_using_type_names(self, token)
    }

    fn global_static_using_type_names_limited(
        &self,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        CSharpAnalyzer::global_static_using_type_names_limited(self, limit, continue_query)
    }

    fn global_static_using_types(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::global_static_using_types(self, token)
    }

    fn usage_global_static_using_types(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::usage_global_static_using_types(self, token)
    }

    fn global_using_namespaces(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<String>>> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::global_using_namespaces(self, token)
    }

    fn file_using_namespaces_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<String> {
        self.memo_caches.file_using_namespaces.read(
            &memo_attribution(self),
            |file_using_namespaces_memo| {
                cached_file_value(self, file_using_namespaces_memo, file, || {
                    graph_support::file_using_namespaces(self, token, file)
                })
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    fn sorted_global_using_namespaces(&self) -> Vec<String> {
        self.memo_caches.sorted_global_using_namespaces.read(
            &memo_attribution(self),
            |sorted_global_using_namespaces_memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    self,
                    sorted_global_using_namespaces_memo,
                    || {
                        #[cfg(test)]
                        self.memo_caches.global_using_build_counts[2]
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        cache::charge_global_using(
                            self,
                            sorted_global_using_namespaces_memo.budget(),
                            self.fenced_global_using_full(|| {
                                let mut namespaces: Vec<_> =
                                    CSharpSource::global_using_namespaces(self)
                                        .iter()
                                        .cloned()
                                        .collect();
                                namespaces.sort();
                                namespaces
                            }),
                        )
                    },
                )
                .value()
                .iter()
                .cloned()
                .collect()
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        )
    }

    fn global_using_namespaces_limited(
        &self,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<String> {
        CSharpAnalyzer::global_using_namespaces_limited(self, limit, continue_query)
    }

    fn global_using_aliases(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>>
    {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CSharpAnalyzer::global_using_aliases(self, token)
    }

    fn global_using_aliases_limited(
        &self,
        limit: usize,
        continue_query: &mut dyn FnMut() -> bool,
    ) -> LimitedQueryRows<(String, String)> {
        CSharpAnalyzer::global_using_aliases_limited(self, limit, continue_query)
    }
}

impl CSharpAnalyzer {
    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn signature_metadata_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<SignatureMetadata>;
    }

    pub(crate) fn signatures_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<String> {
        self.inner.signatures_limited(code_unit, limit)
    }

    #[doc(hidden)]
    pub fn ranges_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<
        brokk_bifrost_core::analyzer::model::Range,
    > {
        self.inner.ranges_limited(code_unit, limit)
    }

    delegate_inner_methods! {
        pub(crate) fn raw_supertypes_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<String>;
    }
}

impl TestDetectionProvider for CSharpAnalyzer {}

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

impl CodeUnitIndex for CSharpAnalyzer {
    delegate_inner_methods! {
        fn shared_usage_parse(
            &self, file: &ProjectFile, source: std::borrow::Cow<'_, str>, spec_id: &'static str,
            spec: brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec<'_>,
            cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        ) -> Result<std::sync::Arc<dyn brokk_bifrost_core::analyzer::usages::parsed_tree::ParsedTreeHandle>, brokk_bifrost_core::analyzer::usages::parsed_tree::UsageParseFailure>;
    }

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

    delegate_inner_methods! {
        fn summary_file_projection(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_analysis::analyzer::SummaryFileProjection>>;
    }

    delegate_inner_methods! {
        fn analyzed_files(&self) -> Vec<ProjectFile>;
        fn analyzed_files_for_language(&self, language: Language) -> Vec<ProjectFile>;
        fn analyzed_files_for_languages(&self, languages: &[Language]) -> Vec<ProjectFile>;
    }

    delegate_inner_methods! {
        fn indexed_source(&self, file: &ProjectFile) -> Option<String>;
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
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<Vec<CodeUnit>> {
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

    delegate_inner_methods! {
        fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit>;
    }

    fn parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        self.inner.structural_parent_of(code_unit)
    }

    delegate_inner_methods! {
        fn ranges(&self, code_unit: &CodeUnit) -> Vec<brokk_bifrost_analysis::analyzer::Range>;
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
        self.inner.get_skeleton(code_unit)
    }

    delegate_inner_methods! {
        fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String>;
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
        self.declaration_candidates_by_identifier(identifier)
    }
}

impl IAnalyzer for CSharpAnalyzer {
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

    fn catch_facts(
        &self,
        workspace: &dyn IAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        catch: Range,
        regions: &brokk_bifrost_core::analyzer::structural::conditional_regions::ConditionalRegions,
    ) -> Option<CSharpCatchFacts> {
        let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_semantic_model_input(
            self,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(
                workspace,
            ),
        );
        Some(csharp_catch_facts(
            self,
            scope.token(),
            file,
            syntax,
            catch,
            regions,
        ))
    }

    fn resolve_attribute_type(
        &self,
        workspace: &dyn IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
        attribute: tree_sitter::Node<'_>,
    ) -> Option<CSharpAttributeTypeResolution> {
        Some(resolve_csharp_attribute_type(
            workspace, self, token, file, source, attribute,
        ))
    }

    fn certify_selected_source_file(
        &self,
        expected: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedSourceFileCertificate<'_>,
    ) -> bool {
        self.inner.certify_selected_source_file(expected)
    }

    fn certify_selected_configuration(
        &self,
        language: Language,
        snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        input_identity: &[u8; 32],
        connection: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
    ) -> brokk_bifrost_analysis::analyzer::store::resolution_operation::ConfigurationCertificate
    {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::ConfigurationCertificate;
        use brokk_bifrost_analysis::analyzer::store::workspace_inputs::NativeConfigurationOverlayAuthority;
        assert_eq!(language, Language::CSharp);
        self.compilation_authority_inputs();
        let Some((_, identity, _, configuration_inputs_may_be_hidden, _)) =
            self.compilation_config_identities()
        else {
            self.refuse_read_reuse();
            return ConfigurationCertificate::Uncertified;
        };
        if configuration_inputs_may_be_hidden {
            self.refuse_read_reuse();
            return ConfigurationCertificate::Uncertified;
        }
        let snapshots = [("csharp", snapshot.as_pinned_ref())];
        // Certification records the configuration fact and the overlay
        // membership only. The raw readers record their own dependencies: a
        // path's selected version for membership, and the compilation's
        // `CSharpCompilationGlobalUsings` fact for the global-using inventory,
        // so an edit that adds no global using keeps a receipt (#13276).
        let overlay =
            self.record_configuration_read(connection.native_configuration_overlay_mismatch(
                self.inner.project(),
                &snapshots,
                "csharp",
                language,
                &brokk_bifrost_analysis::CancellationToken::new(),
            ));
        if overlay != Some(NativeConfigurationOverlayAuthority::Current)
            || identity.as_bytes() != input_identity
        {
            self.refuse_read_reuse();
            return ConfigurationCertificate::Uncertified;
        }
        ConfigurationCertificate::Certified
    }

    fn selected_parse_variant(
        &self,
        file: &brokk_bifrost_core::analyzer::ProjectFile,
    ) -> Option<brokk_bifrost_core::gitblob::ParseVariant> {
        self.inner.selected_parse_variant(file)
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

    fn statement_source_facts(
        &self,
        file: &ProjectFile,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::statement_facts::StatementFactRows>> {
        use brokk_bifrost_core::analyzer::statement_facts::producer::capture_statement_facts;
        use brokk_bifrost_csharp::structural::CSHARP_STRUCTURAL_SPEC;
        let prepared =
            brokk_bifrost_analysis::analyzer::i_analyzer::with_query_scope(self, |token| {
                self.inner.prepared_syntax(token, file)
            })?;
        let source = prepared.source();
        let oid = self.inner.content_oid_of(file, source)?;
        let key = (oid, file.clone(), prepared.parse_variant());
        self.memo_caches
            .statement_facts
            .read(&memo_attribution(self), |memo, capture| -> Result<_, ()> {
                let lookup = brokk_bifrost_analysis::analyzer::common::BudgetedKey::lookup(key.clone());
                if let Some(rows) = memo.get(&lookup).or_else(|| memo.revive(&lookup)) {
                    return Ok(Arc::clone(rows.arc()));
                }
                let rows = capture.try_build_weighted(|| {
                    self.record_read(
                        brokk_bifrost_analysis::analyzer::read_ledger::ReadKey::file(
                            Language::CSharp,
                            brokk_bifrost_core::path_utils::rel_path_string(file),
                            oid,
                            prepared.parse_variant(),
                        ),
                    );
                    let scan = prepared.preprocessor().ok_or(())?;
                    let rows = Arc::new(capture_statement_facts(
                        &CSHARP_STRUCTURAL_SPEC,
                        prepared.tree().root_node(),
                        source,
                        &scan.conditional_regions(source),
                    ));
                    rows.charge_to_budget(&self.memo_caches.budget);
                    Ok((rows, 0))
                })?;
                let bytes = key.1.allocated_heap_bytes()
                    + std::mem::size_of_val(&key);
                Ok(brokk_bifrost_analysis::analyzer::common::charge_and_insert_replaying_self_charged_entry(
                    &self.memo_caches.budget, memo,
                    brokk_bifrost_analysis::analyzer::common::BudgetedKey::new(key, bytes), rows,
                ))
            })
            .ok()
            .map(|rows| Arc::clone(&rows))
    }

    delegate_inner_procedure_fact_methods!();

    forward_relational_definition_batch!();

    forward_file_identity_invalidation!();

    fn working_tree_identity(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_core::gitblob::WorkingTreeIdentity>> {
        self.inner.working_tree_identity()
    }

    /// Build the assembly-backed external declaration index off the request
    /// path.
    ///
    /// #1615 forbids a diagnostic request from reading assemblies or
    /// `project.assets.json`, so the proof-gated ladder peeks at this cell
    /// through [`Self::retained_external_index`] and calls an unbuilt one an
    /// unknown boundary. This is the hook that fills it: `IndexWarmer` runs it
    /// on a background thread for the generation, and the once-lock makes it
    /// idempotent.
    fn warm_query_indexes(&self) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            self.external_declaration_index();
        })
    }

    fn query_indexes_warm(&self) -> bool {
        self.external_index.is_resident()
    }

    fn semantic_diagnostics(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        let scope = AnalyzerQueryScope::new(self);
        diagnostics::collect_csharp_semantic_diagnostics(self, scope.token(), file, source)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn test_hooks(&self) -> &dyn brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks {
        self
    }

    fn begin_query(
        &self,
        context: &Arc<brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext>,
    ) {
        self.inner.begin_query(context);
        if let Some(snapshot) = self.inner.selected_workspace_snapshots().get("csharp")
            && let Err(error) =
                CSharpAdapter::validate_decisions(&*self.inner.store_context.store, snapshot)
        {
            context.record_store_error(error);
        }
    }

    fn end_query(
        &self,
        context: &Arc<brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext>,
    ) {
        self.inner.end_query(context);
    }

    delegate_inner_methods! {
        fn prefetch_definitions(&self, fq_names: &[String]);
        fn prefetch_parse_variants(&self, files: &[ProjectFile]);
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

    fn partial_declaration_parts(&self, code_unit: &CodeUnit) -> Option<Vec<CodeUnit>> {
        if !code_unit.is_class() {
            return None;
        }
        Some(graph_support::partial_type_parts(self, code_unit))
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
        fn workspace_content_identities(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentities>;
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
            // Dependency bytes invalidate external declarations even when membership is unchanged.
            let (external_index, external_carry) = self.successor_external_index();
            (
                Self::assemble(
                    inner,
                    Arc::new(CSharpMemoCaches::new(
                        self.inner.analyzer_store().retention_budget(),
                        self.memo_caches.budget_bytes(),
                    )),
                    self.csharp_config.clone(),
                    external_index,
                    external_carry,
                ),
                effects.no_changes_or_unreported(changed_files),
            )
        })
    }

    fn update_all(&self) -> Self {
        self.update_all_with_progress(None)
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

    fn contains_tests(&self, file: &ProjectFile) -> bool {
        self.inner.contains_tests(file) || self.hierarchy_test_files().value().contains(file)
    }

    fn in_test_region(
        &self,
        code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
        self.inner.in_test_region(code_unit)
    }

    fn find_test_assertion_smells(
        &self,
        file: &ProjectFile,
        weights: TestAssertionWeights,
    ) -> Vec<TestAssertionSmell> {
        brokk_bifrost_analysis::analyzer::test_assertion_smells_for_file(
            self,
            file,
            Language::CSharp,
            |source| detect_csharp_test_assertion_smells(file, source, &weights),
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
        detect_language_structural_clone_smells(
            self,
            files,
            weights,
            Language::CSharp,
            |code_unit| build_csharp_clone_candidate_data(self, code_unit, weights),
        )
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        Some(self)
    }

    fn member_family_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider>
    {
        Some(self)
    }
}

/// C# joins the #1721 nominal-family rollout.
///
/// The relation the shared walk uses is C#'s own: an interface member is
/// implemented with no keyword, while a class member is overridden only when
/// the derived member writes `override` and the base member is `virtual`,
/// `abstract`, or itself an `override`. A member that writes `new` -- or
/// nothing, which is implicit `new` -- hides rather than overrides, and gets no
/// edge.
///
/// `self` is both the declaration source and the hierarchy source. Unlike Java,
/// no other realm can contribute an ancestor edge to a C# type, so the
/// multi-analyzer delegates here unchanged.
impl brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider
    for CSharpAnalyzer
{
    fn member_family_capability(
        &self,
        member: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyCapability {
        brokk_bifrost_analysis::analyzer::usages::member_family::csharp_member_family_capability(
            self, member,
        )
    }

    fn member_family(
        &self,
        member: &CodeUnit,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer {
        brokk_bifrost_analysis::analyzer::usages::member_family::csharp_member_family(
            self,
            self,
            member,
            cancellation,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks for CSharpAnalyzer {
    delegate_inner_test_hook_methods! {
        fn mark_workspace_inventory_unaccounted_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn reset_definition_candidates_query_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn definition_candidates_query_count_for_test(&self) -> usize;
    }

    delegate_inner_test_hook_methods! {
        fn reset_relational_definition_batch_call_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn relational_definition_batch_call_count_for_test(&self) -> usize;
    }

    delegate_inner_test_hook_methods! {
        fn reset_full_declaration_scan_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn full_declaration_scan_count_for_test(&self) -> usize;
    }

    delegate_inner_test_hook_methods! {
        fn reset_package_declaration_scan_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn package_declaration_scan_count_for_test(&self) -> usize;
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
}

static CSHARP_USAGE_STRATEGY: CSharpUsageGraphStrategy = CSharpUsageGraphStrategy::new();

#[doc(hidden)]
pub struct CSharpSupport;

fn csharp_branch_reference_site(
    node: tree_sitter::Node<'_>,
) -> Option<brokk_bifrost_analysis::analyzer::structural::branch_relations::ReferenceSite> {
    use brokk_bifrost_analysis::analyzer::structural::branch_relations::{
        ReferenceKind, ReferenceSite,
    };
    let (focus, kind) = match node.kind() {
        "invocation_expression" => {
            let function = node.child_by_field_name("function")?;
            if function.kind() != "identifier" {
                return None;
            }
            (function, ReferenceKind::Method)
        }
        "identifier"
            if node.parent().is_some_and(|parent| {
                parent.kind() == "invocation_expression"
                    && parent.child_by_field_name("function") == Some(node)
            }) =>
        {
            return None;
        }
        "identifier" => (node, ReferenceKind::Field),
        _ => return None,
    };
    Some(ReferenceSite {
        range: (focus.start_byte(), focus.end_byte()),
        kind,
    })
}

fn csharp_declares_instance_member(owner: tree_sitter::Node<'_>, name: &str, source: &str) -> bool {
    let Some(body) = (0..owner.named_child_count())
        .filter_map(|i| owner.named_child(i))
        .find(|child| child.kind() == "declaration_list")
    else {
        return false;
    };
    for i in 0..body.named_child_count() {
        let Some(declaration) = body.named_child(i) else {
            continue;
        };
        if brokk_bifrost_csharp::syntax::csharp_has_modifier(source, declaration, "static")
            || brokk_bifrost_csharp::syntax::csharp_has_modifier(source, declaration, "const")
        {
            continue;
        }
        match declaration.kind() {
            "method_declaration" | "property_declaration" | "event_declaration" => {
                if declaration
                    .child_by_field_name("name")
                    .and_then(|node| source.get(node.byte_range()))
                    == Some(name)
                {
                    return true;
                }
            }
            "field_declaration" | "event_field_declaration" => {
                for j in 0..declaration.named_child_count() {
                    let Some(variable_declaration) = declaration.named_child(j) else {
                        continue;
                    };
                    if variable_declaration.kind() != "variable_declaration" {
                        continue;
                    }
                    for k in 0..variable_declaration.named_child_count() {
                        let Some(declarator) = variable_declaration.named_child(k) else {
                            continue;
                        };
                        if declarator.kind() == "variable_declarator"
                            && declarator
                                .child_by_field_name("name")
                                .and_then(|node| source.get(node.byte_range()))
                                == Some(name)
                        {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}

struct PreparedResultUse(brokk_bifrost_csharp::structural::CSharpCallResultUseIndex);

impl brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse
    for PreparedResultUse
{
    fn at_span(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<
        &brokk_bifrost_analysis::analyzer::CallResultUseSite,
        brokk_bifrost_analysis::analyzer::CallResultUseOpenReason,
    > {
        self.0.at_span(start_byte, end_byte)
    }
}

impl LanguageSupport for CSharpSupport {
    fn focus_resolves_lexically(&self, focus: tree_sitter::Node<'_>) -> bool {
        !brokk_bifrost_csharp::structural::is_csharp_initializer_label(focus)
            && !brokk_bifrost_csharp::structural::csharp_is_member_position(focus)
    }

    fn positional_width(
        &self,
        argument: &brokk_bifrost_analysis::analyzer::semantic::SemanticCallArgument,
        later_positional: bool,
    ) -> brokk_bifrost_analysis::analyzer::languages::PositionalWidth {
        use brokk_bifrost_analysis::analyzer::languages::{
            PositionalWidth, default_positional_width,
        };
        use brokk_bifrost_analysis::analyzer::semantic::CallArgumentExpansion;
        // C# permits a positional argument after a named one only when the
        // named argument occupies its own slot. Trailing by-ref arguments
        // remain unclassified, so they may be either named or positional.
        match argument.expansion {
            CallArgumentExpansion::Unclassified => {
                if later_positional {
                    PositionalWidth::One
                } else {
                    PositionalWidth::Unknown
                }
            }
            _ => default_positional_width(argument, later_positional),
        }
    }

    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &["initializer_expression"]
    }

    fn identity_keeps_child_wrapper(&self, node: tree_sitter::Node<'_>) -> Option<bool> {
        fn operand(node: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
            match node.kind() {
                "member_access_expression" | "element_access_expression" => {
                    node.child_by_field_name("expression")
                }
                "invocation_expression" => node.child_by_field_name("function"),
                "postfix_unary_expression"
                    if node
                        .child(node.child_count() - 1)
                        .is_some_and(|c| c.kind() == "!") =>
                {
                    first_named_child_matching(node, |child| !child.is_extra())
                }
                _ => None,
            }
        }
        let Some(mut spine) =
            wrapper_content(operand(node), self.identity_transparent_wrapper_kinds())?
        else {
            return Some(false);
        };
        for _ in
            0..brokk_bifrost_analysis::analyzer::structural::identity::MAX_COMPARISON_TREE_NODES
        {
            if spine.kind() == "conditional_access_expression" {
                return Some(true);
            }
            let Some(next) = operand(spine) else {
                return Some(false);
            };
            spine = next;
        }
        None
    }

    fn identity_literal_text_kinds(&self) -> &'static [&'static str] {
        &["raw_string_literal", "interpolation_format_clause"]
    }

    fn csharp_selected_usage_graph_configurations(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::CSharpUsageGraphSelection> {
        Some(resolve_analyzer::<CSharpAnalyzer>(analyzer)?.selected_usage_graph_configurations())
    }

    fn is_main_entry_point(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        candidate: &brokk_bifrost_core::analyzer::model::CodeUnit,
    ) -> bool {
        crate::analyzer::usages::csharp_graph::csharp_main_entry_point(analyzer, candidate)
    }

    fn is_implicit_entry_point_at_declaration(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        candidate: &brokk_bifrost_core::analyzer::model::CodeUnit,
        declaration: tree_sitter::Node<'_>,
        source: &str,
    ) -> bool {
        crate::analyzer::usages::csharp_graph::csharp_implicit_entry_point_at_declaration(
            analyzer,
            candidate,
            declaration,
            source,
        )
    }

    fn declaration_has_modifier(
        &self,
        source: &str,
        declaration: tree_sitter::Node<'_>,
        modifier: &str,
    ) -> bool {
        brokk_bifrost_csharp::syntax::csharp_has_modifier(source, declaration, modifier)
    }

    fn prepare_call_result_use(
        &self,
        root: tree_sitter::Node<'_>,
        source: &str,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse>>
    {
        Some(Box::new(PreparedResultUse(
            brokk_bifrost_csharp::structural::CSharpCallResultUseIndex::new(root, source),
        )))
    }

    /// A C# listing omission matters at a source path, at a project file and at
    /// every MSBuild input, because those decide which sources the compilation
    /// holds. Both predicates are the guard's own, not a second list.
    fn is_listing_path(&self, path: &std::path::Path) -> bool {
        Language::from_path(path) == Language::CSharp
            || compilation::is_csharp_project_file(path)
            || brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport::is_configuration_input_path(
                self, path,
            )
    }

    fn residual_conversion_runs_no_user_code(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &Arc<str>,
        conversion: std::ops::Range<usize>,
    ) -> bool {
        residual_conversion::declarator_conversion_runs_no_user_code(
            analyzer, file, source, conversion,
        )
    }

    fn resolved_member_identity_gaps(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        file: &ProjectFile,
        source: &Arc<str>,
    ) -> Vec<brokk_bifrost_analysis::analyzer::semantic::SemanticGapId> {
        member_identity::resolved_member_identity_gaps(workspace, procedure, file, source)
    }

    fn member_declaration_form(
        &self,
        memo: &mut brokk_bifrost_analysis::analyzer::languages::MemberDeclarationMemo,
        node: tree_sitter::Node<'_>,
        source: &str,
        regions: &brokk_bifrost_core::analyzer::structural::conditional_regions::ConditionalRegions,
    ) -> (Option<&'static str>, Option<bool>) {
        brokk_bifrost_csharp::declarations::member_declaration_form(
            node,
            source,
            regions,
            memo.get_or_insert(),
        )
    }

    fn identity_current_object_owner(
        &self,
        node: tree_sitter::Node<'_>,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::identity::CurrentObjectOwner> {
        use brokk_bifrost_analysis::analyzer::structural::identity::CurrentObjectOwner;
        matches!(
            node.kind(),
            "class_declaration"
                | "interface_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "record_struct_declaration"
                | "enum_declaration"
        )
        .then_some(CurrentObjectOwner::NamedSelfType)
    }

    fn identity_current_instance_member(
        &self,
        member: tree_sitter::Node<'_>,
        source: &str,
    ) -> bool {
        let Some(name) = source.get(member.byte_range()) else {
            return false;
        };
        let mut ancestor = member.parent();
        let owner = loop {
            let Some(node) = ancestor else { return false };
            if matches!(
                node.kind(),
                "class_declaration"
                    | "struct_declaration"
                    | "record_declaration"
                    | "record_struct_declaration"
            ) {
                break node;
            }
            ancestor = node.parent();
        };
        let mut root = owner;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        fn namespace<'tree>(node: tree_sitter::Node<'tree>) -> Option<tree_sitter::Node<'tree>> {
            let mut current = node.parent();
            while let Some(parent) = current {
                if parent.kind() == "namespace_declaration" {
                    return Some(parent);
                }
                current = parent.parent();
            }
            None
        }
        let mut pending = vec![owner];
        let mut seen = std::collections::HashSet::new();
        while let Some(current) = pending.pop() {
            if !seen.insert(current.start_byte()) {
                continue;
            }
            if csharp_declares_instance_member(current, name, source) {
                return true;
            }
            let Some(bases) = (0..current.named_child_count())
                .filter_map(|i| current.named_child(i))
                .find(|child| child.kind() == "base_list")
            else {
                continue;
            };
            for i in 0..bases.named_child_count() {
                let Some(base) = bases.named_child(i) else {
                    continue;
                };
                let base_type = base
                    .child_by_field_name("type")
                    .or_else(|| base.named_child(0))
                    .unwrap_or(base);
                let base_name = if base_type.kind() == "generic_name" {
                    base_type.named_child(0)
                } else {
                    Some(base_type)
                };
                let Some(base_name) = base_name.and_then(|node| source.get(node.byte_range()))
                else {
                    continue;
                };
                let mut candidates = Vec::new();
                let mut nodes = vec![root];
                while let Some(node) = nodes.pop() {
                    if matches!(node.kind(), "class_declaration" | "record_declaration")
                        && node
                            .child_by_field_name("name")
                            .and_then(|child| source.get(child.byte_range()))
                            == Some(base_name)
                    {
                        candidates.push(node);
                    }
                    for j in 0..node.named_child_count() {
                        if let Some(child) = node.named_child(j) {
                            nodes.push(child);
                        }
                    }
                }
                if candidates.len() == 1 && namespace(candidates[0]) == namespace(current) {
                    pending.push(candidates[0]);
                }
            }
        }
        false
    }

    fn identity_receiver_lookup(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy {
        brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy::CSharpUsings
    }

    fn policy_lowering_identity(
        &self,
        _models: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity> {
        Some(
            brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer::identity(
                semantic::CSharpSemanticLowerer::plain(),
            ),
        )
    }

    // Index construction is linear in the file per endpoint, like the shared reparse.
    fn fresh_logical_instance(
        &self,
        node: tree_sitter::Node<'_>,
        _allocation: &brokk_bifrost_analysis::analyzer::semantic::AllocationSite,
        _artifact: &brokk_bifrost_analysis::analyzer::semantic::SemanticArtifact,
        source: &str,
    ) -> brokk_bifrost_analysis::analyzer::languages::FreshEndpoint {
        semantic::fresh_logical_instance(node, source)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn trial_definition(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> Option<brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution>
    {
        use brokk_bifrost_analysis::analyzer::native_points::{
            NativePointContext, resolve_native_definition_bounded, unavailable_definition,
        };
        use brokk_bifrost_analysis::analyzer::resolution::ResolutionCompletion;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            cancelled, exceeded_budget,
        };
        let analyzer = resolve_analyzer::<CSharpAnalyzer>(query.analyzer)
            .expect("C# trial definition has a C# analyzer");
        if !analyzer.csharp_config.native_trial.is_on() {
            return None;
        }
        let Ok(_model_scope) =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::pin_selected_model_snapshot(
                query.analyzer,
            )
        else {
            return Some(
                unavailable_definition(
                    query.site,
                    "native_stale",
                    "selected model authority changed".into(),
                )
                .into(),
            );
        };
        let result = resolve_native_definition_bounded(
            &analyzer.inner,
            query,
            None,
            |operation, _, cancellation| {
                Ok(if cancellation.is_cancelled() {
                    NativePointContext::Cancelled
                } else {
                    NativePointContext::Ready {
                        context: Box::new(
                            operation.empty_contexts(&ResolutionCompletion::Complete)?,
                        ),
                        selected_import_model: None,
                    }
                })
            },
            || {},
        );
        Some(match result {
            BoundedResolution::Complete { value, .. } => value.into(),
            BoundedResolution::Exceeded { limit, .. } => exceeded_budget(
                limit,
                format!(
                    "C# definition resolution exceeded its {} budget",
                    limit.as_str()
                ),
            )
            .into(),
            BoundedResolution::Cancelled { .. } => {
                cancelled("C# definition resolution was cancelled").into()
            }
            BoundedResolution::Unavailable { reason, .. } => {
                brokk_bifrost_analysis::analyzer::usages::get_definition::diagnostic_outcome(
                    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Unavailable,
                    "input_unavailable",
                    reason,
                )
                .into()
            }
        })
    }

    fn workspace_fact_answer(
        &self,
        analyzer: &dyn IAnalyzer,
        family: WorkspaceFactFamily,
        language: Language,
        subject: &FactSubject,
    ) -> Option<StableDigest> {
        if language != Language::CSharp {
            return None;
        }
        let csharp = resolve_analyzer::<CSharpAnalyzer>(analyzer)?;
        if let (WorkspaceFactFamily::CSharpCompilationGlobalUsings, FactSubject::Named { name }) =
            (family, subject)
        {
            return csharp.compilation_global_using_answer(name);
        }
        if *subject != FactSubject::Whole {
            return None;
        }
        match family {
            WorkspaceFactFamily::CSharpDependencyInputs
            | WorkspaceFactFamily::CSharpArtifactInputs => {
                let project = brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(analyzer);
                let sample =
                    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                        input_identity::sample(analyzer, &csharp.csharp_config, project.as_ref())
                    });
                sample.reusable.then_some(
                    if family == WorkspaceFactFamily::CSharpDependencyInputs {
                        sample.dependency
                    } else {
                        sample.artifact
                    },
                )
            }
            WorkspaceFactFamily::CSharpGlobalUsingAliases => {
                let AuthorityInputs::Fact { answer, .. } = csharp.complete_global_alias_inputs()
                else {
                    unreachable!()
                };
                Some(answer)
            }
            WorkspaceFactFamily::CSharpCompilationMembershipCompleteness => {
                Some(CSharpAnalyzer::compilation_membership_answer(
                    csharp.compilation_membership_completeness(),
                ))
            }
            WorkspaceFactFamily::CSharpCompilationConfiguration => {
                csharp.compilation_config_digest()
            }
            _ => None,
        }
    }

    fn branch_current_object_fields(
        &self,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::structural::branch_relations::BranchCurrentObjectFields,
    > {
        Some(brokk_bifrost_analysis::analyzer::structural::branch_relations::BranchCurrentObjectFields {
            access_kind: "member_access_expression",
            receiver_field: "expression",
            member_field: "name",
            current_kind: "this",
            parent_kind: "base",
            invocation_kind: "invocation_expression",
            invocation_target_field: "function",
            storage_ancestors: &["variable_declarator", "variable_declaration", "field_declaration"],
        })
    }

    fn branch_body_reference_site(
        &self,
        node: tree_sitter::Node<'_>,
        _source: &str,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::branch_relations::ReferenceSite> {
        csharp_branch_reference_site(node)
    }

    fn branch_condition_reference_site(
        &self,
        node: tree_sitter::Node<'_>,
        _source: &str,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::branch_relations::ReferenceSite> {
        csharp_branch_reference_site(node)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn supports_selected_resolution_overlays(&self) -> bool {
        true
    }

    fn workspace_semantic_diagnostics(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> Option<brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport> {
        // C# reads the retained dependency-discovery evidence that refines an
        // unindexed assembly boundary, and a host publishes that on the
        // analyzer it ran discovery against, which is this composite one.
        // Delegating to the `CSharpAnalyzer` would hand the collector no
        // evidence at all, so every miss past a `using` would report the
        // weakest boundary even where the build declares the assembly.
        Some(diagnostics::collect_csharp_semantic_diagnostics(
            workspace, token, file, source,
        ))
    }

    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_csharp::CSharpKnowledge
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
                CSharpAnalyzer::new_with_config_store_context(
                    project,
                    config,
                    store_context,
                    progress,
                )?,
            ),
        )
    }

    fn is_configuration_input(&self, file: &ProjectFile) -> bool {
        crate::analyzer::csharp::is_csharp_dependency_input(file)
    }

    fn procedure_syntax_roles(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles> {
        Some(semantic::PROCEDURE_SYNTAX_ROLES)
    }

    fn lexical_pattern_bindings(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::LexicalPatternBindings> {
        Some(
            brokk_bifrost_analysis::analyzer::languages::LexicalPatternBindings {
                declaration_for_name:
                    brokk_bifrost_csharp::structural::csharp_pattern_binding_declaration,
                is_scope: brokk_bifrost_csharp::structural::csharp_pattern_scope,
                visible_at: brokk_bifrost_csharp::structural::csharp_pattern_binding_visible,
                bindings_may_escape_scope:
                    brokk_bifrost_csharp::structural::csharp_pattern_bindings_may_escape_scope,
            },
        )
    }

    fn refine_legacy_incoming_overload_families(&self) -> bool {
        true
    }

    fn referencing_candidate_files(
        &self,
        analyzer: &dyn IAnalyzer,
        _target: &CodeUnit,
        seed_files: &BTreeSet<ProjectFile>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<HashSet<ProjectFile>> {
        resolve_analyzer::<CSharpAnalyzer>(analyzer)?
            .referencing_candidate_files(seed_files, cancellation)
    }

    fn signature_metadata_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<SignatureMetadata>> {
        resolve_analyzer::<CSharpAnalyzer>(analyzer)
            .map(|csharp| csharp.signature_metadata_limited(unit, limit))
    }

    fn signatures_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        resolve_analyzer::<CSharpAnalyzer>(analyzer)
            .map(|csharp| csharp.signatures_limited(unit, limit))
    }

    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>> {
        brokk_bifrost_analysis::analyzer::languages::with_resolved_analyzer::<CSharpAnalyzer, _>(
            analyzer,
            |csharp| csharp.ranges_limited(unit, limit),
        )
    }

    fn external_member_is_static(
        &self,
        analyzer: &dyn IAnalyzer,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        owner: &str,
        member: &str,
    ) -> Option<bool> {
        resolve_analyzer::<CSharpAnalyzer>(analyzer)?
            .external_member_is_static(packs, owner, member)
    }

    fn external_type_is_sealed(
        &self,
        analyzer: &dyn IAnalyzer,
        packs: Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
        owner: &str,
    ) -> Option<bool> {
        resolve_analyzer::<CSharpAnalyzer>(analyzer)?.external_type_is_sealed(packs, owner)
    }

    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider> {
        brokk_bifrost_analysis::analyzer::multi_analyzer::forward_query_provider::<CSharpAnalyzer>(
            analyzer,
        )
    }

    fn ecosystem(&self) -> UsageEcosystem {
        UsageEcosystem::CSharp
    }

    fn dependency_pack_resolver(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver>{
        Some(&dependency_packs::DotNetDependencyResolver)
    }

    fn is_file_dependency_input(&self, path: &std::path::Path) -> bool {
        crate::analyzer::csharp::is_csharp_dependency_input_path(path)
    }

    fn formal_parameter_syntax<'tree>(
        &self,
        list: tree_sitter::Node<'tree>,
        step: &mut dyn FnMut() -> bool,
    ) -> Option<
        Option<Vec<brokk_bifrost_analysis::analyzer::lexical_definitions::ParameterSyntax<'tree>>>,
    > {
        if !matches!(list.kind(), "parameter_list" | "bracketed_parameter_list") {
            return None;
        }
        Some(
            brokk_bifrost_csharp::declarations::csharp_parameter_syntax(list, step).map(
                |formals| {
                    formals
                        .into_iter()
                        .map(|formal| {
                            brokk_bifrost_analysis::analyzer::lexical_definitions::ParameterSyntax {
                                anchor: formal.anchor,
                                name: formal.name,
                                variadic: formal.params,
                            }
                        })
                        .collect()
                },
            ),
        )
    }

    fn call_argument_conversion_prover(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::usages::call_conversion::CallArgumentConversionProver>
{
        Some(&call_conversion::CALL_ARGUMENT_CONVERSION_PROVER)
    }

    fn reference_usage_strategy(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
        &CSHARP_USAGE_STRATEGY
    }

    fn reference_graph_backend(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
        brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Legacy(&CSharpEdgePass)
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        source: &std::sync::Arc<str>,
        tree: &Option<tree_sitter::Tree>,
        site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        go_session: Option<
            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
        >,
    ) -> std::ops::ControlFlow<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    > {
        crate::analyzer::usages::get_definition::csharp::resolve_definition_dispatch(
            analyzer,
            token,
            context,
            request,
            source,
            tree,
            site,
            operation,
            cancellation,
            go_session,
        )
    }

    fn definition_call_reference_candidate(&self, node: tree_sitter::Node<'_>) -> bool {
        crate::analyzer::usages::get_definition::csharp::csharp_call_reference_candidate(node)
    }

    fn definition_boundary_evidence(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        name: &str,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<(
        brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus,
        Option<String>,
    )> {
        use crate::analyzer::CSharpAnalyzer;

        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        resolve_analyzer::<CSharpAnalyzer>(analyzer)
            .map(|csharp| csharp.external_boundary_evidence(token, file, name))
    }

    fn dead_code(&self) -> DeadCodeSupport {
        DeadCodeSupport {
            strategy: Some(&CSHARP_USAGE_STRATEGY),
            bulk: Some(&CSharpDeadCodeBulk),
        }
    }

    fn structural_receiver(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        Some(&CSharpSupport)
    }
}

struct CSharpEdgePass;

impl LanguageEdgePass for CSharpEdgePass {
    fn id(&self) -> EdgePassId {
        EdgePassId::CSharp
    }

    fn excluded_sources(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Vec<(brokk_bifrost_core::analyzer::model::ProjectFile, String)>,
    > {
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<CSharpAnalyzer>(
            analyzer,
        )
        .map_or_else(
            || Ok(Vec::new()),
            |csharp| csharp.inner.selected_graph_source_exclusions(),
        )
    }

    fn edge_sites(&self, ctx: &EdgeSiteScanCtx<'_>) -> Option<LanguageEdgeSites> {
        brokk_bifrost_analysis::analyzer::languages::fqn_edge_sites(ctx, |token| {
            build_rooted_csharp_usage_edges(ctx.analyzer, token, ctx.fqns, ctx.keep_file)
        })
    }

    fn edge_weights(&self, ctx: &EdgeWeightScanCtx<'_>) -> Option<LanguageEdgeWeights> {
        brokk_bifrost_analysis::analyzer::languages::fqn_edge_weights(ctx, |token| {
            build_csharp_usage_edge_weights(ctx.analyzer, token, ctx.fqns, ctx.keep_file)
        })
    }
}

impl StructuralReceiverResolver for CSharpSupport {
    fn member_target_input_mode(&self) -> ReceiverSiteInputMode {
        ReceiverSiteInputMode::ContainingSite
    }

    fn resolve_type_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome> {
        let scope = AnalyzerQueryScope::new(query.analyzer);
        let token = scope.token();
        resolve_csharp_type_bounded(
            query.analyzer,
            token,
            query.file,
            query.source,
            query.tree,
            query.site,
            query.budget,
            query.cancellation,
        )
    }

    fn resolve_definition_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        brokk_bifrost_analysis::analyzer::languages::with_bounded_receiver_query(
            query,
            |query, token| {
                resolve_csharp_bounded(
                    query.analyzer,
                    token,
                    query.file,
                    query.source,
                    query.tree,
                    query.site,
                    query.budget,
                    query.cancellation,
                )
            },
        )
    }
}

#[derive(Default)]
struct CSharpDeadCodeMemo {
    file_count: Option<usize>,
    overloaded_fqns: HashMap<String, bool>,
    /// The failure is memoized with the answer: every candidate after the
    /// first still reports it to the active request.
    unsafe_using_member_forms_present:
        Option<Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete>>,
}

struct CSharpDeadCodeBulk;

impl DeadCodeBulkProof for CSharpDeadCodeBulk {
    fn id(&self) -> EdgePassId {
        EdgePassId::CSharp
    }

    fn new_memo(&self) -> Box<dyn std::any::Any + Send> {
        Box::new(CSharpDeadCodeMemo::default())
    }

    /// Tested inline rather than through a `dead_code_bulk_eligibility` in the graph
    /// module, because what disqualifies a C# candidate is local to the candidate:
    /// fields, constructors, overloaded functions, and any workspace using an unsafe
    /// `using` member form.
    fn needs_precise_scan(&self, routing: DeadCodeRouting<'_>) -> bool {
        let DeadCodeRouting {
            analyzer,
            candidate,
            file_cap,
            memo,
        } = routing;
        let CSharpDeadCodeMemo {
            file_count,
            overloaded_fqns,
            unsafe_using_member_forms_present,
        } = memo.downcast_mut().expect("C# bulk memo");
        if *file_count.get_or_insert_with(|| analyzable_file_count(analyzer, Language::CSharp))
            > file_cap
        {
            return true;
        }
        if candidate.is_field() || csharp_constructor_candidate(analyzer, candidate) {
            return true;
        }

        let overloaded = if candidate.is_function() {
            let fqn = candidate.fq_name();
            *overloaded_fqns.entry(fqn.clone()).or_insert_with(|| {
                fqn_has_multiple_function_definitions(analyzer, Language::CSharp, &fqn)
            })
        } else {
            false
        };
        let has_unsafe_using_member_forms = candidate.is_function()
            && match unsafe_using_member_forms_present
                .get_or_insert_with(|| csharp_unsafe_using_member_forms_present(analyzer))
            {
                Ok(present) => *present,
                // The proof could not cover every C# file. Record it on the
                // active request for every candidate, memo hits included, and
                // route to the precise scan, which does not trust the bulk
                // edges.
                Err(reason) => {
                    analyzer.record_query_incomplete(reason.clone());
                    true
                }
            };

        candidate.is_function() && (overloaded || has_unsafe_using_member_forms)
    }

    fn preflight(&self, analyzer: &dyn IAnalyzer) -> DeadCodeBulkPreflight {
        ready_preflight(analyzer, Language::CSharp, "C#")
    }

    fn build(
        &self,
        analyzer: &dyn IAnalyzer,
        candidates: &[CodeUnit],
    ) -> Option<DeadCodeBulkEdges> {
        let csharp = resolve_analyzer::<CSharpAnalyzer>(analyzer)?;
        csharp.memo_caches.dead_code_usage_edges.read(
            &memo_attribution(analyzer),
            |cache| {
                brokk_bifrost_analysis::analyzer::languages::build_fqn_dead_code_edges(
                    analyzer,
                    cache,
                    candidates,
                    |token, callees| {
                        build_inbound_csharp_usage_edges_with_completeness(analyzer, token, callees)
                    },
                )
            },
            |_| csharp.membership_authority_inputs(),
        )
    }
}

impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for CSharpAnalyzer {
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
        Box::new(CSharpAnalyzer::clone_with_project(self, project))
    }

    fn clone_for_index_warm(
        &self,
        project: Arc<dyn Project>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(CSharpAnalyzer::clone_for_index_warm(self, project))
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

    fn update_all_with_progress(
        &self,
        progress: Option<BuildProgress>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(CSharpAnalyzer::update_all_with_progress(self, progress))
    }

    brokk_bifrost_analysis::delegate_generation_membership_updates!(
        CSharpAnalyzer,
        |next: &mut CSharpAnalyzer| next.renew_external_index()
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

mod dependency_packs {

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyResolverBounds;

    use brokk_bifrost_analysis::analyzer::workspace::READS_FILES_ONLY;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::project::Project;

    use crate::analyzer::CSharpDependencyPackAdapter;

    use crate::analyzer::resolve_csharp_semantic_pack_dependencies;
    pub(crate) struct DotNetDependencyResolver;

    impl DependencyResolver for DotNetDependencyResolver {
        fn adapter(&self) -> &'static dyn DependencyPackAdapter {
            &CSharpDependencyPackAdapter
        }

        fn dependency_inputs(&self) -> &'static [&'static str] {
            &["project.assets.json"]
        }

        fn bounds(&self, _config: &AnalyzerConfig) -> DependencyResolverBounds {
            READS_FILES_ONLY
        }

        fn resolve(
            &self,
            config: &AnalyzerConfig,
            project: &dyn Project,
            _digests: &brokk_bifrost_core::content_digest::ContentDigestCache,
            _verifications: &brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications,
            limits: &DependencyPackLimits,
            cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        ) -> DependencyDiscoveryOutcome {
            resolve_csharp_semantic_pack_dependencies(&config.csharp, project, limits, cancellation)
        }
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for CSharpSupport {
    fn has_conditional_type_seeds(&self) -> bool {
        true
    }

    fn selected_conditional_type_seed(
        &self,
        _selection: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        slot: brokk_bifrost_analysis::analyzer::resolution::SemanticId,
        context: &brokk_bifrost_analysis::analyzer::resolution::ConditionalTypeSeedContext<'_>,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::resolution::ConditionalTypeSeedRead,
    > {
        receiver_seed::seed(slot, context, cancellation)
    }

    fn selected_deferred_base_receiver_intent(
        &self,
        slot: brokk_bifrost_analysis::analyzer::resolution::SemanticId,
        reader: &dyn brokk_bifrost_analysis::analyzer::resolution::fact_source::DeferredBaseReceiverIntentReader,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::resolution::fact_source::DeferredBaseReceiverIntentRead,
    > {
        base_receiver_intent::intent(slot, reader, cancellation)
    }

    fn requires_selected_nominal_parent_kind(&self) -> bool {
        true
    }

    fn selected_implicit_root_rules(
        &self,
    ) -> Option<&'static brokk_bifrost_core::analyzer::capabilities::ImplicitInterfaceMembers> {
        // The shared scheduler admits nominal defaults now. Interface lookup
        // remains explicitly Open until its constrained selected-inventory
        // view is implemented; it must not synthesize Java declarations.
        static RULES: brokk_bifrost_core::analyzer::capabilities::ImplicitInterfaceMembers =
            brokk_bifrost_core::analyzer::capabilities::ImplicitInterfaceMembers {
                owner: "System.Object",
                simple_name: "Object",
                methods: None,
                declaration: None,
            };
        Some(&RULES)
    }

    fn certifies_reference_inventory(&self, producer_epoch: &str) -> bool {
        // The fail-closed enumeration (#12013) exists only in the native-facts producer.
        // When native C# becomes the production producer (#7314 M11), this follows its epoch.
        producer_epoch
            == brokk_bifrost_analysis::analyzer::store::resolution::csharp_trial_bundle_epoch()
    }

    // C# native demand is a trial; without test-support the trait default
    // (no installer) keeps C# on the plain operation.
    #[cfg(any(test, feature = "test-support"))]
    fn demand_installer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::language_support::NativeDemandInstaller>
    {
        brokk_bifrost_analysis::analyzer::store::store_backend().csharp_demand_installer()
    }

    fn precedence_rules(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::resolution::precedence::PrecedenceRules
    {
        brokk_bifrost_analysis::analyzer::resolution::precedence::CSHARP_PRECEDENCE_RULES
    }

    /// MSBuild project, props and targets files decide compilation membership,
    /// so each revision retains their exact bytes.
    fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
        dependency_evidence::is_nuget_evidence_input(path)
            || path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    ["csproj", "props", "targets"]
                        .iter()
                        .any(|expected| extension.eq_ignore_ascii_case(expected))
                })
    }

    fn selected_dependency_file_evidence(
        &self,
        _root: &std::path::Path,
        selected: &[(
            ProjectFile,
            brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot,
            Option<bool>,
        )],
        limits: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidenceLimits,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::DependencyFileEvidence {
        let pairs = selected
            .iter()
            .map(|(file, source, _)| (file.clone(), source.clone()))
            .collect::<Vec<_>>();
        let presence = selected
            .iter()
            .map(|(_, _, present)| *present)
            .collect::<Vec<_>>();
        dependency_evidence::csharp_selected_dependency_file_evidence(&pairs, &presence, limits)
    }

    fn retains_absent_configuration_input(&self, path: &std::path::Path) -> bool {
        // Restore paths are probed before restore. Empty retained bytes encode
        // the absent/empty (unrestored) state until restore changes their OIDs.
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                matches!(
                    name,
                    "Directory.Build.props"
                        | "Directory.Build.targets"
                        | "Directory.Packages.props"
                ) || name == "project.assets.json"
                    || name.ends_with(".nuget.g.props")
                    || name.ends_with(".nuget.g.targets")
            })
    }

    fn include_native_metadata_paths(
        &self,
        project: &dyn Project,
        files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
    ) -> std::io::Result<()> {
        compilation::capture_ancestor_configuration_paths(project, files, inputs)?;
        Ok(())
    }

    fn configuration_paths_from_retained_inputs(
        &self,
        inputs: &[brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput],
    ) -> Vec<std::path::PathBuf> {
        compilation::restore_paths_from_retained_inputs(inputs)
    }

    fn csharp_compilation_facts(
        &self,
        inputs: &[brokk_bifrost_analysis::analyzer::store::csharp_compilation::CSharpConfigurationInput],
    ) -> Option<brokk_bifrost_analysis::analyzer::store::csharp_compilation::CSharpCompilationFacts>
    {
        Some(compilation::compilation_facts(inputs))
    }
}

#[cfg(test)]
mod dead_code_cache_tests {

    use crate::analyzer::csharp::*;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges;

    #[test]
    fn reconstructed_mask_disagreement_makes_syntax_unreadable() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Only.cs", "class Only {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let snapshot = analyzer.inner.selected_workspace_snapshots()["csharp"].clone();
        let changed = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.store_context.store.as_ref(),
        )
        .execute_selection_publication(move |conn| {
            conn.execute(
                "UPDATE workspace_file_versions SET decision_digest = zeroblob(32), assignment_digest = zeroblob(32)
                     WHERE file_version_id IN (SELECT file_version_id FROM workspace_file_versions
                     WHERE workspace_id = ?1 AND lang = 'csharp' AND rel_path = 'Only.cs')",
                [snapshot.workspace_id.as_str()],
            )
        })
        .unwrap();
        assert_eq!(changed, 1);
        let file = ProjectFile::new(fixture.project().root(), "Only.cs");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert!(
            analyzer
                .inner
                .prepared_syntax(scope.token(), &file)
                .is_none()
        );
        let reason = scope
            .read_completion()
            .expect_err("persisted disagreement must make the caller incomplete");
        assert!(
            format!("{reason:?}").contains("disagrees with reconstructed mask"),
            "{reason:?}"
        );
    }

    #[test]
    fn missing_decision_before_first_count_makes_workspace_lookup_incomplete() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Only.cs", "namespace Corrupt { public class Only {} }")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let snapshot = analyzer.inner.selected_workspace_snapshots()["csharp"].clone();
        let key = (snapshot.workspace_id.clone(), snapshot.generation);
        assert!(
            !adapter::MISSING_DECISION_COUNTS.contains_key(&key),
            "count must be cold"
        );
        let workspace = snapshot.workspace_id.clone();
        let deleted = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.store_context.store.as_ref(),
        )
        .execute_selection_publication(move |conn| {
            conn.execute(
                "UPDATE workspace_file_versions SET decision_digest = NULL, assignment_digest = NULL WHERE file_version_id IN
                (SELECT file_version_id FROM workspace_file_versions WHERE workspace_id = ?1
                 AND lang = 'csharp' AND rel_path = 'Only.cs')",
                [workspace.as_str()],
            )
        })
        .unwrap();
        assert_eq!(deleted, 1);
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let _answer = analyzer.search_definitions("Only", true);
        scope
            .read_completion()
            .expect_err("lookup must be incomplete");
        let entry_error = scope
            .store_error()
            .expect("the entry-time decision census records a store error");
        assert!(
            format!("{entry_error:?}").contains("1 source versions without decisions"),
            "{entry_error:?}"
        );
    }

    #[test]
    fn unreadable_decision_withholds_file_facts_instead_of_proving_absence() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file(
                "Only.cs",
                "namespace Unreadable { public class Only { public void Work() {} } }",
            )
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let unit = analyzer
            .search_definitions("Only", true)
            .into_iter()
            .next()
            .expect("published class");
        assert!(
            !analyzer
                .inner
                .direct_children_limited(&unit, 10)
                .rows
                .is_empty()
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let snapshot = analyzer.inner.selected_workspace_snapshots()["csharp"].clone();
        let deleted = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.store_context.store.as_ref(),
        )
        .execute_selection_publication(move |conn| {
            conn.execute(
                "UPDATE workspace_file_versions SET decision_digest = NULL, assignment_digest = NULL WHERE file_version_id IN
                (SELECT file_version_id FROM workspace_file_versions WHERE workspace_id = ?1
                 AND lang = 'csharp' AND rel_path = 'Only.cs')",
                [snapshot.workspace_id.as_str()],
            )
        })
        .unwrap();
        assert_eq!(deleted, 1);
        assert_eq!(analyzer.selected_parse_variant(unit.source()), None);
        let answer = analyzer.inner.direct_children_limited(&unit, 10);
        assert!(
            !answer.complete,
            "unreadable file must not prove an empty child set"
        );
        assert!(
            answer.rows.is_empty(),
            "unreadable file must not provide facts"
        );
        let reason = scope
            .read_completion()
            .expect_err("caller must report incompleteness");
        assert!(
            format!("{reason:?}").contains("no selected decision"),
            "{reason:?}"
        );
    }

    #[test]
    fn unavailable_path_does_not_hide_other_analyzed_files() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Only.cs", "class Only {}")
            .file("Good.cs", "class Good {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(analyzer.inner.analyzed_live_files().len(), 2);
            assert!(scope.read_completion().is_ok());
        }
        let snapshot = analyzer.inner.selected_workspace_snapshots()["csharp"].clone();
        let deleted = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.store_context.store.as_ref(),
        )
        .execute_selection_publication(move |conn| {
            conn.execute(
                "DELETE FROM workspace_file_versions WHERE workspace_id = ?1
                AND lang = 'csharp' AND input_kind = 'source' AND rel_path = 'Only.cs'
                AND valid_until IS NULL",
                [snapshot.workspace_id.as_str()],
            )
        })
        .unwrap();
        assert_eq!(deleted, 1);
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let files = analyzer.inner.analyzed_live_files();
        assert!(
            files
                .iter()
                .any(|file| file.rel_path() == std::path::Path::new("Good.cs")),
            "{files:?}"
        );
        assert!(
            !files
                .iter()
                .any(|file| file.rel_path() == std::path::Path::new("Only.cs")),
            "{files:?}"
        );
        assert!(
            scope.read_completion().is_err(),
            "unreadable path cannot prove absence"
        );
    }

    #[test]
    fn stale_refusal_does_not_authorize_unindexed_source() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Only.cs", format!("//{}\n", "x".repeat(1_100_000)))
            .file("Good.cs", "class Good {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let file = fixture.file("Only.cs");
        let snapshot = analyzer.inner.selected_workspace_snapshots()["csharp"].clone();
        let refusals = analyzer
            .inner
            .store_context
            .store
            .csharp_selected_refusal_paths(&snapshot)
            .expect("selected refusal rows");
        let original_oid = fixture
            .project()
            .read_source_snapshot(&file)
            .expect("original source")
            .oid();
        assert_eq!(refusals.get("Only.cs"), Some(&original_oid));

        {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(analyzer.selected_parse_variant(&file), None);
            assert!(scope.read_completion().is_ok());
        }

        file.write("class Only { public void Changed() {} }")
            .expect("change refused source bytes");
        assert_ne!(
            fixture
                .project()
                .read_source_snapshot(&file)
                .expect("changed source")
                .oid(),
            original_oid
        );
        assert_eq!(
            analyzer.inner.selected_workspace_snapshots()["csharp"],
            snapshot,
            "the selected snapshot stays fixed across the disk edit"
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert_eq!(analyzer.selected_parse_variant(&file), None);
        assert!(
            scope.read_completion().is_err(),
            "a refusal for old bytes cannot authorize missing source facts"
        );
    }

    #[test]
    fn update_all_update_and_project_clone_start_with_empty_dead_code_caches() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let key: Arc<[String]> = vec!["A".to_string()].into();
        analyzer
            .memo_caches
            .dead_code_usage_edges
            .read(
                &memo_attribution(&analyzer),
                |cache| cache,
                |_| AuthorityInputs::Unnamed,
            )
            .insert(key.clone(), Arc::new(UsageEdges::default()));

        brokk_bifrost_analysis::analyzer::test_support::assert_dead_code_cache_reset_after_update_paths(
            &analyzer,
            &key,
            |analyzer| analyzer.memo_caches.dead_code_usage_edges.read(&memo_attribution(analyzer), |cache| cache, |_| AuthorityInputs::Unnamed),
            |analyzer| analyzer.update(&std::collections::BTreeSet::new()),
            |analyzer| analyzer.update_all(),
            |analyzer| analyzer.clone_with_project(fixture.project_dyn()),
        );
    }
}

#[cfg(test)]
mod package_inventory_gate_tests {

    use crate::analyzer::csharp::*;

    use crate::inline_project::InlineTestProject;

    #[test]
    fn csharp_using_namespace_reads_follow_file_and_global_directives() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        use brokk_bifrost_csharp::graph::membership_scope::MembershipScopedSource;
        use brokk_bifrost_csharp::graph_support::CSharpSource;

        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file(
                "GlobalUsings.cs",
                "global using Zeta; global using Alpha; global using static Helpers.Tools;",
            )
            .file(
                "Helpers/Tools.cs",
                "namespace Helpers { public class Tools {} }",
            )
            .file(
                "Beta/Types.cs",
                "namespace Beta { public class BetaType {} }",
            )
            .file(
                "Consumer.cs",
                "using Beta; namespace App; class Consumer { BetaType value; }",
            )
            .file(
                "Alpha/Types.cs",
                "namespace Alpha { public class AlphaType {} }",
            )
            .file(
                "Zeta/Types.cs",
                "namespace Zeta { public class ZetaType {} }",
            )
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let file = fixture.file("Consumer.cs");
        let source = MembershipScopedSource::new(&analyzer, &file);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();

        let mut namespaces = source.using_namespaces_of(&file);
        namespaces.sort();
        assert_eq!(namespaces, vec!["Alpha", "Beta", "Zeta"]);
        let limited = source.using_namespaces_of_limited(&file, 32, &mut || true);
        assert!(limited.complete, "complete file using query: {limited:?}");
        let mut limited_namespaces = limited.rows;
        limited_namespaces.sort();
        assert_eq!(limited_namespaces, vec!["Alpha", "Beta", "Zeta"]);
        assert_eq!(source.file_using_namespaces_of(token, &file), vec!["Beta"]);
        assert_eq!(
            source.sorted_global_using_namespaces(),
            vec!["Alpha", "Zeta"]
        );
        assert_eq!(
            source.global_static_using_type_names().as_slice(),
            &["Helpers.Tools".to_owned()]
        );
    }
}

#[cfg(test)]
mod native_producer_tests {
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn csharp_trial_cold_index_publishes_resolution_rows() {
        const CHILD: &str = "BIFROST_CSHARP_COLD_INDEX_CHILD";
        if std::env::var_os(CHILD).is_none() {
            for trial in [false, true] {
                let mut command = std::process::Command::new(std::env::current_exe().unwrap());
                command.args(["--exact", "analyzer::csharp::native_producer_tests::csharp_trial_cold_index_publishes_resolution_rows", "--nocapture"])
                    .env(CHILD, "1").env_remove("BIFROST_TRIAL_NATIVE_CSHARP");
                if trial {
                    command.env("BIFROST_TRIAL_NATIVE_CSHARP", "");
                }
                let output = command.output().unwrap();
                assert!(output.status.success(), "trial={trial}: {output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                    "child must run: {output:?}"
                );
            }
            return;
        }
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
            TreeSitterAnalyzer, store_context_from_store,
        };
        use brokk_bifrost_core::analyzer::Language;
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "namespace Demo { class A { B field; } }")
            .file("B.cs", "namespace Demo { class B {} }")
            .build();
        let project = fixture.project_dyn();
        let expected = project.analyzable_files(Language::CSharp).unwrap().len();
        assert_eq!(expected, 2);
        let directory = tempfile::tempdir().unwrap();
        let store = brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(
            &directory.path().join("cold.db"),
        )
        .unwrap();
        let context = store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
        let store = context.store.clone();
        let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
            project,
            super::adapter::CSharpAdapter,
            Default::default(),
            context,
            None,
        )
        .unwrap();
        {
            let sql =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                    .read_conn()
                    .unwrap();
            let cold: usize = sql
                .query_row(
                    "SELECT count(*) FROM resolution_fragment_interiors",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(cold, 0, "cold C# indexing defers resolution");
        }
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let outcome =
            brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer::ensure_resolution_for_tool(
                &analyzer,
                &cancellation,
                &cancellation,
            )
            .unwrap();
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
        let sql = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .read_conn()
            .unwrap();
        let indexed: usize = sql
            .query_row(
                "SELECT count(*) FROM blobs WHERE lang='csharp'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(indexed, expected, "prove cold indexing ran");
        let published: usize = sql.query_row("SELECT count(DISTINCT fact.blob_id) FROM resolution_sites fact JOIN blobs ON blobs.id=fact.blob_id WHERE blobs.lang='csharp'", [], |row| row.get(0)).unwrap();
        assert_eq!(
            published,
            if std::env::var_os("BIFROST_TRIAL_NATIVE_CSHARP").is_some() {
                expected
            } else {
                0
            }
        );
        let bridged: usize = sql.query_row(
            "SELECT count(*) FROM source_native_declaration_bridges native JOIN source_declaration_units unit ON unit.blob_id=native.blob_id AND unit.declaration_id=native.declaration_id JOIN blobs ON blobs.id=native.blob_id WHERE blobs.lang='csharp'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(
            bridged,
            if std::env::var_os("BIFROST_TRIAL_NATIVE_CSHARP").is_some() {
                3
            } else {
                0
            },
            "two classes and a field must share extractor declaration identities"
        );
    }
}

#[cfg(test)]
mod lexical_pattern_tests {
    use brokk_bifrost_analysis::analyzer::lexical_definitions::{
        LexicalBindingResolution, resolve_lexical_binding,
    };
    use brokk_bifrost_analysis::analyzer::{DeclarationKind, Language};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#7369: a C# pattern variable in a local initializer resolved to a same-named field")]
    fn pattern_binding_in_local_initializer_shadows_field() {
        let source = "class C { object other; bool Test(object obj) { bool matched = obj is C other && Use(other); return matched; } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let start = source.find("Use(other)").unwrap() + "Use(".len();
        let binding = resolve_lexical_binding(
            Language::CSharp,
            tree.root_node(),
            source,
            start,
            start + "other".len(),
            "other",
        );
        let Some(LexicalBindingResolution::OtherLocal(binding)) = binding else {
            panic!("missing initializer pattern binding: {binding:?}");
        };
        assert_eq!(binding.kind, DeclarationKind::PatternVariable);
        assert_eq!(
            &source[binding.declaration_range.start_byte..binding.declaration_range.end_byte],
            "C other"
        );
    }

    #[test]
    #[hardwon("#7369: pattern binders were absent from expression and switch lexical scopes")]
    fn pattern_bindings_follow_expression_and_switch_scopes() {
        for (body, declaration) in [
            ("=> obj is C other && Use(other);", Some("C other")),
            ("=> obj is C {} other && Use(other);", Some("C {} other")),
            ("=> obj is var other && Use(other);", Some("var other")),
            ("=> obj is [var other] && Use(other);", Some("var other")),
            (
                "=> obj is (var first, var other) && Use(other);",
                Some("var other"),
            ),
            (
                "=> obj switch { C other => Use(other), _ => false };",
                Some("C other"),
            ),
            (
                "{ switch (obj) { case C other: return Use(other); default: return false; } }",
                Some("C other"),
            ),
            ("=> obj switch { C other => true, _ => Use(other) };", None),
            ("{ { if (obj is C other) {} } return Use(other); }", None),
            (
                "{ bool Inner(object arg) => arg is C other; return Use(other); }",
                None,
            ),
            (
                "{ System.Func<object, bool> f = value => value is C other && Use(other); }",
                Some("C other"),
            ),
            ("=> Use(other);", None),
        ] {
            let source = format!("class C {{ bool Eq(object obj) {body} }}");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(
                !tree.root_node().has_error(),
                "{source}: {}",
                tree.root_node().to_sexp()
            );
            let start = source.find("Use(other)").unwrap() + "Use(".len();
            let binding = resolve_lexical_binding(
                Language::CSharp,
                tree.root_node(),
                &source,
                start,
                start + "other".len(),
                "other",
            );
            let Some(declaration) = declaration else {
                assert_eq!(binding, None, "{source}");
                continue;
            };
            let Some(LexicalBindingResolution::OtherLocal(binding)) = binding else {
                panic!("{source}: missing pattern binding: {binding:?}");
            };
            assert_eq!(binding.kind, DeclarationKind::PatternVariable, "{source}");
            assert_eq!(
                &source[binding.name_range.start_byte..binding.name_range.end_byte],
                "other"
            );
            assert_eq!(
                &source[binding.declaration_range.start_byte..binding.declaration_range.end_byte],
                declaration,
                "{source}"
            );
        }
    }
}

#[cfg(test)]
mod limited_global_static_gap_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#8826: the limited static-using fill retained a gap batch and later readers lost the gap"
    )]
    fn limited_static_using_replays_gap_on_each_request() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file(
                "GlobalUsings.cs",
                "global using static Helpers.Tools; namespace Helpers { class Tools {} }",
            )
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let batch = analyzer.global_static_using_type_names_limited(64, || {
                analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "stable import evidence gap".into(),
                ));
                true
            });
            assert!(batch.complete, "{batch:?}");
            assert!(
                scope.read_completion().is_err(),
                "gap must survive every read"
            );
        }
    }
}

#[cfg(test)]
mod global_using_enumeration_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, ReadKey, capture_query_reads};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#9019: an incomplete class index was rebuilt for every package")]
    fn incomplete_package_class_index_replays_across_packages() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "namespace A { public class One {} }")
            .file("B.cs", "namespace B { public class Two {} }")
            .file(
                "Conditional.cs",
                "#if UNKNOWN\nclass Hidden {}\n#else\nclass Visible {}\n#endif\n",
            )
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let cold = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let expected = analyzer.inner.class_declarations_in_package("B");
        let reasons = cold.captured_read_incompleteness();
        assert!(format!("{reasons:?}").contains("csharp_conditional_branch_unseen"));
        assert!(expected.iter().any(|unit| unit.identifier() == "Two"));
        drop(cold);
        let request = AnalyzerQueryScope::new(&analyzer);
        let baseline = analyzer.inner.package_declaration_scan_count_for_test();
        let a = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let first = analyzer.inner.class_declarations_in_package("A");
        assert!(first.iter().any(|unit| unit.identifier() == "One"));
        drop(a);
        let b = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let (actual, reads) = capture_query_reads(&analyzer, || {
            analyzer.inner.class_declarations_in_package("B")
        });
        assert_eq!(actual, expected);
        assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::Scope { languages, .. } if languages.contains(&Language::CSharp))));
        assert_eq!(b.captured_read_incompleteness(), reasons);
        for i in 0..32 {
            analyzer
                .inner
                .class_declarations_in_package(&format!("Missing{i}"));
        }
        assert_eq!(
            analyzer.inner.package_declaration_scan_count_for_test() - baseline,
            1
        );
        drop(b);
        drop(request);
    }

    #[test]
    fn overlapping_incomplete_package_requests_share_fill_until_all_close() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "namespace A { public class One {} }")
            .file(
                "Conditional.cs",
                "#if UNKNOWN\nclass Hidden {}\n#else\nclass Visible {}\n#endif\n",
            )
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let cold = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let expected = analyzer.inner.class_declarations_in_package("A");
        let expected_reasons = cold.captured_read_incompleteness();
        assert!(format!("{expected_reasons:?}").contains("csharp_conditional_branch_unseen"));
        drop(cold);
        let barrier = std::sync::Barrier::new(2);
        let baseline = analyzer.inner.package_declaration_scan_count_for_test();
        // Every worker reaches both barriers even if its own work panics: the
        // panic is caught, the peer is released, and the panic is resumed after
        // the second barrier so the join reports it instead of hanging. Nothing
        // is asserted until both workers have joined.
        let observed = std::thread::scope(|threads| {
            let workers: Vec<_> = (0..2)
                .map(|_| {
                    threads.spawn(|| {
                        let request =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                AnalyzerQueryScope::capturing_read_incompleteness(&analyzer)
                            }));
                        barrier.wait();
                        let observed =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                let request = request
                                    .as_ref()
                                    .unwrap_or_else(|_| panic!("query scope creation panicked"));
                                (
                                    analyzer.inner.class_declarations_in_package("A"),
                                    request.captured_read_incompleteness(),
                                )
                            }));
                        barrier.wait();
                        match (request, observed) {
                            (Ok(_request), Ok(observed)) => observed,
                            (Err(panic), _) | (_, Err(panic)) => std::panic::resume_unwind(panic),
                        }
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("worker panicked"))
                .collect::<Vec<_>>()
        });
        for (units, reasons) in observed {
            assert_eq!(units, expected);
            assert_eq!(reasons, expected_reasons);
        }
        assert_eq!(
            analyzer.inner.package_declaration_scan_count_for_test() - baseline,
            1
        );
        let next = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert_eq!(analyzer.inner.class_declarations_in_package("A"), expected);
        assert_eq!(next.captured_read_incompleteness(), expected_reasons);
        assert_eq!(
            analyzer.inner.package_declaration_scan_count_for_test() - baseline,
            2
        );
    }

    #[test]
    fn edited_package_is_read_from_new_analyzer() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "namespace A { public class One {} }")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let first = AnalyzerQueryScope::new(&analyzer);
        assert!(
            analyzer
                .inner
                .class_declarations_in_package("A")
                .iter()
                .any(|unit| unit.identifier() == "One")
        );
        std::fs::write(
            fixture.root().join("A.cs"),
            "namespace A { public class Two {} }",
        )
        .unwrap();
        let updated = analyzer.update(&std::collections::BTreeSet::from([fixture.file("A.cs")]));
        let next = AnalyzerQueryScope::new(&updated);
        let units = updated.inner.class_declarations_in_package("A");
        assert!(units.iter().any(|unit| unit.identifier() == "Two"));
        assert!(!units.iter().any(|unit| unit.identifier() == "One"));
        assert_eq!(updated.inner.package_declaration_scan_count_for_test(), 1);
        drop(next);
        drop(first);
    }

    #[test]
    #[hardwon(
        "#8826: the undecided-#if obligation made the global-using memos rebuild on every type resolution"
    )]
    fn global_using_content_gap_is_retained_and_replayed() {
        use brokk_bifrost_csharp::graph_support::CSharpSource;

        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file(
                "GlobalUsings.cs",
                "global using Lib; global using Alias = Lib.Service;",
            )
            .file(
                "Lib/Service.cs",
                "namespace Lib { public class Service {} }",
            )
            .file(
                "Conditional.cs",
                "#if UNKNOWN\nclass Hidden {}\n#else\nclass Visible {}\n#endif\n",
            )
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let mut first = None;
        let mut first_reasons = None;
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let namespaces = analyzer.global_using_namespaces(scope.token());
            let aliases = analyzer.global_using_aliases(scope.token());
            let sorted = CSharpSource::sorted_global_using_namespaces(&analyzer);
            let reasons = scope.captured_read_incompleteness();
            assert!(
                format!("{reasons:?}").contains("csharp_conditional_branch_unseen"),
                "{reasons:?}"
            );
            assert!(sorted.contains(&"Lib".to_owned()));
            if let Some(prior_reasons) = &first_reasons {
                assert_eq!(&reasons, prior_reasons);
            } else {
                first_reasons = Some(reasons);
            }
            if let Some((prior_namespaces, prior_aliases)) = &first {
                assert!(Arc::ptr_eq(prior_namespaces, &namespaces));
                assert!(Arc::ptr_eq(prior_aliases, &aliases));
            } else {
                first = Some((namespaces, aliases));
            }
        }
        assert_eq!(
            analyzer
                .memo_caches
                .global_using_build_counts
                .each_ref()
                .map(|count| count.load(std::sync::atomic::Ordering::Relaxed)),
            [1, 1, 1]
        );
        let full = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let _ = analyzer.global_using_namespaces(full.token());
        let full_reasons = full.captured_read_incompleteness();
        let limited = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let batch = analyzer.global_using_namespaces_limited(100, || true);
        assert!(batch.complete, "{batch:?}");
        assert_eq!(limited.captured_read_incompleteness(), full_reasons);
        let cut = analyzer.global_using_namespaces_limited(0, || true);
        assert!(!cut.complete);
        let cancelled_scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let cancelled = analyzer.global_using_namespaces_limited(100, || {
            analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
            false
        });
        assert!(!cancelled.complete);
        assert!(
            cancelled_scope
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::Cancelled)
        );
    }

    #[test]
    fn separate_cold_global_using_fills_each_census_the_selected_sources() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Globals.cs", "global using N; global using A = N.T;")
            .file("Type.cs", "namespace N { class T {} }")
            .file(
                "Conditional.cs",
                "#if UNKNOWN\nclass Hidden {}\n#else\nclass Visible {}\n#endif\n",
            )
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let outer = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let before = analyzer.inner.csharp_certificate_census_count_for_test();
        let namespaces = analyzer.global_using_namespaces(outer.token());
        assert!(namespaces.contains("N"));
        assert_eq!(
            analyzer.inner.csharp_certificate_census_count_for_test(),
            before + 1,
            "first fill must census inside its own capture"
        );
        let aliases = analyzer.global_using_aliases(outer.token());
        assert_eq!(aliases.get("A").map(String::as_str), Some("N.T"));
        assert_eq!(
            analyzer.inner.csharp_certificate_census_count_for_test(),
            before + 2,
            "the inherited request domain must not supply the second fill's certificate"
        );
    }

    #[test]
    #[hardwon(
        "#19358: transient C# publication rehashed a captured blob after a lossy source collision"
    )]
    fn transient_reparse_keeps_captured_oid_when_lossy_text_collides() {
        use brokk_bifrost_core::gitblob::BlobKey;
        let raw = b"// \xff\n#if UNKNOWN\nclass Hidden {}\n#endif\nclass Visible {}\n";
        let source = String::from_utf8_lossy(raw).into_owned();
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Collision.cs", &source)
            .build();
        let file = fixture.file("Collision.cs");
        let captured = fixture.project().read_source_snapshot(&file).unwrap().oid();
        std::fs::write(file.abs_path(), raw).unwrap();
        let selected = fixture.project().read_source_snapshot(&file).unwrap().oid();
        assert_ne!(captured, selected);
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        assert_eq!(
            analyzer.inner.content_oid_of(&file, &source),
            Some(selected)
        );
        let variant = analyzer.selected_parse_variant(&file).unwrap();
        let state = analyzer
            .inner
            .parse_and_store_transient_for_test(&file, captured, source.clone())
            .expect("transient reparse ran");
        assert_eq!(state.source, source);
        let key = BlobKey {
            oid: captured,
            lang: "csharp".to_owned(),
            variant,
        };
        let generations = [(
            "csharp".to_owned(),
            analyzer.inner.language_generation("csharp").unwrap(),
        )]
        .into_iter()
        .collect();
        let present = analyzer
            .inner
            .analyzer_store()
            .parsed_blob_keys_at_generations(std::slice::from_ref(&key), &generations)
            .unwrap();
        assert!(present.contains(&key), "captured blob must be published");
    }

    #[test]
    fn certified_file_and_scope_reasons_ignore_transient_parse_history() {
        let source = "#if UNKNOWN\nclass Hidden {}\n#else\nclass Visible {}\n#endif\n";
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Conditional.cs", source)
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let file = fixture.file("Conditional.cs");
        let oid = fixture.project().read_source_snapshot(&file).unwrap().oid();
        let variant = analyzer.selected_parse_variant(&file).unwrap();
        let observe = |parse_first| {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            if parse_first {
                analyzer.inner.path_parse_for_source(&file, source).unwrap();
            }
            let key = analyzer.inner.file_read_key(&file, oid, variant);
            analyzer.inner.record_read_key(key);
            analyzer
                .inner
                .record_read_key(analyzer.inner.scope_read_key());
            scope.captured_read_incompleteness()
        };
        let published_only = observe(false);
        let with_transient_parse = observe(true);
        assert_eq!(published_only, with_transient_parse);
        assert!(!published_only.is_empty(), "file and scope report a gap");
    }

    #[test]
    fn certified_scope_reason_uses_canonical_path_across_produced_histories() {
        let a = "#if UNKNOWN_A\nclass HiddenA {}\n#else\nclass VisibleA {}\n#endif\n";
        let b = "#if UNKNOWN_B\nclass HiddenB {}\n#else\nclass VisibleB {}\n#endif\n";
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", a)
            .file("B.cs", b)
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let observe = |parse_b_first| {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            if parse_b_first {
                analyzer
                    .inner
                    .path_parse_for_source(&fixture.file("B.cs"), b)
                    .unwrap();
            }
            analyzer
                .inner
                .record_read_key(analyzer.inner.scope_read_key());
            scope.captured_read_incompleteness()
        };
        let published_only = observe(false);
        let with_produced_b = observe(true);
        assert_eq!(published_only, with_produced_b);
        assert!(
            format!("{published_only:?}").contains("A.cs"),
            "{published_only:?}"
        );
    }

    #[test]
    fn oversized_scope_gaps_keep_each_file_path() {
        let symbol = "X".repeat(5000);
        let source =
            format!("#if {symbol}\nclass Hidden {{}}\n#else\nclass Visible {{}}\n#endif\n");
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", &source)
            .file("B.cs", &source)
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        analyzer.inner.record_csharp_unseen_branch_obligation(None);
        let reasons = scope.captured_read_incompleteness();
        let gaps: Vec<_> = reasons
            .iter()
            .map(|reason| format!("{reason:?}"))
            .filter(|reason| reason.contains("conditional chains incomplete"))
            .collect();
        assert_eq!(gaps.len(), 2, "{gaps:?}");
        assert!(gaps.iter().any(|gap| gap.contains("A.cs")), "{gaps:?}");
        assert!(gaps.iter().any(|gap| gap.contains("B.cs")), "{gaps:?}");
    }

    #[test]
    #[hardwon("#16461: uncertified C# scope reads named only one undecided file")]
    fn missing_selected_decision_refuses_gap_fill_retention() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Globals.cs", "global using N;")
            .file("Plain.cs", "namespace N { class T {} }")
            .file(
                "Conditional.cs",
                "#if UNKNOWN\nclass Hidden {}\n#else\nclass Visible {}\n#endif\n",
            )
            .file(
                "Other.cs",
                "#if OTHER_UNKNOWN\nclass OtherHidden {}\n#else\nclass OtherVisible {}\n#endif\n",
            )
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let snapshot = analyzer.inner.selected_workspace_snapshots()["csharp"].clone();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.store_context.store.as_ref(),
        )
        .execute_selection_publication(move |conn| {
            conn.execute(
                "UPDATE workspace_file_versions SET decision_digest = NULL, assignment_digest = NULL WHERE file_version_id IN
                     (SELECT file_version_id FROM workspace_file_versions WHERE workspace_id = ?1
                      AND lang = 'csharp' AND rel_path = 'Plain.cs')",
                [snapshot.workspace_id.as_str()],
            )
        })
        .unwrap();
        let cell = brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new();
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (_, reads) = capture_query_reads(&analyzer, || {
                brokk_bifrost_analysis::analyzer::common::replayable_query_cache_cell(
                    &analyzer,
                    &cell,
                    || {
                        analyzer
                            .inner
                            .record_read_key(analyzer.inner.scope_read_key());
                        Arc::new(())
                    },
                )
            });
            let reasons = format!("{:?}", scope.captured_read_incompleteness());
            assert!(
                reasons.contains("csharp_conditional_branch_unseen"),
                "{reasons}"
            );
            assert!(reasons.contains("Conditional.cs"), "{reasons}");
            assert!(reasons.contains("Other.cs"), "{reasons}");
            assert!(reads.execution_dependences() > 0);
            assert!(cell.get().is_none());
        }
    }

    #[test]
    #[hardwon("#16461: empty uncertified C# scope needlessly refused retained fills")]
    fn empty_uncertified_scope_does_not_refuse_gap_fill() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Plain.cs", "class Plain {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let snapshot = analyzer.inner.selected_workspace_snapshots()["csharp"].clone();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let (_, reads) = capture_query_reads(&analyzer, || {
            let undecided = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner.store_context.store.as_ref(),
            )
            .execute_selection_publication(move |conn| {
                conn.execute(
                    "UPDATE workspace_file_versions SET decision_digest = NULL, assignment_digest = NULL
                     WHERE workspace_id = ?1 AND lang = 'csharp' AND rel_path = 'Plain.cs'",
                    [snapshot.workspace_id.as_str()],
                )
            })
            .unwrap();
            assert_eq!(undecided, 1, "Plain.cs must lose its parse decision");
            analyzer.inner.record_csharp_unseen_branch_obligation(None);
        });
        let reasons = format!("{:?}", scope.captured_read_incompleteness());
        assert!(
            !reasons.contains("csharp_conditional_branch_unseen"),
            "{reasons}"
        );
        assert_eq!(reads.execution_dependences(), 0, "{reasons}");
    }

    fn observed<T>(
        analyzer: &CSharpAnalyzer,
        run: impl FnOnce() -> T,
    ) -> (T, Vec<ReadKey>, Vec<QueryReadIncomplete>) {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let (value, reads) = capture_query_reads(analyzer, run);
        (
            value,
            reads.keys().to_vec(),
            scope.captured_read_incompleteness(),
        )
    }

    #[test]
    fn limited_global_using_misses_never_seed_full_cells() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;

        let fixture = AnalyzerFixture::new_for_language(
            Language::CSharp,
            &[(
                "Globals.cs",
                "global using Alpha; global using X = Demo.Type; global using static Demo.Tools;",
            )],
        );
        let analyzer =
            resolve_analyzer::<CSharpAnalyzer>(fixture.analyzer.analyzer()).expect("C# analyzer");
        let namespaces = analyzer.global_using_namespaces_limited(100, || true);
        let aliases = analyzer.global_using_aliases_limited(100, || true);
        let statics = analyzer.global_static_using_type_names_limited(100, || true);
        assert!(namespaces.complete, "{namespaces:?}");
        assert!(aliases.complete, "{aliases:?}");
        assert!(statics.complete, "{statics:?}");
        assert!(analyzer.memo_caches.global_using_namespaces.read(
            &memo_attribution(analyzer),
            |cell| cell.get().is_none(),
            |_| AuthorityInputs::SourceOf(&[Language::CSharp])
        ));
        assert!(analyzer.memo_caches.global_using_aliases.read(
            &memo_attribution(analyzer),
            |cell| cell.get().is_none(),
            |_| AuthorityInputs::SourceOf(&[Language::CSharp])
        ));
        assert!(analyzer.memo_caches.global_static_using_type_names.read(
            &memo_attribution(analyzer),
            |cell| cell.get().is_none(),
            |_| AuthorityInputs::SourceOf(&[Language::CSharp])
        ));

        let gap = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let gap_batch = analyzer.global_using_namespaces_limited(100, || {
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                "limited gap".into(),
            ));
            true
        });
        assert!(gap_batch.complete, "{gap_batch:?}");
        assert!(!gap.captured_read_incompleteness().is_empty());
        assert!(analyzer.memo_caches.global_using_namespaces.read(
            &memo_attribution(analyzer),
            |cell| cell.get().is_none(),
            |_| AuthorityInputs::SourceOf(&[Language::CSharp])
        ));
    }

    #[test]
    #[hardwon("#8826: a limited-first fill polluted the full alias answer")]
    fn limited_first_alias_read_leaves_full_cell_for_the_full_walk() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;

        let owned = (0..16)
            .map(|index| {
                (
                    format!("File{index:02}.cs"),
                    format!(
                        "global using X = N{index:02}.Type; namespace N{index:02} {{ class Type {{}} }}"
                    ),
                )
            })
            .collect::<Vec<_>>();
        let borrowed = owned
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect::<Vec<_>>();
        let fixture = AnalyzerFixture::new_for_language(Language::CSharp, &borrowed);
        let analyzer =
            resolve_analyzer::<CSharpAnalyzer>(fixture.analyzer.analyzer()).expect("C# analyzer");

        let limited = analyzer.global_using_aliases_limited(500, || true);
        assert!(limited.complete, "{limited:?}");
        assert!(
            analyzer.memo_caches.global_using_aliases.read(
                &memo_attribution(analyzer),
                |cell| cell.get().is_none(),
                |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
            ),
            "a limited answer must leave the full cell empty"
        );

        let scope = AnalyzerQueryScope::new(analyzer);
        let full = analyzer.global_using_aliases(scope.token());
        let fresh = graph_support::compute_global_using_aliases(analyzer, scope.token());
        assert!(fresh.contains_key("X"), "fresh full walk lost alias X");
        assert_eq!(**full, fresh);
    }

    #[test]
    fn full_global_using_cell_hit_projects_without_replaying_file_reads() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;

        let fixture = AnalyzerFixture::new_for_language(
            Language::CSharp,
            &[(
                "Globals.cs",
                "global using Alpha; global using Beta; global using X = Demo.Type; global using static Demo.Tools;",
            )],
        );
        let analyzer =
            resolve_analyzer::<CSharpAnalyzer>(fixture.analyzer.analyzer()).expect("C# analyzer");
        let (full, full_keys, full_reasons) = observed(analyzer, || {
            let scope = AnalyzerQueryScope::new(analyzer);
            analyzer.global_using_namespaces(scope.token())
        });
        assert!(analyzer.memo_caches.global_using_namespaces.read(
            &memo_attribution(analyzer),
            |cell| cell.get().is_some(),
            |_| AuthorityInputs::SourceOf(&[Language::CSharp])
        ));
        let (limited, limited_keys, limited_reasons) = observed(analyzer, || {
            analyzer.global_using_namespaces_limited(100, || true)
        });
        assert!(limited.complete, "{limited:?}");
        assert_eq!(limited.rows.into_iter().collect::<HashSet<_>>(), **full);
        assert!(
            full_keys
                .iter()
                .any(|key| matches!(key, ReadKey::File { .. }))
        );
        assert!(!limited_keys.is_empty(), "authority read must be recorded");
        assert!(
            !limited_keys
                .iter()
                .any(|key| matches!(key, ReadKey::File { .. }))
        );
        assert_eq!(limited_reasons, full_reasons);

        let scope = AnalyzerQueryScope::new(analyzer);
        let full_aliases = analyzer.global_using_aliases(scope.token());
        let limited_aliases = analyzer.global_using_aliases_limited(100, || true);
        assert!(limited_aliases.complete, "{limited_aliases:?}");
        assert_eq!(
            limited_aliases.rows.into_iter().collect::<HashMap<_, _>>(),
            **full_aliases
        );
        let full_statics = analyzer.global_static_using_type_names(scope.token());
        let limited_statics = analyzer.global_static_using_type_names_limited(100, || true);
        assert!(limited_statics.complete, "{limited_statics:?}");
        assert_eq!(limited_statics.rows, **full_statics);

        let capped = analyzer.global_using_namespaces_limited(1, || true);
        assert_eq!(capped.inspected, 1);
        assert!(!capped.complete);
        let stopped = analyzer.global_using_namespaces_limited(100, || false);
        assert!(!stopped.complete);
        let cancelled_scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let cancelled = analyzer.global_using_namespaces_limited(100, || {
            analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
            false
        });
        assert!(!cancelled.complete);
        assert!(
            cancelled_scope
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::Cancelled)
        );
        let zero = analyzer.global_using_namespaces_limited(0, || true);
        assert!(!zero.complete);
    }
}

#[cfg(test)]
mod global_using_generation_fence_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#11701: a nested cold fill under a failed enclosing scope skipped its store-generation fence"
    )]
    fn nested_cold_fill_is_fenced_when_only_an_enclosing_scope_failed() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Globals.cs", "global using Alpha;")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let outer = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        // An enclosing retained fill shares the nested fill's cache domain and
        // has already recorded an execution-dependent failure of its own.
        let enclosing = AnalyzerQueryScope::for_retained_fill(&analyzer);
        let failure = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        analyzer.record_query_incomplete(failure.clone());
        let (answer, retained) = analyzer.memo_caches.global_using_namespaces.read(
            &memo_attribution(&analyzer),
            |cell| {
                let answer = brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    &analyzer,
                    cell,
                    || {
                        cache::charge_global_using(
                            &analyzer,
                            cell.budget(),
                            analyzer.fenced_global_using_full(|| {
                                let answer = graph_support::compute_global_using_namespaces(
                                    &analyzer,
                                    enclosing.token(),
                                );
                                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                                    analyzer.inner.analyzer_store().as_ref(),
                                )
                                .ensure_language_epoch_value("csharp", "11701-test-next-generation")
                                .expect("advance C# store generation");
                                answer
                            }),
                        )
                    },
                );
                (answer.value().clone(), cell.get().is_some())
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        );
        assert!(answer.contains("Alpha"));
        assert!(!retained, "stale cold answer must stay request-local");
        drop(enclosing);
        let captured = outer.captured_read_incompleteness();
        assert!(captured.contains(&failure), "{captured:?}");
        assert!(
            captured.iter().any(|reason| {
                matches!(reason, QueryReadIncomplete::StoreFailure(error) if error.is_stale_generation())
            }),
            "{captured:?}"
        );
    }

    #[test]
    fn cold_global_using_fill_rejects_a_generation_flip_after_compute() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Globals.cs", "global using Alpha;")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let (answer, retained) = analyzer.memo_caches.global_using_namespaces.read(
            &memo_attribution(&analyzer),
            |cell| {
                let answer = brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell(
                    &analyzer,
                    cell,
                    || {
                        cache::charge_global_using(
                            &analyzer,
                            cell.budget(),
                            analyzer.fenced_global_using_full(|| {
                                let answer = graph_support::compute_global_using_namespaces(
                                    &analyzer,
                                    scope.token(),
                                );
                                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                                    analyzer.inner.analyzer_store().as_ref(),
                                )
                                .ensure_language_epoch_value("csharp", "8826-test-next-generation")
                                .expect("advance C# store generation");
                                answer
                            }),
                        )
                    },
                );
                (answer.value().clone(), cell.get().is_some())
            },
            |_| AuthorityInputs::SourceOf(&[Language::CSharp]),
        );
        assert!(answer.contains("Alpha"));
        assert!(!retained, "stale cold answer must stay request-local");
        assert!(scope.captured_read_incompleteness().iter().any(|reason| {
            matches!(reason, QueryReadIncomplete::StoreFailure(error) if error.is_stale_generation())
        }));
    }

    #[test]
    fn cut_global_using_scan_keeps_its_stop_when_generation_moves() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("Globals.cs", "global using Alpha;")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let batch = analyzer.global_using_namespaces_limited(100, || {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner.analyzer_store().as_ref(),
            )
            .ensure_language_epoch_value("csharp", "8826-test-cut-generation")
            .expect("advance C# store generation");
            false
        });
        assert!(!batch.complete);
        assert!(!scope.captured_read_incompleteness().iter().any(|reason| {
            matches!(reason, QueryReadIncomplete::StoreFailure(error) if error.is_stale_generation())
        }));
    }
}

#[cfg(test)]
mod complete_external_index_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn partial_external_discovery_miss_is_declared_unindexed() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .build();
        for i in 0..64 {
            let assets = fixture
                .project()
                .root()
                .join(format!("p{i}/obj/project.assets.json"));
            std::fs::create_dir_all(assets.parent().unwrap()).unwrap();
            std::fs::write(assets, r#"{"targets":{},"libraries":{}}"#).unwrap();
        }
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            analyzer.external_boundary_evidence(
                scope.token(),
                &fixture.file("A.cs"),
                "MissingExternal"
            ),
            (BoundaryStatus::ExternalDeclaredUnindexed, None)
        );
    }

    #[test]
    #[hardwon("#7876: a degraded persistent cache fill was reused by a later request")]
    fn failed_external_index_is_not_reused_by_a_later_request() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .build();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let failed = {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let index = brokk_bifrost_analysis::analyzer::common::replayable_query_cache_cell(
                &analyzer,
                &analyzer.external_index,
                || {
                    analyzer.record_query_failure(
                        brokk_bifrost_analysis::analyzer::store::StoreError::new(
                            "injected store failure",
                        ),
                    );
                    Arc::new(CSharpExternalFill::new(
                        Arc::new(CSharpExternalDeclarationIndex::build_for_project(
                            &analyzer.csharp_config,
                            analyzer.inner.project(),
                        )),
                        CSharpExternalInputs {
                            carry: [0; 32],
                            dependency: StableDigest::from_array([0; 32]),
                            artifact: StableDigest::from_array([0; 32]),
                            reusable: false,
                        },
                    ))
                },
            );
            assert!(
                scope.store_error().is_some(),
                "the transient failure really ran"
            );
            assert!(scope.read_completion().is_err());
            assert!(analyzer.retained_external_index().is_none());
            index
        };
        let scope = AnalyzerQueryScope::new(&analyzer);
        let retry = analyzer.external_declaration_index();
        assert!(retry.is_complete());
        assert!(retry.production_diagnostics().is_empty());
        assert!(scope.read_completion().is_ok());
        assert!(!Arc::ptr_eq(failed.value(), &retry));
        assert!(analyzer.retained_external_index().is_some());
        assert!(Arc::ptr_eq(&retry, &analyzer.external_declaration_index()));
    }

    #[test]
    fn metadata_budget_exhaustion_is_not_retained_by_a_later_request() {
        for (row_count, string_len) in [(100_001, 0), (65_537, 1024)] {
            // Test-only PE/CLI containers: one exceeds the metadata row budget;
            // the other repeats a heap string until the decoded-byte budget runs
            // out. No private fixture or injected diagnostic is needed.
            let table_size = 28 + row_count * 8;
            let metadata_size = 52 + table_size + string_len + 2;
            let mut assembly = vec![0u8; 0x300 + metadata_size];
            assembly[..2].copy_from_slice(b"MZ");
            assembly[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            assembly[0x80..0x84].copy_from_slice(b"PE\0\0");
            assembly[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes()); // i386
            assembly[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // one section
            assembly[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
            assembly[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
            assembly[0xb8..0xbc].copy_from_slice(&0x2000u32.to_le_bytes()); // section alignment
            assembly[0xbc..0xc0].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
            assembly[0xf4..0xf8].copy_from_slice(&16u32.to_le_bytes()); // data directories
            assembly[0x168..0x16c].copy_from_slice(&0x2000u32.to_le_bytes()); // CLI RVA
            assembly[0x16c..0x170].copy_from_slice(&72u32.to_le_bytes());
            assembly[0x178..0x180].copy_from_slice(b".text\0\0\0");
            let section_size = (assembly.len() - 0x200) as u32;
            assembly[0x180..0x184].copy_from_slice(&section_size.to_le_bytes());
            assembly[0x184..0x188].copy_from_slice(&0x2000u32.to_le_bytes());
            assembly[0x188..0x18c].copy_from_slice(&section_size.to_le_bytes());
            assembly[0x18c..0x190].copy_from_slice(&0x200u32.to_le_bytes());
            assembly[0x200..0x204].copy_from_slice(&72u32.to_le_bytes());
            assembly[0x208..0x20c].copy_from_slice(&0x2100u32.to_le_bytes()); // metadata RVA
            assembly[0x20c..0x210].copy_from_slice(&(metadata_size as u32).to_le_bytes());
            let metadata = &mut assembly[0x300..];
            metadata[..4].copy_from_slice(b"BSJB");
            metadata[4..6].copy_from_slice(&1u16.to_le_bytes());
            metadata[18..20].copy_from_slice(&2u16.to_le_bytes()); // stream count
            metadata[20..24].copy_from_slice(&52u32.to_le_bytes());
            metadata[24..28].copy_from_slice(&(table_size as u32).to_le_bytes());
            metadata[28..32].copy_from_slice(b"#~\0\0");
            metadata[32..36].copy_from_slice(&((52 + table_size) as u32).to_le_bytes());
            metadata[36..40].copy_from_slice(&((string_len + 2) as u32).to_le_bytes());
            metadata[40..49].copy_from_slice(b"#Strings\0");
            metadata[52 + table_size + 1..52 + table_size + 1 + string_len].fill(b'a');
            let tables = &mut metadata[52..52 + table_size];
            tables[4] = 2; // metadata table major version
            tables[8..16].copy_from_slice(&2u64.to_le_bytes()); // TypeRef table only
            tables[24..28].copy_from_slice(&(row_count as u32).to_le_bytes());
            for row in tables[28..].as_chunks_mut::<8>().0 {
                row[4..6].copy_from_slice(&1u16.to_le_bytes()); // repeated type name
            }

            let fixture = InlineTestProject::with_language(Language::CSharp)
                .file("A.cs", "class A {}")
                .build();
            std::fs::write(fixture.file("budget.dll").abs_path(), assembly).unwrap();
            let mut config = AnalyzerConfig::default();
            config.csharp.assembly_paths = vec![std::path::PathBuf::from("budget.dll")];
            let analyzer =
                CSharpAnalyzer::new_with_config(Arc::new(fixture.project().clone()), config);
            let failed = {
                let scope = AnalyzerQueryScope::new(&analyzer);
                let index = analyzer.external_declaration_index();
                assert!(
                    index
                        .production_diagnostics()
                        .iter()
                        .any(|diagnostic| { diagnostic.code == "csharp.metadata.budget" }),
                    "{:?}",
                    index.production_diagnostics()
                );
                assert!(matches!(
                    scope.read_completion(),
                    Err(QueryReadIncomplete::SemanticEvidenceUnavailable(_))
                ));
                assert!(analyzer.retained_external_index().is_none());
                index
            };
            let scope = AnalyzerQueryScope::new(&analyzer);
            let retry = analyzer.external_declaration_index();
            assert!(
                !Arc::ptr_eq(&failed, &retry),
                "the metadata decode was rebuilt"
            );
            assert!(
                retry
                    .production_diagnostics()
                    .iter()
                    .any(|diagnostic| { diagnostic.code == "csharp.metadata.budget" }),
                "{:?}",
                retry.production_diagnostics()
            );
            assert!(matches!(
                scope.read_completion(),
                Err(QueryReadIncomplete::SemanticEvidenceUnavailable(_))
            ));
            assert!(analyzer.retained_external_index().is_none());
        }
    }

    #[test]
    fn stable_external_index_failure_is_retained_and_replays_to_later_requests() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .build();
        std::fs::write(
            fixture.file("broken.dll").abs_path(),
            "MZ not a CLI assembly",
        )
        .unwrap();
        let mut config = AnalyzerConfig::default();
        config.csharp.assembly_paths = vec![std::path::PathBuf::from("broken.dll")];
        let analyzer = CSharpAnalyzer::new_with_config(Arc::new(fixture.project().clone()), config);
        let failed = {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let index = analyzer.external_declaration_index();
            assert!(
                !index.production_diagnostics().is_empty(),
                "the artifact was decoded"
            );
            assert!(
                matches!(
                    scope.read_completion(),
                    Err(QueryReadIncomplete::ArtifactUnavailable(_))
                ),
                "{:?}: {:?}",
                scope.read_completion(),
                index.production_diagnostics()
            );
            assert!(scope.store_error().is_none());
            index
        };
        {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let retained = analyzer
                .retained_external_index()
                .expect("stable failure retained");
            assert!(Arc::ptr_eq(&retained, &failed));
            assert!(
                scope.read_completion().is_err(),
                "diagnostics peek replays the reason"
            );
        }
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(scope.read_completion().is_ok());
        let retry = analyzer.external_declaration_index();
        assert!(Arc::ptr_eq(&failed, &retry));
        assert!(matches!(
            scope.read_completion(),
            Err(QueryReadIncomplete::ArtifactUnavailable(_))
        ));
        assert!(scope.store_error().is_none());
    }

    // #12745: the next generation keeps the C# external index only when its own
    // discovery sample equals the one the index was built from.
    fn carry_fixture(assets: Option<&str>) -> crate::inline_project::BuiltInlineTestProject {
        let mut builder =
            InlineTestProject::with_language(Language::CSharp).file("A.cs", "class A {}");
        if let Some(assets) = assets {
            builder = builder
                .file("projects/Referenced/Referenced.csproj", "<Project />")
                .file("obj/project.assets.json", assets);
        }
        let fixture = builder.build();
        if assets.is_some() {
            let bin = fixture.root().join("projects/Referenced/bin/Debug/net8.0");
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::write(bin.join("ExternalLibrary.dll"), "MZ not a CLI assembly").unwrap();
        }
        fixture
    }

    fn project_reference_assets(output: &str) -> String {
        serde_json::json!({
            "targets": { "net8.0": {
                "Referenced/1.0.0": { "compile": { format!("bin/placeholder/{output}"): {} } }
            } },
            "libraries": { "Referenced/1.0.0": {
                "type": "project", "path": "projects/Referenced/Referenced.csproj"
            } }
        })
        .to_string()
    }

    fn carry_config(explicit: bool) -> AnalyzerConfig {
        let mut config = AnalyzerConfig::default();
        if explicit {
            config.csharp.assembly_paths = vec![std::path::PathBuf::from("broken.dll")];
        }
        config
    }

    fn assert_index_equals_from_scratch(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        config: AnalyzerConfig,
        updated: &CSharpExternalDeclarationIndex,
    ) {
        let scratch = CSharpAnalyzer::new_with_config(Arc::new(fixture.project().clone()), config)
            .external_declaration_index();
        assert_eq!(updated.is_complete(), scratch.is_complete());
        assert_eq!(
            format!("{:?}", updated.production_diagnostics()),
            format!("{:?}", scratch.production_diagnostics())
        );
    }

    fn updated_index_after(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        config: AnalyzerConfig,
        changed: &[&str],
        edit: impl FnOnce(),
    ) -> (
        Arc<CSharpExternalDeclarationIndex>,
        Arc<CSharpExternalDeclarationIndex>,
    ) {
        let base = CSharpAnalyzer::new_with_config(Arc::new(fixture.project().clone()), config);
        let before = base.external_declaration_index();
        edit();
        let changed = changed.iter().map(|path| fixture.file(path)).collect();
        let updated = IAnalyzer::update(&base, &changed);
        (before, updated.external_declaration_index())
    }

    /// The receipt of one first read: its recorded keys and its channels.
    type CarryReceipt = (
        Vec<brokk_bifrost_analysis::analyzer::ReadKey>,
        usize,
        usize,
        bool,
        bool,
    );

    fn first_read(
        analyzer: &CSharpAnalyzer,
    ) -> (Arc<CSharpExternalDeclarationIndex>, CarryReceipt) {
        let (index, reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                analyzer.external_declaration_index()
            });
        (
            index,
            (
                reads.keys(),
                reads.unattributed_reads(),
                reads.execution_dependences(),
                reads.reuse_refused(),
                reads.is_bounded(),
            ),
        )
    }

    #[test]
    fn an_edit_outside_the_discovery_inputs_keeps_the_external_index() {
        for assets in [None, Some(project_reference_assets("ExternalLibrary.dll"))] {
            let fixture = carry_fixture(assets.as_deref());
            if assets.is_none() {
                std::fs::write(
                    fixture.file("broken.dll").abs_path(),
                    "MZ not a CLI assembly",
                )
                .unwrap();
            }
            let config = || carry_config(assets.is_none());
            let base =
                CSharpAnalyzer::new_with_config(Arc::new(fixture.project().clone()), config());
            let (before, _) = first_read(&base);
            std::fs::write(fixture.file("A.cs").abs_path(), "class A { int x; }").unwrap();
            let updated = IAnalyzer::update(&base, &BTreeSet::from([fixture.file("A.cs")]));
            let (after, warm) = first_read(&updated);
            assert!(
                Arc::ptr_eq(&before, &after),
                "an unrelated edit rebuilt the index"
            );
            assert_index_equals_from_scratch(&fixture, config(), &after);
            // The carried generation records what a cold read records.
            let scratch =
                CSharpAnalyzer::new_with_config(Arc::new(fixture.project().clone()), config());
            let (_, cold) = first_read(&scratch);
            assert_eq!(warm, cold, "the warm receipt differs from the cold one");
        }
    }

    #[test]
    #[hardwon(
        "#12834: a C# external index built while its input changed was kept under the old sample and carried after a restore"
    )]
    fn an_assembly_changed_during_build_is_not_retained_or_carried_after_restore() {
        let fixture = carry_fixture(None);
        let assembly = fixture.file("broken.dll").abs_path();
        let original = b"MZ not a CLI assembly";
        std::fs::write(&assembly, original).unwrap();
        let base = CSharpAnalyzer::new_with_config(
            Arc::new(fixture.project().clone()),
            carry_config(true),
        );
        let (raced, reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(&base, || {
            base.external_declaration_index_with(|sample| {
                // The build closure is the same boundary used by the JVM race
                // regression: change the input after sampling, before decoding.
                std::fs::write(&assembly, b"MZ a different and longer invalid assembly").unwrap();
                CSharpExternalDeclarationIndex::build_from_sample(sample)
            })
        });
        assert!(reads.reuse_refused(), "raced fill was admitted: {reads:?}");
        assert!(
            base.external_index.get_cloned().is_none(),
            "raced fill was retained"
        );
        std::fs::write(&assembly, original).unwrap();
        std::fs::write(fixture.file("A.cs").abs_path(), "class A { int x; }").unwrap();
        let updated = IAnalyzer::update(&base, &BTreeSet::from([fixture.file("A.cs")]));
        assert!(
            updated.external_carry.pending().is_none(),
            "raced fill was carried"
        );
        let builds = std::cell::Cell::new(0);
        let restored = updated.external_declaration_index_with(|sample| {
            builds.set(builds.get() + 1);
            CSharpExternalDeclarationIndex::build_from_sample(sample)
        });
        assert_eq!(builds.get(), 1, "restored inputs must rebuild");
        assert!(!Arc::ptr_eq(&raced, &restored));
        assert_index_equals_from_scratch(&fixture, carry_config(true), &restored);
        assert!(Arc::ptr_eq(
            &restored,
            &updated.external_declaration_index()
        ));
    }

    #[test]
    fn an_incomplete_discovery_refuses_the_carry() {
        // A malformed assets file leaves discovery incomplete without an
        // incomplete reason; an unchanged incomplete outcome is not reusable.
        let fixture = carry_fixture(Some("{ this is not json"));
        let base = CSharpAnalyzer::new_with_config(
            Arc::new(fixture.project().clone()),
            carry_config(false),
        );
        let (before, _) = first_read(&base);
        assert!(
            !before.production_diagnostics().is_empty() || !before.is_complete(),
            "the fixture must make discovery incomplete"
        );
        // The sample itself refuses: an unchanged incomplete outcome is never a
        // reusable one. (The cell does not retain this fill, so the refusal is
        // pinned on the sample and the end result below.)
        let discovery =
            CSharpExternalDeclarationIndex::discover(&base.csharp_config, base.inner.project());
        assert!(!discovery.complete);
        assert!(!input_identity::sample(&base, &base.csharp_config, base.inner.project()).reusable);
        let complete = carry_fixture(Some(&project_reference_assets("ExternalLibrary.dll")));
        assert!(
            input_identity::sample(&base, &CSharpAnalyzerConfig::default(), complete.project())
                .reusable
        );
        std::fs::write(fixture.file("A.cs").abs_path(), "class A { int x; }").unwrap();
        let updated = IAnalyzer::update(&base, &BTreeSet::from([fixture.file("A.cs")]));
        let (after, receipt) = first_read(&updated);
        assert!(
            !Arc::ptr_eq(&before, &after),
            "an incomplete discovery was carried"
        );
        assert!(
            !receipt.4,
            "the receipt of an incomplete discovery must be unbounded"
        );
        assert_index_equals_from_scratch(&fixture, carry_config(false), &after);
    }

    #[test]
    fn adding_and_removing_an_assets_file_is_not_carried() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "class A {}")
            .file("projects/Referenced/Referenced.csproj", "<Project />")
            .build();
        let bin = fixture.root().join("projects/Referenced/bin/Debug/net8.0");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("ExternalLibrary.dll"), "MZ not a CLI assembly").unwrap();
        let assets = fixture.file("obj/project.assets.json");
        let base = CSharpAnalyzer::new_with_config(
            Arc::new(fixture.project().clone()),
            carry_config(false),
        );
        let none = base.external_declaration_index();
        std::fs::create_dir_all(assets.abs_path().parent().unwrap()).unwrap();
        std::fs::write(
            assets.abs_path(),
            project_reference_assets("ExternalLibrary.dll"),
        )
        .unwrap();
        let added = IAnalyzer::update(&base, &BTreeSet::from([assets.clone()]));
        let with_assets = added.external_declaration_index();
        assert!(
            !Arc::ptr_eq(&none, &with_assets),
            "an added assets file was carried"
        );
        assert_ne!(
            format!("{:?}", none.production_diagnostics()),
            format!("{:?}", with_assets.production_diagnostics()),
            "the assets file must change what the index answers"
        );
        assert_index_equals_from_scratch(&fixture, carry_config(false), &with_assets);
        std::fs::remove_file(assets.abs_path()).unwrap();
        let removed = IAnalyzer::update(&added, &BTreeSet::from([assets]));
        let without = removed.external_declaration_index();
        assert!(
            !Arc::ptr_eq(&with_assets, &without),
            "a removed assets file was carried"
        );
        assert_index_equals_from_scratch(&fixture, carry_config(false), &without);
    }

    #[test]
    fn a_changed_explicit_assembly_is_not_carried() {
        let fixture = carry_fixture(None);
        std::fs::write(
            fixture.file("broken.dll").abs_path(),
            "MZ not a CLI assembly",
        )
        .unwrap();
        let (before, after) =
            updated_index_after(&fixture, carry_config(true), &["broken.dll"], || {
                std::fs::write(
                    fixture.file("broken.dll").abs_path(),
                    "MZ a different broken body",
                )
                .unwrap();
            });
        assert!(
            !Arc::ptr_eq(&before, &after),
            "a rewritten assembly was carried"
        );
        assert_index_equals_from_scratch(&fixture, carry_config(true), &after);
    }

    #[test]
    fn a_changed_assets_file_is_not_carried() {
        let fixture = carry_fixture(Some(&project_reference_assets("ExternalLibrary.dll")));
        let (before, after) = updated_index_after(
            &fixture,
            carry_config(false),
            &["obj/project.assets.json"],
            || {
                std::fs::write(
                    fixture.file("obj/project.assets.json").abs_path(),
                    project_reference_assets("Other.dll"),
                )
                .unwrap();
            },
        );
        assert!(
            !Arc::ptr_eq(&before, &after),
            "a changed assets file was carried"
        );
        assert_ne!(
            format!("{:?}", before.production_diagnostics()),
            format!("{:?}", after.production_diagnostics()),
            "the assets change must change what the index answers"
        );
        assert_index_equals_from_scratch(&fixture, carry_config(false), &after);
    }

    #[test]
    fn a_changed_project_output_found_by_the_bin_walk_is_not_carried() {
        let fixture = carry_fixture(Some(&project_reference_assets("ExternalLibrary.dll")));
        let output = "projects/Referenced/bin/Debug/net8.0/ExternalLibrary.dll";
        let (before, after) = updated_index_after(&fixture, carry_config(false), &[output], || {
            std::fs::remove_file(fixture.file(output).abs_path()).unwrap();
        });
        assert!(
            !Arc::ptr_eq(&before, &after),
            "a removed project output was carried"
        );
        assert_ne!(
            format!("{:?}", before.production_diagnostics()),
            format!("{:?}", after.production_diagnostics())
        );
        assert_index_equals_from_scratch(&fixture, carry_config(false), &after);
    }
}

#[cfg(test)]
mod trial_epoch_reopen_tests {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
        TreeSitterAnalyzer, store_context_from_store,
    };
    use brokk_bifrost_core::analyzer::config::{AnalyzerConfig, CSharpNativeTrial};
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_store::analyzer::store::{
        AnalyzerStore, resolution::csharp_trial_bundle_epoch, resolution::resolution_bundle_epoch,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#7314: C# trial rows could be selected after a cross-mode store reopen")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn csharp_trial_reopen_reconciles_to_each_modes_fresh_rows() {
        use crate::inline_project::InlineTestProject;
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", "namespace Demo { class A { B field; } }")
            .file("B.cs", "namespace Demo { class B {} }")
            .build();
        let project = fixture.project_dyn();
        let root = tempfile::tempdir().unwrap();
        let run = |name: &str, modes: &[CSharpNativeTrial]| {
            let path = root.path().join(name);
            for &mode in modes {
                let store = AnalyzerStore::open_persistent(&path).unwrap();
                let context =
                    store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
                let mut config = AnalyzerConfig::default();
                config.csharp.native_trial = mode;
                let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    project.clone(),
                    super::adapter::CSharpAdapter,
                    config,
                    context,
                    None,
                )
                .unwrap();
                let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
                let outcome = brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer::ensure_resolution_for_tool(&analyzer, &cancellation, &cancellation).unwrap();
                assert!(
                    matches!(
                        outcome,
                        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                    ),
                    "{outcome:?}"
                );
                drop(analyzer);
            }
            let store = AnalyzerStore::open_persistent(&path).unwrap();
            let sql = store.read_conn().unwrap();
            let epoch: String = sql
                .query_row(
                    "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let sites: i64 = sql
                .query_row(
                    "SELECT count(*) FROM resolution_sites sites
                 JOIN resolution_fragment_interiors interior ON interior.blob_id=sites.blob_id
                 WHERE interior.lang='csharp' AND interior.producer_epoch=?1
                   AND interior.publication_state='complete'",
                    [&epoch],
                    |row| row.get(0),
                )
                .unwrap();
            (epoch, sites)
        };
        let off = run("fresh-off.db", &[CSharpNativeTrial::Off]);
        let on = run("fresh-on.db", &[CSharpNativeTrial::On]);
        assert_eq!(off.0, resolution_bundle_epoch(Language::CSharp));
        assert_eq!(on.0, csharp_trial_bundle_epoch());
        assert_eq!(off.1, 0);
        assert!(on.1 > 0, "trial producer must publish native sites");
        assert_eq!(
            run(
                "on-to-off.db",
                &[CSharpNativeTrial::On, CSharpNativeTrial::Off]
            ),
            off
        );
        assert_eq!(
            run(
                "off-to-on.db",
                &[CSharpNativeTrial::Off, CSharpNativeTrial::On]
            ),
            on
        );
    }
}

#[cfg(test)]
mod dead_code_unsafe_using_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_test_macros::hardwon;

    /// An immutable revision view over `root` with exactly `files` visible.
    /// The view answers from its own tree, so the disk bytes under `root`
    /// stay unchanged while an analyzer reads the selected content.
    fn revision_project(root: &std::path::Path, files: &[(&str, &str)]) -> Arc<dyn Project> {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_analysis::revision_input::tree_builder::{
            SyntheticTreeBuilder, TreeChange,
        };
        use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};
        let objects =
            Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).expect("revision object database"));
        let changes = files
            .iter()
            .map(|(rel_path, source)| TreeChange::UpsertBytes {
                rel_path: std::path::PathBuf::from(rel_path),
                bytes: source.as_bytes().to_vec(),
                mode: 0o100644,
            })
            .collect::<Vec<_>>();
        let tree = SyntheticTreeBuilder::build(&objects, None, &changes).expect("revision tree");
        Arc::new(
            RevisionImageProject::from_tree(
                objects,
                tree,
                root.to_path_buf(),
                TreeScope::Whole,
                HostExternalContext {
                    host_root: Some(root.to_path_buf()),
                    host_config_dir: None,
                    ..Default::default()
                },
                Vec::new(),
                None,
            )
            .expect("revision project"),
        )
    }

    fn method_candidate(analyzer: &CSharpAnalyzer) -> CodeUnit {
        analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "M")
            .expect("method M")
    }

    fn needs_precise_scan(
        analyzer: &CSharpAnalyzer,
        candidate: &CodeUnit,
        memo: &mut (dyn std::any::Any + Send),
    ) -> bool {
        CSharpDeadCodeBulk.needs_precise_scan(DeadCodeRouting {
            analyzer,
            candidate,
            file_cap: 1000,
            memo,
        })
    }

    fn fixture() -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::with_language(Language::CSharp)
            .file("Svc.cs", "namespace N { class Svc { void M() {} } }")
            .file("Plain.cs", "namespace N { class Plain {} }")
            .build()
    }

    #[test]
    #[hardwon(
        "#14869: an unreadable C# file was skipped by the unsafe-using scan, so dead-code proof treated the workspace as clean"
    )]
    fn an_unreadable_csharp_file_routes_precisely_and_reports_on_every_memo_hit() {
        let fixture = fixture();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let candidate = method_candidate(&analyzer);
        let bad = fixture.file("Plain.cs");
        // Overwrite a listed C# file with NUL-bearing invalid UTF-8 so its
        // selected-view source read fails during the unsafe-using scan.
        std::fs::write(bad.abs_path(), [0xff_u8, 0x00, 0x80]).expect("binary fixture");
        let mut memo = CSharpDeadCodeBulk.new_memo();

        // The second pass is a memo hit and must still reach its own scope.
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(needs_precise_scan(&analyzer, &candidate, &mut *memo));
            assert!(
                scope
                    .captured_read_incompleteness()
                    .contains(&QueryReadIncomplete::StructureUnavailable(bad.clone())),
                "{:?}",
                scope.captured_read_incompleteness()
            );
        }
    }

    #[test]
    fn readable_csharp_files_without_unsafe_forms_stay_on_the_bulk_route() {
        let fixture = fixture();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let candidate = method_candidate(&analyzer);
        let mut memo = CSharpDeadCodeBulk.new_memo();

        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert!(!needs_precise_scan(&analyzer, &candidate, &mut *memo));
        assert!(
            !scope
                .captured_read_incompleteness()
                .iter()
                .any(|reason| matches!(reason, QueryReadIncomplete::StructureUnavailable(_))),
            "{:?}",
            scope.captured_read_incompleteness()
        );
    }

    #[test]
    #[hardwon("#14869: the unsafe-using scan read live disk bytes instead of the selected view")]
    fn a_selected_view_only_unsafe_using_form_routes_precisely() {
        let fixture = fixture();
        let analyzer = CSharpAnalyzer::from_project(fixture.project().clone());
        let request = analyzer.clone_with_project(revision_project(
            fixture.root(),
            &[
                ("Svc.cs", "namespace N { class Svc { void M() {} } }"),
                (
                    "Plain.cs",
                    "using static System.Math;\nnamespace N { class Plain {} }",
                ),
            ],
        ));
        let candidate = method_candidate(&request);

        // The disk bytes of every file are clean, so only the selected view
        // can supply the witness.
        assert!(needs_precise_scan(
            &request,
            &candidate,
            &mut *CSharpDeadCodeBulk.new_memo()
        ));
        assert!(!needs_precise_scan(
            &analyzer,
            &candidate,
            &mut *CSharpDeadCodeBulk.new_memo()
        ));
    }
}

#[cfg(test)]
mod demand_scope_ledger_tests {
    #[test]
    fn csharp_scope_hook_cache_hit_preserves_selected_read_ledger() {
        if std::env::var_os("BIFROST_TRIAL_NATIVE_CSHARP").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::csharp::demand_scope_ledger_tests::csharp_scope_hook_cache_hit_preserves_selected_read_ledger", "--nocapture"])
                .env("BIFROST_TRIAL_NATIVE_CSHARP", "1").output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
            return;
        }
        use crate::analyzer::csharp::CSharpAnalyzer;
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::resolution::{
            FactDemandResolution, SelectedSemanticLocator,
        };
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerConfig, AnalyzerQueryScope, WorkspaceAnalyzer, capture_query_reads,
        };
        use brokk_bifrost_core::{analyzer::Language, cancellation::CancellationToken};
        use brokk_bifrost_store::analyzer::store::resolution_operation::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
            csharp_demand::with_recorded_scope_probe,
        };
        use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;
        let source = "namespace Cases { public class C { public class Nested {} } public class Use { C.Nested a; C.Nested b; } }";
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />")
            .file("App/Caller.cs", source)
            .build();
        let project = fixture.project_dyn();
        let context = ephemeral_store_context(project.as_ref()).unwrap();
        let workspace_id = context.workspace_id.clone();
        let store = std::sync::Arc::clone(&context.store);
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project.clone(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        brokk_bifrost_analysis::test_support::ensure_workspace_resolution(&workspace);
        let analyzer = brokk_bifrost_analysis::analyzer::resolve_analyzer::<CSharpAnalyzer>(
            workspace.analyzer(),
        )
        .unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let services =
            brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services_for_test(
                analyzer,
            );
        let snapshots = store
            .workspace_snapshots_for_current_languages(&workspace_id, &["csharp".to_owned()])
            .unwrap();
        let languages = [SelectedResolutionLanguage::with_epoch(
            "csharp",
            Language::CSharp,
            brokk_bifrost_store::analyzer::store::resolution::csharp_trial_bundle_epoch(),
        )];
        let cancellation = CancellationToken::new();
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .open_selected_resolution_operation(
                    SelectedResolutionOperationInput::new(
                        project.as_ref(),
                        &workspace_id,
                        &snapshots,
                        &languages,
                        &[],
                    )
                    .with_analyzer(&services),
                    &cancellation,
                )
                .unwrap()
        else {
            panic!("selected C# operation")
        };
        let locators: Vec<_> = source
            .match_indices("C.Nested")
            .map(|(start, _)| {
                SelectedSemanticLocator::for_reference_range(
                    "csharp",
                    "App/Caller.cs",
                    start + 2,
                    start + 8,
                )
            })
            .collect();
        assert_eq!(locators.len(), 2);
        let run = |warm| {
            with_recorded_scope_probe(
                &operation,
                &snapshots["csharp"],
                &locators,
                &cancellation,
                |resolve| {
                    let first = if warm { Some(resolve(0)?) } else { None };
                    let (second, ledger) = capture_query_reads(analyzer, || resolve(1));
                    Ok((first, second?, ledger))
                },
            )
            .unwrap()
        };
        let (_, (cold, cold_reads), cold_ledger) = run(false);
        let (warmup, (warm, warm_reads), warm_ledger) = run(true);
        let (_, warmup_reads) = warmup.unwrap();
        let (FactDemandResolution::Ready(cold), FactDemandResolution::Ready(warm)) = (cold, warm)
        else {
            panic!("answers ready")
        };
        assert_eq!(cold.binding().targets(), warm.binding().targets());
        assert_eq!(cold.completion(), warm.completion());
        assert!(!cold.binding().targets().is_empty());
        assert!(!cold_ledger.keys().is_empty());
        assert_eq!(cold_ledger.keys(), warm_ledger.keys());
        assert_eq!(
            cold_ledger.unattributed_reads(),
            warm_ledger.unattributed_reads()
        );
        assert_eq!(
            cold_ledger.execution_dependences(),
            warm_ledger.execution_dependences()
        );
        assert!(cold_reads.iter().any(|(_, hit)| !hit), "{cold_reads:?}");
        assert!(
            warm_reads.iter().any(|(keys, hit)| *hit
                && warmup_reads
                    .iter()
                    .any(|(prior, _)| keys.iter().any(|key| prior.contains(key)))),
            "{warmup_reads:?} {warm_reads:?}"
        );
    }
}
