//! The analyzer-owned shim over [`brokk_bifrost_python`].
//!
//! What lives here is everything the language crate cannot name: the
//! [`PythonAnalyzer`] newtype and its seven moka caches and four
//! `PoolSafeMemo`s; the accessors that implement
//! [`brokk_bifrost_python::graph_support::PythonSource`] and
//! [`brokk_bifrost_python::graph_support::PythonUsageSource`] out of them; the
//! `PythonAdapter` forwarding shell; the `IAnalyzer`/`CodeUnitIndex` impls; and
//! the `LanguageSupport` SPI block.

#[doc(hidden)]
pub mod adapter;
mod cache;
mod clones;
mod default_arguments;
pub(crate) mod diagnostics;
mod exception_identity;
pub mod external;
#[doc(hidden)]
pub mod external_authority;
mod guard_summary;
mod hierarchy;
mod imports;
pub(crate) mod lexical_scope;
pub(crate) mod lookup_helpers;
mod mutation_facts;
mod native_dead_code;

// These obligations bound an answer to the selected environment; they do not
// describe lost references or incomplete execution inside that environment.
const QUERY_SCOPE_REASONS: &[&str] = &[
    "python_environment_open",
    "python_unknown_placement",
    "python_dynamic_receiver_mutation_open",
    "python_import_activation_open",
    "python_provider_open",
];

fn query_reason_is_scope(kind: &str) -> bool {
    QUERY_SCOPE_REASONS.contains(&kind)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use crate::analyzer::usages::python_graph::python_legacy_dead_code_requests_for_test;
#[doc(hidden)]
pub mod native_environment;
#[doc(hidden)]
pub mod native_graph;
#[doc(hidden)]
pub mod native_request;
mod native_usages;
pub mod packaging;
pub mod runtime_artifact;
pub(crate) mod runtime_binding;
pub(crate) mod runtime_environment;
pub(crate) mod runtime_provider;
mod selected_reverse;
mod semantic;
pub(crate) mod source_publication;
#[doc(hidden)]
pub mod source_storage;
mod structural;
mod type_flow;
pub(crate) use type_flow::python_receiver_method_dispatch_may_be_bypassed_with;

use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_core::analyzer::model::Range;

use crate::analyzer::python::source_storage::CanonicalPythonSourceFacts;

pub(crate) use crate::analyzer::python::type_flow::python_attribute_value_terminal_range;

pub(crate) use crate::analyzer::python::type_flow::python_exact_external_receiver_identities;

pub(crate) use crate::analyzer::python::type_flow::python_external_class_call_identity;
pub(crate) use crate::analyzer::python::type_flow::python_external_class_call_identity_with_request;

#[doc(hidden)]
pub use crate::analyzer::python::type_flow::python_external_member_declaration;

pub(crate) use crate::analyzer::python::type_flow::python_external_value_member_on_workspace_class;

use brokk_bifrost_analysis::analyzer::clone_detection::detect_language_structural_clone_smells;

use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_analysis::analyzer::languages::CandidateAugmentation;

use brokk_bifrost_analysis::analyzer::languages::CandidateCtx;

use brokk_bifrost_analysis::analyzer::languages::DeadCodeSupport;

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite;

use brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee;

use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;

use brokk_bifrost_analysis::analyzer::languages::SavedDefaultArgumentSafety;

use brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver;

use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_core::analyzer::usages::model::ExportIndex;

use brokk_bifrost_core::analyzer::usages::model::ImportBinder;

use brokk_bifrost_core::analyzer::weighted_cache::build_weighted_cache;

use brokk_bifrost_core::analyzer::weighted_cache::weight_export_index;

use brokk_bifrost_core::analyzer::weighted_cache::weight_project_file_set;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BulkFileStateSource;

use brokk_bifrost_core::analyzer::model::CloneSmell;

use brokk_bifrost_core::analyzer::model::CloneSmellWeights;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::SignatureMetadata;

use brokk_bifrost_core::analyzer::model::TestAssertionSmell;

use brokk_bifrost_core::analyzer::model::TestAssertionWeights;

use brokk_bifrost_core::analyzer::capabilities::TestDetectionProvider;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;

use brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use brokk_bifrost_core::analyzer::common::node_source_text;
use brokk_bifrost_core::analyzer::prepared_syntax::IndexedFileFacts;
use brokk_bifrost_core::profiling;
use brokk_bifrost_python::imports::{
    PythonImportDetails, python_assignment_chain, python_import_details,
    python_import_infos_from_node,
};
use brokk_bifrost_python::syntax::{python_plain_string_literal, python_static_attribute_path};
use moka::sync::Cache;
use std::collections::BTreeSet;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

#[doc(hidden)]
pub use crate::analyzer::python::adapter::PythonAdapter;
use brokk_bifrost_python::declarations::python_expanded_comment_start;
use brokk_bifrost_python::graph_support::{
    PythonModuleSpellings, PythonSource, PythonUsageSource, compute_export_index_of,
    import_binder_from_imports,
};
use brokk_bifrost_python::imports::resolve_imports_batched;
use brokk_bifrost_python::source_facts::PythonSourceFactProvider;
use brokk_bifrost_python::source_support::render_skeleton_recursive;
use brokk_bifrost_python::test_detection::detect_python_test_assertion_smells;
use brokk_bifrost_python::usage_index::PythonUsageIndex;

use crate::analyzer::python::cache::PythonClassMutationKey;

use crate::analyzer::python::cache::PythonModuleMemberMutationKey;

use crate::analyzer::python::cache::PythonUsageEdgesKey;

use crate::analyzer::python::cache::build_python_class_mutation_cache;

use crate::analyzer::python::cache::build_python_module_member_mutation_cache;

use crate::analyzer::python::cache::weight_import_binder;

use crate::analyzer::python::cache::weight_module_global_source_facts;

use crate::analyzer::python::clones::build_clone_candidate_data;

pub use crate::analyzer::python::exception_identity::python_builtin_exception_is_subclass;

pub use crate::analyzer::python::exception_identity::python_builtin_exception_name;

pub use brokk_bifrost_python::imports::PythonImportBinding;

use brokk_bifrost_analysis::analyzer::read_ledger::{FactSubject, ReadKey, WorkspaceFactFamily};
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    AuthorityInputs, ReplayingMemo, ReplayingMemoEntry, WorkspaceAuthorityMemo, memo_attribution,
};
use cache::{PythonMemo, read_memo, replaying_cache};

type PythonWholeAuthority<M> = Arc<
    WorkspaceAuthorityMemo<(
        M,
        brokk_bifrost_analysis::analyzer::common::QueryCacheCell<StableDigest>,
    )>,
>;

/// What a descendant index was built from beyond the analyzer's own
/// content: the request's model identity, and the project generation, which a
/// live overlay advances on an edit without a new analyzer or epoch (#14951).
pub(crate) type DescendantView = (Option<StableDigest>, u64);

/// The descendant index of each variant and view, in one byte budget. Its
/// fills open native requests, which resolve bases through the request's
/// models and read the project's current sources, so views never share an
/// index (#14951).
type PythonDescendantMemo = brokk_bifrost_analysis::analyzer::common::ReplayableQueryCache<
    (
        brokk_bifrost_core::analyzer::capabilities::DescendantIndexVariant,
        DescendantView,
    ),
    Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>,
>;

/// The PythonDescendants answer digest of each view, oldest first. A digest
/// is 32 bytes; more views than this are rare and recompute it.
type DescendantDigests = std::sync::Mutex<
    Vec<(
        DescendantView,
        Arc<brokk_bifrost_analysis::analyzer::common::QueryCacheCell<StableDigest>>,
    )>,
>;
const DESCENDANT_DIGEST_VIEWS: usize = 4;

fn new_descendant_index() -> Arc<WorkspaceAuthorityMemo<(PythonDescendantMemo, DescendantDigests)>>
{
    Arc::new(WorkspaceAuthorityMemo::new(
        WorkspaceFactFamily::PythonDescendants,
        (
            brokk_bifrost_analysis::analyzer::common::new_replayable_descendant_memo(),
            DescendantDigests::default(),
        ),
    ))
}

fn descendant_digest(
    digests: &DescendantDigests,
    wanted: DescendantView,
) -> Arc<brokk_bifrost_analysis::analyzer::common::QueryCacheCell<StableDigest>> {
    let mut views = digests.lock().expect("Python descendant digests poisoned");
    if let Some((_, cell)) = views.iter().find(|(view, _)| *view == wanted) {
        return Arc::clone(cell);
    }
    if views.len() == DESCENDANT_DIGEST_VIEWS {
        views.remove(0);
    }
    let cell = Arc::new(brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new());
    views.push((wanted, Arc::clone(&cell)));
    cell
}

const FILE_STATE_BATCH_SIZE: usize = 256;

#[derive(Clone)]
pub struct PythonAnalyzer {
    #[cfg(any(test, feature = "test-support"))]
    hierarchy_stop_for_test: Option<(String, Option<&'static str>)>,
    inner: TreeSitterAnalyzer<PythonAdapter>,
    native_environment_reconcile: Arc<
        WorkspaceAuthorityMemo<std::sync::RwLock<native_request::PythonEnvironmentReconcileState>>,
    >,
    memo_budget: u64,
    // Cross-request memos, rebuilt when the analyzer input epoch moves
    // (#14817). Clones share them, as they shared the fields before.
    memos: Arc<std::sync::RwLock<Arc<PythonMemoBundle>>>,
}

/// The cross-request memos of one [`PythonAnalyzer`], built for one analyzer
/// input epoch. The epoch advances when the analyzer's inputs change in place
/// (a runtime provider snapshot, a model publication, a withdrawn source), and
/// the next access then starts from an empty bundle (#14817). Overlay edits
/// keep their existing handling: a new analyzer or a re-projected clone.
#[derive(Clone)]
struct PythonMemoBundle {
    generation: u64,
    imported_code_units: Arc<
        PythonMemo<ProjectFile, brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>,
    >,
    source_facts: Cache<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            brokk_bifrost_core::gitblob::BlobKey,
            ProjectFile,
        ),
        Arc<brokk_bifrost_python::source_facts::PythonFileSourceFacts>,
    >,
    module_global_source_facts: Cache<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            git2::Oid,
            ProjectFile,
        ),
        Arc<brokk_bifrost_python::source_facts::PythonModuleGlobalSourceFacts>,
    >,
    // Every source file this file's imports resolve to, keyed on the file itself -- NOT deduped by
    // binding name like `imported_code_units` (a HashMap<String, CodeUnit> would silently drop an
    // import whose binding name collides with another's). `could_import_file` needs the undeduped
    // set to answer "does ANY import here resolve into `target`" without re-resolving every import
    // on every call (previously uncached, called once per (candidate file, target) pair).
    imported_target_files: Arc<PythonMemo<ProjectFile, HashSet<ProjectFile>>>,
    referencing_files: Arc<PythonMemo<ProjectFile, HashSet<ProjectFile>>>,
    // Re-export resolution memoizes the source-owned import/order projection
    // once per file and analyzer generation, including unsaved overlays.
    export_index: Arc<PythonMemo<ProjectFile, ExportIndex>>,
    // Uncached, this rebuilt the whole per-file binding map -- including a store lookup per
    // from-import through `resolve_module_code_unit` -- for every single `.bindings.get(name)` the
    // receiver-type and annotation resolvers do. One binder per file serves all of them.
    import_binder: Arc<PythonMemo<ProjectFile, ImportBinder>>,
    /// Keyed by the model input identity the fill read as well: the native
    /// request resolves external bases through the request's models (#14951).
    direct_ancestors: Arc<PythonMemo<hierarchy::AncestorKey, hierarchy::DirectAncestors>>,
    // Dead-code analysis scans the stable caller domain but resolves a bounded
    // callee target set. Cache that exact pair for warm requests so repeated
    // queries do not reparse the entire Python workspace.
    usage_edges: Arc<
        PythonMemo<
            PythonUsageEdgesKey,
            brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges,
        >,
    >,
    class_member_mutation_free: Arc<
        brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemo<
            cache::PythonClassMutationCache,
        >,
    >,
    module_member_mutation_free:
        Arc<WorkspaceAuthorityMemo<Cache<PythonModuleMemberMutationKey, bool>>>,
    /// Byte-bounded outcomes and read receipts, separated by test-filter
    /// variant (#1748). Cold builds do not wait behind another query's deadline.
    /// One index per model input identity, see `descendant_index`.
    direct_descendant_index: Arc<WorkspaceAuthorityMemo<(PythonDescendantMemo, DescendantDigests)>>,
    reverse_import_index:
        PythonWholeAuthority<PoolSafeMemo<HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>>>,
    // PoolSafeMemo, not OnceLock: this cell is reached from inside rayon workers -- the graph
    // extractor's per-file fan-out resolves module bindings through it. The builder is serial, so
    // the same closure serves both memo arms; what the memo buys is the non-blocking claim
    // protocol, which stops a cold whole-workspace build from parking every worker that arrives
    // behind the one thread running the initializer.
    usage_index: PythonWholeAuthority<PoolSafeMemo<PythonUsageIndex>>,
    module_binding_timelines:
        Arc<PythonMemo<ProjectFile, brokk_bifrost_python::usage_index::ModuleBindingTimeline>>,
    scope_facts_by_file:
        Arc<PythonMemo<ProjectFile, brokk_bifrost_python::usage_index::PythonScopeFacts>>,
    // PoolSafeMemo for the same reason as `usage_index`: the import resolver
    // reaches this from rayon workers. The build is path math over the
    // workspace listing, but every import that names no indexed module asks
    // for it, so it must not be recomputed per import.
    module_spellings: PythonWholeAuthority<PoolSafeMemo<PythonModuleSpellings>>,
    // Share capped per-kind evidence across oracles in this generation (#5112).
    saved_default_arguments: Arc<WorkspaceAuthorityMemo<PoolSafeMemo<SavedDefaultArgumentSafety>>>,
}

impl_forward_query_provider!(PythonAnalyzer);

impl PythonMemoBundle {
    fn new(memo_budget: u64, generation: u64) -> Self {
        Self {
            generation,
            imported_code_units: Arc::new(replaying_cache(memo_budget / 4)),
            source_facts: build_weighted_cache(
                memo_budget / 8,
                |_, value: &Arc<brokk_bifrost_python::source_facts::PythonFileSourceFacts>| {
                    u32::try_from(value.estimated_retained_bytes()).unwrap_or(u32::MAX)
                },
            ),
            module_global_source_facts: build_weighted_cache(
                memo_budget / 16,
                weight_module_global_source_facts,
            ),
            imported_target_files: Arc::new(replaying_cache(memo_budget / 8)),
            referencing_files: Arc::new(replaying_cache(memo_budget / 8)),
            export_index: Arc::new(replaying_cache(memo_budget / 8)),
            import_binder: Arc::new(replaying_cache(memo_budget / 8)),
            direct_ancestors: Arc::new(replaying_cache(memo_budget / 8)),
            usage_edges: Arc::new(replaying_cache(memo_budget / 8)),
            class_member_mutation_free: Arc::new(
                brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemo::new(
                    build_python_class_mutation_cache(),
                ),
            ),
            module_member_mutation_free: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonModuleMemberMutation,
                build_python_module_member_mutation_cache(),
            )),
            direct_descendant_index: new_descendant_index(),
            reverse_import_index: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonReverseImports,
                (
                    PoolSafeMemo::new(),
                    brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new(),
                ),
            )),
            usage_index: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonUsageIndex,
                (
                    PoolSafeMemo::new(),
                    brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new(),
                ),
            )),
            module_spellings: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonModuleSpellings,
                (
                    PoolSafeMemo::new(),
                    brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new(),
                ),
            )),
            module_binding_timelines: Arc::new(cache::syntax_memo()),
            scope_facts_by_file: Arc::new(cache::syntax_memo()),
            saved_default_arguments: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonSavedDefaults,
                PoolSafeMemo::new(),
            )),
        }
    }
}

fn read_complete_memo<K, V>(
    analyzer: &PythonAnalyzer,
    memo: &PythonMemo<K, V>,
    key: K,
    build: impl FnOnce() -> Result<Arc<V>, Arc<V>>,
    weight: impl Fn(&K, &Arc<V>) -> u32,
) -> Arc<V>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    let value = memo
        .read(&memo_attribution(analyzer), |memo, capture| {
            let entry = brokk_bifrost_analysis::analyzer::common::query_cache_moka(
                analyzer,
                memo,
                &key,
                || {
                    capture
                        .try_build_weighted(|| {
                            build().map(|value| {
                                let bytes = weight(&key, &value) as usize;
                                (value, bytes)
                            })
                        })
                        .map(Arc::new)
                },
            )
            .unwrap_or_else(|value| {
                Arc::new(capture.build_weighted(|| {
                    let value = Arc::clone(value.as_ref());
                    let bytes = weight(&key, &value) as usize;
                    (value, bytes)
                }))
            });
            Ok::<_, std::convert::Infallible>(entry)
        })
        .expect("infallible complete memo read");
    Arc::clone(&value)
}

// A digest and the value it certifies are published together semantically:
// failed local values never initialize the shared certificate cell.
fn complete_whole_fact<T>(
    memo: &PoolSafeMemo<T>,
    digest: &brokk_bifrost_analysis::analyzer::common::QueryCacheCell<StableDigest>,
    compute: impl FnOnce(&T) -> StableDigest,
) -> Option<StableDigest> {
    let value = memo.get()?;
    Some(*digest.get_or_init(|| compute(&value)))
}

impl PythonAnalyzer {
    pub(crate) fn update_all_with_progress(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            Self::from_inner(
                self.inner.update_all_with_progress(progress),
                self.memo_budget,
            )
        })
    }

    pub(crate) fn install_python_runtime_snapshot(
        &self,
        base: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
        published: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    ) -> Result<(), brokk_bifrost_analysis::analyzer::store::StoreError> {
        self.inner.install_python_runtime_snapshot(base, published)
    }

    /// Runtime-environment disk checks the current outer request performed.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn python_runtime_disk_verifications_for_test() -> usize {
        runtime_provider::request_runtime_verification()
            .expect("an open outer request")
            .disk_checks()
    }

    pub(crate) fn python_runtime_store_snapshot(
        &self,
    ) -> Option<(
        Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    )> {
        let snapshots = self.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("python")?.clone();
        Some((Arc::clone(self.inner.analyzer_store()), snapshot))
    }

    /// Return one typed memo shared by every nested scope of the active query.
    /// Definition resolution uses this rather than exposing the language
    /// analyzer's complete tree-sitter implementation.
    pub(crate) fn active_query_request_memo<T>(&self) -> Option<Arc<T>>
    where
        T: brokk_bifrost_core::domain_memo::DomainMemo,
    {
        self.inner.active_query_request_memo::<T>()
    }

    /// A memo for one caller when no query is active, charged to this
    /// analyzer's owner and released with its last handle.
    pub(crate) fn standalone_request_memo<T>(&self) -> Arc<T>
    where
        T: brokk_bifrost_core::domain_memo::DomainMemo,
    {
        self.inner.standalone_request_memo::<T>()
    }

    pub(crate) fn module_candidates_by_fqn_limited(
        &self,
        fqn: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_path_modules_by_fqn_limited(fqn, limit, continue_query)
    }

    pub(crate) fn declaration_candidates_by_identifier_limited(
        &self,
        identifier: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_non_module_declarations_by_identifier_limited(identifier, limit, continue_query)
    }

    pub(crate) fn declaration_candidates_by_fqn_limited(
        &self,
        fqn: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_non_module_declarations_by_fqn_limited(fqn, limit, continue_query)
    }

    /// A Python class body is one contiguous region of one file, so a member
    /// declaration belongs to `owner` only when it is nested in `owner`'s own
    /// file. The qualified name alone is not enough: two sibling source roots
    /// can spell one module, which gives two classes one qualified name
    /// (#3475), and a name-only owner test then hands each class the other's
    /// members and reports the other's fields as absent.
    pub(crate) fn member_candidates_for_owner_limited(
        &self,
        owner: &CodeUnit,
        name: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        let mut candidates = self
            .inner
            .lookup_non_module_declarations_by_identifier_limited(name, limit, continue_query);
        if candidates.complete {
            candidates.rows.retain(|candidate| {
                candidate.source() == owner.source()
                    && candidate
                        .fq()
                        .parent()
                        .is_some_and(|parent| parent == *owner.fq())
            });
        }
        candidates
    }

    pub(crate) fn ranges_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<brokk_bifrost_core::analyzer::model::Range> {
        self.inner.ranges_limited(code_unit, limit)
    }

    delegate_inner_methods! {
        pub(crate) fn signature_metadata_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<SignatureMetadata>;
    }

    delegate_inner_methods! {
        pub(crate) fn signatures_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<String>;
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn reset_full_hydration_count_for_test(&self);
    }

    delegate_inner_methods! {
        #[doc(hidden)]
        pub fn full_hydration_count_for_test(&self) -> usize;
    }

    #[cfg(test)]
    pub(crate) fn prepared_syntax_parse_count_for_test(&self, file: &ProjectFile) -> usize {
        self.inner.prepared_syntax_parse_count_for_test(file)
    }

    #[doc(hidden)]
    pub fn clone_with_project(&self, project: Arc<dyn Project>) -> Self {
        let mut clone = self.clone();
        clone.inner = clone.inner.clone_with_project(project);
        if clone.inner.workspace_configuration_changed() {
            let clone = Self::from_inner(clone.inner.reproject_workspace(), self.memo_budget);
            if let Err(error) = clone.reconcile_native_environment(
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            ) {
                clone.record_query_failure(error);
            }
            return clone;
        }
        // Both products describe the snapshot's file view, not just the
        // analyzer's parsed content: the usage index holds the module index
        // and the source-root spelling index the snapshot's own package
        // markers built, and a re-projected analyzer must not answer an
        // overlay with the candidates of the project it was cloned from
        // (#3506). Content-keyed cells stay: a re-projection is a same-root
        // overlay operation, so the files a caller resolves against are the
        // files these were built from.
        // The copy keeps the epoch its shared cells were built for, so an
        // epoch advance after this point still retires them on the clone.
        let mut memos = PythonMemoBundle::clone(&self.memos());
        memos.module_spellings = Arc::new(WorkspaceAuthorityMemo::new(
            WorkspaceFactFamily::PythonModuleSpellings,
            (
                PoolSafeMemo::new(),
                brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new(),
            ),
        ));
        memos.usage_index = Arc::new(WorkspaceAuthorityMemo::new(
            WorkspaceFactFamily::PythonUsageIndex,
            (
                PoolSafeMemo::new(),
                brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new(),
            ),
        ));
        memos.module_binding_timelines = Arc::new(cache::syntax_memo());
        memos.scope_facts_by_file = Arc::new(cache::syntax_memo());
        // The hierarchy answers read the clone's own source view: an overlay
        // can change a class's bases while the epoch and the model view stay
        // the same, so neither memo is shared with the cloned analyzer. A
        // retained whole-workspace index would otherwise serve the cloned
        // view's edges as complete (#14951).
        memos.direct_ancestors = Arc::new(replaying_cache(self.memo_budget / 8));
        memos.direct_descendant_index = new_descendant_index();
        memos.usage_edges = Arc::new(replaying_cache(self.memo_budget / 8));
        memos.class_member_mutation_free = Arc::new(
            brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemo::new(
                build_python_class_mutation_cache(),
            ),
        );
        memos.module_member_mutation_free = Arc::new(WorkspaceAuthorityMemo::new(
            WorkspaceFactFamily::PythonModuleMemberMutation,
            build_python_module_member_mutation_cache(),
        ));
        memos.saved_default_arguments = Arc::new(WorkspaceAuthorityMemo::new(
            WorkspaceFactFamily::PythonSavedDefaults,
            PoolSafeMemo::new(),
        ));
        clone.memos = Arc::new(std::sync::RwLock::new(Arc::new(memos)));
        clone
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        let analyzer = TreeSitterAnalyzer::wrap_with_config(
            config,
            |config| TreeSitterAnalyzer::new_with_config(project, PythonAdapter::default(), config),
            Self::from_inner,
        );
        // Native requests answer only for a reconciled snapshot. Like the
        // re-projected clone, this constructor cannot return the error, so
        // it records the failure for every later query to report.
        if let Err(error) = analyzer.reconcile_native_environment(
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        ) {
            analyzer.record_query_failure(error);
        }
        analyzer
    }

    pub(crate) fn new_with_config_store_context(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: AnalyzerStoreContext,
        progress: Option<BuildProgress>,
    ) -> Result<Self, brokk_bifrost_analysis::analyzer::store::StoreError> {
        let analyzer = TreeSitterAnalyzer::try_wrap_with_config(
            config,
            |config| {
                TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    project,
                    PythonAdapter::default(),
                    config,
                    store_context,
                    progress,
                )
            },
            Self::from_inner,
        )?;
        analyzer.reconcile_native_environment(
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )?;
        Ok(analyzer)
    }

    fn from_inner(inner: TreeSitterAnalyzer<PythonAdapter>, memo_budget: u64) -> Self {
        let generation = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
        Self {
            #[cfg(any(test, feature = "test-support"))]
            hierarchy_stop_for_test: None,
            inner,
            native_environment_reconcile: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonEnvironmentBinding,
                std::sync::RwLock::new(None),
            )),
            memo_budget,
            memos: Arc::new(std::sync::RwLock::new(Arc::new(PythonMemoBundle::new(
                memo_budget,
                generation,
            )))),
        }
    }

    /// The memos for the current analyzer input epoch; an advanced epoch
    /// installs an empty bundle first, so no answer survives an in-place input
    /// change (#14817).
    fn memos(&self) -> Arc<PythonMemoBundle> {
        let generation = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
        let current = Arc::clone(&self.memos.read().expect("Python memo bundle poisoned"));
        if current.generation == generation {
            return current;
        }
        let mut slot = self.memos.write().expect("Python memo bundle poisoned");
        // Read the epoch again under the lock: a reader that sampled an older
        // epoch must not replace a bundle another reader built for a newer one.
        let generation = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
        if slot.generation != generation {
            *slot = Arc::new(PythonMemoBundle::new(self.memo_budget, generation));
        }
        Arc::clone(&slot)
    }

    /// Bounded metadata evidence is scanned once per analyzer generation.
    /// `update` constructs a fresh analyzer with fresh memo cells, so edits
    /// invalidate this evidence without a separate invalidation protocol (#5112).
    pub(crate) fn saved_default_argument_safety(&self) -> Arc<SavedDefaultArgumentSafety> {
        bundle_fill("saved_default_arguments", || {
            self.memos().saved_default_arguments.read(
                &memo_attribution(self),
                |memo| {
                    brokk_bifrost_analysis::analyzer::common::complete_query_cache_pool_independent(
                        self,
                        memo,
                        || default_arguments::saved_default_argument_safety(self),
                    )
                },
                |safety| AuthorityInputs::Fact {
                    language: Language::Python,
                    subject: FactSubject::Whole,
                    answer: safety.fact_fingerprint(),
                },
            )
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_project<P>(project: P) -> Self
    where
        P: Project + 'static,
    {
        Self::new(Arc::new(project))
    }

    pub(crate) fn cached_class_member_mutation_free(
        &self,
        identity_groups: &[Vec<&str>],
        member: &str,
        scan: impl FnOnce() -> bool,
    ) -> bool {
        bundle_fill("class_member_mutation_free", || {
            let answer = self
                .memos()
                .class_member_mutation_free
                .read(&memo_attribution(self), |memo, capture| {
                    let key = PythonClassMutationKey::new(identity_groups, member);
                    let entry = memo
                        .try_get_with(key, || {
                            let (attempt, receipt) = brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
                                self, || capture.try_build(|| {
                                    brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(self, scan)
                                }).map(Arc::new),
                            );
                            attempt.map_err(|value| (value, receipt))
                        })
                        .unwrap_or_else(|failure| {
                            failure.1.replay();
                            Arc::new(capture.build(|| failure.0))
                        });
                    Ok::<_, std::convert::Infallible>(entry)
                })
                .expect("infallible class-mutation memo");
            *answer
        })
    }

    pub(crate) fn cached_module_member_mutation_free(
        &self,
        module: &str,
        member: &str,
        scan: impl FnOnce() -> Option<bool>,
    ) -> bool {
        bundle_fill("module_member_mutation_free", || {
            self.memos().module_member_mutation_free.read(
                &memo_attribution(self),
                |memo| {
                    memo.optionally_get_with(
                        PythonModuleMemberMutationKey::new(module, member),
                        scan,
                    )
                    .unwrap_or(false)
                },
                |answer| mutation_facts::module_inputs(module, member, *answer),
            )
        })
    }

    pub(crate) fn module_global_source_facts(
        &self,
        file: &ProjectFile,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Arc<brokk_bifrost_python::source_facts::PythonModuleGlobalSourceFacts>> {
        bundle_fill("module_global_source_facts", || {
            let oid = self.inner.resolve_live_oid_for_file(file)?;
            let keys = self.inner.file_read_key(
                file,
                oid,
                brokk_bifrost_core::gitblob::ParseVariant::Empty,
            );
            debug_assert!(matches!(keys, ReadKey::File { .. }));
            self.record_read(keys);
            self.inner.cached_python_module_global_source_facts(
                file,
                prepared,
                &self.memos().module_global_source_facts,
                keep_going,
            )
        })
    }

    #[doc(hidden)]
    pub fn write_live_file_to_store_for_test(&self, file: &ProjectFile) -> Option<()> {
        self.inner.write_live_file_to_store_for_test(file)
    }

    /// The cached re-export/importer index, built once per analyzer generation.
    fn usage_index(
        &self,
        token: QueryToken<'_>,
        keep_going: &impl Fn() -> bool,
    ) -> Option<Arc<PythonUsageIndex>> {
        self.usage_index_in(&self.memos(), token, keep_going)
    }

    /// [`Self::usage_index`] in one memo bundle, so a caller can read the
    /// index and its digest from the same bundle (#14817).
    fn usage_index_in(
        &self,
        memos: &PythonMemoBundle,
        token: QueryToken<'_>,
        keep_going: &impl Fn() -> bool,
    ) -> Option<Arc<PythonUsageIndex>> {
        bundle_fill("usage_index", || {
            memos
                .usage_index
                .read(
                    &memo_attribution(self),
                    |(memo, digest)| {
                        // Cancelled builds never publish a partial value or digest.
                        let value =
                            brokk_bifrost_analysis::analyzer::common::complete_query_cache_pool_while(
                                self,
                                memo,
                                keep_going,
                                || PythonUsageIndex::build(self, token, keep_going),
                                || PythonUsageIndex::build(self, token, keep_going),
                            )?;
                        let answer = *digest.get_or_init(|| authority_digest(value.authority_rows()));
                        Some((value, answer))
                    },
                    |value| match value {
                        Some((_, answer)) => whole_fact(*answer),
                        None => AuthorityInputs::Unnamed,
                    },
                )
                .map(|(value, _)| value)
        })
    }

    /// Coalesce concurrent first lookups of the same source-owned export facts.
    pub fn export_index_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Arc<ExportIndex> {
        bundle_fill("export_index", || {
            read_complete_memo(
                self,
                &self.memos().export_index,
                file.clone(),
                || {
                    brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                        self,
                        || Arc::new(compute_export_index_of(self, token, file)),
                    )
                },
                weight_export_index,
            )
        })
    }

    /// `get_with` for the same reason as `export_index_of`: the receiver-type and annotation
    /// resolvers ask for this from the parallelized candidate walk.
    pub fn import_binder_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Arc<ImportBinder> {
        bundle_fill("import_binder", || {
            read_complete_memo(
                self,
                &self.memos().import_binder,
                file.clone(),
                || {
                    brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                        self,
                        || {
                            Arc::new(import_binder_from_imports(
                                self,
                                file,
                                &self.inner.import_info_of(token, file),
                            ))
                        },
                    )
                },
                weight_import_binder,
            )
        })
    }

    /// The set of files any of `file`'s imports resolve into, cached per file. Unlike
    /// `resolve_import_bindings` (keyed by binding name, so a name collision drops an entry), this
    /// keeps every resolved target so `could_import_file` can do an exact membership check.
    ///
    /// `get_with` (not get-then-insert): `could_import_file` is called concurrently across worker
    /// threads by the now-parallelized candidate walker, and get-then-insert would let two threads
    /// that both miss the cache for the same file each redundantly pay the whole-file resolution
    /// cost. `get_with` guarantees only one thread ever runs the init closure per key.
    fn resolve_import_target_files(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<HashSet<ProjectFile>> {
        bundle_fill("imported_target_files", || {
            read_memo(
                self,
                &self.memos().imported_target_files,
                file.clone(),
                || {
                    let imports = self.inner.import_info_of(token, file);
                    Arc::new(
                        resolve_imports_batched(self, file, &imports)
                            .into_iter()
                            .flatten()
                            .map(|(_, unit)| unit.source().clone())
                            .collect(),
                    )
                },
                weight_project_file_set,
            )
        })
    }

    fn build_reverse_import_index(&self) -> Arc<HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>> {
        self.build_reverse_import_index_in(&self.memos())
    }

    fn build_reverse_import_index_in(
        &self,
        memos: &PythonMemoBundle,
    ) -> Arc<HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>> {
        bundle_fill("reverse_import_index", || {
            memos
                .reverse_import_index
                .read(
                    &memo_attribution(self),
                    |(memo, digest)| {
                        let value =
                            brokk_bifrost_analysis::analyzer::common::complete_query_cache_pool(
                                self,
                                memo,
                                || self.compute_reverse_import_index(true),
                                || self.compute_reverse_import_index(false),
                            );
                        let answer = complete_whole_fact(memo, digest, reverse_import_digest);
                        (value, answer)
                    },
                    |(_, answer)| answer.map_or(AuthorityInputs::Unnamed, whole_fact),
                )
                .0
        })
    }

    fn compute_reverse_import_index(
        &self,
        parallel: bool,
    ) -> HashMap<ProjectFile, Arc<HashSet<ProjectFile>>> {
        let _scope = profiling::scope("PythonAnalyzer::build_reverse_import_index");
        let files: Vec<_> = self.inner.all_files();
        let reverse =
            build_reverse_import_index(&files, |file| self.imported_code_units_of(file), parallel);

        if profiling::enabled() {
            profiling::note(format!(
                "PythonAnalyzer::build_reverse_import_index files={} indexed_targets={}",
                files.len(),
                reverse.len()
            ));
        }

        reverse
    }
}

impl PythonSourceFactProvider for PythonAnalyzer {
    fn python_source_facts(
        &self,
        _token: QueryToken<'_>,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Arc<brokk_bifrost_python::source_facts::PythonFileSourceFacts>> {
        bundle_fill("source_facts", || {
            self.inner
                .canonical_python_source_facts(file, &self.memos().source_facts, keep_going)
        })
    }
}

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

impl PythonSource for PythonAnalyzer {
    fn record_memo_inputs(&self) -> [u8; 32] {
        let keys = self.workspace_scope_read_key(&[Language::Python]);
        debug_assert!(matches!(keys, ReadKey::Scope { .. }));
        self.record_read(keys.clone());
        // Package roots are not source files. Their complete authority is separately certified.
        let answer = self
            .workspace_authority_answer(WorkspaceFactFamily::PythonModuleSpellings)
            .expect("Python owns its module spelling authority");
        let spellings = ReadKey::lookup(
            brokk_bifrost_analysis::analyzer::read_ledger::LookupKind::WorkspaceFact,
            brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::PythonModuleSpellings,
                language: Language::Python,
                subject: FactSubject::Whole,
            },
            answer,
        );
        // The operation memo keys the certificate too: reusing the scan under a
        // different source snapshot cannot return an old namespace candidate.
        *brokk_bifrost_analysis::analyzer::read_ledger::read_set_digest(&[keys, spellings])
            .digest()
            .as_bytes()
    }

    fn path_module_fqn(&self, module_fq: &str) -> Option<Vec<CodeUnit>> {
        self.inner.forward_path_module_fqn(module_fq)
    }

    fn path_module_fqns_batch(&self, module_fqs: &[String]) -> Vec<Option<Vec<CodeUnit>>> {
        self.inner.forward_path_module_fqns_batch(module_fqs)
    }

    fn definition_fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        self.inner.forward_definition_fqn(fqn)
    }

    fn module_spellings(&self) -> Arc<PythonModuleSpellings> {
        self.module_spellings_in(&self.memos())
    }

    fn import_binder_of(&self, file: &ProjectFile) -> Arc<ImportBinder> {
        brokk_bifrost_analysis::analyzer::i_analyzer::with_query_scope(self, |token| {
            self.import_binder_of(token, file)
        })
    }

    fn export_index_of(&self, file: &ProjectFile) -> Arc<ExportIndex> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        self.export_index_of(token, file)
    }

    fn prepared_syntax(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        self.inner.prepared_syntax(token, file)
    }

    fn visit_file_facts(
        &self,
        files: &[ProjectFile],
        keep_going: &dyn Fn() -> bool,
        visit: &mut dyn FnMut(&ProjectFile, Option<&dyn IndexedFileFacts>),
    ) {
        for batch in files.chunks(FILE_STATE_BATCH_SIZE) {
            if !keep_going() {
                return;
            }
            let file_states = self
                .inner
                .bulk_file_states(batch.iter().cloned(), BulkFileStateSource::Include);
            for file in batch {
                if !keep_going() {
                    return;
                }
                visit(
                    file,
                    file_states
                        .get(file)
                        .map(|state| state as &dyn IndexedFileFacts),
                );
            }
        }
    }
}

impl PythonUsageSource for PythonAnalyzer {
    fn module_binding_timeline(
        &self,
        file: &ProjectFile,
        build: &mut dyn FnMut() -> brokk_bifrost_python::usage_index::ModuleBindingTimeline,
    ) -> Arc<brokk_bifrost_python::usage_index::ModuleBindingTimeline> {
        bundle_fill("module_binding_timelines", || {
            read_memo(
                self,
                &self.memos().module_binding_timelines,
                file.clone(),
                || {
                    // The syntax builder itself reads nodes already selected by its caller.
                    // Retain that source obligation even when this memo was filled uncaptured.
                    if let Some(oid) = self.inner.resolve_live_oid_for_file(file) {
                        self.record_read(self.inner.file_read_key(
                            file,
                            oid,
                            brokk_bifrost_core::gitblob::ParseVariant::Empty,
                        ));
                    } else {
                        self.record_unattributed_read();
                    }
                    Arc::new(build())
                },
                |_, _| 1,
            )
        })
    }

    fn scope_facts(
        &self,
        file: &ProjectFile,
        build: &mut dyn FnMut() -> Option<brokk_bifrost_python::usage_index::PythonScopeFacts>,
    ) -> Option<Arc<brokk_bifrost_python::usage_index::PythonScopeFacts>> {
        bundle_fill("scope_facts_by_file", || {
            cache::read_optional_memo(
                self,
                &self.memos().scope_facts_by_file,
                file.clone(),
                || build().map(Arc::new),
                |_, _| 1,
            )
        })
    }

    fn usage_index(&self) -> Arc<PythonUsageIndex> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        self.usage_index(token, &|| true)
            .expect("uncancelled Python usage index")
    }

    fn usage_index_with_cancellation(
        &self,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Option<Arc<PythonUsageIndex>> {
        let scope = AnalyzerQueryScope::new(self);
        self.usage_index(scope.token(), &|| !cancellation.is_cancelled())
    }
}

impl CodeUnitIndex for PythonAnalyzer {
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
    // Python path modules additionally hydrate the selected published module
    // name and its package context, through the inner path-symbol reader.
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
    }

    fn materialization_records(
        &self,
        file: &ProjectFile,
    ) -> Vec<brokk_bifrost_core::analyzer::structural::materialization::MaterializationRecord> {
        self.inner.materialization_records(file)
    }

    fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        self.inner.definitions(fq_name)
    }

    delegate_inner_methods! {
        fn prefetch_definitions(&self, fq_names: &[String]);
    }

    delegate_inner_methods! {
        fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit>;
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

    fn project(&self) -> &dyn Project {
        self.inner.adapter().project()
    }

    fn parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        self.inner.structural_parent_of(code_unit)
    }

    delegate_inner_methods! {
        fn get_all_declarations(&self) -> Vec<CodeUnit>;
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        let mut rendered = String::new();
        render_skeleton_recursive(self, code_unit, "", false, &mut rendered);
        brokk_bifrost_analysis::analyzer::common::normalize_skeleton(rendered)
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        let mut rendered = String::new();
        render_skeleton_recursive(self, code_unit, "", true, &mut rendered);
        brokk_bifrost_analysis::analyzer::common::normalize_skeleton(rendered)
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        if !include_comments {
            return self.inner.get_sources(code_unit, false);
        }

        let mut ranges = if code_unit.is_function() {
            let mut grouped = Vec::new();
            for candidate in self.inner.definitions(&code_unit.fq_name()) {
                if candidate.source() == code_unit.source() {
                    grouped.extend(self.inner.ranges(&candidate).iter().copied());
                }
            }
            grouped
        } else {
            self.inner.ranges(code_unit).to_vec()
        };

        let Some(source) = self.inner.file_source(code_unit.source()) else {
            return BTreeSet::new();
        };

        ranges.sort_by_key(|range| range.start_byte);
        ranges
            .into_iter()
            .filter_map(|range| {
                let start_byte = python_expanded_comment_start(&source, range.start_byte);
                source.get(start_byte..range.end_byte).map(str::to_string)
            })
            .collect()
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
}

impl IAnalyzer for PythonAnalyzer {
    brokk_bifrost_analysis::forward_query_read_ledger!();
    delegate_inner_procedure_fact_methods!();

    forward_relational_definition_batch!();

    #[cfg(any(test, feature = "test-support"))]
    fn test_hooks(&self) -> &dyn brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks {
        self
    }

    forward_file_identity_invalidation!();

    fn working_tree_identity(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_core::gitblob::WorkingTreeIdentity>> {
        self.inner.working_tree_identity()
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
            (Self::from_inner(inner, self.memo_budget), effects)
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

    fn semantic_diagnostics(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        let scope = AnalyzerQueryScope::new(self);
        diagnostics::collect_python_semantic_diagnostics(self, scope.token(), file, source)
    }

    delegate_inner_methods! {
        fn extract_call_receiver(&self, reference: &str) -> Option<String>;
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

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        Some(self)
    }

    fn python_class_hierarchy_provider_for(
        &self,
        _declaration: &CodeUnit,
    ) -> Option<&dyn brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonClassHierarchyProvider>
{
        Some(self)
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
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
        fn contains_tests(&self, file: &ProjectFile) -> bool;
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
            Language::Python,
            |source| detect_python_test_assertion_smells(file, source, &weights),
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
            Language::Python,
            |code_unit| build_clone_candidate_data(self, code_unit, weights),
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks for PythonAnalyzer {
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

impl TestDetectionProvider for PythonAnalyzer {}

#[doc(hidden)]
pub struct PythonSupport;

fn unshadowed_builtin_print_parameter_count(site: &ExternalCalleeSite<'_>) -> Option<u32> {
    let start = site.callee_start_byte;
    let end = start.saturating_add("print".len());
    let reference = site
        .tree
        .root_node()
        .named_descendant_for_byte_range(start, end)?;
    let call = reference.parent()?;
    if reference.kind() != "identifier"
        || reference.utf8_text(site.source.as_bytes()).ok() != Some("print")
        || call.kind() != "call"
        || call
            .child_by_field_name("function")
            .is_none_or(|function| function.id() != reference.id())
        || type_flow::builtin_base_is_unshadowed(reference, site.source) != Some(true)
    {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    u32::try_from(arguments.named_children(&mut cursor).count()).ok()
}

#[derive(Clone)]
enum CtypesModuleValue {
    Lookup(String),
    Library(String),
    Symbol { library: String, member: String },
}

fn ctypes_library_identity(value: &str) -> Option<String> {
    let file_name = std::path::Path::new(value)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)?;
    let without_lib = file_name.strip_prefix("lib").unwrap_or(file_name);
    let name = [".dylib", ".dll", ".so"]
        .into_iter()
        .find_map(|suffix| without_lib.strip_suffix(suffix))
        .or_else(|| {
            let versioned_so = without_lib.find(".so.")?;
            let version = &without_lib[versioned_so + 4..];
            (!version.is_empty()
                && version
                    .chars()
                    .all(|character| character.is_ascii_digit() || character == '.'))
            .then_some(&without_lib[..versioned_so])
        })
        .unwrap_or(without_lib);
    (!name.is_empty()
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_'))
    .then(|| name.to_owned())
}

fn imported_python_module_path(
    expression: tree_sitter::Node<'_>,
    source: &str,
    imports: &HashMap<String, String>,
) -> Option<String> {
    let path = python_static_attribute_path(expression)?;
    let root = node_source_text(path.first().copied()?, source);
    let mut canonical = imports.get(root)?.clone();
    for segment in path.iter().skip(1) {
        canonical.push('.');
        canonical.push_str(node_source_text(*segment, source));
    }
    Some(canonical)
}

fn ctypes_value_from_expression(
    expression: tree_sitter::Node<'_>,
    source: &str,
    imports: &HashMap<String, String>,
    lookups: &HashMap<String, String>,
    libraries: &HashMap<String, String>,
    symbols: &HashMap<String, (String, String)>,
) -> Option<CtypesModuleValue> {
    if expression.kind() == "identifier" {
        let name = node_source_text(expression, source);
        return lookups
            .get(name)
            .cloned()
            .map(CtypesModuleValue::Lookup)
            .or_else(|| libraries.get(name).cloned().map(CtypesModuleValue::Library))
            .or_else(|| {
                symbols
                    .get(name)
                    .map(|(library, member)| CtypesModuleValue::Symbol {
                        library: library.clone(),
                        member: member.clone(),
                    })
            });
    }
    if expression.kind() == "attribute"
        && let Some(path) = python_static_attribute_path(expression)
        && path.len() == 2
        && let Some((receiver, member)) = path.first().zip(path.last())
        && let Some(library) = libraries.get(node_source_text(*receiver, source))
    {
        return Some(CtypesModuleValue::Symbol {
            library: library.clone(),
            member: node_source_text(*member, source).to_owned(),
        });
    }
    if expression.kind() != "call" {
        return None;
    }
    let function = expression.child_by_field_name("function")?;
    let canonical_function = imported_python_module_path(function, source, imports)?;
    let arguments = expression.child_by_field_name("arguments")?;
    let first_argument = {
        let mut cursor = arguments.walk();
        arguments.named_children(&mut cursor).next()?
    };
    if canonical_function == "ctypes.util.find_library" {
        return ctypes_library_identity(python_plain_string_literal(first_argument, source)?)
            .map(CtypesModuleValue::Lookup);
    }
    if canonical_function == "ctypes.CDLL" {
        let library = if first_argument.kind() == "call" {
            match ctypes_value_from_expression(
                first_argument,
                source,
                imports,
                lookups,
                libraries,
                symbols,
            )? {
                CtypesModuleValue::Lookup(library) => library,
                CtypesModuleValue::Library(_) | CtypesModuleValue::Symbol { .. } => return None,
            }
        } else if first_argument.kind() == "identifier" {
            lookups
                .get(node_source_text(first_argument, source))?
                .clone()
        } else {
            ctypes_library_identity(python_plain_string_literal(first_argument, source)?)?
        };
        return Some(CtypesModuleValue::Library(library));
    }
    None
}

fn python_call_parts<'tree>(
    site: &ExternalCalleeSite<'tree>,
) -> Option<(tree_sitter::Node<'tree>, tree_sitter::Node<'tree>)> {
    let start = site.callee_start_byte;
    let mut callee = site
        .tree
        .root_node()
        .named_descendant_for_byte_range(start, start.checked_add(1)?)?;
    loop {
        let parent = callee.parent()?;
        if parent.kind() == "attribute" && parent.child_by_field_name("attribute") == Some(callee) {
            callee = parent;
            continue;
        }
        if parent.kind() == "call" && parent.child_by_field_name("function") == Some(callee) {
            return Some((callee, parent));
        }
        return None;
    }
}

fn ctypes_loaded_symbol_identity(site: &ExternalCalleeSite<'_>) -> Option<ImportedExternalCallee> {
    let (callee, call) = python_call_parts(site)?;
    let root = site.tree.root_node();
    let path = python_static_attribute_path(callee)?;
    let source = site.source;
    let reference_name = node_source_text(path.first().copied()?, source);
    let mut imports = HashMap::default();
    let mut lookups = HashMap::default();
    let mut libraries = HashMap::default();
    let mut symbols = HashMap::default();
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        if statement.start_byte() >= callee.start_byte() {
            break;
        }
        if matches!(
            statement.kind(),
            "import_statement" | "import_from_statement"
        ) {
            for import in python_import_infos_from_node(statement, source) {
                let Some(local) = import.identifier.as_deref() else {
                    continue;
                };
                let Some(details) = python_import_details(&import) else {
                    continue;
                };
                let canonical = match details {
                    PythonImportDetails::Import { module, alias } => {
                        if module != "ctypes" && !module.starts_with("ctypes.") {
                            None
                        } else if alias.is_some() {
                            Some(module)
                        } else {
                            Some("ctypes".to_owned())
                        }
                    }
                    PythonImportDetails::FromImport {
                        module,
                        name,
                        wildcard: false,
                        ..
                    } if module == "ctypes" || module == "ctypes.util" => {
                        Some(format!("{module}.{name}"))
                    }
                    PythonImportDetails::FromImport { .. } => None,
                };
                imports.remove(local);
                lookups.remove(local);
                libraries.remove(local);
                symbols.remove(local);
                if let Some(canonical) = canonical {
                    imports.insert(local.to_owned(), canonical);
                }
            }
            continue;
        }
        if statement.kind() != "expression_statement" {
            continue;
        }
        let Some(assignment) = statement.named_child(0) else {
            continue;
        };
        if assignment.kind() != "assignment" {
            continue;
        }
        let (targets, value) = python_assignment_chain(assignment);
        let Some(value) = value else {
            continue;
        };
        if targets.is_empty() || targets.iter().any(|target| target.kind() != "identifier") {
            continue;
        }
        let value =
            ctypes_value_from_expression(value, source, &imports, &lookups, &libraries, &symbols);
        for target in targets {
            let name = node_source_text(target, source);
            imports.remove(name);
            lookups.remove(name);
            libraries.remove(name);
            symbols.remove(name);
            match value.as_ref() {
                Some(CtypesModuleValue::Lookup(library)) => {
                    lookups.insert(name.to_owned(), library.clone());
                }
                Some(CtypesModuleValue::Library(library)) => {
                    libraries.insert(name.to_owned(), library.clone());
                }
                Some(CtypesModuleValue::Symbol { library, member }) => {
                    symbols.insert(name.to_owned(), (library.clone(), member.clone()));
                }
                None => {}
            }
        }
    }
    let (library, member) = if path.len() == 1 {
        symbols.get(reference_name).cloned()?
    } else if path.len() == 2 {
        let member = node_source_text(*path.last()?, source);
        (libraries.get(reference_name)?.clone(), member.to_owned())
    } else {
        return None;
    };
    if !matches!(
        brokk_bifrost_python::bindings::python_name_resolution_at(
            reference_name,
            path.first().copied()?,
            source,
        ),
        brokk_bifrost_python::bindings::PythonLexicalNameResolution::Unbound
    ) {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let parameter_count = u32::try_from(arguments.named_children(&mut cursor).count()).ok()?;
    let canonical_callee = format!("{library}.{member}");
    let proof =
        brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof::python_imported_call(
            canonical_callee,
            parameter_count,
        );
    Some(ImportedExternalCallee::proven(
        proof,
        brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
            Language::Python,
            library.as_str(),
            member.as_str(),
        ),
    ))
}

pub(crate) fn python_external_callee_identity_with(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    callee_text: &str,
    site: Option<&ExternalCalleeSite<'_>>,
    imported_identity: impl FnOnce(
        &PythonAnalyzer,
        &ExternalCalleeSite<'_>,
    ) -> Result<
        Option<ImportedExternalCallee>,
        brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
    >,
) -> Result<
    Option<ImportedExternalCallee>,
    brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
> {
    let Some(site) = site else { return Ok(None) };
    if callee_text == "print"
        && let Some(parameter_count) = unshadowed_builtin_print_parameter_count(site)
    {
        return Ok(Some(ImportedExternalCallee::proven(
                brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof::python_builtin_call(
                    "builtins.print",
                    parameter_count,
                ),
                brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
                    Language::Python,
                    "builtins",
                    "print",
                ),
            )));
    }
    let Some(python) = resolve_analyzer::<PythonAnalyzer>(analyzer) else {
        return Ok(None);
    };
    let scope = AnalyzerQueryScope::new(python);
    if python_imports_ctypes(python, scope.token(), file)
        && let Some(identity) = ctypes_loaded_symbol_identity(site)
    {
        return Ok(Some(identity));
    }
    imported_identity(python, site)
}

pub(crate) fn python_imported_model_call_identity_with_request(
    analyzer: &dyn IAnalyzer,
    python: &PythonAnalyzer,
    file: &ProjectFile,
    site: &ExternalCalleeSite<'_>,
    request: &mut crate::analyzer::usages::get_definition::python::PythonDefinitionBatchOperation<
        '_,
    >,
) -> Result<
    Option<ImportedExternalCallee>,
    brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
> {
    let Some((callee, call)) = python_call_parts(site) else {
        return Ok(None);
    };
    if let Some(identity) = python_external_receiver_method_identity(
        analyzer, python, file, site, callee, call, request,
    ) {
        return Ok(Some(identity));
    }
    // Imported callable identity is the definition path's native selection
    // and admission. Receiver-member inventory above is a separate question.
    let evidence = request.definition_at_range(
        analyzer,
        file,
        site.source,
        site.tree,
        callee.start_byte()..callee.end_byte(),
    )?;
    Ok(evidence.and_then(|(_, evidence)| {
        Some(ImportedExternalCallee::proven(
            evidence.exact_external_call?,
            evidence.external_callee_identity?,
        ))
    }))
}

fn python_external_receiver_method_identity(
    analyzer: &dyn IAnalyzer,
    python: &PythonAnalyzer,
    file: &ProjectFile,
    site: &ExternalCalleeSite<'_>,
    callee: tree_sitter::Node<'_>,
    call: tree_sitter::Node<'_>,
    request: &mut crate::analyzer::usages::get_definition::python::PythonDefinitionBatchOperation<
        '_,
    >,
) -> Option<ImportedExternalCallee> {
    if callee.kind() != "attribute" {
        return None;
    }
    let receiver = callee.child_by_field_name("object")?;
    let member = callee
        .child_by_field_name("attribute")?
        .utf8_text(site.source.as_bytes())
        .ok()?;
    let receiver_start = receiver.start_byte();
    let receiver_end = receiver.end_byte();
    let receiver_site = ResolvedReferenceSite {
        path: brokk_bifrost_core::path_utils::rel_path_string(file),
        text: receiver.utf8_text(site.source.as_bytes()).ok()?.to_owned(),
        range: Range {
            start_byte: receiver_start,
            end_byte: receiver_end,
            start_line: receiver.start_position().row + 1,
            end_line: receiver.end_position().row + 1,
        },
        focus_start_byte: receiver_start,
        focus_end_byte: receiver_end,
    };
    let _scope = AnalyzerQueryScope::new(python);
    let receiver_type = match request.resolve_type_bounded(
        brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
            analyzer,
            file,
            source: site.source,
            tree: Some(site.tree),
            site: &receiver_site,
            budget: INTERACTIVE_TYPE_LOOKUP_BUDGET,
            cancellation: None,
        },
    ) {
        BoundedResolution::Complete { value, .. } => value,
        BoundedResolution::Exceeded { .. }
        | BoundedResolution::Unavailable { .. }
        | BoundedResolution::Cancelled { .. } => return None,
    };
    if receiver_type.status != TypeLookupStatus::Resolved || receiver_type.types.len() != 1 {
        return None;
    }
    let receiver_type = receiver_type.types.first()?;
    let model_id = receiver_type.semantic_model_id.as_deref()?;
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let owner_match = overlay.symbols_with_id_for(model_id, "python");
    let [owner] = owner_match.records.as_slice() else {
        return None;
    };
    if owner_match.disposition
        != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
        || owner.kind
            != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Class
        || owner.language != Language::Python.config_label()
        || owner.qualified_name != receiver_type.fqn
        || owner.provenance.ambiguous
        || owner.provenance.completeness
            != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness::Complete
    {
        return None;
    }
    let declaration = python_external_member_declaration(&overlay, &owner.id, member)?;
    if declaration.kind
        != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Method
        || !declaration.has_receiver()
        || !declaration.has_complete_callable_shape_evidence()
        || declaration.structured_signature().is_none()
        || declaration.provenance.ambiguous
        || declaration.provenance.completeness
            != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness::Complete
    {
        return None;
    }
    let declaration_owner_id = declaration.owner_id.as_deref()?;
    let declaration_owner_match = overlay.symbols_with_id_for(declaration_owner_id, "python");
    let [declaration_owner] = declaration_owner_match.records.as_slice() else {
        return None;
    };
    if declaration_owner_match.disposition
        != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
        || declaration_owner.kind
            != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Class
        || declaration_owner.language != Language::Python.config_label()
        || declaration_owner.provenance.ambiguous
        || declaration_owner.provenance.completeness
            != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness::Complete
    {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let parameter_count = u32::try_from(arguments.named_children(&mut cursor).count()).ok()?;
    let proof =
        brokk_bifrost_analysis::analyzer::usages::get_definition::ExactExternalCallProof::python_bound_external_member(
            &declaration_owner.qualified_name,
            member,
            parameter_count,
        );
    Some(ImportedExternalCallee::proven(
        proof,
        brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
            Language::Python,
            declaration_owner.qualified_name.as_str(),
            member,
        ),
    ))
}

fn python_imports_ctypes(
    python: &PythonAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> bool {
    python
        .import_binder_of(token, file)
        .bindings
        .values()
        .any(|binding| matches!(binding.module_specifier.as_str(), "ctypes" | "ctypes.util"))
}

impl LanguageSupport for PythonSupport {
    fn member_name_is_one_runtime_callable(&self) -> bool {
        true
    }

    fn identity_receiver_lookup(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy {
        brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy::ReceiverOnly
    }

    fn policy_lowering_identity(
        &self,
        models: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity> {
        Some(semantic::policy_lowering_identity(models))
    }

    fn native_member_attribution(
        &self,
        _analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        context: &brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::ProjectedNativeMemberContext,
        _outcome: brokk_bifrost_core::analyzer::structural::resolution::CandidateOutcome,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::NativeMemberAttribution> {
        use brokk_bifrost_analysis::analyzer::languages::supertype_member_attribution;
        Some(supertype_member_attribution(context))
    }

    fn admit_selected_external_binding(
        &self,
        analyzer: &dyn IAnalyzer,
        request: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedExternalBindingRequest<'_>,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedExternalBindingRead
    {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedExternalBindingRead as Read;
        use external_authority::native::{PythonExternalAuthority, PythonExternalAuthorityResult};
        if cancellation.is_cancelled() {
            return Read::Cancelled;
        }
        if !request.selected.identity_is_unique {
            return Read::unavailable();
        }
        let Some(active) = analyzer.active_semantic_model_snapshot() else {
            return Read::unavailable();
        };
        let mut authority = PythonExternalAuthority::new(
            analyzer,
            request.file,
            &active,
            active.python_runtime(),
            cancellation,
        )
        .with_selected_snapshot(request.snapshot);
        match authority
            .check(&request.selected.boundary, request.path)
            .as_ref()
        {
            PythonExternalAuthorityResult::Checked(identity) => {
                // A field's declared type describes the module's own value.
                // Reuse the existing source authority before admitting that
                // value binding; a write or escaped module withholds it.
                if identity.kind()
                    == external_authority::native::PythonExternalIdentityKind::ModuleValue
                {
                    let canonical = external_authority::native::imported_spelling(
                        &request.selected.boundary,
                        &request.selected.remaining_member_path,
                    );
                    let Some((member, module)) = canonical.split_last() else {
                        return Read::unavailable();
                    };
                    let Some(python) = resolve_analyzer::<PythonAnalyzer>(analyzer) else {
                        return Read::unavailable();
                    };
                    let module = module.join(".");
                    let unchanged = python.cached_module_member_mutation_free(&module, member, || {
                        brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::python_workspace_module_member_mutation_free(
                            analyzer, &module, member, 200_000, &|| !cancellation.is_cancelled())
                    });
                    if cancellation.is_cancelled() {
                        return Read::Cancelled;
                    }
                    if !unchanged {
                        return Read::Refused {
                            code: "python_runtime_provider_incomplete",
                            detail: format!(
                                "module field {canonical:?} is written or its module escapes"
                            ),
                        };
                    }
                }
                match identity.model_symbol(analyzer) {
                    Ok(symbol) => Read::Admitted(Box::new((*symbol).clone())),
                    Err(refusal) => Read::Refused {
                        code: refusal.kind.code(),
                        detail: refusal.to_string(),
                    },
                }
            }
            PythonExternalAuthorityResult::Open(refusal)
            | PythonExternalAuthorityResult::Stale(refusal)
            | PythonExternalAuthorityResult::Ambiguous(refusal) => Read::Refused {
                code: refusal.kind.code(),
                detail: refusal.to_string(),
            },
            PythonExternalAuthorityResult::Cancelled => Read::Cancelled,
        }
    }

    fn default_definition_points(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        self.structural_receiver()
    }

    fn lexical_definitions_are_authoritative(&self) -> bool {
        false
    }

    fn supports_selected_resolution_overlays(&self) -> bool {
        true
    }

    fn reconcile_workspace_build_context(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        _changed: Option<&BTreeSet<ProjectFile>>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects,
    > {
        let Some(python) = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()) else {
            return Ok(
                brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::Paths(
                    Default::default(),
                ),
            );
        };
        let snapshots = python.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("python").expect("selected Python snapshot");
        if python.reconcile_outcome_for(snapshot).is_some() {
            return Ok(
                brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::Paths(
                    Default::default(),
                ),
            );
        }
        python.reconcile_native_environment(
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )?;
        // This producer reconciles native unit summaries for the already
        // published snapshot; it never replaces source versions or parse keys.
        Ok(brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::no_changes())
    }

    fn open_receiver_request<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::languages::ReceiverRequest + 'a>> {
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer)?;
        Some(Box::new(
            native_request::definition_lookup::PythonReceiverRequest::open(python, cancellation),
        ))
    }

    /// Prove exact external receiver identities using this language's type flow.
    fn exact_external_receiver_identities(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        call: &brokk_bifrost_analysis::analyzer::semantic::SemanticCallSite,
    ) -> Option<Vec<brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity>>{
        python_exact_external_receiver_identities(workspace, procedure, call)
    }

    /// Select an effective external member under this language's inheritance rules.
    fn external_member_declaration(
        &self,
        overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
        owner_id: &str,
        member: &str,
    ) -> Option<Arc<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol>> {
        python_external_member_declaration(overlay, owner_id, member)
    }

    /// Prove the external class produced by a constructor call.
    fn external_class_call_identity(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        call: &brokk_bifrost_analysis::analyzer::semantic::SemanticCallSite,
    ) -> Option<brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassIdentity> {
        python_external_class_call_identity(workspace, procedure, call)
    }

    fn workspace_semantic_diagnostics(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> Option<brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport> {
        // Python's environment proof lives on the analyzer a host activated
        // packs against, which is this composite one and not the delegate. A
        // request routed straight to the delegate would see no overlay and no
        // discovery evidence, and would report every external import as an
        // unknown boundary.
        Some(diagnostics::collect_python_semantic_diagnostics(
            workspace, token, file, source,
        ))
    }

    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_python::PythonKnowledge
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
                PythonAnalyzer::new_with_config_store_context(
                    project,
                    config,
                    store_context,
                    progress,
                )?,
            ),
        )
    }

    fn workspace_module_member_mutation_free(
        &self,
        analyzer: &dyn IAnalyzer,
        module: &str,
        member: &str,
        max_nodes: usize,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<bool> {
        mutation_facts::module_member_mutation_free(analyzer, module, member, max_nodes, keep_going)
    }

    fn workspace_fact_answer(
        &self,
        analyzer: &dyn IAnalyzer,
        family: WorkspaceFactFamily,
        language: Language,
        subject: &FactSubject,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest> {
        if language != Language::Python {
            return None;
        }
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer)?;
        match (family, subject) {
            (
                WorkspaceFactFamily::PythonModuleSpellings
                | WorkspaceFactFamily::PythonDescendants
                | WorkspaceFactFamily::PythonReverseImports
                | WorkspaceFactFamily::PythonUsageIndex,
                FactSubject::Whole,
            ) => python.workspace_authority_answer(family),
            (WorkspaceFactFamily::PythonSavedDefaults, FactSubject::Whole) => {
                Some(python.saved_default_argument_safety().fact_fingerprint())
            }
            (
                WorkspaceFactFamily::PythonModuleMemberMutation,
                FactSubject::NamedMember { owner, member },
            ) => Some(mutation_facts::answer_digest(
                mutation_facts::module_member_mutation_free(
                    analyzer,
                    owner,
                    member,
                    200_000,
                    &|| true,
                )
                .unwrap_or(false),
            )),
            (
                WorkspaceFactFamily::PythonClassMemberMutation,
                FactSubject::NameGroupMember { names, member },
            ) => Some(mutation_facts::answer_digest(
                mutation_facts::class_member_mutation_free(analyzer, names, member),
            )),
            (WorkspaceFactFamily::PythonEnvironmentBinding, FactSubject::Named { name })
                if name.as_ref() == "reconcile" =>
            {
                let snapshots = python.inner.request_workspace_snapshots_for_reads()?;
                let snapshot = snapshots.get("python").expect("selected Python snapshot");
                native_request::reconcile_outcome_answer(
                    python.reconcile_outcome_for(snapshot).as_ref(),
                )
            }
            (
                WorkspaceFactFamily::PythonEnvironmentBinding,
                FactSubject::FileNamedMember {
                    rel_path,
                    owner,
                    member,
                    environment,
                },
            ) => external_authority::environment_binding_answer(
                analyzer,
                rel_path,
                owner,
                member,
                *environment,
            ),
            _ => None,
        }
    }

    fn external_field_read_discharges_gap(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        gap: &brokk_bifrost_analysis::analyzer::semantic::SemanticGap,
    ) -> bool {
        type_flow::python_external_field_read_discharges_gap(workspace, procedure, gap)
    }

    fn expand_imported_external_callee(
        &self,
        _analyzer: &dyn IAnalyzer,
        _file: &ProjectFile,
        _callee_text: &str,
        _site: Option<&ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<ImportedExternalCallee>,
        brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
    > {
        // Python expansion requires the retained definition operation.
        Ok(None)
    }

    fn procedure_syntax_roles(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles> {
        Some(semantic::PROCEDURE_SYNTAX_ROLES)
    }

    fn qualified_hierarchy_target(
        &self,
        declaring_locator_path: Option<&str>,
        declaring_qualified_name: &str,
        target: &str,
    ) -> Option<String> {
        if target.contains('.') {
            return None;
        }
        let module = declaring_locator_path
            .and_then(|path| external::python_module_name_from_relative(std::path::Path::new(path)))
            .or_else(|| {
                declaring_qualified_name
                    .rsplit_once('.')
                    .map(|(module, _)| module.to_owned())
            })?;
        Some(external::python_qualified_base_name(target, &module).into_owned())
    }

    fn signature_metadata_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<SignatureMetadata>> {
        resolve_analyzer::<PythonAnalyzer>(analyzer)
            .map(|python| python.signature_metadata_limited(unit, limit))
    }

    fn signatures_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        resolve_analyzer::<PythonAnalyzer>(analyzer)
            .map(|python| python.signatures_limited(unit, limit))
    }

    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>> {
        brokk_bifrost_analysis::analyzer::languages::with_resolved_analyzer::<PythonAnalyzer, _>(
            analyzer,
            |python| python.ranges_limited(unit, limit),
        )
    }

    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider> {
        brokk_bifrost_analysis::analyzer::multi_analyzer::forward_query_provider::<PythonAnalyzer>(
            analyzer,
        )
    }

    fn refine_resolved_call_targets(
        &self,
        _analyzer: &dyn IAnalyzer,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
        _site: &brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite<'_>,
        targets: &mut [brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchTarget],
    ) {
        // Without the retained operation, refuse proof without ambient reads.
        for target in targets {
            target.proof = brokk_bifrost_core::analyzer::usages::model::UsageProof::Unproven;
        }
    }

    fn saved_default_argument_safety(
        &self,
        analyzer: &dyn IAnalyzer,
    ) -> Option<Arc<SavedDefaultArgumentSafety>> {
        resolve_analyzer::<PythonAnalyzer>(analyzer)
            .map(PythonAnalyzer::saved_default_argument_safety)
    }

    fn ecosystem(&self) -> UsageEcosystem {
        UsageEcosystem::Python
    }

    fn dependency_pack_resolver(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver>{
        Some(&dependency_packs::PythonDependencyResolver)
    }

    fn publish_dependency_runtime(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        config: &brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        activation: &mut brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRequest,
        context: &brokk_bifrost_analysis::analyzer::workspace::DependencyPackWorkspaceContext<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::store::python_runtime::PythonRuntimeProviderPublication>,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    >{
        dependency_packs::python_runtime_publication(workspace, config, activation, context)
    }

    fn reference_usage_strategy(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
        &native_usages::PythonNativeUsageStrategy
    }

    fn selected_inverse_reference_provider(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedInverseReferenceProvider>{
        Some(&selected_reverse::PythonNativeSelectedInverseProvider)
    }

    fn reference_graph_backend(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
        brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Native(
            &native_graph::PythonNativeWorkspaceGraphProvider,
        )
    }

    fn definition_value_identity(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        source: &str,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::usages::get_definition::ResolvedValueIdentity>,
        brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
    > {
        crate::analyzer::usages::get_definition::python::definition_value_identity(
            analyzer,
            request,
            file,
            source,
            cancellation,
        )
    }

    fn release_definition_file(
        &self,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'_, '_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    ) {
        crate::analyzer::usages::get_definition::python::release_definition_file(context, file);
    }

    #[allow(clippy::too_many_arguments)]
    fn definition_tree(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        language: brokk_bifrost_core::analyzer::model::Language,
        source: &str,
        primary_tree: Option<&tree_sitter::Tree>,
    ) -> Option<tree_sitter::Tree> {
        // A supplied tree was parsed from these exact bytes by the ordinary
        // parser, which is the tree this hook would otherwise select or build.
        if let Some(tree) = primary_tree {
            return Some(tree.clone());
        }
        crate::analyzer::usages::get_definition::python::definition_tree(
            analyzer, token, file, language, source,
        )
    }

    fn definition_declared_import_route(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        leading: &str,
        evidence: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryEvidence,
    ) -> bool {
        let Some(provider) = analyzer.import_analysis_provider_for_file(file) else {
            return false;
        };
        provider.import_info_of(token, file).iter().any(|import| {
            let binds = import.is_wildcard || import.local_name() == Some(leading);
            binds
                && import
                    .path
                    .as_ref()
                    .is_some_and(|path| evidence.declares_module_path(&path.render_segments(".")))
        })
    }

    fn definition_site_for_focus(
        &self,
        site: brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        tree: &tree_sitter::Tree,
        source: &str,
        start: Option<usize>,
        end: Option<usize>,
    ) -> brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
        crate::analyzer::usages::get_definition::python::python_site_for_focus(
            site, tree, source, start, end,
        )
    }

    fn definition_batch_resolver<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<
        Box<
            dyn brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchResolver<
                    'a,
                > + 'a,
        >,
    > {
        crate::analyzer::usages::get_definition::python::definition_batch_resolver(analyzer)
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
        crate::analyzer::usages::get_definition::python::resolve_definition_dispatch(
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
        crate::analyzer::usages::get_definition::python::python_call_reference_candidate(node)
    }

    fn dead_code(&self) -> DeadCodeSupport {
        DeadCodeSupport {
            strategy: Some(&native_usages::PythonNativeUsageStrategy),
            bulk: None,
        }
    }

    fn dead_code_coverage(
        &self,
        analyzer: &dyn IAnalyzer,
        candidates: &[CodeUnit],
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::languages::DeadCodeCoverage,
    > {
        native_dead_code::coverage(analyzer, candidates)
    }

    fn dead_code_reason_is_scope(
        &self,
        reason: &brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason,
    ) -> bool {
        native_dead_code::reason_is_scope(reason)
    }

    fn dead_code_reference_scope(&self, analyzer: &dyn IAnalyzer) -> Option<HashSet<ProjectFile>> {
        Some({
            analyzer
                .analyzed_files_for_language(Language::Python)
                .into_iter()
                .collect()
        })
    }

    fn dead_code_usage_result(
        &self,
        result: brokk_bifrost_core::analyzer::usages::model::FuzzyResult,
    ) -> brokk_bifrost_core::analyzer::usages::model::FuzzyResult {
        native_dead_code::usage_result(result)
    }

    fn structural_receiver(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        Some(&PythonSupport)
    }

    fn type_flow_adapter(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic::type_flow::TypeFlowAdapter>
    {
        Some(&type_flow::PythonTypeFlowAdapter)
    }

    /// Protected: these are the importer files of the target's inferred export names,
    /// which the generic import-graph walk misses whenever the import goes through a
    /// package `__init__` re-export rather than the defining module.
    fn candidate_augmentation(&self, _ctx: &CandidateCtx<'_>) -> Option<CandidateAugmentation> {
        None
    }
}

impl StructuralReceiverResolver for PythonSupport {
    fn reuses_request_scoped_native_points(&self) -> bool {
        true
    }

    fn resolve_type_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome> {
        native_request::definition_lookup::resolve_type_bounded(query)
    }

    fn resolve_definition_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        native_request::definition_lookup::resolve_definition_bounded(query)
    }

    fn resolve_definition_with_call_evidence_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<(
        DefinitionLookupOutcome,
        brokk_bifrost_analysis::analyzer::usages::get_definition::CallEvidence,
    )> {
        native_request::definition_lookup::resolve_definition_with_call_evidence_bounded(query)
    }
}

impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for PythonAnalyzer {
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
        Box::new(PythonAnalyzer::clone_with_project(self, project))
    }

    fn clone_for_index_warm(
        &self,
        project: Arc<dyn Project>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(PythonAnalyzer::clone_with_project(self, project))
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        Some(self)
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
        Box::new(PythonAnalyzer::update_all_with_progress(self, progress))
    }

    brokk_bifrost_analysis::delegate_generation_membership_updates!(PythonAnalyzer);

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
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationEvidence, SemanticModelActivationRequest,
    };

    use brokk_bifrost_analysis::analyzer::store::StoreError;

    use brokk_bifrost_analysis::analyzer::workspace::DependencyPackWorkspaceContext;

    use brokk_bifrost_analysis::analyzer::workspace::READS_FILES_ONLY;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::project::Project;

    use crate::analyzer::PythonDependencyPackAdapter;

    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    use crate::analyzer::resolve_python_semantic_pack_dependencies;
    pub(crate) struct PythonDependencyResolver;

    impl DependencyResolver for PythonDependencyResolver {
        fn adapter(&self) -> &'static dyn DependencyPackAdapter {
            &PythonDependencyPackAdapter
        }

        fn dependency_inputs(&self) -> &'static [&'static str] {
            // Python discovery reads distribution metadata under the roots the
            // host configures, plus the workspace's own toolchain declaration
            // files, which key the standard-library pack selection (#1869).
            // The lock and requirements files key the artifact-less package
            // activation rows of a workspace without one (#14581).
            &[
                "METADATA",
                "RECORD",
                "top_level.txt",
                "pyproject.toml",
                ".python-version",
                "uv.lock",
                "poetry.lock",
                "requirements.txt",
            ]
        }

        fn bounds(&self, config: &AnalyzerConfig) -> DependencyResolverBounds {
            DependencyResolverBounds {
                max_files_walked: config
                    .python
                    .environment
                    .as_ref()
                    .map(|environment| environment.limits.max_files_per_distribution),
                ..READS_FILES_ONLY
            }
        }

        fn adjust_limits(&self, config: &AnalyzerConfig, limits: &mut DependencyPackLimits) {
            if let Some(environment) = &config.python.environment {
                limits.max_artifacts_per_dependency = limits
                    .max_artifacts_per_dependency
                    .max(environment.limits.max_files_per_distribution);
            }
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
            resolve_python_semantic_pack_dependencies(&config.python, project, limits, cancellation)
        }
    }

    pub(crate) fn python_runtime_publication(
        workspace: &WorkspaceAnalyzer,
        config: &AnalyzerConfig,
        activation: &mut SemanticModelActivationRequest,
        context: &DependencyPackWorkspaceContext<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::store::python_runtime::PythonRuntimeProviderPublication>,
        StoreError,
    >{
        use crate::analyzer::python::runtime_artifact as verified;

        use brokk_bifrost_analysis::analyzer::store::python_runtime as stored;
        if config.python.runtime_environments.is_empty() {
            return Ok(None);
        }
        let python = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            crate::analyzer::PythonAnalyzer,
        >(workspace.analyzer())
        .ok_or_else(|| StoreError::new("Python runtime configuration has no Python analyzer"))?;
        let (store, snapshot) = python.python_runtime_store_snapshot().ok_or_else(|| {
            StoreError::stale_generation("Python runtime configuration has no selected snapshot")
        })?;
        let incarnation = store.capture_workspace_projection_incarnation(&snapshot)?;
        let report = verified::verify_python_runtime_artifacts(
            workspace.analyzer().project().root(),
            &config.python.runtime_environments,
            &context.limits,
            Some(context.cancellation),
        );
        if report.cancelled() {
            return Err(StoreError::new("Python runtime verification cancelled"));
        }
        let configuration = serde_json::to_vec(&config.python.runtime_environments)
            .map_err(|error| StoreError::new(error.to_string()))?;
        let mut environments = Vec::new();
        for (index, environment) in config.python.runtime_environments.iter().enumerate() {
            let mut artifacts = Vec::new();
            for artifact in report
                .artifacts
                .iter()
                .filter(|artifact| artifact.environment_index == index)
            {
                let mut providers = Vec::new();
                let members = artifact
                    .modules
                    .iter()
                    .enumerate()
                    .map(|(member_index, module)| {
                        if let Some(name) = &module.import_name {
                            providers.push(stored::PythonRuntimeProviderInput {
                                import_name: name.clone(),
                                member_index: Some(member_index),
                                status: match module.import_status {
                                    verified::PythonRuntimeImportStatus::Unresolved => {
                                        stored::PythonRuntimeBindingStatus::Unresolved
                                    }
                                    verified::PythonRuntimeImportStatus::Conflict => {
                                        stored::PythonRuntimeBindingStatus::Conflict
                                    }
                                },
                            });
                        }
                        stored::PythonRuntimeMemberInput {
                            archive_member_path: module.archive_member_path.clone(),
                            installed_path: module.installed_path.clone(),
                            member_sha256: module.member_sha256.clone(),
                            installed_sha256: module.installed_sha256.clone(),
                            installed_bytes_match: module.installed_bytes_match,
                            role: match (module.runtime, module.stub) {
                                (true, false) => stored::PythonRuntimeMemberRole::Runtime,
                                (false, true) => stored::PythonRuntimeMemberRole::Stub,
                                (true, true) => stored::PythonRuntimeMemberRole::RuntimeAndStub,
                                (false, false) => stored::PythonRuntimeMemberRole::Other,
                            },
                            status: match module.status {
                                verified::PythonRuntimeModuleStatus::BytesMatched => {
                                    stored::PythonRuntimeStatus::BytesMatched
                                }
                                verified::PythonRuntimeModuleStatus::StubOnly => {
                                    stored::PythonRuntimeStatus::StubOnly
                                }
                                verified::PythonRuntimeModuleStatus::MissingInstalled => {
                                    stored::PythonRuntimeStatus::MissingInstalled
                                }
                                verified::PythonRuntimeModuleStatus::ContentMismatch => {
                                    stored::PythonRuntimeStatus::ContentMismatch
                                }
                                verified::PythonRuntimeModuleStatus::Unsupported => {
                                    stored::PythonRuntimeStatus::Unsupported
                                }
                                verified::PythonRuntimeModuleStatus::Unresolved => {
                                    stored::PythonRuntimeStatus::Unresolved
                                }
                            },
                            diagnostic: None,
                        }
                    })
                    .collect();
                if let Some(identity) = &artifact.identity {
                    activation.evidence.push(SemanticModelActivationEvidence {
                        language: "python".into(),
                        ecosystem: "python".into(),
                        package: Some(
                            brokk_bifrost_analysis::analyzer::semantic_model::CatalogCoordinate {
                                name: identity.purl().to_owned(),
                                version: None,
                            },
                        ),
                        module: None,
                        toolchain: None,
                        target: None,
                        configuration: None,
                        production_input_digest: None,
verified_raw_artifacts: (Some(identity.archive_sha256().to_owned())).into_iter().map(|sha256: String| brokk_bifrost_semantic::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic::analyzer::semantic_model::ExternalArtifactKind::PythonSource, &sha256)).collect(),
                    });
                }
                artifacts.push(stored::PythonRuntimeArtifactInput {
                    purl: artifact.coordinate.clone(),
                    raw_version: artifact.raw_version.clone(),
                    archive_sha256: artifact.archive_sha256.clone(),
                    archive_path: artifact.archive_path.clone(),
                    installed_root: artifact.installed_root.clone(),
                    status: match artifact.status {
                        verified::PythonRuntimeArtifactStatus::ArchiveVerified => {
                            stored::PythonRuntimeStatus::ArchiveVerified
                        }
                        verified::PythonRuntimeArtifactStatus::Incomplete => {
                            stored::PythonRuntimeStatus::Incomplete
                        }
                        verified::PythonRuntimeArtifactStatus::Unresolved => {
                            stored::PythonRuntimeStatus::Unresolved
                        }
                        verified::PythonRuntimeArtifactStatus::Conflicting => {
                            stored::PythonRuntimeStatus::Conflicting
                        }
                        verified::PythonRuntimeArtifactStatus::Cancelled => {
                            stored::PythonRuntimeStatus::Cancelled
                        }
                    },
                    diagnostic: None,
                    members,
                    providers,
                });
            }
            let frontiers = report
                .frontiers
                .iter()
                .filter(|frontier| frontier.environment_index == index)
                .map(|frontier| stored::PythonRuntimeFrontierInput {
                    kind: match frontier.kind {
                        verified::PythonRuntimeFrontierKind::ExtraInstalledCandidate => {
                            stored::PythonRuntimeFrontierKind::ExtraInstalledCandidate
                        }
                        verified::PythonRuntimeFrontierKind::SourceShadowCandidate => {
                            stored::PythonRuntimeFrontierKind::SourceShadowCandidate
                        }
                        verified::PythonRuntimeFrontierKind::CompetingRuntimeProvider => {
                            stored::PythonRuntimeFrontierKind::CompetingRuntimeProvider
                        }
                        verified::PythonRuntimeFrontierKind::NamespaceContributor => {
                            stored::PythonRuntimeFrontierKind::NamespaceContributor
                        }
                        verified::PythonRuntimeFrontierKind::PackageInitializerEffects => {
                            stored::PythonRuntimeFrontierKind::PackageInitializerEffects
                        }
                        verified::PythonRuntimeFrontierKind::CandidatePathCollision => {
                            stored::PythonRuntimeFrontierKind::CandidatePathCollision
                        }
                        verified::PythonRuntimeFrontierKind::CandidateIdentityUnknown => {
                            stored::PythonRuntimeFrontierKind::CandidateIdentityUnknown
                        }
                        verified::PythonRuntimeFrontierKind::MissingInstalledCandidate => {
                            stored::PythonRuntimeFrontierKind::MissingInstalledCandidate
                        }
                        verified::PythonRuntimeFrontierKind::SymlinkSkipped => {
                            stored::PythonRuntimeFrontierKind::SymlinkSkipped
                        }
                        verified::PythonRuntimeFrontierKind::PathUnreadable => {
                            stored::PythonRuntimeFrontierKind::PathUnreadable
                        }
                        verified::PythonRuntimeFrontierKind::ScanLimit => {
                            stored::PythonRuntimeFrontierKind::ScanLimit
                        }
                        verified::PythonRuntimeFrontierKind::ScanDepthLimit => {
                            stored::PythonRuntimeFrontierKind::ScanDepthLimit
                        }
                        verified::PythonRuntimeFrontierKind::ImportPathOrderUnknown => {
                            stored::PythonRuntimeFrontierKind::ImportPathOrderUnknown
                        }
                        verified::PythonRuntimeFrontierKind::ImportHookSemanticsUnknown => {
                            stored::PythonRuntimeFrontierKind::ImportHookSemanticsUnknown
                        }
                    },
                    root: frontier.root.clone(),
                    path: frontier.path.clone(),
                    import_name: frontier.import_name.clone(),
                    message: frontier.message.clone(),
                })
                .collect();
            let declared = report
                .declared_environments
                .get(index)
                .and_then(Option::as_ref);
            environments.push(stored::PythonRuntimeEnvironmentInput {
                declared_environment: declared.and(environment.declared_environment.clone()),
                project_config: declared.map(|proof| proof.project_config().clone()),
                source_scope: environment.source_root.clone(),
                status: if report.scope_complete() {
                    stored::PythonRuntimeStatus::ArchiveVerified
                } else {
                    stored::PythonRuntimeStatus::Incomplete
                },
                diagnostic: None,
                artifacts,
                frontiers,
            });
        }
        // Diagnostic formatting is SQL-independent, deterministic input evidence;
        // this aggregate never substitutes for a raw wheel artifact digest.
        let mut digest_input = configuration.clone();
        digest_input.extend(format!("{environments:?}").as_bytes());
        let evidence_digest =
            brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(&digest_input);
        let publication = store.publish_python_runtime_providers(
            &snapshot,
            incarnation,
            Some(brokk_bifrost_analysis::analyzer::store::workspace_inputs::WorkspaceConfigurationInput::new(
                ".bifrost/python-runtime-selection.json".into(),
                configuration.into_boxed_slice(),
            )),
            evidence_digest,
            environments,
            context.cancellation,
        )?;
        python.install_python_runtime_snapshot(&snapshot, publication.snapshot.clone())?;
        // Publication advances the selected revision even when source bytes stay
        // unchanged. Reconcile that revision before native product queries open.
        python.reconcile_native_environment(context.cancellation)?;
        // A lookup between the install and the reconcile saw the revision as
        // unreconciled and may have cached an unread answer: retire it now
        // that the revision is usable (#14817).
        if publication.snapshot != snapshot {
            brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
        }
        Ok(Some(publication))
    }
}

use brokk_bifrost_analysis::{
    delegate_inner_methods, delegate_inner_procedure_fact_methods,
    forward_file_identity_invalidation, forward_relational_definition_batch,
    impl_forward_query_provider,
};

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::delegate_inner_test_hook_methods;

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for PythonSupport {
    fn uses_point_expression_value_slot(&self) -> bool {
        true
    }

    fn call_result_requires_query_marker(&self) -> bool {
        true
    }

    fn publishes_own_module_file_anchors(&self) -> bool {
        true
    }

    fn selected_definition_module_anchor(
        &self,
        selection: &brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
        mount: brokk_bifrost_analysis::analyzer::resolution::SelectedResolutionMountOrdinal,
        project: &dyn brokk_bifrost_analysis::analyzer::Project,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_core::analyzer::fq_name::FqName>,
    > {
        if selection
            .mount_record_by_ordinal(mount)?
            .file_version_id()
            .is_none()
        {
            // An unpublished overlay has no retained file projection yet.
            return Ok(Some(brokk_bifrost_python::declarations::python_module_fq(
                project, file,
            )));
        }
        brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::python_definition_module_anchor(selection, mount, file)
    }

    fn selected_module_definition(
        &self,
        project: &dyn brokk_bifrost_analysis::analyzer::Project,
        file: &ProjectFile,
        module_anchor: Option<&brokk_bifrost_core::analyzer::fq_name::FqName>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<CodeUnit>> {
        match module_anchor {
            Some(anchor) => {
                let name = anchor.display_native(
                    Language::Python,
                    brokk_bifrost_core::analyzer::fq_name::segment_interner(),
                );
                brokk_bifrost_python::declarations::module_code_unit_from_name(file, &name)
                    .map(Some)
                    .ok_or_else(|| {
                        brokk_bifrost_analysis::analyzer::store::StoreError::corrupt(
                            "selected module anchor is not a suffix of its mounted path",
                        )
                    })
            }
            None => Ok(brokk_bifrost_python::declarations::module_code_unit(
                project, file,
            )),
        }
    }

    fn namespace_definition_provider(
        &self,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::store::language_support::NamespaceDefinitionProvider,
    > {
        Some(brokk_bifrost_analysis::analyzer::store::python_binding_rows::namespace_definition_provider)
    }

    fn include_native_metadata_paths(
        &self,
        project: &dyn brokk_bifrost_analysis::analyzer::Project,
        files: &std::collections::BTreeSet<ProjectFile>,
        inputs: &mut std::collections::BTreeSet<ProjectFile>,
    ) -> std::io::Result<()> {
        use brokk_bifrost_analysis::analyzer::store::workspace_inputs::metadata_ancestor_directories;
        for directory in metadata_ancestor_directories(files.iter().filter(|file| {
            file.rel_path()
                .extension()
                .is_some_and(|extension| extension == "py")
        })) {
            for name in ["pyproject.toml", "setup.py", "__init__.py"] {
                let path = std::path::Path::new(name);
                if self.is_configuration_input_path(path)
                    && let Some(file) = project.file_by_rel_path(&directory.join(path))
                {
                    inputs.insert(file);
                }
            }
        }
        Ok(())
    }

    fn qualified_member_registrations(
        &self,
    ) -> &'static [brokk_bifrost_analysis::analyzer::resolution::fact_source::QualifiedMemberRegistration]{
        use brokk_bifrost_analysis::analyzer::resolution::fact_source::QualifiedMemberRegistration;
        static REGISTRATION: [QualifiedMemberRegistration; 1] = [QualifiedMemberRegistration {
            language: Language::Python,
            hierarchy_identity: 0x5059_0001,
            member_access: true,
        }];
        &REGISTRATION
    }

    fn native_resolution_rows_current(
        &self,
        conn: &rusqlite::Connection,
        blob: i64,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<bool> {
        brokk_bifrost_analysis::analyzer::store::python_binding_rows::source_is_current(conn, blob)
    }

    fn retire_native_resolution_rows(
        &self,
        tx: &rusqlite::Transaction<'_>,
        blob: i64,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        brokk_bifrost_analysis::analyzer::store::python_binding_rows::retire(tx, blob)
    }

    fn publish_native_resolution_rows(
        &self,
        tx: &rusqlite::Transaction<'_>,
        blob: i64,
        facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        use brokk_bifrost_analysis::analyzer::store::{python_binding_rows, python_member_rows};
        python_binding_rows::publish(tx, blob, facts, cancellation)?;
        python_member_rows::publish(tx, blob, facts, cancellation)?;
        python_binding_rows::publish_import_module_operands(tx, blob, facts, cancellation)?;
        python_binding_rows::publish_module_registry_writes(tx, blob, facts, cancellation)
    }

    fn has_conditional_type_seeds(&self) -> bool {
        true
    }

    fn selected_conditional_type_seed(
        &self,
        selection: &brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
        slot: brokk_bifrost_analysis::analyzer::resolution::SemanticId,
        context: &brokk_bifrost_analysis::analyzer::resolution::ConditionalTypeSeedContext<'_>,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::resolution::ConditionalTypeSeedRead,
    > {
        brokk_bifrost_analysis::analyzer::store::python_member_rows::receiver_seed(
            selection,
            slot,
            context,
            cancellation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn selected_implicit_base_inputs(
        &self,
        selection: &brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
        identities: &brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextIdentities,
        environment: i64,
        declared_version: Option<(u16, u16)>,
        owner: brokk_bifrost_analysis::analyzer::resolution::SemanticId,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
        mutations: &brokk_bifrost_analysis::analyzer::store::resolution_operation::PythonMutationQuery<'_, '_>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_analysis::analyzer::resolution::ImplicitBaseInputs>,
    > {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ClassCreationKind, ImplicitBaseAuthority, ImplicitBaseInputs, ImplicitRootObject,
            ResolutionCompletion, SemanticId, SharedNameInterner, universe,
        };
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        use brokk_bifrost_python::intrinsics::{PythonVersion, implicit_base};
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let version = declared_version.map(|(major, minor)| PythonVersion::new(major, minor));
        let root = implicit_base(version).map(|builtin| {
            let entry = universe::lookup(
                Language::Python,
                ResolutionNamespace::TypeOrValue,
                builtin.name,
            )
            .expect("implicit root belongs to the Python universe");
            SemanticId::shared_name(
                selection
                    .shared_names()
                    .intern(universe::identity_digest(entry)),
            )
        });
        if root == Some(owner) {
            return Ok(Some(ImplicitBaseInputs {
                base_preservation: None,
                written_inventory_complete: true,
                written_base_count: 0,
                creation: ClassCreationKind::Ordinary,
                root_object: None,
                authority: ImplicitBaseAuthority::Intrinsic { descriptor: owner },
                completion: ResolutionCompletion::Complete,
            }));
        }
        let Some(mut inputs) =
            brokk_bifrost_analysis::analyzer::store::python_member_rows::implicit_inputs(
                selection,
                identities,
                environment,
                owner,
                cancellation,
                mutations,
            )?
        else {
            return Ok(None);
        };
        if (inputs.creation == ClassCreationKind::Ordinary || inputs.base_preservation.is_some())
            && inputs.written_inventory_complete
            && inputs.written_base_count == 0
            && let Some(root) = root
        {
            // Python's no-written-base rule uses the intrinsic object, even
            // when lexical lookup of the spelling object would be shadowed.
            inputs.root_object = Some(ImplicitRootObject {
                identity: root,
                authority: ImplicitBaseAuthority::Intrinsic { descriptor: root },
                occurrence: owner,
            });
            // Supplying the root discharges only its own missing-root reason.
            if let ResolutionCompletion::Incomplete(reasons) = &inputs.completion {
                inputs.completion = reasons.without_reasons([brokk_bifrost_analysis::analyzer::resolution::ResolutionIncompleteReason::UnsupportedSemantic(owner)]).map_or(ResolutionCompletion::Complete, ResolutionCompletion::Incomplete);
            }
        }
        Ok(Some(inputs))
    }

    fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                brokk_bifrost_python::declarations::PYTHON_CONFIGURATION_INPUT_NAMES.contains(&name)
            })
            || packaging::is_python_lock_activation_input(path)
    }
}

fn authority_digest(mut rows: Vec<String>) -> StableDigest {
    use sha2::{Digest, Sha256};
    rows.sort();
    let mut digest = Sha256::new();
    for row in rows {
        digest.update((row.len() as u64).to_le_bytes());
        digest.update(row.as_bytes());
    }
    StableDigest::from_array(digest.finalize().into())
}

/// Fill one PythonMemoBundle memo. The bundle is keyed by the analyzer input
/// epoch alone, with no semantic-model identity: no fill may read the models,
/// or a request pinned to an older model snapshot would share answers with
/// the current one. Debug and test builds panic on such a read (#14951).
fn bundle_fill<R>(memo: &'static str, fill: impl FnOnce() -> R) -> R {
    #[cfg(test)]
    BUNDLE_FILLS_FOR_TEST.with_borrow_mut(|entered| {
        entered.insert(memo);
    });
    brokk_bifrost_core::analyzer::carried_context::without_model_reads(memo, fill)
}

#[cfg(test)]
thread_local! {
    static BUNDLE_FILLS_FOR_TEST: std::cell::RefCell<std::collections::BTreeSet<&'static str>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

#[cfg(test)]
mod bundle_fill_guard_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_core::cancellation::CancellationToken;

    fn take_bundle_fills() -> std::collections::BTreeSet<&'static str> {
        BUNDLE_FILLS_FOR_TEST.with_borrow_mut(std::mem::take)
    }

    /// #14951: the bundle is keyed without a model identity, so every fill
    /// runs under the guard that panics on a model read. This drives each
    /// fill once, on a fresh analyzer, over code that imports, subclasses and
    /// mutates external names, where a model consultation would happen.
    #[test]
    fn every_bundle_memo_fills_without_reading_models() {
        let temp = tempfile::tempdir().unwrap();
        for (path, source) in [
            (
                "base.py",
                "import json\nfrom collections import OrderedDict\n\njson.dumps = None\n\n\nclass Base(OrderedDict):\n    def run(self, value=[]):\n        return value\n",
            ),
            (
                "child.py",
                "import base\nfrom base import Base\n\n\nclass Child(Base):\n    pass\n\n\ndef make():\n    return base.Base().run()\n",
            ),
        ] {
            std::fs::write(temp.path().join(path), source).unwrap();
        }
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let declarations = python.get_all_declarations();
        let named = |name: &str| {
            declarations
                .iter()
                .find(|unit| unit.short_name() == name)
                .unwrap_or_else(|| panic!("{name} in {declarations:?}"))
                .clone()
        };
        let child_file = named("Child").source().clone();
        let base_file = named("Base").source().clone();
        take_bundle_fills();

        let _ = python.get_direct_descendants(&named("Base"));
        let _ = python.descendants_authority_digest_in(
            &python.memos(),
            (None, python.inner.project().analysis_generation()),
        );
        let _ = python.saved_default_argument_safety();
        let groups = [vec!["collections.OrderedDict"]];
        let _ = python.cached_class_member_mutation_free(&groups, "run", || {
            mutation_facts::class_groups_mutation_free(&python, &groups, "run")
        });
        let _ = python.cached_module_member_mutation_free("json", "dumps", || {
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::python_workspace_module_member_mutation_free(
                &python, "json", "dumps", 200_000, &|| true,
            )
        });
        let _ = brokk_bifrost_analysis::analyzer::usages::find_usages(&python, &[named("Base")]);
        let _ =
            brokk_bifrost_analysis::analyzer::usages::find_usages(&python, &[named("Base.run")]);
        {
            let scope = AnalyzerQueryScope::new(&python);
            let token = scope.token();
            let _ = python.export_index_of(token, &base_file);
            let _ = python.import_binder_of(token, &child_file);
            let _ = python.resolve_import_target_files(token, &child_file);
            let _ =
                PythonSourceFactProvider::python_source_facts(&python, token, &child_file, &|| {
                    true
                });
        }
        let _ = python.get_direct_ancestors(&named("Child"));
        let _ = PythonUsageSource::usage_index(&python);
        {
            let scope = AnalyzerQueryScope::new(&python);
            let prepared = python
                .prepared_syntax(scope.token(), &child_file)
                .expect("prepared child syntax");
            let _ = python.module_global_source_facts(&child_file, &prepared, &|| true);
            let imports = python.import_info_of(scope.token(), &child_file);
            let _ = brokk_bifrost_python::usage_index::usage_module_binding_timeline(
                &python,
                &child_file,
                || {
                    brokk_bifrost_python::graph::extractor::collect_module_binding_timeline(
                        prepared.tree().root_node(),
                        prepared.source(),
                        &imports,
                    )
                },
            );
            crate::analyzer::usages::python_graph::with_python_graph_source(&python, |graph| {
                brokk_bifrost_python::usage_index::usage_scope_facts(&python, &child_file, || {
                    brokk_bifrost_python::graph::extractor::collect_scope_facts_from_parsed_source(
                        &graph,
                        &python,
                        &child_file,
                        prepared.source(),
                        prepared.tree().root_node(),
                    )
                })
            });
        }
        let _ = python.build_reverse_import_index();
        let _ = python.imported_code_units_of(&child_file);
        let _ = python.referencing_files_of(&base_file);
        let _ = PythonSource::module_spellings(&python);

        let entered = take_bundle_fills();
        let expected: std::collections::BTreeSet<&'static str> = [
            "class_member_mutation_free",
            "export_index",
            "import_binder",
            "imported_code_units",
            "imported_target_files",
            "module_binding_timelines",
            "module_global_source_facts",
            "module_member_mutation_free",
            "module_spellings",
            "referencing_files",
            "reverse_import_index",
            "saved_default_arguments",
            "scope_facts_by_file",
            "source_facts",
            "usage_index",
        ]
        .into_iter()
        .collect();
        assert_eq!(
            expected.difference(&entered).collect::<Vec<_>>(),
            Vec::<&&str>::new(),
            "bundle fills this test did not drive; entered: {entered:?}"
        );
    }

    /// The guard is live in every test build, optimized profiles included
    /// (they enable core's `test-support`), and work the fill hands to another
    /// thread carries it.
    #[test]
    fn a_model_read_inside_a_bundle_fill_panics_on_any_thread() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("m.py"), "x = 1\n").unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        let here = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            bundle_fill("test", || python.active_semantic_model_snapshot())
        }));
        assert!(
            here.is_err(),
            "a model read on the filling thread passed the guard"
        );
        let carried = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            bundle_fill("test", || {
                let context =
                    brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| context.run(|| python.semantic_model_overlay_read()))
                        .join()
                })
            })
        }));
        assert!(
            matches!(carried, Ok(Err(_))),
            "a model read on a worker thread passed the guard"
        );
        assert!(
            python.active_semantic_model_snapshot().is_none(),
            "outside a fill the read is allowed"
        );
    }
}

fn whole_fact(answer: StableDigest) -> AuthorityInputs<'static> {
    AuthorityInputs::Fact {
        language: Language::Python,
        subject: FactSubject::Whole,
        answer,
    }
}

fn reverse_import_digest(index: &HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>) -> StableDigest {
    authority_digest(
        index
            .iter()
            .flat_map(|(target, files)| {
                files.iter().map(move |file| {
                    format!(
                        "{:?}:{:?}",
                        brokk_bifrost_core::path_utils::rel_path_string(target),
                        brokk_bifrost_core::path_utils::rel_path_string(file)
                    )
                })
            })
            .collect(),
    )
}

impl PythonAnalyzer {
    /// The descendant certificate of one memo bundle, so an answer is
    /// certified by the index that supplied it (#14817).
    fn descendants_authority_digest_in(
        &self,
        memos: &PythonMemoBundle,
        view: DescendantView,
    ) -> Option<StableDigest> {
        {
            // Both filter variants share the cache. Force the unfiltered outcome,
            // then project its edges without recording a recursive authority read.
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
            let scope =
                brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope::whole_workspace(
                    &cancellation,
                );
            let query_scope = AnalyzerQueryScope::capturing_read_incompleteness(self);
            let answer = memos.direct_descendant_index.read(&memo_attribution(self), |(memo, digests)| {
                let digest = descendant_digest(digests, view);
                brokk_bifrost_analysis::analyzer::common::complete_query_cache_cell(self, &digest, || {
                    let fill = || brokk_bifrost_analysis::analyzer::common::replayable_descendant_fill(self, &scope, || {
                        brokk_bifrost_core::analyzer::capabilities::build_direct_descendant_index(self, self, &scope)
                    });
                    let index = brokk_bifrost_analysis::analyzer::common::read_replayable_query_cache(memo, &(scope.variant(), view), fill);
                    let mut stop_causes: Vec<_> = index.incomplete_reasons().iter().map(|reason| format!("{reason:?}")).collect();
                    stop_causes.sort();
                    stop_causes.dedup();
                    self.descendants_fact_digest(index.replay().as_ref(), &stop_causes, &|| !cancellation.is_cancelled())
                        .expect("the authority digest's own token is never cancelled")
                })
            }, |answer| whole_fact(*answer));
            query_scope.read_completion().is_ok().then_some(answer)
        }
    }

    /// The answer of the PythonDescendants whole fact: every class's children,
    /// the classes whose own ancestry is open (one resolving later changes
    /// every answer) and the fill's sorted stop causes.
    fn descendants_fact_digest(
        &self,
        index: Option<&brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex>,
        stop_causes: &[String],
        keep_going: &dyn Fn() -> bool,
    ) -> Option<StableDigest> {
        // The classes the index was built over: a second declaration scan
        // could disagree with the answer being certified.
        let mut classes: Vec<_> = match index {
            Some(index) => index.nodes().to_vec(),
            None => self.all_declarations().filter(CodeUnit::is_class).collect(),
        };
        classes.sort();
        let open: Vec<_> = index
            .map(|index| {
                index
                    .open_candidates()
                    .iter()
                    .map(|class| class.declaration_id())
                    .collect()
            })
            .unwrap_or_default();
        let mut rows = Vec::with_capacity(classes.len() + 2);
        for class in &classes {
            if !keep_going() {
                return None;
            }
            let mut children: Vec<_> = index
                .map(|index| index.descendants(class))
                .unwrap_or_default()
                .into_iter()
                .map(|child| child.declaration_id())
                .collect();
            children.sort();
            rows.push(format!("{}:{children:?}", class.declaration_id()));
        }
        rows.push(format!("open:{open:?}"));
        rows.push(format!("stops:{stop_causes:?}"));
        Some(authority_digest(rows))
    }

    /// The covering read of a complete whole-workspace descendant index: the
    /// PythonDescendants whole fact with that index's answer (#14951). `None`
    /// when the descendant scope or the enclosing request is cancelled first.
    fn descendants_covering_read(
        &self,
        index: &brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex,
        scope: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<ReadKey> {
        let request = self.active_query_cancellation();
        let keep_going = || {
            !scope.is_cancelled()
                && !request
                    .as_ref()
                    .is_some_and(|cancellation| cancellation.is_cancelled())
        };
        Some(ReadKey::lookup(
            brokk_bifrost_analysis::analyzer::read_ledger::LookupKind::WorkspaceFact,
            brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::PythonDescendants,
                language: Language::Python,
                subject: FactSubject::Whole,
            },
            self.descendants_fact_digest(Some(index), &[], &keep_going)?,
        ))
    }

    /// [`PythonSource::module_spellings`] in one memo bundle (#14817).
    fn module_spellings_in(&self, memos: &PythonMemoBundle) -> Arc<PythonModuleSpellings> {
        bundle_fill("module_spellings", || {
            // `workspace_language_files`, not the analyzed set: this answers a
            // question about file identity, and a workspace file that has not been
            // parsed yet still has a path-derived module name. The markers are read
            // through the project, so an overlay's unsaved `__path__` statement is
            // the evidence this snapshot's roots rest on (#3506).
            memos
                .module_spellings
                .read(
                    &memo_attribution(self),
                    |(memo, digest)| {
                        let value =
                            brokk_bifrost_analysis::analyzer::common::complete_query_cache_pool(
                                self,
                                memo,
                                || {
                                    PythonModuleSpellings::build(
                                        self.inner.workspace_language_files(),
                                        self.inner.adapter().shared_project(),
                                    )
                                },
                                || {
                                    PythonModuleSpellings::build(
                                        self.inner.workspace_language_files(),
                                        self.inner.adapter().shared_project(),
                                    )
                                },
                            );
                        let answer = complete_whole_fact(memo, digest, |value| {
                            authority_digest(value.authority_rows())
                        });
                        (value, answer)
                    },
                    |(_, answer)| answer.map_or(AuthorityInputs::Unnamed, whole_fact),
                )
                .0
        })
    }

    pub fn workspace_authority_answer(&self, family: WorkspaceFactFamily) -> Option<StableDigest> {
        // One memo bundle for the fill and its digest: an epoch advance in
        // between must not leave the digest read on an empty bundle (#14817).
        let memos = self.memos();
        Some(match family {
            WorkspaceFactFamily::PythonModuleSpellings => {
                self.module_spellings_in(&memos);
                memos.module_spellings.read(
                    &memo_attribution(self),
                    |(_, digest)| digest.get().copied(),
                    |answer| answer.map_or(AuthorityInputs::Unnamed, whole_fact),
                )?
            }
            WorkspaceFactFamily::PythonUsageIndex => {
                let scope = AnalyzerQueryScope::new(self);
                self.usage_index_in(&memos, scope.token(), &|| true)?;
                memos.usage_index.read(
                    &memo_attribution(self),
                    |(_, digest)| digest.get().copied(),
                    |answer| answer.map_or(AuthorityInputs::Unnamed, whole_fact),
                )?
            }
            WorkspaceFactFamily::PythonReverseImports => {
                self.build_reverse_import_index_in(&memos);
                memos.reverse_import_index.read(
                    &memo_attribution(self),
                    |(_, digest)| digest.get().copied(),
                    |answer| answer.map_or(AuthorityInputs::Unnamed, whole_fact),
                )?
            }
            WorkspaceFactFamily::PythonDescendants => {
                // Recompute under one fixed model view; a request with no
                // nameable view cannot certify the fact.
                let view =
                    brokk_bifrost_analysis::analyzer::i_analyzer::pin_request_model_view(self)
                        .ok()?;
                self.descendants_authority_digest_in(
                    &memos,
                    (view.identity(), self.inner.project().analysis_generation()),
                )?
            }
            _ => return None,
        })
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_test_macros::hardwon;
    use std::cell::Cell;

    #[test]
    #[hardwon("#7515: cancelled Python usage index builds must not publish partial state")]
    fn cancelled_usage_index_can_retry_without_partial_state() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "class Target:\n    pass\n")
            .file("b.py", "from a import Target\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let polls = Cell::new(0);
        let keep_going = || {
            let next = polls.get() + 1;
            polls.set(next);
            next < 6
        };
        assert!(analyzer.usage_index(scope.token(), &keep_going).is_none());
        assert!(
            polls.get() >= 6,
            "the build reached the cancellation cutoff"
        );
        assert!(!analyzer.memos().usage_index.read(
            &memo_attribution(&analyzer),
            |(memo, _)| memo.is_ready(),
            |_| AuthorityInputs::Unnamed,
        ));

        let index = analyzer
            .usage_index(scope.token(), &|| true)
            .expect("retry completes");
        assert_eq!(
            index.resolve_module_files(&fixture.file("b.py"), "a"),
            vec![fixture.file("a.py")]
        );
        assert!(Arc::ptr_eq(
            &index,
            &analyzer
                .usage_index(scope.token(), &|| true)
                .expect("complete index cached")
        ));
    }
}

#[cfg(test)]
mod request_read_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#11516: absent source hits lost their inputs and later queries must see new overlays"
    )]
    fn request_sources_replay_absence_and_refresh_overlay_between_queries() {
        use brokk_bifrost_core::analyzer::project::OverlayProject;
        let original = "value = 1\n";
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("app.py", original)
            .build();
        let overlay = Arc::new(OverlayProject::new(fixture.project_dyn()));
        let project: Arc<dyn brokk_bifrost_core::analyzer::project::Project> = overlay.clone();
        let store =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project.as_ref(),
            )
            .expect("pooled source store");
        let python =
            PythonAnalyzer::new_with_config_store_context(project, Default::default(), store, None)
                .expect("Python analyzer");
        let app = fixture.file("app.py");
        let (before, before_reads) = {
            let _query = AnalyzerQueryScope::new(&python);
            brokk_bifrost_analysis::analyzer::capture_query_reads(&python, || {
                python.inner.file_source(&app)
            })
        };
        assert_eq!(before.as_deref(), Some(original));
        let missing = fixture.file("missing.py");
        {
            let _query = AnalyzerQueryScope::new(&python);
            let (first, first_reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(&python, || {
                    python.inner.resolve_live_oid_for_file(&missing)
                });
            let (second, second_reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(&python, || {
                    python.inner.resolve_live_oid_for_file(&missing)
                });
            assert!(first.is_none() && second.is_none());
            assert_eq!(first_reads.keys(), second_reads.keys());
            assert_eq!(first_reads.channels(), second_reads.channels());
            assert!(first_reads.keys().iter().any(|key| matches!(key, ReadKey::Lookup {
                question: brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion::WorkspaceFact {
                    family: brokk_bifrost_analysis::analyzer::read_ledger::WorkspaceFactFamily::WorkspaceOverlayMembership,
                    subject: brokk_bifrost_analysis::analyzer::read_ledger::FactSubject::File { rel_path }, ..
                }, ..
            } if rel_path.as_ref() == "missing.py")), "{:?}", first_reads.keys());
        }
        let edited = "value = 2\n";
        assert!(overlay.set(app.abs_path().to_path_buf(), edited.to_owned()));
        let (after, after_reads) = {
            let _query = AnalyzerQueryScope::new(&python);
            brokk_bifrost_analysis::analyzer::capture_query_reads(&python, || {
                python.inner.file_source(&app)
            })
        };
        assert_eq!(after.as_deref(), Some(edited));
        assert_ne!(before_reads.keys(), after_reads.keys());
    }
}
