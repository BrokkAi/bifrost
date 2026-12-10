//! The analyzer-owned shim over [`brokk_bifrost_python`].
//!
//! What lives here is everything the language crate cannot name: the
//! [`PythonAnalyzer`] newtype and its memo caches and budgeted query
//! cells; the accessors that implement
//! [`brokk_bifrost_python::graph_support::PythonSource`] and
//! [`brokk_bifrost_python::graph_support::PythonUsageSource`] out of them; the
//! `PythonAdapter` forwarding shell; the `IAnalyzer`/`CodeUnitIndex` impls; and
//! the `LanguageSupport` SPI block.

#[doc(hidden)]
pub mod adapter;
#[cfg(test)]
mod build_import_roots_tests;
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

use crate::analyzer::python::cache::build_python_class_mutation_cache;

use crate::analyzer::python::cache::weight_import_binder;

use crate::analyzer::python::clones::build_clone_candidate_data;

pub use crate::analyzer::python::exception_identity::python_builtin_exception_is_subclass;

pub use crate::analyzer::python::exception_identity::python_builtin_exception_name;

pub use brokk_bifrost_python::imports::PythonImportBinding;

use brokk_bifrost_analysis::analyzer::read_ledger::{FactSubject, ReadKey, WorkspaceFactFamily};
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    AuthorityInputs, WorkspaceAuthorityMemo, memo_attribution,
};

#[cfg(test)]
thread_local! {
    static REVERSE_PREFETCH_READS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    static REVERSE_PREFETCH_IMPORTERS: std::cell::RefCell<Vec<ProjectFile>> = const { std::cell::RefCell::new(Vec::new()) };
    static REVERSE_BEFORE_PUBLICATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static REVERSE_IMPORTER_BYTES_CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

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

fn new_descendant_index(
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Arc<WorkspaceAuthorityMemo<(PythonDescendantMemo, DescendantDigests)>> {
    Arc::new(WorkspaceAuthorityMemo::new(
        WorkspaceFactFamily::PythonDescendants,
        (
            brokk_bifrost_analysis::analyzer::common::new_replayable_descendant_memo(
                budget,
                "python.direct_descendant_index",
            ),
            DescendantDigests::default(),
        ),
    ))
}

fn descendant_digest(
    digests: &DescendantDigests,
    wanted: DescendantView,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Arc<brokk_bifrost_analysis::analyzer::common::QueryCacheCell<StableDigest>> {
    let mut views = digests.lock().expect("Python descendant digests poisoned");
    if let Some((_, cell)) = views.iter().find(|(view, _)| *view == wanted) {
        return Arc::clone(cell);
    }
    if views.len() == DESCENDANT_DIGEST_VIEWS {
        views.remove(0);
    }
    let cell = Arc::new(
        brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new_budgeted(
            budget,
            "python.descendant_digest",
            |_| std::mem::size_of::<StableDigest>(),
        ),
    );
    views.push((wanted, Arc::clone(&cell)));
    cell
}

#[derive(Clone)]
struct PythonSummaryReady {
    generation: u64,
    snapshot: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    profile: brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonSummaryProfile,
    epoch: String,
    stamp: Option<(u64, i64)>,
    witness: brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonEnvironmentReadyWitness,
    candidate: Option<String>,
}

const FILE_STATE_BATCH_SIZE: usize = 256;

#[derive(Clone)]
pub struct PythonAnalyzer {
    #[cfg(any(test, feature = "test-support"))]
    hierarchy_stop_for_test: Option<(String, Option<&'static str>)>,
    inner: TreeSitterAnalyzer<PythonAdapter>,
    #[cfg(any(test, feature = "test-support"))]
    fail_reconcile_for_test: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    fail_post_reconcile_ready_for_test: Arc<std::sync::atomic::AtomicU8>,
    native_environment_reconcile: Arc<
        WorkspaceAuthorityMemo<std::sync::RwLock<native_request::PythonEnvironmentReconcileState>>,
    >,
    summary_receipts: Arc<std::sync::Mutex<Vec<PythonSummaryReady>>>,
    #[cfg(test)]
    readiness_full_scans: Arc<std::sync::atomic::AtomicUsize>,
    memo_budget: u64,
    // Cross-request memos, rebuilt when the analyzer input epoch moves
    // (#14817). Clones share them, as they shared the fields before.
    memos: Arc<std::sync::RwLock<Arc<PythonMemoBundle>>>,
    // A test's private analyzer input epoch (see
    // `isolate_input_epoch_for_test`). Clones share it, as they share `memos`.
    #[cfg(test)]
    isolated_input_epoch: Arc<std::sync::OnceLock<std::sync::atomic::AtomicU64>>,
}

/// The cross-request memos of one [`PythonAnalyzer`], built for one analyzer
/// input epoch. The epoch advances when the analyzer's inputs change in place
/// (a runtime provider snapshot, a model publication, a withdrawn source), and
/// the next access then starts from an empty bundle (#14817). Overlay edits
/// keep their existing handling: a new analyzer or a re-projected clone.
#[derive(Clone)]
struct PythonMemoBundle {
    selected_summary_receipts: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        native_request::PythonSelectedSummaryReceiptKey,
        native_request::PythonCachedSummary,
    >,
    module_mutation_refusals: brokk_bifrost_analysis::analyzer::mutation_memo::EpochAnswerCache<
        mutation_facts::RefusalKey,
        mutation_facts::Refusal,
    >,
    generation: u64,
    imported_code_units: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
            ProjectFile,
            HashSet<CodeUnit>,
        >,
    >,
    source_facts: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            brokk_bifrost_core::gitblob::BlobKey,
            ProjectFile,
        ),
        brokk_bifrost_python::source_facts::PythonFileSourceFacts,
    >,
    module_global_source_facts: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            git2::Oid,
            ProjectFile,
        ),
        brokk_bifrost_python::source_facts::PythonModuleGlobalSourceFacts,
    >,
    // Every source file this file's imports resolve to, keyed on the file itself -- NOT deduped by
    // binding name like `imported_code_units` (a HashMap<String, CodeUnit> would silently drop an
    // import whose binding name collides with another's). `could_import_file` needs the undeduped
    // set to answer "does ANY import here resolve into `target`" without re-resolving every import
    // on every call (previously uncached, called once per (candidate file, target) pair).
    imported_target_files: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
            ProjectFile,
            HashSet<ProjectFile>,
        >,
    >,
    referencing_files: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
            ProjectFile,
            HashSet<ProjectFile>,
        >,
    >,
    // Re-export resolution memoizes the source-owned import/order projection
    // once per file and analyzer generation, including unsaved overlays.
    export_index: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
            ProjectFile,
            ExportIndex,
        >,
    >,
    // Uncached, this rebuilt the whole per-file binding map -- including a store lookup per
    // from-import through `resolve_module_code_unit` -- for every single `.bindings.get(name)` the
    // receiver-type and annotation resolvers do. One binder per file serves all of them.
    import_binder: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
            ProjectFile,
            ImportBinder,
        >,
    >,
    /// Keyed by the model input identity the fill read as well: the native
    /// request resolves external bases through the request's models (#14951).
    direct_ancestors: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
            hierarchy::AncestorKey,
            hierarchy::DirectAncestors,
        >,
    >,
    class_member_mutation_free: Arc<cache::PythonClassMutationCache>,
    module_member_mutation_free: Arc<
        WorkspaceAuthorityMemo<brokk_bifrost_analysis::analyzer::mutation_memo::MemberCache<bool>>,
    >,
    /// Byte-bounded outcomes and read receipts, separated by test-filter
    /// variant (#1748). Cold builds do not wait behind another query's deadline.
    /// One index per model input identity, see `descendant_index`.
    direct_descendant_index: Arc<WorkspaceAuthorityMemo<(PythonDescendantMemo, DescendantDigests)>>,
    reverse_import_index: PythonWholeAuthority<
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    >,
    usage_index: PythonWholeAuthority<
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<PythonUsageIndex>,
    >,
    module_binding_timelines: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
            ProjectFile,
            brokk_bifrost_python::usage_index::ModuleBindingTimeline,
        >,
    >,
    scope_facts_by_file: Arc<
        brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
            ProjectFile,
            brokk_bifrost_python::usage_index::PythonScopeFacts,
        >,
    >,
    module_spellings: PythonWholeAuthority<
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<PythonModuleSpellings>,
    >,
    // Share capped per-kind evidence across oracles in this generation (#5112).
    saved_default_arguments: Arc<
        WorkspaceAuthorityMemo<
            brokk_bifrost_analysis::analyzer::common::BudgetedSelfChargedCell<
                SavedDefaultArgumentSafety,
            >,
        >,
    >,
}

impl_forward_query_provider!(PythonAnalyzer);

// Owned by one authority or reverse-index computation, never by the analyzer.
struct BuildImportRoots {
    configs: brokk_bifrost_core::analyzer::pool_memo::KeyedPoolSafeMemo<
        std::path::PathBuf,
        (
            Option<String>,
            brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
        ),
    >,
    memberships: brokk_bifrost_core::analyzer::pool_memo::KeyedPoolSafeMemo<
        std::path::PathBuf,
        (
            bool,
            brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
        ),
    >,
    #[cfg(test)]
    fills: std::sync::atomic::AtomicUsize,
    effective: brokk_bifrost_core::analyzer::pool_memo::KeyedPoolSafeMemo<
        std::path::PathBuf,
        (
            std::path::PathBuf,
            brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
        ),
    >,
    declared: brokk_bifrost_core::analyzer::pool_memo::KeyedPoolSafeMemo<
        std::path::PathBuf,
        (
            Option<std::path::PathBuf>,
            brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
        ),
    >,
}

impl BuildImportRoots {
    fn new() -> Self {
        Self {
            #[cfg(test)]
            fills: Default::default(),
            configs: Default::default(),
            memberships: Default::default(),
            declared: Default::default(),
            effective: Default::default(),
        }
    }

    fn read<T: Clone>(
        &self,
        analyzer: &PythonAnalyzer,
        file: &ProjectFile,
        memo: &brokk_bifrost_core::analyzer::pool_memo::KeyedPoolSafeMemo<
            std::path::PathBuf,
            (
                T,
                brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
            ),
        >,
        build: impl FnOnce() -> T,
    ) -> T {
        let key = file
            .rel_path()
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""))
            .to_path_buf();
        let cell = memo.cell(&key);
        let built = std::cell::Cell::new(false);
        let value = cell.get_or_try_build_pool_independent(|| {
            #[cfg(test)]
            self.fills
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            built.set(true);
            let (root, receipt) =
                brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
                    analyzer, build,
                );
            if receipt.is_complete() && receipt.unattributed_reads() == 0 {
                Ok((root, receipt))
            } else {
                Err(root)
            }
        });
        match value {
            Ok(value) => {
                if !built.get() {
                    value.1.replay();
                }
                value.0.clone()
            }
            Err(root) => root,
        }
    }

    fn declared(
        &self,
        analyzer: &PythonAnalyzer,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        file: &ProjectFile,
    ) -> Option<std::path::PathBuf> {
        self.read(analyzer, file, &self.declared, || {
            let parent = file
                .rel_path()
                .parent()
                .filter(|p| !p.as_os_str().is_empty())?;
            brokk_bifrost_python::declarations::python_configured_import_root(
                file.root(),
                parent,
                &RootInputs {
                    analyzer,
                    project,
                    roots: self,
                },
            )
            .expect("project inputs are infallible")
        })
    }
}

struct RootInputs<'a> {
    analyzer: &'a PythonAnalyzer,
    project: &'a dyn brokk_bifrost_core::analyzer::project::Project,
    roots: &'a BuildImportRoots,
}

impl brokk_bifrost_python::declarations::PythonImportRootInputs for RootInputs<'_> {
    fn contains(&self, path: &std::path::Path) -> bool {
        let cell = self.roots.memberships.cell(&path.to_path_buf());
        let built = std::cell::Cell::new(false);
        let value = cell.get_or_try_build_pool_independent(|| {
            built.set(true);
            let (present, receipt) =
                brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
                    self.analyzer,
                    || self.project.file_by_rel_path(path).is_some(),
                );
            if receipt.is_complete() && receipt.unattributed_reads() == 0 {
                Ok((present, receipt))
            } else {
                Err(present)
            }
        });
        match value {
            Ok(value) => {
                if !built.get() {
                    value.1.replay();
                }
                value.0
            }
            Err(present) => present,
        }
    }

    fn configuration_source(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<Option<std::borrow::Cow<'_, str>>> {
        let cell = self.roots.configs.cell(&path.to_path_buf());
        let built = std::cell::Cell::new(false);
        let value = cell.get_or_try_build_pool_independent(|| {
            built.set(true);
            let (value, receipt) =
                brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
                    self.analyzer,
                    || {
                        brokk_bifrost_python::declarations::ProjectImportRootInputs(self.project)
                            .configuration_source(path)
                            .expect("project inputs are infallible")
                            .map(std::borrow::Cow::into_owned)
                    },
                );
            if receipt.is_complete() && receipt.unattributed_reads() == 0 {
                Ok((value, receipt))
            } else {
                Err(value)
            }
        });
        Ok(match value {
            Ok(value) => {
                if !built.get() {
                    value.1.replay();
                }
                value.0.clone()
            }
            Err(value) => value,
        }
        .map(std::borrow::Cow::Owned))
    }
}

struct OperationRoots<'a> {
    analyzer: &'a PythonAnalyzer,
    roots: &'a BuildImportRoots,
    prefetched:
        Option<&'a brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PrefetchedPathSymbols>,
}

impl brokk_bifrost_python::source_support::PythonImportRoots for OperationRoots<'_> {
    fn operation_roots(
        &self,
    ) -> Option<&dyn brokk_bifrost_python::source_support::PythonImportRoots> {
        Some(self)
    }
    fn prefetched_module_name(&self, file: &ProjectFile) -> Option<Option<String>> {
        self.analyzer
            .inner
            .prefetched_module_name(self.prefetched?, file)
    }
    fn prefetched_path_module_fqn(&self, module_fq: &str) -> Option<Vec<CodeUnit>> {
        self.prefetched?;
        if !self
            .analyzer
            .inner
            .workspace_declaration_identities_authoritative()
        {
            return Some(Vec::new());
        }
        self.prefetched_batch_path_module_fqn(module_fq)
    }
    fn prefetched_batch_path_module_fqn(&self, module_fq: &str) -> Option<Vec<CodeUnit>> {
        use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
        let prefetched = self.prefetched?;
        self.analyzer.inner.forward_prefetched_path_module_fqn(
            prefetched,
            module_fq,
            &|file, anchor| {
                let adapter = self.analyzer.inner.adapter();
                match anchor {
                    Some(Some(name)) => {
                        adapter.path_synthetic_module_from_published_name(file, name)
                    }
                    Some(None) => {
                        let root =
                            brokk_bifrost_python::source_support::PythonImportRoots::effective(
                                self,
                                self.analyzer.project(),
                                file,
                            );
                        let components =
                            brokk_bifrost_python::declarations::python_module_components_from_root(
                                file, &root,
                            );
                        Ok(
                            brokk_bifrost_python::declarations::module_code_unit_from_components(
                                file,
                                &components,
                            ),
                        )
                    }
                    None => adapter.hydrate_path_synthetic_module_unit(file),
                }
            },
        )
    }
    fn declared(
        &self,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        file: &ProjectFile,
    ) -> Option<std::path::PathBuf> {
        self.roots.declared(self.analyzer, project, file)
    }
    fn effective(
        &self,
        project: &dyn brokk_bifrost_core::analyzer::project::Project,
        file: &ProjectFile,
    ) -> std::path::PathBuf {
        self.roots
            .read(self.analyzer, file, &self.roots.effective, || {
                brokk_bifrost_python::declarations::python_import_root_with_inputs(
                    file.root(),
                    file.rel_path(),
                    &RootInputs {
                        analyzer: self.analyzer,
                        project,
                        roots: self.roots,
                    },
                )
                .expect("project inputs are infallible")
            })
    }
}

impl PythonMemoBundle {
    fn retain_selected_summary(
        &self,
        key: native_request::PythonSelectedSummaryReceiptKey,
        summary_id: i64,
        receipt: Arc<brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt>,
    ) {
        if !receipt.has_execution_dependences()
            && receipt.unattributed_reads() == 0
            && receipt.replayable_within_cap_labeled("python.selected_summary", || {
                format!("{:?}", key.snapshot)
            })
        {
            self.selected_summary_receipts.insert(
                key,
                native_request::PythonCachedSummary {
                    summary_id,
                    receipt,
                },
            );
        }
    }
    fn new(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        memo_budget: u64,
        generation: u64,
    ) -> Self {
        Self {
            generation,
            selected_summary_receipts: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_entry_cap(budget, "python.selected_summary", Some(32), |key: &native_request::PythonSelectedSummaryReceiptKey| key.heap_bytes(), |value: &native_request::PythonCachedSummary| std::mem::size_of::<native_request::PythonCachedSummary>() + value.receipt.allocated_bytes()),
            module_mutation_refusals: brokk_bifrost_analysis::analyzer::mutation_memo::epoch_answer_cache(budget, "python.module_mutation_refusals"),
            imported_code_units: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::with_byte_cap(
                budget, "python.imported_code_units", memo_budget / 16,
                |file: &ProjectFile| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(file),
            )),
            source_facts: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                budget, "python.source_facts", memo_budget / 16,
                |key: &(brokk_bifrost_analysis::analyzer::store::GenerationId, brokk_bifrost_core::gitblob::BlobKey, ProjectFile)| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&key.2),
                |facts: &brokk_bifrost_python::source_facts::PythonFileSourceFacts| facts.estimated_retained_bytes(),
            ),
            module_global_source_facts: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                budget, "python.module_global_source_facts", memo_budget / 16,
                |key: &(brokk_bifrost_analysis::analyzer::store::GenerationId, git2::Oid, ProjectFile)| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&key.2),
                |facts: &brokk_bifrost_python::source_facts::PythonModuleGlobalSourceFacts| facts.estimated_retained_bytes(),
            ),
            imported_target_files: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::with_byte_cap(budget, "python.imported_target_files", memo_budget / 16, |file: &ProjectFile| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(file))),
            referencing_files: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::with_byte_cap(budget, "python.referencing_files", memo_budget / 16, |file: &ProjectFile| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(file))),
            export_index: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::with_byte_cap(budget, "python.export_index", memo_budget / 16, |file: &ProjectFile| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(file))),
            import_binder: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::with_byte_cap(budget, "python.import_binder", memo_budget / 16, |file: &ProjectFile| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(file))),
            direct_ancestors: Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::with_byte_cap(budget, "python.direct_ancestors", memo_budget / 16, |key: &hierarchy::AncestorKey| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&key.0))),
            class_member_mutation_free: Arc::new(build_python_class_mutation_cache(budget)),
            module_member_mutation_free: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonModuleMemberMutation,
                brokk_bifrost_analysis::analyzer::mutation_memo::member_cache(budget, "python.module_member_mutation_free"),
            )),
            direct_descendant_index: new_descendant_index(budget),
            reverse_import_index: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonReverseImports,
                (
                    brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::new(budget, "python.reverse_import_index", |index: &HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>| index.iter().map(|(file, files)| brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(file) + brokk_bifrost_core::analyzer::weighted_cache::weight_project_file_set(file, files) as usize).sum()),
                    brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new_budgeted(budget, "python.reverse_import_digest", |_| std::mem::size_of::<StableDigest>()),
                ),
            )),
            usage_index: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonUsageIndex,
                (
                    brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::new(budget, "python.usage_index", PythonUsageIndex::estimated_retained_bytes),
                    brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new_budgeted(budget, "python.usage_index_digest", |_| std::mem::size_of::<StableDigest>()),
                ),
            )),
            module_spellings: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonModuleSpellings,
                (
                    brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::new(budget, "python.module_spellings", PythonModuleSpellings::estimated_retained_bytes),
                    brokk_bifrost_analysis::analyzer::common::QueryCacheCell::new_budgeted(budget, "python.module_spellings_digest", |_| std::mem::size_of::<StableDigest>()),
                ),
            )),
            module_binding_timelines: Arc::new(cache::syntax_memo(budget, "python.module_binding_timelines")),
            scope_facts_by_file: Arc::new(cache::syntax_memo(budget, "python.scope_facts_by_file")),
            saved_default_arguments: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonSavedDefaults,
                brokk_bifrost_analysis::analyzer::common::BudgetedSelfChargedCell::new(budget, "python.saved_default_arguments", SavedDefaultArgumentSafety::charge_to_budget),
            )),
        }
    }
}

fn read_complete_memo<K, V>(
    analyzer: &PythonAnalyzer,
    memo: &brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<K, V>,
    key: K,
    build: impl FnOnce() -> Result<Arc<V>, Arc<V>>,
    weight: impl Fn(&K, &Arc<V>) -> u32,
) -> Arc<brokk_bifrost_core::retention_budget::Accounted<V>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    let value = memo.read(&memo_attribution(analyzer), |region, capture| {
        let entry = if let Some(entry) = brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::get_entry(region, &key) {
            entry
        } else {
            let (attempt, receipt) = brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(analyzer, || {
                capture.try_build(|| {
                    let result = build();
                    let charge = |value: Arc<V>| {
                        let bytes = weight(&key, &value) as usize;
                        let value = Arc::try_unwrap(value).ok().expect("memo builder returns a uniquely owned value");
                        Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(memo.budget(), value, bytes))
                    };
                    result.map(charge).map_err(charge)
                })
            });
            match attempt {
                Ok(entry) => memo.retain_entry(region, key, entry),
                Err(value) => { receipt.replay(); Arc::new(capture.build(|| value)) }
            }
        };
        Ok::<_, std::convert::Infallible>(entry)
    }).expect("infallible complete memo read");
    Arc::clone(&value)
}

// A digest and the value it certifies are published together semantically:
// failed local values never initialize the shared certificate cell.
fn complete_whole_fact<T: Send + Sync + 'static>(
    memo: &brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<T>,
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

    /// Runtime-environment disk checks the current outer request performed.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn python_runtime_disk_verifications_for_test() -> usize {
        runtime_provider::request_runtime_verification()
            .expect("an open outer request")
            .disk_checks()
    }

    /// Inject a live snapshot move without changing the Store head.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn move_live_python_runtime_for_test(&self) -> impl Fn() + Send + Sync + 'static {
        let snapshots = std::sync::Arc::clone(&self.inner.relational_workspace_snapshots);
        move || {
            let mut current = snapshots.load_full().as_ref().clone();
            current.get_mut("python").unwrap().revision += 10;
            snapshots.store(std::sync::Arc::new(current));
        }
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

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fail_next_runtime_reconciliation_for_test(&self) {
        self.fail_reconcile_for_test
            .store(true, std::sync::atomic::Ordering::Release);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fail_next_post_reconcile_readiness_for_test(&self) {
        self.fail_post_reconcile_ready_for_test
            .store(1, std::sync::atomic::Ordering::Release);
    }

    #[doc(hidden)]
    pub fn clone_with_project(&self, project: Arc<dyn Project>) -> Self {
        let mut clone = self.clone();
        clone.inner = clone.inner.clone_with_project(project);
        if clone.inner.workspace_configuration_changed() {
            let clone = Self::from_inner(clone.inner.reproject_workspace(), self.memo_budget);
            return clone;
        }
        clone.detach_reconcile_state();
        // Workspace-derived results, including negative proofs, are view-local.
        // Only source facts keyed by generation, content and placement can be
        // shared safely between reprojected snapshots.
        let previous = self.memos();
        let mut memos = PythonMemoBundle::new(
            clone.inner.analyzer_store().retention_budget(),
            self.memo_budget,
            previous.generation,
        );
        memos.source_facts = previous.source_facts.clone();
        memos.module_global_source_facts = previous.module_global_source_facts.clone();
        clone.memos = Arc::new(std::sync::RwLock::new(Arc::new(memos)));
        clone
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        TreeSitterAnalyzer::wrap_with_config(
            config,
            |config| TreeSitterAnalyzer::new_with_config(project, PythonAdapter::default(), config),
            Self::from_inner,
        )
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
        Ok(analyzer)
    }

    fn from_inner(inner: TreeSitterAnalyzer<PythonAdapter>, memo_budget: u64) -> Self {
        let generation = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
        let budget = inner.analyzer_store().retention_budget().clone();
        Self {
            #[cfg(any(test, feature = "test-support"))]
            hierarchy_stop_for_test: None,
            inner,
            #[cfg(any(test, feature = "test-support"))]
            fail_reconcile_for_test: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-support"))]
            fail_post_reconcile_ready_for_test: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            native_environment_reconcile: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::PythonEnvironmentBinding,
                std::sync::RwLock::new(Default::default()),
            )),
            summary_receipts: Arc::new(std::sync::Mutex::new(Vec::new())),
            #[cfg(test)]
            readiness_full_scans: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            memo_budget,
            memos: Arc::new(std::sync::RwLock::new(Arc::new(PythonMemoBundle::new(
                &budget,
                memo_budget,
                generation,
            )))),
            #[cfg(test)]
            isolated_input_epoch: Arc::default(),
        }
    }

    /// The analyzer input epoch this analyzer's memos are keyed by: the
    /// process-wide one, unless a test isolated this analyzer (#17437).
    pub(crate) fn input_epoch(&self) -> u64 {
        #[cfg(test)]
        if let Some(epoch) = self.isolated_input_epoch.get() {
            return epoch.load(std::sync::atomic::Ordering::Acquire);
        }
        brokk_bifrost_core::analyzer::project::analyzer_input_epoch()
    }

    /// Key this analyzer and its clones to a private input epoch, starting at
    /// the current memo bundle's, so no memo retires now and only
    /// [`Self::advance_isolated_input_epoch_for_test`] retires them later.
    /// Tests that count memo fills or reuse call this: tests sharing the
    /// process advance the global epoch through production paths and would
    /// otherwise retire memos between two reads (#17437).
    #[cfg(test)]
    pub(crate) fn isolate_input_epoch_for_test(&self) {
        let generation = self
            .memos
            .read()
            .expect("Python memo bundle poisoned")
            .generation;
        assert!(
            self.isolated_input_epoch
                .set(std::sync::atomic::AtomicU64::new(generation))
                .is_ok(),
            "the input epoch is already isolated"
        );
    }

    /// What an in-place input change does to an isolated analyzer.
    #[cfg(test)]
    pub(crate) fn advance_isolated_input_epoch_for_test(&self) {
        self.isolated_input_epoch
            .get()
            .expect("isolate the input epoch first")
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// The memos for the current analyzer input epoch; an advanced epoch
    /// installs an empty bundle first, so no answer survives an in-place input
    /// change (#14817).
    fn memos(&self) -> Arc<PythonMemoBundle> {
        let generation = self.input_epoch();
        let current = Arc::clone(&self.memos.read().expect("Python memo bundle poisoned"));
        if current.generation == generation {
            return current;
        }
        let mut slot = self.memos.write().expect("Python memo bundle poisoned");
        // Read the epoch again under the lock: a reader that sampled an older
        // epoch must not replace a bundle another reader built for a newer one.
        let generation = self.input_epoch();
        if slot.generation != generation {
            *slot = Arc::new(PythonMemoBundle::new(
                self.inner.analyzer_store().retention_budget(),
                self.memo_budget,
                generation,
            ));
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
                    brokk_bifrost_analysis::analyzer::common::complete_budgeted_self_charged_cell_pool(
                        self,
                        memo,
                        || default_arguments::saved_default_argument_safety(self),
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

    /// `scan` returns `None` when no completed answer exists (an unreadable or
    /// malformed source, an exhausted node budget, a stopped caller). That
    /// declines the memo fill and replays the operational receipt: the
    /// conservative `false` is returned but never published as a completed
    /// result.
    pub(crate) fn cached_class_member_mutation_free(
        &self,
        identity_groups: &[Vec<&str>],
        member: &str,
        scan: impl FnOnce() -> Option<bool>,
    ) -> bool {
        bundle_fill("class_member_mutation_free", || {
            let answer = self
                .memos()
                .class_member_mutation_free
                .read(&memo_attribution(self), |memo, capture| {
                    let key = PythonClassMutationKey::new(identity_groups, member);
                    let entry = if let Some(entry) = cache::PythonClassMutationCache::get_entry(memo, &key) {
                        entry
                    } else {
                        let (attempt, receipt) = brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
                            self, || capture.try_build(|| {
                                match brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(self, scan) {
                                    Ok(Some(answer)) => Ok(answer),
                                    Ok(None) => Err(false),
                                    Err(partial) => Err(partial.unwrap_or(false)),
                                }
                            }),
                        );
                        match attempt {
                            Ok(entry) => self.memos().class_member_mutation_free.retain_entry(memo, key, entry),
                            Err(value) => {
                                receipt.replay();
                                Arc::new(capture.build(|| value))
                            }
                        }
                    };
                    Ok::<_, std::convert::Infallible>(entry)
                })
                .expect("infallible class-mutation memo");
            *answer
        })
    }

    /// `scan` returns `None` for no completed answer. Nothing is memoized
    /// for it and the conservative `false` is applied after the memo read, so
    /// it is never attributed as a completed fact.
    pub(crate) fn cached_module_member_mutation_free(
        &self,
        module: &str,
        member: &str,
        scan: impl FnOnce() -> Option<bool>,
    ) -> bool {
        bundle_fill("module_member_mutation_free", || {
            brokk_bifrost_analysis::analyzer::mutation_memo::read_completed_member(
                &self.memos().module_member_mutation_free,
                self,
                module,
                member,
                scan,
                |answer| mutation_facts::module_read_inputs(module, member, answer),
            )
            .unwrap_or(false)
        })
    }

    pub(crate) fn module_global_source_facts(
        &self,
        file: &ProjectFile,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_python::source_facts::PythonModuleGlobalSourceFacts,
            >,
        >,
    > {
        bundle_fill("module_global_source_facts", || {
            if !keep_going() {
                return None;
            }
            let oid = self.inner.resolve_live_oid_for_file(file)?;
            if self.inner.content_oid_of(file, prepared.source()) != Some(oid) {
                return None;
            }
            let generation = self.inner.language_generation("python")?;
            let keys = self.inner.file_read_key(
                file,
                oid,
                brokk_bifrost_core::gitblob::ParseVariant::Empty,
            );
            debug_assert!(matches!(keys, ReadKey::File { .. }));
            self.record_read(keys);
            let memos = self.memos();
            let cache = &memos.module_global_source_facts;
            let key = (generation, oid, file.clone());
            if let Some(facts) = cache.get(&key) {
                return keep_going().then_some(facts);
            }
            let facts = brokk_bifrost_python::source_facts::python_module_global_source_facts(
                prepared.tree().root_node(),
                prepared.source(),
                200_000,
                keep_going,
            )?;
            if !keep_going() {
                return None;
            }
            Some(cache.insert(key, facts))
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
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<PythonUsageIndex>>> {
        self.usage_index_in(&self.memos(), token, keep_going)
    }

    /// [`Self::usage_index`] in one memo bundle, so a caller can read the
    /// index and its digest from the same bundle (#14817).
    fn usage_index_in(
        &self,
        memos: &PythonMemoBundle,
        token: QueryToken<'_>,
        keep_going: &impl Fn() -> bool,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<PythonUsageIndex>>> {
        let roots = BuildImportRoots::new();
        let resolver = OperationRoots {
            analyzer: self,
            roots: &roots,
            prefetched: None,
        };
        bundle_fill("usage_index", || {
            memos
                .usage_index
                .read(
                    &memo_attribution(self),
                    |(memo, digest)| {
                        // Cancelled builds never publish a partial value or digest.
                        let value =
                            brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool_while(
                                self,
                                memo,
                                keep_going,
                                || PythonUsageIndex::build_with_roots(self, token, keep_going, &resolver),
                                || PythonUsageIndex::build_with_roots(self, token, keep_going, &resolver),
                            )?;
                        let answer = complete_whole_fact(memo, digest, |value| {
                            authority_digest(value.authority_rows_with(|file| roots.declared(self, self.project(), file)))
                        });
                        Some((value, answer))
                    },
                    |value| match value {
                        Some((_, answer)) => answer.map_or(AuthorityInputs::Unnamed, whole_fact),
                        None => AuthorityInputs::Unnamed,
                    },
                )
                .map(|(value, _)| value)
        })
    }

    /// Coalesce concurrent first lookups of the same source-owned export facts.
    pub fn export_index_of(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>> {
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

    fn export_index_with_operation_roots(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>> {
        bundle_fill("export_index", || {
            read_complete_memo(
                self,
                &self.memos().export_index,
                file.clone(),
                || {
                    brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                        self,
                        || {
                            Arc::new(brokk_bifrost_python::source_support::compute_export_index_with_roots(self, token, file, roots))
                        },
                    )
                },
                weight_export_index,
            )
        })
    }

    /// `get_with` for the same reason as `export_index_of`: the receiver-type and annotation
    /// resolvers ask for this from the parallelized candidate walk.
    pub fn import_binder_of(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ImportBinder>> {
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

    fn import_binder_with_operation_roots(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ImportBinder>> {
        bundle_fill("import_binder", || {
            read_complete_memo(
                self,
                &self.memos().import_binder,
                file.clone(),
                || {
                    brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                        self,
                        || {
                            Arc::new(brokk_bifrost_python::source_support::import_binder_from_imports_with_roots(
                        self, file, &self.inner.import_info_of(token, file), roots,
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
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<ProjectFile>>> {
        bundle_fill("imported_target_files", || {
            cache::read_budgeted_memo(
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

    fn build_reverse_import_index(
        &self,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    > {
        self.build_reverse_import_index_in(&self.memos())
    }

    fn build_reverse_import_index_in(
        &self,
        memos: &PythonMemoBundle,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    > {
        bundle_fill("reverse_import_index", || {
            memos
                .reverse_import_index
                .read(
                    &memo_attribution(self),
                    |(memo, digest)| {
                        let value =
                            brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool(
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
        let roots = BuildImportRoots::new();
        let memos = self.memos();
        let cold_files: Vec<_> = files
            .iter()
            .filter(|file| !memos.imported_code_units.contains_live(file))
            .cloned()
            .collect();
        if cold_files.is_empty() {
            let resolver = OperationRoots {
                analyzer: self,
                roots: &roots,
                prefetched: None,
            };
            return build_reverse_import_index(
                &files,
                |file| self.imported_code_units_without_fill(file, &resolver),
                parallel,
            );
        }
        const MAX_QUESTION_BYTES: usize = 8 * 1024 * 1024;
        let mut questions = HashSet::default();
        // Same bound as the anchor reader's path budget: importers past it are
        // not prefetched and resolve their own package through point reads.
        #[cfg(not(test))]
        let max_importer_bytes: usize = 16 * 1024 * 1024;
        #[cfg(test)]
        let max_importer_bytes: usize =
            REVERSE_IMPORTER_BYTES_CAP.with(|cap| cap.get().unwrap_or(16 * 1024 * 1024));
        let mut relative_importers = Vec::new();
        let mut importer_bytes = 0usize;
        let mut question_bytes = 0usize;
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let keep_going = || !cancellation.is_cancelled();
        'chunks: for files_chunk in cold_files.chunks(128) {
            if !keep_going() {
                break;
            }
            #[cfg(test)]
            REVERSE_PREFETCH_READS.with(|c| {
                let (a, b) = c.get();
                c.set((a + 1, b));
            });
            let (imports, _) =
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                    self,
                    || {
                        self.inner
                            .bulk_import_infos_unretained(files_chunk, &cancellation)
                    },
                );
            for (file, imports) in imports {
                let imports = imports.imports();
                let mut relative = false;
                for import in imports {
                    if !keep_going() {
                        break 'chunks;
                    }
                    if matches!(python_import_details(import),
                        Some(PythonImportDetails::FromImport { module, .. }) if module.starts_with('.'))
                    {
                        relative = true;
                        break;
                    }
                }
                if relative {
                    let weight =
                        file.rel_path().as_os_str().len() + std::mem::size_of::<ProjectFile>();
                    if importer_bytes.saturating_add(weight) <= max_importer_bytes {
                        importer_bytes += weight;
                        relative_importers.push(file.clone());
                    }
                }
                let (names, global_full) = brokk_bifrost_python::imports::prefetch_module_questions(
                    &file,
                    imports,
                    MAX_QUESTION_BYTES.saturating_sub(question_bytes),
                    &keep_going,
                );
                for name in names {
                    if question_bytes.saturating_add(name.len() + std::mem::size_of::<String>())
                        <= MAX_QUESTION_BYTES
                        && questions.insert(name.clone())
                    {
                        question_bytes += name.len() + std::mem::size_of::<String>();
                    }
                }
                if global_full || !keep_going() {
                    break 'chunks;
                }
            }
        }
        let mut questions: Vec<_> = questions.into_iter().collect();
        questions.sort();
        #[cfg(test)]
        REVERSE_PREFETCH_READS.with(|c| {
            let (a, b) = c.get();
            c.set((a, b + 1));
        });
        #[cfg(test)]
        REVERSE_PREFETCH_IMPORTERS.with(|files| *files.borrow_mut() = relative_importers.clone());
        let prefetched =
            self.inner
                .prefetch_path_symbols(&questions, &relative_importers, &cancellation);
        let resolver = OperationRoots {
            analyzer: self,
            roots: &roots,
            prefetched: Some(&prefetched),
        };
        let reverse = build_reverse_import_index(
            &files,
            |file| self.imported_code_units_without_fill(file, &resolver),
            parallel,
        );

        #[cfg(test)]
        REVERSE_BEFORE_PUBLICATION.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });

        if !self.inner.prefetched_path_symbols_current(&prefetched) {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(
                    brokk_bifrost_analysis::analyzer::store::StoreError::stale_generation(
                        "path prefetch publication changed during reverse import build",
                    ),
                ),
            );
        }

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
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_python::source_facts::PythonFileSourceFacts,
            >,
        >,
    > {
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

    fn module_spellings(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<PythonModuleSpellings>> {
        self.module_spellings_in(&self.memos())
    }

    fn with_workspace_roots(
        &self,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
        scan: &mut dyn FnMut(&dyn brokk_bifrost_python::source_support::PythonImportRoots),
    ) {
        if let Some(roots) = roots.operation_roots() {
            scan(roots);
        } else {
            let roots = BuildImportRoots::new();
            scan(&OperationRoots {
                analyzer: self,
                roots: &roots,
                prefetched: None,
            });
        }
    }

    fn module_spellings_with_roots(
        &self,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<PythonModuleSpellings>> {
        let mut result = None;
        self.with_workspace_roots(roots, &mut |roots| {
            result = Some(self.module_spellings_with_operation_roots(&self.memos(), roots));
        });
        result.expect("workspace root callback runs once")
    }

    fn import_binder_with_roots(
        &self,
        file: &ProjectFile,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ImportBinder>> {
        let scope = AnalyzerQueryScope::new(self);
        self.import_binder_with_operation_roots(scope.token(), file, roots)
    }

    fn export_index_with_roots(
        &self,
        file: &ProjectFile,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>> {
        let scope = AnalyzerQueryScope::new(self);
        self.export_index_with_operation_roots(scope.token(), file, roots)
    }

    fn import_binder_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ImportBinder>> {
        brokk_bifrost_analysis::analyzer::i_analyzer::with_query_scope(self, |token| {
            self.import_binder_of(token, file)
        })
    }

    fn export_index_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>> {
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
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            brokk_bifrost_python::usage_index::ModuleBindingTimeline,
        >,
    > {
        bundle_fill("module_binding_timelines", || {
            cache::read_budgeted_memo(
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
                |_, timeline| {
                    use brokk_bifrost_python::usage_index::ModuleBindingEventKind;
                    u32::try_from(
                        timeline
                            .iter()
                            .map(|(name, events)| {
                                name.capacity()
                                    + events.capacity()
                                        * std::mem::size_of::<
                                            brokk_bifrost_python::usage_index::ModuleBindingEvent,
                                        >()
                                    + events
                                        .iter()
                                        .map(|event| match &event.kind {
                                            ModuleBindingEventKind::ImportModule {
                                                module, ..
                                            } => module.capacity(),
                                            ModuleBindingEventKind::FromImport {
                                                module,
                                                imported_name,
                                            } => module.capacity() + imported_name.capacity(),
                                            ModuleBindingEventKind::Other => 0,
                                        })
                                        .sum::<usize>()
                            })
                            .sum::<usize>(),
                    )
                    .unwrap_or(u32::MAX)
                },
            )
        })
    }

    fn scope_facts(
        &self,
        file: &ProjectFile,
        build: &mut dyn FnMut() -> Option<brokk_bifrost_python::usage_index::PythonScopeFacts>,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_python::usage_index::PythonScopeFacts,
            >,
        >,
    > {
        bundle_fill("scope_facts_by_file", || {
            cache::read_optional_memo(
                self,
                &self.memos().scope_facts_by_file,
                file.clone(),
                || build().map(Arc::new),
                |_, facts| {
                    u32::try_from(
                        brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                            facts.as_ref(),
                        ),
                    )
                    .unwrap_or(u32::MAX)
                },
            )
        })
    }

    fn usage_index(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<PythonUsageIndex>> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        self.usage_index(token, &|| true)
            .expect("uncancelled Python usage index")
    }

    fn usage_index_with_cancellation(
        &self,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<PythonUsageIndex>>> {
        let scope = AnalyzerQueryScope::new(self);
        self.usage_index(scope.token(), &|| !cancellation.is_cancelled())
    }
}

impl CodeUnitIndex for PythonAnalyzer {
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
        fn declares(&self, file: &ProjectFile, unit: &CodeUnit) -> bool;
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
    fn ensure_resolution_for_tool(
        &self,
        build: &brokk_bifrost_core::CancellationToken,
        wait: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ensure_standalone_resolution(
            Language::Python,
            Arc::new(self.clone()),
            build,
            wait,
        )
    }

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

    fn python_model_ancestry_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonModelAncestryProvider>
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
    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn mark_workspace_inventory_unaccounted_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn semantic_materialization_census_for_test(&self) -> Vec<(brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath, brokk_bifrost_analysis::analyzer::semantic::SemanticMaterializationCensus)>;
    }
    delegate_inner_test_hook_methods! {
        fn reset_analyzed_listing_cold_derivation_count_for_test(&self);
    }

    delegate_inner_test_hook_methods! {
        fn analyzed_listing_cold_derivation_count_for_test(&self) -> usize;
    }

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
            .all(brokk_bifrost_core::text_utils::is_unicode_identifier_char))
    .then(|| name.to_owned())
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19003: ctypes library identities must be safe single segments"
)]
fn ctypes_library_identity_segments() {
    for (input, expected) in [
        ("libc.so", Some("c")),
        ("/usr/lib/libc.so.1", Some("c")),
        ("libABC_123.dylib", Some("ABC_123")),
        ("foo.dll", Some("foo")),
        ("libcaf\u{e9}.so.1", Some("caf\u{e9}")),
        ("", None),
        (".", None),
        ("..", None),
        ("lib.so", None),
        ("liba b.so", None),
        ("liba\n.so", None),
        ("liba\0.so", None),
        ("liba.b.so", None),
        ("liba-b.so", None),
    ] {
        assert_eq!(
            ctypes_library_identity(input).as_deref(),
            expected,
            "{input:?}"
        );
    }
    #[cfg(not(windows))]
    assert_eq!(ctypes_library_identity(r"liba\b.so"), None);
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
    fn identity_optional_child(
        &self,
        parent: tree_sitter::Node<'_>,
        children: &[(Option<&'static str>, tree_sitter::Node<'_>)],
        index: usize,
    ) -> bool {
        parent.kind() == "block" && !children[index].1.is_named() && children[index].1.kind() == ";"
    }

    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &["argument_list", "list", "dictionary"]
    }

    fn member_name_is_one_runtime_callable(&self) -> bool {
        true
    }

    fn identity_receiver_lookup(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy {
        brokk_bifrost_analysis::analyzer::structural::identity::ReceiverLookupPolicy::ReceiverOnly
    }

    fn identity_literal_text_kinds(&self) -> &'static [&'static str] {
        &["string_content", "format_specifier"]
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
            .check_selected(&request.selected.boundary, request.path)
            .as_ref()
        {
            PythonExternalAuthorityResult::Checked(identity) => {
                match identity.model_symbol(analyzer) {
                    Ok(symbol) => Read::Admitted(Box::new((*symbol).clone())),
                    Err(refusal) => Read::Refused {
                        code: refusal.kind.code(),
                        detail: refusal.to_string(),
                    },
                }
            }
            PythonExternalAuthorityResult::Replaced(refusal)
            | PythonExternalAuthorityResult::Open(refusal)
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
        changed: Option<&BTreeSet<ProjectFile>>,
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
        if let Some(changed) = changed && !changed.iter().any(|file| file.rel_path().extension().is_some_and(|extension| extension == "py") || <Self as brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport>::is_configuration_input_path(self, file.rel_path())) {
            return Ok(brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects::no_changes());
        }
        python.set_reconcile_state(None);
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
            (WorkspaceFactFamily::PythonParentWriteOpens, FactSubject::Whole) => {
                native_request::parent_write_answer(python)
            }
            (WorkspaceFactFamily::PythonSavedDefaults, FactSubject::Whole) => {
                Some(python.saved_default_argument_safety().fact_fingerprint())
            }
            (
                WorkspaceFactFamily::PythonModuleMemberMutation,
                FactSubject::NamedMember { owner, member },
            ) => mutation_facts::module_member_mutation_free(
                analyzer,
                owner,
                member,
                200_000,
                &|| true,
            )
            .map(mutation_facts::answer_digest),
            (
                WorkspaceFactFamily::PythonClassMemberMutation,
                FactSubject::NameGroupMember { names, member },
            ) => mutation_facts::class_member_mutation_free(analyzer, names, member)
                .map(mutation_facts::answer_digest),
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

    fn prepare_dependency_runtime<'a>(
        &self,
        workspace: &'a brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        config: &brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        activation: &mut brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRequest,
        context: &brokk_bifrost_analysis::analyzer::workspace::DependencyPackWorkspaceContext<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::workspace::PreparedDependencyRuntime<'a>>,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        dependency_packs::prepare_python_runtime(workspace, config, activation, context)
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
        evidence: &brokk_bifrost_analysis::analyzer::semantic_model::DependencyBoundaryEvidence,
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

    /// A bare `except:` or an unshadowed `except BaseException` catches every
    /// exception; see [`semantic::dispatcher_handlers_are_exhaustive`].
    fn handler_dispatcher_is_exhaustive(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        semantics: &brokk_bifrost_analysis::analyzer::semantic::ProcedureSemantics,
        dispatcher: brokk_bifrost_analysis::analyzer::semantic::ProgramPointId,
    ) -> bool {
        semantic::dispatcher_handlers_are_exhaustive(analyzer, file, syntax, semantics, dispatcher)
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

impl PythonAnalyzer {
    pub(super) fn verify_resolution_context_ready(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        epoch: &str,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonEnvironmentReadyWitness>, brokk_bifrost_analysis::analyzer::store::StoreError>{
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("python") else {
            return Ok(None);
        };
        let generation = self.reconcile_generation_for(snapshot);
        let profile = match native_request::workspace_profile(self, cancellation) {
            Ok(profile) => profile,
            Err(runtime_environment::PythonDeclaredEnvironmentError::Cancelled) => {
                return Ok(None);
            }
            Err(_) if cancellation.is_cancelled() => return Ok(None),
            Err(error) => {
                return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                    error.to_string(),
                ));
            }
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if matches!(self.reconcile_outcome_for(snapshot), Some(Err(_))) {
            return Ok(None);
        }
        let stamp = store.publication_stamp();
        let candidate_active =
            brokk_bifrost_core::analyzer::carried_context::has_candidate_publication();
        let candidate = if candidate_active {
            store.current_candidate_fence_id(&snapshot.workspace_id)
        } else {
            None
        };
        if candidate_active && candidate.is_none() {
            return Ok(None);
        }
        let matches = |receipt: &PythonSummaryReady| {
            receipt.generation == generation
                && receipt.snapshot == *snapshot
                && receipt.profile == profile
                && receipt.epoch == epoch
                && receipt.candidate == candidate
        };
        let existing = self
            .summary_receipts
            .lock()
            .unwrap()
            .iter()
            .find(|receipt| matches(receipt))
            .cloned();
        if stamp.is_some()
            && matches!(self.reconcile_outcome_for(snapshot), Some(Ok(())))
            && existing
                .as_ref()
                .is_some_and(|receipt| receipt.stamp == stamp)
        {
            return Ok(existing.as_ref().map(|receipt| receipt.witness));
        }
        let witness = if let Some(existing) = existing.as_ref() {
            let current = store.python_environment_witness_current(
                snapshot,
                &profile,
                epoch,
                existing.witness,
                cancellation,
            )?;
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            current.then_some(existing.witness)
        } else {
            None
        };
        let witness = if let Some(witness) = witness {
            Some(witness)
        } else {
            #[cfg(test)]
            self.readiness_full_scans
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            store.python_environment_ready_witness(
                snapshot,
                &profile,
                epoch,
                Box::new(native_environment::python_environment_root(
                    self.inner.project().root().to_owned(),
                )),
                cancellation,
            )?
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(witness) = witness else {
            self.summary_receipts.lock().unwrap().retain(|receipt| {
                !(receipt.snapshot == *snapshot
                    && receipt.profile == profile
                    && receipt.candidate == candidate)
            });
            return Ok(None);
        };
        if !self.finish_reconcile(generation, Some(Ok(snapshot.clone()))) {
            return Ok(None);
        }
        let mut cached_stamp = stamp.filter(|value| store.publication_stamp() == Some(*value));
        let mut summary = None;
        if cached_stamp.is_some() && witness.summary_id.is_some() {
            let (result, receipt) =
                brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(self, || {
                    store.python_selected_summary(snapshot, &profile)
                });
            if store.publication_stamp() != cached_stamp {
                cached_stamp = None;
            } else if let Ok(Some(id)) = result
                && Some(id) == witness.summary_id
            {
                summary = Some((id, Arc::new(receipt)));
            }
        }
        let mut receipts = self.summary_receipts.lock().unwrap();
        receipts.retain(|receipt| {
            !(receipt.snapshot == *snapshot
                && receipt.profile == profile
                && receipt.candidate == candidate)
        });
        if receipts.len() >= 32 {
            receipts.remove(0);
        }
        receipts.push(PythonSummaryReady {
            generation,
            snapshot: snapshot.clone(),
            profile,
            epoch: epoch.to_owned(),
            stamp: cached_stamp,
            witness,
            candidate,
        });
        let retain_key = native_request::PythonSelectedSummaryReceiptKey::from_ready(
            receipts.last().expect("inserted Python readiness"),
        );
        drop(receipts);
        if let (Some((id, receipt)), Some(key)) = (summary, retain_key) {
            self.memos().retain_selected_summary(key, id, receipt);
        }
        Ok(Some(witness))
    }
}

impl brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider
    for PythonAnalyzer
{
    fn resolution_epoch_rotated(&self) {
        self.set_reconcile_state(None);
    }
    fn indexed_files(&self) -> Vec<ProjectFile> {
        self.inner.indexed_files_for_semantic_ir()
    }
    fn selected_blob_key(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::semantic::SelectedBlobKey {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::selected_blob_key(&self.inner, file)
    }
    fn selected_snapshots(
        &self,
    ) -> Arc<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots> {
        self.inner.selected_workspace_snapshots()
    }
    fn store(&self) -> &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore> {
        self.inner.analyzer_store()
    }
    fn can_write(&self) -> bool {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::can_write(
            &self.inner,
        )
    }
    fn resolution_epoch(&self) -> &'static str {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&self.inner)
    }
    fn warm_view_identity(
        &self,
    ) -> Option<(
        std::sync::Weak<dyn std::any::Any + Send + Sync>,
        StableDigest,
    )> {
        let snapshots = self.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("python")?;
        if !matches!(self.reconcile_outcome_for(snapshot), Some(Ok(()))) {
            return None;
        }
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::warm_view_identity(&self.inner)
    }
    fn possible_projections(&self, file: &ProjectFile) -> &'static [&'static str] {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::possible_projections(&self.inner, file)
    }
    fn prepare_resolution(
        &self,
        file: &ProjectFile,
        key: &brokk_bifrost_analysis::analyzer::store::BlobKey,
        max_source_bytes: usize,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::store::PreparedResolutionRows>,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::prepare_resolution(&self.inner, file, key, max_source_bytes, cancellation)
    }
    fn resolution_context_ready(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        epoch: &str,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::store::StoreError> {
        #[cfg(any(test, feature = "test-support"))]
        if self
            .fail_post_reconcile_ready_for_test
            .compare_exchange(
                2,
                0,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            return Ok(false);
        }
        Ok(self
            .verify_resolution_context_ready(store, epoch, cancellation)?
            .is_some())
    }
    fn ensure_resolution_context(
        &self,
        store: &Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionContextEnsureOutcome as Outcome;
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get("python") else {
            return Ok(Outcome::NotPrepared);
        };
        let generation = self.reconcile_generation_for(snapshot);
        #[cfg(any(test, feature = "test-support"))]
        if self
            .fail_reconcile_for_test
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            if !self.finish_reconcile(
                generation,
                Some(Err((
                    snapshot.clone(),
                    "Python runtime environment reconciliation failed: induced test failure".into(),
                ))),
            ) {
                return Ok(Outcome::NotPrepared);
            }
            return Ok(Outcome::Failed);
        }
        let result = native_request::workspace_profile(self, cancellation)
            .map_err(|error| match error {
                runtime_environment::PythonDeclaredEnvironmentError::Cancelled => {
                    brokk_bifrost_analysis::analyzer::store::StoreError::cancelled(
                        "Python environment profile discovery cancelled",
                    )
                }
                other => {
                    brokk_bifrost_analysis::analyzer::store::StoreError::new(other.to_string())
                }
            })
            .and_then(|profile| self.reconcile_prepared_runtime_environment(profile, cancellation));
        if result.is_ok() {
            store.mark_pending_resolution_statistics();
        }
        if cancellation.is_cancelled() || result.as_ref().is_err_and(|error| error.is_cancelled()) {
            return Ok(Outcome::Cancelled);
        }
        if let Err(error) = result {
            if error.is_stale_generation() || error.is_busy() {
                return Err(error);
            }
            if error.is_candidate_build_active() {
                return Ok(Outcome::NotPrepared);
            }
            if !self.finish_reconcile(
                generation,
                Some(Err((
                    snapshot.clone(),
                    format!("Python runtime environment reconciliation failed: {error}"),
                ))),
            ) {
                return Ok(Outcome::NotPrepared);
            }
            return Ok(Outcome::Failed);
        }
        let version = store.pending_resolution_statistics_version();
        let lock = match store.db_path() {
            Some(path) => {
                match brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
                    path,
                    "refreshing Python summary planner statistics",
                    cancellation,
                ) {
                    Ok(lock) => Ok(Some(lock)),
                    Err(_) if cancellation.is_cancelled() => {
                        return Ok(Outcome::Cancelled);
                    }
                    Err(error) => Err(format!("could not lock analyzer cache: {error}")),
                }
            }
            None => Ok(None),
        };
        if cancellation.is_cancelled() {
            return Ok(Outcome::Cancelled);
        }
        match lock {
            Ok(_lock) => match store.refresh_planner_statistics_if_stale() {
                Ok(_) => store.clear_pending_resolution_statistics(version),
                Err(error) if cancellation.is_cancelled() || error.is_cancelled() => {
                    return Ok(Outcome::Cancelled);
                }
                Err(error) => {
                    eprintln!("bifrost: Python summary planner-statistics refresh failed: {error}");
                }
            },
            Err(error) => {
                eprintln!("bifrost: Python summary planner-statistics refresh failed: {error}");
            }
        }
        if !self.finish_reconcile(generation, Some(Ok(snapshot.clone()))) {
            return Ok(Outcome::NotPrepared);
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            let _ = self.fail_post_reconcile_ready_for_test.compare_exchange(
                1,
                2,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            );
        }
        Ok(Outcome::Ready)
    }
}

impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for PythonAnalyzer {
    fn resolution_backfill_provider(
        &self,
    ) -> Option<
        &dyn brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider,
    > {
        Some(self)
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

    brokk_bifrost_analysis::delegate_generation_membership_updates!(PythonAnalyzer, |next: &mut PythonAnalyzer| next.detach_reconcile_state(), pin: |next: &mut PythonAnalyzer| next.detach_reconcile_state(), detach: |next: &mut PythonAnalyzer| next.detach_reconcile_state());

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
        fn is_discovery_candidate(&self, rel_path: &std::path::Path) -> bool {
            // Adding or removing an ordinary `.py` file cannot change what
            // discovery reads, so it must not discard carried evidence
            // (#19534). The full negative proof is on
            // `is_python_dependency_discovery_input`.
            crate::analyzer::python::external::is_python_dependency_discovery_input(rel_path)
        }

        fn discovery_membership_languages(
            &self,
        ) -> &'static [brokk_bifrost_core::analyzer::Language] {
            // Discovery resolves the assumed standard library only for a
            // workspace whose analyzer languages contain Python, so the first
            // added and the last removed `.py` file change its answer. The
            // recorded analyzer-language read key answers from the project
            // value, which a live project fixes when it is built, so the
            // carry gate decides this transition from the generation listings.
            &[brokk_bifrost_core::analyzer::Language::Python]
        }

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

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19534: every Python file counted as a dependency-discovery input, so any .py addition or removal discarded carried evidence"
    )]
    fn python_discovery_membership_names_exactly_the_files_discovery_reads() {
        use std::path::PathBuf;
        let resolver = PythonDependencyResolver;
        let same = [0u8; 32];
        let unchanged = |path: &str| {
            brokk_bifrost_analysis::analyzer::semantic_model::discovery_membership_unchanged(
                &resolver,
                &[PathBuf::from(path)],
                &[],
                &same,
                &same,
            )
        };
        // No discovery mode reads these, and none of them can change the
        // workspace language set while Python is already present.
        for path in [
            "src/new.py",
            "pkg/__init__.py",
            "conftest.py",
            "requirements-dev.txt",
            "Pipfile",
            "Pipfile.lock",
            "pdm.lock",
            "pyvenv.cfg",
            "environment.yml",
            "README.md",
        ] {
            assert!(unchanged(path), "{path}");
        }
        // Both discovery families read these by file name.
        for path in [
            "pyproject.toml",
            "nested/pyproject.toml",
            "setup.py",
            "setup.cfg",
            ".python-version",
            "uv.lock",
            "poetry.lock",
            "requirements.txt",
            "sub/requirements.txt",
        ] {
            assert!(!unchanged(path), "{path}");
        }
    }

    pub(crate) fn prepare_python_runtime<'a>(
        workspace: &'a WorkspaceAnalyzer,
        config: &AnalyzerConfig,
        activation: &mut SemanticModelActivationRequest,
        context: &DependencyPackWorkspaceContext<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::workspace::PreparedDependencyRuntime<'a>>,
        StoreError,
    > {
        use crate::analyzer::python::runtime_artifact as verified;

        use brokk_bifrost_analysis::analyzer::store::python_runtime as stored;
        use brokk_bifrost_analysis::analyzer::workspace::{
            PreparedDependencyRuntime, PythonRuntimeSelectionChange,
        };
        let withdrawing = config.python.runtime_environments.is_empty();
        if withdrawing && !workspace.has_committed_python_runtime() {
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
        let prepared = |selection| {
            Ok(Some(PreparedDependencyRuntime {
                selection,
                store,
                snapshots: std::sync::Arc::clone(&python.inner.relational_workspace_snapshots),
                base_snapshot: snapshot,
                incarnation,
                reconcile: Box::new(move |_| {
                    python.set_reconcile_state(None);
                    Ok(())
                }),
            }))
        };
        if withdrawing {
            return prepared(PythonRuntimeSelectionChange::Withdraw);
        }
        let report = verified::verify_python_runtime_artifacts_for_project(
            workspace.analyzer().project(),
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
            authored_block: None,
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
verified_raw_artifacts: (Some(identity.archive_sha256().to_owned())).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::PythonSource, &sha256)).collect(),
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
        prepared(PythonRuntimeSelectionChange::Select {
            evidence_digest,
            configuration: brokk_bifrost_analysis::analyzer::store::workspace_inputs::WorkspaceConfigurationInput::new(
                stored::PYTHON_RUNTIME_SELECTION_PATH.into(),
                configuration.into_boxed_slice(),
            ),
            environments,
        })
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
        selection: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        mount: brokk_bifrost_analysis::analyzer::resolution::SelectedResolutionMountOrdinal,
        project: &dyn brokk_bifrost_analysis::analyzer::Project,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_core::analyzer::fq_name::FqName>,
    > {
        if selection.mount_file_version_id(mount)?.is_none() {
            // An unpublished overlay has no retained file projection yet.
            return Ok(Some(brokk_bifrost_python::declarations::python_module_fq(
                project, file,
            )));
        }
        selection.python_definition_module_anchor(mount, file)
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
                if self.is_configuration_input_path(path) {
                    use brokk_bifrost_analysis::analyzer::store::workspace_inputs::lookup_optional_metadata_rel;
                    let path = directory.join(path);
                    match lookup_optional_metadata_rel(project, &path) {
                        Ok(Some(file)) => {
                            inputs.insert(file);
                        }
                        Ok(None) => {}
                        Err(error)
                            if brokk_bifrost_core::contained_read::NonRegularFile::is(&error)
                                || brokk_bifrost_core::contained_read::refusal(&error)
                                    .is_some() =>
                        {
                            // The lookup retains the unavailable observation. Do
                            // not capture bytes or claim absence: discovery must
                            // remain incomplete and cannot certify carry.
                            inputs.remove(&ProjectFile::new(project.root(), path));
                        }
                        Err(error) => return Err(error),
                    }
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

    fn has_conditional_type_seeds(&self) -> bool {
        true
    }

    fn selected_conditional_type_seed(
        &self,
        selection: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        slot: brokk_bifrost_analysis::analyzer::resolution::SemanticId,
        context: &brokk_bifrost_analysis::analyzer::resolution::ConditionalTypeSeedContext<'_>,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::resolution::ConditionalTypeSeedRead,
    > {
        selection.python_receiver_seed(slot, context, cancellation)
    }

    #[allow(clippy::too_many_arguments)]
    fn selected_implicit_base_inputs(
        &self,
        selection: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
        identities: &brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextIdentities,
        environment: i64,
        declared_version: Option<(u16, u16)>,
        owner: brokk_bifrost_analysis::analyzer::resolution::SemanticId,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
        mutations: &dyn brokk_bifrost_analysis::analyzer::store::language_support::PythonMutationQueryApi,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<brokk_bifrost_analysis::analyzer::resolution::ImplicitBaseInputs>,
    > {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ClassCreationKind, ImplicitBaseAuthority, ImplicitBaseInputs, ImplicitRootObject,
            ResolutionCompletion, SemanticId, universe,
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
            mutations.implicit_inputs(identities, environment, owner, cancellation)?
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
                let digest = descendant_digest(digests, view, self.inner.analyzer_store().retention_budget());
                brokk_bifrost_analysis::analyzer::common::complete_query_cache_cell(self, &digest, || {
                    #[allow(clippy::result_large_err)]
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
    fn module_spellings_in(
        &self,
        memos: &PythonMemoBundle,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<PythonModuleSpellings>> {
        let roots = BuildImportRoots::new();
        let resolver = OperationRoots {
            analyzer: self,
            roots: &roots,
            prefetched: None,
        };
        self.module_spellings_with_operation_roots(memos, &resolver)
    }

    fn module_spellings_with_operation_roots(
        &self,
        memos: &PythonMemoBundle,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<PythonModuleSpellings>> {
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
                            brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool(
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
                            authority_digest(value.authority_rows_with(|file| roots.declared(self.project(), file)))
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
    #[hardwon(
        "#19332: since 633e21c2be8e a pool-rejected usage index could fix the authority digest reused by a later fill"
    )]
    fn rejected_usage_index_does_not_poison_authority_digest() {
        let first = InlineTestProject::with_language(Language::Python)
            .file("old.py", "class Old:\n    pass\n")
            .build();
        let old = PythonAnalyzer::new(first.project_dyn());
        let current = &old;
        old.isolate_input_epoch_for_test();
        let memos = old.memos();
        let scope = AnalyzerQueryScope::new(&old);
        let polls = Cell::new(0);
        // Simulate an interrupted file-facts visit that returns a best-effort
        // index, while forcing the enclosing fill to reject that index.
        let reject = || {
            let count = polls.get() + 1;
            polls.set(count);
            old.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::BudgetRefusal,
            );
            count != 4
        };
        let rejected = old
            .usage_index_in(&memos, scope.token(), &reject)
            .expect("best effort");
        assert!(polls.get() >= 2);
        assert!(!memos.usage_index.read(
            &memo_attribution(&old),
            |(memo, _)| memo.is_ready(),
            |_| AuthorityInputs::Unnamed
        ));
        drop(scope);
        let scope = AnalyzerQueryScope::new(current);
        let index = current
            .usage_index_in(&memos, scope.token(), &|| true)
            .expect("retry");
        let roots = BuildImportRoots::new();
        let expected = authority_digest(
            index.authority_rows_with(|file| roots.declared(current, current.project(), file)),
        );
        let roots = BuildImportRoots::new();
        let old_digest = authority_digest(
            rejected.authority_rows_with(|file| roots.declared(&old, old.project(), file)),
        );
        assert_ne!(old_digest, expected);
        let actual = memos.usage_index.read(
            &memo_attribution(current),
            |(_, digest)| digest.get().copied(),
            |_| AuthorityInputs::Unnamed,
        );
        assert_eq!(actual, Some(expected));
    }

    #[test]
    #[hardwon("#7515: cancelled Python usage index builds must not publish partial state")]
    fn cancelled_usage_index_can_retry_without_partial_state() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "class Target:\n    pass\n")
            .file("b.py", "from a import Target\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        analyzer.isolate_input_epoch_for_test();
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
