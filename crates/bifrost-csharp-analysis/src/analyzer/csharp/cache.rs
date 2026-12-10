use brokk_bifrost_analysis::analyzer::common::{
    BudgetedArcCell, BudgetedKeyedCache, BudgetedReplayingCache, ReplayableQueryCacheValue,
};
use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
use brokk_bifrost_analysis::analyzer::read_ledger::WorkspaceFactFamily;
use brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemo;
use brokk_bifrost_analysis::analyzer::workspace_authority::WorkspaceAuthorityMemo;
use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::pool_memo::KeyedPoolSafeMemo;

use brokk_bifrost_core::retention_budget::SelfCharged;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use std::collections::BTreeSet;
use std::hash::Hash;
use std::mem::size_of;
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicUsize;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::UsageEdgesCache;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PersistedFqnLookup {
    pub(crate) name: String,
    pub(crate) normalized: bool,
}

/// A bounded generation cache with one pool-independent store build per
/// same-key miss wave.
///
/// A wave shares its value and typed failure receipt with every holder. Each
/// holder replays failures into its own context. Failed attempts leave no
/// bounded value and the keyed coordinator is retired after publication.
/// Identity-conditional removal preserves a replacement coordinator (#2795).
struct SingleFlightRead<V> {
    value: Option<Arc<brokk_bifrost_core::retention_budget::Accounted<V>>>,
    receipt: brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
}

pub(crate) struct BoundedSingleFlightCache<K: Eq + Hash, V> {
    values: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache<
        brokk_bifrost_analysis::analyzer::common::BudgetedKey<K>,
        brokk_bifrost_core::retention_budget::SharedAllocation<
            brokk_bifrost_core::retention_budget::Accounted<V>,
        >,
    >,
    budget: brokk_bifrost_core::retention_budget::RetentionBudget,
    key_bytes: Arc<dyn Fn(&K) -> usize + Send + Sync>,
    value_bytes: Arc<dyn Fn(&V) -> usize + Send + Sync>,
    builds: KeyedPoolSafeMemo<K, SingleFlightRead<V>>,
}

impl<K, V> BoundedSingleFlightCache<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    fn new(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        name: &'static str,
        byte_cap: u64,
        key_bytes: impl Fn(&K) -> usize + Send + Sync + 'static,
        value_bytes: impl Fn(&V) -> usize + Send + Sync + 'static,
    ) -> Self {
        Self {
            values: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache::new(
                budget.region_with_byte_cap(name, byte_cap),
            ),
            budget: budget.clone(),
            key_bytes: Arc::new(key_bytes),
            value_bytes: Arc::new(value_bytes),
            builds: KeyedPoolSafeMemo::new(),
        }
    }

    fn get(&self, key: &K) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<V>>> {
        let lookup = brokk_bifrost_analysis::analyzer::common::BudgetedKey::lookup(key.clone());
        self.values
            .region()
            .get(&lookup)
            .or_else(|| self.values.region().revive(&lookup))
            .map(|entry| Arc::clone(entry.arc()))
    }

    pub(crate) fn get_or_try_build(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        key: &K,
        build: impl FnOnce() -> Option<V>,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<V>>> {
        self.get_or_try_build_inner(analyzer, key, || {}, || {}, build)
    }

    fn get_or_try_build_inner(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        key: &K,
        after_cell: impl FnOnce(),
        after_result: impl FnOnce(),
        build: impl FnOnce() -> Option<V>,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<V>>> {
        if let Some(value) = self.get(key) {
            return Some(value);
        }

        let cell = self.builds.cell(key);
        if let Some(value) = self.get(key) {
            // Do not remove `cell` here. A delayed holder of an older cell can
            // publish this moka value after the replacement cell has begun a
            // build. Detaching that replacement would permit another build if
            // the bounded value is immediately evicted. Its builder owns
            // cleanup; if it is still empty, a later post-eviction ask will
            // use and remove it.
            return Some(value);
        }
        after_cell();

        let built = cell.get_or_build_pool_independent(|| {
            let (value, receipt) =
                brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
                    analyzer,
                    || {
                        build().map(|value| {
                            let bytes = (self.value_bytes)(&value).saturating_add(
                                brokk_bifrost_core::allocation_size::allocation_size(
                                    size_of::<brokk_bifrost_core::retention_budget::Accounted<V>>()
                                        + 2 * size_of::<usize>(),
                                ),
                            );
                            Arc::new(
                                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                                    &self.budget,
                                    value,
                                    bytes,
                                ),
                            )
                        })
                    },
                );
            SingleFlightRead { value, receipt }
        });
        after_result();
        built.receipt.replay();
        if built.receipt.is_complete()
            && let Some(value) = &built.value
            && value.allocation_charge().is_charged()
        {
            let key = brokk_bifrost_analysis::analyzer::common::BudgetedKey::new(
                key.clone(),
                (self.key_bytes)(key),
            );
            drop(self.values.region().insert_shared(
                key,
                brokk_bifrost_core::retention_budget::SharedAllocation::new(Arc::clone(value)),
            ));
        }
        // Every existing holder still owns this cell and its typed receipt.
        // A later caller gets a fresh wave; stale holders cannot remove it.
        self.builds.remove_cell(key, &cell);
        built.value.clone()
    }

    #[cfg(test)]
    fn get_or_try_build_with_hooks(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        key: &K,
        after_cell: impl FnOnce(),
        after_result: impl FnOnce(),
        build: impl FnOnce() -> Option<V>,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<V>>> {
        self.get_or_try_build_inner(analyzer, key, after_cell, after_result, build)
    }
}

type StatementFactsKey = (
    brokk_bifrost_analysis::analyzer::Oid,
    ProjectFile,
    brokk_bifrost_core::gitblob::ParseVariant,
);

type ReplayableWorkspaceMemo<T> = WorkspaceAuthorityMemo<
    BudgetedArcCell<
        ReplayableQueryCacheValue<Arc<brokk_bifrost_core::retention_budget::Accounted<T>>>,
    >,
>;

pub(crate) struct CSharpMemoCaches {
    budget_bytes: u64,
    pub(crate) budget: brokk_bifrost_core::retention_budget::RetentionBudget,
    /// Source-local rows, capped at memo budget / 16 bytes (16 MiB by default),
    /// with the same key and retained-byte weighting as Java's statement cache.
    pub(crate) statement_facts: ReplayingMemo<
        brokk_bifrost_core::retention_budget::BudgetRegion<
            brokk_bifrost_analysis::analyzer::common::BudgetedKey<StatementFactsKey>,
            brokk_bifrost_analysis::analyzer::common::ReplayingSelfChargedSlot<
                brokk_bifrost_core::analyzer::statement_facts::StatementFactRows,
                ReadKey,
            >,
        >,
    >,
    /// Immutable candidate and target facts, shared by all queries in this
    /// generation. Updates and project overlays replace the entire memo bundle.
    pub(crate) reachability: WorkspaceAuthorityMemo<
        BudgetedArcCell<
            HashMap<ProjectFile, brokk_bifrost_csharp::graph_support::CSharpReachabilityFacts>,
        >,
    >,
    /// Shared by `namespace_of_file` and `namespace_of_file_limited`. Sound
    /// only because both answer the one rule in
    /// `file_namespace_from_top_level_declarations`; a spelling that computed
    /// its own answer would be served the other's from here (#1726).
    pub(crate) namespace_by_file: WorkspaceAuthorityMemo<BudgetedKeyedCache<ProjectFile, String>>,
    pub(crate) using_namespaces:
        WorkspaceAuthorityMemo<BudgetedKeyedCache<ProjectFile, Vec<String>>>,
    /// The non-global tier of a file's `using` directives, the visible-type
    /// search's per-probe ask (#2679). Distinct from `using_namespaces`, which
    /// folds the workspace `global using` set in.
    pub(crate) file_using_namespaces:
        WorkspaceAuthorityMemo<BudgetedKeyedCache<ProjectFile, Vec<String>>>,
    /// Whether the workspace declares anything in a namespace, by namespace.
    ///
    /// The visible-type search asks this of every namespace a probe would
    /// qualify a name with, which is one store query per ancestor namespace and
    /// per `using` of every file it resolves a name in. The answer depends on
    /// the generation alone, and this analyzer is one generation (#1806).
    pub(crate) namespace_exists: WorkspaceAuthorityMemo<BoundedSingleFlightCache<String, bool>>,
    /// Persisted exact/normalized declaration probes used by visible-type
    /// resolution. A large workspace asks for the same qualified names from
    /// thousands of files; retaining one answer per generation avoids a
    /// pooled-reader checkout and hydration for every repeated ask (#2795).
    pub(crate) persisted_fqn_candidates:
        WorkspaceAuthorityMemo<BoundedSingleFlightCache<PersistedFqnLookup, BTreeSet<CodeUnit>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) namespace_exists_build_count: AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) persisted_fqn_candidate_build_count: AtomicUsize,
    #[cfg(test)]
    pub(crate) global_using_build_counts: [AtomicUsize; 3],
    #[cfg(test)]
    pub(crate) hierarchy_test_build_count: AtomicUsize,
    pub(crate) using_aliases:
        WorkspaceAuthorityMemo<BudgetedKeyedCache<ProjectFile, HashMap<String, String>>>,
    pub(crate) imported_code_units:
        WorkspaceAuthorityMemo<BudgetedKeyedCache<ProjectFile, HashSet<CodeUnit>>>,
    pub(crate) referencing_files:
        WorkspaceAuthorityMemo<BudgetedKeyedCache<ProjectFile, HashSet<ProjectFile>>>,
    pub(crate) direct_ancestors: BudgetedReplayingCache<
        CodeUnit,
        Arc<brokk_bifrost_csharp::graph_support::LogicalDirectAncestors>,
    >,
    /// Byte-bounded outcomes and read receipts, separated by test-filter
    /// variant (#1748). Cold builds do not wait behind another query's deadline.
    pub(crate) direct_descendant_index:
        WorkspaceAuthorityMemo<brokk_bifrost_analysis::analyzer::common::ReplayableDescendantMemo>,
    pub(crate) reverse_import_index:
        WorkspaceAuthorityMemo<BudgetedArcCell<HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>>>,
    pub(crate) implicit_reference_index:
        WorkspaceAuthorityMemo<BudgetedArcCell<HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>>>,
    /// Files declaring at least one C# type, grouped by namespace.
    ///
    /// The coarse file graph consumes paths, not `CodeUnit`s. Building this
    /// once avoids expanding every `using Namespace;` into all type objects in
    /// that namespace for every importing file, only to project them back to
    /// paths (#1194's shape at whole-workspace scale).
    pub(crate) file_dependencies_by_namespace:
        WorkspaceAuthorityMemo<BudgetedArcCell<HashMap<String, Arc<Vec<ProjectFile>>>>>,
    /// C# files whose declared types directly own, or structurally inherit,
    /// runner-attributed test methods. Built once from the generation's bulk
    /// hierarchy facts before coarse graph construction enters its parallel
    /// edge-resolution pass.
    pub(crate) hierarchy_test_files:
        WorkspaceAuthorityMemo<BudgetedArcCell<ReplayableQueryCacheValue<HashSet<ProjectFile>>>>,
    /// Fixed-size configuration fact, listed-input and workspace-content
    /// digests for the generation, plus whether covered configuration inputs
    /// may be hidden, and exhaustive membership discovery evidence.
    /// The typed membership evidence is process-local and never serialized.
    pub(crate) compilation_config_digest:
        WorkspaceAuthorityMemo<BudgetedArcCell<super::compilation::CompilationConfigIdentities>>,
    /// Real source files that declare at least one `global using` directive.
    /// The coarse graph factors workspace-global visibility through these
    /// configuration files instead of expanding every directive in every file.
    pub(crate) global_using_namespaces: ReplayableWorkspaceMemo<HashSet<String>>,
    /// [`Self::global_using_namespaces`] sorted once for the visible-type
    /// search's deterministic candidate order (#2679).
    pub(crate) sorted_global_using_namespaces: ReplayableWorkspaceMemo<Vec<String>>,
    pub(crate) global_using_aliases: ReplayableWorkspaceMemo<HashMap<String, String>>,
    pub(crate) global_static_using_type_names: ReplayableWorkspaceMemo<Vec<String>>,
    pub(crate) global_static_using_types: ReplayableWorkspaceMemo<Vec<CodeUnit>>,
    pub(crate) usage_global_static_using_types: ReplayableWorkspaceMemo<Vec<CodeUnit>>,
    /// Complete dead-code inbound graphs, keyed by the requested target FQNs.
    /// This cache is owned by the generation's memo bundle and therefore
    /// cannot outlive a C# update or project overlay.
    pub(crate) dead_code_usage_edges: WorkspaceAuthorityMemo<UsageEdgesCache>,
}

impl CSharpMemoCaches {
    pub(crate) fn new(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        budget_bytes: u64,
    ) -> Self {
        Self {
            budget_bytes,
            budget: budget.clone(),
            statement_facts: ReplayingMemo::new(
                budget.region_with_byte_cap("csharp.statement_facts", budget_bytes / 16),
            ),
            reachability: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpReachability,
                BudgetedArcCell::new(
                    budget,
                    "csharp.reachability",
                    |index: &HashMap<
                        ProjectFile,
                        brokk_bifrost_csharp::graph_support::CSharpReachabilityFacts,
                    >| {
                        let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
                        heap.map(index);
                        for (file, facts) in index {
                            heap.add(file.allocated_heap_bytes());
                            heap.add(facts.estimated_retained_bytes());
                        }
                        heap.total()
                    },
                ),
            ),
            namespace_by_file: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpNamespaceByFile,
                BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "csharp.namespace_by_file",
                    budget_bytes / 16,
                    |file: &ProjectFile| {
                        std::mem::size_of::<ProjectFile>() + file.allocated_heap_bytes()
                    },
                    |value: &String| {
                        brokk_bifrost_core::allocation_size::allocation_size(value.capacity())
                    },
                ),
            ),
            using_namespaces: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpUsingNamespaces,
                BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "csharp.using_namespaces",
                    budget_bytes / 16,
                    |file: &ProjectFile| {
                        std::mem::size_of::<ProjectFile>() + file.allocated_heap_bytes()
                    },
                    |value: &Vec<String>| estimate_strings(value),
                ),
            ),
            file_using_namespaces: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpFileUsingNamespaces,
                BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "csharp.file_using_namespaces",
                    budget_bytes / 16,
                    |file: &ProjectFile| {
                        std::mem::size_of::<ProjectFile>() + file.allocated_heap_bytes()
                    },
                    |value: &Vec<String>| estimate_strings(value),
                ),
            ),
            namespace_exists: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpNamespaceExists,
                BoundedSingleFlightCache::new(
                    budget,
                    "csharp.namespace_exists",
                    budget_bytes / 16,
                    |namespace: &String| {
                        size_of::<String>()
                            + brokk_bifrost_core::allocation_size::allocation_size(
                                namespace.capacity(),
                            )
                    },
                    |_: &bool| 0,
                ),
            ),
            persisted_fqn_candidates: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpPersistedFqnCandidates,
                BoundedSingleFlightCache::new(
                    budget,
                    "csharp.persisted_fqn_candidates",
                    budget_bytes / 16,
                    |key: &PersistedFqnLookup| {
                        size_of::<PersistedFqnLookup>()
                            + brokk_bifrost_core::allocation_size::allocation_size(
                                key.name.capacity(),
                            )
                    },
                    |value: &BTreeSet<CodeUnit>| {
                        let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
                        heap.btree_set(value);
                        for item in value {
                            heap.add(item.allocated_bytes());
                        }
                        heap.total()
                    },
                ),
            ),
            #[cfg(any(test, feature = "test-support"))]
            namespace_exists_build_count: AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            persisted_fqn_candidate_build_count: AtomicUsize::new(0),
            #[cfg(test)]
            global_using_build_counts: std::array::from_fn(|_| AtomicUsize::new(0)),
            #[cfg(test)]
            hierarchy_test_build_count: AtomicUsize::new(0),
            using_aliases: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpUsingAliases,
                BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "csharp.using_aliases",
                    budget_bytes / 16,
                    |file: &ProjectFile| {
                        std::mem::size_of::<ProjectFile>() + file.allocated_heap_bytes()
                    },
                    |value: &HashMap<String, String>| value.allocated_bytes(),
                ),
            ),
            imported_code_units: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpImportedCodeUnits,
                BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "csharp.imported_code_units",
                    budget_bytes / 16,
                    |file: &ProjectFile| {
                        std::mem::size_of::<ProjectFile>() + file.allocated_heap_bytes()
                    },
                    |units| estimate_code_unit_set(units) as usize,
                ),
            ),
            referencing_files: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpReferencingFiles,
                BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "csharp.referencing_files",
                    budget_bytes / 16,
                    |file: &ProjectFile| {
                        std::mem::size_of::<ProjectFile>() + file.allocated_heap_bytes()
                    },
                    |files| estimate_project_file_set(files) as usize,
                ),
            ),
            direct_ancestors: BudgetedReplayingCache::with_byte_cap(
                budget,
                "csharp.direct_ancestors",
                budget_bytes / 16,
                |unit: &CodeUnit| unit.allocated_bytes(),
            ),
            direct_descendant_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpDirectDescendantIndex,
                brokk_bifrost_analysis::analyzer::common::new_replayable_descendant_memo(
                    budget,
                    "csharp.direct_descendant_index",
                ),
            ),
            reverse_import_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpReverseImportIndex,
                BudgetedArcCell::new(budget, "csharp.reverse_import_index", estimate_file_index),
            ),
            implicit_reference_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpImplicitReferenceIndex,
                BudgetedArcCell::new(
                    budget,
                    "csharp.implicit_reference_index",
                    estimate_file_index,
                ),
            ),
            file_dependencies_by_namespace: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpFileDependenciesByNamespace,
                BudgetedArcCell::new(
                    budget,
                    "csharp.file_dependencies_by_namespace",
                    |index: &HashMap<String, Arc<Vec<ProjectFile>>>| {
                        let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
                        heap.map(index);
                        for (name, files) in index {
                            heap.add_allocation(name.capacity());
                            heap.arc(files, |files, heap| {
                                heap.vec(files);
                                for file in files {
                                    heap.add(file.allocated_heap_bytes());
                                }
                            });
                        }
                        heap.total()
                    },
                ),
            ),
            hierarchy_test_files: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpHierarchyTestFiles,
                BudgetedArcCell::new_replayable(budget, "csharp.hierarchy_test_files", |files| {
                    estimate_project_file_set(files) as usize
                }),
            ),
            compilation_config_digest: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpCompilationConfiguration,
                BudgetedArcCell::new(budget, "csharp.compilation_config_digest", |_| 0),
            ),
            global_using_namespaces: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpGlobalUsingNamespaces,
                BudgetedArcCell::new_replayable(budget, "csharp.global_using_namespaces", |_| {
                    size_of::<Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<String>>>>(
                    )
                }),
            ),
            sorted_global_using_namespaces: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpSortedGlobalUsingNamespaces,
                BudgetedArcCell::new_replayable(
                    budget,
                    "csharp.sorted_global_using_namespaces",
                    |_| {
                        size_of::<Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<String>>>>(
                        )
                    },
                ),
            ),
            global_using_aliases: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpGlobalUsingAliases,
                BudgetedArcCell::new_replayable(budget, "csharp.global_using_aliases", |_| {
                    size_of::<
                        Arc<
                            brokk_bifrost_core::retention_budget::Accounted<
                                HashMap<String, String>,
                            >,
                        >,
                    >()
                }),
            ),
            global_static_using_type_names: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpGlobalStaticUsingTypeNames,
                BudgetedArcCell::new_replayable(
                    budget,
                    "csharp.global_static_using_type_names",
                    |_| {
                        size_of::<Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<String>>>>(
                        )
                    },
                ),
            ),
            global_static_using_types: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpGlobalStaticUsingTypes,
                BudgetedArcCell::new_replayable(budget, "csharp.global_static_using_types", |_| {
                    size_of::<Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>>>()
                }),
            ),
            usage_global_static_using_types: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpUsageGlobalStaticUsingTypes,
                BudgetedArcCell::new_replayable(
                    budget,
                    "csharp.usage_global_static_using_types",
                    |_| {
                        size_of::<Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>>>(
                        )
                    },
                ),
            ),
            dead_code_usage_edges: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CSharpDeadCodeUsageEdges,
                UsageEdgesCache::new(budget, "csharp.dead_code_usage_edges", budget_bytes / 16),
            ),
        }
    }

    pub(crate) fn budget_bytes(&self) -> u64 {
        self.budget_bytes
    }
}

fn estimate_strings(value: &Vec<String>) -> usize {
    value.allocated_bytes()
}

pub(super) trait GlobalUsingHeap {
    fn allocated_bytes(&self) -> usize;
}

impl GlobalUsingHeap for Vec<String> {
    fn allocated_bytes(&self) -> usize {
        let mut heap =
            brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.vec(self);
        for value in self {
            heap.add_allocation(value.capacity());
        }
        heap.total()
    }
}

impl GlobalUsingHeap for HashSet<String> {
    fn allocated_bytes(&self) -> usize {
        let mut heap =
            brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.hash_set(self);
        for value in self {
            heap.add_allocation(value.capacity());
        }
        heap.total()
    }
}

impl GlobalUsingHeap for HashMap<String, String> {
    fn allocated_bytes(&self) -> usize {
        let mut heap =
            brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.map(self);
        for (key, value) in self {
            heap.add_allocation(key.capacity());
            heap.add_allocation(value.capacity());
        }
        heap.total()
    }
}

impl GlobalUsingHeap for Vec<CodeUnit> {
    fn allocated_bytes(&self) -> usize {
        let mut heap =
            brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.vec(self);
        for unit in self {
            heap.add(unit.allocated_bytes());
        }
        heap.total()
    }
}

pub(super) fn charge_global_using<T: GlobalUsingHeap>(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    value: T,
) -> Arc<brokk_bifrost_core::retention_budget::Accounted<T>> {
    use brokk_bifrost_core::retention_budget::Accounted;
    let bytes = value.allocated_bytes().saturating_add(
        brokk_bifrost_core::allocation_size::allocation_size(
            size_of::<Accounted<T>>() + 2 * size_of::<usize>(),
        ),
    );
    let value = Arc::new(Accounted::charged_with_bytes(budget, value, bytes));
    if !value.allocation_charge().is_charged() {
        analyzer.record_unattributed_read();
        analyzer.refuse_read_reuse();
    }
    value
}

pub(super) fn estimate_code_unit_set(values: &HashSet<CodeUnit>) -> u64 {
    let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
    heap.hash_set(values);
    for unit in values {
        heap.add(unit.allocated_bytes());
    }
    heap.total() as u64
}

pub(super) fn estimate_direct_ancestors(
    ancestors: &brokk_bifrost_csharp::graph_support::LogicalDirectAncestors,
) -> u64 {
    let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
    heap.add_allocation(size_of_val(ancestors) + 2 * size_of::<usize>());
    for values in [&ancestors.resolved, &ancestors.unread] {
        heap.vec(values);
        for unit in values {
            heap.add(unit.allocated_bytes());
        }
    }
    heap.vec(&ancestors.ambiguous);
    for values in &ancestors.ambiguous {
        heap.vec(values);
        for unit in values {
            heap.add(unit.allocated_bytes());
        }
    }
    heap.vec(&ancestors.unindexed);
    for clause in &ancestors.unindexed {
        heap.add(clause.declared_by.allocated_bytes());
        heap.add_allocation(clause.name.capacity());
    }
    heap.total().saturating_add(size_of::<
        Arc<brokk_bifrost_csharp::graph_support::LogicalDirectAncestors>,
    >()) as u64
}

fn estimate_project_file_set(files: &HashSet<ProjectFile>) -> u64 {
    let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
    heap.hash_set(files);
    for file in files {
        heap.add(file.allocated_heap_bytes());
    }
    heap.total() as u64
}

fn estimate_file_index(index: &HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>) -> usize {
    let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
    heap.map(index);
    for (file, files) in index {
        heap.add(file.allocated_heap_bytes());
        heap.arc(files, |files, heap| {
            heap.hash_set(files);
            for file in files {
                heap.add(file.allocated_heap_bytes());
            }
        });
    }
    heap.total()
}

#[cfg(test)]
mod tests {

    use crate::analyzer::csharp::cache::BoundedSingleFlightCache;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::sync::{Arc, Barrier, Condvar, Mutex};
    use std::thread;
    use std::time::Duration;

    /// Force both callers past the initial moka miss and onto C1, reject C1's
    /// value with a zero-capacity cache, install C2, then let the delayed C1
    /// holder run cleanup. Its identity-conditional removal must preserve C2.
    #[test]
    #[hardwon("#2795: a late single-flight holder could remove a replacement cache cell")]
    fn rejected_value_does_not_let_a_stale_holder_remove_the_replacement_cell() {
        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let cache = Arc::new(BoundedSingleFlightCache::new(
            &budget,
            "csharp.test.zero",
            0,
            |_| 16,
            |_| 0,
        ));
        let after_cell = Arc::new(Barrier::new(2));
        let result_order = Arc::new(AtomicUsize::new(0));
        let builds = Arc::new(AtomicUsize::new(0));
        let release_late = Arc::new((Mutex::new(false), Condvar::new()));
        let (completed_tx, completed_rx) = mpsc::channel();

        let threads: Vec<_> = (0..2)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let after_cell = Arc::clone(&after_cell);
                let result_order = Arc::clone(&result_order);
                let builds = Arc::clone(&builds);
                let release_late = Arc::clone(&release_late);
                let completed_tx = completed_tx.clone();
                thread::spawn(move || {
                    let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
                    let value = cache.get_or_try_build_with_hooks(
                        &analyzer,
                        &"hot",
                        || {
                            after_cell.wait();
                        },
                        || {
                            if result_order.fetch_add(1, Ordering::SeqCst) == 1 {
                                let (released, ready) = &*release_late;
                                let mut released = released.lock().expect("release lock poisoned");
                                while !*released {
                                    released = ready.wait(released).expect("release lock poisoned");
                                }
                            }
                        },
                        || {
                            builds.fetch_add(1, Ordering::SeqCst);
                            Some(7)
                        },
                    );
                    completed_tx
                        .send(value.expect("successful C1 wave"))
                        .expect("report completion");
                })
            })
            .collect();
        drop(completed_tx);

        assert_eq!(
            **completed_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("first C1 holder did not publish"),
            7
        );
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(cache.get(&"hot").is_none());

        let replacement = cache.builds.cell(&"hot");
        let (released, ready) = &*release_late;
        *released.lock().expect("release lock poisoned") = true;
        ready.notify_all();
        assert_eq!(
            **completed_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("delayed C1 holder did not finish"),
            7
        );
        assert!(Arc::ptr_eq(&replacement, &cache.builds.cell(&"hot")));

        for thread in threads {
            thread.join().expect("C1 holder should finish");
        }
    }

    /// A failed build is shared by the whole wave and replayed into each
    /// waiter's request, without affecting a concurrent nonconsumer.
    #[test]
    #[hardwon("#2795: concurrent failed builds were not shared or retried exactly once")]
    fn failed_wave_is_shared_and_the_next_wave_retries_once() {
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, MultiAnalyzer, ReadKey, ReadLedger, store::StoreError,
        };
        const WORKERS: usize = 8;

        let analyzer = MultiAnalyzer::default();
        let unrelated_reads = Arc::new(ReadLedger::new());
        let unrelated =
            AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&unrelated_reads));
        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let cache =
            BoundedSingleFlightCache::new(&budget, "csharp.test.wave", 65536, |_| 16, |_| 0);
        let builds = AtomicUsize::new(0);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(WORKERS)
            .build()
            .expect("rayon pool");

        let first_miss = Barrier::new(WORKERS);
        let failed = pool.broadcast(|_| {
            let _independent = brokk_bifrost_core::analyzer::carried_context::push(None);
            let scope = AnalyzerQueryScope::new(&analyzer);
            let value = cache.get_or_try_build_with_hooks(
                &analyzer,
                &"hot",
                || {
                    first_miss.wait();
                },
                || {},
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    analyzer.record_read(ReadKey::Configuration(
                        brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest::sha256(
                            b"failed-wave",
                        ),
                    ));
                    analyzer.record_query_failure(StoreError::new("shared failed store wave"));
                    None
                },
            );
            assert!(
                scope.store_error().is_some(),
                "every waiter records its own failure"
            );
            assert!(scope.read_completion().is_err());
            value
        });
        assert!(failed.iter().all(Option::is_none));
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(unrelated.read_completion().is_ok());
        assert!(unrelated.store_error().is_none());
        assert!(unrelated_reads.keys().is_empty());
        assert_eq!(unrelated_reads.execution_dependences(), 0);
        assert_eq!(unrelated_reads.unattributed_reads(), 0);

        let retry_miss = Barrier::new(WORKERS);
        let retried = pool.broadcast(|_| {
            let _independent = brokk_bifrost_core::analyzer::carried_context::push(None);
            let scope = AnalyzerQueryScope::new(&analyzer);
            let value = cache.get_or_try_build_with_hooks(
                &analyzer,
                &"hot",
                || {
                    retry_miss.wait();
                },
                || {},
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    Some(7)
                },
            );
            assert!(scope.read_completion().is_ok());
            value
        });
        assert!(
            retried
                .iter()
                .all(|value| value.as_deref().is_some_and(|value| **value == 7))
        );
        assert_eq!(builds.load(Ordering::SeqCst), 2);
        assert_eq!(
            **cache
                .get_or_try_build(&analyzer, &"hot", || panic!("warm value must not rebuild"))
                .expect("retry must publish"),
            7
        );
        assert!(unrelated.read_completion().is_ok());
        // A failed maintenance fill has no caller context. Its capture still
        // refuses publication, but replay must not fall back to other ledgers.
        let maintenance_ran = std::sync::atomic::AtomicBool::new(false);
        thread::scope(|threads| {
            threads
                .spawn(|| {
                    assert!(
                        cache
                            .get_or_try_build(&analyzer, &"maintenance", || {
                                maintenance_ran.store(true, Ordering::SeqCst);
                                analyzer.record_query_failure(StoreError::new(
                                    "maintenance store failure",
                                ));
                                None
                            })
                            .is_none()
                    );
                })
                .join()
                .expect("maintenance caller panicked");
        });
        assert!(maintenance_ran.load(Ordering::SeqCst));
        assert!(unrelated.read_completion().is_ok());
        assert!(unrelated_reads.keys().is_empty());
        assert_eq!(unrelated_reads.execution_dependences(), 0);
        assert_eq!(unrelated_reads.unattributed_reads(), 0);
    }
}
