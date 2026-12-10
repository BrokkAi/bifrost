use brokk_bifrost_analysis::analyzer::common::{
    BudgetedKeyedCache, BudgetedReplayingAccountedCache, BudgetedReplayingCache,
    BudgetedReplayingSelfChargedCache,
};
use brokk_bifrost_analysis::analyzer::{WorkspaceAuthorityMemo, WorkspaceFactFamily};
use brokk_bifrost_core::analyzer::model::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_js_ts::graph::resolver::JsTsUsageIndex;
use std::sync::Arc;

pub(crate) type AttributedCache<K, V> = BudgetedReplayingCache<K, Arc<V>>;
pub(crate) struct ImportedUnitsValue(
    pub(crate)  brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<
        Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>,
    >,
);

impl brokk_bifrost_core::retention_budget::SelfCharged for ImportedUnitsValue {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.0.value().allocation_charge()
    }
}

pub(crate) type ImportedUnitsCache =
    BudgetedReplayingSelfChargedCache<ProjectFile, ImportedUnitsValue>;

/// Analyzer-cached query-time state shared by the JavaScript and TypeScript
/// adapters. Both hold this behind a single `Arc<JsTsMemoCaches>` (so every
/// analyzer clone shares one bucket) and replace the whole bucket on
/// `update`/`update_all`, which is what invalidates every cache at once. The
/// two adapters previously kept byte-identical cache fields with different
/// wrappers (JS a private struct, TS flat `Arc<..>`-per-cell fields); this is
/// the reconciled shape.
pub(crate) struct JsTsMemoCaches {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) usage_index_builds: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) source_facts: BudgetedKeyedCache<
        (
            brokk_bifrost_analysis::analyzer::store::GenerationId,
            brokk_bifrost_core::gitblob::BlobKey,
            ProjectFile,
        ),
        brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
    >,
    /// Declarations imported by a file, keyed by importing file.
    pub(crate) imported_code_units: ImportedUnitsCache,
    /// Raw file-path resolution targets of a file's imports (module specifier -> file), keyed by the
    /// importing file. Distinct from `imported_code_units`: this is a file-level check (does an import
    /// statement's path resolve to this file) used by `could_import_file`, not a symbol-level one --
    /// caching it separately avoids re-running import-path resolution for every candidate/target
    /// pair the shared usages candidate walker checks.
    pub(crate) imported_target_files: AttributedCache<ProjectFile, HashSet<ProjectFile>>,
    /// Files that import a given file, keyed by imported file.
    pub(crate) referencing_files: AttributedCache<ProjectFile, HashSet<ProjectFile>>,
    /// Resolved direct supertypes, keyed by the unit and its authoritative spellings.
    pub(crate) direct_ancestors: AttributedCache<(CodeUnit, Vec<String>), Vec<CodeUnit>>,
    /// Whole-workspace class descendant index, built once per bucket.
    /// Byte-bounded outcomes and read receipts, separated by test-filter
    /// variant (#1748). Cold builds do not wait behind another query's deadline.
    pub(crate) direct_descendant_index: super::workspace_facts::DescendantMemos,
    /// Byte-bounded reverse import edges and their complete read receipts.
    pub(crate) reverse_import_index: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::ReplayableQueryCache<
            (),
            Arc<super::workspace_facts::ReverseImports>,
        >,
    >,
    /// JS/TS usage-resolution maps, built once per bucket and reused across queries.
    pub(crate) jsts_usage_index: BudgetedReplayingAccountedCache<(), JsTsUsageIndex>,
    /// Parsed workspace dependency versions and their replayable input reads.
    pub(crate) npm_versions: AttributedCache<(), super::dependency_evidence::WorkspaceNpmVersions>,
    #[allow(clippy::type_complexity)]
    pub(crate) usage_wave: std::sync::Mutex<
        std::sync::Weak<
            brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo<
                Arc<
                    brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemoEntry<
                        Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>,
                        brokk_bifrost_analysis::analyzer::ReadKey,
                    >,
                >,
            >,
        >,
    >,
}

impl JsTsMemoCaches {
    pub(crate) fn fresh_dependencies(
        &self,
        budget_bytes: u64,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        let mut fresh = Self::new(budget_bytes, budget);
        fresh.source_facts = self.source_facts.clone();
        #[cfg(any(test, feature = "test-support"))]
        {
            fresh.usage_index_builds = Arc::clone(&self.usage_index_builds);
        }
        fresh
    }

    pub(crate) fn new(
        budget_bytes: u64,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        Self {
            source_facts: BudgetedKeyedCache::with_byte_cap(
                budget,
                "jsts.source_facts",
                budget_bytes / 8,
                |(_, _, file): &(
                    brokk_bifrost_analysis::analyzer::store::GenerationId,
                    brokk_bifrost_core::gitblob::BlobKey,
                    ProjectFile,
                )| {
                    256 + file.root().as_os_str().len() * 2 + file.rel_path().as_os_str().len() * 2
                },
                |value: &brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts| {
                    value.estimated_retained_bytes() + 256
                },
            ),
            imported_code_units: ImportedUnitsCache::with_byte_cap(
                budget,
                "jsts.imported_code_units",
                budget_bytes / 4,
                project_file_bytes,
            ),
            imported_target_files: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.imported_target_files",
                budget_bytes / 8,
                project_file_bytes,
            ),
            referencing_files: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.referencing_files",
                budget_bytes / 8,
                project_file_bytes,
            ),
            direct_ancestors: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.direct_ancestors",
                budget_bytes / 8,
                |(unit, spellings): &(CodeUnit, Vec<String>)| {
                    code_unit_bytes(unit)
                        + spellings.capacity() * std::mem::size_of::<String>()
                        + spellings.iter().map(String::capacity).sum::<usize>()
                },
            ),
            direct_descendant_index: super::workspace_facts::DescendantMemos::new(budget),
            reverse_import_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::JsTsReverseImports,
                super::workspace_facts::reverse_import_memo(budget),
            ),
            #[cfg(any(test, feature = "test-support"))]
            usage_index_builds: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            usage_wave: std::sync::Mutex::new(std::sync::Weak::new()),
            jsts_usage_index: BudgetedReplayingAccountedCache::with_byte_cap(
                budget,
                "jsts.usage_index",
                budget_bytes,
                |_| 0,
            ),
            npm_versions: BudgetedReplayingCache::with_byte_cap(
                budget,
                "jsts.npm_versions",
                budget_bytes / 8,
                |_| 0,
            ),
        }
    }
}

fn project_file_bytes(file: &ProjectFile) -> usize {
    256 + 2 * (file.root().as_os_str().len() + file.rel_path().as_os_str().len())
}
fn code_unit_bytes(unit: &CodeUnit) -> usize {
    brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(unit) + 128
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    fn source_cache_eviction_keeps_live_value_charged() {
        let budget = RetentionBudget::for_tests();
        let cache = BudgetedKeyedCache::with_entry_cap(
            &budget,
            "jsts.test.live",
            Some(1),
            |_| 0,
            |value: &Vec<u8>| value.capacity() + 128,
        );
        let baseline = budget.accounted_bytes();
        let view = cache.clone();
        let first = view.insert(1_u8, vec![3; 4096]);
        cache.insert(2_u8, vec![4; 4096]);
        view.invalidate_all();
        drop(view);
        assert_eq!(first[0], 3);
        assert!(budget.accounted_bytes() > baseline);
        drop(first);
        drop(cache);
        assert_eq!(budget.accounted_bytes(), baseline);
    }
}
