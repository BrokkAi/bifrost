use crate::analyzer::go::imports::{GoImportFacts, GoReverseImports};
use brokk_bifrost_analysis::analyzer::WorkspaceFactFamily;
use brokk_bifrost_analysis::analyzer::common::{
    BudgetedArcCell, BudgetedReplayingAccountedCache, BudgetedReplayingCache,
    ReplayableQueryCacheValue,
};
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::workspace_authority::WorkspaceAuthorityMemo;
use brokk_bifrost_core::retention_budget::RetentionBudget;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_go::graph::resolver::GoWorkspaceIndexes;
use brokk_bifrost_go::packages::GoWorkspacePathIndex;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub(crate) type GoSourceMemo = BudgetedReplayingAccountedCache<
    (
        brokk_bifrost_analysis::analyzer::store::GenerationId,
        brokk_bifrost_core::gitblob::BlobKey,
        ProjectFile,
    ),
    brokk_bifrost_go::source_facts::GoFileSourceFacts,
>;

pub(crate) type WorkspacePathSnapshot = (GoWorkspacePathIndex, StableDigest);

#[derive(Clone)]
pub(crate) struct GoPathIndexHandle(
    pub(crate)  Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            ReplayableQueryCacheValue<WorkspacePathSnapshot>,
        >,
    >,
);

impl std::ops::Deref for GoPathIndexHandle {
    type Target = GoWorkspacePathIndex;
    fn deref(&self) -> &Self::Target {
        &self.0.value().0
    }
}

pub(crate) struct ListingAbsenceContext {
    pub(super) safe: bool,
    pub(super) bounded: brokk_bifrost_go::packages::BoundedGoListing,
    pub(super) roots: Option<(
        Vec<brokk_bifrost_go::packages::GoModuleRoot>,
        Vec<std::path::PathBuf>,
    )>,
}

impl ListingAbsenceContext {
    /// The heap this context retains, charged against the memo budget.
    pub(super) fn retained_bytes(&self) -> usize {
        use brokk_bifrost_go::packages::GoModuleRoot;
        let roots = self.roots.as_ref().map_or(0, |(roots, unnamed)| {
            roots.capacity() * std::mem::size_of::<GoModuleRoot>()
                + roots
                    .iter()
                    .map(|root| root.import_path.capacity() + root.workspace_dir.capacity())
                    .sum::<usize>()
                + unnamed.capacity() * std::mem::size_of::<std::path::PathBuf>()
                + unnamed.iter().map(|path| path.capacity()).sum::<usize>()
        });
        std::mem::size_of::<Self>() + roots
    }
}

#[derive(Clone)]
pub(crate) struct GoMemoCaches {
    budget_bytes: u64,
    pub(crate) imported_code_units: BudgetedReplayingAccountedCache<ProjectFile, HashSet<CodeUnit>>,
    pub(crate) tree_cache: Arc<crate::analyzer::usages::get_definition::go::GoTreeCache>,
    pub(crate) source_facts: GoSourceMemo,
    pub(crate) referencing_files: BudgetedReplayingCache<ProjectFile, Arc<HashSet<ProjectFile>>>,
    pub(crate) listing_omissions_absence_safe:
        BudgetedReplayingCache<(), Arc<ListingAbsenceContext>>,
    pub(crate) reverse_import_index: WorkspaceAuthorityMemo<Arc<BudgetedArcCell<GoReverseImports>>>,
    pub(crate) workspace_indexes: WorkspaceAuthorityMemo<Arc<BudgetedArcCell<GoWorkspaceIndexes>>>,
    pub(crate) workspace_indexes_build_count: Arc<AtomicUsize>,
    /// Canonical Go fact files consumed by completed shared workspace builds.
    /// The source-authoritative path does not run a parser pass, so this is the
    /// meaningful per-file cost metric that replaces the old parse counter.
    pub(crate) workspace_source_fact_load_count: Arc<AtomicUsize>,
    // The Whole GoWorkspacePaths fact answer certifies the replayed value: it
    // hashes the index data and the stable completion the build recorded. The
    // cell receipt replays those gaps, not source read keys.
    pub(crate) workspace_path_index: WorkspaceAuthorityMemo<
        Arc<BudgetedArcCell<ReplayableQueryCacheValue<WorkspacePathSnapshot>>>,
    >,
    pub(crate) workspace_path_index_build_count: Arc<AtomicUsize>,
    // The Whole GoImportFacts fact answer certifies this replayed value the same
    // way: package rows plus the stable completion the build recorded.
    pub(crate) import_facts:
        WorkspaceAuthorityMemo<Arc<BudgetedArcCell<ReplayableQueryCacheValue<GoImportFacts>>>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) import_facts_build_count: Arc<AtomicUsize>,
}

impl GoMemoCaches {
    pub(crate) fn new(budget: &RetentionBudget, budget_bytes: u64) -> Self {
        Self {
            budget_bytes,
            tree_cache: crate::analyzer::usages::get_definition::go::GoTreeCache::shared(budget),
            imported_code_units: BudgetedReplayingAccountedCache::with_byte_cap(
                budget,
                "go.imported_code_units",
                budget_bytes / 4,
                |file: &ProjectFile| {
                    std::mem::size_of::<ProjectFile>() + file.allocated_heap_bytes()
                },
            ),
            source_facts: BudgetedReplayingAccountedCache::with_byte_cap(
                budget,
                "go.source_facts",
                budget_bytes / 8,
                |key: &(
                    brokk_bifrost_analysis::analyzer::store::GenerationId,
                    brokk_bifrost_core::gitblob::BlobKey,
                    ProjectFile,
                )| std::mem::size_of_val(key) + key.2.allocated_heap_bytes(),
            ),
            referencing_files: BudgetedReplayingCache::with_byte_cap(
                budget,
                "go.referencing_files",
                budget_bytes / 8,
                |file: &ProjectFile| {
                    std::mem::size_of::<ProjectFile>() + file.allocated_heap_bytes()
                },
            ),
            listing_omissions_absence_safe: BudgetedReplayingCache::with_entry_cap(
                budget,
                "go.listing_omissions_absence_safe",
                Some(1),
                |()| 0,
            ),
            reverse_import_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::GoReverseImports,
                Arc::new(BudgetedArcCell::new(
                    budget,
                    "go.reverse_import_index",
                    GoReverseImports::retained_bytes,
                )),
            ),
            workspace_indexes: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::GoWorkspaceIndexes,
                Arc::new(BudgetedArcCell::new(
                    budget,
                    "go.workspace_indexes",
                    GoWorkspaceIndexes::retained_bytes,
                )),
            ),
            workspace_indexes_build_count: Arc::new(AtomicUsize::new(0)),
            workspace_source_fact_load_count: Arc::new(AtomicUsize::new(0)),
            workspace_path_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::GoWorkspacePaths,
                Arc::new(BudgetedArcCell::new_replayable(
                    budget,
                    "go.workspace_path_index",
                    |value: &WorkspacePathSnapshot| value.0.retained_bytes(),
                )),
            ),
            workspace_path_index_build_count: Arc::new(AtomicUsize::new(0)),
            import_facts: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::GoImportFacts,
                Arc::new(BudgetedArcCell::new_replayable(
                    budget,
                    "go.import_facts",
                    GoImportFacts::retained_bytes,
                )),
            ),
            #[cfg(any(test, feature = "test-support"))]
            import_facts_build_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn renew_listing_omission_authority(&mut self) {
        self.listing_omissions_absence_safe = BudgetedReplayingCache::with_entry_cap(
            self.listing_omissions_absence_safe.budget(),
            "go.listing_omissions_absence_safe",
            Some(1),
            |()| 0,
        );
    }

    pub(crate) fn budget_bytes(&self) -> u64 {
        self.budget_bytes
    }

    pub(crate) fn workspace_path_index_build_count(&self) -> usize {
        self.workspace_path_index_build_count
            .load(Ordering::Relaxed)
    }

    pub(crate) fn workspace_indexes_build_count(&self) -> usize {
        self.workspace_indexes_build_count.load(Ordering::Relaxed)
    }

    pub(crate) fn workspace_source_fact_load_count(&self) -> usize {
        self.workspace_source_fact_load_count
            .load(Ordering::Relaxed)
    }
}
