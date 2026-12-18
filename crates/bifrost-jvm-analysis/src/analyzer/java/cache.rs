use crate::analyzer::java::*;

use brokk_bifrost_analysis::analyzer::cache_weight::estimate_project_file;

use brokk_bifrost_core::analyzer::weighted_cache::weight_bytes;

use crate::analyzer::jvm::hierarchy::JvmHierarchyFact;
use brokk_bifrost_analysis::analyzer::common::{
    ReplayableQueryCache, build_replayable_query_cache,
};
use std::mem::size_of;
use std::sync::Arc;

type StatementFactsKey = (git2::Oid, ProjectFile);
type StatementFactsRows = brokk_bifrost_core::analyzer::statement_facts::StatementFactRows;
type StatementFactsEntry =
    brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemoEntry<
        Arc<StatementFactsRows>,
        brokk_bifrost_analysis::analyzer::ReadKey,
    >;

pub(crate) struct StatementFactsEntries {
    pub(crate) budget: brokk_bifrost_core::retention_budget::RetentionBudget,
    region: brokk_bifrost_core::retention_budget::BudgetRegion<
        brokk_bifrost_analysis::analyzer::common::BudgetedKey<StatementFactsKey>,
        brokk_bifrost_analysis::analyzer::common::ReplayingSelfChargedSlot<
            StatementFactsRows,
            brokk_bifrost_analysis::analyzer::ReadKey,
        >,
    >,
}
impl StatementFactsEntries {
    pub(crate) fn get(&self, key: &StatementFactsKey) -> Option<Arc<StatementFactsEntry>> {
        let key = brokk_bifrost_analysis::analyzer::common::BudgetedKey::lookup(key.clone());
        self.region
            .get(&key)
            .or_else(|| self.region.revive(&key))
            .map(|entry| Arc::clone(entry.arc()))
    }
    pub(crate) fn insert(
        &self,
        key: StatementFactsKey,
        entry: StatementFactsEntry,
    ) -> Arc<StatementFactsEntry> {
        let bytes = std::mem::size_of::<StatementFactsKey>().saturating_add(
            crate::analyzer::jvm::hierarchy::retained_referencing_file_bytes(&key.1),
        );
        brokk_bifrost_analysis::analyzer::common::charge_and_insert_replaying_self_charged_entry(
            &self.budget,
            &self.region,
            brokk_bifrost_analysis::analyzer::common::BudgetedKey::new(key, bytes),
            entry,
        )
    }
}

pub(crate) struct JavaMemoCaches {
    budget_bytes: u64,
    pub(crate) resolved_imports: crate::analyzer::jvm::hierarchy::DerivedMemo<
        ProjectFile,
        Result<HashMap<String, CodeUnit>, brokk_bifrost_jvm::ExternalDataStop>,
    >,
    pub(crate) source_facts: crate::analyzer::jvm::hierarchy::JvmSourceFactsCache<
        brokk_bifrost_jvm::java::source_facts::JavaFileSourceFacts,
    >,
    pub(crate) statement_facts:
        brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemo<StatementFactsEntries>,
    pub(crate) package_names:
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<ProjectFile, Arc<str>>,
    // Complete answers only; #18941 tracks existing per-target dirty-change staleness.
    pub(crate) referencing_files: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        HashSet<ProjectFile>,
    >,
    pub(crate) extra_referencing_files:
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            ProjectFile,
            HashSet<ProjectFile>,
        >,
    pub(crate) direct_ancestors: crate::analyzer::jvm::hierarchy::AncestorMemo,
    /// Byte-bounded outcomes and read receipts, separated by test-filter
    /// variant (#1748). Cold builds do not wait behind another query's deadline.
    pub(crate) direct_descendant_index:
        brokk_bifrost_analysis::analyzer::common::ReplayableDescendantMemo,
    /// What each workspace type's written supertype names, per active model
    /// set (#11517), with the reads of its resolution.
    pub(crate) supertype_identities: crate::analyzer::jvm::hierarchy::DerivedMemo<
        (
            Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
            CodeUnit,
            String,
        ),
        Option<String>,
    >,
    pub(crate) reverse_import_index: brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<
        HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
    >,
    pub(crate) same_package_reference_index:
        brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
}

impl JavaMemoCaches {
    pub(crate) fn new(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        budget_bytes: u64,
    ) -> Self {
        Self {
            budget_bytes,
            resolved_imports: crate::analyzer::jvm::hierarchy::derived_memo(
                budget,
                "java-resolved-imports",
                budget_bytes / 4,
            ),
            source_facts: crate::analyzer::jvm::hierarchy::JvmSourceFactsCache::new(
                budget,
                "java-source-facts",
                budget_bytes / 8,
            ),
            statement_facts:
                brokk_bifrost_analysis::analyzer::workspace_authority::ReplayingMemo::new(
                    StatementFactsEntries {
                        budget: budget.clone(),
                        region: budget
                            .region_with_byte_cap("java-statement-facts", budget_bytes / 16),
                    },
                ),
            package_names:
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "java-package-names",
                    budget_bytes / 16,
                    crate::analyzer::jvm::hierarchy::retained_referencing_file_bytes,
                    |package: &Arc<str>| {
                        brokk_bifrost_core::allocation_size::allocation_size(
                            package.len() + 2 * std::mem::size_of::<usize>(),
                        )
                    },
                ),
            referencing_files:
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "java-referencing-files",
                    budget_bytes / 8,
                    crate::analyzer::jvm::hierarchy::retained_referencing_file_bytes,
                    crate::analyzer::jvm::hierarchy::retained_referencing_file_set_bytes,
                ),
            extra_referencing_files:
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    budget,
                    "java-extra-referencing-files",
                    budget_bytes / 16,
                    crate::analyzer::jvm::hierarchy::retained_referencing_file_bytes,
                    crate::analyzer::jvm::hierarchy::retained_referencing_file_set_bytes,
                ),
            direct_ancestors: crate::analyzer::jvm::hierarchy::ancestor_memo(
                budget,
                "java-direct-ancestors",
                budget_bytes / 8,
            ),
            direct_descendant_index:
                brokk_bifrost_analysis::analyzer::common::new_replayable_descendant_memo(
                    budget,
                    "java-direct-descendants",
                ),
            supertype_identities: crate::analyzer::jvm::hierarchy::derived_memo(
                budget,
                "java-supertype-identities",
                budget_bytes / 16,
            ),
            reverse_import_index:
                brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(
                    budget,
                    "java-reverse-imports",
                    budget_bytes / 32,
                    crate::analyzer::jvm::hierarchy::retained_referencing_file_map_bytes,
                ),
            same_package_reference_index:
                brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(
                    budget,
                    "java-same-package",
                    budget_bytes / 32,
                    crate::analyzer::jvm::hierarchy::retained_referencing_file_map_bytes,
                ),
        }
    }

    pub(crate) fn budget_bytes(&self) -> u64 {
        self.budget_bytes
    }
}

pub(crate) fn fresh_external_root_hierarchy_index(
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Arc<ReplayableQueryCache<(), ExternalRootHierarchyIndexOutcome>> {
    Arc::new(build_replayable_query_cache(
        budget,
        "java-external-root-hierarchy",
        |_| 0,
    ))
}

pub(crate) type ExternalRootHierarchyIndexOutcome = Result<
    Arc<brokk_bifrost_jvm::java::hierarchy::JavaExternalRootHierarchyIndex<JvmHierarchyFact>>,
    brokk_bifrost_jvm::java::hierarchy::JavaExternalRootHierarchyStatus,
>;

pub(crate) fn retained_hierarchy_fact_bytes(fact: &JvmHierarchyFact) -> usize {
    use brokk_bifrost_core::retention_budget::RetainedBytes;
    let facts = &fact.0;
    size_of::<JvmHierarchyFact>()
        .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(32))
        .saturating_add(facts.declaration.allocated_bytes())
        .saturating_add(2 * size_of::<usize>())
        .saturating_add(facts.imports.len().saturating_mul(size_of::<ImportInfo>()))
        .saturating_add(
            facts
                .imports
                .iter()
                .map(RetainedBytes::retained_bytes)
                .fold(0usize, usize::saturating_add),
        )
        .saturating_add(2 * size_of::<usize>())
        .saturating_add(
            facts
                .raw_supertypes
                .len()
                .saturating_mul(size_of::<String>()),
        )
        .saturating_add(
            facts
                .raw_supertypes
                .iter()
                .map(String::capacity)
                .fold(0usize, usize::saturating_add),
        )
}

pub(super) fn weight_import_map(key: &ProjectFile, value: &HashMap<String, CodeUnit>) -> u32 {
    weight_bytes(estimate_project_file(key) + estimate_import_map(value))
}

fn estimate_import_map(imports: &HashMap<String, CodeUnit>) -> u64 {
    let entries = imports
        .capacity()
        .saturating_mul(2)
        .saturating_mul(size_of::<(String, CodeUnit)>() + 1);
    entries.saturating_add(
        imports
            .iter()
            .map(|(name, unit)| name.capacity().saturating_add(unit.allocated_bytes()))
            .fold(0usize, usize::saturating_add),
    ) as u64
}
