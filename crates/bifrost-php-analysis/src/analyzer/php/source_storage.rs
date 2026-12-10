//! Generation-selected Php source facts.
use brokk_bifrost_analysis::analyzer::store::{GenerationId, Result};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_php::source_facts::PhpFileSourceFacts;
use git2::Oid;
#[doc(hidden)]
pub trait PhpSourceStorage {
    fn php_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<PhpFileSourceFacts>>;
}

impl<T: brokk_bifrost_analysis::analyzer::store::StoreApi + ?Sized> PhpSourceStorage for T {
    fn php_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<PhpFileSourceFacts>> {
        Ok(
            brokk_bifrost_analysis::analyzer::store::source_facts::storage_contracts::PhpSourceStorage::php_source_facts(
                self, oid, generation, adapter, file, keep_going,
            )?
            .map(|stored| PhpFileSourceFacts {
                source: stored.source,
                imports: stored.imports,
                facts: stored.facts,
                declaration_units: stored.declaration_units,
            }),
        )
    }
}
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
use std::sync::Arc;

#[doc(hidden)]
pub trait CanonicalPhpSourceFacts {
    fn canonical_php_source_facts(
        &self,
        file: &ProjectFile,
        cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            brokk_bifrost_php::source_facts::PhpFileSourceFacts,
        >,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_php::source_facts::PhpFileSourceFacts,
            >,
        >,
    >;
}

impl<A: LanguageAdapter> CanonicalPhpSourceFacts for TreeSitterAnalyzer<A> {
    fn canonical_php_source_facts(
        &self,
        file: &ProjectFile,
        cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            brokk_bifrost_php::source_facts::PhpFileSourceFacts,
        >,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_php::source_facts::PhpFileSourceFacts,
            >,
        >,
    > {
        if !keep_going() {
            return None;
        }
        let reader = self.canonical_source_read(file, "php")?;
        let (generation, oid, cache_file) = reader.cache_key();
        reader.record_read_key();
        let cache_key = (
            generation,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "php"),
            cache_file,
        );
        if let Some(state) = reader.retained_primary()
            && let Some(source) = state.source_facts.as_ref()
        {
            let facts = source.php.as_ref()?;
            if let Some(facts) = cache.get(&cache_key) {
                return keep_going().then_some(facts);
            }
            let declaration_units = Self::retained_source_declaration_units(&state, keep_going)?;
            let facts = brokk_bifrost_php::source_facts::PhpFileSourceFacts {
                source: source.occurrences.clone(),
                imports: source.imports.clone(),
                facts: facts.clone(),
                declaration_units,
            };
            let facts = cache.insert(cache_key, facts);
            return keep_going().then_some(facts);
        }
        if let Some(facts) = cache.get(&cache_key) {
            return keep_going().then_some(facts);
        }
        let facts = reader.read(
            "reading canonical PHP declaration facts",
            |store, oid, generation, adapter| {
                PhpSourceStorage::php_source_facts(
                    store, oid, generation, adapter, file, keep_going,
                )
            },
        )??;
        if !keep_going() {
            return None;
        }
        Some(cache.insert(cache_key, facts))
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_analysis::analyzer::store::source_facts::php::PHP_SOURCE_HEADER_SQL;

#[cfg(test)]
mod retention_tests {
    use brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_php::source_facts::PhpFileSourceFacts;

    #[test]
    fn evicted_php_source_facts_remain_charged_while_held() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let baseline = budget.accounted_bytes();
        let cache = BudgetedKeyedCache::with_byte_cap(
            &budget,
            "php.test_source_facts",
            1024 * 1024,
            |_: &u64| 0,
            PhpFileSourceFacts::estimated_retained_bytes,
        );
        let held = cache.insert(
            1,
            PhpFileSourceFacts {
                source: Default::default(),
                imports: Vec::new(),
                facts: Default::default(),
                declaration_units: Default::default(),
            },
        );
        cache.region().evict_all_for_test();
        assert!(budget.accounted_bytes() > baseline);
        drop(cache);
        assert!(budget.accounted_bytes() > baseline);
        drop(held);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), baseline);
    }
}
