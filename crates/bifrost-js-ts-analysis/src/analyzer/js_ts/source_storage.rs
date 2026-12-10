//! Generation-selected JavaScript/TypeScript declaration facts and imports.
use brokk_bifrost_analysis::analyzer::store::{GenerationId, Result};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
    LanguageAdapter, TreeSitterAnalyzer, TreeSitterAnalyzerCore,
};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts;
use git2::Oid;
use std::sync::Arc;

#[doc(hidden)]
pub trait JsTsSourceStorage {
    fn js_ts_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<JsTsFileSourceFacts>>;
}

impl<T: brokk_bifrost_analysis::analyzer::store::StoreApi + ?Sized> JsTsSourceStorage for T {
    fn js_ts_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<JsTsFileSourceFacts>> {
        Ok(
            brokk_bifrost_analysis::analyzer::store::source_facts::storage_contracts::JsTsSourceStorage::js_ts_source_facts(
                self, oid, generation, adapter, file, keep_going,
            )?
            .map(|stored| JsTsFileSourceFacts {
                source: stored.source,
                imports: stored.imports,
                facts: stored.facts,
                declaration_units: stored.declaration_units,
            }),
        )
    }
}

#[doc(hidden)]
pub trait CanonicalJsTsSourceFacts {
    fn canonical_js_ts_source_facts(
        &self,
        file: &ProjectFile,
        cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
        >,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
            >,
        >,
    >;
}

impl CanonicalJsTsSourceFacts for TreeSitterAnalyzerCore {
    fn canonical_js_ts_source_facts(
        &self,
        file: &ProjectFile,
        cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
        >,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
            >,
        >,
    > {
        let language = self.adapter().storage_language_key_for_file(file);
        let reader = self.canonical_source_read(file, language)?;
        reader.record_read_key();
        let (generation, oid, cache_file) = reader.cache_key();
        let key = Self::transient_cache_key(oid, file);
        if let Some(state) = self.retained_file_state(file, &key)
            && let Some(source) = state.source_facts.as_ref()
        {
            let facts = source.js_ts.as_ref()?;
            let declaration_units = Self::retained_source_declaration_units(&state, || true)?;
            let value = brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts {
                source: source.occurrences.clone(),
                imports: source.imports.clone(),
                facts: facts.clone(),
                declaration_units,
            };
            let bytes = value.estimated_retained_bytes() + 256;
            return Some(Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    cache.budget(),
                    value,
                    bytes,
                ),
            ));
        }
        let cache_key = (
            generation,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(
                oid,
                self.adapter().storage_language_key_for_file(file),
            ),
            cache_file,
        );
        if let Some(facts) = cache.get(&cache_key) {
            return Some(facts);
        }
        let facts = reader.read(
            "reading canonical JS/TS source facts",
            |store, oid, generation, adapter| {
                JsTsSourceStorage::js_ts_source_facts(
                    store,
                    oid,
                    generation,
                    adapter,
                    file,
                    &|| true,
                )
            },
        )??;
        Some(cache.insert(cache_key, facts))
    }
}

impl<A: LanguageAdapter> CanonicalJsTsSourceFacts for TreeSitterAnalyzer<A> {
    fn canonical_js_ts_source_facts(
        &self,
        file: &ProjectFile,
        cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
        >,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_js_ts::source_facts::JsTsFileSourceFacts,
            >,
        >,
    > {
        <TreeSitterAnalyzerCore as CanonicalJsTsSourceFacts>::canonical_js_ts_source_facts(
            self, file, cache,
        )
    }
}
