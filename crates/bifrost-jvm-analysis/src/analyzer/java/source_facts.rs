use crate::analyzer::java::JavaAdapter;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;

use brokk_bifrost_core::hash::HashMap;
use std::sync::Arc;

#[doc(hidden)]
pub trait JavaSourceFacts {
    fn canonical_java_source_facts(
        &self,
        file: &ProjectFile,
        cache: &crate::analyzer::jvm::hierarchy::JvmSourceFactsCache<
            brokk_bifrost_jvm::java::source_facts::JavaFileSourceFacts,
        >,
    ) -> Option<Arc<brokk_bifrost_jvm::java::source_facts::JavaFileSourceFacts>>;
}

impl JavaSourceFacts for TreeSitterAnalyzer<JavaAdapter> {
    fn canonical_java_source_facts(
        &self,
        file: &ProjectFile,
        cache: &crate::analyzer::jvm::hierarchy::JvmSourceFactsCache<
            brokk_bifrost_jvm::java::source_facts::JavaFileSourceFacts,
        >,
    ) -> Option<Arc<brokk_bifrost_jvm::java::source_facts::JavaFileSourceFacts>> {
        if file.language() != Language::Java {
            self.record_query_incomplete(QueryReadIncomplete::StructureUnavailable(file.clone()));
            return None;
        }
        let reader = self.canonical_source_read(file, "java")?;
        if let Some(state) = reader.retained_primary() {
            let source = state
                .source_facts
                .as_ref()
                .expect("retained canonical source facts");
            let facts = source.java.as_ref()?;
            let mut declaration_units: HashMap<_, Vec<_>> = HashMap::default();
            for (declaration, unit) in &state.source_declaration_units {
                declaration_units
                    .entry(*declaration)
                    .or_default()
                    .push(unit.clone());
            }
            return Some(Arc::new(
                brokk_bifrost_jvm::java::source_facts::JavaFileSourceFacts {
                    source: source.occurrences.clone(),
                    facts: facts.clone(),
                    declaration_units,
                    retention_charge: Default::default(),
                },
            ));
        }
        let (generation, oid, cache_file) = reader.cache_key();
        let cache_key = (
            generation,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java"),
            cache_file,
        );
        if let Some(facts) = cache.get(&cache_key) {
            return Some(facts);
        }
        let facts = reader.read(
            "reading canonical Java declaration facts",
            |store, oid, generation, adapter| {
                super::source_storage::JavaSourceStorage::java_source_facts(
                    store,
                    oid,
                    generation,
                    adapter,
                    file,
                    &|| true,
                )
            },
        )??;
        facts.charge_to_budget(cache.budget());
        let facts = Arc::new(facts);
        cache.insert(cache_key, Arc::clone(&facts));
        Some(facts)
    }
}
