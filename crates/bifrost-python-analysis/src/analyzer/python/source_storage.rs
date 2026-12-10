//! Generation-selected Python source facts.
use brokk_bifrost_analysis::analyzer::store::{GenerationId, Result};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_python::source_facts::PythonFileSourceFacts;
use git2::Oid;
use std::sync::Arc;
#[doc(hidden)]
pub trait PythonSourceStorage {
    fn python_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<PythonFileSourceFacts>>;
}

impl<T: brokk_bifrost_analysis::analyzer::store::StoreApi + ?Sized> PythonSourceStorage for T {
    fn python_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<PythonFileSourceFacts>> {
        Ok(
            brokk_bifrost_analysis::analyzer::store::source_facts::storage_contracts::PythonSourceStorage::python_source_facts(
                self, oid, generation, file, keep_going,
            )?
            .map(|stored| PythonFileSourceFacts {
                occurrences: stored.occurrences,
                facts: stored.facts,
            }),
        )
    }
}
pub(crate) trait CanonicalPythonSourceFacts {
    fn canonical_python_source_facts(
        &self,
        file: &ProjectFile,
        cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            brokk_bifrost_python::source_facts::PythonFileSourceFacts,
        >,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_python::source_facts::PythonFileSourceFacts,
            >,
        >,
    >;
}

impl<A: LanguageAdapter> CanonicalPythonSourceFacts for TreeSitterAnalyzer<A> {
    fn canonical_python_source_facts(
        &self,
        file: &ProjectFile,
        cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            brokk_bifrost_python::source_facts::PythonFileSourceFacts,
        >,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_python::source_facts::PythonFileSourceFacts,
            >,
        >,
    > {
        if !keep_going() {
            return None;
        }
        let reader = self.canonical_source_read(file, "python")?;
        let (generation, oid, cache_file) = reader.cache_key();
        let keys = self.file_read_key(file, oid, brokk_bifrost_core::gitblob::ParseVariant::Empty);
        debug_assert!(matches!(
            keys,
            brokk_bifrost_analysis::analyzer::read_ledger::ReadKey::File { .. }
        ));
        reader.record_read_key();
        let cache_key = (
            generation,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
            cache_file,
        );
        if let Some(state) = reader.retained_primary()
            && let Some(source) = state.source_facts.as_ref()
        {
            if !keep_going() {
                return None;
            }
            let facts = source.python.as_ref()?;
            if !keep_going() {
                return None;
            }
            if let Some(facts) = cache.get(&cache_key) {
                return keep_going().then_some(facts);
            }
            let mounted = brokk_bifrost_python::source_facts::PythonFileSourceFacts {
                occurrences: source.occurrences.clone(),
                facts: facts.clone(),
            };
            if !keep_going() {
                return None;
            }
            return Some(cache.insert(cache_key, mounted));
        }
        if !keep_going() {
            return None;
        }
        if let Some(facts) = cache.get(&cache_key) {
            if !keep_going() {
                return None;
            }
            return Some(facts);
        }
        let facts = reader.read(
            "reading canonical Python declaration facts",
            |store, oid, generation, _adapter| {
                PythonSourceStorage::python_source_facts(store, oid, generation, file, keep_going)
            },
        )??;
        if !keep_going() {
            return None;
        }
        let facts = cache.insert(cache_key, facts);
        if !keep_going() {
            return None;
        }
        Some(facts)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_analysis::analyzer::store::source_facts::python::PYTHON_SOURCE_HEADER_SQL;
