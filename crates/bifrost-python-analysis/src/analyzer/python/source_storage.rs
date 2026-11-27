//! Generation-selected Python source facts.
pub use brokk_bifrost_analysis::analyzer::store::source_facts::python::*;
use brokk_bifrost_analysis::analyzer::store::{AnalyzerStore, GenerationId, Result};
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

impl PythonSourceStorage for AnalyzerStore {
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
        cache: &moka::sync::Cache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            Arc<brokk_bifrost_python::source_facts::PythonFileSourceFacts>,
        >,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Arc<brokk_bifrost_python::source_facts::PythonFileSourceFacts>>;
}

impl<A: LanguageAdapter> CanonicalPythonSourceFacts for TreeSitterAnalyzer<A> {
    fn canonical_python_source_facts(
        &self,
        file: &ProjectFile,
        cache: &moka::sync::Cache<
            (
                GenerationId,
                brokk_bifrost_core::gitblob::BlobKey,
                ProjectFile,
            ),
            Arc<brokk_bifrost_python::source_facts::PythonFileSourceFacts>,
        >,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Arc<brokk_bifrost_python::source_facts::PythonFileSourceFacts>> {
        if !keep_going() {
            return None;
        }
        let generation = self.language_generation("python")?;
        let oid = self.resolve_live_oid_for_file(file)?;
        let keys = self.file_read_key(file, oid, brokk_bifrost_core::gitblob::ParseVariant::Empty);
        debug_assert!(matches!(
            keys,
            brokk_bifrost_analysis::analyzer::read_ledger::ReadKey::File { .. }
        ));
        self.record_read_key(keys);
        let key = Self::transient_cache_key(oid, file);
        let cache_key = (
            generation,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
            file.clone(),
        );
        if let Some(state) = self.retained_file_state(file, &key)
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
            let mounted = Arc::new(brokk_bifrost_python::source_facts::PythonFileSourceFacts {
                occurrences: source.occurrences.clone(),
                facts: facts.clone(),
            });
            if !keep_going() {
                return None;
            }
            cache.insert(cache_key, Arc::clone(&mounted));
            return Some(mounted);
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
        let facts = self.store_query_or_record(
            |sink| {
                sink.push(self.file_read_key(
                    file,
                    oid,
                    brokk_bifrost_core::gitblob::ParseVariant::Empty,
                ))
            },
            self.store_context
                .store
                .python_source_facts(oid, generation, file, keep_going),
            format!("reading canonical Python declaration facts for {file:?} ({oid})"),
        )??;
        if !keep_going() {
            return None;
        }
        let facts = Arc::new(facts);
        cache.insert(cache_key, Arc::clone(&facts));
        if !keep_going() {
            return None;
        }
        Some(facts)
    }
}
