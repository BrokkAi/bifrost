//! Generation-selected Java source facts.
pub use brokk_bifrost_analysis::analyzer::store::source_facts::java::*;
use brokk_bifrost_analysis::analyzer::store::{AnalyzerStore, GenerationId, Result};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_jvm::java::source_facts::JavaFileSourceFacts;
use git2::Oid;
#[doc(hidden)]
pub trait JavaSourceStorage {
    fn java_source_facts<A: LanguageAdapter>(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<JavaFileSourceFacts>>;
}

impl JavaSourceStorage for AnalyzerStore {
    fn java_source_facts<A: LanguageAdapter>(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<JavaFileSourceFacts>> {
        Ok(
            brokk_bifrost_analysis::analyzer::store::source_facts::storage_contracts::JavaSourceStorage::java_source_facts(
                self, oid, generation, adapter, file, keep_going,
            )?
            .map(|stored| JavaFileSourceFacts {
                source: stored.source,
                facts: stored.facts,
                declaration_units: stored.declaration_units,
            }),
        )
    }
}
