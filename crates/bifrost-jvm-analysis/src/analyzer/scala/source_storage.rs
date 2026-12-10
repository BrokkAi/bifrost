//! Generation-selected Scala source facts.
use brokk_bifrost_analysis::analyzer::store::{GenerationId, Result};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_jvm::scala::source_facts::ScalaFileSourceFacts;
use git2::Oid;
#[doc(hidden)]
pub trait ScalaSourceStorage {
    fn scala_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<ScalaFileSourceFacts>>;
}

impl<T: brokk_bifrost_analysis::analyzer::store::StoreApi + ?Sized> ScalaSourceStorage for T {
    fn scala_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn LanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<ScalaFileSourceFacts>> {
        Ok(
            brokk_bifrost_analysis::analyzer::store::source_facts::storage_contracts::ScalaSourceStorage::scala_source_facts(
                self, oid, generation, adapter, file, keep_going,
            )?
            .map(|stored| ScalaFileSourceFacts {
                source: stored.source,
                facts: stored.facts,
                declaration_units: stored.declaration_units,
                retention_charge: Default::default(),
            }),
        )
    }
}
