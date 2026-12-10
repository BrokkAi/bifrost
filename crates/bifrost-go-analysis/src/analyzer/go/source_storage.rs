//! Generation-selected Go source facts.
use brokk_bifrost_analysis::analyzer::store::{GenerationId, Result};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_go::source_facts::GoFileSourceFacts;
use git2::Oid;
#[doc(hidden)]
pub trait GoSourceStorage {
    fn go_source_facts<A: LanguageAdapter>(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<GoFileSourceFacts>>;
}

impl<T: brokk_bifrost_analysis::analyzer::store::StoreApi + ?Sized> GoSourceStorage for T {
    fn go_source_facts<A: LanguageAdapter>(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<GoFileSourceFacts>> {
        Ok(
            brokk_bifrost_analysis::analyzer::store::source_facts::storage_contracts::GoSourceStorage::go_source_facts(
                self, oid, generation, adapter, file, keep_going,
            )?
            .map(|stored| GoFileSourceFacts {
                source: stored.source,
                facts: stored.facts,
                declaration_units: stored.declaration_units,
            }),
        )
    }
}
use super::cache::GoSourceMemo;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;
use std::sync::Arc;

#[doc(hidden)]
pub trait CanonicalGoSourceFacts {
    fn canonical_go_source_facts(
        &self,
        file: &ProjectFile,
        cache: &GoSourceMemo,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_go::source_facts::GoFileSourceFacts,
            >,
        >,
    >;
}

impl<A: LanguageAdapter> CanonicalGoSourceFacts for TreeSitterAnalyzer<A> {
    fn canonical_go_source_facts(
        &self,
        file: &ProjectFile,
        cache: &GoSourceMemo,
    ) -> Option<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_go::source_facts::GoFileSourceFacts,
            >,
        >,
    > {
        let generation = self.language_generation("go")?;
        let oid = self.resolve_live_oid_for_file(file)?;
        let file_key =
            self.file_read_key(file, oid, brokk_bifrost_core::gitblob::ParseVariant::Empty);
        self.record_read_key(file_key.clone());
        debug_assert!(
            brokk_bifrost_analysis::analyzer::i_analyzer::read_key_recorded_on_active_ledgers(
                self, &file_key,
            )
        );
        let key = Self::transient_cache_key(oid, file);
        if let Some(state) = self.retained_file_state(file, &key)
            && let Some(source) = state.source_facts.as_ref()
        {
            let facts = source.go.as_ref()?;
            let declaration_units = Self::retained_source_declaration_units(&state, || true)?;
            let facts = brokk_bifrost_go::source_facts::GoFileSourceFacts {
                source: source.occurrences.clone(),
                facts: facts.clone(),
                declaration_units,
            };
            let bytes = facts
                .estimated_retained_bytes()
                .saturating_mul(2)
                .saturating_add(
                    std::mem::size_of::<GoFileSourceFacts>() + 2 * std::mem::size_of::<usize>(),
                );
            return Some(Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    cache.budget(),
                    facts,
                    bytes,
                ),
            ));
        }
        let cache_key = (
            generation,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "go"),
            file.clone(),
        );
        let value = cache
            .read(&memo_attribution(self), |region, capture| {
                if let Some(facts) = GoSourceMemo::get_entry(region, &cache_key) {
                    return Ok(facts);
                }
                let entry = capture.try_build(|| {
                    // Capture the original module receipt even when the caller
                    // has no capture. A later probe can describe a different
                    // module namespace than the one mounted into this value.
                    self.record_read_key(self.file_read_key(
                        file,
                        oid,
                        brokk_bifrost_core::gitblob::ParseVariant::Empty,
                    ));
                    let facts = self
                        .store_query_or_record(
                            |sink| {
                                sink.push(self.file_read_key(
                                    file,
                                    oid,
                                    brokk_bifrost_core::gitblob::ParseVariant::Empty,
                                ))
                            },
                            GoSourceStorage::go_source_facts(
                                self.store_context.store.as_ref(),
                                oid,
                                generation,
                                self.adapter.as_ref(),
                                file,
                                &|| true,
                            ),
                            format!("reading canonical Go declaration facts for {file:?} ({oid})"),
                        )
                        .flatten()
                        .ok_or(())?;
                    let bytes = facts
                        .estimated_retained_bytes()
                        .saturating_mul(2)
                        .saturating_add(
                            std::mem::size_of::<GoFileSourceFacts>()
                                + 2 * std::mem::size_of::<usize>(),
                        );
                    Ok::<_, ()>(Arc::new(
                        brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                            cache.budget(),
                            facts,
                            bytes,
                        ),
                    ))
                })?;
                if entry.execution_dependent() {
                    Ok::<_, ()>(Arc::new(entry))
                } else {
                    Ok::<_, ()>(cache.retain_entry(region, cache_key, entry))
                }
            })
            .ok()?;
        Some(Arc::clone(&value))
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_analysis::analyzer::store::source_facts::go::GO_SOURCE_HEADER_SQL;
