//! Hydration of one generation-selected C++ source-facts publication.
use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete;
use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
use brokk_bifrost_analysis::analyzer::store::{GenerationId, Result, StoreError};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{LanguageAdapter, TreeSitterAnalyzer};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetedValue, RetainedBytes, RetentionBudget,
};
use brokk_bifrost_cpp::source_facts::CppFileSourceFacts;
use git2::Oid;
use std::sync::Arc;

#[doc(hidden)]
pub type CanonicalCppSourceCache = brokk_bifrost_core::retention_budget::BudgetRegion<
    brokk_bifrost_analysis::analyzer::common::BudgetedKey<(
        GenerationId,
        brokk_bifrost_core::gitblob::BlobKey,
        ProjectFile,
    )>,
    brokk_bifrost_core::retention_budget::SharedAllocation<CppFileSourceFacts>,
>;

type CanonicalKey = brokk_bifrost_analysis::analyzer::common::BudgetedKey<(
    GenerationId,
    brokk_bifrost_core::gitblob::BlobKey,
    ProjectFile,
)>;

// The outer request closes this resource on normal return, cancellation and
// unwind. The mutex orders private access and promotion against late workers.
struct RequestCanonicalFacts {
    region: CanonicalCppSourceCache,
    steady: CanonicalCppSourceCache,
    owner: RetentionBudget,
    state: std::sync::Mutex<RequestFactsState>,
}

#[derive(Default)]
struct RequestFactsState {
    closed: bool,
    tick: u64,
    last_use: std::collections::HashMap<CanonicalKey, (u64, AllocationCharge)>,
}

impl RequestFactsState {
    fn touch(&mut self, key: CanonicalKey, window: usize, owner: &RetentionBudget) {
        self.tick = self
            .tick
            .checked_add(1)
            .expect("request facts recency exhausted");
        if let Some((tick, _)) = self.last_use.get_mut(&key) {
            *tick = self.tick;
        } else {
            let charge = AllocationCharge::acquire(owner, key.retained_bytes());
            if !charge.is_charged() {
                return;
            }
            self.last_use.insert(key, (self.tick, charge));
        }
        // Keep only the newest keys once the window grows past twice its size.
        // Older keys would mostly be displaced by the steady cap; omitting
        // their promotion trades warm-cache performance, never correctness.
        if self.last_use.len() > window.saturating_mul(2) {
            let mut ticks = self
                .last_use
                .values()
                .map(|(tick, _)| *tick)
                .collect::<Vec<_>>();
            let cutoff_index = ticks.len() - window;
            ticks.select_nth_unstable(cutoff_index);
            let cutoff = ticks[cutoff_index];
            self.last_use.retain(|_, (tick, _)| *tick >= cutoff);
        }
    }
}

enum RequestFactsScope {
    Unscoped,
    Active(Arc<RequestCanonicalFacts>),
    Closed,
}

impl RequestCanonicalFacts {
    fn current(
        cache: &CanonicalCppSourceCache,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> RequestFactsScope {
        use brokk_bifrost_core::analyzer::outer_request::{RequestEntryKey, RequestResourceError};
        let Some(request) = brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request()
        else {
            return RequestFactsScope::Unscoped;
        };
        match request.resource::<Self, std::convert::Infallible>(
            RequestEntryKey::CppCanonicalFacts {
                owner: cache.budget_owner_id(),
                region: cache.namespace(),
            },
            || {
                Ok(Arc::new(Self {
                    region: owner.region("request.cpp.canonical_source_facts", None),
                    steady: cache.clone(),
                    owner: owner.clone(),
                    state: std::sync::Mutex::new(RequestFactsState::default()),
                }))
            },
        ) {
            Ok(request) => RequestFactsScope::Active(request),
            Err(RequestResourceError::Closed) => RequestFactsScope::Closed,
            Err(RequestResourceError::Open(never)) => match never {},
        }
    }

    // An uncapped steady region is bounded only by its owning budget, so
    // promotion uses the owner's capacity instead.
    fn promotion_byte_cap(&self) -> u64 {
        self.steady
            .byte_cap()
            .unwrap_or_else(|| self.owner.capacity_bytes())
    }

    fn window(&self) -> usize {
        // One KiB per retained fact gives an 8192-key window at the normal
        // 8 MiB steady cap. Keep at least one key for tiny test budgets.
        usize::try_from(self.promotion_byte_cap() / 1024)
            .unwrap_or(usize::MAX / 2)
            .clamp(1, usize::MAX / 2)
    }

    fn get(&self, key: CanonicalKey) -> Option<Arc<CppFileSourceFacts>> {
        let mut state = self.state.lock().expect("request canonical facts poisoned");
        if state.closed {
            return None;
        }
        let facts = self.region.get(&key).or_else(|| self.region.revive(&key))?;
        let result = Arc::clone(facts.arc());
        state.touch(key, self.window(), &self.owner);
        Some(result)
    }

    fn insert(&self, key: CanonicalKey, value: Arc<CppFileSourceFacts>) {
        let mut state = self.state.lock().expect("request canonical facts poisoned");
        if !state.closed {
            let admitted = self.region.insert_shared(
                key.clone(),
                brokk_bifrost_core::retention_budget::SharedAllocation::new(value),
            );
            let retained = matches!(admitted, BudgetedValue::Retained(_));
            drop(admitted);
            if retained {
                state.touch(key, self.window(), &self.owner);
            }
        }
    }

    fn retire(&self) {
        let mut state = self.state.lock().expect("request canonical facts poisoned");
        if state.closed {
            return;
        }
        state.closed = true;
        // Entries are complete, content-keyed facts. The base cache retained
        // them on load even if cancellation followed; only unwind skips the
        // heavy promotion work in Drop.
        let promote = !std::thread::panicking();
        let values = if promote {
            let mut ordered = std::mem::take(&mut state.last_use)
                .into_iter()
                .collect::<Vec<_>>();
            ordered.sort_unstable_by_key(|(_, (tick, _))| std::cmp::Reverse(*tick));
            let cap = self.promotion_byte_cap();
            let mut bytes = 0_u64;
            let mut selected = Vec::new();
            for (key, (_, _charge)) in ordered {
                if let Some(entry) = self.region.get(&key) {
                    let weight = entry
                        .estimated_retained_bytes()
                        .saturating_add(entry.retained_bytes());
                    let next = bytes.saturating_add(u64::try_from(weight).unwrap_or(u64::MAX));
                    if next > cap {
                        break;
                    }
                    bytes = next;
                    selected.push((key, Arc::clone(entry.arc())));
                }
            }
            // Insert oldest first so the newest selected fact remains most recent.
            selected.reverse();
            selected
        } else {
            state.last_use.clear();
            Vec::new()
        };
        // Drop private wrappers before claiming weights for the steady region.
        self.region.invalidate_all();
        self.region.run_pending_tasks();
        for (key, facts) in values {
            if let Some(entry) =
                brokk_bifrost_core::retention_budget::SharedAllocation::try_new_weighing(facts)
            {
                drop(self.steady.insert_shared(key, entry));
            } else {
                brokk_bifrost_core::profile_count!(
                    "cpp.canonical_source_promotion_claim_refused",
                    1
                );
            }
        }
    }
}
impl brokk_bifrost_core::analyzer::outer_request::RequestResource for RequestCanonicalFacts {
    fn close(&self) {
        self.retire();
    }
}
impl Drop for RequestCanonicalFacts {
    fn drop(&mut self) {
        self.retire();
    }
}

#[doc(hidden)]
pub trait CppSourceStorage {
    fn cpp_source_facts<A: LanguageAdapter>(
        &self,
        oid: Oid,
        generation: GenerationId,
        lang: &str,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<CppFileSourceFacts>>;
}

impl<T: brokk_bifrost_analysis::analyzer::store::StoreApi + ?Sized> CppSourceStorage for T {
    fn cpp_source_facts<A: LanguageAdapter>(
        &self,
        oid: Oid,
        generation: GenerationId,
        lang: &str,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<CppFileSourceFacts>> {
        Ok(
            brokk_bifrost_analysis::analyzer::store::source_facts::storage_contracts::CppSourceStorage::cpp_source_facts(
                self, oid, generation, lang, adapter, file, keep_going,
            )?
            .map(|stored| {
                CppFileSourceFacts::new(stored.source, stored.facts, stored.declaration_units)
            }),
        )
    }
}

#[doc(hidden)]
pub trait CanonicalCppSourceFacts {
    fn canonical_cpp_source_facts(
        &self,
        file: &ProjectFile,
        lang: &str,
        cache: &CanonicalCppSourceCache,
    ) -> Option<Arc<brokk_bifrost_cpp::source_facts::CppFileSourceFacts>> {
        self.canonical_cpp_source_facts_with_oid(file, lang, cache)
            .map(|(_, facts)| facts)
    }

    fn canonical_cpp_source_facts_with_oid(
        &self,
        file: &ProjectFile,
        lang: &str,
        cache: &CanonicalCppSourceCache,
    ) -> Option<(
        Oid,
        Arc<brokk_bifrost_cpp::source_facts::CppFileSourceFacts>,
    )>;
}

impl<A: LanguageAdapter> CanonicalCppSourceFacts for TreeSitterAnalyzer<A> {
    fn canonical_cpp_source_facts_with_oid(
        &self,
        file: &ProjectFile,
        lang: &str,
        cache: &CanonicalCppSourceCache,
    ) -> Option<(
        Oid,
        Arc<brokk_bifrost_cpp::source_facts::CppFileSourceFacts>,
    )> {
        let generation = self.language_generation(lang)?;
        let oid = self.resolve_live_oid_for_file(file)?;
        let key = self.file_read_key(file, oid, brokk_bifrost_core::gitblob::ParseVariant::Empty);
        debug_assert!(matches!(&key, ReadKey::File { .. }));
        self.record_read_key(key);
        if self.record_structure_unavailable_if_unparseable(file, oid) {
            return None;
        }
        let key = Self::transient_cache_key(oid, file);
        let cache_key = (
            generation,
            brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, lang),
            file.clone(),
        );
        let lookup =
            brokk_bifrost_analysis::analyzer::common::BudgetedKey::lookup(cache_key.clone());
        let request =
            RequestCanonicalFacts::current(cache, self.analyzer_store().retention_budget());
        let bytes = cache_key
            .2
            .allocated_heap_bytes()
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                cache_key.1.lang.capacity(),
            ))
            .saturating_add(256);
        let memo_key =
            || brokk_bifrost_analysis::analyzer::common::BudgetedKey::new(cache_key.clone(), bytes);
        let cached = || {
            if let Some(facts) = cache.get(&lookup).or_else(|| cache.revive(&lookup)) {
                let facts = Arc::clone(facts.arc());
                return Some(facts);
            }
            // Another request may evict a steady hit before this one needs it
            // again; falling back to a fresh store read is bounded and safe.
            match &request {
                RequestFactsScope::Active(request) => request.get(memo_key()),
                RequestFactsScope::Unscoped | RequestFactsScope::Closed => None,
            }
        };
        let is_primary_language = lang == self.adapter.storage_language_key_for_file(file);
        let retained_primary = self.retained_file_state_with_incomplete_detail(file, &key, || {
            format!("retained C++ parse for {file:?} ({oid}) is incomplete").into()
        });
        // Ordinary store hydration deliberately omits canonical source families.
        // Only a retained primary parse owns an in-memory source inventory.
        if is_primary_language
            && retained_primary
                .as_ref()
                .is_some_and(|state| !state.parse_complete)
        {
            // A timed-out producer retains a conservative state under the
            // exact (OID, path) key but cannot publish it as a complete
            // source-facts blob. Preserve that producer evidence as typed
            // incompleteness; optional dialects keep their projection
            // ownership rules below.
            self.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                brokk_bifrost_analysis::analyzer::SemanticEvidenceUnavailableCause::CppParseIncomplete(format!("retained C++ parse for {file:?} ({oid}) is incomplete").into()),
            ));
            return None;
        }
        if let Some(primary) = retained_primary
            && primary.source_facts.is_some()
        {
            let selected = if is_primary_language {
                Some(&primary)
            } else {
                primary
                    .additional_projections
                    .iter()
                    .find(|(key, _)| *key == lang)
                    .map(|(_, state)| state)
            };
            // The primary retained parse owns its complete projection inventory.
            let state = selected?;
            let Some((source, facts)) = state
                .source_facts
                .as_ref()
                .and_then(|source| source.cpp.as_ref().map(|facts| (source, facts)))
            else {
                self.record_store_error(StoreError::new(format!(
                    "required retained C/C++ source facts unavailable for {file:?} ({oid}, {lang})"
                )));
                return None;
            };
            // #5842: repeated declaration reads must not remount the retained
            // file's complete source arena. Keep its ownership/failure checks
            // above the hit, just as for source facts hydrated from the store.
            if let Some(facts) = cached() {
                return Some((oid, facts));
            }
            let declaration_units = Self::retained_source_declaration_units(state, || true)?;
            let mounted = Arc::new(brokk_bifrost_cpp::source_facts::CppFileSourceFacts::new(
                source.occurrences.clone(),
                facts.clone(),
                declaration_units,
            ));
            if !matches!(request, RequestFactsScope::Closed)
                && mounted.charge_to_budget(self.analyzer_store().retention_budget())
            {
                match &request {
                    RequestFactsScope::Active(request) => {
                        request.insert(memo_key(), Arc::clone(&mounted))
                    }
                    RequestFactsScope::Unscoped => drop(cache.insert_shared(
                        memo_key(),
                        brokk_bifrost_core::retention_budget::SharedAllocation::new(Arc::clone(
                            &mounted,
                        )),
                    )),
                    RequestFactsScope::Closed => unreachable!(),
                }
            }
            return Some((oid, mounted));
        }
        if let Some(facts) = cached() {
            return Some((oid, facts));
        }
        let facts = self.store_query_or_record(
            |sink| {
                sink.push(self.file_read_key(
                    file,
                    oid,
                    brokk_bifrost_core::gitblob::ParseVariant::Empty,
                ))
            },
            CppSourceStorage::cpp_source_facts(
                self.store_context.store.as_ref(),
                oid,
                generation,
                lang,
                self.adapter.as_ref(),
                file,
                &|| true,
            ),
            format!("reading canonical C/C++ declaration facts for {file:?} ({oid}, {lang})"),
        )?;
        let Some(facts) = facts else {
            if is_primary_language {
                if self.record_structure_unavailable_if_unparseable(file, oid) {
                    return None;
                }
            } else if !self.store_query_or_record(
                |sink| {
                    sink.push(self.file_read_key(
                        file,
                        oid,
                        brokk_bifrost_core::gitblob::ParseVariant::Empty,
                    ))
                },
                self.store_context
                    .store
                    .contains_blob(&brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, lang)),
                format!("checking C/C++ source projection ownership for {file:?} ({oid}, {lang})"),
            )? {
                // An optional dialect with no blob registration was never produced.
                return None;
            }
            self.record_store_error(StoreError::new(format!(
                "required C/C++ source publication unavailable for {file:?} ({oid}, {lang})"
            )));
            return None;
        };
        let facts = Arc::new(facts);
        if !matches!(request, RequestFactsScope::Closed)
            && facts.charge_to_budget(self.analyzer_store().retention_budget())
        {
            match &request {
                RequestFactsScope::Active(request) => {
                    request.insert(memo_key(), Arc::clone(&facts))
                }
                RequestFactsScope::Unscoped => drop(cache.insert_shared(
                    memo_key(),
                    brokk_bifrost_core::retention_budget::SharedAllocation::new(Arc::clone(&facts)),
                )),
                RequestFactsScope::Closed => unreachable!(),
            }
        }
        Some((oid, facts))
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_analysis::analyzer::store::source_facts::cpp::CPP_SOURCE_HEADER_SQL;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::cpp::CppAnalyzer;
    use brokk_bifrost_analysis::analyzer::ReadLedger;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_test_macros::hardwon;

    fn active(scope: RequestFactsScope) -> Arc<RequestCanonicalFacts> {
        match scope {
            RequestFactsScope::Active(request) => request,
            _ => panic!("expected active request"),
        }
    }

    #[test]
    #[hardwon(
        "#19177: a capped canonical facts cache repeatedly hydrated the same files within one request"
    )]
    fn private_facts_share_reads_and_retire_on_return_and_unwind() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
            .file("base.h", "struct Base { void run(); };\n")
            .file(
                "derived.cpp",
                "#include \"base.h\"\nstruct Derived : Base {};\n",
            )
            .build();
        let mut analyzer = CppAnalyzer::from_project(fixture.project().clone());
        let budget = analyzer.inner.analyzer_store().retention_budget().clone();
        analyzer.canonical_source_facts = budget.region_with_byte_cap("test.cpp.tiny_canonical", 1);
        let file = fixture.file("base.h");
        let read = || {
            analyzer
                .inner
                .canonical_cpp_source_facts(&file, "cpp", &analyzer.canonical_source_facts)
                .expect("facts")
        };
        let request;
        {
            let _outer = AnalyzerQueryScope::new(&analyzer);
            let first_ledger = Arc::new(ReadLedger::new());
            let first = {
                let scope =
                    AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&first_ledger));
                let result = read();
                assert!(scope.read_completion().is_ok());
                result
            };
            let derived = fixture.file("derived.cpp");
            let first_derived = analyzer
                .inner
                .canonical_cpp_source_facts(&derived, "cpp", &analyzer.canonical_source_facts)
                .expect("derived facts");
            request = active(RequestCanonicalFacts::current(
                &analyzer.canonical_source_facts,
                &budget,
            ));
            assert_eq!(request.region.stats().entries, 2);
            assert_eq!(analyzer.canonical_source_facts.stats().entries, 0);
            let second_ledger = Arc::new(ReadLedger::new());
            let second = {
                let scope =
                    AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&second_ledger));
                let result = read();
                assert!(scope.read_completion().is_ok());
                result
            };
            assert!(Arc::ptr_eq(&first, &second));
            let second_derived = analyzer
                .inner
                .canonical_cpp_source_facts(&derived, "cpp", &analyzer.canonical_source_facts)
                .expect("reused derived facts");
            assert!(Arc::ptr_eq(&first_derived, &second_derived));
            assert_eq!(request.region.stats().entries, 2);
            assert!(!first_ledger.keys().is_empty());
            assert_eq!(first_ledger.keys(), second_ledger.keys());
        }
        assert_eq!(request.region.stats().entries, 0);
        let panic_request = std::sync::Mutex::new(None);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            drop(read());
            let current = active(RequestCanonicalFacts::current(
                &analyzer.canonical_source_facts,
                &budget,
            ));
            assert!(!Arc::ptr_eq(&request, &current));
            assert_eq!(current.region.stats().entries, 1);
            *panic_request.lock().unwrap() = Some(current);
            panic!("test request unwind");
        }));
        assert!(result.is_err());
        assert_eq!(
            panic_request
                .into_inner()
                .unwrap()
                .unwrap()
                .region
                .stats()
                .entries,
            0
        );
    }

    #[test]
    #[hardwon("#19177: request facts must stay evictable by their analyzer owner under pressure")]
    fn private_region_releases_facts_under_owner_pressure() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
            .file("base.h", "struct Base {};\n")
            .build();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(32_768);
        let request = RequestCanonicalFacts {
            region: owner.region("test.cpp.private_pressure", None),
            steady: owner.region_with_byte_cap("test.cpp.pressure_steady", 8_192),
            owner: owner.clone(),
            state: std::sync::Mutex::new(RequestFactsState::default()),
        };
        let key = CanonicalKey::new(
            (
                GenerationId::from_persisted(1),
                brokk_bifrost_core::gitblob::BlobKey::unvaried(
                    Oid::from_bytes(&[1; 20]).unwrap(),
                    "cpp",
                ),
                fixture.file("base.h"),
            ),
            512,
        );
        let facts = Arc::new(CppFileSourceFacts::new(
            Default::default(),
            Default::default(),
            Default::default(),
        ));
        assert!(facts.charge_to_budget(&owner));
        request.insert(key.clone(), facts);
        assert_eq!(request.region.stats().entries, 1);
        let before = owner.accounted_bytes();
        assert!(before < 32_768);
        let pressure = brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
            &owner,
            (32_768 - before + 1) as usize,
        );
        assert!(pressure.is_charged(), "private resident must make room");
        assert!(
            request.get(key).is_none(),
            "the evicted fact cannot be revived without an external holder"
        );
    }

    #[test]
    #[hardwon(
        "#19177: an uncapped steady canonical facts region panicked on byte_cap().expect when request facts were windowed or promoted"
    )]
    fn uncapped_steady_region_windows_and_promotes_by_owner_capacity() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
            .file("base.cpp", "struct Base {};\n")
            .build();
        let mut analyzer = CppAnalyzer::from_project(fixture.project().clone());
        let budget = analyzer.inner.analyzer_store().retention_budget().clone();
        analyzer.canonical_source_facts = budget.region("test.cpp.uncapped_canonical", None);
        assert_eq!(analyzer.canonical_source_facts.byte_cap(), None);
        let file = fixture.file("base.cpp");
        let read = || {
            analyzer
                .inner
                .canonical_cpp_source_facts(&file, "cpp", &analyzer.canonical_source_facts)
                .expect("facts")
        };
        let request;
        {
            let _outer = AnalyzerQueryScope::new(&analyzer);
            let first = read();
            let second = read();
            assert!(Arc::ptr_eq(&first, &second), "request region hit");
            request = active(RequestCanonicalFacts::current(
                &analyzer.canonical_source_facts,
                &budget,
            ));
            assert_eq!(request.region.stats().entries, 1);
        }
        // Closing the request promotes the fact under the owner's capacity.
        assert_eq!(request.region.stats().entries, 0);
        assert_eq!(analyzer.canonical_source_facts.stats().entries, 1);
    }

    #[test]
    fn cancelled_request_promotes_but_unwind_does_not() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
            .file("base.cpp", "struct Base {};\n")
            .build();
        let analyzer = CppAnalyzer::from_project(fixture.project().clone());
        let file = fixture.file("base.cpp");
        let token = brokk_bifrost_core::cancellation::CancellationToken::new();
        let request;
        {
            let _scope = AnalyzerQueryScope::with_cancellation(&analyzer, &token);
            let facts = analyzer
                .inner
                .canonical_cpp_source_facts(&file, "cpp", &analyzer.canonical_source_facts)
                .expect("facts");
            request = active(RequestCanonicalFacts::current(
                &analyzer.canonical_source_facts,
                analyzer.inner.analyzer_store().retention_budget(),
            ));
            assert_eq!(request.region.stats().entries, 1);
            drop(facts);
            token.cancel();
        }
        assert_eq!(request.region.stats().entries, 0);
        assert_eq!(analyzer.canonical_source_facts.stats().entries, 1);
        analyzer.canonical_source_facts.invalidate_all();

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            drop(
                analyzer
                    .inner
                    .canonical_cpp_source_facts(&file, "cpp", &analyzer.canonical_source_facts)
                    .expect("facts on unwind"),
            );
            panic!("request aborted");
        }));
        assert!(result.is_err());
        assert_eq!(analyzer.canonical_source_facts.stats().entries, 0);

        let promoted = {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            analyzer
                .inner
                .canonical_cpp_source_facts(&file, "cpp", &analyzer.canonical_source_facts)
                .expect("facts on successful request")
        };
        assert_eq!(analyzer.canonical_source_facts.stats().entries, 1);
        let next = {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            analyzer
                .inner
                .canonical_cpp_source_facts(&file, "cpp", &analyzer.canonical_source_facts)
                .expect("promoted fact")
        };
        assert!(Arc::ptr_eq(&promoted, &next));
    }

    #[test]
    #[hardwon("#19177: private fact recency must not grow with evicted or refused entries")]
    fn recency_window_stays_bounded_and_promotes_residents() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
            .file("base.h", "struct Base {};\n")
            .build();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(65_536);
        let request = RequestCanonicalFacts {
            region: owner.region("test.cpp.window_private", Some(2)),
            steady: owner.region_with_byte_cap("test.cpp.window_steady", 8_192),
            owner: owner.clone(),
            state: std::sync::Mutex::new(RequestFactsState::default()),
        };
        let refused = RequestCanonicalFacts {
            region: owner.region("test.cpp.window_refused", Some(0)),
            steady: owner.region_with_byte_cap("test.cpp.window_refused_steady", 8_192),
            owner: owner.clone(),
            state: std::sync::Mutex::new(RequestFactsState::default()),
        };
        let refused_key = CanonicalKey::new(
            (
                GenerationId::from_persisted(1),
                brokk_bifrost_core::gitblob::BlobKey::unvaried(
                    Oid::from_bytes(&[255; 20]).unwrap(),
                    "cpp",
                ),
                fixture.file("base.h"),
            ),
            512,
        );
        let refused_facts = Arc::new(CppFileSourceFacts::new(
            Default::default(),
            Default::default(),
            Default::default(),
        ));
        assert!(refused_facts.charge_to_budget(&owner));
        refused.insert(refused_key, refused_facts);
        assert_eq!(refused.region.stats().entries, 0);
        assert!(refused.state.lock().unwrap().last_use.is_empty());

        let window = request.window();
        assert_eq!(window, 8);
        for i in 0..(window * 5) {
            let mut oid = [0; 20];
            oid[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let key = CanonicalKey::new(
                (
                    GenerationId::from_persisted(1),
                    brokk_bifrost_core::gitblob::BlobKey::unvaried(
                        Oid::from_bytes(&oid).unwrap(),
                        "cpp",
                    ),
                    fixture.file("base.h"),
                ),
                512,
            );
            let facts = Arc::new(CppFileSourceFacts::new(
                Default::default(),
                Default::default(),
                Default::default(),
            ));
            assert!(facts.charge_to_budget(&owner));
            request.insert(key, facts);
            assert!(request.state.lock().unwrap().last_use.len() <= 2 * window);
        }
        let residents = request.region.stats().entries;
        assert_eq!(residents, 2);
        request.retire();
        assert_eq!(request.region.stats().entries, 0);
        assert_eq!(request.steady.stats().entries, residents);
    }

    #[test]
    #[hardwon("#19177: promotion pinned more facts than the steady byte cap could retain")]
    fn promotion_selects_newest_within_byte_cap() {
        use brokk_bifrost_core::retention_budget::SharedAllocation;

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
            .file("base.h", "struct Base {};\n")
            .build();
        let owner = RetentionBudget::for_test_capacity(65_536);
        let make_facts = || {
            let facts = Arc::new(CppFileSourceFacts::new(
                Default::default(),
                Default::default(),
                Default::default(),
            ));
            assert!(facts.charge_to_budget(&owner));
            facts
        };
        let sample = make_facts();
        let weight = sample.estimated_retained_bytes()
            + std::mem::size_of::<SharedAllocation<CppFileSourceFacts>>();
        let cap = (weight * 2 - 1) as u64;
        let request = RequestCanonicalFacts {
            region: owner.region("test.cpp.promote_private", None),
            steady: owner.region_with_byte_cap("test.cpp.promote_steady", cap),
            owner: owner.clone(),
            state: std::sync::Mutex::new(RequestFactsState::default()),
        };
        let key = |i| {
            CanonicalKey::new(
                (
                    GenerationId::from_persisted(1),
                    brokk_bifrost_core::gitblob::BlobKey::unvaried(
                        Oid::from_bytes(&[i; 20]).unwrap(),
                        "cpp",
                    ),
                    fixture.file("base.h"),
                ),
                64,
            )
        };
        drop(
            request
                .steady
                .insert_shared(key(0), SharedAllocation::new(sample)),
        );
        assert_eq!(request.steady.stats().entries, 1);
        for i in 1..=3 {
            request.insert(key(i), make_facts());
        }
        assert_eq!(request.region.stats().entries, 3);
        request.retire();
        assert!(request.steady.get(&key(3)).is_some());
        assert!(request.steady.get(&key(1)).is_none());
        let stats = request.steady.stats();
        assert!(stats.accounted_bytes <= cap);
        assert!(request.steady.get(&key(2)).is_none());
        // Two facts alone exceed the cap, even before their key and entry
        // overhead, so the unrelated resident cannot coexist with the newest.
        assert!(request.steady.get(&key(0)).is_none());
        assert!((weight * 2) as u64 > cap);
        assert_eq!(stats.entries, 1);
    }

    #[test]
    #[hardwon(
        "#19177: a worker attached to a closed request must not publish its miss to the steady cache"
    )]
    fn closed_request_does_not_cache_late_miss() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
            .file("late.cpp", "struct Late {};\n")
            .build();
        let analyzer = CppAnalyzer::from_project(fixture.project().clone());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let request = active(RequestCanonicalFacts::current(
            &analyzer.canonical_source_facts,
            analyzer.inner.analyzer_store().retention_budget(),
        ));
        scope.outer_request().close();
        assert!(matches!(
            RequestCanonicalFacts::current(
                &analyzer.canonical_source_facts,
                analyzer.inner.analyzer_store().retention_budget()
            ),
            RequestFactsScope::Closed
        ));
        let facts = analyzer.inner.canonical_cpp_source_facts(
            &fixture.file("late.cpp"),
            "cpp",
            &analyzer.canonical_source_facts,
        );
        assert!(
            facts.is_some(),
            "the late worker must actually read the facts"
        );
        assert_eq!(request.region.stats().entries, 0);
        assert_eq!(analyzer.canonical_source_facts.stats().entries, 0);
    }
}
