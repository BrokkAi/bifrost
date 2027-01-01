//! One exact Rust syntax backing and its inventories in the active request.
pub use super::prepared_macro_source::{
    PreparedMacroSource as PreparedRustSource, SourceCancelled,
};
use crate::analyzer::i_analyzer::{AnalyzerQueryScope, QueryReadReceipt, QueryScope};
use crate::analyzer::{IAnalyzer, Language, ProjectFile};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::analyzer::structural::spec::{EmbeddedSyntaxForest, EmbeddedSyntaxStop};
use brokk_bifrost_core::domain_memo::{Counter, ReplayingRegion};
use brokk_bifrost_core::retention_budget::{BudgetedValue, RetainedBytes};
use brokk_bifrost_rust::macro_matcher::MacroDefinitionInventory;
use std::sync::Arc;

#[derive(Clone, PartialEq, Eq, Hash)]
struct SourceKey {
    file: ProjectFile,
    blob: git2::Oid,
    variant: brokk_bifrost_core::gitblob::ParseVariant,
}
impl RetainedBytes for SourceKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.file.retained_bytes()
    }
}

brokk_bifrost_core::domain_memo_set! {
    struct RustSourceMemo {
        entries: ReplayingRegion<SourceKey, PreparedRustSource>,
        builds: Counter<std::sync::atomic::AtomicUsize>,
    }
}

/// Exact source already owned by a dispatch caller without indexed syntax.
/// This backing is never inserted into the request registry.
pub fn exact_rust_source(
    source: Arc<str>,
    tree: tree_sitter::Tree,
    cancellation: Option<&crate::CancellationToken>,
) -> Result<PreparedRustSource, SourceCancelled> {
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    let lines = brokk_bifrost_core::text_utils::compute_line_starts(&source);
    let prepared = Arc::new(PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(source),
        tree,
        lines,
        crate::analyzer::LanguageDialect::Standard(Language::Rust),
        PreparedSourceOrigin::Disk,
    ));
    build_prepared_source(prepared, None, cancellation)
}

fn build_prepared_source(
    prepared: Arc<PreparedSyntaxTree>,
    receipt: Option<QueryReadReceipt>,
    cancellation: Option<&crate::CancellationToken>,
) -> Result<PreparedRustSource, SourceCancelled> {
    let spec =
        crate::analyzer::structural_spec_for(Language::Rust).expect("Rust has a structural spec");
    let embedded = match EmbeddedSyntaxForest::parse(
        spec,
        prepared.tree().root_node(),
        prepared.source(),
        200_000,
        cancellation,
    ) {
        Err(EmbeddedSyntaxStop::Cancelled) => return Err(SourceCancelled),
        other => other.map(Arc::new),
    };
    let mut inventories = std::collections::HashMap::new();
    let fragments = embedded
        .as_ref()
        .ok()
        .into_iter()
        .flat_map(|forest| forest.trees().iter().map(|fragment| &fragment.tree));
    for tree in std::iter::once(prepared.tree()).chain(fragments) {
        let inventory = MacroDefinitionInventory::build(tree, prepared.source(), &|| {
            !cancellation.is_some_and(crate::CancellationToken::is_cancelled)
        })
        .map_err(|_| SourceCancelled)?;
        inventories.insert(tree.root_node().id(), Arc::new(inventory));
    }
    let source = match prepared.backing() {
        brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource::Exact(source) => {
            Arc::clone(source)
        }
        brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource::Indexed(_) => {
            Arc::from(prepared.source())
        }
    };
    Ok(PreparedRustSource {
        prepared_charged_in_memo: false,
        weighs_prepared: false,
        prepared,
        source,
        embedded,
        inventories,
        receipt,
    })
}

/// Prepare only complete source reads. Cancellation is never retained. An
/// embedded forest's deterministic fixed-limit result belongs only to syntax
/// consumers; primary-source proofs do not consume that auxiliary result.
pub fn request_rust_source(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    cancellation: Option<&crate::CancellationToken>,
) -> Result<Option<BudgetedValue<PreparedRustSource>>, SourceCancelled> {
    let active = analyzer.active_query_cancellation();
    let combined = cancellation
        .zip(active.as_ref())
        .map(|(operation, request)| request.combined_with(operation));
    let cancellation = combined.as_ref().or(cancellation).or(active.as_ref());
    if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
        return Err(SourceCancelled);
    }
    let cpu = crate::profiling::enabled().then(crate::profiling::thread_cpu_time);
    let scope = AnalyzerQueryScope::new(analyzer);
    let (prepared, receipt) = QueryReadReceipt::capture(analyzer, || {
        crate::analyzer::languages::language_support_for_hook(
            Language::Rust,
            "request_prepared_syntax",
        )
        .and_then(|support| support.request_prepared_syntax(analyzer, scope.token(), file))
    });
    let Some(prepared) = prepared else {
        return Ok(None);
    };
    if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
        return Err(SourceCancelled);
    }
    let key = SourceKey {
        file: file.clone(),
        blob: prepared.source_oid(),
        variant: prepared.parse_variant(),
    };
    let registry = analyzer.owned_lookup_memo();
    let memo = registry
        .as_ref()
        .and_then(|registry| registry.memo::<RustSourceMemo>());
    let retain = receipt.reusable();
    let fallback_cancellation = crate::CancellationToken::default();
    let cancellation = cancellation.unwrap_or(&fallback_cancellation);
    let prepare = || {
        let mut source = build_prepared_source(prepared, Some(receipt), Some(cancellation))?;
        if cancellation.is_cancelled() {
            return Err(SourceCancelled);
        }
        if retain {
            source
                .receipt
                .as_mut()
                .expect("prepared source captured its reads")
                .retain_root();
        }
        brokk_bifrost_core::profile_count!("rust_source.prepared.builds", 1);
        if let Some(cpu) = cpu {
            crate::profiling::note_with(|| {
                format!(
                    "rust_source.prepared_build process={} file={:?} blob={} cpu_ns={}",
                    std::process::id(),
                    crate::path_utils::rel_path_string(file),
                    key.blob,
                    crate::profiling::thread_cpu_time()
                        .saturating_sub(cpu)
                        .as_nanos(),
                )
            });
        }
        if let Some(memo) = &memo {
            memo.builds
                .0
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(source)
    };
    if retain && let (Some(memo), Some(registry)) = (&memo, &registry) {
        let owner_id = registry.owner().owner_id();
        let build = || prepare().map(|source| source.into_memo_entry(owner_id));
        return memo
            .entries
            .get_or_try_build(&key, cancellation, build, |source| {
                source
                    .receipt
                    .as_ref()
                    .expect("retained source has a complete receipt")
                    .replay(analyzer);
                brokk_bifrost_core::profile_count!("rust_source.prepared.hits", 1);
            })?
            .map(Some)
            .ok_or(SourceCancelled);
    }
    prepare().map(BudgetedValue::request_only).map(Some)
}

#[cfg(any(test, feature = "test-support"))]
pub fn source_builds_for_test(analyzer: &dyn IAnalyzer) -> usize {
    analyzer
        .owned_lookup_memo()
        .and_then(|registry| registry.memo::<RustSourceMemo>())
        .map_or(0, |memo| {
            memo.builds.0.load(std::sync::atomic::Ordering::Relaxed)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::tree_sitter_analyzer::ByteBounded;
    use brokk_bifrost_core::domain_memo::DomainMemoRegistry;
    use brokk_bifrost_core::retention_budget::{
        AllocationCharge, RetentionBudget, SharedAllocation,
    };

    fn charged_source() -> (RetentionBudget, PreparedRustSource, usize) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        // Make the syntax estimate dominate the inventory and region bookkeeping.
        let text: Arc<str> = Arc::from(format!("fn f() {{}}{}", " ".repeat(8192)));
        let tree = parser.parse(text.as_ref(), None).unwrap();
        let source = exact_rust_source(text, tree, None).unwrap();
        let estimate = source.prepared.estimated_bytes();
        let capacity = source.retained_bytes() + 16 * 1024;
        assert!(capacity < 2 * estimate);
        let owner = RetentionBudget::for_test_capacity(capacity as u64);
        assert!(
            source
                .prepared
                .ensure_retention_charge(owner.owner_id(), || {
                    AllocationCharge::acquire(&owner, estimate)
                })
        );
        (owner, source, estimate)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22647: macro wrapper omitted shared reclaim hooks")]
    fn macro_source_forwards_syntax_reclaim() {
        let (owner, source, estimate) = charged_source();
        let pin = Arc::clone(&source.prepared);
        let wrapped = source.into_memo_entry(owner.owner_id());
        brokk_bifrost_core::retention_budget::assert_wrapper_reclaim_forwarding(
            &owner,
            wrapped,
            Some(pin),
            estimate as u64,
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22647: macro memo pinned jointly reclaimable syntax")]
    fn macro_source_reclaims_syntax_only_after_external_pin_drops() {
        struct Pressure(usize);
        impl RetainedBytes for Pressure {
            fn retained_bytes(&self) -> usize {
                self.0
            }
        }
        for invalidate_syntax in [false, true] {
            let (owner, source, estimate) = charged_source();
            let registry = DomainMemoRegistry::new(&owner);
            let memo = registry.memo::<RustSourceMemo>().unwrap();
            let syntax = owner.region::<u64, SharedAllocation<PreparedSyntaxTree>>("syntax", None);
            let pressure = owner.region::<u64, Pressure>("pressure", None);
            let key = SourceKey {
                file: ProjectFile::new(std::env::temp_dir(), "macro.rs"),
                blob: source.prepared.source_oid(),
                variant: source.prepared.parse_variant(),
            };
            let pin = Arc::clone(&source.prepared);
            let weak = Arc::downgrade(&pin);
            let entry = SharedAllocation::try_new_weighing(Arc::clone(&pin)).unwrap();
            let tree = syntax.insert(1, entry);
            let wrapped = source.into_memo_entry(owner.owner_id());
            let held = memo.entries.insert(key.clone(), wrapped);
            assert!(matches!(&tree, BudgetedValue::Retained(_)));
            assert!(matches!(&held, BudgetedValue::Retained(_)));
            drop(tree);
            if invalidate_syntax {
                syntax.invalidate(&1);
            }
            drop(held);
            owner.run_pending_tasks();

            let admit = || pressure.insert(1, Pressure(estimate));
            assert!(!matches!(admit(), BudgetedValue::Retained(_)));
            assert!(weak.upgrade().is_some());
            assert_eq!(syntax.get(&1).is_some(), !invalidate_syntax);
            assert!(memo.entries.peek(&key).is_some());

            drop(pin);
            assert_eq!(weak.strong_count(), if invalidate_syntax { 1 } else { 2 });
            assert!(matches!(admit(), BudgetedValue::Retained(_)));
            owner.run_pending_tasks();
            assert!(syntax.get(&1).is_none());
            assert!(memo.entries.peek(&key).is_none());
            assert!(weak.upgrade().is_none());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22647: pinned syntax hid macro memo's own reclaimable bytes"
    )]
    fn macro_source_reclaims_own_bytes_while_syntax_is_pinned() {
        enum Pressure {
            Atomic,
            AtomicAfterInvalidation,
            Required,
        }
        for pressure in [
            Pressure::Atomic,
            Pressure::AtomicAfterInvalidation,
            Pressure::Required,
        ] {
            let (owner, source, estimate) = charged_source();
            let registry = DomainMemoRegistry::new(&owner);
            let memo = registry.memo::<RustSourceMemo>().unwrap();
            let syntax = owner.region::<u64, SharedAllocation<PreparedSyntaxTree>>("syntax", None);
            let key = SourceKey {
                file: ProjectFile::new(std::env::temp_dir(), "macro.rs"),
                blob: source.prepared.source_oid(),
                variant: source.prepared.parse_variant(),
            };
            let pin = Arc::clone(&source.prepared);
            let weak = Arc::downgrade(&pin);
            let entry = SharedAllocation::try_new_weighing(Arc::clone(&pin)).unwrap();
            let tree = syntax.insert(1, entry);
            let wrapped = source.into_memo_entry(owner.owner_id());
            let held = memo.entries.insert(key.clone(), wrapped);
            assert!(matches!(&tree, BudgetedValue::Retained(_)));
            assert!(matches!(&held, BudgetedValue::Retained(_)));
            drop(tree);
            let invalidate_syntax = matches!(pressure, Pressure::AtomicAfterInvalidation);
            if invalidate_syntax {
                syntax.invalidate(&1);
            }
            owner.run_pending_tasks();

            let own = memo.entries.stats().accounted_bytes;
            assert!(own > 0 && own < estimate as u64);
            let free = owner
                .capacity_bytes()
                .saturating_sub(owner.occupied_bytes());
            assert!(owner.shared_backing(free + own).is_none());
            assert!(memo.entries.peek(&key).is_some());
            drop(held);
            owner.run_pending_tasks();

            let free = owner
                .capacity_bytes()
                .saturating_sub(owner.occupied_bytes());
            if matches!(pressure, Pressure::Required) {
                assert!(owner.accounted_bytes() < owner.capacity_bytes());
                let req = AllocationCharge::acquire_required(&owner, (free + own + 1) as usize);
                owner.run_pending_tasks();
                assert!(memo.entries.peek(&key).is_none());
                assert!(syntax.get(&1).is_some());
                assert!(weak.upgrade().is_some());
                drop(req);
            } else {
                let evictions = owner.eviction_count();
                assert!(owner.shared_backing(free + own + 1).is_none());
                assert_eq!(owner.eviction_count(), evictions);
                assert!(memo.entries.peek(&key).is_some());

                let grant = owner.shared_backing(free + own);
                assert!(grant.is_some());
                owner.run_pending_tasks();
                assert!(memo.entries.peek(&key).is_none());
                assert_eq!(syntax.get(&1).is_some(), !invalidate_syntax);
                assert!(weak.upgrade().is_some());
                drop(grant);
            }
            syntax.invalidate(&1);
            owner.run_pending_tasks();
            assert!(owner.accounted_bytes() >= estimate as u64);
            drop(pin);
            owner.run_pending_tasks();
            assert_eq!(owner.accounted_bytes(), 0);
            assert!(weak.upgrade().is_none());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22647: macro memo charged shared syntax twice")]
    fn macro_source_excludes_only_syntax_charged_to_its_owner() {
        let owner = RetentionBudget::for_test_capacity(1 << 24);
        let foreign = RetentionBudget::for_test_capacity(1 << 24);
        let registry = DomainMemoRegistry::new(&owner);
        let memo = registry.memo::<RustSourceMemo>().unwrap();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        for payer in [None, Some(&foreign), Some(&owner)] {
            let source: Arc<str> = Arc::from("macro_rules! m { () => {} }");
            let tree = parser.parse(source.as_ref(), None).unwrap();
            let source = exact_rust_source(source, tree, None).unwrap();
            let full = source.retained_bytes();
            let estimate = source.prepared.estimated_bytes();
            let weak = Arc::downgrade(&source.prepared);
            let key = SourceKey {
                file: ProjectFile::new(std::env::temp_dir(), "macro.rs"),
                blob: source.prepared.source_oid(),
                variant: source.prepared.parse_variant(),
            };
            let syntax = payer.map(|budget| {
                let store = budget
                    .region::<u64, SharedAllocation<PreparedSyntaxTree>>("macro-test-syntax", None);
                assert!(
                    source
                        .prepared
                        .ensure_retention_charge(budget.owner_id(), || {
                            store.acquire_shared_charge_for_key(&1, estimate)
                        })
                );
                let entry =
                    SharedAllocation::try_new_weighing(Arc::clone(&source.prepared)).unwrap();
                drop(store.insert(1, entry));
                assert!(store.get(&1).is_some());
                store
            });
            let same = payer.is_some_and(|budget| budget.owner_id() == owner.owner_id());
            assert_eq!(source.prepared.is_charged_for(owner.owner_id()), same);
            assert_eq!(source.retained_bytes(), full);
            let entry = source.into_memo_entry(owner.owner_id());
            let held = memo.entries.insert(key.clone(), entry);
            assert!(matches!(&held, BudgetedValue::Retained(_)));
            assert_eq!(
                held.retained_bytes(),
                if same { full - estimate } else { full }
            );

            if let Some(store) = syntax {
                store.invalidate(&1);
                store.run_pending_tasks();
                assert!(store.get(&1).is_none());
            }
            memo.entries.invalidate(&key);
            assert_eq!(memo.entries.stats().entries, 0);
            assert!(weak.upgrade().is_some());
            if let Some(budget) = payer {
                assert!(budget.accounted_bytes() >= estimate as u64);
            }
            drop(held);
            owner.run_pending_tasks();
            foreign.run_pending_tasks();
            assert!(weak.upgrade().is_none());
            assert_eq!(owner.accounted_bytes(), 0);
            assert_eq!(foreign.accounted_bytes(), 0);
        }
    }
}
