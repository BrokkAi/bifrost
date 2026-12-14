//! Read receipts for immutable products shared by a row-family session.

use crate::analyzer::IAnalyzer;
use crate::hash::HashMap;
use brokk_bifrost_analysis::analyzer::ReadKey;
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    ReplayingMemo, ReplayingMemoEntry, memo_attribution,
};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

pub(super) struct Entries<K, V> {
    values: HashMap<K, Arc<ReplayingMemoEntry<V, ReadKey>>>,
    /// Most-recently used key last, only when `max_entries` is set.
    order: Vec<K>,
    max_entries: Option<usize>,
    /// Receipt allocations only; the pre-existing product holder remains unbounded
    /// unless `max_entries` opts this store into the file window.
    receipt_bytes: usize,
}

impl<K, V> Default for Entries<K, V> {
    fn default() -> Self {
        Self {
            values: HashMap::default(),
            order: Vec::new(),
            max_entries: None,
            receipt_bytes: 0,
        }
    }
}

impl<K, V> Entries<K, V> {
    fn bounded(max_entries: usize) -> Self {
        assert!(
            max_entries > 0,
            "a bounded row-family memo needs a positive cap"
        );
        Self {
            values: HashMap::default(),
            order: Vec::with_capacity(max_entries),
            max_entries: Some(max_entries),
            receipt_bytes: 0,
        }
    }

    #[allow(dead_code)]
    pub(super) fn len(&self) -> usize {
        self.values.len()
    }

    fn promote(&mut self, key: &K)
    where
        K: Eq,
    {
        if self.max_entries.is_none() {
            return;
        }
        if let Some(position) = self.order.iter().position(|candidate| candidate == key) {
            let key = self.order.remove(position);
            self.order.push(key);
        }
    }

    fn remember(&mut self, key: K, entry: Arc<ReplayingMemoEntry<V, ReadKey>>)
    where
        K: Clone + Eq + Hash,
    {
        if let Some(previous) = self.values.insert(key.clone(), Arc::clone(&entry)) {
            self.receipt_bytes = self.receipt_bytes.saturating_sub(receipt_bytes(&previous));
            self.promote(&key);
        } else if let Some(cap) = self.max_entries {
            self.order.push(key);
            while self.order.len() > cap {
                let evicted_key = self.order.remove(0);
                if let Some(evicted) = self.values.remove(&evicted_key) {
                    self.receipt_bytes = self.receipt_bytes.saturating_sub(receipt_bytes(&evicted));
                }
            }
        }
        self.receipt_bytes = self.receipt_bytes.saturating_add(receipt_bytes(&entry));
    }
}

impl<K, V> Drop for Entries<K, V> {
    fn drop(&mut self) {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "rql.row_family.retained_receipt_bytes={}",
                self.receipt_bytes
            )
        });
    }
}

fn receipt_bytes<V>(entry: &ReplayingMemoEntry<V, ReadKey>) -> usize {
    use crate::analyzer::store::cache_budget::{RetainedHeap, retained_read_key};
    // Both Arc control blocks plus the receipt-bearing entry and its key slice.
    std::mem::size_of::<ReplayingMemoEntry<V, ReadKey>>()
        .saturating_add(4 * std::mem::size_of::<usize>())
        .saturating_add(entry.retained_read_bytes(|key| {
            let mut heap = RetainedHeap::default();
            retained_read_key(&mut heap, key);
            heap.total()
        }))
}
pub(super) type TraversalMemo<K, V> = ReplayingMemo<Mutex<Entries<K, V>>>;

pub(super) fn new<K, V>() -> TraversalMemo<K, V> {
    ReplayingMemo::new(Mutex::new(Entries::default()))
}

pub(super) fn new_bounded<K, V>(max_entries: usize) -> TraversalMemo<K, V> {
    ReplayingMemo::new(Mutex::new(Entries::bounded(max_entries)))
}

pub(super) fn cached<K: Eq + Hash, V: Clone>(
    memo: &TraversalMemo<K, V>,
    analyzer: &dyn IAnalyzer,
    key: &K,
) -> Option<V> {
    memo.read(&memo_attribution(analyzer), |entries, _| {
        let mut entries = entries.lock().expect("row-family memo lock poisoned");
        let Some(value) = entries.values.get(key).cloned() else {
            return Err(());
        };
        entries.promote(key);
        Ok(value)
    })
    .ok()
    .map(|value| (*value).clone())
}

/// Return the chosen product and whether this call derived it. Incomplete
/// products still carry their receipt but stay outside the shared store.
pub(super) fn derive<K: Clone + Eq + Hash, V: Clone, E>(
    memo: &TraversalMemo<K, V>,
    analyzer: &dyn IAnalyzer,
    key: K,
    build: impl FnOnce() -> Result<V, E>,
    complete: impl FnOnce(&V) -> bool,
) -> Result<(V, bool), E> {
    let mut built = false;
    let value = memo.read(&memo_attribution(analyzer), |entries, capture| {
        let mut entries = entries.lock().expect("row-family memo lock poisoned");
        if let Some(entry) = entries.values.get(&key).cloned() {
            entries.promote(&key);
            return Ok(entry);
        }
        let mut cacheable = false;
        let entry = Arc::new(capture.try_build(|| {
            let value = build()?;
            cacheable = complete(&value);
            built = true;
            Ok(value)
        })?);
        if cacheable {
            if entry
                .retainable_in(brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run)
            {
                entries.remember(key, Arc::clone(&entry));
            } else {
                brokk_bifrost_core::profile_count!("memo.not_retained.run", 1);
            }
        }
        Ok(entry)
    })?;
    let result = (*value).clone();
    Ok((result, built))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::structural::occurrence_rows::OccurrenceDerivationOptions;
    use crate::structural::occurrences::OccurrenceRole;
    use crate::structural::search::environment::{
        EnvironmentTraversalCache, EnvironmentTraversalStore,
    };
    use crate::structural::search::occurrences::{
        OccurrenceTraversalCache, OccurrenceTraversalStore,
    };
    use crate::structural::search::tests::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_rql::OccurrenceFilter;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#2445: row-family stores retained read receipts without accounting for their bytes")]
    fn retained_row_receipts_count_key_storage_and_heap_once_per_cached_fill() {
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let memo = new::<u8, usize>();
        let path = "nested/receipt/input.py";
        let read = || {
            analyzer.record_read(ReadKey::path_absent(Language::Python, path));
            Ok::<_, std::convert::Infallible>(7usize)
        };
        let (_, fill) = capture_query_reads(&analyzer, || {
            derive(&memo, &analyzer, 1, read, |_| true).unwrap()
        });
        assert_eq!(fill.keys().len(), 1);
        let weight = || memo.account(|entries| entries.lock().unwrap().receipt_bytes);
        // #19639 PR C retains a shared detached read snapshot, whose bytes are
        // part of the receipt. Pin the per-fill weight and its multiples (once
        // per cached fill, no double count) rather than the old flat formula.
        let expected = weight();
        assert!(expected > 0);
        let ((value, built), hit) = capture_query_reads(&analyzer, || {
            derive(
                &memo,
                &analyzer,
                1,
                || -> Result<usize, std::convert::Infallible> {
                    panic!("cached rows must not rebuild")
                },
                |_| true,
            )
            .unwrap()
        });
        assert_eq!(value, 7);
        assert!(!built);
        assert_eq!(hit.keys(), fill.keys());
        assert_eq!(weight(), expected);
        assert_eq!(
            derive(&memo, &analyzer, 2, read, |_| false).unwrap(),
            (7, true)
        );
        assert_eq!(
            weight(),
            expected,
            "incomplete products retain no shared receipt"
        );
        assert_eq!(
            derive(&memo, &analyzer, 3, read, |_| true).unwrap(),
            (7, true)
        );
        assert_eq!(weight(), expected * 2);
        assert_eq!(
            memo.account(|entries| entries.lock().unwrap().values.len()),
            2
        );
    }

    #[test]
    fn bounded_memo_keeps_a_window_and_replays_receipts_after_eviction() {
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let memo = new_bounded::<u8, usize>(2);
        let path = "nested/receipt/input.py";
        let reads = std::cell::Cell::new(0u8);
        let read = || {
            reads.set(reads.get() + 1);
            analyzer.record_read(ReadKey::path_absent(Language::Python, path));
            Ok::<_, std::convert::Infallible>(usize::from(reads.get()))
        };
        let weight = || memo.account(|entries| entries.lock().unwrap().receipt_bytes);
        let len = || memo.account(|entries| entries.lock().unwrap().len());
        let ((first, built), fill) = capture_query_reads(&analyzer, || {
            derive(&memo, &analyzer, 1, read, |_| true).unwrap()
        });
        assert!(built);
        assert_eq!(first, 1);
        // #19639 PR C retains a shared detached read snapshot, whose bytes are
        // part of the receipt. Pin the per-fill weight and its multiples below.
        let expected = weight();
        assert!(expected > 0);
        assert_eq!(
            derive(&memo, &analyzer, 2, read, |_| true).unwrap(),
            (2, true)
        );
        assert_eq!(weight(), expected * 2);
        assert_eq!(len(), 2);
        let ((third, built), _) = capture_query_reads(&analyzer, || {
            derive(&memo, &analyzer, 3, read, |_| true).unwrap()
        });
        assert!(built);
        assert_eq!(third, 3);
        assert_eq!(len(), 2, "the window stays at its cap");
        assert_eq!(
            weight(),
            expected * 2,
            "evicting the oldest entry subtracts its receipt bytes"
        );
        let ((hit, built), replay) = capture_query_reads(&analyzer, || {
            derive(
                &memo,
                &analyzer,
                3,
                || -> Result<usize, std::convert::Infallible> {
                    panic!("a live window entry must not rebuild")
                },
                |_| true,
            )
            .unwrap()
        });
        assert_eq!(hit, 3);
        assert!(!built);
        assert_eq!(replay.keys(), fill.keys());
        // Touch 2 so the next fill evicts 3 and keeps the promoted entry.
        assert_eq!(
            derive(
                &memo,
                &analyzer,
                2,
                || -> Result<usize, std::convert::Infallible> {
                    panic!("the promoted entry must survive")
                },
                |_| true,
            )
            .unwrap(),
            (2, false)
        );
        let ((rebuilt, built), refill) = capture_query_reads(&analyzer, || {
            derive(&memo, &analyzer, 4, read, |_| true).unwrap()
        });
        assert!(built);
        assert_eq!(rebuilt, 4);
        assert_eq!(len(), 2);
        assert_eq!(weight(), expected * 2);
        assert_eq!(
            memo.account(|entries| {
                usize::from(!entries.lock().unwrap().values.contains_key(&3))
            }),
            1,
            "the unpromoted entry is the eviction victim"
        );
        let ((again, built), second) = capture_query_reads(&analyzer, || {
            derive(&memo, &analyzer, 1, read, |_| true).unwrap()
        });
        assert!(built, "an evicted key rebuilds");
        assert_eq!(again, 5);
        assert_eq!(second.keys(), refill.keys());
        assert_eq!(len(), 2);
        assert_eq!(weight(), expected * 2);
    }

    #[test]
    #[hardwon("#2445: correlated scope joins have no producing query read receipt")]
    fn correlated_scopes_refuse_capture_without_a_producing_receipt() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("example.py", "value = 1\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("example.py");
        let shared = Arc::new(Mutex::new(EnvironmentTraversalStore::default()));
        let mut cache = EnvironmentTraversalCache::with_shared_store(shared, true);
        let (_, fill) = capture_query_reads(workspace.analyzer(), || {
            cache.record_joined_scope(workspace.analyzer(), &file, 0);
        });
        let (scopes, hit) = capture_query_reads(workspace.analyzer(), || {
            cache.joined_scopes(workspace.analyzer(), &file)
        });
        assert_eq!(scopes, Some([0].into_iter().collect()));
        assert_eq!(fill.unattributed_reads(), 1);
        assert_eq!(hit.unattributed_reads(), 1);
    }

    #[test]
    #[hardwon("#2445: row-family sessions omitted the inputs of products reused by later captures")]
    fn shared_row_family_products_replay_inputs_into_later_captures() {
        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file(
                "example.py",
                "def identity(value):\n    return value\n\nresult = identity(1)\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("example.py");
        let environments = Arc::new(Mutex::new(EnvironmentTraversalStore::default()));
        let occurrences = Arc::new(Mutex::new(OccurrenceTraversalStore::default()));
        let filter = OccurrenceFilter {
            roles: vec![OccurrenceRole::ValueReference],
            ..Default::default()
        };
        let read = || {
            let mut environment =
                EnvironmentTraversalCache::with_shared_store(Arc::clone(&environments), false);
            let mut occurrence = OccurrenceTraversalCache::with_shared_store(
                OccurrenceDerivationOptions::IDENTITY_ONLY,
                Arc::clone(&occurrences),
                None,
            );
            let scopes = environment.environment_for(analyzer, &file);
            let rows = occurrence
                .rows_for_file(analyzer, &file, &filter, None)
                .expect("fixture occurrence derivation");
            let mut targets = rows.rows.clone();
            assert!(
                !targets.is_empty(),
                "the fixture must exercise target resolution"
            );
            assert!(occurrence.resolve_targets_for_rows(analyzer, &file, &mut targets, None));
            (scopes, rows, targets)
        };
        let (first, fill) = capture_query_reads(analyzer, read);
        let (second, hit) = capture_query_reads(analyzer, read);
        assert!(
            Arc::ptr_eq(&first.0, &second.0),
            "the environment must be reused"
        );
        assert!(
            Arc::ptr_eq(&first.1, &second.1),
            "the occurrences must be reused"
        );
        assert_eq!(format!("{:?}", first.2), format!("{:?}", second.2));
        assert_eq!(occurrences.lock().unwrap().stats(), (1, 1));
        let environment_stats = environments.lock().unwrap().stats();
        assert_eq!((environment_stats.0, environment_stats.1), (1, 1));
        let keys = hit.keys();
        assert!(
            !fill.keys().is_empty(),
            "the fixture must record actual inputs"
        );
        assert!(
            fill.keys().iter().all(|key| keys.contains(key)),
            "the later capture must inherit the fill's full receipt: {keys:?}"
        );
        assert!(hit.unattributed_reads() >= fill.unattributed_reads());
    }

    #[test]
    fn operational_occurrence_target_gap_is_not_reused_after_recovery() {
        use crate::structural::occurrence_rows::OccurrenceTarget;
        let project = InlineTestProject::with_language(Language::Php)
            .file(
                "example.php",
                "<?php namespace App; class Local {} function f(Local $x) {}",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("example.php");
        let filter = OccurrenceFilter {
            roles: vec![OccurrenceRole::TypeOperand],
            ..Default::default()
        };
        for options in [
            OccurrenceDerivationOptions::IDENTITY_ONLY,
            OccurrenceDerivationOptions::ROWS_ONLY,
        ] {
            let shared = Arc::new(Mutex::new(OccurrenceTraversalStore::default()));
            let query = || {
                let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
                let mut cache =
                    OccurrenceTraversalCache::with_shared_store(options, Arc::clone(&shared), None);
                let mut rows = cache
                    .rows_for_file(analyzer, &file, &filter, None)
                    .unwrap()
                    .rows
                    .clone();
                assert!(cache.resolve_targets_for_rows(analyzer, &file, &mut rows, None));
                rows.into_iter()
                    .find(|row| {
                        row.raw_spelling == "Local" && row.role == OccurrenceRole::TypeOperand
                    })
                    .expect("type reference must be visited")
            };
            let (first, hits) = brokk_bifrost_php_analysis::analyzer::usages::get_definition::php::with_incomplete_source_lookup(file.root(), "App.Local", true, query);
            assert!(hits > 0);
            assert!(
                matches!(first.target, OccurrenceTarget::Unresolved(_)),
                "{first:?}"
            );
            assert!(
                first
                    .resolution_incompleteness
                    .as_ref()
                    .and_then(|gap| gap.execution_cause())
                    .is_some()
            );
            let recovered = query();
            assert!(
                matches!(recovered.target, OccurrenceTarget::Resolved(_)),
                "{recovered:?}"
            );
        }
        let shared = Arc::new(Mutex::new(EnvironmentTraversalStore::default()));
        let traced_query = || {
            let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
            let mut cache =
                EnvironmentTraversalCache::with_shared_store(Arc::clone(&shared), false);
            let rows = cache.traced_occurrences_for(analyzer, &file, None).unwrap();
            rows.rows
                .iter()
                .find(|row| row.raw_spelling == "Local" && row.role == OccurrenceRole::TypeOperand)
                .unwrap()
                .clone()
        };
        let (first, hits) = brokk_bifrost_php_analysis::analyzer::usages::get_definition::php::with_incomplete_source_lookup(file.root(), "App.Local", true, traced_query);
        assert!(hits > 0);
        assert!(
            matches!(first.target, OccurrenceTarget::Unresolved(_)),
            "{first:?}"
        );
        let recovered = traced_query();
        assert!(
            matches!(recovered.target, OccurrenceTarget::Resolved(_)),
            "{recovered:?}"
        );
        let shared_content = Arc::new(Mutex::new(OccurrenceTraversalStore::default()));
        let content_query = || {
            let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
            let mut cache = OccurrenceTraversalCache::with_shared_store(
                OccurrenceDerivationOptions::IDENTITY_ONLY,
                Arc::clone(&shared_content),
                None,
            );
            let mut rows = cache
                .rows_for_file(analyzer, &file, &filter, None)
                .unwrap()
                .rows
                .clone();
            assert!(cache.resolve_targets_for_rows(analyzer, &file, &mut rows, None));
            rows.into_iter()
                .find(|row| row.raw_spelling == "Local" && row.role == OccurrenceRole::TypeOperand)
                .unwrap()
        };
        let (content, hits) = brokk_bifrost_php_analysis::analyzer::usages::get_definition::php::with_incomplete_source_lookup(file.root(), "App.Local", false, content_query);
        assert!(hits > 0);
        assert!(
            content
                .resolution_incompleteness
                .as_ref()
                .is_some_and(|gap| gap.execution_cause().is_none())
        );
        let reused = content_query();
        assert!(
            matches!(reused.target, OccurrenceTarget::Unresolved(_)),
            "{reused:?}"
        );
    }

    #[test]
    fn mixed_occurrence_batch_does_not_share_success_with_operational_receipt() {
        use crate::structural::occurrence_rows::OccurrenceTarget;
        let project = InlineTestProject::with_language(Language::Php)
            .file("example.php", "<?php namespace App; class Local {} class Good {} function f(Local $x, Good $y) {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("example.php");
        let shared = Arc::new(Mutex::new(OccurrenceTraversalStore::default()));
        let filter = OccurrenceFilter {
            roles: vec![OccurrenceRole::TypeOperand],
            ..Default::default()
        };
        let query = |only_good: bool| {
            let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
            let mut cache = OccurrenceTraversalCache::with_shared_store(
                OccurrenceDerivationOptions::IDENTITY_ONLY,
                Arc::clone(&shared),
                None,
            );
            let mut rows = cache
                .rows_for_file(analyzer, &file, &filter, None)
                .unwrap()
                .rows
                .clone();
            rows.retain(|row| {
                row.role == OccurrenceRole::TypeOperand
                    && (!only_good || row.raw_spelling == "Good")
            });
            let (ok, receipt) = capture_query_reads(analyzer, || {
                cache.resolve_targets_for_rows(analyzer, &file, &mut rows, None)
            });
            assert!(ok);
            (rows, receipt)
        };
        let ((first, first_receipt), hits) = brokk_bifrost_php_analysis::analyzer::usages::get_definition::php::with_incomplete_source_lookup(file.root(), "App.Local", true, || query(false));
        assert!(hits > 0);
        assert!(first_receipt.channels().bound_to_execution());
        assert!(
            first.iter().any(|row| row.raw_spelling == "Local"
                && matches!(row.target, OccurrenceTarget::Unresolved(_))),
            "{first:?}"
        );
        assert!(
            first.iter().any(|row| row.raw_spelling == "Good"
                && matches!(row.target, OccurrenceTarget::Resolved(_))),
            "{first:?}"
        );
        assert_eq!(shared.lock().unwrap().retained_targets(), 0);
        let (recovered, receipt) = query(true);
        assert_eq!(recovered.len(), 1);
        assert!(
            matches!(recovered[0].target, OccurrenceTarget::Resolved(_)),
            "{recovered:?}"
        );
        assert!(!receipt.channels().bound_to_execution(), "{receipt:?}");
        assert_eq!(shared.lock().unwrap().retained_targets(), 1);
    }

    #[test]
    fn occurrence_php_fault_hooks_are_serialized_and_isolated_by_workspace() {
        use crate::structural::occurrence_rows::OccurrenceTarget;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let source = "<?php namespace App; class Local {} function f(Local $x) {}";
        let first = InlineTestProject::with_language(Language::Php)
            .file("example.php", source)
            .build();
        let second = InlineTestProject::with_language(Language::Php)
            .file("example.php", source)
            .build();
        let first_workspace = first.workspace_analyzer(AnalyzerConfig::default());
        let second_workspace = second.workspace_analyzer(AnalyzerConfig::default());
        let first_file = first.file("example.php");
        let second_file = second.file("example.php");
        let active = AtomicUsize::new(0);
        let start = std::sync::Barrier::new(2);
        let query = |analyzer: &dyn crate::analyzer::IAnalyzer,
                     file: &crate::analyzer::ProjectFile| {
            let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
            let mut cache = OccurrenceTraversalCache::default();
            let filter = OccurrenceFilter {
                roles: vec![OccurrenceRole::TypeOperand],
                ..Default::default()
            };
            let mut rows = cache
                .rows_for_file(analyzer, file, &filter, None)
                .unwrap()
                .rows
                .clone();
            assert!(cache.resolve_targets_for_rows(analyzer, file, &mut rows, None));
            rows.into_iter()
                .find(|row| row.role == OccurrenceRole::TypeOperand && row.raw_spelling == "Local")
                .unwrap()
                .target
        };
        let run = |own: &crate::analyzer::WorkspaceAnalyzer,
                   own_file: &crate::analyzer::ProjectFile,
                   other: &crate::analyzer::WorkspaceAnalyzer,
                   other_file: &crate::analyzer::ProjectFile| {
            start.wait();
            let ((), hits) = brokk_bifrost_php_analysis::analyzer::usages::get_definition::php::with_incomplete_source_lookup(own_file.root(), "App.Local", true, || {
                    assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);
                    assert!(matches!(query(other.analyzer(), other_file), OccurrenceTarget::Resolved(_)));
                    assert!(matches!(query(own.analyzer(), own_file), OccurrenceTarget::Unresolved(_)));
                    assert_eq!(active.fetch_sub(1, Ordering::SeqCst), 1);
                });
            assert!(hits > 0);
        };
        std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                run(
                    &first_workspace,
                    &first_file,
                    &second_workspace,
                    &second_file,
                )
            });
            let b = scope.spawn(|| {
                run(
                    &second_workspace,
                    &second_file,
                    &first_workspace,
                    &first_file,
                )
            });
            a.join().unwrap();
            b.join().unwrap();
        });
    }
}

#[cfg(test)]
mod render_tests {
    use crate::analyzer::{AnalyzerConfig, Language, ReadKey, capture_query_reads};
    use crate::structural::search::tests::inline_project::InlineTestProject;
    use crate::structural::search::{DeclarationValue, PipelineRenderCache};
    use brokk_bifrost_test_macros::hardwon;

    fn prepare_rust_for_test(workspace: &crate::analyzer::WorkspaceAnalyzer) {
        let token = crate::cancellation::CancellationToken::new();
        let outcome = workspace
            .ensure_resolution_for_languages(&[crate::analyzer::Language::Rust], &token, &token)
            .unwrap();
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
    }

    #[test]
    #[hardwon(
        "#2445: witness captures shared rendering caches without replaying their retained source"
    )]
    fn render_cache_hits_name_the_exact_retained_source() {
        let source = "pub fn root() {}\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .with_git()
            .file("lib.rs", source)
            .build();
        let base = project.workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_for_test(&base);
        let file = project.file("lib.rs");
        let unit = base
            .analyzer()
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.terminal_name() == "root")
            .expect("fixture declaration");
        let range = base
            .analyzer()
            .ranges(&unit)
            .into_iter()
            .next()
            .expect("fixture range");
        let declaration = DeclarationValue::new(unit, range);
        let mut cache = PipelineRenderCache::default();
        cache.seal_source_loads();
        let (_, skipped) = capture_query_reads(base.analyzer(), || {
            for _ in 0..2 {
                assert!(
                    cache
                        .range_for_declaration(base.analyzer(), &declaration)
                        .is_none()
                );
            }
        });
        assert!(cache.sources.is_empty());
        assert!(cache.declaration_ranges.is_empty());
        assert!(skipped.keys().is_empty());
        assert_eq!(skipped.unattributed_reads(), 0);
        assert!(cache.retain_source_snapshot(&file, source));
        let blob = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        let key = ReadKey::file(
            Language::Rust,
            "lib.rs",
            blob,
            brokk_bifrost_core::gitblob::ParseVariant::Empty,
        );
        let (first_range, first) = capture_query_reads(base.analyzer(), || {
            assert_eq!(cache.source_snapshot(base.analyzer(), &file), Some(source));
            cache.range_for_declaration(base.analyzer(), &declaration)
        });
        let (second_range, second) = capture_query_reads(base.analyzer(), || {
            assert_eq!(cache.source_snapshot(base.analyzer(), &file), Some(source));
            cache.range_for_declaration(base.analyzer(), &declaration)
        });
        assert!(first_range.is_some());
        assert_eq!(second_range, first_range);
        assert_eq!(first.keys(), vec![key.clone()]);
        assert_eq!(second.keys(), first.keys());
        project
            .file("lib.rs")
            .write("// shifted\npub fn root() {}\n")
            .unwrap();
        let head = project.workspace_analyzer(AnalyzerConfig::default());
        let (_, retained) = capture_query_reads(head.analyzer(), || {
            assert_eq!(cache.source_snapshot(head.analyzer(), &file), Some(source));
        });
        assert_eq!(retained.keys(), vec![key]);
        assert_ne!(head.analyzer().indexed_blob_oid(&file), Some(blob));
        let empty = PipelineRenderCache::default();
        let (_, absent) = capture_query_reads(head.analyzer(), || {
            assert!(empty.source_snapshot(head.analyzer(), &file).is_none());
        });
        assert_eq!(absent.unattributed_reads(), 1);
    }
}
