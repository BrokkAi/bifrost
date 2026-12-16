use super::*;
use crate::analyzer::usages::common::{QueryMemoOwner, assert_memo_owner_conformance_for_test};

/// A shared compilation cache with room to admit every retained batch, so the
/// tests below observe reuse rather than an optional-memory refusal.
fn shared_call_target_cache(analyzer: &dyn crate::analyzer::IAnalyzer) -> CallTargetOutcomeCache {
    CallTargetOutcomeCache::for_policy_compilation(
        analyzer,
        ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
    )
    .expect("workspace identity")
}

pub fn concrete_call_binding_memo_completion() {
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Java,
        &[(
            "Main.java",
            "class Main { static void target(int value) {} }",
        )],
    );
    let analyzer = fixture.analyzer.analyzer();
    let unit = analyzer
        .search_definitions("target", false)
        .into_iter()
        .next()
        .expect("target declaration");
    assert_memo_owner_conformance_for_test(
        QueryMemoOwner::CallBinding,
        analyzer,
        CallBindingCache::default,
        |cache| {
            let answer = cache
                .formal_layout(analyzer, &unit, 1)
                .expect("formal layout");
            assert_eq!(answer.slots.len(), 1);
            answer
        },
        |cache| {
            if cache.formals.is_empty() {
                assert!(cache.formals.is_empty());
                assert!(cache.source_layouts.is_empty());
                assert!(cache.source_trees.is_empty());
                assert!(cache.python_receiver_is_class.is_empty());
                assert!(cache.call_targets.is_empty());
                assert!(cache.call_dispatch_sessions.is_empty());
                assert!(cache.call_dispatches.is_empty());
                false
            } else {
                assert_eq!(cache.formals.len(), 1);
                true
            }
        },
    );
}

pub fn call_target_entry_receipts_match_misses_in_both_fill_orders() {
    use crate::analyzer::QueryReadIncomplete;
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::usages::common::with_memo_fill_reason_for_test;

    let source = "class Main { static void first() {} static void second() {} static void run() { first(); second(); } }";
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Java,
        &[("Main.java", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "Main.java");
    let range = |name: &str| {
        let start = source.rfind(&format!("{name}()")).expect("call site");
        Range {
            start_byte: start,
            end_byte: start + name.len(),
            start_line: 0,
            end_line: 0,
        }
    };
    let ranges = [range("first"), range("second")];
    let gap = QueryReadIncomplete::SemanticEvidenceGap("first site gap".into());
    let capture = |cache: &mut CallBindingCache, index: usize, inject: bool| {
        let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        QueryReadReceipt::capture(analyzer, || {
            let mut call = || cache.resolved_call_target(analyzer, &file, ranges[index], None);
            if inject {
                with_memo_fill_reason_for_test(QueryMemoOwner::CallBinding, gap.clone(), call)
            } else {
                call()
            }
        })
    };
    let assert_receipt_eq = |left: &QueryReadReceipt, right: &QueryReadReceipt| {
        let mut left_keys = left.captured_keys();
        let mut right_keys = right.captured_keys();
        left_keys.sort();
        right_keys.sort();
        assert_eq!(left_keys, right_keys, "read and absence keys");
        assert_eq!(left.channels(), right.channels(), "completion channels");
        assert_eq!(left.incomplete_reasons(), right.incomplete_reasons());
        assert_eq!(
            left.completion_ownership_for_test(),
            right.completion_ownership_for_test()
        );
    };
    for order in [[0, 1], [1, 0]] {
        let mut cache = CallBindingCache::default();
        for index in order {
            let (miss, miss_receipt) = capture(&mut cache, index, index == 0);
            let (hit, hit_receipt) = capture(&mut cache, index, false);
            assert!(miss.is_some());
            assert_eq!(format!("{miss:?}"), format!("{hit:?}"));
            assert_receipt_eq(&miss_receipt, &hit_receipt);
            assert_eq!(miss_receipt.incomplete_reasons().contains(&gap), index == 0);
        }
        // Revisit both after all entries exist: neither may inherit the other.
        for index in [0, 1] {
            let (_, receipt) = capture(&mut cache, index, false);
            assert_eq!(receipt.incomplete_reasons().contains(&gap), index == 0);
        }
    }
}

pub fn selected_call_batch_uses_the_full_sorted_site_set() {
    use crate::analyzer::QueryReadIncomplete;
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::usages::common::with_memo_fill_reason_for_test;

    let source = "class Main { static void first() {} static void second() {} static void run() { first(); second(); } }";
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Java,
        &[("Main.java", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "Main.java");
    let range = |name: &str| {
        let start = source.rfind(&format!("{name}()")).expect("call site");
        Range {
            start_byte: start,
            end_byte: start + name.len(),
            start_line: 0,
            end_line: 0,
        }
    };
    let first = range("first");
    let second = range("second");
    let gap = QueryReadIncomplete::SemanticEvidenceGap("earlier target gap".into());
    let capture = |f: &mut dyn FnMut()| {
        let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        QueryReadReceipt::capture(analyzer, f).1
    };
    let read_site = |cache: &mut CallBindingCache, range, selected: &[Range]| {
        let batch = cache.selected_call_batch(&file, selected);
        capture(&mut || {
            assert!(
                cache
                    .resolved_selected_call_target(analyzer, &file, range, batch.as_ref(), None)
                    .is_some()
            );
        })
    };
    let assert_receipt_eq = |left: &QueryReadReceipt, right: &QueryReadReceipt| {
        let mut l = left.captured_keys();
        let mut r = right.captured_keys();
        l.sort();
        r.sort();
        assert_eq!(l, r, "batch read and absence keys");
        assert_eq!(
            left.channels(),
            right.channels(),
            "batch completion channels"
        );
        assert_eq!(left.incomplete_reasons(), right.incomplete_reasons());
        assert_eq!(
            left.completion_ownership_for_test(),
            right.completion_ownership_for_test()
        );
    };

    let mut cache = CallBindingCache::default();
    let earlier = capture(&mut || {
        with_memo_fill_reason_for_test(QueryMemoOwner::CallBinding, gap.clone(), || {
            assert!(
                cache
                    .resolved_call_target(analyzer, &file, first, None)
                    .is_some()
            );
        });
    });
    assert!(earlier.incomplete_reasons().contains(&gap));
    // Existing on-demand first must not be subtracted from the new batch.
    let batch = capture(&mut || {
        cache.prefetch_call_targets_in_file(analyzer, &file, [second, first], None)
    });
    assert!(!batch.incomplete_reasons().contains(&gap));
    let first_hit = read_site(&mut cache, first, &[first, second]);
    let second_hit = read_site(&mut cache, second, &[first, second]);
    assert!(!first_hit.incomplete_reasons().contains(&gap));
    assert!(!second_hit.incomplete_reasons().contains(&gap));
    assert_receipt_eq(&batch, &first_hit);
    assert_receipt_eq(&batch, &second_hit);
    let warm = capture(&mut || {
        cache.prefetch_call_targets_in_file(analyzer, &file, [first, second], None)
    });
    assert_receipt_eq(&batch, &warm);

    let mut other = CallBindingCache::default();
    let with_gap = capture(&mut || {
        with_memo_fill_reason_for_test(QueryMemoOwner::CallBinding, gap.clone(), || {
            other.prefetch_call_targets_in_file(analyzer, &file, [first, second], None);
        });
    });
    assert!(with_gap.incomplete_reasons().contains(&gap));
    let (scalar, scalar_receipt) = {
        let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        QueryReadReceipt::capture(analyzer, || {
            other.resolved_call_target(analyzer, &file, second, None)
        })
    };
    let (fresh, fresh_receipt) = {
        let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        QueryReadReceipt::capture(analyzer, || {
            CallBindingCache::default().resolved_call_target(analyzer, &file, second, None)
        })
    };
    assert_eq!(format!("{scalar:?}"), format!("{fresh:?}"));
    assert!(!scalar_receipt.incomplete_reasons().contains(&gap));
    assert_receipt_eq(&scalar_receipt, &fresh_receipt);
    assert!(
        read_site(&mut other, first, &[first, second])
            .incomplete_reasons()
            .contains(&gap)
    );
    assert!(
        read_site(&mut other, second, &[first, second])
            .incomplete_reasons()
            .contains(&gap)
    );
    // A different selected batch must not reuse the previous batch's receipt.
    let singleton =
        capture(&mut || other.prefetch_call_targets_in_file(analyzer, &file, [second], None));
    assert!(!singleton.incomplete_reasons().contains(&gap));
    assert!(
        !read_site(&mut other, second, &[second])
            .incomplete_reasons()
            .contains(&gap)
    );
}

pub fn growing_selected_batches_keep_only_one_batch_per_file() {
    let calls = "target(); ".repeat(24);
    let source = format!("fn target() {{}} fn run() {{ {calls} }}");
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("src/lib.rs", &source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let ranges = source
        .match_indices("target();")
        .map(|(start, _)| Range {
            start_byte: start,
            end_byte: start + "target".len(),
            start_line: 0,
            end_line: 0,
        })
        .collect::<Vec<_>>();
    assert_eq!(ranges.len(), 24);
    let shared = shared_call_target_cache(analyzer);
    let mut cache =
        CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
    let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
    for len in 1..=ranges.len() {
        cache.prefetch_call_targets_in_file(analyzer, &file, ranges[..len].iter().copied(), None);
        let entries = shared
            .get_batch(&file, &ranges[..len])
            .expect("batch published");
        assert_eq!(entries.len(), len);
        assert_eq!(cache.selected_call_targets.len(), len);
        assert!(
            shared.get_site(&file, ranges[0]).is_none(),
            "a selected batch never populates the scalar namespace"
        );
    }
    cache.prefetch_call_targets_in_file(analyzer, &file, ranges[..2].iter().copied(), None);
    let entries = shared.get_batch(&file, &ranges[..2]).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(cache.selected_call_targets.len(), 2);
}

pub fn prefetch_store_error_rolls_back_imported_batches() {
    use crate::analyzer::QueryReadIncomplete;
    use crate::analyzer::i_analyzer::QueryReadReceipt;

    let source = "fn target() {} fn run() { target(); }";
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("src/a.rs", source), ("src/b.rs", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file_a = ProjectFile::new(fixture.project_root(), "src/a.rs");
    let file_b = ProjectFile::new(fixture.project_root(), "src/b.rs");
    let start = source.rfind("target();").unwrap();
    let range = Range {
        start_byte: start,
        end_byte: start + 6,
        start_line: 0,
        end_line: 0,
    };
    let shared = shared_call_target_cache(analyzer);
    let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
    let mut seed =
        CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
    seed.prefetch_call_targets_in_file(analyzer, &file_a, [range], None);
    assert!(shared.get_batch(&file_a, &[range]).is_some());

    let mut cache =
        CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
    PREFETCH_HAND_BACK_FAILURE.with(|slot| assert!(!slot.replace(true)));
    let (result, receipt) = QueryReadReceipt::capture(analyzer, || {
        cache.prefetch_selected_call_targets(
            &fixture.analyzer,
            [(file_a.clone(), range), (file_b, range)],
            None,
        )
    });
    assert!(
        !PREFETCH_HAND_BACK_FAILURE.with(|slot| slot.replace(false)),
        "injection was not consumed"
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("injected prefetch handback failure")
    );
    assert!(
        receipt
            .incomplete_reasons()
            .iter()
            .any(|reason| matches!(reason, QueryReadIncomplete::StoreFailure(_)))
    );
    assert!(cache.call_targets.is_empty());
    assert!(cache.selected_call_targets.is_empty());
    assert!(cache.selected_call_batches.is_empty());
    assert!(shared.get_batch(&file_a, &[range]).is_none());
}

pub fn shared_call_targets_exclude_refused_receipts() {
    use crate::analyzer::usages::common::with_memo_fill_refusal_for_test;
    let source = "fn target() {} fn run() { target(); }";
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("src/lib.rs", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let start = source.rfind("target();").unwrap();
    let range = Range {
        start_byte: start,
        end_byte: start + 6,
        start_line: 0,
        end_line: 0,
    };
    let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);

    for batch in [true, false] {
        let shared = shared_call_target_cache(analyzer);
        let new_cache =
            || CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        let mut first = new_cache();
        with_memo_fill_refusal_for_test(QueryMemoOwner::CallBinding, || {
            if batch {
                first.prefetch_call_targets_in_file(analyzer, &file, [range], None);
            } else {
                assert!(
                    first
                        .resolved_call_target(analyzer, &file, range, None)
                        .is_some()
                );
            }
        });
        fn entries(
            cache: &CallBindingCache,
            batch: bool,
        ) -> &HashMap<(ProjectFile, Range), CallTargetEntry> {
            if batch {
                &cache.selected_call_targets
            } else {
                &cache.call_targets
            }
        }
        assert!(entries(&first, batch).contains_key(&(file.clone(), range)));
        // The two namespaces are distinct: a selected batch never publishes as
        // a scalar site and an on-demand site never publishes as a batch.
        let published = |shared: &CallTargetOutcomeCache| {
            if batch {
                shared.get_batch(&file, &[range]).is_some()
            } else {
                shared.get_site(&file, range).is_some()
            }
        };
        assert!(!published(&shared), "refused result escaped query");

        let mut second = new_cache();
        if batch {
            second.prefetch_call_targets_in_file(analyzer, &file, [range], None);
        } else {
            assert!(
                second
                    .resolved_call_target(analyzer, &file, range, None)
                    .is_some()
            );
        }
        let key = (file.clone(), range);
        let second_reads = &entries(&second, batch)[&key].target.reads;
        assert!(
            !Arc::ptr_eq(second_reads, &entries(&first, batch)[&key].target.reads),
            "second selector must recompute"
        );
        assert!(published(&shared), "admitted result must be shared");
        let mut third = new_cache();
        if batch {
            third.prefetch_call_targets_in_file(analyzer, &file, [range], None);
        } else {
            assert!(
                third
                    .resolved_call_target(analyzer, &file, range, None)
                    .is_some()
            );
        }
        assert!(
            Arc::ptr_eq(second_reads, &entries(&third, batch)[&key].target.reads),
            "admitted hit must use the shared receipt"
        );
    }
}

pub fn split_receipt_prefetch_does_not_publish_to_shared_batches() {
    let source = "fn target() {} fn run() { target(); }";
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("src/lib.rs", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let start = source.rfind("target();").unwrap();
    let range = Range {
        start_byte: start,
        end_byte: start + 6,
        start_line: 0,
        end_line: 0,
    };
    let shared = shared_call_target_cache(analyzer);
    let new_cache =
        || CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
    let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
    let mut split = new_cache();
    assert!(
        split
            .prefetch_selected_call_targets_with_receipts(
                &fixture.analyzer,
                [(file.clone(), range)],
                None
            )
            .is_some()
    );
    assert!(
        shared.get_batch(&file, &[range]).is_none(),
        "split results must remain query-local"
    );
    let mut ordinary = new_cache();
    ordinary.prefetch_call_targets_in_file(analyzer, &file, [range], None);
    let key = (file.clone(), range);
    assert!(shared.get_batch(&file, &[range]).is_some());
    assert!(!Arc::ptr_eq(
        &split.selected_call_targets[&key].target.reads,
        &ordinary.selected_call_targets[&key].target.reads
    ));
}

pub fn cpp_dispatch_chunk_receipts_are_order_independent() {
    use crate::analyzer::QueryReadIncomplete;
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::usages::common::with_memo_fill_reason_for_test;

    let source = format!(
        "int target() {{ return 1; }} int run() {{ {} return 0; }}",
        "target(); ".repeat(MAX_CPP_DISPATCH_PREFETCH_SITES + 1)
    );
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Cpp,
        &[("main.cpp", &source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "main.cpp");
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| provider.structural_facts(&file))
        .expect("C++ facts");
    let mut indexed = super::super::call_shape::call_site_ranges_in_file(&facts);
    let mut reports = super::super::call_shape::call_shapes_in_file(&facts, &file, usize::MAX)
        .into_iter()
        .map(|report| report.outcome.range)
        .collect::<Vec<_>>();
    indexed.sort();
    reports.sort();
    assert_eq!(
        indexed, reports,
        "span-only index matches call-shape site selection"
    );
    let ranges = source
        .match_indices("target();")
        .map(|(start, _)| Range {
            start_byte: start,
            end_byte: start + "target()".len(),
            start_line: 0,
            end_line: 0,
        })
        .collect::<Vec<_>>();
    assert_eq!(ranges.len(), MAX_CPP_DISPATCH_PREFETCH_SITES + 1);
    let sites = [ranges[0], *ranges.last().unwrap()];
    let gap = QueryReadIncomplete::SemanticEvidenceGap("first C++ chunk gap".into());
    let prep = || {
        let mut cache = CallBindingCache::default();
        let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        cache.resolved_external_call_dispatch(
            analyzer,
            &file,
            Range {
                start_byte: 0,
                end_byte: 0,
                start_line: 0,
                end_line: 0,
            },
            None,
        );
        cache
    };
    let capture = |cache: &mut CallBindingCache, site: usize, inject: bool| {
        let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        QueryReadReceipt::capture(analyzer, || {
            let mut lookup =
                || cache.resolved_external_call_dispatch(analyzer, &file, sites[site], None);
            if inject {
                with_memo_fill_reason_for_test(QueryMemoOwner::CallBinding, gap.clone(), lookup)
            } else {
                lookup()
            }
        })
    };
    let (_, good_alone) = capture(&mut prep(), 1, false);
    for order in [[0, 1], [1, 0]] {
        let mut cache = prep();
        for site in order {
            let (miss, receipt) = capture(&mut cache, site, site == 0);
            let (hit, hit_receipt) = capture(&mut cache, site, false);
            assert_eq!(format!("{miss:?}"), format!("{hit:?}"));
            assert_eq!(receipt.digest(), hit_receipt.digest());
            assert_eq!(receipt.channels(), hit_receipt.channels());
            assert_eq!(
                receipt.incomplete_reasons(),
                hit_receipt.incomplete_reasons()
            );
            assert_eq!(receipt.incomplete_reasons().contains(&gap), site == 0);
            if site == 1 {
                assert_eq!(receipt.digest(), good_alone.digest());
                assert_eq!(
                    receipt.incomplete_reasons(),
                    good_alone.incomplete_reasons()
                );
            }
        }
    }
}

pub fn cpp_failed_chunk_keeps_preparation_receipt() {
    use crate::analyzer::QueryReadIncomplete;
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::usages::common::with_memo_fill_reason_for_test;
    let source = "int target() { return 1; } int run() { target(); return 0; }";
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Cpp,
        &[("main.cpp", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "main.cpp");
    let start = source.rfind("target();").unwrap();
    let range = Range {
        start_byte: start,
        end_byte: start + "target()".len(),
        start_line: 0,
        end_line: 0,
    };
    let gap = QueryReadIncomplete::SemanticEvidenceGap("C++ preparation gap".into());
    let mut cache = CallBindingCache::default();
    CPP_CHUNK_FAILURE.with(|slot| assert!(!slot.replace(true)));
    let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
    let (_, receipt) = QueryReadReceipt::capture(analyzer, || {
        with_memo_fill_reason_for_test(QueryMemoOwner::CallBinding, gap.clone(), || {
            cache.resolved_external_call_dispatch(analyzer, &file, range, None)
        })
    });
    assert!(!CPP_CHUNK_FAILURE.with(|slot| slot.replace(false)));
    assert!(receipt.incomplete_reasons().contains(&gap));
    assert!(
        receipt
            .incomplete_reasons()
            .iter()
            .any(|reason| matches!(reason, QueryReadIncomplete::StoreFailure(_)))
    );
    assert!(cache.call_dispatch_sessions.is_empty());
}

/// A delivered selected answer suppresses fallback even if its receipt rolls
/// back; invalid source/ranges still run the serial fallback.
pub fn provider_answer_does_not_repeat_unretained_batch() {
    rayon::ThreadPoolBuilder::new().num_threads(2).build().unwrap().install(|| {
    use std::sync::atomic::{AtomicU64, Ordering};
    let source = "fn target() {} fn run() { target(); }";
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("Cargo.toml", "[package]\nname = \"prefetch_test\"\nversion = \"0.0.0\"\nedition = \"2021\"\n"), ("src/lib.rs", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let start = source.rfind("target();").unwrap();
    let range = Range { start_byte: start, end_byte: start + 6, start_line: 0, end_line: 0 };
    for mode in [PrefetchTestAnswer::OperationalStop, PrefetchTestAnswer::UnavailableSource, PrefetchTestAnswer::TruncatedTargets] {
        let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        let mut cache = CallBindingCache::default();
        let probe = Arc::new(AtomicU64::new(0));
        cache.set_target_lookup_probe_for_test(Some(Arc::clone(&probe)));
        PREFETCH_TEST_ANSWER.with(|slot| assert_eq!(slot.replace(mode), PrefetchTestAnswer::PassThrough));
        let result = cache.prefetch_missing_selected_call_targets(&fixture.analyzer, [(file.clone(), range)], None);
        assert_eq!(PREFETCH_TEST_ANSWER.with(|slot| slot.replace(PrefetchTestAnswer::PassThrough)), PrefetchTestAnswer::PassThrough, "provider must return an answer for mode {mode:?}");
        result.unwrap();
        assert_eq!(probe.load(Ordering::Relaxed), 1, "mode={mode:?}: one worker or fallback resolution only");
        if mode == PrefetchTestAnswer::OperationalStop {
            assert!(cache.selected_call_batch(&file, &[range]).is_none(), "operational receipt must not be retained");
        } else {
            assert!(cache.selected_call_batch(&file, &[range]).is_some(), "invalid provider answer must retain the serial fallback batch: {mode:?}");
        }
    }
    });
}
