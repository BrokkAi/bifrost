#[cfg(test)]
mod tests {

    use std::sync::Arc;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::SnapshotWorkspaceUsageGraphCache;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

    use brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentity;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphCacheAcquisition;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphCacheBuildOutcome;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphCacheKey;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphCacheLifecycle;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphKind;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::WorkspaceUsageGraphProducer;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageRankingGraph;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::ready_graph;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageRankingNode;

    use brokk_bifrost_core::hash::HashMap;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;

    fn key_with_kind(
        content_seed: u64,
        kind: WorkspaceUsageGraphKind,
        ecosystem: UsageEcosystem,
    ) -> WorkspaceUsageGraphCacheKey {
        WorkspaceUsageGraphCacheKey::new(
            kind,
            [ecosystem],
            WorkspaceContentIdentity::for_test(content_seed),
        )
    }

    fn key(content_seed: u64) -> WorkspaceUsageGraphCacheKey {
        key_with_kind(
            content_seed,
            WorkspaceUsageGraphKind::Exact,
            UsageEcosystem::Rust,
        )
    }

    fn selected_key(content_seed: u64) -> WorkspaceUsageGraphCacheKey {
        WorkspaceUsageGraphCacheKey::new_with_producer(
            WorkspaceUsageGraphProducer::SelectedCanonical,
            WorkspaceUsageGraphKind::Exact,
            [UsageEcosystem::Jvm],
            WorkspaceContentIdentity::for_test(content_seed),
        )
    }

    fn incumbent_jvm_key(content_seed: u64) -> WorkspaceUsageGraphCacheKey {
        key_with_kind(
            content_seed,
            WorkspaceUsageGraphKind::Exact,
            UsageEcosystem::Jvm,
        )
    }

    fn empty_graph() -> WorkspaceUsageRankingGraph {
        WorkspaceUsageRankingGraph {
            completion: None,
            completeness: brokk_bifrost_analysis::analyzer::i_analyzer::DeclarationInventoryCompleteness::default(),
            nodes: Vec::<WorkspaceUsageRankingNode>::new(),
            edges: Vec::new(),
            node_indices_by_file: HashMap::default(),
            resolved_ecosystems: Vec::new(),
        }
    }

    #[test]
    #[hardwon(
        "#1317: A completed usage graph is reused by the exact warm key without a second build"
    )]
    fn issue_1304_complete_usage_graph_is_reused_warm() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let builds = AtomicUsize::new(0);
        let cancellation = CancellationToken::default();

        let (first, first_lifecycle) = ready_graph(cache.acquire(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || {
                builds.fetch_add(1, Ordering::SeqCst);
                WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph())
            },
            || true,
        ));
        let (second, second_lifecycle) = ready_graph(cache.acquire(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || panic!("warm acquisition must not rebuild"),
            || true,
        ));

        assert_eq!(WorkspaceUsageGraphCacheLifecycle::Built, first_lifecycle);
        assert_eq!(WorkspaceUsageGraphCacheLifecycle::Hit, second_lifecycle);
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(1, builds.load(Ordering::SeqCst));
        assert_eq!(1, cache.len_for_test());
    }

    #[test]
    fn incomplete_usage_graph_is_returned_but_never_cached() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let builds = AtomicUsize::new(0);
        let cancellation = CancellationToken::default();

        for _ in 0..2 {
            let acquisition = cache.acquire(
                &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
                key(91),
                &cancellation,
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    WorkspaceUsageGraphCacheBuildOutcome::Incomplete(empty_graph())
                },
                || true,
            );
            assert!(matches!(
                acquisition,
                WorkspaceUsageGraphCacheAcquisition::Incomplete(_)
            ));
        }

        assert_eq!(2, builds.load(Ordering::SeqCst));
        assert_eq!(0, cache.len_for_test());
    }

    #[test]
    #[hardwon("#1317: Cancellation does not publish a graph, and a later request can build it")]
    fn issue_1304_cancelled_usage_graph_is_not_published() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();

        let cancelled = cache.acquire(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || WorkspaceUsageGraphCacheBuildOutcome::Cancelled,
            || true,
        );
        assert!(matches!(
            cancelled,
            WorkspaceUsageGraphCacheAcquisition::Cancelled
        ));
        assert_eq!(0, cache.len_for_test());

        let (_, lifecycle) = ready_graph(cache.acquire(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
            || true,
        ));
        assert_eq!(WorkspaceUsageGraphCacheLifecycle::Built, lifecycle);
    }

    #[test]
    fn issue_1304_workspace_content_is_part_of_usage_graph_identity() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();
        let builds = AtomicUsize::new(0);

        for content_seed in [1, 2] {
            let (_, lifecycle) = ready_graph(cache.acquire(
                &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
                key(content_seed),
                &cancellation,
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph())
                },
                || true,
            ));
            assert_eq!(WorkspaceUsageGraphCacheLifecycle::Built, lifecycle);
        }

        assert_eq!(2, builds.load(Ordering::SeqCst));
        assert_eq!(2, cache.len_for_test());
    }

    #[test]
    fn file_and_exact_graphs_have_separate_cache_entries() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();

        for kind in [
            WorkspaceUsageGraphKind::File,
            WorkspaceUsageGraphKind::Exact,
        ] {
            let (_, lifecycle) = ready_graph(cache.acquire(
                &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
                key_with_kind(1, kind, UsageEcosystem::Rust),
                &cancellation,
                || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
                || true,
            ));
            assert_eq!(WorkspaceUsageGraphCacheLifecycle::Built, lifecycle);
        }

        assert_eq!(2, cache.len_for_test());
    }

    #[test]
    fn incumbent_and_selected_producers_cannot_cross_hit() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();
        let builds = AtomicUsize::new(0);

        for key in [incumbent_jvm_key(1), selected_key(1)] {
            let (_, lifecycle) = ready_graph(cache.acquire(
                &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
                key,
                &cancellation,
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph())
                },
                || true,
            ));
            assert_eq!(WorkspaceUsageGraphCacheLifecycle::Built, lifecycle);
        }

        assert_eq!(2, builds.load(Ordering::SeqCst));
        assert_eq!(2, cache.len_for_test());
    }

    #[test]
    fn stale_and_failed_selected_builds_publish_nothing_and_retry() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();

        let stale = cache.acquire(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            selected_key(1),
            &cancellation,
            || WorkspaceUsageGraphCacheBuildOutcome::Stale,
            || true,
        );
        assert!(matches!(stale, WorkspaceUsageGraphCacheAcquisition::Stale));
        assert_eq!(0, cache.len_for_test());

        let failed: Result<WorkspaceUsageGraphCacheAcquisition, &str> = cache.acquire_fallible(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            selected_key(1),
            &cancellation,
            || Err("selected graph build failed"),
            || true,
        );
        assert!(matches!(failed, Err("selected graph build failed")));
        assert_eq!(0, cache.len_for_test());

        let (_, lifecycle) = ready_graph(cache.acquire(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            selected_key(1),
            &cancellation,
            || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
            || true,
        ));
        assert_eq!(WorkspaceUsageGraphCacheLifecycle::Built, lifecycle);
        assert_eq!(1, cache.len_for_test());
    }

    #[test]
    fn cancellation_outranks_a_simultaneous_build_error_and_retry_is_fresh() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();

        let cancelled: Result<WorkspaceUsageGraphCacheAcquisition, &str> = cache.acquire_fallible(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            selected_key(7),
            &cancellation,
            || {
                cancellation.cancel();
                Err("error raced cancellation")
            },
            || true,
        );
        assert!(matches!(
            cancelled,
            Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled)
        ));
        assert_eq!(0, cache.len_for_test());

        let (_, lifecycle) = ready_graph(cache.acquire(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            selected_key(7),
            &CancellationToken::default(),
            || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
            || true,
        ));
        assert_eq!(WorkspaceUsageGraphCacheLifecycle::Built, lifecycle);
        assert_eq!(1, cache.len_for_test());
    }

    #[test]
    fn issue_1304_content_change_during_build_prevents_publication() {
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();

        let acquisition = cache.acquire(
            &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
            key(1),
            &cancellation,
            || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
            || false,
        );

        assert!(matches!(
            acquisition,
            WorkspaceUsageGraphCacheAcquisition::Stale
        ));
        assert_eq!(0, cache.len_for_test());
    }

    #[test]
    #[hardwon("#1317: Concurrent usage ranking requests share one in-flight build")]
    fn issue_1304_concurrent_usage_graph_requests_are_single_flight() {
        let cache = Arc::new(SnapshotWorkspaceUsageGraphCache::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let leader_cache = Arc::clone(&cache);
        let leader_builds = Arc::clone(&builds);
        let leader = thread::spawn(move || {
            ready_graph(leader_cache.acquire(
                &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
                key(1),
                &CancellationToken::default(),
                || {
                    leader_builds.fetch_add(1, Ordering::SeqCst);
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph())
                },
                || true,
            ))
            .0
        });
        started_rx.recv().unwrap();

        let follower_cache = Arc::clone(&cache);
        let follower = thread::spawn(move || {
            ready_graph(follower_cache.acquire(
                &brokk_bifrost_analysis::analyzer::MultiAnalyzer::default(),
                key(1),
                &CancellationToken::default(),
                || panic!("same-key follower must not build"),
                || true,
            ))
            .0
        });
        brokk_bifrost_core::test_support::wait_for_nonzero_count(
            || cache.waiting_count_for_test(&key(1)),
            "same-key request did not enter the single-flight wait",
        );
        assert_eq!(1, cache.waiting_count_for_test(&key(1)));
        release_tx.send(()).unwrap();

        let leader_graph = leader.join().unwrap();
        let follower_graph = follower.join().unwrap();
        assert!(Arc::ptr_eq(&leader_graph, &follower_graph));
        assert_eq!(1, builds.load(Ordering::SeqCst));
    }
    #[test]
    #[hardwon(
        "#21964: a partial zero-row declaration inventory was reported complete on a graph cache hit"
    )]
    fn partial_zero_row_graph_replays_inventory_gap() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, ProjectFile};
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();
        let root = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(root.path(), "broken.cpp");
        let reason = declaration_inventory_gap(&file);
        {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let (_, lifecycle) = ready_graph(cache.acquire(
                &analyzer,
                key(1000),
                &cancellation,
                || {
                    let mut graph = empty_graph();
                    graph.completeness.partial_files.push(file.clone());
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                },
                || true,
            ));
            assert_eq!(lifecycle, WorkspaceUsageGraphCacheLifecycle::Built);
            assert_eq!(scope.read_completion().unwrap_err(), reason);
        }
        {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let (graph, lifecycle) = ready_graph(cache.acquire(
                &analyzer,
                key(1000),
                &cancellation,
                || panic!("must hit"),
                || true,
            ));
            assert_eq!(lifecycle, WorkspaceUsageGraphCacheLifecycle::Hit);
            assert_eq!(graph.completeness.partial_files, vec![file]);
            assert_eq!(scope.read_completion().unwrap_err(), reason);
        }
    }

    #[test]
    #[hardwon(
        "#21964: graph cache hit named a different partial file than the build (path vs answer order)"
    )]
    fn partial_inventory_completion_is_identical_on_build_and_hit() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, ProjectFile};
        let temp = tempfile::tempdir().unwrap();
        let a = ProjectFile::new(temp.path(), "a.go");
        let nested = ProjectFile::new(temp.path(), "a/b.go");
        for reverse in [false, true] {
            for raw in 0..3 {
                let files = if reverse {
                    vec![nested.clone(), a.clone()]
                } else {
                    vec![a.clone(), nested.clone()]
                };
                let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
                let cache = SnapshotWorkspaceUsageGraphCache::default();
                let run = |build: bool| {
                    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                    let (_, lifecycle) = ready_graph(cache.acquire(
                        &analyzer,
                        key(1010),
                        &CancellationToken::default(),
                        || {
                            assert!(build, "warm acquisition must hit");
                            for file in files.iter().take(raw) {
                                analyzer.record_query_incomplete(declaration_inventory_gap(file));
                            }
                            let mut graph = empty_graph();
                            graph.completeness.partial_files = files.clone();
                            WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                        },
                        || true,
                    ));
                    assert_eq!(
                        lifecycle,
                        if build {
                            WorkspaceUsageGraphCacheLifecycle::Built
                        } else {
                            WorkspaceUsageGraphCacheLifecycle::Hit
                        }
                    );
                    (
                        scope.read_completion(),
                        scope.captured_read_incompleteness(),
                    )
                };
                assert_eq!(run(true), run(false), "reverse={reverse} raw={raw}");
            }
        }
    }

    #[test]
    #[hardwon("#21964: a stale or cancelled graph hit still recorded its inventory gap")]
    fn discarded_hit_and_fill_do_not_publish_stable_causes() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, ProjectFile, QueryReadIncomplete,
        };
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "partial.go");
        for hit in [false, true] {
            for cancel in [false, true] {
                for extra in [false, true] {
                    let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
                    let cache = SnapshotWorkspaceUsageGraphCache::default();
                    if hit {
                        let _scope = AnalyzerQueryScope::new(&analyzer);
                        ready_graph(cache.acquire(
                            &analyzer,
                            key(1011),
                            &CancellationToken::default(),
                            || {
                                let mut graph = empty_graph();
                                graph.completeness.partial_files.push(file.clone());
                                WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                            },
                            || true,
                        ));
                    }
                    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                    let cancellation = CancellationToken::default();
                    let checks = AtomicUsize::new(0);
                    let acquisition = cache.acquire(
                        &analyzer,
                        key(1011),
                        &cancellation,
                        || {
                            analyzer.record_query_incomplete(declaration_inventory_gap(&file));
                            if extra {
                                analyzer.record_query_incomplete(
                                    QueryReadIncomplete::SemanticEvidenceGap("extra".into()),
                                );
                            }
                            let mut graph = empty_graph();
                            graph.completeness.partial_files.push(file.clone());
                            WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                        },
                        || {
                            if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                                return true;
                            }
                            if cancel {
                                cancellation.cancel();
                                true
                            } else {
                                false
                            }
                        },
                    );
                    assert!(
                        matches!(acquisition, WorkspaceUsageGraphCacheAcquisition::Cancelled)
                            == cancel
                    );
                    if !cancel {
                        assert!(matches!(
                            acquisition,
                            WorkspaceUsageGraphCacheAcquisition::Stale
                        ));
                    }
                    assert!(
                        scope.captured_read_incompleteness().is_empty(),
                        "hit={hit} cancel={cancel} extra={extra}"
                    );
                    ready_graph(cache.acquire(
                        &analyzer,
                        key(1012),
                        &CancellationToken::default(),
                        || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
                        || true,
                    ));
                    assert_eq!(scope.read_completion(), Ok(()));
                }
            }
        }
    }

    #[test]
    #[hardwon("#21964: discarded uncached graphs leaked stable causes or hid operational failures")]
    fn uncached_graph_stages_completion_and_preserves_store_failures() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::store::StoreError;
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::acquire_uncached_graph_fallible;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, ProjectFile, QueryReadIncomplete,
        };
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "partial.go");
        let extra = QueryReadIncomplete::SemanticEvidenceGap("uncached extra".into());
        for (cancel, store_failure) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let token = CancellationToken::default();
            let acquisition = acquire_uncached_graph_fallible(
                &analyzer,
                WorkspaceUsageGraphKind::Exact,
                &token,
                || {
                    analyzer.record_query_incomplete(declaration_inventory_gap(&file));
                    analyzer.record_query_incomplete(extra.clone());
                    if store_failure {
                        analyzer.record_query_failure(StoreError::new("graph store failure"));
                    }
                    if cancel {
                        token.cancel();
                    }
                    let mut graph = empty_graph();
                    graph.completeness.partial_files.push(file.clone());
                    Ok::<_, std::convert::Infallible>(
                        WorkspaceUsageGraphCacheBuildOutcome::Complete(graph),
                    )
                },
                || true,
            )
            .unwrap();
            if cancel {
                assert!(matches!(
                    acquisition,
                    WorkspaceUsageGraphCacheAcquisition::Cancelled
                ));
                assert!(
                    !scope
                        .captured_read_incompleteness()
                        .contains(&declaration_inventory_gap(&file))
                );
                assert!(!scope.captured_read_incompleteness().contains(&extra));
            } else {
                assert!(matches!(
                    acquisition,
                    WorkspaceUsageGraphCacheAcquisition::Ready { .. }
                ));
                assert!(
                    scope
                        .captured_read_incompleteness()
                        .contains(&declaration_inventory_gap(&file))
                );
                assert!(scope.captured_read_incompleteness().contains(&extra));
            }
            if store_failure {
                assert!(scope.store_error().is_some());
                assert!(
                    scope
                        .captured_read_incompleteness()
                        .iter()
                        .any(|reason| matches!(reason, QueryReadIncomplete::StoreFailure(_)))
                );
            }
        }
        // A stale attempt forwards the operational store error but not its discarded gap.
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let acquisition = acquire_uncached_graph_fallible(
            &analyzer,
            WorkspaceUsageGraphKind::Exact,
            &CancellationToken::default(),
            || {
                analyzer.record_query_incomplete(declaration_inventory_gap(&file));
                analyzer.record_query_incomplete(extra.clone());
                analyzer.record_query_failure(StoreError::new("stale graph store failure"));
                Ok::<_, std::convert::Infallible>(WorkspaceUsageGraphCacheBuildOutcome::Stale)
            },
            || true,
        )
        .unwrap();
        assert!(matches!(
            acquisition,
            WorkspaceUsageGraphCacheAcquisition::Stale
        ));
        assert!(scope.store_error().is_some());
        assert!(!scope.captured_read_incompleteness().contains(&extra));
        assert!(
            !scope
                .captured_read_incompleteness()
                .contains(&declaration_inventory_gap(&file))
        );
        ready_graph(
            acquire_uncached_graph_fallible(
                &analyzer,
                WorkspaceUsageGraphKind::Exact,
                &CancellationToken::default(),
                || {
                    Ok::<_, std::convert::Infallible>(
                        WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
                    )
                },
                || true,
            )
            .unwrap(),
        );
        assert!(scope.store_error().is_some());
    }

    #[test]
    #[hardwon("#21964: uncached graph cancellation must outrank a simultaneous builder error")]
    fn uncached_cancellation_outranks_builder_error() {
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::acquire_uncached_graph_fallible;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete,
        };
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let token = CancellationToken::default();
        let result = acquire_uncached_graph_fallible(
            &analyzer,
            WorkspaceUsageGraphKind::Exact,
            &token,
            || {
                analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "discarded".into(),
                ));
                token.cancel();
                Err::<WorkspaceUsageGraphCacheBuildOutcome, _>("builder failed")
            },
            || true,
        );
        assert!(matches!(
            result,
            Ok(WorkspaceUsageGraphCacheAcquisition::Cancelled)
        ));
        assert!(scope.captured_read_incompleteness().is_empty());
    }

    #[test]
    #[hardwon("#21964: uncached graph completion must not escape after the final generation check")]
    fn uncached_stale_generation_discards_staged_gap() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::acquire_uncached_graph_fallible;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, ProjectFile};
        let root = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(root.path(), "partial.go");
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let result = acquire_uncached_graph_fallible(
            &analyzer,
            WorkspaceUsageGraphKind::Exact,
            &CancellationToken::default(),
            || {
                analyzer.record_query_incomplete(declaration_inventory_gap(&file));
                let mut graph = empty_graph();
                graph.completeness.partial_files.push(file.clone());
                Ok::<_, std::convert::Infallible>(WorkspaceUsageGraphCacheBuildOutcome::Complete(
                    graph,
                ))
            },
            || false,
        )
        .unwrap();
        assert!(matches!(result, WorkspaceUsageGraphCacheAcquisition::Stale));
        assert!(scope.captured_read_incompleteness().is_empty());
        ready_graph(
            acquire_uncached_graph_fallible(
                &analyzer,
                WorkspaceUsageGraphKind::Exact,
                &CancellationToken::default(),
                || {
                    Ok::<_, std::convert::Infallible>(
                        WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
                    )
                },
                || true,
            )
            .unwrap(),
        );
        assert_eq!(scope.read_completion(), Ok(()));
    }

    #[test]
    #[hardwon("#21964: returned incomplete graphs must still report their staged inventory")]
    fn returned_incomplete_graph_delivers_its_completion() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph_cache::acquire_uncached_graph_fallible;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, ProjectFile};
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "partial.go");
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        for cached in [false, true] {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let build = || {
                let mut graph = empty_graph();
                graph.completeness.partial_files.push(file.clone());
                WorkspaceUsageGraphCacheBuildOutcome::Incomplete(graph)
            };
            let acquisition = if cached {
                SnapshotWorkspaceUsageGraphCache::default().acquire(
                    &analyzer,
                    key(1019),
                    &CancellationToken::default(),
                    build,
                    || true,
                )
            } else {
                acquire_uncached_graph_fallible(
                    &analyzer,
                    WorkspaceUsageGraphKind::Exact,
                    &CancellationToken::default(),
                    || Ok::<_, std::convert::Infallible>(build()),
                    || true,
                )
                .unwrap()
            };
            assert!(matches!(
                acquisition,
                WorkspaceUsageGraphCacheAcquisition::Incomplete(_)
            ));
            assert_eq!(
                scope.read_completion().unwrap_err(),
                declaration_inventory_gap(&file)
            );
        }
    }

    #[test]
    #[hardwon(
        "#21964: a stale or cancelled refused graph must forward store failures without leaking its inventory"
    )]
    fn refused_graph_rechecks_preserve_operational_failures() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::store::StoreError;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, ProjectFile};
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "partial.go");
        for cancel in [false, true] {
            let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let cache = SnapshotWorkspaceUsageGraphCache::default();
            let token = CancellationToken::default();
            let checks = AtomicUsize::new(0);
            let result = cache.acquire(
                &analyzer,
                key(1017),
                &token,
                || {
                    analyzer.record_query_incomplete(declaration_inventory_gap(&file));
                    analyzer.record_query_failure(StoreError::new("refused graph store failure"));
                    let mut graph = empty_graph();
                    graph.completeness.partial_files.push(file.clone());
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                },
                || {
                    if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                        return true;
                    }
                    if cancel {
                        token.cancel();
                        true
                    } else {
                        false
                    }
                },
            );
            if cancel {
                assert!(matches!(
                    result,
                    WorkspaceUsageGraphCacheAcquisition::Cancelled
                ));
            } else {
                assert!(matches!(result, WorkspaceUsageGraphCacheAcquisition::Stale));
            }
            assert!(scope.store_error().is_some());
            assert!(
                !scope
                    .captured_read_incompleteness()
                    .contains(&declaration_inventory_gap(&file))
            );
            ready_graph(cache.acquire(
                &analyzer,
                key(1018),
                &CancellationToken::default(),
                || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
                || true,
            ));
            assert!(scope.store_error().is_some());
        }
    }

    #[test]
    #[hardwon("#21964: a worker's partial graph completion escaped before delivery")]
    fn discarded_graph_suppresses_worker_inventory_gap() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, ProjectFile};
        use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "worker.go");
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let checks = AtomicUsize::new(0);
        let acquisition = cache.acquire(
            &analyzer,
            key(1015),
            &CancellationToken::default(),
            || {
                let context = CarriedContext::current();
                thread::scope(|threads| {
                    threads
                        .spawn(|| {
                            context.run(|| {
                                analyzer.record_query_incomplete(declaration_inventory_gap(&file))
                            })
                        })
                        .join()
                        .unwrap();
                });
                let mut graph = empty_graph();
                graph.completeness.partial_files.push(file.clone());
                WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
            },
            || checks.fetch_add(1, Ordering::SeqCst) == 0,
        );
        assert!(matches!(
            acquisition,
            WorkspaceUsageGraphCacheAcquisition::Stale
        ));
        assert!(scope.captured_read_incompleteness().is_empty());
        ready_graph(cache.acquire(
            &analyzer,
            key(1016),
            &CancellationToken::default(),
            || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
            || true,
        ));
        assert_eq!(scope.read_completion(), Ok(()));
    }

    #[test]
    #[hardwon("#21964: a request-private graph was returned after its content became stale")]
    fn refused_graph_rechecks_content_after_admission() {
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete,
        };
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let checks = AtomicUsize::new(0);
        let acquisition = cache.acquire(
            &analyzer,
            key(1005),
            &CancellationToken::default(),
            || {
                analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "extra graph gap".into(),
                ));
                WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph())
            },
            || checks.fetch_add(1, Ordering::SeqCst) == 0,
        );
        assert!(matches!(
            acquisition,
            WorkspaceUsageGraphCacheAcquisition::Stale
        ));
        assert_eq!(checks.load(Ordering::SeqCst), 2);
    }

    #[test]
    #[hardwon("#21964: a request-private graph was returned after its deadline expired")]
    fn refused_graph_rechecks_cancellation_after_admission() {
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete,
        };
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let checks = AtomicUsize::new(0);
        let cancellation = CancellationToken::default();
        let acquisition = cache.acquire(
            &analyzer,
            key(1006),
            &cancellation,
            || {
                analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                    "extra graph gap".into(),
                ));
                WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph())
            },
            || {
                if checks.fetch_add(1, Ordering::SeqCst) == 1 {
                    cancellation.cancel();
                }
                true
            },
        );
        assert!(matches!(
            acquisition,
            WorkspaceUsageGraphCacheAcquisition::Cancelled
        ));
        assert_eq!(checks.load(Ordering::SeqCst), 2);
    }

    #[test]
    #[hardwon("#21964: a refused request-private graph bypassed the owner budget")]
    fn refused_graph_under_tiny_budget_is_rebuilt() {
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete,
        };
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let cache = SnapshotWorkspaceUsageGraphCache::with_test_capacity(1);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let builds = AtomicUsize::new(0);
        let gap = QueryReadIncomplete::SemanticEvidenceGap("extra graph gap".into());
        let temp = tempfile::tempdir().unwrap();
        let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(temp.path(), "healthy.cpp");
        for _ in 0..2 {
            let (graph, lifecycle) = ready_graph(cache.acquire(
                &analyzer,
                key(1004),
                &CancellationToken::default(),
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    analyzer.record_query_incomplete(gap.clone());
                    let mut graph = empty_graph();
                    graph.nodes.push(WorkspaceUsageRankingNode {
                        primary_file: file.clone(),
                        seed_files: vec![file.clone()],
                        incomplete: false,
                        contains_tests: Some(false),
                    });
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                },
                || true,
            ));
            assert_eq!(lifecycle, WorkspaceUsageGraphCacheLifecycle::Uncached);
            assert_eq!(graph.nodes[0].primary_file, file);
        }
        assert_eq!(builds.load(Ordering::SeqCst), 2);
        assert_eq!(scope.read_completion().unwrap_err(), gap);
    }

    #[test]
    #[hardwon("#21964: graph cache dropped non-inventory completion effects on reuse")]
    fn extra_gap_is_rebuilt_in_each_acquisition() {
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete,
        };
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let cancellation = CancellationToken::default();
        let builds = AtomicUsize::new(0);
        let gap = QueryReadIncomplete::SemanticEvidenceGap("extra graph gap".into());
        let temp = tempfile::tempdir().unwrap();
        let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(temp.path(), "healthy.cpp");
        let positive_graph = || {
            let mut graph = empty_graph();
            graph.nodes.push(WorkspaceUsageRankingNode {
                primary_file: file.clone(),
                seed_files: vec![file.clone()],
                incomplete: false,
                contains_tests: Some(false),
            });
            graph.node_indices_by_file.insert(file.clone(), vec![0]);
            graph
        };
        {
            let scope = AnalyzerQueryScope::new(&analyzer);
            for _ in 0..2 {
                let (graph, lifecycle) = ready_graph(cache.acquire(
                    &analyzer,
                    key(1001),
                    &cancellation,
                    || {
                        builds.fetch_add(1, Ordering::SeqCst);
                        analyzer.record_query_incomplete(gap.clone());
                        WorkspaceUsageGraphCacheBuildOutcome::Complete(positive_graph())
                    },
                    || true,
                ));
                assert_eq!(lifecycle, WorkspaceUsageGraphCacheLifecycle::Uncached);
                assert_eq!(graph.nodes[0].primary_file, file);
            }
            assert_eq!(scope.read_completion().unwrap_err(), gap);
            assert_eq!(builds.load(Ordering::SeqCst), 2);
        }
        assert_eq!(cache.len_for_test(), 0);
        {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let (graph, lifecycle) = ready_graph(cache.acquire(
                &analyzer,
                key(1001),
                &cancellation,
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    analyzer.record_query_incomplete(gap.clone());
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(positive_graph())
                },
                || true,
            ));
            assert_eq!(lifecycle, WorkspaceUsageGraphCacheLifecycle::Uncached);
            assert_eq!(graph.nodes[0].primary_file, file);
            assert_eq!(scope.read_completion().unwrap_err(), gap);
        }
        assert_eq!(builds.load(Ordering::SeqCst), 3);
    }
    #[test]
    #[hardwon(
        "#21964: a refused graph must not be shared with another request waiting on the fill"
    )]
    fn refused_graph_waiters_rebuild_in_fresh_requests() {
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete,
        };
        let analyzer = Arc::new(brokk_bifrost_analysis::analyzer::MultiAnalyzer::default());
        let cache = Arc::new(SnapshotWorkspaceUsageGraphCache::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let spawn = |leader: bool, release: Option<mpsc::Receiver<()>>| {
            let analyzer = Arc::clone(&analyzer);
            let cache = Arc::clone(&cache);
            let builds = Arc::clone(&builds);
            let started = started_tx.clone();
            thread::spawn(move || {
                let scope = AnalyzerQueryScope::new(analyzer.as_ref());
                let (_, lifecycle) = ready_graph(cache.acquire(
                    analyzer.as_ref(),
                    key(1002),
                    &CancellationToken::default(),
                    || {
                        builds.fetch_add(1, Ordering::SeqCst);
                        if leader {
                            started.send(()).unwrap();
                            release.unwrap().recv().unwrap();
                        }
                        analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                            "extra graph gap".into(),
                        ));
                        WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph())
                    },
                    || true,
                ));
                assert_eq!(lifecycle, WorkspaceUsageGraphCacheLifecycle::Uncached);
                assert_eq!(
                    scope.read_completion().unwrap_err(),
                    QueryReadIncomplete::SemanticEvidenceGap("extra graph gap".into())
                );
            })
        };
        let leader = spawn(true, Some(release_rx));
        started_rx.recv().unwrap();
        let follower = spawn(false, None);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while cache.waiting_count_for_test(&key(1002)) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "follower did not join the flight"
            );
            thread::yield_now();
        }
        release_tx.send(()).unwrap();
        leader.join().unwrap();
        follower.join().unwrap();
        assert_eq!(builds.load(Ordering::SeqCst), 2);
        assert_eq!(cache.len_for_test(), 0);
    }

    #[test]
    #[hardwon("#21964: execution-dependent graph fills must not enter the shared cache")]
    fn mixed_inventory_and_execution_dependence_is_not_shared() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, ProjectFile};
        let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
        let cache = SnapshotWorkspaceUsageGraphCache::default();
        let root = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(root.path(), "broken.cpp");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let builds = AtomicUsize::new(0);
        for _ in 0..2 {
            let (_, lifecycle) = ready_graph(cache.acquire(
                &analyzer,
                key(1003),
                &CancellationToken::default(),
                || {
                    builds.fetch_add(1, Ordering::SeqCst);
                    analyzer.record_query_incomplete(declaration_inventory_gap(&file));
                    analyzer.mark_execution_dependent();
                    let mut graph = empty_graph();
                    graph.completeness.partial_files.push(file.clone());
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                },
                || true,
            ));
            assert_eq!(lifecycle, WorkspaceUsageGraphCacheLifecycle::Uncached);
        }
        assert!(scope.read_completion().is_err());
        assert_eq!(builds.load(Ordering::SeqCst), 2);
        assert_eq!(cache.len_for_test(), 0);
    }
    #[test]
    #[hardwon("#21964: in-flight over-budget graph followers lost partial-inventory completion")]
    fn over_budget_inflight_value_replays_its_inventory_gap() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, ProjectFile};
        let cache = Arc::new(SnapshotWorkspaceUsageGraphCache::with_test_capacity(0));
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "broken.cpp");
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let leader_cache = Arc::clone(&cache);
        let leader_file = file.clone();
        let leader = thread::spawn(move || {
            let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
            let scope = AnalyzerQueryScope::new(&analyzer);
            let (graph, lifecycle) = ready_graph(leader_cache.acquire(
                &analyzer,
                key(1004),
                &CancellationToken::default(),
                || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    let mut graph = empty_graph();
                    graph.completeness.partial_files.push(leader_file.clone());
                    WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                },
                || true,
            ));
            assert_eq!(
                lifecycle,
                WorkspaceUsageGraphCacheLifecycle::UncachedOverBudget
            );
            assert_eq!(
                scope.read_completion().unwrap_err(),
                declaration_inventory_gap(&leader_file)
            );
            graph
        });
        started_rx.recv().unwrap();
        let follower_cache = Arc::clone(&cache);
        let follower_file = file.clone();
        let follower = thread::spawn(move || {
            let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
            let scope = AnalyzerQueryScope::new(&analyzer);
            let (graph, lifecycle) = ready_graph(follower_cache.acquire(
                &analyzer,
                key(1004),
                &CancellationToken::default(),
                || panic!("waiter must receive the in-flight graph"),
                || true,
            ));
            assert_eq!(lifecycle, WorkspaceUsageGraphCacheLifecycle::Hit);
            assert_eq!(
                scope.read_completion().unwrap_err(),
                declaration_inventory_gap(&follower_file)
            );
            graph
        });
        brokk_bifrost_core::test_support::wait_for_nonzero_count(
            || cache.waiting_count_for_test(&key(1004)),
            "follower did not wait",
        );
        release_tx.send(()).unwrap();
        let first = leader.join().unwrap();
        let second = follower.join().unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.len_for_test(), 0);
    }

    #[test]
    #[hardwon("#21964: a discarded over-budget graph waiter leaked its inventory gap")]
    fn over_budget_waiter_discards_stale_and_cancelled_completion() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, ProjectFile};
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path(), "partial.go");
        for cancel in [false, true] {
            let cache = Arc::new(SnapshotWorkspaceUsageGraphCache::with_test_capacity(0));
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let leader_cache = Arc::clone(&cache);
            let leader_file = file.clone();
            let leader = thread::spawn(move || {
                let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
                let _scope = AnalyzerQueryScope::new(&analyzer);
                ready_graph(leader_cache.acquire(
                    &analyzer,
                    key(1013),
                    &CancellationToken::default(),
                    || {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        let mut graph = empty_graph();
                        graph.completeness.partial_files.push(leader_file);
                        WorkspaceUsageGraphCacheBuildOutcome::Complete(graph)
                    },
                    || true,
                ));
            });
            started_rx.recv().unwrap();
            let follower_cache = Arc::clone(&cache);
            let follower = thread::spawn(move || {
                let analyzer = brokk_bifrost_analysis::analyzer::MultiAnalyzer::default();
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let token = CancellationToken::default();
                let checks = AtomicUsize::new(0);
                let acquisition = follower_cache.acquire(
                    &analyzer,
                    key(1013),
                    &token,
                    || panic!("waiter must receive in-flight value"),
                    || {
                        if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                            return true;
                        }
                        if cancel {
                            token.cancel();
                            true
                        } else {
                            false
                        }
                    },
                );
                if cancel {
                    assert!(matches!(
                        acquisition,
                        WorkspaceUsageGraphCacheAcquisition::Cancelled
                    ));
                } else {
                    assert!(matches!(
                        acquisition,
                        WorkspaceUsageGraphCacheAcquisition::Stale
                    ));
                }
                assert!(scope.captured_read_incompleteness().is_empty());
                ready_graph(follower_cache.acquire(
                    &analyzer,
                    key(1014),
                    &CancellationToken::default(),
                    || WorkspaceUsageGraphCacheBuildOutcome::Complete(empty_graph()),
                    || true,
                ));
                assert_eq!(scope.read_completion(), Ok(()));
            });
            brokk_bifrost_core::test_support::wait_for_nonzero_count(
                || cache.waiting_count_for_test(&key(1013)),
                "follower did not wait",
            );
            release_tx.send(()).unwrap();
            leader.join().unwrap();
            follower.join().unwrap();
        }
    }
}
