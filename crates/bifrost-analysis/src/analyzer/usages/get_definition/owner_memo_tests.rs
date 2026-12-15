use super::*;
use crate::analyzer::usages::common::{QueryMemoOwner, assert_memo_owner_conformance_for_test};

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14266: scalar per-file preparation stayed strongly held outside memory-budget eviction"
)]
fn scalar_definition_memo_eviction_releases_source_and_refusal_recomputes() {
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    let file = ProjectFile::new(
        brokk_bifrost_core::test_support::absolute_test_root("workspace"),
        "main.rs",
    );
    for capacity in [1, 1024 * 1024] {
        let budget = RetentionBudget::for_test_capacity(capacity);
        let region = budget.region::<ProjectFile, ScalarDefinitionMemoSlot>(
            "analysis.scalar_definition_memos",
            None,
        );
        for _ in 0..2 {
            assert!(region.get(&file).is_none());
            let source: Arc<str> = Arc::from("fn target() {} fn run() { target(); }");
            let allocation = Arc::downgrade(&source);
            let memo = ScalarDefinitionMemo {
                lineage: 1,
                reads: None,
                language_state: HashMap::default(),
                sources: HashMap::from_iter([(file.clone(), Ok(source))]),
                trees: HashMap::default(),
                line_starts: HashMap::default(),
                enclosing_owner_chains: HashMap::default(),
            };
            drop(region.insert(file.clone(), ScalarDefinitionMemoSlot::new(memo)));
            if capacity > 1 {
                assert!(region.get(&file).is_some());
                assert!(allocation.upgrade().is_some());
                region.evict_all_for_test();
            }
            assert!(region.get(&file).is_none());
            assert!(allocation.upgrade().is_none());
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14266: a scalar batch retained mutated preparation after its input capture rolled back"
)]
fn scalar_definition_rollback_drops_state_without_allocating_a_region() {
    let analyzer = crate::analyzer::MultiAnalyzer::default();
    let mut session = ScalarCallTargetSession::new(&analyzer);
    assert!(session.memos.is_none());
    let source: Arc<str> = Arc::from("package main\nfunc run() {}");
    let allocation = Arc::downgrade(&source);
    let file = ProjectFile::new(
        brokk_bifrost_core::test_support::absolute_test_root("workspace"),
        "main.go",
    );
    session.retain_completed_memo(
        file.clone(),
        Some(ScalarDefinitionMemo {
            lineage: 1,
            reads: None,
            language_state: HashMap::default(),
            sources: HashMap::from_iter([(file, Ok(source))]),
            trees: HashMap::default(),
            line_starts: HashMap::default(),
            enclosing_owner_chains: HashMap::default(),
        }),
        None,
    );
    assert!(session.memos.is_none());
    assert!(allocation.upgrade().is_none());
}

pub fn concrete_scalar_definition_memo_completion() {
    let source: Arc<str> = Arc::from(
        "package main
func target() {}
func run() { target() }",
    );
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Go,
        &[("main.go", &source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    // This session drives the native definition lookup below the host's
    // ensure-resolution choke point, and Go publishes resolution on demand.
    crate::test_support::ensure_analyzer_resolution(analyzer);
    let file = ProjectFile::new(fixture.project_root(), "main.go");
    let tree = parse_tree_for_language(&file, Language::Go, &source).expect("tree");
    let start = source.rfind("target()").unwrap();
    let request = DefinitionLookupRequest {
        file: file.clone(),
        line: Some(1),
        column: Some(start),
        start_byte: Some(start),
        end_byte: Some(start + 6),
    };
    let run = |session: &mut ScalarCallTargetSession<'_>| {
        let scope = AnalyzerQueryScope::new(analyzer);
        session.resolve(
            scope.token(),
            vec![request.clone()],
            file.clone(),
            source.clone(),
            &tree,
            None,
        )
    };
    assert_memo_owner_conformance_for_test(
        QueryMemoOwner::ScalarDefinition,
        analyzer,
        || {
            let session = ScalarCallTargetSession::new(analyzer);
            assert!(session.memos.is_none());
            session
        },
        |session| {
            let answers = run(session);
            assert_eq!(answers.len(), 1);
            let answer = &answers[0].outcome;
            assert!(!answer.definitions.is_empty(), "{answer:?}");
            answer.definitions.clone()
        },
        |session| {
            if let Some(slot) = session.memos.as_ref().and_then(|region| region.get(&file)) {
                let memo = slot.memo.lock().expect("scalar memo slot poisoned");
                assert!(memo.as_ref().unwrap().reads.is_some());
                true
            } else {
                // A refused file window discards its memo without dropping
                // the request's shared native authority.
                false
            }
        },
    );
}

/// #16074 PR 2: a carrier whose pass-1 build leaned on retained scalar-memo
/// state must refuse a consumer in a different capture. The marginal receipt
/// excludes the earlier call's reads; replaying it into a fresh capture would
/// under-record the dependency. The consumer must take the cold lookup, whose
/// receipt is exactly the second-pass receipt. A carrier from a build that
/// started from no retained state may cross the boundary by replaying its own
/// receipt.
pub fn callee_binding_cross_capture_follows_scalar_memo_reuse() {
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::usages::call_relations::{CallBindingCache, CalleeTokenBinding};

    let source: Arc<str> = Arc::from(
        "pub fn first(value: u64) -> u64 { value }\n\
         pub fn second(value: u64) -> u64 { value }\n\
         pub fn run() { let _ = first(1); let _ = second(2); }\n",
    );
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("lib.rs", &source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    // The producer and both captures below belong to one request; a carrier is
    // not allowed to cross a request boundary.
    let _request_scope = AnalyzerQueryScope::new(analyzer);
    let file = ProjectFile::new(fixture.project_root(), "lib.rs");
    let source_oid = analyzer
        .indexed_source_read_identity(&file)
        .expect("indexed source identity");
    let tree = parse_tree_for_language(&file, Language::Rust, &source).expect("Rust tree");
    let range_of = |name: &str| {
        let start = source
            .rfind(&format!("{name}("))
            .unwrap_or_else(|| panic!("call to {name}"));
        Range {
            start_byte: start,
            end_byte: start + name.len(),
            start_line: 0,
            end_line: 0,
        }
    };
    let first_range = range_of("first");
    let second_range = range_of("second");
    let request = |range: Range| DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(range.start_byte),
        end_byte: Some(range.end_byte),
    };

    let mut session = ScalarCallTargetSession::new(analyzer);
    // Build the carriers inside one capture, as the dispatch fill does, and
    // stamp the capture their receipts were published into.
    let (bindings, _) = QueryReadReceipt::capture(analyzer, || {
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut first_receipt = None;
        let first = session.resolve_with_binding_receipt(
            scope.token(),
            vec![request(first_range)],
            file.clone(),
            Arc::clone(&source),
            &tree,
            None,
            &mut first_receipt,
        );
        assert_eq!(first.len(), 1);
        assert!(!first[0].outcome.definitions.is_empty());
        let mut second_receipt = None;
        let second = session.resolve_with_binding_receipt(
            scope.token(),
            vec![request(second_range)],
            file.clone(),
            Arc::clone(&source),
            &tree,
            None,
            &mut second_receipt,
        );
        assert_eq!(second.len(), 1);
        assert!(!second[0].outcome.definitions.is_empty());
        let carrier = |range: Range,
                       receipt: Option<CallTargetLookupReceipt>,
                       outcome: CallTargetLookupOutcome| {
            let receipt = receipt.expect("the build owns a receipt");
            let answer = outcome.clone();
            let mut binding = CalleeTokenBinding::new(
                analyzer,
                outcome,
                request(range),
                file.clone(),
                range,
                source_oid,
                receipt.receipt,
                receipt.reused_retained_memo_state,
            );
            binding.mark_published(analyzer);
            (binding, answer)
        };
        (
            carrier(
                first_range,
                first_receipt,
                first.into_iter().next().expect("outcome"),
            ),
            carrier(
                second_range,
                second_receipt,
                second.into_iter().next().expect("outcome"),
            ),
        )
    });
    let ((first_binding, first_outcome), (second_binding, second_outcome)) = bindings;

    assert!(
        !first_binding.reused_retained_memo_state_for_test(),
        "the first build starts from no retained scalar memo state"
    );
    assert!(
        second_binding.reused_retained_memo_state_for_test(),
        "the second build must reuse the first call's scalar memo for this test"
    );
    let marginal_receipt = second_binding.receipt_for_test();
    let (_, marginal) = QueryReadReceipt::capture(analyzer, || marginal_receipt.replay(analyzer));

    // A carrier whose build started from no retained state is transitive and
    // may be replayed into a different capture.
    let (clean, _) = QueryReadReceipt::capture(analyzer, || {
        first_binding.consume_for_static_proof(analyzer, &file, first_range, true, false)
    });
    let clean = clean.expect("a transitive carrier crosses a capture boundary");
    assert_eq!(
        format!("{first_outcome:?}"),
        format!("{clean:?}"),
        "the replayed carrier changed its own answer"
    );

    // A carrier whose build consumed retained memo state must not replay a
    // merely marginal receipt into a fresh capture.
    let (refused, _) = QueryReadReceipt::capture(analyzer, || {
        second_binding.consume_for_static_proof(analyzer, &file, second_range, true, false)
    });
    assert!(
        refused.is_none(),
        "a marginal carrier crossed a capture boundary after scalar-memo reuse"
    );

    // The existing lookup is the second-pass path; its receipt is the one the
    // consumer publishes.
    let mut fallback_cache = CallBindingCache::default();
    let (fallback_outcome, fallback_receipt) = QueryReadReceipt::capture(analyzer, || {
        fallback_cache.resolved_call_target(analyzer, &file, second_range, None)
    });
    let fallback_outcome = fallback_outcome.expect("cold lookup answer");
    assert_eq!(
        format!("{second_outcome:?}"),
        format!("{fallback_outcome:?}"),
        "the dispatch answer and the cold lookup disagree"
    );
    let mut reference_cache = CallBindingCache::default();
    let (_, reference_receipt) = QueryReadReceipt::capture(analyzer, || {
        reference_cache.resolved_call_target(analyzer, &file, second_range, None)
    });
    assert_eq!(
        fallback_receipt.digest(),
        reference_receipt.digest(),
        "fallback read/absence keys differ from the second-pass path"
    );
    assert_eq!(
        fallback_receipt.channels(),
        reference_receipt.channels(),
        "fallback completion channels differ from the second-pass path"
    );
    assert_eq!(
        fallback_receipt.incomplete_reasons(),
        reference_receipt.incomplete_reasons()
    );
    assert_ne!(
        marginal.digest(),
        fallback_receipt.digest(),
        "the marginal receipt was expected to miss the retained memo's reads"
    );
}

/// #16074 PR 2: a cross-capture carrier whose live source no longer matches
/// the producer's frozen source must be rejected *before* its receipt is
/// replayed. Otherwise the cold fallback's capture carries the producer's
/// reads in addition to its own, which a standalone cold lookup would not.
pub fn callee_binding_source_mismatch_does_not_pollute_fallback_receipt() {
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::usages::call_relations::{CallBindingCache, CalleeTokenBinding};

    let source: Arc<str> = Arc::from(
        "pub fn first(value: u64) -> u64 { value }\n\
         pub fn run() { let _ = first(1); }\n",
    );
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("lib.rs", &source), ("other.rs", "pub fn other() {}\n")],
    );
    let analyzer = fixture.analyzer.analyzer();
    // The rejected-carrier probe and the fallback belong to one request, so
    // the request-identity guard is not what rejects the carrier here.
    let _request_scope = AnalyzerQueryScope::new(analyzer);
    let file = ProjectFile::new(fixture.project_root(), "lib.rs");
    // A source identity from another file, as a mid-query edit would leave
    // the dispatch's answer attributed to a superseded source.
    let other_file = ProjectFile::new(fixture.project_root(), "other.rs");
    let stale_oid = analyzer
        .indexed_source_read_identity(&other_file)
        .expect("other indexed source identity");
    let tree = parse_tree_for_language(&file, Language::Rust, &source).expect("Rust tree");
    let start = source.rfind("first(").expect("call to first");
    let range = Range {
        start_byte: start,
        end_byte: start + "first".len(),
        start_line: 0,
        end_line: 0,
    };
    let request = DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(range.start_byte),
        end_byte: Some(range.end_byte),
    };

    let mut session = ScalarCallTargetSession::new(analyzer);
    let mut carrier = None;
    let (_, _) = QueryReadReceipt::capture(analyzer, || {
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut receipt = None;
        let outcomes = session.resolve_with_binding_receipt(
            scope.token(),
            vec![request.clone()],
            file.clone(),
            Arc::clone(&source),
            &tree,
            None,
            &mut receipt,
        );
        assert_eq!(outcomes.len(), 1);
        assert!(!outcomes[0].outcome.definitions.is_empty());
        let receipt = receipt.expect("the first build owns a receipt");
        // Record a source identity that differs from the live file, as a
        // mid-query edit would between the dispatch and this consumer.
        let mut binding = CalleeTokenBinding::new(
            analyzer,
            outcomes.into_iter().next().expect("one outcome"),
            request.clone(),
            file.clone(),
            range,
            stale_oid,
            receipt.receipt,
            receipt.reused_retained_memo_state,
        );
        binding.mark_published(analyzer);
        carrier = Some(binding);
    });
    let carrier = carrier.expect("carrier");
    let producer_keys = carrier.receipt_for_test().captured_keys();

    // The carrier is consumed in a different capture from the producer, so
    // the source check runs; it must reject before replaying the receipt. The
    // one-shot hook fires at the source read and records whether the producer
    // receipt has already entered this capture; a replay must not have
    // happened yet.
    let replayed_before_source_check = std::rc::Rc::new(std::cell::Cell::new(false));
    let flag = std::rc::Rc::clone(&replayed_before_source_check);
    let probe_keys = producer_keys;
    let probe = move || {
        let current = crate::analyzer::i_analyzer::current_thread_read_ledger()
            .map(|ledger| ledger.keys())
            .unwrap_or_default();
        flag.set(!probe_keys.is_empty() && probe_keys.iter().all(|key| current.contains(key)));
    };
    let mut fallback_cache = CallBindingCache::default();
    let ((consumed, fallback_outcome), fallback_receipt) =
        crate::analyzer::usages::call_relations::with_after_callee_binding_source_read_hook_for_test(
            probe,
            || {
                QueryReadReceipt::capture(analyzer, || {
                    let consumed =
                        carrier.consume_for_static_proof(analyzer, &file, range, true, false);
                    let outcome =
                        fallback_cache.resolved_call_target(analyzer, &file, range, None);
                    (consumed, outcome)
                })
            },
        );
    assert!(
        !replayed_before_source_check.get(),
        "the carrier replayed its receipt before validating the live source"
    );
    assert!(
        consumed.is_none(),
        "a source-mismatched carrier must be rejected"
    );
    assert!(fallback_outcome.is_some(), "the cold fallback answers");

    // A standalone cold lookup in a fresh capture is the receipt the caller
    // would have published had the carrier never existed.
    let mut reference_cache = CallBindingCache::default();
    let (_, reference_receipt) = QueryReadReceipt::capture(analyzer, || {
        reference_cache.resolved_call_target(analyzer, &file, range, None)
    });
    assert_eq!(
        fallback_receipt.digest(),
        reference_receipt.digest(),
        "a rejected carrier leaked reads into the fallback receipt"
    );
    assert_eq!(
        fallback_receipt.channels(),
        reference_receipt.channels(),
        "a rejected carrier leaked channels into the fallback receipt"
    );
    assert_eq!(
        fallback_receipt.incomplete_reasons(),
        reference_receipt.incomplete_reasons()
    );
}

/// #16074 PR 2: the dispatch carrier is request- and snapshot-scoped. A copy
/// retained by a cache must not carry it, and a carrier from another request
/// must be refused even when the calling file's bytes are unchanged.
pub fn callee_binding_is_request_scoped() {
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::usages::call_relations::{CallBindingCache, CalleeTokenBinding};

    let source: Arc<str> = Arc::from(
        "pub fn first(value: u64) -> u64 { value }\n\
         pub fn run() { let _ = first(1); }\n",
    );
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("lib.rs", &source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "lib.rs");
    let source_oid = analyzer
        .indexed_source_read_identity(&file)
        .expect("indexed source identity");
    let tree = parse_tree_for_language(&file, Language::Rust, &source).expect("Rust tree");
    let start = source.rfind("first(").expect("call to first");
    let range = Range {
        start_byte: start,
        end_byte: start + "first".len(),
        start_line: 0,
        end_line: 0,
    };
    let request = DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(range.start_byte),
        end_byte: Some(range.end_byte),
    };

    // Request A produces the carrier.
    let mut carrier = None;
    {
        let _producer_request = AnalyzerQueryScope::new(analyzer);
        let mut session = ScalarCallTargetSession::new(analyzer);
        let (_, _) = QueryReadReceipt::capture(analyzer, || {
            let scope = AnalyzerQueryScope::new(analyzer);
            let mut receipt = None;
            let outcomes = session.resolve_with_binding_receipt(
                scope.token(),
                vec![request.clone()],
                file.clone(),
                Arc::clone(&source),
                &tree,
                None,
                &mut receipt,
            );
            assert_eq!(outcomes.len(), 1);
            assert!(!outcomes[0].outcome.definitions.is_empty());
            let receipt = receipt.expect("the first build owns a receipt");
            let identity_calls_before =
                crate::analyzer::i_analyzer::workspace_content_identity_calls_for_test();
            let mut binding = CalleeTokenBinding::new(
                analyzer,
                outcomes.into_iter().next().expect("one outcome"),
                request.clone(),
                file.clone(),
                range,
                source_oid,
                receipt.receipt,
                receipt.reused_retained_memo_state,
            );
            binding.mark_published(analyzer);
            assert_eq!(
                identity_calls_before,
                crate::analyzer::i_analyzer::workspace_content_identity_calls_for_test(),
                "carrier creation computed the whole-workspace identity"
            );
            carrier = Some(binding);
        });
    }
    let carrier = carrier.expect("carrier");

    // A copy of a DispatchResult must not retain the request-local carrier,
    // or a cache that stores the copy could serve it later.
    assert!(
        crate::analyzer::semantic::oracle::dispatch::callee_binding_clone_is_empty_for_test(
            carrier.clone()
        ),
        "a cloned DispatchResult retained the request-local carrier"
    );

    // Request B has a different outer request, while the calling file's bytes
    // and analysis generation are unchanged. The carrier must not answer; the
    // cold lookup reads the current snapshot.
    let mut fallback_cache = CallBindingCache::default();
    let ((refused, cold), _) = {
        let _consumer_request = AnalyzerQueryScope::new(analyzer);
        QueryReadReceipt::capture(analyzer, || {
            let identity_calls_before =
                crate::analyzer::i_analyzer::workspace_content_identity_calls_for_test();
            let refused = carrier.consume_for_static_proof(analyzer, &file, range, true, false);
            assert_eq!(
                identity_calls_before,
                crate::analyzer::i_analyzer::workspace_content_identity_calls_for_test(),
                "carrier consumption computed the whole-workspace identity"
            );
            let cold = fallback_cache.resolved_call_target(analyzer, &file, range, None);
            (refused, cold)
        })
    };
    assert!(
        refused.is_none(),
        "a carrier from another request answered the static proof"
    );
    assert!(cold.is_some(), "the cold lookup answers in the new request");

    // A requestless producer and consumer must take the cold lookup too:
    // analyzer generations are not unique across analyzers, so generation
    // equality alone cannot prove the same snapshot.
    let mut session = ScalarCallTargetSession::new(analyzer);
    let (outcome, receipt) = {
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut receipt = None;
        let outcomes = session.resolve_with_binding_receipt(
            scope.token(),
            vec![request.clone()],
            file.clone(),
            Arc::clone(&source),
            &tree,
            None,
            &mut receipt,
        );
        assert_eq!(outcomes.len(), 1);
        (
            outcomes.into_iter().next().expect("one outcome"),
            receipt.expect("the build owns a receipt"),
        )
    };
    let mut requestless = CalleeTokenBinding::new(
        analyzer,
        outcome,
        request,
        file.clone(),
        range,
        source_oid,
        receipt.receipt,
        receipt.reused_retained_memo_state,
    );
    requestless.mark_published(analyzer);
    assert!(
        requestless
            .consume_for_static_proof(analyzer, &file, range, true, false)
            .is_none(),
        "a requestless carrier answered the static proof"
    );
}

/// #16074 PR 2: the carrier validates the frozen source without copying it,
/// but it must record the same named read the cold lookup records. Otherwise
/// replaying the carrier and taking the cold second pass produce different
/// receipts for the same question.
pub fn callee_binding_source_check_records_the_cold_lookup_read() {
    use crate::analyzer::i_analyzer::QueryReadReceipt;

    let source: Arc<str> = Arc::from("pub fn first(value: u64) -> u64 { value }\n");
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("lib.rs", &source), ("other.rs", "pub fn other() {}\n")],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "lib.rs");

    // The cold lookup reads the indexed source through `indexed_source`.
    let (_, cold) = QueryReadReceipt::capture(analyzer, || analyzer.indexed_source(&file));
    // The carrier resolves the same identity, records exactly that read, and
    // returns the identity it recorded.
    let ((identity, recorded), check_receipt) = QueryReadReceipt::capture(analyzer, || {
        let identity = analyzer
            .indexed_source_read_identity(&file)
            .expect("indexed source identity");
        let recorded = analyzer.record_indexed_source_read(&file, identity);
        (identity, recorded)
    });
    assert_eq!(recorded, Some(identity));
    assert_eq!(
        cold.captured_keys(),
        check_receipt.captured_keys(),
        "the one-identity source check recorded different keys"
    );
    assert_eq!(
        cold.digest(),
        check_receipt.digest(),
        "the one-identity source check recorded a different read"
    );
    assert_eq!(
        cold.channels(),
        check_receipt.channels(),
        "the one-identity source check recorded different completion channels"
    );
    assert_eq!(
        cold.incomplete_reasons(),
        check_receipt.incomplete_reasons()
    );

    // A stale expected identity records no source read at all: the cold
    // fallback names the live source itself.
    let other_file = ProjectFile::new(fixture.project_root(), "other.rs");
    let stale_oid = analyzer
        .indexed_source_read_identity(&other_file)
        .expect("other indexed source identity");
    let (recorded, mismatch_receipt) = QueryReadReceipt::capture(analyzer, || {
        analyzer.record_indexed_source_read(&file, stale_oid)
    });
    assert_eq!(
        recorded, None,
        "a stale source identity must not answer for the live source"
    );
    assert!(
        mismatch_receipt.captured_keys().iter().all(|key| !matches!(
            key,
            crate::analyzer::ReadKey::File { rel_path, .. } if &**rel_path == file.rel_path()
        )),
        "a refused source identity recorded a source read"
    );
}

/// #16074 PR 2: a carrier's source identity comes from the exact source its
/// dispatch session resolves against, never from a later live read. A session
/// retaining an older source than the live analyzer builds no carrier (and
/// never hashes its source), so the static proof comes from the cold lookup
/// against the live source; a session holding the live bytes records their
/// hash.
pub fn callee_binding_source_identity_comes_from_the_exact_source() {
    use crate::analyzer::usages::call_relations::{CallBindingCache, CallRelationService};

    let source = "fn local() {}\nfn run() { local(); }\n";
    let fixture = crate::test_support::AnalyzerFixture::new_for_language(
        Language::Rust,
        &[("lib.rs", source)],
    );
    let analyzer = fixture.analyzer.analyzer();
    let file = ProjectFile::new(fixture.project_root(), "lib.rs");
    let call_start = source.rfind("local(").expect("call to local");
    let call_span = Range {
        start_byte: call_start,
        end_byte: call_start + "local()".len(),
        start_line: 1,
        end_line: 1,
    };
    let callee_range = Range {
        start_byte: call_start,
        end_byte: call_start + "local".len(),
        start_line: 1,
        end_line: 1,
    };
    let live_oid = analyzer
        .indexed_source_read_identity(&file)
        .expect("live source identity");
    let stale_oid = git2::Oid::hash_object(
        git2::ObjectType::Blob,
        format!("{source}// superseded revision\n").as_bytes(),
    )
    .expect("stale source oid");
    assert_ne!(live_oid, stale_oid);

    let _request_scope = AnalyzerQueryScope::new(analyzer);
    // The session resolves against the exact source it was opened with. Its
    // recorded identity is that acquisition's, not a later live read of the
    // analyzer's current source.
    let stale_source = format!("{source}// superseded revision\n");
    let mut session = CallRelationService::dispatch_session_retained_across_calls(
        file.clone(),
        Arc::from(stale_source),
    );
    let mut definitions = ScalarCallTargetSession::new(analyzer);
    let mut capture = crate::analyzer::usages::call_relations::CalleeBindingCapture::default();
    let lookup = {
        let scope = AnalyzerQueryScope::new(analyzer);
        session.dispatch_at_bounded_with_operation(
            analyzer,
            scope.token(),
            &call_span,
            100,
            None,
            Some(&mut definitions),
            None,
            None,
            None,
            Some(&mut capture),
        )
    };
    assert!(
        capture.binding.is_none(),
        "stale syntax must not produce a carrier"
    );
    assert_eq!(
        capture.source_oid, None,
        "a dispatch that builds no carrier must not hash the held source"
    );
    assert_eq!(lookup.status, Some(DefinitionLookupStatus::NotFound));

    // A session holding the live bytes builds a carrier whose identity is the
    // hash of exactly those held bytes.
    let mut live_session = CallRelationService::dispatch_session_retained_across_calls(
        file.clone(),
        Arc::from(source),
    );
    let mut live_definitions = ScalarCallTargetSession::new(analyzer);
    let mut live_capture = crate::analyzer::usages::call_relations::CalleeBindingCapture::default();
    {
        let scope = AnalyzerQueryScope::new(analyzer);
        live_session.dispatch_at_bounded_with_operation(
            analyzer,
            scope.token(),
            &call_span,
            100,
            None,
            Some(&mut live_definitions),
            None,
            None,
            None,
            Some(&mut live_capture),
        );
    }
    let live_binding = live_capture
        .binding
        .expect("the live exact source produces a carrier");
    assert_eq!(live_capture.source_oid, Some(live_oid));
    assert_eq!(
        live_binding.source_oid_for_test(),
        live_oid,
        "the carrier must record the identity of the exact held bytes"
    );

    // The static proof falls back to the cold lookup against the live source.
    let mut fallback = CallBindingCache::default();
    let answer = fallback.resolved_call_target(analyzer, &file, callee_range, None);
    assert!(
        answer.is_some(),
        "the cold lookup against the live source answers"
    );
}
