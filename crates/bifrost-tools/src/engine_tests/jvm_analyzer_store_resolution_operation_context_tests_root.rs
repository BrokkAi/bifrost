#[cfg(test)]
mod context_path_tests {

    use brokk_bifrost_analysis::analyzer::resolution::batch::BatchResolutionFragmentSource;
    use brokk_bifrost_analysis::native_resolution_test_support::SelectedTypedFactSource;

    use brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::resolution::batch::CandidatePathIdentity;

    use brokk_bifrost_analysis::analyzer::resolution::fact_source::FactPageVisitor;

    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

    use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

    use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionIncompleteReason;

    use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

    use brokk_bifrost_store::analyzer::store::Result;

    use brokk_bifrost_analysis::analyzer::resolution::seam_profile::SeamProfiled;

    use brokk_bifrost_store::analyzer::store::resolution_lexical::SelectedResolutionLexicalSource;

    use brokk_bifrost_store::analyzer::store::resolution_typed::SelectedResolutionTypedSource;

    use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;

    use brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateCompletionOutcome;

    use brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateRequest;

    use brokk_bifrost_analysis::analyzer::resolution::demand_overlay::DemandSelectedOverlayBlueprint;

    use brokk_bifrost_analysis::analyzer::resolution::model::EndpointSignature;

    use brokk_bifrost_analysis::analyzer::resolution::model::PartialPath;

    use brokk_bifrost_analysis::analyzer::resolution::model::PartialPathId;

    use brokk_bifrost_analysis::analyzer::resolution::batch::ReverseCandidateGapExclusionPlan;

    use brokk_bifrost_analysis::analyzer::resolution::batch::ReverseCandidateGapIdentity;

    use brokk_bifrost_analysis::analyzer::resolution::batch::SelectedContextPathFragmentSource;

    use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextPathSource;

    use brokk_bifrost_analysis::analyzer::resolution::model::StackPattern;

    use brokk_bifrost_analysis::analyzer::resolution::model::StackVariableId;

    use brokk_bifrost_store::analyzer::store::resolution_stage::SelectedResolutionStage;

    /// SQL stores a path's variable-sharing relation, not its caller's numeric
    /// variable names or derived allocation ceiling. The model alpha key is an
    /// independent endpoint oracle; all other observations compare exactly.
    fn assert_context_paths_equal(
        actual: &[(CandidatePathIdentity, PartialPath)],
        expected: &[(CandidatePathIdentity, PartialPath)],
    ) {
        assert_eq!(actual.len(), expected.len());
        for ((actual_id, actual), (expected_id, expected)) in actual.iter().zip(expected) {
            assert_eq!(actual_id, expected_id);
            brokk_bifrost_store::analyzer::store::resolution_stage::assert_partial_path_bodies_equal(
            actual, expected,
        );
        }
    }

    fn root_request() -> [BatchCandidateRequest; 1] {
        [BatchCandidateRequest::new(
            0,
            EndpointSignature::new(
                BindingNodeId::universal_root(),
                StackPattern::open([], StackVariableId::context_local(991)),
                StackPattern::closed([]),
            ),
        )]
    }

    #[test]
    fn sql_context_adapter_preserves_mixed_pending_budget_stop_and_token_isolation() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
        let selection = fixture.open_ready(&[]);
        let live = CancellationToken::new();
        let base = SelectedResolutionLexicalSource::new_on_demand(&selection);
        let requests = root_request();
        let ordinary = base.match_forward_candidates(&requests, &live).unwrap();
        assert!(!ordinary.matches().is_empty());
        let original_id = ordinary.matches()[0].candidate();
        let original = base
            .hydrate_candidate_paths(&[original_id], &live)
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let additions = (0..3)
            .map(|ordinal| {
                (
                    CandidatePathIdentity::new(
                        original_id.fragment(),
                        PartialPathId::context_local((1 << 53) + ordinal + 17),
                    ),
                    original
                        .clone()
                        .with_additional_completion(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(
                                SemanticId::context_local(900 + ordinal),
                            ),
                        ])),
                )
            })
            .collect::<Vec<_>>();
        let stage = SelectedResolutionStage::new(&selection);
        let first = stage
            .publish_context_paths(&live, |writer| {
                for (id, path) in &additions {
                    assert!(writer.insert(*id, path)?);
                }
                Ok(true)
            })
            .unwrap()
            .unwrap();
        let second_path = original.clone();
        let second = stage
            .publish_context_paths(&live, |writer| writer.insert(additions[0].0, &second_path))
            .unwrap()
            .unwrap();
        let empty = stage
            .publish_context_paths(&live, |_| Ok(true))
            .unwrap()
            .unwrap();
        let source = SelectedContextPathFragmentSource::new(&base, &base, first, None);
        let second_source = SelectedContextPathFragmentSource::new(&base, &base, second, None);
        assert_context_paths_equal(
            &source
                .hydrate_candidate_paths(&[additions[0].0], &live)
                .unwrap(),
            &[additions[0].clone()],
        );
        assert_context_paths_equal(
            &second_source
                .hydrate_candidate_paths(&[additions[0].0], &live)
                .unwrap(),
            &[(additions[0].0, second_path)],
        );
        let page_size = ordinary.matches().len() + 2;
        assert!(
            page_size
                < brokk_bifrost_analysis::analyzer::resolution::batch::MAX_SOURCE_ROWS_PER_BATCH
        );
        let mut complete_rows = Vec::new();
        let complete = source
            .visit_forward_candidate_match_pages_limited(
                &requests,
                page_size,
                None,
                &live,
                &mut |page| {
                    complete_rows.extend_from_slice(page);
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(
            complete_rows.len(),
            ordinary.matches().len() + additions.len()
        );
        assert_eq!(
            complete.unconditional_completion(),
            ordinary.unconditional_completion()
        );
        assert_eq!(complete.branch_completions(), ordinary.branch_completions());
        let mut ordinary_stream = Vec::new();
        base.visit_forward_candidate_match_pages_limited(
            &requests,
            page_size,
            None,
            &live,
            &mut |page| {
                ordinary_stream.extend_from_slice(page);
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(
            &complete_rows[..ordinary_stream.len()],
            ordinary_stream.as_slice()
        );

        // Calibrate existing base validation work. Context reader additions
        // leave admission charges to the engine and preserve the pending page.
        // #5671: charge site moved to engine admission; delta = rows the seek over-includes.
        let base_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let empty_source =
            SelectedContextPathFragmentSource::new(&base, &base, empty, Some(&base_session));
        empty_source
            .visit_forward_candidate_match_pages_limited(
                &requests,
                page_size,
                Some(&base_session),
                &live,
                &mut |_| Ok(true),
            )
            .unwrap();
        let budget = ReceiverAnalysisBudget::default();
        let limited = ResolutionSession::bounded(budget, None);
        let limited_source =
            SelectedContextPathFragmentSource::new(&base, &base, first, Some(&limited));
        let mut offered = Vec::new();
        let exhausted = limited_source
            .visit_forward_candidate_match_pages_limited(
                &requests,
                page_size,
                Some(&limited),
                &live,
                &mut |page| {
                    offered.extend_from_slice(page);
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(
            offered, complete_rows,
            "identity-only context additions retain the entire stream"
        );
        assert!(
            !exhausted
                .unconditional_completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
        );
        assert_eq!(
            exhausted.branch_completions(),
            ordinary.branch_completions()
        );

        // Stop in the base, additions, and final flush. Whole-batch coverage is
        // independent of the emitted prefix, including context path evidence.
        for limit in [1, ordinary.matches().len() + 1, complete_rows.len() + 1] {
            let mut callbacks = 0;
            let stopped = source
                .visit_forward_candidate_match_pages_limited(
                    &requests,
                    limit,
                    None,
                    &live,
                    &mut |_| {
                        callbacks += 1;
                        Ok(false)
                    },
                )
                .unwrap();
            assert_eq!(callbacks, 1);
            assert_eq!(
                stopped.unconditional_completion(),
                complete.unconditional_completion()
            );
            assert_eq!(stopped.branch_completions(), complete.branch_completions());
        }

        let cancelled = CancellationToken::new();
        let mut published = Vec::new();
        let outcome = source
            .visit_forward_candidate_match_pages_limited(
                &requests,
                page_size,
                None,
                &cancelled,
                &mut |page| {
                    published.extend_from_slice(page);
                    cancelled.cancel();
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(published.len(), page_size);
        assert!(
            outcome
                .unconditional_completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
        );
        assert_eq!(outcome.branch_completions(), ordinary.branch_completions());
    }

    #[test]
    fn sql_context_adapter_rejects_base_collisions_and_forwards_generic_exclusions() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
        let selection = fixture.open_ready(&[]);
        let live = CancellationToken::new();
        let base = SelectedResolutionLexicalSource::new_on_demand(&selection);
        let requests = root_request();
        let ordinary = base.match_forward_candidates(&requests, &live).unwrap();
        let identity = ordinary.matches()[0].candidate();
        let path = base
            .hydrate_candidate_paths(&[identity], &live)
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let stage = SelectedResolutionStage::new(&selection);
        let collision = stage
            .publish_context_paths(&live, |writer| writer.insert(identity, &path))
            .unwrap()
            .unwrap();
        let source = SelectedContextPathFragmentSource::new(&base, &base, collision, None);
        let mut callbacks = 0;
        let error = source
            .visit_forward_candidate_match_pages(&requests, &live, &mut |_| {
                callbacks += 1;
                Ok(true)
            })
            .unwrap_err();
        assert!(error.to_string().contains("collides"));
        assert_eq!(callbacks, 0);

        let empty = stage
            .publish_context_paths(&live, |_| Ok(true))
            .unwrap()
            .unwrap();
        let source = SelectedContextPathFragmentSource::new(&base, &base, empty, None);
        let invalid = ReverseCandidateGapIdentity::new(
            identity.fragment(),
            SemanticId::local(identity.fragment().ordinal(), u32::MAX),
        );
        let mut base_plan = ReverseCandidateGapExclusionPlan::new([invalid]);
        let mut adapted_plan = ReverseCandidateGapExclusionPlan::new([invalid]);
        let expected = base
            .visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
                &requests,
                &mut base_plan,
                &live,
                &mut |_| Ok(true),
            )
            .unwrap_err();
        let actual = source
            .visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
                &requests,
                &mut adapted_plan,
                &live,
                &mut |_| Ok(true),
            )
            .unwrap_err();
        assert_eq!(actual.to_string(), expected.to_string());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn sql_context_adapter_late_body_completion_conflict_rolls_back_new_token() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
        let selection = fixture.open_ready(&[]);
        let live = CancellationToken::new();
        let base = SelectedResolutionLexicalSource::new_on_demand(&selection);
        let requests = root_request();
        let ordinary = base.match_forward_candidates(&requests, &live).unwrap();
        let ordinary_id = ordinary.matches()[0].candidate();
        let path = base
            .hydrate_candidate_paths(&[ordinary_id], &live)
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let identity = CandidatePathIdentity::new(
            ordinary_id.fragment(),
            PartialPathId::context_local((1 << 53) + 41),
        );
        let stage = SelectedResolutionStage::new(&selection);
        let existing = stage
            .publish_context_paths(&live, |writer| writer.insert(identity, &path))
            .unwrap()
            .unwrap();
        let before: i64 = selection
            .connection()
            .query_row(
                "SELECT count(*) FROM temp.selected_resolution_contexts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let changed = path
            .clone()
            .with_additional_completion(&ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::context_local(701)),
            ]));
        assert!(
            stage
                .publish_context_paths(&live, |writer| {
                    assert!(writer.insert(identity, &path)?);
                    writer.insert(identity, &changed)
                })
                .is_err()
        );
        let after: i64 = selection
            .connection()
            .query_row(
                "SELECT count(*) FROM temp.selected_resolution_contexts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(before, after);
        let source = SelectedContextPathFragmentSource::new(&base, &base, existing, None);
        assert_context_paths_equal(
            &source.hydrate_candidate_paths(&[identity], &live).unwrap(),
            &[(identity, path)],
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2771: identical caller import cells collided with the point base"
    )]
    fn demanded_context_delta_reuses_identical_sql_cells_and_rejects_changed_evidence() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
        let selection = fixture.open_ready(&[]);
        let live = CancellationToken::new();
        let paths = SelectedResolutionLexicalSource::new_on_demand(&selection);
        let requests = root_request();
        let matches = paths.match_forward_candidates(&requests, &live).unwrap();
        let original_id = matches.matches()[0].candidate();
        let original = paths
            .hydrate_candidate_paths(&[original_id], &live)
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let shared = CandidatePathIdentity::new(
            original_id.fragment(),
            PartialPathId::context_local((1 << 53) + 901),
        );
        let added = CandidatePathIdentity::new(
            original_id.fragment(),
            PartialPathId::context_local((1 << 53) + 902),
        );
        let stage = SelectedResolutionStage::new(&selection);
        let base_token = stage
            .publish_context_paths(&live, |writer| writer.insert(shared, &original))
            .unwrap()
            .unwrap();
        let base = SelectedContextPathFragmentSource::new(&paths, &paths, base_token, None);
        let demand_token = stage
            .publish_context_paths(&live, |writer| {
                assert!(writer.insert(shared, &original)?);
                writer.insert(added, &original)
            })
            .unwrap()
            .unwrap();
        let (verification, delta) =
            DemandSelectedOverlayBlueprint::delta(demand_token, &paths, base_token, &live)
                .unwrap()
                .unwrap();
        assert_eq!(delta.iter().map(|(id, _)| *id).collect::<Vec<_>>(), [added]);
        assert!(
            verification
                .check_base_candidates(&paths, &base, &[shared], &live)
                .unwrap()
        );
        let delta_token = stage
            .publish_context_delta(demand_token, base_token, &live)
            .unwrap()
            .unwrap();
        let relation = DemandSelectedOverlayBlueprint::new(delta_token);
        let budget = ReceiverAnalysisBudget::default();
        let forward_session = ResolutionSession::bounded(budget, Some(&live));
        let mut forward = Vec::new();
        relation
            .visit_forward_additions(
                &paths,
                &requests,
                BatchCandidateCompletionOutcome::new(
                    1,
                    ResolutionCompletion::Complete,
                    [ResolutionCompletion::Complete],
                ),
                1,
                &live,
                &forward_session,
                &mut |page| {
                    forward.extend(page.iter().map(|row| row.candidate()));
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(forward, [added]);
        // #5671: charge site moved to engine admission; delta = rows the seek over-includes.
        assert_eq!(forward_session.finish(()).work().scope_nodes, 0);
        let reverse_session = ResolutionSession::bounded(budget, Some(&live));
        let mut reverse = Vec::new();
        relation
            .visit_reverse_additions(
                &paths,
                &[BatchCandidateRequest::new(0, original.end().clone())],
                BatchCandidateCompletionOutcome::new(
                    1,
                    ResolutionCompletion::Complete,
                    [ResolutionCompletion::Complete],
                ),
                1,
                &live,
                &reverse_session,
                &mut |page| {
                    reverse.extend(page.iter().map(|row| row.candidate()));
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(reverse, [added]);
        assert_eq!(reverse_session.finish(()).work().scope_nodes, 0);
        let changed_completion =
            original
                .clone()
                .with_additional_completion(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::context_local(999)),
                ]));
        let changed_target = PartialPath::new(
            original.start().clone(),
            EndpointSignature::new_scoped(
                BindingNodeId::context_local(991),
                original.end().symbols().clone(),
                original.end().scopes().clone(),
            ),
            original.precedence().to_vec(),
            original.witness().to_vec(),
            original.completion().clone(),
        );
        for changed in [changed_completion, changed_target] {
            let token = stage
                .publish_context_paths(&live, |writer| writer.insert(shared, &changed))
                .unwrap()
                .unwrap();
            let error = DemandSelectedOverlayBlueprint::delta(token, &paths, base_token, &live)
                .err()
                .expect("differing cells remain a hard collision");
            assert!(
                error
                    .to_string()
                    .contains("demand context collides with base paths"),
                "{error}"
            );
            assert!(
                DemandSelectedOverlayBlueprint::new(token)
                    .check_base_candidates(&paths, &base, &[shared], &live)
                    .is_err()
            );
        }
    }

    /// Inject cancellation at the actual base-to-context handoff, after the base
    /// has filled only part of the adapter's pending output page.
    struct CancelBeforeContextAdditions<'a>(&'a dyn SelectedContextPathSource);

    impl SelectedContextPathSource for CancelBeforeContextAdditions<'_> {
        fn visit_context_forward_additions(
            &self,
            token: brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextPathToken,
            requests: &[BatchCandidateRequest],
            completion: brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateCompletionOutcome,
            maximum_page_rows: usize,
            cancellation: &CancellationToken,
            session: Option<&ResolutionSession>,
            visitor: &mut dyn FnMut(
                &[brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateMatch],
            ) -> Result<bool>,
        ) -> Result<
            brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateCompletionOutcome,
        > {
            cancellation.cancel();
            self.0.visit_context_forward_additions(
                token,
                requests,
                completion,
                maximum_page_rows,
                cancellation,
                session,
                visitor,
            )
        }
        fn visit_context_reverse_additions(
            &self,
            token: brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextPathToken,
            requests: &[BatchCandidateRequest],
            completion: brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateCompletionOutcome,
            maximum_page_rows: usize,
            cancellation: &CancellationToken,
            session: Option<&ResolutionSession>,
            visitor: &mut dyn FnMut(
                &[brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateMatch],
            ) -> Result<bool>,
        ) -> Result<
            brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateCompletionOutcome,
        > {
            self.0.visit_context_reverse_additions(
                token,
                requests,
                completion,
                maximum_page_rows,
                cancellation,
                session,
                visitor,
            )
        }
        fn context_paths(
            &self,
            token: brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextPathToken,
            cancellation: &CancellationToken,
        ) -> Result<
            Option<
                Vec<(
                    CandidatePathIdentity,
                    brokk_bifrost_analysis::analyzer::resolution::model::PartialPath,
                )>,
            >,
        > {
            self.0.context_paths(token, cancellation)
        }
        fn hydrate_context_paths(
            &self,
            token: brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextPathToken,
            candidates: &[CandidatePathIdentity],
            cancellation: &CancellationToken,
        ) -> Result<
            Option<
                Vec<(
                    CandidatePathIdentity,
                    brokk_bifrost_analysis::analyzer::resolution::model::PartialPath,
                )>,
            >,
        > {
            self.0
                .hydrate_context_paths(token, candidates, cancellation)
        }
    }

    #[test]
    fn sql_context_adapter_cancelled_handoff_drops_partial_base_page() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
        let selection = fixture.open_ready(&[]);
        let live = CancellationToken::new();
        let base = SelectedResolutionLexicalSource::new_on_demand(&selection);
        let requests = root_request();
        let ordinary = base.match_forward_candidates(&requests, &live).unwrap();
        assert!(!ordinary.matches().is_empty());
        let stage = SelectedResolutionStage::new(&selection);
        let token = stage
            .publish_context_paths(&live, |_| Ok(true))
            .unwrap()
            .unwrap();
        let cancel_context = CancelBeforeContextAdditions(&base);
        let source = SelectedContextPathFragmentSource::new(&base, &cancel_context, token, None);
        let cancellation = CancellationToken::new();
        let mut callbacks = 0;
        let result = source
            .visit_forward_candidate_match_pages_limited(
                &requests,
                ordinary.matches().len() + 1,
                None,
                &cancellation,
                &mut |_| {
                    callbacks += 1;
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(callbacks, 0);
        assert!(
            result
                .unconditional_completion()
                .contains_reason(ResolutionIncompleteReason::Cancelled)
        );
        assert_eq!(result.branch_completions(), ordinary.branch_completions());
    }

    #[test]
    fn borrowed_row_seam_preserves_candidate_results_and_session_work() {
        let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
        let selection = fixture.open_ready(&[]);
        let live = CancellationToken::new();
        let raw = SelectedResolutionLexicalSource::new_on_demand(&selection);
        let observed = SeamProfiled::observing(&raw);
        let requests = root_request();
        let baseline = raw.match_forward_candidates(&requests, &live).unwrap();
        assert!(!baseline.matches().is_empty());
        {
            let budget = ReceiverAnalysisBudget::default();
            let read = |source: &dyn BatchResolutionFragmentSource| {
                let session = ResolutionSession::bounded(budget, None);
                let mut rows = Vec::new();
                let outcome = source
                    .visit_forward_candidate_match_pages_limited(
                        &requests,
                        2,
                        Some(&session),
                        &live,
                        &mut |page| {
                            rows.extend_from_slice(page);
                            Ok(true)
                        },
                    )
                    .unwrap();
                (rows, outcome, session.finish(()).work().scope_nodes)
            };
            let (rows, outcome, work) = read(&raw);
            let (observed_rows, observed_outcome, observed_work) = read(&observed);
            assert_eq!(observed_rows, rows);
            assert_eq!(
                observed_outcome.unconditional_completion(),
                outcome.unconditional_completion()
            );
            assert_eq!(
                observed_outcome.branch_completions(),
                outcome.branch_completions()
            );
            assert_eq!(
                observed_work, work,
                "observation must not charge a second visitor budget"
            );
        }
    }

    #[test]
    fn selected_row_fragment_inventory_preserves_page_boundaries_stop_and_cancel() {
        use brokk_bifrost_analysis::analyzer::resolution::fact_source::MAX_TYPED_FACT_ROWS_PER_PAGE;

        use brokk_bifrost_analysis::analyzer::resolution::fact_source::TypedFactReadTerminal;
        for count in [
            0,
            1,
            MAX_TYPED_FACT_ROWS_PER_PAGE,
            MAX_TYPED_FACT_ROWS_PER_PAGE + 1,
        ] {
            let fixture = crate::selection_fixture_support::JvmSelectionFixture::shared_blob(count);
            let selection = fixture.open_ready(&[]);
            let expected = selection
                .mounts()
                .unwrap()
                .iter()
                .map(|mount| mount.fragment_id())
                .collect::<Vec<_>>();
            let raw = SelectedResolutionTypedSource::new_on_demand(&selection);
            let observed = SeamProfiled::observing(&raw);
            let live = CancellationToken::new();
            let mut rows = Vec::new();
            let mut sizes = Vec::new();
            let outcome = observed
                .visit_selected_fragment_pages(
                    &live,
                    &mut FactPageVisitor::new(&mut |page| {
                        rows.extend_from_slice(page);
                        sizes.push(page.len());
                        Ok(true)
                    }),
                )
                .unwrap();
            assert_eq!(rows, expected);
            assert!(outcome.is_exhausted());
            assert_eq!(outcome.evidence(), &ResolutionCompletion::Complete);
            assert_eq!(
                sizes,
                expected
                    .chunks(MAX_TYPED_FACT_ROWS_PER_PAGE)
                    .map(<[_]>::len)
                    .collect::<Vec<_>>()
            );
            if count > MAX_TYPED_FACT_ROWS_PER_PAGE {
                let mut stopped_rows = Vec::new();
                let stopped = observed
                    .visit_selected_fragment_pages(
                        &live,
                        &mut FactPageVisitor::new(&mut |page| {
                            stopped_rows.extend_from_slice(page);
                            Ok(false)
                        }),
                    )
                    .unwrap();
                assert_eq!(stopped.terminal(), TypedFactReadTerminal::Stopped);
                assert_eq!(stopped_rows, expected[..MAX_TYPED_FACT_ROWS_PER_PAGE]);
                let token = CancellationToken::new();
                let mut cancelled_rows = Vec::new();
                let cancelled = observed
                    .visit_selected_fragment_pages(
                        &token,
                        &mut FactPageVisitor::new(&mut |page| {
                            cancelled_rows.extend_from_slice(page);
                            token.cancel();
                            Ok(true)
                        }),
                    )
                    .unwrap();
                assert!(cancelled.is_cancelled());
                assert_eq!(cancelled_rows, expected[..MAX_TYPED_FACT_ROWS_PER_PAGE]);
                assert!(
                    observed
                        .visit_selected_fragment_pages(
                            &token,
                            &mut FactPageVisitor::new(&mut |_| {
                                panic!("pre-cancelled inventory cannot publish a page")
                            })
                        )
                        .unwrap()
                        .is_cancelled()
                );
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17104: a hidden ancestor closed constructor coverage even though constructors are declared, never inherited"
    )]
    fn hidden_parent_keeps_constructor_coverage_but_opens_inherited_lookup() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{MemberFact, TypeFact};
        use brokk_bifrost_analysis::native_resolution_test_support::{
            ExternalOwnerIdentity, TypedFactRequest,
        };
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;

        let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
        let types: Vec<TypeFact> = serde_json::from_value(serde_json::json!([{
            "id":"visible", "name":"example.Visible", "type_kind":"class", "visibility":"public",
            "locator":{"kind":"artifact","path":"fixture.jar","symbol":"example.Visible"},
            "jvm_inventory":{"callables_complete":true,"values_complete":true,"types_complete":true,
                "supertypes_complete":true,"supertypes":[{"hierarchy_kind":"extends","target":{"kind":"declared","id":"hidden"}}],"additional_members":[],"nested_types":[]}
        }, {
            "id":"hidden", "name":"example.Hidden", "type_kind":"class", "visibility":"package",
            "locator":{"kind":"artifact","path":"fixture.jar","symbol":"example.Hidden"},
            "jvm_hierarchy_only":{"module":null,"package":"example","enclosing":[],"declaration":"hidden"}
        }])).unwrap();
        let members: Vec<MemberFact> = serde_json::from_value(serde_json::json!([{
            "id":"ctor", "owner":"visible", "name":"<init>", "member_kind":"constructor", "visibility":"public",
            "signature":{"parameters":[]}, "callable_family_complete":true,
            "locator":{"kind":"artifact","path":"fixture.jar","symbol":"<init>()V"}
        }])).unwrap();
        let projection = brokk_bifrost_analysis::analyzer::store::jvm_external_inventory::jvm_external_projection(
            "hidden-coverage".into(), "fixture".into(), &types, &members, true, &Default::default(),
        ).unwrap();
        fixture
            .store
            .publish_jvm_external_projection(|| Ok(Some(projection)), || false)
            .unwrap();
        let provider =
            brokk_bifrost_analysis::analyzer::store::model_catalog::jvm_external_provider_id(
                "hidden-coverage",
            );
        let selection = fixture.open_ready(&[]);
        let owner = ExternalOwnerIdentity {
            provider_id: provider.clone().into(),
            owner_fqn: "example.Visible".into(),
        };
        let (source, definitions) = SelectedResolutionTypedSource::new_on_demand(&selection)
            .with_external_owner_test_inventory(vec![provider], &[owner]);
        let live = CancellationToken::new();
        let mut scopes = Vec::new();
        source
            .visit_member_scope_pages_for_definitions(
                TypedFactRequest::new(&definitions),
                &live,
                &mut FactPageVisitor::new(&mut |page| {
                    scopes.extend_from_slice(page);
                    Ok(true)
                }),
            )
            .unwrap();
        assert_eq!(scopes.len(), 1);
        let coverage = scopes[0].row().external_coverage().unwrap();
        // The owner declares its own constructors and inherits none, so the
        // hidden ancestor only opens the inherited lookup.
        assert!(
            coverage.covers(ResolutionNamespace::Constructor),
            "{coverage:?}"
        );
        assert!(
            !coverage.covers(ResolutionNamespace::Callable),
            "{coverage:?}"
        );
        assert!(!coverage.supertypes_complete);
        let mut parents = Vec::new();
        source
            .visit_supertype_pages_for_definitions(
                TypedFactRequest::new(&definitions),
                &live,
                &mut FactPageVisitor::new(&mut |page| {
                    parents.extend_from_slice(page);
                    Ok(true)
                }),
            )
            .unwrap();
        assert!(parents.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21138: uncertified provider rows cannot close intrinsic-shadowing hierarchy coverage"
    )]
    fn java_compiler_parent_names_are_not_declarations_or_closed_hierarchy() {
        use brokk_bifrost_analysis::native_resolution_test_support::{
            ExternalOwnerIdentity, TypedFactRequest,
        };
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        for owner in ["java.lang.Record", "java.lang.annotation.Annotation"] {
            let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
            fixture.store.conn.execute_fixture(move |connection| {
                for provider in ["left", "right"] {
                    connection.execute("INSERT INTO jvm_external_provider_publications(provider_id,semantic_sha256,source_identity,projection_identity,publication_state) VALUES(?1,?1,'fixture',zeroblob(32),'uncertified')", [provider]).unwrap();
                    connection
                        .execute(
                            "INSERT INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete) VALUES (?1, ?2, 1, 1, 1, 1)",
                            rusqlite::params![provider, owner],
                        )
                        .unwrap();
                }
            });
            let selection = fixture.open_ready(&[]);
            let live = CancellationToken::new();
            for providers in [
                Vec::new(),
                vec!["left".to_owned()],
                vec!["left".to_owned(), "right".to_owned()],
            ] {
                let selected = !providers.is_empty();
                let identities =
                    ["jvm-intrinsic", "left", "right"].map(|provider| ExternalOwnerIdentity {
                        provider_id: provider.into(),
                        owner_fqn: owner.into(),
                    });
                let (source, definitions) =
                    SelectedResolutionTypedSource::new_on_demand(&selection)
                        .with_external_owner_test_inventory(providers, &identities);
                assert_eq!(
                    source
                        .jvm_intrinsic_owner_is_unshadowed(owner, &live)
                        .unwrap(),
                    !selected
                );
                let mut scopes = Vec::new();
                source
                    .visit_member_scope_pages_for_definitions(
                        TypedFactRequest::new(&definitions[..1]),
                        &live,
                        &mut FactPageVisitor::new(&mut |page| {
                            scopes.extend_from_slice(page);
                            Ok(true)
                        }),
                    )
                    .unwrap();
                assert_eq!(
                    scopes.len(),
                    usize::from(!selected),
                    "selected or ambiguous provider must block intrinsic certificate: {scopes:?}"
                );
                if !selected {
                    let coverage = scopes[0].row().external_coverage().unwrap();
                    assert!(
                        coverage.member_names_only && !coverage.supertypes_complete,
                        "{coverage:?}"
                    );
                    assert!(
                        coverage.covers(ResolutionNamespace::Callable)
                            && coverage.covers(ResolutionNamespace::Value)
                            && coverage.covers(ResolutionNamespace::Type)
                    );
                    assert!(!coverage.covers(ResolutionNamespace::Constructor));
                } else {
                    let mut acquired = Vec::new();
                    source
                        .visit_member_scope_pages_for_definitions(
                            TypedFactRequest::new(&definitions[1..2]),
                            &live,
                            &mut FactPageVisitor::new(&mut |page| {
                                acquired.extend_from_slice(page);
                                Ok(true)
                            }),
                        )
                        .unwrap();
                    assert_eq!(acquired.len(), 1);
                    let coverage = acquired[0].row().external_coverage().unwrap();
                    // These fixture rows are explicitly uncertified: even a
                    // set owner bit cannot close their supertype inventory.
                    assert!(
                        !coverage.supertypes_complete && !coverage.member_names_only,
                        "{coverage:?}"
                    );
                }
                let mut members = Vec::new();
                source
                    .visit_member_owner_pages_for_owners(
                        TypedFactRequest::new(&definitions[..1]),
                        &live,
                        &mut FactPageVisitor::new(&mut |page| {
                            members.extend_from_slice(page);
                            Ok(true)
                        }),
                    )
                    .unwrap();
                assert!(
                    members.is_empty(),
                    "names-only certificate invents no declarations: {members:?}"
                );
                let mut parents = Vec::new();
                source
                    .visit_supertype_pages_for_definitions(
                        TypedFactRequest::new(&definitions[..1]),
                        &live,
                        &mut FactPageVisitor::new(&mut |page| {
                            parents.extend_from_slice(page);
                            Ok(true)
                        }),
                    )
                    .unwrap();
                assert!(
                    parents.is_empty(),
                    "names-only certificate invents no parent edges: {parents:?}"
                );
            }
            assert!(
                brokk_bifrost_jvm::intrinsics::language_closed_owner_member_inventory(
                    Language::Java,
                    owner
                )
                .is_some()
            );
            assert!(
                brokk_bifrost_jvm::intrinsics::language_closed_owner_member_inventory(
                    Language::Kotlin,
                    owner
                )
                .is_none()
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6141: a closed String inventory hid a selected declaration provider's member"
    )]
    fn selected_string_provider_blocks_intrinsic_absence() {
        use brokk_bifrost_analysis::native_resolution_test_support::{
            ExternalOwnerIdentity, TypedFactRequest,
        };

        let fixture = crate::selection_fixture_support::JvmSelectionFixture::new(1);
        fixture.store.conn.execute_fixture(|connection| {
            connection.execute("INSERT INTO jvm_external_provider_publications(provider_id,semantic_sha256,source_identity,projection_identity,publication_state) VALUES('selected-string','fixture','fixture',zeroblob(32),'uncertified')", []).unwrap();
            connection.execute(
                "INSERT INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete) VALUES ('selected-string', 'java.lang.String', 0, 0, 0, 0)",
                [],
            ).unwrap();
        });
        let selection = fixture.open_ready(&[]);
        let live = CancellationToken::new();
        let intrinsic_owner = ExternalOwnerIdentity {
            provider_id: std::sync::Arc::from("jvm-intrinsic"),
            owner_fqn: std::sync::Arc::from("java.lang.String"),
        };
        let declaration_owner = ExternalOwnerIdentity {
            provider_id: std::sync::Arc::from("selected-string"),
            owner_fqn: std::sync::Arc::from("java.lang.String"),
        };
        for providers in [Vec::new(), vec!["selected-string".to_owned()]] {
            let selected = !providers.is_empty();
            let (source, definitions) = SelectedResolutionTypedSource::new_on_demand(&selection)
                .with_external_owner_test_inventory(
                    providers,
                    &[intrinsic_owner.clone(), declaration_owner.clone()],
                );
            let intrinsic = definitions[0];
            // Fixed-universe receivers ask this same selected-authority question
            // without needing an external-owner identity in the context registry.
            assert_eq!(
                source
                    .jvm_intrinsic_owner_is_unshadowed("java.lang.String", &live)
                    .unwrap(),
                !selected
            );
            let observed = SeamProfiled::observing(&source);
            assert_eq!(
                observed
                    .jvm_intrinsic_owner_is_unshadowed("java.lang.String", &live)
                    .unwrap(),
                !selected
            );
            let mut scopes = Vec::new();
            source
                .visit_member_scope_pages_for_definitions(
                    TypedFactRequest::new(&[intrinsic]),
                    &live,
                    &mut FactPageVisitor::new(&mut |page| {
                        scopes.extend_from_slice(page);
                        Ok(true)
                    }),
                )
                .unwrap();
            assert_eq!(
                scopes.is_empty(),
                selected,
                "an intrinsic identity cannot synthesize completeness over selected provider rows: {scopes:?}"
            );
            if selected {
                let definition = definitions[1];
                let mut scopes = Vec::new();
                source
                    .visit_member_scope_pages_for_definitions(
                        TypedFactRequest::new(&[definition]),
                        &live,
                        &mut FactPageVisitor::new(&mut |page| {
                            scopes.extend_from_slice(page);
                            Ok(true)
                        }),
                    )
                    .unwrap();
                assert_eq!(scopes.len(), 1);
                let coverage = scopes[0].row().external_coverage().unwrap();
                assert!(
                    !coverage.callables_complete
                        && !coverage.values_complete
                        && !coverage.types_complete
                        && !coverage.supertypes_complete
                        && !coverage.member_names_only
                );
            }
        }
    }
}
