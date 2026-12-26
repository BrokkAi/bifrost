#[cfg(test)]
mod rust_departing_tests_tests {
    use brokk_bifrost_analysis::analyzer::semantic::HeapOracle;

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticValueKind;
    use brokk_bifrost_analysis::analyzer::semantic::oracle::heap::PointsToResult;
    use brokk_bifrost_analysis::analyzer::semantic::oracle::limits::OracleLimits;
    use brokk_bifrost_analysis::analyzer::semantic::oracle::model::AbstractObjectIdentity;
    use brokk_bifrost_analysis::analyzer::semantic::oracle::model::DurableCallContext;
    use brokk_bifrost_analysis::analyzer::semantic::oracle::model::ObservationPhase;
    use brokk_bifrost_analysis::analyzer::semantic::oracle::model::OracleCallContext;
    use brokk_bifrost_analysis::analyzer::semantic::oracle::model::ValueAtPoint;
    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticBudget;
    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticOutcome;
    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticRequest;
    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticWork;
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::common::WorkStager;
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::incoming_actual_queries;
    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::analyzer::model::ProjectFile;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "#4929: one source judgement enumerated the same formal's callers once per observation"
    )]
    fn incoming_actual_is_rebased_to_the_callee_with_query_context() {
        let source = r#"
struct Payload(u8);

fn helper(payload: &Payload) {
    let observed = payload;
    let _byte = observed.0;
}

fn caller() {
    let payload = Payload(1);
    helper(&payload);
}
"#;
        let fixture = AnalyzerFixture::new_for_language(Language::Rust, &[("src/lib.rs", source)]);
        crate::engine_tests::prepare_rust_resolution(&fixture.analyzer);
        let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = fixture
            .analyzer
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("Rust semantic materialization runs")
            .available_value()
            .cloned()
            .expect("Rust semantic artifact is available");
        let helper_semantics = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.values().iter().any(|value| {
                    matches!(value.kind, SemanticValueKind::Parameter { ordinal: 0, .. })
                })
            })
            .expect("helper procedure with a formal parameter");
        let formal = helper_semantics
            .values()
            .iter()
            .find(|value| matches!(value.kind, SemanticValueKind::Parameter { ordinal: 0, .. }))
            .expect("helper formal value");
        let helper = artifact
            .procedure_handle(helper_semantics.id())
            .expect("helper procedure handle");
        let caller_semantics = artifact
            .procedures()
            .iter()
            .find(|procedure| !procedure.call_sites().is_empty())
            .expect("caller procedure with the helper call");
        let caller = artifact
            .procedure_handle(caller_semantics.id())
            .expect("caller procedure handle");
        let incoming_call = caller_semantics
            .call_sites()
            .first()
            .expect("caller invokes the helper");
        let incoming_call = caller
            .call_site_handle(incoming_call.id)
            .expect("helper call handle");
        let identity_context =
            OracleCallContext::bounded(vec![incoming_call], OracleLimits::default());
        let durable_context = DurableCallContext::of(&identity_context)
            .expect("query call context has a durable form");
        let query = ValueAtPoint::new(
            helper
                .value_handle(formal.id)
                .expect("helper parameter handle"),
            helper
                .point_handle(helper_semantics.entry_point())
                .expect("helper entry point"),
            ObservationPhase::BeforeEffects,
            identity_context.clone(),
        )
        .expect("formal observation");
        let oracle = fixture.analyzer.semantic_oracle_provider();
        let mut budget = SemanticBudget::default();
        let outcome = oracle
            .pointees(
                &query,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("helper formal points-to query validates");
        assert_eq!(
            oracle
                .incoming_actuals
                .actuals
                .account(|actuals| actuals.lock().expect("incoming actual memo poisoned").len()),
            1
        );
        let request = SemanticRequest::new(&mut budget, &cancellation);
        let mut hit = WorkStager::new(&request);
        incoming_actual_queries(
            &oracle,
            &helper,
            formal.id,
            &identity_context,
            *oracle.limits(),
            &mut hit,
            &cancellation,
        )
        .unwrap_or_else(|_| panic!("completed incoming query must be reusable"));
        assert_eq!(
            hit.work,
            SemanticWork::default(),
            "memo hits charge no work"
        );
        let mut reused_budget = SemanticBudget::default();
        let reused = oracle
            .pointees(
                &query,
                &mut SemanticRequest::new(&mut reused_budget, &cancellation),
            )
            .expect("memoized points-to query validates");
        // Each points-to result owns a fresh provenance arena. Compare the
        // semantic answer, not those deliberately distinct arena handles.
        let answer = |outcome: &SemanticOutcome<PointsToResult>| {
            let objects = outcome
                .available_value()
                .expect("points-to answer")
                .objects();
            (
                objects.coverage(),
                objects
                    .candidates()
                    .iter()
                    .map(|candidate| {
                        (
                            candidate
                                .value()
                                .identity()
                                .durable_identity()
                                .expect("durable object"),
                            candidate.value().cardinality(),
                            candidate.proof().clone(),
                            candidate.completeness().clone(),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(answer(&reused), answer(&outcome));
        // A new provider starts with an empty incoming-actual memo.
        let fresh_oracle = fixture.analyzer.semantic_oracle_provider();
        let mut fresh_budget = SemanticBudget::default();
        let fresh = fresh_oracle
            .pointees(
                &query,
                &mut SemanticRequest::new(&mut fresh_budget, &cancellation),
            )
            .expect("unmemoized points-to query validates");
        assert_eq!(answer(&fresh), answer(&reused));
        let points_to = outcome
            .available_value()
            .expect("partial results retain the substituted candidate");
        let candidate = points_to
            .objects()
            .candidates()
            .iter()
            .find(|candidate| {
                matches!(
                    candidate.value().identity(),
                    AbstractObjectIdentity::CallSubstitution {
                        procedure,
                        context,
                        ..
                    } if procedure == &helper && context == &identity_context
                )
            })
            .expect("incoming candidate is owned by the helper and records its call context");
        assert!(matches!(
            candidate
                .value()
                .identity()
            .durable_identity()
            .expect("callee-scoped identity has a durable form"),
            crate::analyzer::semantic::DurableObjectIdentity::CallSubstitution {
                context,
                ..
            } if context == durable_context
        ));
    }

    #[test]
    #[hardwon(
        "#15179: each formal and each new oracle of one request enumerated the same callee's callers again"
    )]
    fn one_request_enumerates_a_callees_callers_once() {
        let source = r#"
struct Payload(u8);

fn helper(first: &Payload, second: &Payload) {
    let _bytes = (first.0, second.0);
}

fn caller() {
    let first = Payload(1);
    let second = Payload(2);
    helper(&first, &second);
}
"#;
        let fixture = AnalyzerFixture::new_for_language(Language::Rust, &[("src/lib.rs", source)]);
        crate::engine_tests::prepare_rust_resolution(&fixture.analyzer);
        let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = fixture
            .analyzer
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("Rust semantic materialization runs")
            .available_value()
            .cloned()
            .expect("Rust semantic artifact is available");
        let helper_semantics = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.values().iter().any(|value| {
                    matches!(value.kind, SemanticValueKind::Parameter { ordinal: 1, .. })
                })
            })
            .expect("helper procedure with two formal parameters");
        let helper = artifact
            .procedure_handle(helper_semantics.id())
            .expect("helper procedure handle");
        let analyzer = fixture.analyzer.analyzer();
        let _request = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
        for ordinal in [0, 1] {
            let formal = helper_semantics
                .values()
                .iter()
                .find(|value| {
                    matches!(value.kind, SemanticValueKind::Parameter { ordinal: found, .. } if found == ordinal)
                })
                .expect("helper formal value");
            let query = ValueAtPoint::new(
                helper
                    .value_handle(formal.id)
                    .expect("helper parameter handle"),
                helper
                    .point_handle(helper_semantics.entry_point())
                    .expect("helper entry point"),
                ObservationPhase::BeforeEffects,
                OracleCallContext::empty(),
            )
            .expect("formal observation");
            // The typestate compiler builds one provider per operation, so the
            // enumeration must outlive the provider that ran it.
            let oracle = fixture.analyzer.semantic_oracle_provider();
            let mut budget = SemanticBudget::default();
            let outcome = oracle
                .pointees(
                    &query,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("helper formal points-to query validates");
            assert!(
                outcome.available_value().is_some_and(|points_to| points_to
                    .objects()
                    .candidates()
                    .iter()
                    .any(|candidate| matches!(
                        candidate.value().identity(),
                        AbstractObjectIdentity::CallSubstitution { procedure, .. }
                            if procedure == &helper
                    ))),
                "formal {ordinal} resolves through the caller's actual"
            );
        }
        assert_eq!(
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::incoming_caller_enumerations_for_test(
                analyzer
            ),
            1
        );
    }

    #[test]
    #[hardwon("#22811: one caller file that cannot be lowered ended every points-to query")]
    fn a_caller_file_that_cannot_be_lowered_leaves_the_incoming_actuals_open() {
        let bad = "src/bad_caller_22811.rs";
        let [intact, refused] = [false, true].map(|refused| {
            let _rejection = refused.then(|| {
                brokk_bifrost_analysis::analyzer::semantic::reject_artifacts_at_path_for_test(bad)
            });
            let fixture = AnalyzerFixture::new_for_language(
                Language::Rust,
                &[
                    (
                        "src/lib.rs",
                        "pub mod helper;\npub mod good;\npub mod bad_caller_22811;\n",
                    ),
                    (
                        "src/helper.rs",
                        "pub fn helper(payload: &u8) -> u8 { *payload }\n",
                    ),
                    (
                        "src/good.rs",
                        "pub fn good() -> u8 { crate::helper::helper(&1) }\n",
                    ),
                    (bad, "pub fn bad() -> u8 { crate::helper::helper(&2) }\n"),
                ],
            );
            crate::engine_tests::prepare_rust_resolution(&fixture.analyzer);
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = fixture
                .analyzer
                .materialize_program_semantics(
                    &ProjectFile::new(fixture.project_root(), "src/helper.rs"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("the callee is intact")
                .available_value()
                .cloned()
                .expect("the callee has an artifact");
            let (procedure, formal) = artifact
                .procedures()
                .iter()
                .find_map(|procedure| {
                    procedure
                        .values()
                        .iter()
                        .find(|value| {
                            matches!(value.kind, SemanticValueKind::Parameter { ordinal: 0, .. })
                        })
                        .map(|value| (procedure.id(), value.id))
                })
                .expect("the helper has one formal");
            let oracle = fixture.analyzer.semantic_oracle_provider();
            let mut staged = WorkStager::new(&SemanticRequest::new(&mut budget, &cancellation));
            let actuals = incoming_actual_queries(
                &oracle,
                &artifact.procedure_handle(procedure).expect("the helper"),
                formal,
                &OracleCallContext::empty(),
                *oracle.limits(),
                &mut staged,
                &cancellation,
            )
            .unwrap_or_else(|_| panic!("a caller file must not end the query"));
            (actuals.candidates.len(), actuals.open)
        });
        assert_eq!(intact, (2, false));
        assert_eq!(refused, (1, true));
    }
}
