#[cfg(test)]
mod js_ts_extraction_tests {
    use brokk_bifrost_analysis::analyzer::semantic::{ProcedureHandle, SemanticWork};

    use brokk_bifrost_analysis::analyzer::semantic::DispatchOracle;
    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::read_verification::ChangedFacts;

    use brokk_bifrost_analysis::analyzer::semantic::invalidation::DerivedArtifactId;

    use brokk_bifrost_analysis::analyzer::read_verification::HeadInputs;

    use brokk_bifrost_analysis::analyzer::semantic::read_ledger::IndexFamily;

    use brokk_bifrost_analysis::analyzer::invalidation::InvalidationReason;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_analysis::analyzer::semantic::read_ledger::LookupKind;

    use brokk_bifrost_analysis::analyzer::read_verification::LookupMemo;

    use brokk_bifrost_analysis::analyzer::semantic::read_ledger::LookupQuestion;

    use brokk_bifrost_analysis::analyzer::read_verification::LookupReplayLimits;

    use brokk_bifrost_analysis::analyzer::read_verification::NoSummaryAnswers;

    use brokk_bifrost_analysis::analyzer::read_verification::ProcedureDispatchReadCallError;

    use brokk_bifrost_core::analyzer::model::Range;

    use brokk_bifrost_analysis::analyzer::semantic::read_ledger::ReadKey;

    use brokk_bifrost_analysis::analyzer::read_verification::ReadVerdict;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticBudget;

    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticRequest;

    use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;

    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    use brokk_bifrost_analysis::analyzer::read_verification::procedure_dispatch_read_call;

    use brokk_bifrost_analysis::analyzer::read_verification::verify_procedure_dispatch_read;

    use brokk_bifrost_analysis::analyzer::read_verification::verify_read_set;

    use brokk_bifrost_analysis::analyzer::read_verification::verify_read_set_for_artifact;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::ClassIdentity;

    use brokk_bifrost_analysis::analyzer::semantic::ids::DeclarationSegment;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::DispatchHint;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::DispatchHintCallSiteKey;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::DispatchHintSet;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::DispatchHints;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::MemberDeclaration;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::SourceSite;

    use brokk_bifrost_analysis::analyzer::semantic::type_flow::SourceSiteKind;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic::icfg::WorkspaceIcfgProvider;
    use brokk_bifrost_test_macros::hardwon;
    fn workspace(alpha: &str) -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::with_language(Language::TypeScript)
            .file("src/alpha.ts", alpha)
            .file("src/beta.ts", "export function beta() {\n  return 2;\n}\n")
            .build()
    }
    const ORIGINAL: &str = "export function alpha() {\n  return 1;\n}\n";
    fn wrapper_procedure(
        project: &crate::inline_project::BuiltInlineTestProject,
        analyzer: &WorkspaceAnalyzer,
    ) -> ProcedureHandle {
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = analyzer
            .materialize_program_semantics(
                &project.file("src/main.ts"),
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("TypeScript semantic materialization")
            .available_value()
            .cloned()
            .expect("TypeScript semantic artifact");
        artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(DeclarationSegment::name)
                    == Some("wrapper")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("wrapper procedure")
    }
    fn dispatch_read(
        project: &crate::inline_project::BuiltInlineTestProject,
        analyzer: &WorkspaceAnalyzer,
    ) -> (ReadKey, Range) {
        let cancellation = CancellationToken::default();
        let procedure = wrapper_procedure(project, analyzer);
        let call = procedure
            .semantics()
            .call_sites()
            .first()
            .and_then(|call| procedure.call_site_handle(call.id))
            .expect("wrapper call");
        let range = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(&call)
            .expect("exact wrapper call range");
        let mut dispatch_budget = SemanticBudget::default();
        let outcome = analyzer
            .semantic_oracle_provider()
            .resolve_call(
                &call,
                &mut SemanticRequest::new(&mut dispatch_budget, &cancellation),
            )
            .expect("wrapper dispatch");
        let brokk_bifrost_analysis::analyzer::semantic::DispatchReadAttribution::Attributed(read) =
            brokk_bifrost_analysis::analyzer::semantic::icfg::dispatch_read_attribution(
                &call, &outcome,
            )
        else {
            panic!("one exact authored call must have a replayable read")
        };
        (read, range)
    }
    #[test]
    fn procedure_dispatch_read_survives_a_preceding_sibling_edit() {
        let base = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "src/main.ts",
                concat!(
                    "function sibling() { return 1; }\n",
                    "function leaf(value: number) { return value; }\n",
                    "export function wrapper(value: number) { return leaf(value); }\n",
                ),
            )
            .build();
        let head = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "src/main.ts",
                concat!(
                    "function sibling() { return 1000000; }\n",
                    "function leaf(value: number) { return value; }\n",
                    "export function wrapper(value: number) { return leaf(value); }\n",
                ),
            )
            .build();
        let base_analyzer = base.workspace_analyzer(AnalyzerConfig::default());
        let head_analyzer = head.workspace_analyzer(AnalyzerConfig::default());
        let (read, base_range) = dispatch_read(&base, &base_analyzer);
        let (head_read, head_range) = dispatch_read(&head, &head_analyzer);

        assert_ne!(base.root(), head.root(), "the mount must not enter the key");
        assert_ne!(
            base_range, head_range,
            "the absolute call moved with its sibling"
        );
        assert_eq!(read, head_read, "question and answer are procedure-local");
        assert!(matches!(
            &read,
            ReadKey::Lookup {
                kind: LookupKind::ProcedureDispatch,
                question: LookupQuestion::CallSite { .. },
                ..
            }
        ));

        let changed = ChangedFacts::between(&base_analyzer, &head_analyzer);
        assert_eq!(
            verify_read_set(
                &head_analyzer,
                &changed,
                &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                std::slice::from_ref(&read),
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            ),
            ReadVerdict::Unchanged
        );
    }
    #[test]
    fn structured_procedure_dispatch_read_address_preserves_interruptions() {
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "src/main.ts",
                concat!(
                    "function leaf(value: number) { return value; }\n",
                    "export function wrapper(value: number) { return leaf(value); }\n",
                ),
            )
            .build();
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        let (read, _) = dispatch_read(&project, &analyzer);
        let procedure = wrapper_procedure(&project, &analyzer);

        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let (call, expected) = procedure_dispatch_read_call(
            &procedure,
            &read,
            &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        )
        .expect("address resolution stays within budget")
        .expect("the read names the live wrapper call");
        assert_eq!(call.procedure(), &procedure);
        let ReadKey::Lookup { digest, .. } = &read else {
            panic!("dispatch attribution is a lookup read")
        };
        assert_eq!(expected, *digest);

        let mut limits = SemanticWork::default_limits();
        limits.call_sites = 1;
        let mut exhausted = SemanticBudget::new(limits).expect("valid tight budget");
        exhausted.charge_work(SemanticWork {
            call_sites: 1,
            ..SemanticWork::default()
        });
        assert!(
            procedure_dispatch_read_call(
                &procedure,
                &read,
                &mut SemanticRequest::new(&mut exhausted, &cancellation),
            )
            .expect("existing-call traversal never refuses")
            .is_some()
        );
        assert!(exhausted.root_work_peak().call_sites > limits.call_sites);
        assert!(exhausted.first_refusal().is_none());

        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let mut cancelled_budget = SemanticBudget::default();
        assert_eq!(
            procedure_dispatch_read_call(
                &procedure,
                &read,
                &mut SemanticRequest::new(&mut cancelled_budget, &cancelled),
            ),
            Err(ProcedureDispatchReadCallError::Cancelled)
        );
    }
    #[test]
    fn exact_procedure_dispatch_replay_uses_the_active_receiver_hints() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "hinted.py",
                concat!(
                    "class A:\n",
                    "    def foo(self):\n",
                    "        return 1\n",
                    "\n",
                    "def caller(x):\n",
                    "    return x.foo()\n",
                ),
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("hinted.py");
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("Python semantic materialization")
            .available_value()
            .cloned()
            .expect("Python semantic artifact");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(DeclarationSegment::name)
                    == Some("caller")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("caller procedure");
        let call = procedure
            .semantics()
            .call_sites()
            .first()
            .and_then(|call| procedure.call_site_handle(call.id))
            .expect("dynamic member call");
        let declarations = workspace.analyzer().get_declarations(&file);
        let class = declarations
            .iter()
            .find(|declaration| declaration.is_class())
            .cloned()
            .expect("class A declaration");
        let member = declarations
            .into_iter()
            .find(|declaration| declaration.terminal_name() == "foo")
            .expect("A.foo declaration");
        let mapping = call
            .procedure()
            .semantics()
            .source_mapping(
                call.procedure()
                    .semantics()
                    .call_site(call.id())
                    .expect("live call")
                    .source,
            )
            .expect("call source mapping");
        let hints = DispatchHints::new(vec![DispatchHintSet::new(
            DispatchHintCallSiteKey::for_call(call.procedure(), call.id()),
            vec![DispatchHint::new(
                MemberDeclaration::Workspace(member),
                ClassIdentity::Workspace(class),
                SourceSite {
                    file,
                    span: mapping.locator.anchor().span(),
                    kind: SourceSiteKind::DeclaredParameter,
                },
            )],
            true,
            brokk_bifrost_analysis::analyzer::semantic::type_flow::DispatchHintProof::Proven,
        )]);
        let hinted = WorkspaceIcfgProvider::with_semantic_model_input_and_hints(
            &workspace,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
            hints,
        );
        let mut attribution_budget = SemanticBudget::default();
        let hinted_outcome = hinted
            .resolve_call(
                &call,
                &mut SemanticRequest::new(&mut attribution_budget, &cancellation),
            )
            .expect("hinted dispatch");
        let brokk_bifrost_analysis::analyzer::semantic::DispatchReadAttribution::Attributed(
            hinted_read,
        ) = brokk_bifrost_analysis::analyzer::semantic::icfg::dispatch_read_attribution(
            &call,
            &hinted_outcome,
        )
        else {
            panic!("the hinted call must have an exact dispatch read")
        };

        let mut hinted_replay_budget = SemanticBudget::default();
        assert!(verify_procedure_dispatch_read(
            &workspace,
            hinted.oracle(),
            &hinted_read,
            &mut SemanticRequest::new(&mut hinted_replay_budget, &cancellation),
        ));

        let unhinted = workspace.semantic_oracle_provider();
        let mut unhinted_replay_budget = SemanticBudget::default();
        assert!(
            !verify_procedure_dispatch_read(
                &workspace,
                &unhinted,
                &hinted_read,
                &mut SemanticRequest::new(&mut unhinted_replay_budget, &cancellation),
            ),
            "a default-provider replay must not certify a hint-dependent read"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6638: a finally body lowered once per exit path left its calls without a replayable dispatch read"
    )]
    fn every_lowered_copy_of_a_finally_call_has_its_own_replayable_dispatch_read() {
        let source = concat!(
            "def stream(source):\n",
            "    try:\n",
            "        gen = iter(source)\n",
            "    except TypeError:\n",
            "        try:\n",
            "            yield from gen\n",
            "        finally:\n",
            "            gen.close()\n",
        );
        let project = InlineTestProject::with_language(Language::Python)
            .file("stream.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("stream.py");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Python semantic materialization")
            .available_value()
            .cloned()
            .expect("Python semantic artifact");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(DeclarationSegment::name)
                    == Some("stream")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("stream procedure");
        let close_start = source.find("gen.close()").expect("close call");
        let close_end = close_start + "gen.close()".len();
        let copies = procedure
            .semantics()
            .call_sites()
            .iter()
            .filter_map(|call| procedure.call_site_handle(call.id))
            .filter(|call| {
                brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(call)
                    .is_ok_and(|range| range.start_byte == close_start && range.end_byte == close_end)
            })
            .collect::<Vec<_>>();
        assert!(
            copies.len() >= 2,
            "the finally body is lowered once per exit path: {copies:#?}"
        );

        let oracle = workspace.semantic_oracle_provider();
        let mut reads = Vec::new();
        for call in &copies {
            let outcome = oracle
                .resolve_call(call, &mut SemanticRequest::new(&mut budget, &cancellation))
                .expect("close dispatch");
            let brokk_bifrost_analysis::analyzer::semantic::DispatchReadAttribution::Attributed(
                read,
            ) = brokk_bifrost_analysis::analyzer::semantic::icfg::dispatch_read_attribution(
                call, &outcome,
            )
            else {
                panic!("every lowered copy has an exact dispatch read: {call:#?}")
            };
            assert!(
                verify_procedure_dispatch_read(
                    &workspace,
                    &oracle,
                    &read,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                ),
                "replay finds the copy the read names: {read:#?}"
            );
            reads.push(read);
        }
        reads.sort_by_key(ReadKey::canonical_digest);
        reads.dedup();
        assert_eq!(reads.len(), copies.len(), "each copy asks its own question");
    }
    #[test]
    fn procedure_dispatch_read_rotates_for_a_different_logical_target() {
        let base = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "src/main.ts",
                concat!(
                    "function leaf(value: number) { return value; }\n",
                    "export function wrapper(value: number) { return leaf(value); }\n",
                ),
            )
            .build();
        let head = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "src/main.ts",
                concat!(
                    "function twig(value: number) { return value; }\n",
                    "export function wrapper(value: number) { return twig(value); }\n",
                ),
            )
            .build();
        let base_analyzer = base.workspace_analyzer(AnalyzerConfig::default());
        let head_analyzer = head.workspace_analyzer(AnalyzerConfig::default());
        let (read, _) = dispatch_read(&base, &base_analyzer);
        let (head_read, _) = dispatch_read(&head, &head_analyzer);

        let (
            ReadKey::Lookup {
                question,
                digest: base_answer,
                ..
            },
            ReadKey::Lookup {
                question: head_question,
                digest: head_answer,
                ..
            },
        ) = (&read, &head_read)
        else {
            panic!("dispatch attribution must be a lookup")
        };
        assert_eq!(
            question, head_question,
            "the call address itself did not move"
        );
        assert_ne!(base_answer, head_answer, "the target lineage must move");

        let changed = ChangedFacts::between(&base_analyzer, &head_analyzer);
        let verdict = verify_read_set(
            &head_analyzer,
            &changed,
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            std::slice::from_ref(&read),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        assert!(matches!(
            verdict.changed().map(|changed| &changed.reason),
            Some(InvalidationReason::DependencyFingerprintChanged { .. })
        ));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: bounded verification refusal widened instead of recomputing the affected unit"
    )]
    fn procedure_dispatch_replay_fails_closed_when_its_exact_call_disappears_or_exceeds_budget() {
        let base = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "src/main.ts",
                concat!(
                    "function leaf(value: number) { return value; }\n",
                    "export function wrapper(value: number) { return leaf(value); }\n",
                ),
            )
            .build();
        let removed = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "src/main.ts",
                concat!(
                    "function leaf(value: number) { return value; }\n",
                    "export function wrapper(value: number) { return value; }\n",
                ),
            )
            .build();
        let base_analyzer = base.workspace_analyzer(AnalyzerConfig::default());
        let removed_analyzer = removed.workspace_analyzer(AnalyzerConfig::default());
        let (read, _) = dispatch_read(&base, &base_analyzer);
        let removed_facts = ChangedFacts::between(&base_analyzer, &removed_analyzer);
        let removed_verdict = verify_read_set(
            &removed_analyzer,
            &removed_facts,
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            std::slice::from_ref(&read),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        assert!(matches!(
            removed_verdict.changed().map(|changed| &changed.reason),
            Some(InvalidationReason::ReverseDependencyEvidenceMissing { .. })
        ));

        let unchanged = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "src/main.ts",
                concat!(
                    "function leaf(value: number) { return value; }\n",
                    "export function wrapper(value: number) { return leaf(value); }\n",
                ),
            )
            .build();
        let unchanged_analyzer = unchanged.workspace_analyzer(AnalyzerConfig::default());
        let unchanged_facts = ChangedFacts::between(&base_analyzer, &unchanged_analyzer);
        let mut limits = LookupReplayLimits::default();
        limits.semantic.procedures = 1;
        use brokk_bifrost_analysis::analyzer::read_verification::{
            KeyVerdict, LookupReplayAnswer, verify_read_key, verify_read_set_for_artifact,
        };
        let artifact =
            DerivedArtifactId::semantic_artifact(StableDigest::sha256(b"dispatch consumer"));
        let expected = InvalidationReason::VerificationUnavailable {
            artifact,
            dependency: read.canonical_digest(),
        };
        let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
        let mut memo = LookupMemo::new();
        for _ in 0..2 {
            let verdict = verify_read_set_for_artifact(
                artifact,
                &unchanged_analyzer,
                &unchanged_facts,
                &inputs,
                std::slice::from_ref(&read),
                limits,
                &NoSummaryAnswers,
                &mut memo,
            );
            let changed = verdict
                .changed()
                .expect("refused verification cannot retain");
            assert_eq!(changed.key, read);
            assert_eq!(changed.reason, expected);
            assert_eq!(changed.reason.stable_label(), "verification_unavailable");
            assert_eq!(changed.reason.artifact(), artifact);
            assert!(changed.reason.to_string().contains("optional verification"));
            assert!(matches!(
                verify_read_key(
                    artifact,
                    &unchanged_analyzer,
                    &unchanged_facts,
                    &inputs,
                    &read,
                    limits,
                    &NoSummaryAnswers,
                    &mut memo,
                ),
                KeyVerdict::MissingEvidence(reason) if reason == expected
            ));
            let ReadKey::Lookup { kind, question, .. } = &read else {
                panic!("dispatch records a lookup")
            };
            assert_eq!(
                memo.answer(
                    &unchanged_analyzer,
                    *kind,
                    question,
                    limits,
                    &NoSummaryAnswers
                ),
                LookupReplayAnswer::Unavailable,
            );
        }
    }
    #[test]
    fn changing_a_canonical_import_invalidates_both_module_keys() {
        let base = workspace(
            "import { value } from 'old_library';\nexport function alpha() { return value; }\n",
        );
        let head = workspace(
            "import { value } from 'new_library';\nexport function alpha() { return value; }\n",
        );
        let changed = ChangedFacts::between(
            &base.workspace_analyzer(AnalyzerConfig::default()),
            &head.workspace_analyzer(AnalyzerConfig::default()),
        );

        assert!(changed.is_complete(), "{:?}", changed.incompleteness());
        for module in ["old_library", "new_library"] {
            assert!(
                changed.contains(IndexFamily::ImportPathSegment, module.as_bytes()),
                "changed canonical import must invalidate module {module}"
            );
        }
    }
    #[test]
    fn a_rename_changes_the_names_of_both_the_old_and_the_new_blob() {
        let base = workspace(ORIGINAL);
        let head = workspace("export function renamed() {\n  return 1;\n}\n");
        let changed = ChangedFacts::between(
            &base.workspace_analyzer(AnalyzerConfig::default()),
            &head.workspace_analyzer(AnalyzerConfig::default()),
        );

        assert!(changed.is_complete(), "{:?}", changed.incompleteness());
        assert!(changed.path_changed(Language::TypeScript, "src/alpha.ts"));
        assert!(!changed.path_changed(Language::TypeScript, "src/beta.ts"));
        for name in ["alpha", "renamed"] {
            assert!(
                changed.contains(IndexFamily::DefinitionExact, name.as_bytes()),
                "the exact name `{name}` must be in the changed set"
            );
            assert!(
                changed.contains(IndexFamily::DefinitionNormalizedTail, name.as_bytes()),
                "the normalized tail `{name}` must be in the changed set"
            );
            assert!(
                changed.contains(IndexFamily::DefinitionIdentifier, name.as_bytes()),
                "the identifier `{name}` must be in the changed set"
            );
        }
        assert!(
            !changed.contains(IndexFamily::DefinitionExact, b"beta"),
            "an untouched file's names must stay out of the changed set"
        );
    }
    /// A probe that found no file at a path is verified by the head's own path
    /// map: still nothing there is still the same answer, and a file there now
    /// is the content change that answers it.
    #[test]
    fn an_absent_path_that_the_head_fills_invalidates_the_unit_that_probed_it() {
        let base = workspace(ORIGINAL);
        let base_analyzer = base.workspace_analyzer(AnalyzerConfig::default());
        let keys = [ReadKey::path_absent(Language::TypeScript, "src/gamma.ts")];
        let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();

        let unchanged_head = workspace(ORIGINAL);
        let unchanged_analyzer = unchanged_head.workspace_analyzer(AnalyzerConfig::default());
        let unchanged = ChangedFacts::between(&base_analyzer, &unchanged_analyzer);
        assert_eq!(
            verify_read_set(
                &unchanged_analyzer,
                &unchanged,
                &inputs,
                &keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            ),
            ReadVerdict::Unchanged,
            "a head that still has no file there answers the probe the same way"
        );

        let filled_head = InlineTestProject::with_language(Language::TypeScript)
            .file("src/alpha.ts", ORIGINAL)
            .file("src/beta.ts", "export function beta() {\n  return 2;\n}\n")
            .file(
                "src/gamma.ts",
                "export function gamma() {\n  return 3;\n}\n",
            )
            .build();
        let filled_analyzer = filled_head.workspace_analyzer(AnalyzerConfig::default());
        let filled = ChangedFacts::between(&base_analyzer, &filled_analyzer);
        let verdict = verify_read_set(
            &filled_analyzer,
            &filled,
            &inputs,
            &keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        let changed = verdict
            .changed()
            .expect("a path the head now has invalidates the probe that found nothing there");
        assert_eq!(
            (changed.reason.stable_label(), changed.key.stable_label()),
            ("input_content_changed", "path_absent"),
            "unexpected verdict {changed:#?}"
        );
    }
    #[test]
    fn explicit_artifact_identity_names_the_changed_read_verdict() {
        let base = workspace(ORIGINAL);
        let head = workspace(ORIGINAL);
        let base_analyzer = base.workspace_analyzer(AnalyzerConfig::default());
        let head_analyzer = head.workspace_analyzer(AnalyzerConfig::default());
        let changed = ChangedFacts::between(&base_analyzer, &head_analyzer);
        let recorded_epoch = StableDigest::sha256(b"recorded-epoch");
        let head_epoch = StableDigest::sha256(b"head-epoch");
        let artifact = DerivedArtifactId::procedure_summary(StableDigest::sha256(b"summary"));
        let inputs = HeadInputs {
            epoch: head_epoch,
            ..brokk_bifrost_analysis::test_support::read_ledger_test_inputs()
        };

        let verdict = verify_read_set_for_artifact(
            artifact,
            &head_analyzer,
            &changed,
            &inputs,
            &[ReadKey::Epoch(recorded_epoch)],
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );

        let changed = verdict.changed().expect("the recorded epoch moved");
        assert_eq!(changed.reason.artifact(), artifact);
        assert!(matches!(
            changed.reason,
            InvalidationReason::EpochChanged { before, after, .. }
                if before == recorded_epoch && after == head_epoch
        ));
    }
    #[test]
    fn a_comment_only_edit_changes_the_blob_and_no_index_key() {
        let base = workspace(ORIGINAL);
        let head = workspace("// a note\nexport function alpha() {\n  return 1;\n}\n");
        let changed = ChangedFacts::between(
            &base.workspace_analyzer(AnalyzerConfig::default()),
            &head.workspace_analyzer(AnalyzerConfig::default()),
        );

        assert!(changed.is_complete(), "{:?}", changed.incompleteness());
        assert!(
            changed.path_changed(Language::TypeScript, "src/alpha.ts"),
            "the blob moved, so the path is changed"
        );
        // A comment shifts source positions without changing the published
        // declaration answer, so neither file contributes an index change.
        assert!(!changed.contains(IndexFamily::DefinitionExact, b"alpha"));
        assert!(
            !changed.contains(IndexFamily::DefinitionExact, b"beta"),
            "an untouched file's names must stay out of the changed set"
        );
    }
    #[test]
    #[hardwon("cdbc6503162c: new declarations failed to invalidate negative name lookups")]
    fn an_added_file_contributes_every_definition_name_key_it_declares() {
        let base = workspace(ORIGINAL);
        let head = InlineTestProject::with_language(Language::TypeScript)
            .file("src/alpha.ts", ORIGINAL)
            .file("src/beta.ts", "export function beta() {\n  return 2;\n}\n")
            .file(
                "src/gamma.ts",
                "export function gamma() {\n  return 3;\n}\n",
            )
            .build();
        let changed = ChangedFacts::between(
            &base.workspace_analyzer(AnalyzerConfig::default()),
            &head.workspace_analyzer(AnalyzerConfig::default()),
        );

        assert!(changed.is_complete(), "{:?}", changed.incompleteness());
        assert!(changed.path_changed(Language::TypeScript, "src/gamma.ts"));
        for family in [
            IndexFamily::DefinitionExact,
            IndexFamily::DefinitionNormalizedTail,
            IndexFamily::DefinitionIdentifier,
        ] {
            assert!(
                changed.contains(family, b"gamma"),
                "an added declaration must publish its `{}` key",
                family.stable_label()
            );
        }
        assert!(
            !changed.contains(IndexFamily::DefinitionIdentifier, b"beta"),
            "an untouched file's names must stay out of the changed set"
        );
    }

    #[test]
    fn native_read_digests_preserve_shifts_order_and_signature_changes() {
        use brokk_bifrost_analysis::analyzer::read_ledger::signature_metadata_digest;
        for (language, path, header, first, second, identifier) in [
            (
                Language::Rust,
                "lib.rs",
                "// padding\n",
                "pub mod first { pub fn target(x: i32) {} }\n",
                "pub mod second { pub fn target(y: i64) {} }\n",
                "target",
            ),
            (
                Language::Go,
                "a.go",
                "package sample\n// padding\n",
                "type First struct {}\nfunc (First) Target(x int) {}\n",
                "type Second struct {}\nfunc (Second) Target(y string) {}\n",
                "Target",
            ),
        ] {
            let build = |source: String| {
                let project = InlineTestProject::with_language(language).file(path, source);
                let project = if language == Language::Go {
                    project.file("go.mod", "module example.com/sample\n\ngo 1.23\n")
                } else {
                    project.file("Cargo.toml", "[package]\nname=\"sample\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"lib.rs\"\n")
                };
                project.build()
            };
            let base = build(format!("{header}{first}{second}"));
            let shifted = build(format!(
                "{header}// longer padding before declarations\n{first}{second}"
            ));
            let swapped = build(format!("{header}{second}{first}"));
            let changed = build(format!("{header}{}{second}", first.replace("x", "renamed")));
            let base_analyzer = base.workspace_analyzer(AnalyzerConfig::default());
            if language == Language::Rust {
                crate::engine_tests::prepare_rust_resolution(&base_analyzer);
            }
            let base_unit = base_analyzer
                .analyzer()
                .declarations(&base.file(path))
                .into_iter()
                .find(|unit| unit.identifier() == identifier)
                .expect("first callable");
            let before = signature_metadata_digest(
                &base_unit,
                &base_analyzer.analyzer().signature_metadata(&base_unit),
            );
            for (project, expect_change) in [(&shifted, false), (&swapped, true), (&changed, true)]
            {
                let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
                if language == Language::Rust {
                    crate::engine_tests::prepare_rust_resolution(&analyzer);
                }
                let changed_facts = ChangedFacts::between(&base_analyzer, &analyzer);
                assert!(
                    changed_facts.is_complete(),
                    "{:?}",
                    changed_facts.incompleteness()
                );
                assert_eq!(
                    changed_facts
                        .contains(IndexFamily::DefinitionIdentifier, identifier.as_bytes()),
                    expect_change,
                    "{language:?}"
                );
                let reads = [
                    ReadKey::index(IndexFamily::DefinitionIdentifier, identifier),
                    ReadKey::lookup(
                        LookupKind::SignatureMetadata,
                        LookupQuestion::declaration(&base_unit),
                        before,
                    ),
                ];
                let verdict = verify_read_set(
                    &analyzer,
                    &changed_facts,
                    &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
                    &reads,
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers,
                    &mut LookupMemo::new(),
                );
                assert_eq!(
                    matches!(verdict, ReadVerdict::Unchanged),
                    !expect_change,
                    "{language:?}: {verdict:?}"
                );
                let unit = analyzer
                    .analyzer()
                    .declarations(&project.file(path))
                    .into_iter()
                    .find(|unit| unit.fq_name() == base_unit.fq_name())
                    .expect("same first declaration identity");
                let after = signature_metadata_digest(
                    &unit,
                    &analyzer.analyzer().signature_metadata(&unit),
                );
                if !expect_change {
                    assert_eq!(before, after, "{language:?}");
                }
                if std::ptr::eq(project, &changed) {
                    assert_ne!(before, after, "{language:?}");
                }
            }
        }
    }
    fn assert_semantic_read_replay(
        base: &WorkspaceAnalyzer,
        head: &WorkspaceAnalyzer,
        read: &ReadKey,
        summaries: &dyn brokk_bifrost_analysis::analyzer::read_verification::SummaryAnswers,
        unchanged: bool,
    ) {
        let changed = ChangedFacts::between(base, head);
        assert!(changed.is_complete(), "{:?}", changed.incompleteness());
        let verdict = verify_read_set(
            head,
            &changed,
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            std::slice::from_ref(read),
            LookupReplayLimits::default(),
            summaries,
            &mut LookupMemo::new(),
        );
        assert_eq!(
            matches!(verdict, ReadVerdict::Unchanged),
            unchanged,
            "{read:?}: {verdict:?}"
        );
    }

    #[test]
    fn position_free_site_answers_replay_shifts_and_reject_changed_calls() {
        use brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};
        use std::sync::Arc;
        let source = concat!(
            "function leaf(value: number) { return value; }\n",
            "function other(value: number) { return value + 1; }\n",
            "export function wrapper(value: number) { return leaf(value) + other(value); }\n",
        );
        let build = |source: String| {
            InlineTestProject::with_language(Language::TypeScript)
                .file("src/main.ts", source)
                .build()
        };
        let base = build(source.to_owned());
        let shifted = build(format!("// length-changing padding\n{source}"));
        let changed = build(source.replace("return leaf(value)", "return other(value)"));
        let base_analyzer = base.workspace_analyzer(AnalyzerConfig::default());
        let ledger = Arc::new(ReadLedger::new());
        {
            let analyzer = base_analyzer.analyzer();
            let scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            let declarations = analyzer.declarations(&base.file("src/main.ts"));
            let leaf = declarations
                .iter()
                .find(|unit| unit.identifier() == "leaf")
                .unwrap();
            let wrapper = declarations
                .iter()
                .find(|unit| unit.identifier() == "wrapper")
                .unwrap();
            let limits = LookupReplayLimits::default();
            let incoming = CallRelationService::incoming_bounded(
                analyzer,
                scope.token(),
                leaf,
                limits.call_relations,
                None,
            );
            assert!(!incoming.sites.is_empty(), "{incoming:?}");
            let outgoing = CallRelationService::outgoing_bounded(
                analyzer,
                scope.token(),
                wrapper,
                limits.call_relations,
                None,
            );
            assert_eq!(outgoing.sites.len(), 2, "{outgoing:?}");
            let usages = brokk_bifrost_analysis::analyzer::usages::find_usages(
                analyzer,
                std::slice::from_ref(leaf),
            );
            assert!(
                !usages.all_hits_including_imports().is_empty(),
                "{usages:?}"
            );
            let edges = brokk_bifrost_analysis::analyzer::structural::reference_edges::inverse_edges_for_declaration(analyzer, leaf, None);
            assert!(!edges.edges.is_empty(), "{edges:?}");
        }
        let keys = ledger.keys();
        for kind in [
            LookupKind::Callers,
            LookupKind::Callees,
            LookupKind::Usages,
            LookupKind::ReferenceCandidates,
        ] {
            let subject = if kind == LookupKind::Callees {
                "wrapper"
            } else {
                "leaf"
            };
            let read = keys
                .iter()
                .find(|key| matches!(key, ReadKey::Lookup { kind: actual, question: LookupQuestion::Declaration { fq_name, .. }, .. } if *actual == kind && fq_name.as_ref() == subject))
                .unwrap_or_else(|| panic!("funnel did not record {kind:?}: {keys:?}"));
            for (project, unchanged) in [(&shifted, true), (&changed, false)] {
                assert_semantic_read_replay(
                    &base_analyzer,
                    &project.workspace_analyzer(AnalyzerConfig::default()),
                    read,
                    &NoSummaryAnswers,
                    unchanged,
                );
            }
        }
        let (procedure_read, _) = dispatch_read(&base, &base_analyzer);
        for kind in [LookupKind::Dispatch, LookupKind::ProcedureDispatch] {
            let ReadKey::Lookup {
                question, digest, ..
            } = &procedure_read
            else {
                unreachable!()
            };
            let read = ReadKey::lookup(kind, question.clone(), *digest);
            for (project, unchanged) in [(&shifted, true), (&changed, false)] {
                assert_semantic_read_replay(
                    &base_analyzer,
                    &project.workspace_analyzer(AnalyzerConfig::default()),
                    &read,
                    &NoSummaryAnswers,
                    unchanged,
                );
            }
        }
    }

    #[test]
    #[hardwon("#8385: cross-file module selection changed after padding")]
    fn cross_file_module_selection_ignores_padding() {
        let build = |padding: &str| {
            InlineTestProject::with_language(Language::Ruby)
                .file(
                    "a.rb",
                    format!("{padding}module Shared\n  def first; end\nend\n"),
                )
                .file("z.rb", "module Shared\n  def second; end\nend\n")
                .build()
        };
        let base = build("");
        let shifted = build("# padding before the first module\n");
        let base_analyzer = base.workspace_analyzer(AnalyzerConfig::default());
        let head_analyzer = shifted.workspace_analyzer(AnalyzerConfig::default());
        let before = base_analyzer
            .analyzer()
            .definitions("Shared")
            .collect::<Vec<_>>();
        let after = head_analyzer
            .analyzer()
            .definitions("Shared")
            .collect::<Vec<_>>();
        assert_eq!(before.len(), 1, "{before:?}");
        assert_eq!(after.len(), 1, "{after:?}");
        assert_eq!(
            before.first().unwrap().source().rel_path(),
            std::path::Path::new("a.rb")
        );
        assert_eq!(
            after.first().unwrap().source().rel_path(),
            std::path::Path::new("a.rb")
        );
        assert_semantic_read_replay(
            &base_analyzer,
            &head_analyzer,
            &ReadKey::index(IndexFamily::DefinitionIdentifier, "Shared"),
            &NoSummaryAnswers,
            true,
        );
    }

    #[test]
    #[hardwon("#8385: range dispatch recorded aggregate quality and coverage for individual calls")]
    fn two_call_range_records_replayable_dispatches_and_refuses_partial_outcomes() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger;
        use brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome;
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::source::SourceOutcomeQuality;
        use std::sync::Arc;
        let source = concat!(
            "def cleanup():\n    return 1\n",
            "def stream(source):\n",
            "    try:\n        gen = iter(source)\n",
            "    except TypeError:\n        try:\n            yield from gen\n",
            "        finally:\n            cleanup()\n",
        );
        let project = InlineTestProject::with_language(Language::Python)
            .file("stream.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::prepare_python_resolution(&workspace);
        let file = project.file("stream.py");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(DeclarationSegment::name)
                    == Some("stream")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let mut calls = procedure
            .semantics()
            .call_sites()
            .iter()
            .filter_map(|call| procedure.call_site_handle(call.id))
            .collect::<Vec<_>>();
        calls.sort_by_key(|call| brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(call).unwrap().start_byte);
        let duplicate = calls.windows(2).find(|pair| {
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(&pair[0]).unwrap() == brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(&pair[1]).unwrap()
        }).expect("finally has two calls mapped to the same range");
        let range = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(&duplicate[0]).unwrap();
        let ledger = Arc::new(ReadLedger::new());
        let mut complete_budget = SemanticBudget::default();
        let complete_observations = {
            let _scope = AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
            let outcome = workspace
                .semantic_oracle_provider()
                .dispatch_at_source_in_artifact(
                    SemanticOutcome::Complete {
                        value: artifact.clone(),
                        work: SemanticWork::default(),
                    },
                    range,
                    &mut SemanticRequest::new(&mut complete_budget, &cancellation),
                )
                .unwrap();
            assert!(
                matches!(
                    SourceOutcomeQuality::from_outcome(&outcome),
                    SourceOutcomeQuality::Complete
                ),
                "{outcome:?}"
            );
            let count = outcome.available_value().unwrap().observations().len();
            assert!(count >= 2);
            count
        };
        assert_eq!(ledger.unattributed_reads(), 0);
        let reads = ledger
            .keys()
            .into_iter()
            .filter(|read| {
                matches!(
                    read,
                    ReadKey::Lookup {
                        kind: LookupKind::Dispatch,
                        ..
                    }
                )
            })
            .collect::<Vec<_>>();
        assert!(reads.len() >= 2, "{reads:?}");
        for read in reads {
            assert_semantic_read_replay(&workspace, &workspace, &read, &NoSummaryAnswers, true);
        }
        // Find the first retained partial answer with deterministic
        // cancellation injection, rather than pinning a parser/check count.
        let attempt = |checks| {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let ledger = Arc::new(ReadLedger::new());
            let outcome = {
                let _scope =
                    AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
                workspace
                    .semantic_oracle_provider()
                    .dispatch_at_source_in_artifact(
                        SemanticOutcome::Complete {
                            value: artifact.clone(),
                            work: SemanticWork::default(),
                        },
                        range,
                        &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
                    )
                    .unwrap()
            };
            (outcome, cancellation, ledger)
        };
        let mut lower = 0;
        let mut upper = 1;
        while attempt(upper).0.available_value().is_none() {
            lower = upper;
            upper *= 2;
            assert!(
                upper <= 1 << 20,
                "the finite range must retain an observation"
            );
        }
        while lower + 1 < upper {
            let middle = lower + (upper - lower) / 2;
            if attempt(middle).0.available_value().is_some() {
                upper = middle;
            } else {
                lower = middle;
            }
        }
        let (outcome, cancellation, partial) = attempt(upper);
        assert!(cancellation.is_cancelled(), "the stop must be operational");
        let observations = outcome
            .available_value()
            .expect("retained partial dispatch")
            .observations();
        assert!(
            !observations.is_empty(),
            "a mapped call ran before cancellation"
        );
        assert!(
            observations.len() < complete_observations,
            "cancellation stopped the range before all calls: {outcome:?}"
        );
        assert!(partial.unattributed_reads() > 0);
        assert!(!partial.keys().iter().any(|read| matches!(
            read,
            ReadKey::Lookup {
                kind: LookupKind::Dispatch,
                ..
            }
        )));
    }
}
