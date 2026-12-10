#[cfg(test)]
mod python_extraction_tests {
    use brokk_bifrost_analysis::analyzer::CodeUnitIndex;

    use std::sync::Arc;

    use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::CallApplicationKind;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallArgument;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallBindingCache;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallBindingStatus;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchBoundaryKind;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallSite;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSyntaxKind;

    use brokk_bifrost_core::analyzer::model::CodeUnit;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::ExactCallLocation;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::analyzer::model::Range;

    use brokk_bifrost_core::analyzer::usages::model::UsageProof;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::bind_call_site_arguments;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::test_support::call_span;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::test_support::generous_limits;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::query_token::QueryScope;

    use brokk_bifrost_core::analyzer::model::CodeUnitType;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_python_analysis::analyzer::PythonAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;

    #[test]
    fn exact_dispatch_retains_python_imported_callable_proof() {
        let source = "import subprocess\ndef caller(command):\n    return subprocess.run(command, shell=True)\n";
        let mut fixture =
            AnalyzerFixture::new_for_language(Language::Python, &[("external.py", source)]);
        crate::engine_tests::python_analyzer_semantic_workspace_oracle_dispatch::runtime_fixture::activate(
            &mut fixture, "external.py", &["subprocess"], "run", &["command", "shell"],
        );
        let analyzer = fixture.analyzer.analyzer();
        let snapshot = analyzer
            .peek_active_semantic_model_snapshot()
            .expect("activated snapshot");
        let overlay = snapshot
            .semantic_model_overlay()
            .expect("published external index");
        let symbols = overlay.symbols_named_for("run", "python");
        assert!(
            symbols
                .records
                .iter()
                .any(|symbol| symbol.qualified_name == "subprocess.run"),
            "exact called symbol must be indexed: {symbols:?}"
        );
        let models_digest = analyzer.model_snapshot_digest(Some(&snapshot));
        let without_overlay = brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot::for_test_with_active_models_only(Arc::clone(snapshot.active_models()));
        assert_eq!(
            snapshot.active_models().active_model_set_hash(),
            without_overlay.active_models().active_model_set_hash()
        );
        assert_ne!(
            models_digest,
            analyzer.model_snapshot_digest(Some(&without_overlay))
        );
        let (lookup, reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                CallRelationService::dispatch_at_bounded(
                    analyzer,
                    AnalyzerQueryScope::new(analyzer).token(),
                    &ExactCallLocation {
                        file: ProjectFile::new(fixture.project_root(), "src/external.py"),
                        call_span: call_span(source, "subprocess.run(command, shell=True)"),
                    },
                    Arc::from(source),
                    generous_limits(),
                    None,
                )
            });
        assert!(
            reads.keys().contains(
                &brokk_bifrost_analysis::analyzer::read_ledger::ReadKey::Models(models_digest)
            ),
            "exact call must record the published model index: {:?}",
            reads.keys()
        );

        assert_eq!(
            lookup.status,
            Some(DefinitionLookupStatus::UnresolvableImportBoundary),
            "{lookup:#?}"
        );
        assert_eq!(lookup.boundary, Some(BoundaryStatus::ExternalIndexed));
        assert_eq!(
            lookup.boundaries,
            vec![CallDispatchBoundaryKind::External {
            from_import_boundary: true,
                callee_text: Some("subprocess.run".into()),
                normalized_static_owner: None,
                // Runtime admission carries the selected external identity (step 1b).
                external_callee_identity: Some(brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity::new(
                    Language::Python, "subprocess", "run",
                )),
            }]
        );
        let proof = lookup
            .exact_external_call
            .as_ref()
            .expect("Python import proof");
        assert_eq!(proof.canonical_callee(), "subprocess.run");
        assert!(proof.python_runtime_artifact().is_some(), "{lookup:#?}");
        assert_eq!(
            proof.call_application(),
            CallApplicationKind::PackageFunction
        );
        assert_eq!(proof.parameter_count(), 2);
    }
    #[test]
    fn unresolved_python_receiver_does_not_claim_a_complete_formal_binding() {
        let source = "class Service:\n    def run(self, payload):\n        pass\n";
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let service_file = ProjectFile::new(root.clone(), "service.py");
        service_file.write(source).expect("write source");
        let analyzer =
            PythonAnalyzer::from_project(TestProject::new(root.clone(), Language::Python));
        let callee = analyzer
            .search_definitions("run", false)
            .into_iter()
            .find(CodeUnit::is_callable)
            .expect("instance method");
        let call_file = ProjectFile::new(root, "missing_caller.py");
        let caller = CodeUnit::new(call_file.clone(), CodeUnitType::Function, "", "caller");
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        };
        let mut site = CallSite {
            file: call_file,
            range,
            callee_range: range,
            caller,
            callee,
            kind: CallSyntaxKind::Method,
            proof: UsageProof::Proven,
            receiver: Some(range),
            arguments: vec![CallArgument {
                range,
                name: None,
                position: Some(0),
                written_position: Some(0),
                formal_index: None,
                formal_name: None,
                variadic: false,
                spread: false,
            }],
        };

        let status =
            bind_call_site_arguments(&analyzer, &mut site, &mut CallBindingCache::default());

        assert_eq!(status, CallBindingStatus::Unavailable);
        assert_eq!(site.arguments[0].formal_index, None);
    }
}

#[cfg(test)]
mod python_residency_tests {

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticCode;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;

    use brokk_bifrost_core::analyzer::usages::model::UsageProof;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::query_token::QueryScope;

    use brokk_bifrost_core::analyzer::model::Language;

    #[brokk_bifrost_test_macros::hardwon(
        "#5113: editor's 20-hit projection omitted caller evidence from the semantic survey"
    )]
    #[test]
    fn incoming_explicit_budget_retains_unproven_callers_beyond_editor_projection() {
        use brokk_bifrost_analysis::inline_project::InlineTestProject;
        let mut source = String::from(
            "class Service:\n    def update(self):\n        pass\nclass OtherService:\n    def update(self):\n        pass\n",
        );
        for index in 0..40 {
            source.push_str(&format!(
                "def caller{index}(receiver):\n    receiver.update()\n"
            ));
        }
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", &source)
            .build();
        let workspace = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        crate::engine_tests::prepare_python_resolution(&workspace);
        let analyzer = workspace.analyzer();
        let target = analyzer
            .get_definitions("app.Service.update")
            .into_iter()
            .next()
            .unwrap();
        let scope = AnalyzerQueryScope::new(analyzer);
        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: usize::MAX,
            max_source_bytes: usize::MAX,
            max_candidates: 4096,
        };
        let editor =
            CallRelationService::incoming_bounded(analyzer, scope.token(), &target, limits, None);
        assert!(
            editor
                .sites
                .iter()
                .all(|site| site.proof == UsageProof::Unproven),
            "{editor:?}"
        );
        assert_eq!(editor.sites.len(), 20);
        assert!(
            editor
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == CallRelationDiagnosticCode::CandidatesOmitted)
        );
        let survey = CallRelationService::incoming_with_unproven_limit(
            analyzer,
            scope.token(),
            &target,
            limits,
            4096,
            None,
        );
        assert_eq!(survey.sites.len(), 40, "{survey:?}");
        assert!(!survey.truncated, "{survey:?}");
        // Scope obligations do not make the bounded caller inventory incomplete.
        assert!(
            survey
                .diagnostics
                .iter()
                .all(|diagnostic| { !diagnostic.message().contains("python_environment_open") }),
            "{survey:?}"
        );
    }
}
