#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod go_extraction_support_0 {

    use crate::analyzer::tree_sitter_analyzer::*;
    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;

    #[doc(hidden)]
    pub fn assert_native_unit_projection<A: LanguageAdapter>(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        adapter: A,
        path: &str,
        source: &str,
        after_open: impl FnOnce(),
    ) {
        use crate::analyzer::resolution::{LoweredSemanticRole, SelectedSemanticLocator};
        use crate::analyzer::usages::get_definition::BoundedResolution;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole;
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        use brokk_bifrost_store::analyzer::store::resolution_operation::{
            SelectedNativeDefinition, SelectedNativeDefinitions, SelectedResolutionContextMetrics,
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        use brokk_bifrost_store_api::resolution::ResolutionCompletion;
        use brokk_bifrost_store_api::selection::SelectedResolutionLocated;
        use brokk_bifrost_store_api::selection::SelectedResolutionOperationOutcome;

        let file = fixture.file(path);
        let language = adapter.language();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&adapter.parser_language_for_file(&file))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let parsed = adapter.parse_file(&file, source, &tree);
        let expected = parsed
            .declarations()
            .iter()
            .find(|unit| unit.terminal_name() == "target")
            .unwrap()
            .clone();
        let facts = &parsed.resolution_facts;
        let name = facts
            .names
            .iter()
            .find(|name| name.spelling == "target")
            .unwrap()
            .id;
        let site = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.name == name && identifier.role == ResolutionIdentifierRole::Reference
            })
            .unwrap()
            .site;
        let analyzer = TreeSitterAnalyzer::new(fixture.project_dyn(), adapter);
        let preparation = CancellationToken::new();
        let outcome = crate::analyzer::i_analyzer::IAnalyzer::ensure_resolution_for_tool(
            &analyzer,
            &preparation,
            &preparation,
        )
        .unwrap();
        assert!(
            matches!(outcome, crate::analyzer::ResolutionEnsureOutcome::Ready(_)),
            "{outcome:?}"
        );
        let snapshots = analyzer.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new(
            language.config_label(),
            language,
        )];
        let cancellation = CancellationToken::new();
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            crate::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref())
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
        else {
            panic!("ordinary native operation must open");
        };
        let context = operation
            .empty_contexts(&ResolutionCompletion::Complete)
            .unwrap();
        after_open();
        let result = operation
            .resolve_native_reference_units_bounded(
                context,
                &SelectedSemanticLocator::new(
                    language.config_label(),
                    path,
                    site,
                    LoweredSemanticRole::Reference,
                ),
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .unwrap();
        let BoundedResolution::Complete {
            value: result,
            work,
        } = result
        else {
            panic!("ordinary native projection must fit the default budget");
        };
        assert!(work.scope_nodes > 0);
        let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(answer)) =
            result
        else {
            panic!("native reference and projection must publish together");
        };
        assert_eq!(answer.answer.binding().targets().len(), 1);
        let SelectedNativeDefinitions::Ready(units) = answer.definitions else {
            panic!("ordinary declaration must project to its parser unit");
        };
        assert_eq!(
            units,
            vec![(
                answer.answer.binding().targets()[0],
                SelectedNativeDefinition::Unit(expected)
            )]
        );
        for (budget, cancelled) in [
            (ReceiverAnalysisBudget::tiny(), false),
            (ReceiverAnalysisBudget::default(), true),
        ] {
            let token = CancellationToken::new();
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) =
                crate::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref())
                    .open_selected_resolution_operation(input, &token)
                    .unwrap()
            else {
                panic!("retry must open before stopping");
            };
            let context = operation
                .empty_contexts(&ResolutionCompletion::Complete)
                .unwrap();
            if cancelled {
                token.cancel();
            }
            let stopped = operation
                .resolve_native_reference_units_bounded(
                    context,
                    &SelectedSemanticLocator::new(
                        language.config_label(),
                        path,
                        site,
                        LoweredSemanticRole::Reference,
                    ),
                    budget,
                    &token,
                    &mut SelectedResolutionContextMetrics,
                )
                .unwrap();
            if cancelled {
                assert!(matches!(stopped, BoundedResolution::Cancelled { .. }));
            } else {
                assert!(matches!(stopped, BoundedResolution::Exceeded { .. }));
            }
        }
    }
    #[doc(hidden)]
    pub fn native_type_projection<A: LanguageAdapter>(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        adapter: A,
        path: &str,
        source: &str,
    ) -> brokk_bifrost_store::analyzer::store::resolution_operation::SelectedNativeReferenceTypes
    {
        use crate::analyzer::resolution::SelectedSemanticLocator;
        use crate::analyzer::usages::get_definition::BoundedResolution;
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        use brokk_bifrost_store::analyzer::store::resolution_operation::{
            SelectedResolutionContextMetrics, SelectedResolutionOperationInput,
            SelectedResolutionOperationOpenOutcome,
        };
        use brokk_bifrost_store_api::resolution::ResolutionCompletion;
        use brokk_bifrost_store_api::selection::SelectedResolutionLocated;
        use brokk_bifrost_store_api::selection::SelectedResolutionOperationOutcome;
        let language = adapter.language();
        let analyzer = TreeSitterAnalyzer::new(fixture.project_dyn(), adapter);
        let preparation = CancellationToken::new();
        let outcome = crate::analyzer::i_analyzer::IAnalyzer::ensure_resolution_for_tool(
            &analyzer,
            &preparation,
            &preparation,
        )
        .unwrap();
        assert!(
            matches!(outcome, crate::analyzer::ResolutionEnsureOutcome::Ready(_)),
            "{outcome:?}"
        );
        let snapshots = analyzer.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new(
            language.config_label(),
            language,
        )];
        let cancellation = CancellationToken::new();
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            crate::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref())
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
        else {
            panic!("selected type fixture must open")
        };
        let context = operation
            .empty_contexts(&ResolutionCompletion::Complete)
            .unwrap();
        let start = source.rfind("target").expect("fixture reference");
        let result = operation
            .resolve_native_type_site_bounded(
                context,
                &SelectedSemanticLocator::for_reference_range(
                    language.config_label(),
                    path,
                    start,
                    start + "target".len(),
                ),
                ReceiverAnalysisBudget::default(),
                &cancellation,
                &mut SelectedResolutionContextMetrics,
            )
            .unwrap();
        let BoundedResolution::Complete {
            value:
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(answer)),
            work,
        } = result
        else {
            panic!("selected type projection must finish")
        };
        assert!(work.scope_nodes > 0);
        answer
    }
}
