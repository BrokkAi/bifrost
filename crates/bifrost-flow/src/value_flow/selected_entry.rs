pub use brokk_bifrost_flow_api::value_flow::selected_entry::*;

#[cfg(test)]
mod projection_backing_test {
    use crate::analyzer::semantic::workspace_oracle::WorkspaceSemanticOracle;
    use crate::analyzer::semantic::{
        GapKey, ObservationPhase, OracleCallContext, SelectedPatternEntry, SemanticBudget,
        SemanticRequest, SourcePosition, SourceSpan, ValueAtPoint, ValueFlowOracle,
    };
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::cancellation::CancellationToken;
    use crate::inline_project::InlineTestProject;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: selected roots must share the charged base allocation, not recensus or substitute rows"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#17795: selecting one pattern binder must also discharge its opaque payload gap"
    )]
    fn actual_selected_projections_share_one_base_and_keep_other_gaps() {
        let source = "pub struct Pair(pub u8, pub u8); pub fn run(Pair(a, b): Pair) -> u8 { a }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"selected-projection\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("run")
            })
            .unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let oracle = WorkspaceSemanticOracle::new(&workspace);
        let plain = oracle
            .procedure_relations(&root, &OracleCallContext::empty(), &mut request)
            .unwrap();
        let base = plain.available_value().unwrap();
        let start = source.find("Pair(a, b)").unwrap() as u32;
        let constructor = SourceSpan::new(
            SourcePosition::new(start, 0, start),
            SourcePosition::new(start + 4, 0, start + 4),
        )
        .unwrap();
        let mut selected = Vec::new();
        for candidate in procedure.guarded_pattern_projections() {
            let field = procedure
                .source_mapping(candidate.binder_source)
                .unwrap()
                .locator
                .anchor()
                .span();
            let observation = ValueAtPoint::new(
                root.value_handle(candidate.binder).unwrap(),
                root.point_handle(candidate.point).unwrap(),
                ObservationPhase::AfterEffects,
                OracleCallContext::empty(),
            )
            .unwrap();
            let entry = SelectedPatternEntry::validate(
                observation,
                candidate.ordinal,
                constructor,
                field,
                &[],
                &candidate.path,
            )
            .unwrap();
            let view = entry.project(base).unwrap();
            assert!(view.shares_backing_with(base));
            assert!(view.gap_is_discharged(GapKey::Gap(entry.gap())));
            let payload_gap = crate::analyzer::semantic::pattern_placeholder_payload_gap(
                &root,
                candidate.point,
                candidate.binder,
            )
            .expect("pattern payload gap");
            assert!(view.gap_is_discharged(GapKey::Gap(payload_gap)));
            assert!(!base.gap_is_discharged(GapKey::Gap(payload_gap)));
            selected.push((entry, view, payload_gap));
        }
        assert_eq!(selected.len(), 2);
        assert!(selected[0].1.shares_backing_with(&selected[1].1));
        assert!(
            !selected[0]
                .1
                .gap_is_discharged(GapKey::Gap(selected[1].0.gap()))
        );
        assert!(!base.gap_is_discharged(GapKey::Gap(selected[0].0.gap())));
        assert!(!selected[0].1.gap_is_discharged(GapKey::Gap(selected[1].2)));
    }
}

#[cfg(test)]
mod retention_base_tests {
    use crate::analyzer::i_analyzer::QueryReadReceipt;
    use crate::analyzer::semantic::workspace_oracle::WorkspaceSemanticOracle;
    use crate::analyzer::semantic::{OracleCallContext, SemanticRequest, ValueFlowOracle};
    use crate::dataflow::SemanticInputStatus;
    use crate::value_flow::{
        SelectedSourceEntryViews, ValueFlowRetentionBudget, ValueFlowRetentionScope,
    };
    use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    #[test]
    #[hardwon("#9925: an admitted base can outlive indexes without any published value-flow plan")]
    fn actual_base_closure_survives_factory_close_until_final_holder() {
        use crate::analyzer::semantic::SemanticBudget;
        use crate::analyzer::{AnalyzerConfig, Language};
        use crate::cancellation::CancellationToken;
        use crate::inline_project::InlineTestProject;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"retained-base\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", "pub fn run(x: u8) -> u8 { x }")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut semantic_budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("run")
            })
            .unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let oracle = WorkspaceSemanticOracle::new(&workspace);
        let (outcome, mut receipt) =
            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                oracle.procedure_relations(&root, &OracleCallContext::empty(), &mut request)
            });
        let outcome = outcome.unwrap();
        receipt.retain_root();
        let key = (artifact.key().clone(), root.id(), None);
        let outer = OuterRequest::new();
        let budget = ValueFlowRetentionBudget::new(16 << 20, 16 << 20);
        let scope = ValueFlowRetentionScope::bind(&outer, &budget).unwrap();
        let factory = SelectedSourceEntryViews::for_request(Arc::clone(&scope)).unwrap();
        let base = factory.admit_base_for_test(
            outcome.available_value().cloned().unwrap(),
            SemanticInputStatus::from_outcome(&outcome),
            receipt,
            key,
        );
        assert!(budget.retained_artifact_bytes() > 0);
        outer.close();
        assert!(!factory.has_bases_for_test());
        drop(factory);
        drop(outer);
        assert!(budget.retained_artifact_bytes() > 0);
        drop(base);
        assert_eq!(budget.retained_plan_bytes(), 0);
        assert_eq!(budget.retained_artifact_bytes(), 0);
    }
}
