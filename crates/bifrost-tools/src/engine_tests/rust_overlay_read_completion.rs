#[cfg(test)]
mod rust_overlay_read_completion_tests {
    //! The semantic-model overlay build must not publish declarations derived
    //! from a refused read (#15765, #12929).

    use brokk_bifrost_analysis::analyzer::semantic_model::*;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_test_macros::hardwon;

    use crate::inline_project::InlineTestProject;

    // Original test-only generator: every `unknown!` invocation emits one
    // member `generated` owned by its enclosing declaration. The enclosing
    // declaration comes from a placement-backed read.
    const OWNED_MEMBER_MODEL: &str = r#"
schema_version: 2
pack_id: bifrost.fixture.15765
version: 1.0.0
producer: { name: engine-test-fixture, version: 1.0.0 }
language: rust
ecosystem: cargo
compatibility: { bifrost: ">=0.8.21, <1.0.0", toolchains: [] }
provenance: { source: "Original test-only model for issue 15765 overlay read completion", revision: fixture-1 }
license: Apache-2.0
completeness: partial
safety: { generated_code_only: true, review_required: false }
shards:
  - id: owned-member
    activation:
      - configurations: [bifrost.fixture.15765]
    payload:
      kind: generator_rules
      rules:
        - id: fixture-owned-member
          trigger: { kind: macro_invocation, name: unknown }
          captures:
            - name: owner_id
              binding: { source: { kind: enclosing_declaration }, projection: stable_id }
              value_kind: stable_id
              cardinality: one
          emissions:
            - kind: declaration
              id: { op: concat, values: [{ op: capture, name: owner_id }, { op: literal, value: .generated }] }
              name: { op: literal, value: generated }
              anchor: { op: capture, name: owner_id }
              declaration: { kind: member, owner: { op: capture, name: owner_id }, member_kind: function, visibility: public }
"#;

    // Original test-only declaration pack: one module whose workspace source
    // locator is bound through `analyzer.definitions`, a placement-backed read
    // (B2: a refused read must not degrade the location to the pack's own).
    const LOCATOR_MODEL: &str = r#"
schema_version: 2
pack_id: bifrost.fixture.15765b
version: 1.0.0
producer: { name: engine-test-fixture, version: 1.0.0 }
language: rust
ecosystem: cargo
compatibility: { bifrost: ">=0.8.21, <1.0.0", toolchains: [] }
provenance: { source: "Original test-only model for issue 15765 location binding", revision: fixture-1 }
license: Apache-2.0
completeness: partial
safety: { generated_code_only: true, review_required: false }
shards:
  - id: locator
    activation:
      - configurations: [bifrost.fixture.15765b]
    payload:
      kind: declaration_facts
      types:
        - id: type.harness
          name: gap_probe.harness.Marker
          type_kind: struct
          visibility: public
          aliases: []
          locator: { kind: source, path: src/harness.rs, symbol: gap_probe.harness.Marker }
      members: []
      relations: []
"#;

    const SOURCE: &str = "pub fn f() { unknown!(); }\n";

    fn activate(
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        root: &std::path::Path,
        catalog: &SemanticPackCatalog,
    ) -> SemanticModelRuntimeOutcome {
        let registration = register_workspace_semantic_models(
            root,
            catalog,
            WorkspaceSemanticModelOptions::default(),
        )
        .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: registration.evidence,
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        acquire_active_semantic_models(
            workspace.analyzer(),
            catalog,
            None,
            &request,
            &CancellationToken::new(),
        )
    }

    #[test]
    #[hardwon(
        "#15765: a refused Rust placement read dropped generated symbols and the overlay published as complete"
    )]
    fn overlay_build_refuses_a_placement_gap_and_recovers_after_repair() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"gap_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod harness;\n")
            // Two files claim `harness`: a published placement gap, so the
            // analyzer refuses to place either file's declarations.
            .file("src/harness.rs", SOURCE)
            .file("src/harness/mod.rs", SOURCE)
            .file(".bifrost/semantic-models/owned.yaml", OWNED_MEMBER_MODEL)
            .build();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();

        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let refused = activate(&workspace, fixture.root(), &catalog);
        assert!(
            matches!(&refused, SemanticModelRuntimeOutcome::Unavailable(report)
                if format!("{report:?}").contains("not read completely")),
            "a refused placement read must refuse the overlay: {refused:?}"
        );
        assert!(
            workspace.analyzer().semantic_model_overlay().is_none(),
            "a refused build publishes no overlay"
        );

        // Repair the placement. Nothing was cached from the refusal, so the
        // next build reads again and publishes.
        std::fs::remove_file(fixture.root().join("src/harness/mod.rs")).unwrap();
        let repaired_workspace = workspace.update_all();
        let ready = activate(&repaired_workspace, fixture.root(), &catalog);
        assert!(
            matches!(ready, SemanticModelRuntimeOutcome::Ready { .. }),
            "{ready:?}"
        );
        let analyzer = repaired_workspace.analyzer();
        let file =
            brokk_bifrost_core::analyzer::model::ProjectFile::new(fixture.root(), "src/harness.rs");
        let owner = analyzer
            .top_level_declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "f")
            .expect("placed function")
            .fq_name();
        let overlay = analyzer
            .semantic_model_overlay()
            .expect("published overlay");
        assert_eq!(
            overlay.members_named(&owner, "generated").records.len(),
            1,
            "the repaired build generates the owned member"
        );
    }
    #[test]
    #[hardwon(
        "#15765: a refused definitions read degraded a model symbol's authored location and the overlay published it"
    )]
    fn overlay_location_binding_refuses_a_placement_gap_and_recovers_after_repair() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"gap_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod harness;\n")
            .file("src/harness.rs", "pub struct Marker;\n")
            .file("src/harness/mod.rs", "pub struct Marker;\n")
            .file(".bifrost/semantic-models/locator.yaml", LOCATOR_MODEL)
            .build();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let refused = activate(&workspace, fixture.root(), &catalog);
        assert!(
            matches!(&refused, SemanticModelRuntimeOutcome::Unavailable(report)
                if format!("{report:?}").contains("not read completely")),
            "a refused location read must refuse the overlay"
        );
        assert!(workspace.analyzer().semantic_model_overlay().is_none());

        std::fs::remove_file(fixture.root().join("src/harness/mod.rs")).unwrap();
        let repaired = workspace.update_all();
        let ready = activate(&repaired, fixture.root(), &catalog);
        assert!(
            matches!(ready, SemanticModelRuntimeOutcome::Ready { .. }),
            "{ready:?}"
        );
        let overlay = repaired
            .analyzer()
            .semantic_model_overlay()
            .expect("published overlay");
        let matched = overlay.symbols_with_id("type.harness");
        let SemanticModelLocation::Authored(anchor) = &matched.records[0].location else {
            panic!("the repaired build binds the authored workspace location");
        };
        assert_eq!(anchor.path, "src/harness.rs");
    }

    // Characterizes what the dispatch tripwire relies on (it passes on master):
    // not a hard-won regression.
    #[test]
    fn root_context_sees_a_gap_recorded_in_a_nested_scope() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryContext, AnalyzerQueryScope};
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use std::sync::Arc;

        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"gap_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod harness;\n")
            .file("src/harness.rs", "pub fn f() {}\n")
            .file("src/harness/mod.rs", "pub fn f() {}\n")
            .build();
        let workspace = Arc::new(fixture.certified_workspace_analyzer(AnalyzerConfig::default()));
        super::super::ensure_test_analyzer_resolution(workspace.analyzer());
        assert!(!workspace.analyzer().get_all_declarations().is_empty());
        // The service's request-wide context (`WorkspaceQueryScope`), entered on
        // this thread, with a handler scope nested inside it.
        let root = Arc::new(AnalyzerQueryContext::root());
        {
            let _attribution = root.enter();
            workspace.begin_query(&root);
        }
        let _entered = root.enter();
        assert!(root.read_completion().is_ok(), "no read has happened yet");
        let file = ProjectFile::new(fixture.root(), "src/harness.rs");
        {
            let nested = AnalyzerQueryScope::capturing_proof_completion(workspace.analyzer());
            let units = workspace.analyzer().top_level_declarations(&file);
            assert!(units.is_empty(), "the refused placement answers empty");
            assert!(
                nested.read_completion().is_err(),
                "the nested scope sees it"
            );
        }
        assert!(
            root.read_completion().is_err(),
            "the request-wide context sees a gap its nested handler scope recorded"
        );
        workspace.end_query(&root);
    }
}
