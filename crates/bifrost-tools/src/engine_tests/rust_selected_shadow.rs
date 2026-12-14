#[cfg(test)]
mod tests {
    use crate::engine_tests::SavedEditAnalyzer;
    use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason;

    use brokk_bifrost_analysis::CodeUnitIndex;
    use brokk_bifrost_analysis::analyzer::QueryScope;
    use brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedInverseReferenceIndex;
    use brokk_bifrost_rust_analysis::analyzer::rust::RustSupport;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use std::sync::Arc;

    use std::collections::BTreeSet;

    use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSyntaxKind;

    use brokk_bifrost_core::analyzer::model::CodeUnit;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

    use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

    use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeDerivationResult;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::Project;

    use brokk_bifrost_core::analyzer::model::Range;

    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;

    use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

    use brokk_bifrost_rust_analysis::analyzer::rust::native_rename::RustBindingTargetProof;

    use brokk_bifrost_rust_analysis::analyzer::rust::native_rename::RustBindingWorldOutcome;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::RustDefinitionShadowResult;

    use brokk_bifrost_rust_analysis::analyzer::rust::native_rename::RustRenameSafetyOutcome;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::RustSelectedReferenceIndexOutcome;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::RustUsageShadowResult;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::RustWorkspaceGraphShadowResult;

    use brokk_bifrost_store::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustBindingSite;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustBindingWorld;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

    use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;

    use brokk_bifrost_core::analyzer::usages::model::UsageProof;

    use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageCatalog;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageGraphBuildOutcome;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::build_rust_selected_reference_index;

    use brokk_bifrost_analysis::analyzer::usages::workspace_graph::build_workspace_usage_graph_with_cancellation;

    use brokk_bifrost_rust_analysis::analyzer::rust::native_rename::native_rust_rename;

    use brokk_bifrost_core::path_utils::rel_path_string;

    use brokk_bifrost_rust_analysis::analyzer::rust::native_rename::selected_rust_binding_world;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::selected_rust_definition_shadow_result;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::selected_rust_rename_shadow_result;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::selected_rust_usage_shadow_result;

    use brokk_bifrost_rust_analysis::analyzer::rust::selected_shadow::selected_rust_workspace_graph_shadow_result;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver;

    use brokk_bifrost_analysis::analyzer::rename::RenameSelection;

    use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_test_macros::hardwon;

    /// Write each edited absolute path's bytes into the fixture and return a
    /// fresh certified project over the saved workspace. Request analyzers
    /// cloned from this project observe the saved edits exactly as the product
    /// does after an editor saves a buffer.
    fn saved_project_with_edits(
        root: &std::path::Path,
        edits: &[(&std::path::Path, &str)],
    ) -> Arc<dyn Project> {
        for (path, content) in edits {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("fixture parent directory");
            }
            std::fs::write(path, content).expect("write edited fixture file");
        }
        crate::inline_project::certified_project_at(root)
    }
    fn rust_shadow_site(source: &str, spelling: &str) -> ResolvedReferenceSite {
        let start_byte = source.rfind(spelling).expect("Rust shadow call");
        brokk_bifrost_analysis::test_support::resolved_reference_site(
            "src/lib.rs".to_string(),
            spelling.to_string(),
            Range {
                start_byte,
                end_byte: start_byte + spelling.len(),
                start_line: 3,
                end_line: 3,
            },
        )
    }

    fn rust_shadow_tree(source: &str) -> tree_sitter::Tree {
        brokk_bifrost_analysis::test_support::parse_fixture_tree(
            source,
            tree_sitter_rust::LANGUAGE.into(),
        )
    }

    fn assert_rust_shadow_case(
        source: &str,
        spelling: &str,
        extra_files: &[(&str, &str)],
        expected_status: DefinitionLookupStatus,
        expected_names: &[&str],
    ) {
        let mut project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source);
        for &(path, contents) in extra_files {
            project = project.file(path, contents);
        }
        let fixture = project.build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let site = rust_shadow_site(source, spelling);
        let tree = rust_shadow_tree(source);
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: Default::default(),
            cancellation: None,
        };
        let native = selected_rust_definition_shadow_result(&analyzer, query);
        let (status, definitions) = match native {
            RustDefinitionShadowResult::Complete {
                status,
                definitions,
                ..
            } => (status, definitions),
            RustDefinitionShadowResult::Incomplete {
                definitions,
                completion,
                ..
            } if expected_status == DefinitionLookupStatus::Ambiguous => {
                // Equal-precedence targets retain their scoped precedence
                // evidence; rustc rejects this case with E0659.
                let crate::analyzer::resolution::ResolutionCompletion::Incomplete(reasons) =
                    completion
                else {
                    unreachable!("incomplete shadow result retains its reasons")
                };
                assert!(reasons.iter().all(|reason| matches!(reason,
                    crate::analyzer::resolution::ResolutionIncompleteReason::InconsistentPrecedence(_))),
                    "{reasons:?}");
                (DefinitionLookupStatus::Ambiguous, definitions)
            }
            other => panic!("Rust shadow case must complete for {spelling}: {other:#?}"),
        };
        assert_eq!(status, expected_status);
        let mut names = definitions
            .iter()
            .map(CodeUnit::short_name)
            .collect::<Vec<_>>();
        names.sort_unstable();
        assert_eq!(names, expected_names);
    }

    #[test]
    #[hardwon("#12812: vec macro certification omitted unit input reads from the request receipt")]
    fn rust_macro_type_certification_records_closure_inputs() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{IAnalyzer, capture_query_reads};
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
        let source = "pub fn probe() { let bytes = vec![1u8]; bytes; }";
        let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"macro_receipt\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nhelper={path=\"helper\"}\n",
        )
        .file("helper/Cargo.toml", "[package]\nname=\"helper\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")
        .file("helper/src/lib.rs", "pub fn helper() {}")
        .file("src/lib.rs", "mod child;")
        .file("src/child.rs", source)
        .build();
        let store = Arc::new(
            brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_ephemeral()
                .unwrap(),
        );
        let project = fixture.project_dyn();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::revision_image_store_context(
                project.as_ref(),
                store.clone(),
            );
        let analyzer = RustAnalyzer::new_with_config_store_context(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            context,
            None,
        )
        .unwrap();
        super::super::ensure_test_analyzer_resolution(&analyzer);
        assert!(analyzer.all_declarations().next().is_some());
        let file = fixture.file("src/child.rs");
        let site = rust_shadow_site(source, "bytes");
        let tree = rust_shadow_tree(source);
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: Default::default(),
            cancellation: None,
        };
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let (answer, reads) =
            capture_query_reads(&analyzer, || RustSupport.resolve_type_bounded(query));

        assert!(
            reads.keys().into_iter().any(|read| matches!(read,
                ReadKey::Lookup {
                    kind: LookupKind::Derivation(kind),
                    question: LookupQuestion::Derivation(question), ..
                } if kind.0 == "derivation:rust_file_units:v1"
                    && question.rel_path.as_deref() == Some("src/child.rs")
            )),
            "{reads:?}"
        );
        let inputs = reads
            .keys()
            .into_iter()
            .filter_map(|read| match read {
                ReadKey::Lookup {
                    kind: LookupKind::Derivation(kind),
                    question: LookupQuestion::Derivation(question),
                    ..
                } if kind.0 == "derivation:rust_unit_inputs:v4" => question.subject,
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            inputs.len(),
            2,
            "macro certification must record its unit closure: {reads:?}; answer: {answer:?}"
        );
        let (kind, question, digest) = reads
            .keys()
            .into_iter()
            .find_map(|read| match read {
                ReadKey::Lookup {
                    kind: LookupKind::Derivation(kind),
                    question: LookupQuestion::Derivation(question),
                    digest,
                } if kind.0 == "derivation:rust_file_units:v1"
                    && question.rel_path.as_deref() == Some("src/child.rs") =>
                {
                    Some((kind, question, digest))
                }
                _ => None,
            })
            .unwrap();
        drop(_scope);
        std::fs::write(
            fixture.root().join("src/main.rs"),
            "#![no_implicit_prelude]\nmod child;\nfn main() {}\n",
        )
        .unwrap();
        let project = fixture.project_dyn();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::revision_image_store_context(
                project.as_ref(),
                store,
            );
        let reopened = RustAnalyzer::new_with_config_store_context(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            context,
            None,
        )
        .unwrap();
        super::super::ensure_test_analyzer_resolution(&reopened);
        assert!(reopened.all_declarations().next().is_some());
        let replayed = {
            let _scope = AnalyzerQueryScope::new(&reopened);
            IAnalyzer::derivations(&reopened)
                .unwrap()
                .replay(&reopened, kind, &question)
        };
        assert_ne!(
            replayed,
            brokk_bifrost_analysis::analyzer::derivation_host::ReplayResult::Identity(
                brokk_bifrost_semantic::analyzer::semantic::derivation::OutputIdentity(digest)
            ),
            "adding a target must invalidate the retained membership answer"
        );
    }

    #[test]
    #[hardwon(
        "#4488: additive derive metadata falsely opened unrelated authored reverse inventory"
    )]
    fn derive_surface_keeps_authored_reverse_complete() {
        use brokk_bifrost_rust_analysis::analyzer::rust::selected_reverse::RustSelectedReverseOutcome;

        use brokk_bifrost_rust_analysis::analyzer::rust::selected_reverse::with_rust_selected_reverse_queries;

        use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

        use brokk_bifrost_core::analyzer::usages::model::UsageProof;

        let source = concat!(
            "#[derive(Unknown)] pub struct Generated;\n",
            "pub struct Worker; impl Worker { pub fn run(self) {} }\n",
            "pub fn caller() { let worker = Worker; worker.run(); }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='derive_views'\nversion='0.1.0'\nedition='2024'\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let target = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "run" && unit.is_function())
            .unwrap();
        let result =
            with_rust_selected_reverse_queries(&analyzer, &CancellationToken::new(), |queries| {
                queries.inverse_for(&[target])
            });
        let RustSelectedReverseOutcome::Ready(Some(rows)) = result else {
            panic!("authored reverse lookup must be available: {result:?}");
        };
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].edges.len(), 1, "{rows:?}");
        assert_eq!(rows[0].edges[0].proof, UsageProof::Proven, "{rows:?}");
        assert_eq!(rows[0].completeness, EdgeCompleteness::Complete, "{rows:?}");
    }

    #[test]
    fn selected_rust_forward_mixed_module_and_type_prefixes_retain_both_targets() {
        let source = concat!(
            "pub mod modules;\n",
            "pub mod types;\n",
            "use crate::modules::Api;\n",
            "use crate::types::Api;\n",
            "pub fn caller() { Api::target(); }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"mixed-prefix\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/modules.rs", "pub mod Api { pub fn target() {} }\n")
            .file(
                "src/types.rs",
                "pub struct Api;\nimpl Api { pub fn target() {} }\n",
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let site = rust_shadow_site(source, "target");
        let tree = rust_shadow_tree(source);
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: Default::default(),
            cancellation: None,
        };

        let native = selected_rust_definition_shadow_result(&analyzer, query);
        let definitions = match native {
            RustDefinitionShadowResult::Complete {
                status,
                definitions,
                ..
            } => {
                assert_eq!(
                    status,
                    DefinitionLookupStatus::Ambiguous,
                    "a complete mixed prefix must remain ambiguous"
                );
                definitions
            }
            RustDefinitionShadowResult::Incomplete { definitions, .. } => definitions,
            other => panic!("mixed module/type prefix must retain native targets: {other:#?}"),
        };
        assert_eq!(
            definitions.len(),
            2,
            "native forward targets: {definitions:#?}"
        );
        assert!(definitions.iter().any(|unit| {
            unit.source().rel_path() == std::path::Path::new("src/modules.rs")
                && unit.identifier() == "target"
                && unit.owner_identifier() == Some("Api")
        }));
        assert!(definitions.iter().any(|unit| {
            unit.source().rel_path() == std::path::Path::new("src/types.rs")
                && unit.identifier() == "target"
                && unit.owner_identifier() == Some("Api")
        }));
    }

    #[test]
    #[hardwon(
        "#18674: rename_symbol refused Rust raw identifiers because declaration text was compared literally with canonical name"
    )]
    fn production_rename_raw_identifier_spellings() {
        let source = "pub fn r#foo() {}\npub fn caller() { r#foo(); foo(); }\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"raw_rename\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        for offset in [
            source.find("r#foo").unwrap(),
            source.find("r#foo").unwrap() + 1,
            source.find("foo").unwrap(),
            source.rfind("foo").unwrap(),
        ] {
            let result = crate::symbol_rename::rename_symbol(
                &analyzer,
                fixture.project(),
                fixture.file("src/lib.rs"),
                RenameSelection::ByteOffset(offset),
                "renamed",
            )
            .expect("raw and bare spellings should rename together");
            let mut output = source.to_owned();
            let edits = &result.files[0].edits;
            assert_eq!(edits.len(), 3, "{result:#?}");
            for edit in edits.iter().rev() {
                output.replace_range(edit.start_byte..edit.end_byte, &edit.new_text);
            }
            assert_eq!(
                output,
                "pub fn renamed() {}\npub fn caller() { renamed(); renamed(); }\n"
            );
        }
    }

    #[test]
    #[hardwon("#18674: raw Rust field and method names failed rename declaration selection")]
    fn production_rename_raw_member_and_shorthand() {
        let source = concat!(
            "pub struct S { pub r#type: i32 }\n",
            "impl S { pub fn r#match(&self) -> i32 { self.r#type } }\n",
            "pub fn make() -> S { S { r#type: 1 } }\n",
            "pub fn call(s: &S) -> i32 { s.r#match() }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"raw_member\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        for (old, new, count) in [("type", "field", 3), ("match", "method", 2)] {
            let result = crate::symbol_rename::rename_symbol(
                &analyzer,
                fixture.project(),
                fixture.file("src/lib.rs"),
                RenameSelection::ByteOffset(source.find(old).unwrap()),
                new,
            )
            .expect("raw member should rename");
            let edits = &result.files[0].edits;
            assert_eq!(edits.len(), count, "{result:#?}");
            for edit in edits {
                assert_eq!(&source[edit.start_byte..edit.end_byte], format!("r#{old}"));
            }
        }
        let source = "struct S { r#type: i32 }\nfn f(r#type: i32) -> S { S { r#type } }\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"raw_short\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let error = crate::symbol_rename::rename_symbol(
            &analyzer,
            fixture.project(),
            fixture.file("src/lib.rs"),
            RenameSelection::ByteOffset(source.find("type").unwrap()),
            "field",
        )
        .expect_err("dual-binding shorthand must not change the local binding");
        assert_eq!(error.kind, "incomplete_analysis");
        let local = source.find("fn f(r#type").unwrap() + "fn f(r#".len();
        match crate::symbol_rename::rename_symbol(
            &analyzer,
            fixture.project(),
            fixture.file("src/lib.rs"),
            RenameSelection::ByteOffset(local),
            "local",
        ) {
            Err(_) => {}
            Ok(result) => {
                let mut output = source.to_owned();
                for edit in result.files[0].edits.iter().rev() {
                    output.replace_range(edit.start_byte..edit.end_byte, &edit.new_text);
                }
                assert_eq!(
                    output,
                    "struct S { r#type: i32 }\nfn f(local: i32) -> S { S { r#type: local } }\n"
                );
            }
        }
    }

    #[test]
    #[hardwon("#18674: raw Rust import names were compared literally during rename")]
    fn production_rename_raw_import_and_alias() {
        let source = concat!(
            "mod m { pub fn r#type() {} }\n",
            "use m::r#type;\n",
            "use m::r#type as t;\n",
            "fn caller() { r#type(); t(); }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"raw_import\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        for offset in [source.find("type").unwrap(), source.rfind("type").unwrap()] {
            let result = crate::symbol_rename::rename_symbol(
                &analyzer,
                fixture.project(),
                fixture.file("src/lib.rs"),
                RenameSelection::ByteOffset(offset),
                "renamed",
            )
            .expect("raw import should rename while preserving its alias");
            let mut output = source.to_owned();
            for edit in result.files[0].edits.iter().rev() {
                output.replace_range(edit.start_byte..edit.end_byte, &edit.new_text);
            }
            assert_eq!(
                output,
                "mod m { pub fn renamed() {} }\nuse m::renamed;\nuse m::renamed as t;\nfn caller() { renamed(); t(); }\n"
            );
        }
    }

    #[test]
    #[hardwon("#18674: rename_symbol accepted Rust self, super, crate and Self as new identifiers")]
    fn production_rename_rejects_reserved_rust_names() {
        let source = "pub fn foo() {}\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"raw_rename\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        for name in ["self", "super", "crate", "Self", "type", "r#type", "r#foo"] {
            let error = crate::symbol_rename::rename_symbol(
                &analyzer,
                fixture.project(),
                fixture.file("src/lib.rs"),
                RenameSelection::ByteOffset(source.find("foo").unwrap()),
                name,
            )
            .expect_err("reserved or raw replacement must be refused");
            assert_eq!(error.kind, "invalid_name", "{name}: {error:#?}");
        }
    }

    #[test]
    fn production_rename_shadow_detects_counterfactual_lexical_capture() {
        let source = concat!(
            "pub fn target() {}\n",
            "pub fn caller() {\n",
            "    let renamed = || {};\n",
            "    target();\n",
            "}\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let file = fixture.file("src/lib.rs");
        let declaration_start = source.find("target").expect("target declaration");

        let error = crate::symbol_rename::rename_symbol(
            &analyzer,
            fixture.project(),
            file,
            RenameSelection::ByteOffset(declaration_start),
            "renamed",
        )
        .expect_err("production rename must reject lexical capture");
        assert_eq!(error.kind, "incomplete_analysis");
        assert!(error.message.contains("CapturedOrRebound"), "{error:#?}");
    }

    #[test]
    fn production_rename_shadow_proves_lexical_near_miss_safe_in_closed_library() {
        let source = concat!(
            "pub fn target() {}\n",
            "pub fn caller() {\n",
            "    {\n",
            "        let renamed = || {};\n",
            "        renamed();\n",
            "    }\n",
            "    target();\n",
            "}\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let file = fixture.file("src/lib.rs");
        let declaration_start = source.find("target").expect("target declaration");

        let result = crate::symbol_rename::rename_symbol(
            &analyzer,
            fixture.project(),
            file,
            RenameSelection::ByteOffset(declaration_start),
            "renamed",
        )
        .expect("production rename returns its non-mutating edits");
        let native =
            selected_rust_rename_shadow_result(&analyzer, fixture.project(), &result, "renamed");

        assert_eq!(native, RustRenameSafetyOutcome::Safe);
        let file = fixture.file("src/lib.rs");
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let target = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .unwrap();
        let result = brokk_bifrost_analysis::analyzer::rename::RenameProvider::rename(
            &brokk_bifrost_rust_analysis::analyzer::rust::native_rename::RustNativeRenameProvider,
            &analyzer,
            fixture.project(),
            &target,
            "renamed",
        )
        .expect("native-only preparation proves the near miss safe");
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].edits.len(), 2);
        for edit in &result.files[0].edits {
            assert_eq!(&source[edit.start_byte..edit.end_byte], "target");
            assert_eq!(edit.new_text, "renamed");
        }
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            native_rust_rename(&analyzer, fixture.project(), &target, "renamed", &cancelled)
                .is_err()
        );
    }

    #[hardwon(
        "4ea6d2b2f5cb: qualified Rust path prefixes were not resolved from selected source authority during rename"
    )]
    #[test]
    fn native_rename_updates_import_targets_without_changing_aliases() {
        for (import, call, expected_edits) in [
            ("use crate::api::target;", "target", 2),
            ("use crate::api::target as local;", "local", 1),
        ] {
            let source = format!("pub mod api;\n{import}\npub fn caller() {{ {call}(); }}\n");
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[package]\nname = \"rename_import\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
                .file("src/lib.rs", source.clone())
                .file("src/api.rs", "pub fn target() {}\n")
                .build();
            let analyzer = RustAnalyzer::new(fixture.project_dyn());
            super::super::ensure_test_analyzer_resolution(&analyzer);
            let target = analyzer
                .declarations(&fixture.file("src/api.rs"))
                .into_iter()
                .find(|unit| unit.identifier() == "target")
                .unwrap();
            let result = native_rust_rename(
                &analyzer,
                fixture.project(),
                &target,
                "renamed",
                &CancellationToken::new(),
            )
            .expect("native import references must produce a capture-safe rename");
            assert_eq!(result.files.len(), 2, "{result:?}");
            let imported = result
                .files
                .iter()
                .find(|file| file.file == fixture.file("src/lib.rs"))
                .unwrap();
            assert_eq!(imported.edits.len(), expected_edits, "{result:?}");
            for edit in &imported.edits {
                assert_eq!(&source[edit.start_byte..edit.end_byte], "target");
                assert_eq!(edit.new_text, "renamed");
            }
            let declaration = result
                .files
                .iter()
                .find(|file| file.file == fixture.file("src/api.rs"))
                .unwrap();
            assert_eq!(declaration.edits.len(), 1, "{result:?}");
        }
    }

    #[test]
    #[hardwon(
        "4ea6d2b2f5cb: qualified Rust path prefixes were not resolved from selected source authority during rename"
    )]
    fn native_rename_preserves_qualified_prefixes_in_counterfactual_content() {
        let mut failures = Vec::new();
        for (label, source) in [
            (
                "module prefix",
                "pub mod inner { pub fn target() {} }\npub fn caller() { inner::target(); }\n",
            ),
            (
                "enum prefix",
                "pub enum Choice { target }\npub fn caller() { let _ = Choice::target; }\n",
            ),
            (
                "module declaration",
                "pub mod target { pub fn member() {} }\npub fn caller() { target::member(); }\n",
            ),
            (
                "enum declaration",
                "pub enum target { Member }\npub fn caller() { let _ = target::Member; }\n",
            ),
        ] {
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[package]\nname = \"rename_prefix\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
                .file("src/lib.rs", source)
                .build();
            let analyzer = RustAnalyzer::new(fixture.project_dyn());
            super::super::ensure_test_analyzer_resolution(&analyzer);
            let target = analyzer
                .declarations(&fixture.file("src/lib.rs"))
                .into_iter()
                .find(|unit| unit.identifier() == "target")
                .expect("fixture target declaration");
            match native_rust_rename(
                &analyzer,
                fixture.project(),
                &target,
                "renamed",
                &CancellationToken::new(),
            ) {
                Ok(result) => {
                    assert_eq!(result.files.len(), 1, "{label}: {result:?}");
                    assert_eq!(result.files[0].edits.len(), 2, "{label}: {result:?}");
                    for edit in &result.files[0].edits {
                        assert_eq!(&source[edit.start_byte..edit.end_byte], "target");
                        assert_eq!(edit.new_text, "renamed");
                    }
                }
                Err(error) if label == "module declaration" => {
                    assert!(error.contains("OverlayFrontierUnknown"), "{error}");
                    assert!(error.contains("overlay adds a module edge"), "{error}");
                    assert!(error.contains("#12219"), "{error}");
                }
                Err(error) => failures.push((label, error)),
            }
        }
        assert!(
            failures.is_empty(),
            "qualified counterfactual rename failures: {failures:?}"
        );
    }

    // R4.6 (#3250): the native rename consumer must refuse rather than answer
    // from a reference inventory it cannot prove complete. A refusal is a
    // reviewable outcome; a rename built on partial references silently edits
    // some call sites and leaves others behind.
    #[test]
    #[hardwon("#12260: incomplete rename evidence dumped interner IDs and absolute paths")]
    fn native_rename_refuses_an_unprovable_reference_inventory() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"rename_refusal\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "pub fn target() {}\npub fn caller() { target(); }\nunknown_macro!(target);\n",
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let target = analyzer
            .declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "target")
            .expect("target declaration");
        let outcome = native_rust_rename(
            &analyzer,
            fixture.project(),
            &target,
            "renamed",
            &CancellationToken::new(),
        );
        let error = outcome.expect_err(
            "an unprovable reference inventory must refuse the rename, not edit a subset",
        );
        assert!(
            error.contains("incomplete or ambiguous"),
            "the refusal must name the evidence it lacked: {error}"
        );
        assert!(
            error.contains("src/lib.rs"),
            "the evidence must identify its workspace-relative site: {error}"
        );
        assert!(
            !error.contains("SegmentId("),
            "the evidence must not expose interner IDs: {error}"
        );
        assert!(
            !error.contains("ast_id"),
            "the evidence must not expose AST digests: {error}"
        );
        assert!(
            !error.contains(&fixture.root().to_string_lossy().to_string()),
            "the evidence must not expose the absolute project root: {error}"
        );
    }

    #[test]
    #[hardwon("3e4862340fb8: Cargo profiles sharing one Rust source invalidated rename safety")]
    fn production_rename_shadow_proves_shared_explicit_target_safe() {
        let source = "pub fn target() {}\npub fn caller() { target(); }\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                concat!(
                    "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
                    "[[bin]]\nname = \"same-source\"\npath = \"src/lib.rs\"\n",
                ),
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let file = fixture.file("src/lib.rs");
        let declaration_start = source.find("target").expect("target declaration");

        let result = crate::symbol_rename::rename_symbol(
            &analyzer,
            fixture.project(),
            file,
            RenameSelection::ByteOffset(declaration_start),
            "renamed",
        )
        .expect("production rename returns its non-mutating edits");
        let native =
            selected_rust_rename_shadow_result(&analyzer, fixture.project(), &result, "renamed");

        assert_eq!(
            native,
            RustRenameSafetyOutcome::Safe,
            "enumerating every Cargo profile closes the shared-source counterfactual"
        );
    }

    #[test]
    fn production_rename_shadow_detects_named_import_over_wildcard_capture() {
        let source = concat!(
            "pub mod provider;\n",
            "pub mod named;\n",
            "use crate::provider::*;\n",
            "use crate::named::renamed;\n",
            "pub fn caller() { target(); }\n",
        );
        let provider_source = "pub fn target() {}\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/provider.rs", provider_source)
            .file("src/named.rs", "pub fn renamed() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let provider = fixture.file("src/provider.rs");
        let declaration_start = provider_source.find("target").expect("target declaration");

        let error = crate::symbol_rename::rename_symbol(
            &analyzer,
            fixture.project(),
            provider,
            RenameSelection::ByteOffset(declaration_start),
            "renamed",
        )
        .expect_err("production rename must reject named-import capture");
        assert_eq!(error.kind, "incomplete_analysis");
        assert!(error.message.contains("CapturedOrRebound"), "{error:#?}");
    }

    #[test]
    #[hardwon("#5780: conflicting glob targets retain scoped precedence evidence")]
    fn production_structural_resolver_shadows_local_absent_and_ambiguous_rust_points() {
        assert_rust_shadow_case(
            "pub fn target() -> usize { 1 }\npub fn caller() -> usize { target() }\n",
            "target",
            &[],
            DefinitionLookupStatus::Resolved,
            &["target"],
        );
        assert_rust_shadow_case(
            "pub fn caller() -> usize { missing() }\n",
            "missing",
            &[],
            DefinitionLookupStatus::NoDefinition,
            &[],
        );
        assert_rust_shadow_case(
            "#[link(name = \"native\")]\nunsafe extern \"C\" { fn foreign() -> usize; }\npub fn caller() -> usize { unsafe { foreign() } }\n",
            "foreign",
            &[],
            DefinitionLookupStatus::Resolved,
            &["foreign"],
        );
        assert_rust_shadow_case(
            "pub union Bits { word: u32, bytes: [u8; 4] }\npub fn read(value: Bits) -> u32 { unsafe { value.word } }\n",
            "Bits",
            &[],
            DefinitionLookupStatus::Resolved,
            &["Bits"],
        );
        assert_rust_shadow_case(
            "pub struct Unit;\npub fn make() -> Unit { Unit }\n",
            "Unit",
            &[],
            DefinitionLookupStatus::Resolved,
            &["Unit"],
        );
        assert_rust_shadow_case(
            "pub struct Tuple(pub u32);\npub fn make() -> Tuple { Tuple(1) }\n",
            "Tuple",
            &[],
            DefinitionLookupStatus::Resolved,
            &["Tuple"],
        );
        assert_rust_shadow_case(
            "pub fn target() -> usize { 1 }\npub fn generic<T, const N: usize>(value: T) -> usize { let _ = [0; N]; let _ = value; target() }\n",
            "target",
            &[],
            DefinitionLookupStatus::Resolved,
            &["target"],
        );
        assert_rust_shadow_case(
            "pub mod model;\npub use model::Tuple;\npub fn make() -> Tuple { Tuple(1) }\n",
            "Tuple",
            &[("src/model.rs", "pub struct Tuple(pub u32);\n")],
            DefinitionLookupStatus::Resolved,
            &["Tuple"],
        );
        assert_rust_shadow_case(
            "pub static READY: bool = true;\npub fn caller() { if READY {} }\n",
            "READY",
            &[],
            DefinitionLookupStatus::Resolved,
            &["_module_.READY"],
        );
        assert_rust_shadow_case(
            "pub static mut COUNTER: usize = 0;\npub fn reset() { unsafe { COUNTER = 1; } }\n",
            "COUNTER",
            &[],
            DefinitionLookupStatus::Resolved,
            &["_module_.COUNTER"],
        );
        assert_rust_shadow_case(
            "pub static LIMIT: usize = 4;\npub fn values() { let _ = 0..LIMIT; }\n",
            "LIMIT",
            &[],
            DefinitionLookupStatus::Resolved,
            &["_module_.LIMIT"],
        );
        assert_rust_shadow_case(
            concat!(
                "pub mod left;\n",
                "pub mod right;\n",
                "pub use left::*;\n",
                "pub use right::*;\n",
                "pub fn caller() -> usize { target() }\n",
            ),
            "target",
            &[
                ("src/left.rs", "pub fn target() -> usize { 1 }\n"),
                ("src/right.rs", "pub fn target() -> usize { 2 }\n"),
            ],
            DefinitionLookupStatus::Ambiguous,
            &["target", "target"],
        );
    }

    #[test]
    fn production_native_shadow_fails_closed_for_unprojectable_local_items() {
        let source = "pub fn caller() -> usize { fn local() -> usize { 1 } local() }\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let site = rust_shadow_site(source, "local");
        let tree = rust_shadow_tree(source);
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: Default::default(),
            cancellation: None,
        };

        let native = selected_rust_definition_shadow_result(&analyzer, query);
        let RustDefinitionShadowResult::Incomplete {
            definitions,
            completion,
            ..
        } = native
        else {
            panic!("local item must remain an explicit native boundary: {native:#?}")
        };
        assert!(definitions.is_empty());
        assert_ne!(completion, ResolutionCompletion::Complete);
        // Items declared in a block expression are in scope throughout the
        // block (Rust reference, block expressions and items), so `local()`
        // does have a definition and an answer of "none" would be an absence
        // rather than a correct negative. The shadow comparator above still
        // holds the whole selection to the producer's gap, because the
        // whole-workspace graph has no node for a block-local declaration and
        // that incompleteness is the graph's to hear.
        //
        // The production point route answers the definition. It found the
        // binding, and since 2026-09-11 (`b3836b21f`) the item carries an
        // out-of-graph canonical source declaration, so the projection the gap
        // said was missing exists and the route discharges the gap against it
        // (`rust::native_points`, `adapt_definition_answer`). This expectation
        // was `Incomplete` with an `incomplete_binding` diagnostic, which
        // described the state before that declaration was published: the route
        // could then say only that it had found the binding and could not
        // project it, and before that it failed the whole operation with
        // `Unavailable(MissingDefinitionUnit)`.
        let BoundedResolution::Complete { value, .. } =
            RustSupport.resolve_definition_bounded(query)
        else {
            panic!("uncancelled local-item query must retain its native boundary")
        };
        assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:#?}");
        assert!(value.definitions.is_empty(), "{value:#?}");
        assert_eq!(
            value
                .lexical_definition
                .as_ref()
                .map(|definition| (definition.identifier.as_str(), definition.kind)),
            Some((
                "local",
                brokk_bifrost_core::analyzer::model::DeclarationKind::BlockLocalItem
            )),
            "{value:#?}"
        );
    }

    #[test]
    #[hardwon("#9194: a type-specific local kind lost Rust point and reverse gap discharge")]
    fn block_local_type_keeps_point_and_reverse_discharge() {
        use brokk_bifrost_rust_analysis::analyzer::rust::selected_reverse::{
            RustSelectedReverseOutcome, with_rust_selected_reverse_queries,
        };

        let source =
            "pub struct Local;\npub fn outer() {\n    struct Local; let _: Local = todo!();\n}\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='local_type_control'\nversion='0.1.0'\nedition='2024'\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let site = rust_shadow_site(source, "Local");
        let tree = rust_shadow_tree(source);
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: Default::default(),
            cancellation: None,
        };
        let BoundedResolution::Complete { value, .. } =
            RustSupport.resolve_definition_bounded(query)
        else {
            panic!("local type point lookup must complete");
        };
        assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:#?}");
        assert!(value.definitions.is_empty(), "{value:#?}");
        assert_eq!(
            value
                .lexical_definition
                .as_ref()
                .map(|definition| definition.kind),
            Some(brokk_bifrost_core::analyzer::model::DeclarationKind::BlockLocalType)
        );

        let global = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "Local")
            .expect("global Local");
        let reverse =
            with_rust_selected_reverse_queries(&analyzer, &CancellationToken::new(), |queries| {
                queries.inverse_for(&[global])
            });
        let RustSelectedReverseOutcome::Ready(Some(rows)) = reverse else {
            panic!("global type reverse lookup must be available: {reverse:?}");
        };
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(
            rows[0].edges.is_empty(),
            "local type must not reference the global: {rows:?}"
        );
        assert_eq!(rows[0].completeness, EdgeCompleteness::Complete, "{rows:?}");
    }

    #[test]
    #[ignore = "finds real bug: function-local macro enumeration retains two UnsupportedSemantic reasons instead of Complete (#2767). Owner: selected_rust_workspace_binding_world"]
    fn partition_2767_local_macro_enumeration_is_complete() {
        let world = partition_binding_world(
            "fn unrelated() { macro_rules! value { () => { 1 }; } let _ = value!(); }\nfn target() {}\nfn caller() { target(); }\n",
        );
        assert_eq!(world.completion(), &ResolutionCompletion::Complete);
    }

    #[test]
    fn production_call_relations_preserve_exact_and_ambiguous_rust_calls() {
        let source = concat!(
            "pub mod left;\n",
            "pub mod right;\n",
            "pub use left::*;\n",
            "pub use right::*;\n",
            "pub fn exact(value: usize) -> usize { value }\n",
            "pub fn caller() -> usize { exact(1) + target(2) }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .file(
                "src/left.rs",
                "pub fn target(value: usize) -> usize { value }\n",
            )
            .file(
                "src/right.rs",
                "pub fn target(value: usize) -> usize { value }\n",
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let caller = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "caller")
            .expect("caller declaration");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let outgoing = CallRelationService::outgoing(&analyzer, scope.token(), &caller, 16);
        assert_eq!(outgoing.sites.len(), 3, "{outgoing:#?}");
        assert!(!outgoing.truncated && !outgoing.cancelled, "{outgoing:#?}");
        assert_eq!(
            outgoing
                .sites
                .iter()
                .filter(|site| site.proof == UsageProof::Proven)
                .count(),
            1
        );
        assert_eq!(
            outgoing
                .sites
                .iter()
                .filter(|site| site.proof == UsageProof::Unproven)
                .count(),
            2
        );
        assert!(outgoing.sites.iter().all(|site| {
            site.kind == CallSyntaxKind::Function
                && site.receiver.is_none()
                && site.arguments.len() == 1
                && site.arguments[0].position == Some(0)
                && site.arguments[0].name.is_none()
                && site.arguments[0].formal_index.is_none()
                && site.arguments[0].formal_name.is_none()
                && !site.arguments[0].variadic
                && !site.arguments[0].spread
        }));
        // Relation-layer ambiguity has no analyzer failure reason; RQL
        // reserves reason_kind for AnalysisFailed diagnostics.
        assert!(outgoing.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticCode::TargetsAmbiguous
                && diagnostic.reason_kind.is_none()
        }));

        let exact = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "exact")
            .expect("exact target declaration");
        let left_target = analyzer
            .declarations(&fixture.file("src/left.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .expect("ambiguous left target declaration");
        let incoming_exact =
            CallRelationService::incoming(&analyzer, scope.token(), &exact, 16, 16);
        assert_eq!(incoming_exact.sites.len(), 1, "{incoming_exact:#?}");
        assert_eq!(incoming_exact.sites[0].caller, caller);
        assert_eq!(incoming_exact.sites[0].proof, UsageProof::Proven);
        assert_eq!(incoming_exact.sites[0].kind, CallSyntaxKind::Function);
        assert!(incoming_exact.sites[0].receiver.is_none());
        assert_eq!(incoming_exact.sites[0].arguments.len(), 1);

        let incoming_ambiguous =
            CallRelationService::incoming(&analyzer, scope.token(), &left_target, 16, 16);
        assert_eq!(incoming_ambiguous.sites.len(), 1, "{incoming_ambiguous:#?}");
        assert_eq!(incoming_ambiguous.sites[0].caller, caller);
        assert_eq!(incoming_ambiguous.sites[0].proof, UsageProof::Unproven);
    }

    #[test]
    fn production_binding_world_keeps_local_calls_proven_with_unrelated_gaps() {
        let mut incomplete_local_calls = Vec::new();
        for extra_source in [
            "",
            "fn unrelated() { external::missing(); }\n",
            "use external::Unknown;\nfn unrelated(_: Unknown) {}\n",
            "#[cfg(test)] mod tests { #[test] fn check() { super::target(); } }\n",
            "fn methods(value: Unknown) { value.method(); value.method::<usize>(); }\n",
            "fn indirect(function: fn(), pair: (fn(),), values: [fn(); 1]) { (function)(); pair.0(); values[0](); }\n",
            "struct Subject;\nimpl Subject { fn method(&self) {} }\n",
            "fn generic<T>(_: T) {}\n",
            "fn pattern(pair: (usize, usize)) { let (left, right) = pair; }\n",
        ] {
            let source = format!("{extra_source}fn target() {{}}\nfn caller() {{ target(); }}\n");
            let world = binding_world(&source, "shadow");
            if extra_source.is_empty() {
                assert_eq!(
                    world.completion(),
                    &ResolutionCompletion::Complete,
                    "unused call-result projections must not weaken the binding world"
                );
            }
            let site = assert_local_call_targets(&world, &source);
            if site.completion() != &ResolutionCompletion::Complete {
                incomplete_local_calls.push((extra_source, site.clone()));
            }
        }
        assert!(
            incomplete_local_calls.is_empty(),
            "unrelated input must not weaken a local declaration binding: {incomplete_local_calls:#?}"
        );
    }

    #[test]
    #[hardwon("cf6242ee4553: a function-local Rust import alias made a sibling call incomplete")]
    fn partition_2767_local_import_alias_keeps_sibling_call_proven() {
        assert_unrelated_item_keeps_local_call_proven(
            "enum Mode { Exact }\nfn unrelated() { use Mode as Alias; }",
        );
    }

    fn named_overlay_candidates(
        editor: &RustAnalyzer,
        target: &CodeUnit,
        names: [&str; 2],
    ) -> (Vec<String>, ResolutionCompletion) {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
            SelectedRustBindingDefinitionOutcome,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

        let cancellation = CancellationToken::default();
        let snapshots = editor.inner.selected_workspace_snapshots();
        let SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        } = editor
            .inner
            .selected_rust_resolution_overlay_inputs(snapshots.as_ref(), &cancellation)
            .unwrap()
        else {
            panic!("replacement must be admitted");
        };
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                editor.inner.analyzer_store().as_ref(),
            )
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    editor.inner.project(),
                    editor.inner.workspace_id(),
                    snapshots.as_ref(),
                    &languages,
                    &masks,
                )
                .with_content_mounts(content_mounts),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected operation must open");
        };
        let SelectedRustBindingDefinitionOutcome::Found(target) = operation
            .locate_rust_binding_definition(target, &cancellation)
            .unwrap()
        else {
            panic!("selected declaration");
        };
        let brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustRowBindingCandidatesOutcome::Ready((candidates, completion)) = operation
            .rust_row_binding_candidates(&target, &names.map(str::to_owned), &[], &cancellation)
            .unwrap() else { panic!("named reverse candidates unavailable") };
        (
            candidates
                .into_iter()
                .map(|(_, locator)| locator.relative_path().to_owned())
                .collect(),
            completion,
        )
    }

    #[test]
    #[hardwon("#11173: a rename can make a qualified call reach a new namespace")]
    fn named_rust_overlay_nominates_calls_hidden_by_a_type_glob() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='namespace_rename'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub mod types;\npub mod api;\nmod caller;\n")
            .file(
                "src/types.rs",
                "#[allow(non_camel_case_types)]\npub type renamed = i32;\n",
            )
            .file("src/api.rs", "pub use crate::types::*;\npub fn foo() {}\n")
            .file(
                "src/caller.rs",
                "pub fn call() { crate::api::renamed(); }\n",
            )
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let file = fixture.file("src/api.rs");
        assert!(
            disk.declarations(&file)
                .iter()
                .any(|unit| unit.identifier() == "foo")
        );

        let editor = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(
                &file.abs_path(),
                "pub use crate::types::*;\npub fn renamed() {}\n",
            )],
        ));
        super::super::ensure_test_analyzer_resolution(&editor);
        let renamed = editor
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "renamed")
            .expect("placed renamed");
        let (candidates, completion) =
            named_overlay_candidates(&editor, &renamed, ["foo", "renamed"]);
        assert_eq!(completion, ResolutionCompletion::Complete);
        assert!(
            candidates.iter().any(|path| path == "src/caller.rs"),
            "{completion:?}, {candidates:?}"
        );
    }

    #[test]
    #[hardwon("#11173: topology and semantic summary row ids come from different key domains")]
    fn named_rust_overlay_uses_unit_identity_across_summary_id_offset() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='rename_id_offset'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub mod defs;\nmod caller;\npub use crate::defs::old as alias;\n",
            )
            .file("src/defs.rs", "pub fn old() {}\n")
            .file("src/caller.rs", "pub fn caller() { crate::alias(); }\n")
            .build();
        let project = fixture.project_dyn();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project.as_ref(),
            )
            .unwrap();
        // A prior non-Rust summary advances the shared summary allocator
        // without participating in the Rust selection.
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(context.store.as_ref())
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO resolution_unit_summaries(
               summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
               derivation_identity,complete,publication_state)
             VALUES(1000,'python','python_environment',zeroblob(32),zeroblob(32),
               'test',zeroblob(32),0,'building')",
            )
            .unwrap();
        let store = Arc::clone(&context.store);
        let disk =
            RustAnalyzer::new_with_config_store_context(project, Default::default(), context, None)
                .unwrap();
        super::super::ensure_test_analyzer_resolution(&disk);
        let file = fixture.file("src/defs.rs");
        assert!(
            disk.declarations(&file)
                .iter()
                .any(|unit| unit.identifier() == "old")
        );
        let has_offset_summary: bool =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .conn
                .lock()
                .unwrap()
                .query_row(
                    "SELECT EXISTS(
               SELECT 1 FROM rust_resolution_unit_summary_versions rust
               JOIN resolution_unit_summary_versions shared
                 USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
               JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
               WHERE context.crate_name='rename_id_offset' AND shared.valid_until IS NULL
                 AND shared.summary_id>1000)",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
        assert!(
            has_offset_summary,
            "test must exercise a summary id offset by another language"
        );

        let editor = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[
                (&file.abs_path(), "pub fn new() {}\n"),
                (
                    &fixture.file("src/lib.rs").abs_path(),
                    "pub mod defs;\nmod caller;\npub use crate::defs::new as alias;\n",
                ),
            ],
        ));
        super::super::ensure_test_analyzer_resolution(&editor);
        let renamed = editor
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "new")
            .expect("placed new");
        let (candidates, completion) = named_overlay_candidates(&editor, &renamed, ["old", "new"]);
        assert_eq!(completion, ResolutionCompletion::Complete, "{candidates:?}");
        assert!(
            candidates.iter().any(|path| path == "src/caller.rs"),
            "{candidates:?}"
        );
    }

    #[test]
    #[hardwon("#11173: rename counterfactuals must retain routes from unchanged alias callers")]
    fn rust_rename_through_existing_reexport_keeps_unchanged_alias_caller() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='alias_rename'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "pub mod a;\nmod caller;\npub use crate::a::Foo as Alias;\n",
            )
            .file("src/a.rs", "pub struct Foo;\n")
            .file("src/caller.rs", "pub fn caller(_: crate::Alias) {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let target = analyzer
            .declarations(&fixture.file("src/a.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "Foo")
            .expect("placed Foo");
        let cancellation = CancellationToken::default();
        let RustSelectedReferenceIndexOutcome::Ready(index) =
            build_rust_selected_reference_index(&analyzer, &cancellation)
        else {
            panic!("reference index");
        };
        let caller = fixture.file("src/caller.rs");
        let answer = index.inverse_for(&target);
        assert_eq!(
            answer.completeness,
            EdgeCompleteness::Complete,
            "{answer:?}"
        );
        assert!(
            answer
                .edges
                .iter()
                .any(|edge| edge.site.file == caller && edge.proof == UsageProof::Proven),
            "{answer:?}"
        );
        let result = native_rust_rename(
            &analyzer,
            fixture.project(),
            &target,
            "Renamed",
            &cancellation,
        )
        .expect("rename keeps the alias and its caller");
        assert_eq!(result.files.len(), 2, "{result:?}");
        assert_eq!(
            selected_rust_rename_shadow_result(&analyzer, fixture.project(), &result, "Renamed"),
            RustRenameSafetyOutcome::Safe
        );

        let editor = analyzer.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[
                (
                    &fixture.file("src/a.rs").abs_path(),
                    "pub struct Renamed;\n",
                ),
                (
                    &fixture.file("src/lib.rs").abs_path(),
                    "pub mod a;\nmod caller;\npub use crate::a::Renamed as Alias;\n",
                ),
            ],
        ));
        super::super::ensure_test_analyzer_resolution(&editor);
        let renamed = editor
            .declarations(&fixture.file("src/a.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "Renamed")
            .expect("placed Renamed");
        let (candidates, completion) =
            named_overlay_candidates(&editor, &renamed, ["Foo", "Renamed"]);
        assert_eq!(completion, ResolutionCompletion::Complete);
        assert!(
            candidates.iter().any(|path| path == "src/caller.rs"),
            "{candidates:?}"
        );
    }

    fn partition_binding_world(source: &str) -> SelectedRustBindingWorld {
        binding_world(source, "partition")
    }

    fn binding_world(source: &str, package_name: &str) -> SelectedRustBindingWorld {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                format!(
                    "[package]\nname = \"{package_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"
                ),
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let target = analyzer
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("local target declaration");
        let result = selected_rust_binding_world(
            &analyzer,
            analyzer.inner.selected_workspace_snapshots().as_ref(),
            RustBindingTargetProof::Current(&target),
            &[],
            Vec::new(),
            &CancellationToken::default(),
        );
        let RustBindingWorldOutcome::Ready(world) = result else {
            panic!("local binding world must be available: {result:?}")
        };
        world
    }

    fn assert_unrelated_item_keeps_local_call_proven(extra_source: &str) {
        let source = format!("{extra_source}\nfn target() {{}}\nfn caller() {{ target(); }}\n");
        let world = partition_binding_world(&source);
        let site = assert_local_call_targets(&world, &source);
        assert_eq!(
            site.completion(),
            &ResolutionCompletion::Complete,
            "unrelated item must not weaken the local call: {extra_source}"
        );
    }

    fn assert_local_call_targets<'a>(
        world: &'a SelectedRustBindingWorld,
        source: &str,
    ) -> &'a SelectedRustBindingSite {
        let call_start = source.rfind("target()").expect("local call");
        let site = world
            .sites()
            .iter()
            .find(|site| {
                site.metadata()
                    .is_some_and(|metadata| metadata.start_byte() == call_start)
            })
            .expect("local call has a structured binding site");
        assert_eq!(site.definitions(), std::slice::from_ref(world.target()));
        site
    }

    #[test]
    #[hardwon(
        "b9f5fb23eeb2: malformed Rust coverage in an unrelated block weakened a local binding"
    )]
    fn partition_2767_malformed_block_keeps_local_call_proven() {
        assert_unrelated_item_keeps_local_call_proven("fn unrelated() { let = ; }");
    }

    #[test]
    #[hardwon("b9f5fb23eeb2: malformed Rust scope was treated as complete for an affected call")]
    fn partition_2767_malformed_scope_keeps_affected_call_incomplete() {
        let source = "fn target() {}\nfn caller() { let broken = ; target(); }\n";
        let world = partition_binding_world(source);
        assert_ne!(world.completion(), &ResolutionCompletion::Complete);
        assert_eq!(world.sites().len(), 1);
        let site = &world.sites()[0];
        assert_eq!(site.definitions(), std::slice::from_ref(world.target()));
        assert_ne!(site.completion(), &ResolutionCompletion::Complete);
    }

    #[test]
    #[hardwon(
        "cf6242ee4553: unknown Rust attribute expansions were omitted from binding completeness"
    )]
    fn partition_2767_unknown_attributes_preserve_existing_call_bindings() {
        for extra in [
            "#[serde(rename_all = \"snake_case\")] enum Mode { Exact }",
            "#[derive(serde::Serialize)] #[other::transform] struct Params;",
            "mod serde {} #[derive(serde::Serialize)] #[serde(rename_all = \"snake_case\")] enum Mode { Exact }",
            "extern crate other as serde; #[derive(serde::Serialize)] #[serde(rename_all = \"snake_case\")] enum Mode { Exact }",
        ] {
            let world = partition_binding_world(&format!(
                "{extra}\nfn target() {{}}\nfn caller() {{ target(); }}\n"
            ));
            let sites = world
                .sites()
                .iter()
                .filter(|site| site.definitions().contains(world.target()))
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "{extra}");
            assert_eq!(
                sites[0].completion(),
                &ResolutionCompletion::Complete,
                "{extra}"
            );
        }
    }

    #[test]
    fn partition_2767_derive_helper_closes_without_opening_unrelated_items() {
        let world = partition_binding_world(
            "#[cfg(any())] use serde::Serialize; #[derive(Serialize)] #[serde(rename_all = \"snake_case\")] enum Mode { Exact }\nfn target() {}\nfn caller() { target(); }\n",
        );
        let sites = world
            .sites()
            .iter()
            .filter(|site| site.definitions().contains(world.target()))
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].completion(), &ResolutionCompletion::Complete);
    }

    #[test]
    #[hardwon(
        "cf6242ee4553: unresolved local Rust imports were omitted from the affected call boundary"
    )]
    fn partition_2767_local_import_keeps_affected_call_incomplete() {
        let world = partition_binding_world(
            "enum Mode { Exact }\nfn target() {}\nfn caller() { use *; target(); }\n",
        );
        assert_eq!(world.sites().len(), 1);
        assert_ne!(
            world.sites()[0].completion(),
            &ResolutionCompletion::Complete
        );
    }

    #[test]
    #[hardwon("cf6242ee4553: generated inventory gaps hid valid Rust reference sites")]
    fn partition_2767_eight_reference_bindings() {
        let files = [
            (
                "src/lib.rs",
                "mod missing_tests; mod mcp_diff; mod mcp_registry; mod scoped_project; mod searchtools_service;\n",
            ),
            (
                "src/missing_tests.rs",
                r#"
use serde::Serialize;
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode { Exact }
fn scan_target() {}
fn caller() { scan_target(); }
fn unrelated() { macro_rules! value { () => { 1 }; } let _ = value!(); }
fn alias_scope() { use Mode as Alias; }
"#,
            ),
            ("src/mcp_diff.rs", "pub fn diff_tool_descriptors() {}\n"),
            (
                "src/mcp_registry.rs",
                r#"
fn discovery_instructions() {}
fn discover() { discovery_instructions(); }
fn registry() { crate::mcp_diff::diff_tool_descriptors(); }
"#,
            ),
            (
                "src/scoped_project.rs",
                r#"
use crate::searchtools_service::SearchToolsService;
fn caller() { SearchToolsService::tool_is_workspace_independent(); }
"#,
            ),
            (
                "src/searchtools_service.rs",
                r#"
use serde::Deserialize;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params { value: bool }
pub struct SearchToolsService;
impl SearchToolsService {
    pub fn tool_is_workspace_independent() {}
    fn call_tool_output_with_transport_queue_wait_inner(&self) {}
    fn call_2583(&self) { self.call_tool_output_with_transport_queue_wait_inner(); }
    fn call_2597(&self) { self.call_tool_output_with_transport_queue_wait_inner(); }
    fn call_2623(&self) { self.call_tool_output_with_transport_queue_wait_inner(); }
    fn call_2645(&self) { self.call_tool_output_with_transport_queue_wait_inner(); }
}
"#,
            ),
        ];
        let mut project = InlineTestProject::with_language(Language::Rust).file(
            "Cargo.toml",
            "[package]\nname = \"partition\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        for (path, source) in files {
            project = project.file(path, source);
        }
        let fixture = project.build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let mut proven = 0;
        for (name, count) in [
            ("scan_target", 1),
            ("diff_tool_descriptors", 1),
            ("discovery_instructions", 1),
            ("tool_is_workspace_independent", 1),
            ("call_tool_output_with_transport_queue_wait_inner", 4),
        ] {
            let target = analyzer
                .all_declarations()
                .find(|unit| unit.identifier() == name)
                .unwrap();
            let RustBindingWorldOutcome::Ready(world) = selected_rust_binding_world(
                &analyzer,
                analyzer.inner.selected_workspace_snapshots().as_ref(),
                RustBindingTargetProof::Current(&target),
                &[],
                Vec::new(),
                &CancellationToken::default(),
            ) else {
                panic!("fixture reverse world must be ready for {name}");
            };
            let sites = world
                .sites()
                .iter()
                .filter(|site| site.definitions().contains(world.target()))
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), count, "{name}");
            for site in sites {
                assert_eq!(
                    site.definitions(),
                    std::slice::from_ref(world.target()),
                    "{name}"
                );
                assert_eq!(site.completion(), &ResolutionCompletion::Complete, "{name}");
                proven += 1;
            }
        }
        assert_eq!(proven, 8);
    }

    #[test]
    #[hardwon("ab936fc5ed31: selected Rust barrel imports produced duplicate canonical rows")]
    fn selected_shadow_barrel_import_has_one_canonical_row() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"barrel\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "\nmod service;\npub use service::Foo as Bar;\nmod consumer;\n",
            )
            .file("src/service.rs", "pub struct Foo;\n")
            .file(
                "src/consumer.rs",
                "use crate::Bar;\npub fn consume(_: Bar) {}\n",
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let target = analyzer
            .all_declarations()
            .find(|unit| unit.identifier() == "Foo")
            .expect("barrel target");
        let index =
            match build_rust_selected_reference_index(&analyzer, &CancellationToken::default()) {
                RustSelectedReferenceIndexOutcome::Ready(index) => index,
                RustSelectedReferenceIndexOutcome::Unavailable(detail)
                | RustSelectedReferenceIndexOutcome::Stale(detail)
                | RustSelectedReferenceIndexOutcome::StoreError(detail) => panic!("{detail}"),
                RustSelectedReferenceIndexOutcome::Cancelled => panic!("unexpected cancellation"),
            };
        let inverse = index.inverse_for(&target);
        let consumer = inverse
            .edges
            .iter()
            .find(|edge| {
                edge.usage_kind == UsageHitKind::Import
                    && edge.site.file == fixture.file("src/consumer.rs")
            })
            .expect("consumer import");
        assert!(
            consumer.reference_kind.known().contains(
                brokk_bifrost_core::analyzer::usages::model::ReferenceKind::TypeReference
            )
        );
        assert_eq!(consumer.proof, UsageProof::Proven);
        let imports = inverse
            .edges
            .iter()
            .filter(|edge| edge.usage_kind == UsageHitKind::Import)
            .map(|edge| {
                (
                    edge.site.file.clone(),
                    edge.site.range.start_byte,
                    edge.site.range.end_byte,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            imports,
            vec![
                (fixture.file("src/consumer.rs"), 11, 14),
                (fixture.file("src/lib.rs"), 31, 34),
            ],
            "{inverse:#?}"
        );
    }

    #[test]
    fn production_reference_index_covers_trait_impl_bodies_with_local_proof() {
        use brokk_bifrost_core::analyzer::structural::edges::EdgeAxis;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"local_proof\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                concat!(
                    "fn target() {}\n",
                    "struct Service;\n",
                    "trait Contract { fn skipped(&self); }\n",
                    "impl Contract for Service { fn skipped(&self) { target(); } }\n",
                    "fn caller() { target(); }\n",
                ),
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let target = analyzer
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("local target declaration");
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let contract = declarations
            .iter()
            .find(|unit| unit.identifier() == "Contract")
            .cloned()
            .expect("trait declaration");
        let service = declarations
            .iter()
            .find(|unit| unit.identifier() == "Service")
            .cloned()
            .expect("impl subject declaration");
        let trait_skipped = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "skipped" && unit.owner_identifier() == Some("Contract")
            })
            .cloned()
            .expect("retained trait signature declaration");
        assert_eq!(analyzer.parent_of(&trait_skipped), Some(contract.clone()));
        let skipped = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "skipped" && unit.owner_identifier() == Some("Service")
            })
            .cloned()
            .expect("actual impl method declaration");
        assert_eq!(analyzer.parent_of(&skipped), Some(service));
        assert_ne!(trait_skipped.declaration_id(), skipped.declaration_id());
        let RustSelectedReferenceIndexOutcome::Ready(index) =
            build_rust_selected_reference_index(&analyzer, &CancellationToken::default())
        else {
            panic!("selected reference index must be available")
        };
        assert!(index.covers_target(&target));
        assert!(index.covers_target(&trait_skipped));
        assert!(index.covers_target(&skipped));
        let inverse = index.inverse_for(&target);
        assert!(inverse.covers(EdgeAxis::ProofAttribution));
        // The body inventory is closed. Abstract trait Self uncertainty belongs
        // to its typed frontier rather than this unrelated inverse projection.
        assert!(inverse.covers(EdgeAxis::InverseProjection), "{inverse:?}");
        assert_eq!(inverse.edges.len(), 2, "{inverse:?}");
        assert!(
            inverse
                .edges
                .iter()
                .all(|edge| edge.proof == UsageProof::Proven)
        );
        assert_eq!(
            inverse
                .edges
                .iter()
                .map(|edge| edge.site.enclosing.as_ref().map(CodeUnit::identifier))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([Some("caller"), Some("skipped")])
        );
        assert!(!matches!(
            index.inverse_for(&skipped).completeness,
            EdgeCompleteness::Incomplete { reasons }
                if reasons.contains(&EdgeIncompleteReason::InverseIndexTargetUncovered)
        ));
        let files = [fixture.file("src/lib.rs")].into_iter().collect();
        let reverse = selected_rust_usage_shadow_result(
            &analyzer,
            std::slice::from_ref(&target),
            &UsageScanScope::new(&files),
            100,
        );
        let RustUsageShadowResult::Complete {
            sites,
            capped: false,
        } = reverse
        else {
            panic!("direct reverse must include the enumerated impl caller: {reverse:?}")
        };
        assert_eq!(sites.len(), 2, "{sites:?}");
        assert_eq!(
            sites
                .iter()
                .map(|site| site.enclosing.identifier())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["caller", "skipped"])
        );
    }

    #[test]
    fn production_reference_index_retains_inherent_callables_without_free_binders() {
        use brokk_bifrost_core::analyzer::structural::edges::EdgeAxis;

        let source = concat!(
            "fn target() {}\n",
            "fn method() {}\n",
            "pub struct Service;\n",
            "impl Service { pub fn method(&self) { target(); method(); } }\n",
            "impl Service { pub fn associated() { target(); } }\n",
            "fn caller() { target(); }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"inherent_bodies\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let declaration = |name, start_text| {
            let start = source.find(start_text).expect("unique declaration prefix");
            declarations
                .iter()
                .find(|unit| {
                    unit.identifier() == name
                        && analyzer
                            .ranges(unit)
                            .iter()
                            .any(|range| range.start_byte == start)
                })
                .cloned()
                .expect("exact parser declaration")
        };
        let target = declaration("target", "fn target()");
        let free_method = declaration("method", "fn method()");
        let method = declaration("method", "pub fn method(");
        let associated = declaration("associated", "pub fn associated()");
        let caller = declaration("caller", "fn caller()");

        let RustSelectedReferenceIndexOutcome::Ready(index) =
            build_rust_selected_reference_index(&analyzer, &CancellationToken::default())
        else {
            panic!("inherent body reference index must be available")
        };
        for unit in [&target, &free_method, &method, &associated, &caller] {
            assert!(
                index.covers_target(unit),
                "missing exact native crosswalk for {unit:?}"
            );
        }
        let inverse = index.inverse_for(&target);
        assert!(inverse.covers(EdgeAxis::ProofAttribution));
        assert!(
            inverse.covers(EdgeAxis::InverseProjection),
            "supported inherent bodies retain complete reference inventory"
        );
        let owners = inverse
            .edges
            .iter()
            .map(|edge| {
                assert_eq!(edge.target, target);
                assert_eq!(edge.proof, UsageProof::Proven);
                assert_eq!(edge.usage_kind, UsageHitKind::Reference);
                assert_eq!(edge.site.file, file);
                assert_eq!(
                    &source[edge.site.range.start_byte..edge.site.range.end_byte],
                    "target"
                );
                edge.site
                    .enclosing
                    .clone()
                    .expect("body call has an exact callable owner")
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(inverse.edges.len(), 3, "{inverse:?}");
        assert_eq!(owners, BTreeSet::from([method.clone(), associated, caller]));

        let free_inverse = index.inverse_for(&free_method);
        assert_eq!(free_inverse.edges.len(), 1, "{free_inverse:?}");
        let edge = &free_inverse.edges[0];
        assert_eq!(edge.proof, UsageProof::Proven);
        assert_eq!(edge.site.enclosing.as_ref(), Some(&method));
        assert_eq!(
            edge.site.range.start_byte,
            source.find("method();").expect("free call in method body")
        );
        assert!(
            index.inverse_for(&method).edges.is_empty(),
            "method() inside a method body must not become an implicit self call"
        );
    }

    #[test]
    fn production_reference_index_keeps_root_qualified_terminal_edges_exact() {
        use brokk_bifrost_core::analyzer::structural::edges::EdgeAxis;

        let source = concat!(
            "pub fn target() {}\n",
            "pub mod api { pub fn target() {} }\n",
            "pub fn caller() { crate::api::target(); target(); }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"root_reference\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let target_declaration_starts = source
            .match_indices("pub fn target() {}")
            .map(|(start, _)| start)
            .collect::<Vec<_>>();
        assert_eq!(target_declaration_starts.len(), 2);
        let root_target = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "target"
                    && analyzer
                        .ranges(unit)
                        .iter()
                        .any(|range| range.start_byte == target_declaration_starts[0])
            })
            .cloned()
            .expect("root target declaration");
        let api_target = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "target"
                    && analyzer
                        .ranges(unit)
                        .iter()
                        .any(|range| range.start_byte == target_declaration_starts[1])
            })
            .cloned()
            .expect("api target declaration");
        let caller = declarations
            .iter()
            .find(|unit| unit.identifier() == "caller")
            .cloned()
            .expect("caller declaration");
        let RustSelectedReferenceIndexOutcome::Ready(index) =
            build_rust_selected_reference_index(&analyzer, &CancellationToken::default())
        else {
            panic!("selected reference index must be available")
        };

        let qualified_start = source
            .find("crate::api::target()")
            .expect("qualified terminal call")
            + "crate::api::".len();
        let plain_start = source.rfind("target();").expect("plain terminal call");
        let assert_terminal_edge =
            |inverse: &EdgeDerivationResult, target: &CodeUnit, expected_start: usize| {
                assert!(inverse.covers(EdgeAxis::ProofAttribution));
                assert_eq!(inverse.edges.len(), 1, "{inverse:?}");
                let edge = &inverse.edges[0];
                assert_eq!(edge.target, *target);
                assert_eq!(edge.site.file, file);
                assert_eq!(edge.site.range.start_byte, expected_start);
                assert_eq!(edge.site.range.end_byte, expected_start + "target".len());
                assert_eq!(edge.site.enclosing.as_ref(), Some(&caller));
                assert_eq!(edge.proof, UsageProof::Proven);
                assert_eq!(edge.usage_kind, UsageHitKind::Reference);
                assert_ne!(edge.usage_kind, UsageHitKind::Import);
            };

        let qualified = index.inverse_for(&api_target);
        assert_terminal_edge(&qualified, &api_target, qualified_start);
        let plain = index.inverse_for(&root_target);
        assert_terminal_edge(&plain, &root_target, plain_start);
        assert!(
            qualified
                .edges
                .iter()
                .all(|edge| edge.site.enclosing.as_ref() == Some(&caller))
        );
        assert!(
            plain
                .edges
                .iter()
                .all(|edge| edge.site.enclosing.as_ref() == Some(&caller))
        );
    }

    #[test]
    fn production_reference_index_follows_changed_and_cleared_overlays() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"overlay_authority\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
            .file("src/lib.rs", "pub fn target() {}\npub fn caller() { target(); }\n")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let file = fixture.file("src/lib.rs");
        assert!(
            disk.all_declarations()
                .any(|unit| unit.identifier() == "caller")
        );
        let prepared = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(&file.abs_path(), "pub fn target() {}\npub fn caller() {}\n")],
        ));
        super::super::ensure_test_analyzer_resolution(&prepared);
        assert!(
            prepared
                .declarations(&file)
                .iter()
                .any(|unit| unit.identifier() == "caller")
        );
        let RustSelectedReferenceIndexOutcome::Ready(prepared_index) =
            build_rust_selected_reference_index(&prepared, &CancellationToken::default())
        else {
            panic!("prepared overlay reference index must be available")
        };
        let prepared_target = prepared
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("prepared target declaration");
        assert!(
            prepared_index
                .inverse_for(&prepared_target)
                .edges
                .is_empty(),
            "prepared overlay removes the caller-to-target edge"
        );

        assert!(
            matches!(
                build_rust_selected_reference_index(&prepared, &CancellationToken::default()),
                RustSelectedReferenceIndexOutcome::Ready(_)
            ),
            "the frozen prepared request retains its original authority"
        );

        let changed = prepared.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(&file.abs_path(), "pub fn different() {}\n")],
        ));
        super::super::ensure_test_analyzer_resolution(&changed);
        // The new bytes are hydrated on demand, so the request answers from
        // them. The property that matters is that it cannot reuse the earlier
        // prepared facts: `target` and `caller` are gone from the buffer.
        assert!(
            matches!(
                build_rust_selected_reference_index(&changed, &CancellationToken::default()),
                RustSelectedReferenceIndexOutcome::Ready(_)
            ),
            "new buffer bytes answer from themselves"
        );
        assert!(
            changed
                .declarations(&file)
                .iter()
                .all(|unit| unit.identifier() == "different"),
            "{:?}",
            changed.declarations(&file)
        );
        let cleared = prepared.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(
                &file.abs_path(),
                "pub fn target() {}\npub fn caller() { target(); }\n",
            )],
        ));
        super::super::ensure_test_analyzer_resolution(&cleared);
        let RustSelectedReferenceIndexOutcome::Ready(cleared_index) =
            build_rust_selected_reference_index(&cleared, &CancellationToken::default())
        else {
            panic!("cleared overlay must select the persisted disk reference index")
        };
        let cleared_target = cleared
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("cleared target declaration");
        let inverse = cleared_index.inverse_for(&cleared_target);
        assert_eq!(inverse.edges.len(), 1, "disk caller-to-target edge");
        let edge = &inverse.edges[0];
        assert_eq!(edge.site.file, file);
        assert_eq!(
            edge.site.enclosing.as_ref().map(CodeUnit::identifier),
            Some("caller")
        );
        assert_eq!(edge.target, cleared_target);
    }

    #[test]
    #[hardwon("#11546: root topology overlays certify callers from the hidden disk module graph")]
    fn production_reference_index_root_topology_overlays_fail_closed() {
        let mut failures = Vec::new();
        for (case, source) in [
            ("removed", "mod api;\n"),
            (
                "retargeted",
                "mod api;\n#[path = \"other.rs\"] mod caller;\n",
            ),
            ("gated", "mod api;\n#[cfg(any())] mod caller;\n"),
        ] {
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[package]\nname = \"root_topology_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
                .file("src/lib.rs", "mod api; mod caller;\n")
                .file("src/api.rs", "pub fn target() {}\n")
                .file("src/caller.rs", "pub fn caller() { crate::api::target(); }\n")
                .file("src/other.rs", "pub fn other() {}\n")
                .build();
            let disk = RustAnalyzer::new(fixture.project_dyn());
            super::super::ensure_test_analyzer_resolution(&disk);
            let target = disk
                .all_declarations()
                .find(|unit| unit.identifier() == "target")
                .expect("disk target");
            let RustSelectedReferenceIndexOutcome::Ready(index) =
                build_rust_selected_reference_index(&disk, &CancellationToken::default())
            else {
                panic!("{case}: disk index unavailable")
            };
            let baseline = index.inverse_for(&target);
            assert_eq!(baseline.edges.len(), 1, "{case}: disk {baseline:?}");
            let root = fixture.file("src/lib.rs");
            let selected = disk.with_saved_edits(saved_project_with_edits(
                fixture.root(),
                &[(&root.abs_path(), source)],
            ));
            super::super::ensure_test_analyzer_resolution(&selected);
            match build_rust_selected_reference_index(&selected, &CancellationToken::default()) {
                RustSelectedReferenceIndexOutcome::Ready(index) => {
                    let answer = index.inverse_for(&target);
                    eprintln!("{case}: {answer:?}");
                    if answer.completeness == EdgeCompleteness::Complete
                        && answer.edges.iter().any(|edge| {
                            edge.site.file == fixture.file("src/caller.rs")
                                && edge.proof == UsageProof::Proven
                        })
                    {
                        failures.push(case);
                    }
                }
                RustSelectedReferenceIndexOutcome::Unavailable(detail)
                | RustSelectedReferenceIndexOutcome::Stale(detail)
                | RustSelectedReferenceIndexOutcome::StoreError(detail) => {
                    panic!("{case}: unexpected index failure: {detail}");
                }
                RustSelectedReferenceIndexOutcome::Cancelled => panic!("{case}: cancelled"),
            }
            let cleared = selected.with_saved_edits(saved_project_with_edits(
                fixture.root(),
                &[(&root.abs_path(), "mod api; mod caller;\n")],
            ));
            super::super::ensure_test_analyzer_resolution(&cleared);
            let RustSelectedReferenceIndexOutcome::Ready(index) =
                build_rust_selected_reference_index(&cleared, &CancellationToken::default())
            else {
                panic!("{case}: cleared index unavailable")
            };
            let restored = index.inverse_for(&target);
            eprintln!("{case} cleared: {restored:?}");
            assert_eq!(restored.edges.len(), 1, "{case}: cleared disk answer");
        }
        assert!(failures.is_empty(), "stale complete callers: {failures:?}");
    }

    // The nested, unchanged-overlay and forward companions of the root-topology
    // repro above. `caller/mod.rs` declares `deep`, whose file calls the target.
    fn root_topology_fixture() -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"root_topology_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
            .file("src/lib.rs", "mod api; mod caller;\n")
            .file("src/api.rs", "pub fn target() {}\n")
            .file("src/caller/mod.rs", "mod deep;\n")
            .file("src/caller/deep.rs", "pub fn caller() { crate::api::target(); }\n")
            .build()
    }

    /// Whether the selected index proves a complete caller in `src/caller/deep.rs`.
    fn deep_caller_is_proven_complete(
        selected: &RustAnalyzer,
        target: &CodeUnit,
        deep: &brokk_bifrost_core::analyzer::model::ProjectFile,
    ) -> bool {
        match build_rust_selected_reference_index(selected, &CancellationToken::default()) {
            RustSelectedReferenceIndexOutcome::Ready(index) => {
                let answer = index.inverse_for(target);
                answer.completeness == EdgeCompleteness::Complete
                    && answer
                        .edges
                        .iter()
                        .any(|edge| edge.site.file == *deep && edge.proof == UsageProof::Proven)
            }
            other => panic!(
                "selected index unavailable: {}",
                match other {
                    RustSelectedReferenceIndexOutcome::Unavailable(d)
                    | RustSelectedReferenceIndexOutcome::Stale(d)
                    | RustSelectedReferenceIndexOutcome::StoreError(d) => d,
                    _ => "cancelled".to_owned(),
                }
            ),
        }
    }

    #[test]
    #[hardwon(
        "#11546: removing a module declaration left its descendants placed from the persisted module graph"
    )]
    fn production_reference_index_root_topology_overlay_unplaces_descendants_and_keeps_unchanged_edges()
     {
        let fixture = root_topology_fixture();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let target = disk
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("disk target");
        let deep = fixture.file("src/caller/deep.rs");
        assert!(
            deep_caller_is_proven_complete(&disk, &target, &deep),
            "disk answer"
        );
        let root = fixture.file("src/lib.rs");
        // `deep.rs` is two edges below the edited root: only the removed
        // `mod caller;` edge changed, so the worklist must reach it.
        let removed = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(&root.abs_path(), "mod api;\n")],
        ));
        super::super::ensure_test_analyzer_resolution(&removed);
        assert!(
            !deep_caller_is_proven_complete(&removed, &target, &deep),
            "a descendant of a removed module stayed proven"
        );
        // A comment-only edit and a byte-identical overlay keep the edge.
        for source in [
            "mod api; mod caller;\n// edited\n",
            "mod api; mod caller;\n",
        ] {
            let kept = disk.with_saved_edits(saved_project_with_edits(
                fixture.root(),
                &[(&root.abs_path(), source)],
            ));
            super::super::ensure_test_analyzer_resolution(&kept);
            assert!(
                deep_caller_is_proven_complete(&kept, &target, &deep),
                "an unchanged edge lost its placement: {source:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#11546: an include! edge removed, retargeted or gated in a changed host left the included file and its modules placed"
    )]
    fn production_reference_index_root_topology_overlay_unplaces_include_edges() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"root_topology_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
            .file("src/lib.rs", "mod api;\ninclude!(\"splice.rs\");\n")
            .file("src/api.rs", "pub fn target() {}\n")
            .file("src/splice.rs", "pub fn spliced() { crate::api::target(); }\nmod nested;\n")
            .file("src/nested.rs", "pub fn nested_caller() { crate::api::target(); }\n")
            .file("src/other.rs", "pub fn other() {}\n")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let target = disk
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("disk target");
        let splice = fixture.file("src/splice.rs");
        let nested = fixture.file("src/nested.rs");
        assert!(
            deep_caller_is_proven_complete(&disk, &target, &splice),
            "disk answer for the included file"
        );
        assert!(
            deep_caller_is_proven_complete(&disk, &target, &nested),
            "disk answer for the module the included file declares"
        );
        let root = fixture.file("src/lib.rs");
        for (case, source) in [
            ("removed", "mod api;\n"),
            ("retargeted", "mod api;\ninclude!(\"other.rs\");\n"),
            (
                "gated",
                "mod api;\n#[cfg(any())]\nmod gated {\n    include!(\"splice.rs\");\n}\n",
            ),
        ] {
            let selected = disk.with_saved_edits(saved_project_with_edits(
                fixture.root(),
                &[(&root.abs_path(), source)],
            ));
            super::super::ensure_test_analyzer_resolution(&selected);
            let RustSelectedReferenceIndexOutcome::Ready(index) =
                build_rust_selected_reference_index(&selected, &CancellationToken::default())
            else {
                panic!("{case}: index unavailable")
            };
            let answer = index.inverse_for(&target);
            for file in [&splice, &nested] {
                assert!(
                    !answer
                        .edges
                        .iter()
                        .any(|edge| edge.site.file == *file && edge.proof == UsageProof::Proven),
                    "{case}: {} stayed proven through the dead include edge: {answer:?}",
                    file.rel_path().display()
                );
            }
        }
        // A comment-only edit keeps the include edge and both placements. The
        // search over an edited include host reports its own inventory gap, so
        // the check is that the included files still carry proven callers.
        let kept = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(
                &root.abs_path(),
                "mod api;\ninclude!(\"splice.rs\");\n// edited\n",
            )],
        ));
        super::super::ensure_test_analyzer_resolution(&kept);
        let RustSelectedReferenceIndexOutcome::Ready(index) =
            build_rust_selected_reference_index(&kept, &CancellationToken::default())
        else {
            panic!("kept include host: index unavailable")
        };
        let answer = index.inverse_for(&target);
        for file in [&splice, &nested] {
            assert!(
                answer
                    .edges
                    .iter()
                    .any(|edge| edge.site.file == *file && edge.proof == UsageProof::Proven),
                "an unchanged include edge lost {}: {answer:?}",
                file.rel_path().display()
            );
        }
    }

    #[test]
    #[hardwon(
        "#11546: an inline module removed by an overlay stayed placed for readers of the persisted view"
    )]
    fn production_reference_index_root_topology_overlay_unplaces_a_removed_inline_module() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"root_topology_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
            .file(
                "src/lib.rs",
                "mod api;\nmod m {\n    pub fn inline_caller() { crate::api::target(); }\n    mod child;\n}\n",
            )
            .file("src/api.rs", "pub fn target() {}\n")
            .file("src/m/child.rs", "pub fn child_caller() { crate::api::target(); }\n")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let target = disk
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("disk target");
        let root = fixture.file("src/lib.rs");
        let child = fixture.file("src/m/child.rs");
        assert!(
            deep_caller_is_proven_complete(&disk, &target, &root),
            "disk answer for the inline caller"
        );
        assert!(
            deep_caller_is_proven_complete(&disk, &target, &child),
            "disk answer for the module the inline module declares"
        );
        // Removed, and renamed (the old module scope has no counterpart, so its
        // persisted placement must not survive for any reader).
        for (case, source) in [
            ("removed", "mod api;\n"),
            (
                "renamed",
                "mod api;\nmod n {\n    pub fn inline_caller() { crate::api::target(); }\n    mod child;\n}\n",
            ),
        ] {
            let selected = disk.with_saved_edits(saved_project_with_edits(
                fixture.root(),
                &[(&root.abs_path(), source)],
            ));
            super::super::ensure_test_analyzer_resolution(&selected);
            for file in [&root, &child] {
                assert!(
                    !deep_caller_is_proven_complete(&selected, &target, file),
                    "{case}: {} stayed proven after the inline module changed",
                    file.rel_path().display()
                );
            }
        }
    }

    /// Whether the selected index holds a proven caller edge in `file`, whatever
    /// the answer's completeness (an edited include host reports its own gap).
    fn has_proven_caller_edge(
        selected: &RustAnalyzer,
        target: &CodeUnit,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    ) -> bool {
        let RustSelectedReferenceIndexOutcome::Ready(index) =
            build_rust_selected_reference_index(selected, &CancellationToken::default())
        else {
            panic!("selected index unavailable")
        };
        let answer = index.inverse_for(target);
        answer
            .edges
            .iter()
            .any(|edge| edge.site.file == *file && edge.proof == UsageProof::Proven)
    }

    #[test]
    #[hardwon(
        "#11546: an overlay dropping one of two include! edges to a file unplaced it for the host that still includes it"
    )]
    fn production_reference_index_root_topology_overlay_keeps_a_file_another_host_still_includes() {
        // lib.rs and host_b.rs both include shared.rs in the crate root module.
        // The persisted walk collapses the two routes into one placement of
        // shared.rs, so it dies only when no host keeps an edge to it. The
        // changed host is the crate root: an overlay on an included file is a
        // separate macro-stage limitation.
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"root_topology_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
            .file(
                "src/lib.rs",
                "mod api;\ninclude!(\"shared.rs\");\ninclude!(\"host_b.rs\");\n",
            )
            .file("src/api.rs", "pub fn target() {}\n")
            .file("src/host_b.rs", "include!(\"shared.rs\");\n")
            .file(
                "src/shared.rs",
                "pub fn shared_caller() { crate::api::target(); }\n",
            )
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let target = disk
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("disk target");
        let shared = fixture.file("src/shared.rs");
        assert!(
            has_proven_caller_edge(&disk, &target, &shared),
            "disk answer"
        );
        let root = fixture.file("src/lib.rs");
        let one_dropped = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(&root.abs_path(), "mod api;\ninclude!(\"host_b.rs\");\n")],
        ));
        super::super::ensure_test_analyzer_resolution(&one_dropped);
        assert!(
            has_proven_caller_edge(&one_dropped, &target, &shared),
            "host_b.rs still includes shared.rs, so its placement must survive"
        );
        // No host reaches shared.rs any more: host_b.rs is unplaced with the
        // include that mounted it, and shared.rs with it.
        let none_left = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(&root.abs_path(), "mod api;\n")],
        ));
        super::super::ensure_test_analyzer_resolution(&none_left);
        assert!(
            !has_proven_caller_edge(&none_left, &target, &shared),
            "no host includes shared.rs any more, so it must be unplaced"
        );
    }

    #[test]
    #[hardwon(
        "#11546: a comment-only overlay unplaced the children of a #[path] inline module, whose scope the edge check skipped"
    )]
    fn production_reference_index_root_topology_overlay_keeps_children_of_a_path_inline_module() {
        let lib = |path: &str, tail: &str| {
            format!("mod api;\n#[path = \"{path}\"]\nmod m {{\n    mod child;\n}}\n{tail}")
        };
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"root_topology_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
            .file("src/lib.rs", lib("alternate", ""))
            .file("src/api.rs", "pub fn target() {}\n")
            .file(
                "src/alternate/child.rs",
                "pub fn child_caller() { crate::api::target(); }\n",
            )
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let target = disk
            .all_declarations()
            .find(|unit| unit.identifier() == "target")
            .expect("disk target");
        let child = fixture.file("src/alternate/child.rs");
        assert!(
            deep_caller_is_proven_complete(&disk, &target, &child),
            "disk answer for the child of the #[path] inline module"
        );
        let root = fixture.file("src/lib.rs");
        let comment_edit = lib("alternate", "// edited\n");
        let comment_only = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(&root.abs_path(), comment_edit.as_str())],
        ));
        super::super::ensure_test_analyzer_resolution(&comment_only);
        assert!(
            deep_caller_is_proven_complete(&comment_only, &target, &child),
            "a comment-only edit unplaced the child of a #[path] inline module"
        );
        // The inline #[path] moves where `mod child;` resolves, so a changed
        // attribute retargets the child and the persisted placement is dead.
        let retargeted = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(&root.abs_path(), lib("elsewhere", "").as_str())],
        ));
        super::super::ensure_test_analyzer_resolution(&retargeted);
        assert!(
            !deep_caller_is_proven_complete(&retargeted, &target, &child),
            "a retargeted inline #[path] left the old child placed"
        );
    }

    #[test]
    #[hardwon(
        "#11546: removing an included file unplaced its whole host container, including unrelated sibling modules"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_rust_removed_included_file_unplaces_only_itself() {
        use brokk_bifrost_analysis::CancellationToken;
        use brokk_bifrost_store::analyzer::store::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
            SelectedResolutionOverlayMask,
        };
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"root_topology_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
            .file("src/lib.rs", "mod api;\ninclude!(\"splice.rs\");\n")
            .file("src/api.rs", "pub fn target() {}\n")
            .file("src/splice.rs", "mod nested;\n")
            .file("src/nested.rs", "pub fn nested() {}\n")
            .build();
        let analyzer = fixture.workspace_analyzer(Default::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let workspace = {
            let conn = store.conn.lock().unwrap();
            brokk_bifrost_store::analyzer::store::WorkspaceId(
                conn.query_row(
                    "SELECT workspace_id FROM workspace_heads WHERE lang='rust'",
                    [],
                    |row| row.get(0),
                )
                .unwrap(),
            )
        };
        let snapshots = store
            .workspace_snapshots_for_current_languages(&workspace, &["rust".into()])
            .unwrap();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                &[SelectedResolutionOverlayMask::removal(
                    "rust",
                    "src/splice.rs",
                )],
                &CancellationToken::default(),
            )
            .unwrap()
        else {
            panic!("complete selection");
        };
        let conn = selection.connection();
        let placed_files = |sql: &str| -> Vec<String> {
            conn.prepare(sql)
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        // Only the included file and the module it declares are unplaced; the
        // host container's other members keep their placements.
        assert_eq!(
            placed_files(
                "SELECT DISTINCT member.rel_path FROM temp.selected_rust_unplaced_placements AS unplaced
                 JOIN main.resolution_unit_summary_members AS member
                   ON member.summary_id=unplaced.summary_id AND member.member_ordinal=unplaced.member_ordinal
                 ORDER BY 1"
            ),
            ["src/nested.rs", "src/splice.rs"]
        );
        assert_eq!(
            placed_files(
                "SELECT DISTINCT member.rel_path FROM temp.rust_unit_summary_placements AS placement
                 JOIN main.resolution_unit_summary_members AS member
                   ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
                 ORDER BY 1"
            ),
            ["src/api.rs", "src/lib.rs"]
        );
    }

    #[test]
    #[hardwon("#11546: a glob re-export of an overlay-unplaced module answered a lookup complete")]
    fn selected_rust_definition_through_a_glob_of_an_unplaced_module_is_incomplete() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"unplaced_glob\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "mod api; mod caller; mod user;\n")
            .file("src/api.rs", "pub use crate::caller::*;\n")
            .file("src/caller.rs", "pub fn helper() {}\n")
            .file(
                "src/user.rs",
                "use crate::api::*;\npub fn call() { helper(); }\n",
            )
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let source = "use crate::api::*;\npub fn call() { helper(); }\n";
        let file = fixture.file("src/user.rs");
        let lookup = |analyzer: &RustAnalyzer| {
            let site = rust_shadow_site(source, "helper");
            let tree = rust_shadow_tree(source);
            selected_rust_definition_shadow_result(
                analyzer,
                BoundedReceiverQuery {
                    analyzer,
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: Default::default(),
                    cancellation: None,
                },
            )
        };
        match lookup(&disk) {
            RustDefinitionShadowResult::Complete { definitions, .. } => assert!(
                definitions.iter().any(|unit| unit.identifier() == "helper"),
                "{definitions:?}"
            ),
            other => panic!("disk lookup must resolve: {other:?}"),
        }

        let selected = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(
                &fixture.file("src/lib.rs").abs_path(),
                "mod api; mod user;\n",
            )],
        ));
        super::super::ensure_test_analyzer_resolution(&selected);
        if let RustDefinitionShadowResult::Complete { definitions, .. } = lookup(&selected) {
            panic!(
                "the selected root no longer mounts caller.rs, yet the glob lookup is complete: {definitions:?}"
            );
        }
    }

    #[test]
    #[hardwon("#11666: a missing name through a glob of an unplaced module answered NoDefinition")]
    fn selected_rust_missing_name_through_a_glob_of_an_unplaced_module_is_incomplete() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"unplaced_glob_missing\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "mod api; mod caller; mod user;\n")
            .file("src/api.rs", "pub use crate::caller::*;\n")
            .file("src/caller.rs", "pub fn helper() {}\n")
            .file(
                "src/user.rs",
                "use crate::api::*;\npub fn call() { missing(); }\n",
            )
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let source = "use crate::api::*;\npub fn call() { missing(); }\n";
        let file = fixture.file("src/user.rs");
        let lookup = |analyzer: &RustAnalyzer| {
            let site = rust_shadow_site(source, "missing");
            let tree = rust_shadow_tree(source);
            selected_rust_definition_shadow_result(
                analyzer,
                BoundedReceiverQuery {
                    analyzer,
                    file: &file,
                    source,
                    tree: Some(&tree),
                    site: &site,
                    budget: Default::default(),
                    cancellation: None,
                },
            )
        };
        // Without an overlay the glob source is placed, so the absence is
        // proven: a complete empty answer.
        match lookup(&disk) {
            RustDefinitionShadowResult::Complete { definitions, .. } => {
                assert!(definitions.is_empty(), "{definitions:?}")
            }
            other => panic!("disk lookup of a missing name must be a complete miss: {other:?}"),
        }

        let selected = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(
                &fixture.file("src/lib.rs").abs_path(),
                "mod api; mod user;\n",
            )],
        ));
        super::super::ensure_test_analyzer_resolution(&selected);
        if let RustDefinitionShadowResult::Complete { definitions, .. } = lookup(&selected) {
            panic!(
                "the glob source caller.rs is unplaced, so its missing name is not proven absent: {definitions:?}"
            );
        }
    }

    const API_WITH_OWN: &str = "pub use crate::caller::*;\npub fn own() {}\n";

    /// Looks `name` up at its last spelling in `lookup_source`, the content of
    /// `lookup_file`, in a crate whose `api.rs` is `api` and whose `mid.rs` globs `caller`,
    /// once on disk and once with a root that no longer mounts `caller.rs` and
    /// that also applies `edits` (relative path, content): `(disk, selected)`.
    fn lookup_beside_an_unplaced_glob_source(
        api: &str,
        lookup_file: &str,
        lookup_source: &str,
        name: &str,
        edits: &[(&str, &str)],
    ) -> (RustDefinitionShadowResult, RustDefinitionShadowResult) {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"unplaced_glob_shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "mod api; mod caller; mod mid; mod user;\n")
            .file("src/api.rs", api)
            .file("src/caller.rs", "pub fn helper() {}\n")
            .file("src/mid.rs", "pub use crate::caller::*;\n")
            .file(
                "src/user.rs",
                format!("use crate::api::*;\npub fn call() {{ {name}(); }}\n"),
            )
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let file = fixture.file(lookup_file);
        let lookup = |analyzer: &RustAnalyzer| {
            let site = rust_shadow_site(lookup_source, name);
            let tree = rust_shadow_tree(lookup_source);
            selected_rust_definition_shadow_result(
                analyzer,
                BoundedReceiverQuery {
                    analyzer,
                    file: &file,
                    source: lookup_source,
                    tree: Some(&tree),
                    site: &site,
                    budget: Default::default(),
                    cancellation: None,
                },
            )
        };
        let before = lookup(&disk);

        let mut owned_edits = vec![(
            fixture.file("src/lib.rs").abs_path(),
            "mod api; mod mid; mod user;\n",
        )];
        for (path, content) in edits {
            owned_edits.push((fixture.file(path).abs_path(), *content));
        }
        let borrowed_edits = owned_edits
            .iter()
            .map(|(path, content)| (path.as_path(), *content))
            .collect::<Vec<_>>();
        let selected =
            disk.with_saved_edits(saved_project_with_edits(fixture.root(), &borrowed_edits));
        super::super::ensure_test_analyzer_resolution(&selected);
        (before, lookup(&selected))
    }

    /// `lookup_beside_an_unplaced_glob_source` for a call of `name` in `user.rs`,
    /// which globs `api`.
    fn lookup_through_an_api_that_globs_an_unplaced_caller(
        name: &str,
        edits: &[(&str, &str)],
    ) -> (RustDefinitionShadowResult, RustDefinitionShadowResult) {
        lookup_beside_an_unplaced_glob_source(
            API_WITH_OWN,
            "src/user.rs",
            &format!("use crate::api::*;\npub fn call() {{ {name}(); }}\n"),
            name,
            edits,
        )
    }

    #[test]
    #[hardwon("#11666: an explicitly declared name was made incomplete by an unplaced glob source")]
    fn selected_rust_explicit_name_beside_an_unplaced_glob_source_stays_complete() {
        let (disk, selected) = lookup_through_an_api_that_globs_an_unplaced_caller("own", &[]);
        for (which, result) in [("disk", disk), ("selected", selected)] {
            match result {
                RustDefinitionShadowResult::Complete { definitions, .. } => assert!(
                    definitions.iter().any(|unit| unit.identifier() == "own"),
                    "{which}: {definitions:?}"
                ),
                other => panic!(
                    "{which}: api.rs declares `own`, so no glob source can change it: {other:?}"
                ),
            }
        }
    }

    #[test]
    #[hardwon(
        "#11666: a stale persisted binding of an overlay-edited module stopped the glob walk"
    )]
    fn selected_rust_overlay_removed_explicit_name_beside_an_unplaced_glob_source_is_incomplete() {
        // The overlay deletes `own` from api.rs, so the persisted binding is
        // stale and the unplaced `caller` could now supply the name.
        let (disk, selected) = lookup_through_an_api_that_globs_an_unplaced_caller(
            "own",
            &[("src/api.rs", "pub use crate::caller::*;\n")],
        );
        assert!(
            matches!(disk, RustDefinitionShadowResult::Complete { ref definitions, .. } if !definitions.is_empty()),
            "{disk:?}"
        );
        if let RustDefinitionShadowResult::Complete { definitions, .. } = selected {
            panic!("api.rs no longer declares `own`, so the lookup is not proven: {definitions:?}");
        }
    }

    #[test]
    fn selected_rust_undeclared_name_beside_an_unplaced_glob_source_is_incomplete() {
        let (disk, selected) = lookup_through_an_api_that_globs_an_unplaced_caller("missing", &[]);
        assert!(
            matches!(disk, RustDefinitionShadowResult::Complete { ref definitions, .. } if definitions.is_empty()),
            "{disk:?}"
        );
        if let RustDefinitionShadowResult::Complete { definitions, .. } = selected {
            panic!("`missing` could come from the unplaced glob source: {definitions:?}");
        }
    }

    #[test]
    #[hardwon(
        "#11546: Cargo-route derivations hashed the revision's file content, so an overlay moved no unit's route inputs"
    )]
    fn cargo_route_body_edit_overlay_moves_only_the_edited_units_inputs() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_rust::graph_support::RustSource;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId;

        let manifest = |name: &str| {
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
        };
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"left\", \"right\"]\nresolver = \"2\"\n",
            )
            .file("left/Cargo.toml", manifest("left"))
            .file("left/src/lib.rs", "mod leaf;\n")
            .file("left/src/leaf.rs", "pub fn leaf() {}\n")
            .file("right/Cargo.toml", manifest("right"))
            .file("right/src/lib.rs", "mod leaf;\n")
            .file("right/src/leaf.rs", "pub fn leaf() {}\n")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let left_leaf = fixture.file("left/src/leaf.rs");
        let right_leaf = fixture.file("right/src/leaf.rs");
        let routes_asked = |analyzer: &RustAnalyzer| {
            let _scope = AnalyzerQueryScope::new(analyzer);
            [&left_leaf, &right_leaf].map(|file| {
                let routes = <RustAnalyzer as RustSource>::file_routes(analyzer, file, None)
                    .expect("file routes");
                (routes.target_roots(file), routes.is_complete())
            })
        };
        let tokens = |analyzer: &RustAnalyzer| {
            [
                analyzer
                    .route_unit_input_tokens_for_test("left/src/leaf.rs")
                    .expect("left unit token"),
                analyzer
                    .route_unit_input_tokens_for_test("right/src/leaf.rs")
                    .expect("right unit token"),
            ]
        };
        let on_disk = routes_asked(&disk);
        for (roots, complete) in &on_disk {
            assert!(*complete && roots.len() == 1, "disk routes: {on_disk:?}");
        }
        let disk_tokens = tokens(&disk);
        assert!(disk_tokens.iter().all(|units| units.len() == 1));

        // A body edit: the module declarations and the member set are
        // unchanged, so the routes are the disk routes and stay definite.

        let selected = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(
                &left_leaf.abs_path(),
                "pub fn leaf() { let _edited = 1; }\n",
            )],
        ));
        super::super::ensure_test_analyzer_resolution(&selected);
        assert_eq!(
            routes_asked(&selected),
            on_disk,
            "a body edit keeps the routes definite and equal"
        );
        // The route derivations are keyed by these tokens, so only the edited
        // unit's derivations are re-derived under the overlay.
        let overlay_tokens = tokens(&selected);
        assert_eq!(
            overlay_tokens[0][0].0, disk_tokens[0][0].0,
            "same left unit"
        );
        assert_ne!(
            overlay_tokens[0][0].1, disk_tokens[0][0].1,
            "the edited unit's route inputs see the overlay content"
        );
        assert_eq!(
            overlay_tokens[1], disk_tokens[1],
            "the untouched unit's route inputs are the disk's"
        );
        // The derivation engine is per analyzer, and an overlay's derivations
        // are not retained, so the clone recomputes what it is asked.
        let counters = |analyzer: &RustAnalyzer| {
            IAnalyzer::snapshot_caches(analyzer)
                .expect("snapshot caches")
                .derivations()
                .counters(DerivationKindId("derivation:rust_unit_routes:v2"))
        };
        eprintln!("ROUTE COUNTERS disk: {:?}", counters(&disk));
        eprintln!("ROUTE COUNTERS overlay: {:?}", counters(&selected));
    }

    #[test]
    #[hardwon("#12202: review found an overlay mod declaration missed by persisted placements")]
    fn cargo_route_overlay_added_placement_does_not_certify_old_units() {
        use brokk_bifrost_rust::graph_support::RustSource;

        let manifest = |name: &str| {
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
        };
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"left\", \"right\"]\nresolver = \"2\"\n",
            )
            .file("left/Cargo.toml", manifest("left"))
            .file("left/src/lib.rs", "mod leaf;\n")
            .file("left/src/leaf.rs", "pub fn leaf() {}\n")
            .file("right/Cargo.toml", manifest("right"))
            .file("right/src/lib.rs", "pub fn right() {}\n")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        let leaf = fixture.file("left/src/leaf.rs");
        {
            let _scope = AnalyzerQueryScope::new(&disk);
            let routes = <RustAnalyzer as RustSource>::file_routes(&disk, &leaf, None)
                .expect("disk file routes");
            assert!(routes.is_complete());
            assert_eq!(routes.target_roots(&leaf).len(), 1);
        }

        let selected = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(
                &fixture.file("right/src/lib.rs").abs_path(),
                "#[path = \"../../left/src/leaf.rs\"] mod shared;\npub fn right() {}\n",
            )],
        ));
        super::super::ensure_test_analyzer_resolution(&selected);
        let _scope = AnalyzerQueryScope::new(&selected);
        if let Ok(routes) = <RustAnalyzer as RustSource>::file_routes(&selected, &leaf, None) {
            assert!(
                !routes.is_complete() || routes.target_roots(&leaf).len() == 2,
                "persisted units omitted the placement introduced by the overlay"
            );
        }
    }

    #[test]
    #[hardwon("a359fa9c0331: the selected Rust index refused a new open source on its first query")]
    fn production_reference_index_answers_an_unprepared_new_source_overlay() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"new_overlay\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub fn target() {}\n")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&disk);
        assert!(
            disk.all_declarations()
                .any(|unit| unit.identifier() == "target")
        );

        let analyzer = disk.with_saved_edits(saved_project_with_edits(
            fixture.root(),
            &[(
                &fixture.file("src/new.rs").abs_path(),
                "pub fn caller() { crate::target(); }\n",
            )],
        ));
        super::super::ensure_test_analyzer_resolution(&analyzer);
        // A buffer for a file no persisted mount carries is hydrated the same
        // way, so the first call answers instead of refusing.
        assert!(
            matches!(
                build_rust_selected_reference_index(&analyzer, &CancellationToken::default()),
                RustSelectedReferenceIndexOutcome::Ready(_)
            ),
            "a new source buffer answers from its own facts"
        );
    }

    #[test]
    fn production_workspace_graph_shadow_preserves_bare_local_import_edges_and_line_weights() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                concat!(
                    "pub mod dep;\n",
                    "use dep::target;\n",
                    "pub fn caller() -> usize { target() + target() }\n",
                    "pub fn second() -> usize { target() }\n",
                ),
            )
            .file("src/dep.rs", "pub fn target() -> usize { 1 }\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let catalog = WorkspaceUsageCatalog::build(&analyzer);
        let selected = BTreeSet::from([UsageEcosystem::Rust]);
        let cancellation = CancellationToken::default();
        let WorkspaceUsageGraphBuildOutcome::Complete(graph) =
            build_workspace_usage_graph_with_cancellation(
                &analyzer,
                catalog,
                &selected,
                &cancellation,
            )
        else {
            panic!("uncancelled Rust workspace graph build")
        };

        let native = selected_rust_workspace_graph_shadow_result(&analyzer, &graph, &cancellation);
        let RustWorkspaceGraphShadowResult::Complete(native) = native else {
            panic!("simple library Rust graph must complete: {native:#?}")
        };
        assert!(native.truncated.is_empty());
        assert!(native.unproven_inbound.is_empty());
        assert_eq!(native.edges.len(), 2);
        assert!(native.edges.iter().all(|((caller, callee), counts)| {
            matches!(caller.identifier(), "caller" | "second")
                && callee.identifier() == "target"
                && counts.calls == 1
                && counts.total() == 1
        }));
    }

    #[test]
    fn production_rust_support_answers_a_dirty_buffer_on_its_first_call() {
        let disk = "pub struct DiskWidget;\npub fn make() -> DiskWidget { DiskWidget }\n";
        let buffer = "pub struct BufferWidget;\npub fn make() -> BufferWidget { BufferWidget }\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"dirty_support\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", disk)
            .build();
        let file = fixture.file("src/lib.rs");
        let analyzer = RustAnalyzer::new(fixture.project_dyn()).with_saved_edits(
            saved_project_with_edits(fixture.root(), &[(&file.abs_path(), buffer)]),
        );

        super::super::ensure_test_analyzer_resolution(&analyzer);
        let mut site = rust_shadow_site(buffer, "BufferWidget");
        site.path = rel_path_string(&file);
        let tree = rust_shadow_tree(buffer);
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: buffer,
            tree: Some(&tree),
            site: &site,
            budget: Default::default(),
            cancellation: None,
        };

        let BoundedResolution::Complete {
            value: definition, ..
        } = RustSupport.resolve_definition_bounded(query)
        else {
            panic!("a dirty Rust buffer completes on its first definition call")
        };
        assert_eq!(
            definition.status,
            DefinitionLookupStatus::Resolved,
            "{definition:#?}"
        );
        assert_eq!(
            definition
                .definitions
                .iter()
                .map(|unit| unit.short_name().to_owned())
                .collect::<Vec<_>>(),
            vec!["BufferWidget".to_owned()],
        );

        let BoundedResolution::Complete {
            value: projected, ..
        } = RustSupport.resolve_type_bounded(query)
        else {
            panic!("a dirty Rust buffer completes on its first type call")
        };
        assert_ne!(
            projected.status,
            brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus::Unavailable,
            "{projected:#?}"
        );
    }

    #[test]
    fn production_structural_resolver_shadows_rust_budget_and_cancellation_terminals() {
        let source = concat!(
            "pub mod model;\n",
            "pub use model::target as alias;\n",
            "pub fn caller() -> usize { alias() }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shadow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/model.rs", "pub fn target() -> usize { 1 }\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let site = rust_shadow_site(source, "alias");
        let tree = rust_shadow_tree(source);
        let caller_cancellation = CancellationToken::new();
        let baseline_query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source,
            tree: Some(&tree),
            site: &site,
            budget: Default::default(),
            cancellation: Some(&caller_cancellation),
        };
        // An analyzer's first selected operation charges more receiver-analysis
        // work than its later ones, because the first one populates the
        // retained selection and typed-frontier reads that the rest reuse.
        // Measured on this tree at HEAD: cold (setup_nodes 0,
        // summary_expansions 13, scope_nodes 657) and warm (0, 10, 621),
        // identical on every operation after the first. The exact-budget and
        // one-unit-under properties below are about one steady-state
        // operation, so discard the cold operation before measuring.
        let cold = selected_rust_definition_shadow_result(&analyzer, baseline_query);
        assert!(matches!(cold, RustDefinitionShadowResult::Complete { .. }));
        let baseline = selected_rust_definition_shadow_result(&analyzer, baseline_query);
        let RustDefinitionShadowResult::Complete {
            work: baseline_work,
            ..
        } = baseline
        else {
            panic!("default Rust shadow budget must complete")
        };
        let exact_query = BoundedReceiverQuery {
            budget:
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget {
                    max_summary_expansions: baseline_work.summary_expansions,
                    ..Default::default()
                },
            ..baseline_query
        };
        assert!(matches!(
            selected_rust_definition_shadow_result(&analyzer, exact_query),
            RustDefinitionShadowResult::Complete { work, .. } if work == baseline_work
        ));
        assert!(matches!(
            RustSupport.resolve_definition_bounded(exact_query),
            BoundedResolution::Complete { .. }
        ));
        let under_query = BoundedReceiverQuery {
            budget:
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget {
                    max_summary_expansions: baseline_work.summary_expansions,
                    max_resolution_rounds: baseline_work.resolution_rounds - 1,
                    ..Default::default()
                },
            ..baseline_query
        };
        assert!(matches!(
            selected_rust_definition_shadow_result(&analyzer, under_query),
            RustDefinitionShadowResult::Exceeded {
                limit: ReceiverBudgetLimit::ResolutionRounds,
                ..
            }
        ));
        assert!(!caller_cancellation.is_cancelled());

        let exhausted = BoundedReceiverQuery {
            budget:
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget {
                    max_resolution_rounds: 0,
                    ..Default::default()
                },
            ..baseline_query
        };
        let native = selected_rust_definition_shadow_result(&analyzer, exhausted);
        assert!(matches!(
            native,
            RustDefinitionShadowResult::Exceeded {
                limit: ReceiverBudgetLimit::ResolutionRounds,
                ..
            }
        ));
        assert!(!caller_cancellation.is_cancelled());

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let cancelled_query = BoundedReceiverQuery {
            budget: Default::default(),
            cancellation: Some(&cancelled),
            ..exhausted
        };
        let native = selected_rust_definition_shadow_result(&analyzer, cancelled_query);
        assert!(matches!(
            native,
            RustDefinitionShadowResult::Cancelled { .. }
        ));
    }

    #[test]
    #[hardwon("#4480: common intrinsic seeds exhausted the receiver work budget")]
    fn selected_rust_local_method_receiver_ignores_repeated_intrinsic_seed_values() {
        let mut source = String::from(
            "fn hybrid(model: &str) -> bool {\n    let model = model.trim().to_ascii_lowercase();\n    model.starts_with(\"kimi-k2.5\")\n}\n\nfn unrelated_literals() {\n    let _ = [\n",
        );
        for _ in 0..12_000 {
            source.push_str("        \"unrelated string value\",\n");
        }
        source.push_str("    ];\n}\n");

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"intrinsic_descriptor_budget\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", &source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&analyzer);
        let file = fixture.file("src/lib.rs");
        let site = rust_shadow_site(&source, "model");
        let tree = rust_shadow_tree(&source);
        let query = BoundedReceiverQuery {
            analyzer: &analyzer,
            file: &file,
            source: &source,
            tree: Some(&tree),
            site: &site,
            budget: Default::default(),
            cancellation: None,
        };

        let BoundedResolution::Complete { value, work } =
            RustSupport.resolve_definition_bounded(query)
        else {
            panic!("repeated unrelated intrinsic seeds must not exhaust receiver analysis")
        };
        assert_eq!(value.status, DefinitionLookupStatus::Resolved, "{value:#?}");
        assert!(value.definitions.is_empty(), "{value:#?}");
        let local = value
            .lexical_definition
            .as_ref()
            .expect("method receiver resolves to its local let binding");
        assert_eq!(local.identifier, "model");
        assert_eq!(
            local.name_range.start_byte,
            source.find("let model").expect("local binding") + "let ".len()
        );
        assert!(
            work.scope_nodes < 5_000,
            "the descriptor read should charge distinct descriptors, not all 12,000 string seeds: {work:?}"
        );
    }

    // #11682: overlays that ADD a module, include or cfg-activated edge.
    //
    // The mirror of the #11546 tests above. The selected placement relation is
    // filled from persisted placements, so a module the overlay adds has no
    // placement; the fill records it in temp.selected_rust_added_edges and the
    // gap view reports it.

    /// `fixture` after saving `edits` to disk, analyzed by `disk`'s request
    /// clone.
    fn edited_selected(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        disk: &RustAnalyzer,
        edits: &[(&str, &str)],
    ) -> RustAnalyzer {
        let absolute = edits
            .iter()
            .map(|(path, source)| (fixture.file(path).abs_path(), *source))
            .collect::<Vec<_>>();
        let borrowed = absolute
            .iter()
            .map(|(path, source)| (path.as_path(), *source))
            .collect::<Vec<_>>();
        let selected = disk.with_saved_edits(saved_project_with_edits(fixture.root(), &borrowed));
        super::super::ensure_test_analyzer_resolution(&selected);
        selected
    }

    /// The definition lookup of the last `spelling` in `source`, which the
    /// edited snapshot holds as `rel`.
    fn edited_lookup(
        analyzer: &RustAnalyzer,
        fixture: &crate::inline_project::BuiltInlineTestProject,
        rel: &str,
        source: &str,
        spelling: &str,
    ) -> RustDefinitionShadowResult {
        let file = fixture.file(rel);
        let site = rust_shadow_site(source, spelling);
        let tree = rust_shadow_tree(source);
        selected_rust_definition_shadow_result(
            analyzer,
            BoundedReceiverQuery {
                analyzer,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: Default::default(),
                cancellation: None,
            },
        )
    }

    #[test]
    #[hardwon("#11834: a decided-true cfg module must retain its module and names")]
    fn selected_cfg_active_module_keeps_names() {
        let source = "#[cfg(unix)] mod gated; fn run() { let _: gated::Gated; }";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='placement'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                ".cargo/config.toml",
                "[build]\ntarget='x86_64-unknown-linux-gnu'\n",
            )
            .file("src/lib.rs", source)
            .file("src/gated.rs", "pub struct Gated;")
            .build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        super::super::ensure_test_analyzer_resolution(&rust);
        let result = edited_lookup(&rust, &fixture, "src/lib.rs", source, "Gated");
        let definitions = match result {
            RustDefinitionShadowResult::Complete { definitions, .. }
            | RustDefinitionShadowResult::Incomplete { definitions, .. } => definitions,
            other => panic!("active module: {other:?}"),
        };
        assert!(
            definitions.iter().any(|unit| unit.short_name() == "Gated"),
            "{definitions:?}"
        );
    }

    /// A lookup that the overlay answers `Complete` with no definition is the
    /// fail-open answer: it certifies an absence the disk workspace refutes.
    fn complete_miss(result: &RustDefinitionShadowResult) -> bool {
        matches!(result, RustDefinitionShadowResult::Complete { definitions, .. } if definitions.is_empty())
    }

    #[test]
    #[hardwon("#11682: a path through a module the overlay adds answered a complete NoDefinition")]
    fn selected_rust_bare_path_through_an_added_module_is_not_a_complete_miss() {
        let mut failures = Vec::new();
        for foo_on_disk in [false, true] {
            for spelling in ["crate::foo::bar", "self::foo::bar", "foo::bar"] {
                let mut project = InlineTestProject::with_language(Language::Rust)
                    .file("Cargo.toml", "[package]\nname = \"added_bare\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
                    .file("src/lib.rs", "mod api;\n")
                    .file("src/api.rs", "pub fn f() {}\n");
                if foo_on_disk {
                    project = project.file("src/foo.rs", "pub fn bar() {}\n");
                }
                let fixture = project.build();
                let disk = RustAnalyzer::new(fixture.project_dyn());
                let source = format!("mod api;\nmod foo;\npub fn call() {{ {spelling}(); }}\n");
                let mut edits = vec![("src/lib.rs", source.as_str())];
                if !foo_on_disk {
                    edits.push(("src/foo.rs", "pub fn bar() {}\n"));
                }
                let selected = edited_selected(&fixture, &disk, &edits);
                let result = edited_lookup(&selected, &fixture, "src/lib.rs", &source, "bar");
                eprintln!("on_disk={foo_on_disk} {spelling}: {result:?}");
                if complete_miss(&result) {
                    failures.push((foo_on_disk, spelling));
                }
            }
        }
        assert!(failures.is_empty(), "complete misses: {failures:?}");
    }

    /// Lib files for the glob tests: `bar` is declared in files that no edge
    /// mounts (`foo.rs`, `gone.rs` behind a false cfg, `extra.rs`), and the
    /// glob importers `user.rs` (direct) and `user2.rs` (through `hub.rs`, which
    /// re-exports the crate root's glob) are never changed.
    fn added_edge_glob_fixture() -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"added_glob\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "mod user; mod user2; mod hub;\n#[cfg(any())] mod gone;\n",
            )
            .file("src/user.rs", "use crate::*;\npub fn call() { bar(); }\n")
            .file("src/hub.rs", "pub use crate::*;\n")
            .file(
                "src/user2.rs",
                "use crate::hub::*;\npub fn call() { bar(); }\n",
            )
            .file("src/foo.rs", "pub fn bar() {}\n")
            .file("src/gone.rs", "pub fn bar() {}\n")
            .file("src/extra.rs", "pub fn bar() {}\n")
            .build()
    }

    #[test]
    #[hardwon(
        "#11682: a glob of a module whose inventory the overlay grew answered a complete NoDefinition"
    )]
    fn selected_rust_glob_of_a_module_with_an_added_edge_is_not_a_complete_miss() {
        let fixture = added_edge_glob_fixture();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        let mut failures = Vec::new();
        for (kind, lib) in [
            (
                "added mod",
                "mod user; mod user2; mod hub;\n#[cfg(any())] mod gone;\nmod foo;\npub use foo::bar;\n",
            ),
            (
                "gate removed",
                "mod user; mod user2; mod hub;\nmod gone;\npub use gone::bar;\n",
            ),
            (
                "added include",
                "mod user; mod user2; mod hub;\n#[cfg(any())] mod gone;\ninclude!(\"extra.rs\");\n",
            ),
        ] {
            let selected = edited_selected(&fixture, &disk, &[("src/lib.rs", lib)]);
            // The importers are unchanged files: only the root's edges moved.
            for (rel, source) in [
                ("src/user.rs", "use crate::*;\npub fn call() { bar(); }\n"),
                (
                    "src/user2.rs",
                    "use crate::hub::*;\npub fn call() { bar(); }\n",
                ),
            ] {
                let result = edited_lookup(&selected, &fixture, rel, source, "bar");
                eprintln!("{kind} {rel}: {result:?}");
                if complete_miss(&result) {
                    failures.push((kind, rel));
                }
            }
        }
        assert!(failures.is_empty(), "complete misses: {failures:?}");
    }

    /// An inline `mod foo { .. }` the overlay adds needs no edge: the changed
    /// declaring file's own selected facts declare the module and its items, so
    /// point lookups resolve it, and a glob from an unchanged file finds it.
    #[test]
    fn selected_rust_inline_module_added_in_a_changed_file_resolves() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"added_inline\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "mod user;\n")
            .file("src/user.rs", "use crate::*;\npub fn call() { bar(); }\n")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        let lib = "mod user;\nmod inline_foo { pub fn bar() {} }\npub use inline_foo::bar;\n\
                   pub fn call() { inline_foo::bar(); crate::inline_foo::bar(); }\n";
        let selected = edited_selected(&fixture, &disk, &[("src/lib.rs", lib)]);
        let user = "use crate::*;\npub fn call() { bar(); }\n";
        let mut answers = vec![edited_lookup(
            &selected,
            &fixture,
            "src/user.rs",
            user,
            "bar",
        )];
        answers.push(edited_lookup(&selected, &fixture, "src/lib.rs", lib, "bar"));
        for answer in &answers {
            eprintln!("inline module: {answer:?}");
            assert!(!complete_miss(answer), "{answer:?}");
        }
    }

    /// `#[macro_use] mod macros;` on an added edge moves macro scope into the
    /// parent. The textual macro walk reads child modules from persisted
    /// placements, so the macro name must not come back a complete miss.
    #[test]
    #[hardwon(
        "#11682: a macro defined in a #[macro_use] module the overlay adds answered NoDefinition"
    )]
    fn selected_rust_macro_use_module_added_by_an_overlay_is_not_a_complete_miss() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"added_macro_use\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub fn call() {}\n")
            .file("src/macros.rs", "macro_rules! m { () => {}; }\n")
            .build();
        let disk = RustAnalyzer::new(fixture.project_dyn());
        let lib = "#[macro_use]\nmod macros;\npub fn call() { m!(); }\n";
        let selected = edited_selected(&fixture, &disk, &[("src/lib.rs", lib)]);
        let answer = edited_lookup(&selected, &fixture, "src/lib.rs", lib, "m");
        eprintln!("macro_use: {answer:?}");
        assert!(!complete_miss(&answer), "{answer:?}");
    }

    /// A macro the persisted walk already resolves is no proof once an overlay
    /// adds a `#[macro_use] mod` or an include before the call: the added file
    /// can define a later macro of the same name, which shadows the earlier one
    /// in textual scope. A Complete answer holding only the old target is stale.
    /// The files whose persisted placements the selection unplaces when the
    /// overlay removes `removed` from `fixture`, read from the fill's own relation.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn unplaced_files_after_removing(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        removed: &str,
    ) -> Vec<String> {
        use brokk_bifrost_store::analyzer::store::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
            SelectedResolutionOverlayMask,
        };
        let analyzer = fixture.workspace_analyzer(Default::default());
        super::super::ensure_test_analyzer_resolution(analyzer.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let workspace = {
            let conn = store.conn.lock().unwrap();
            brokk_bifrost_store::analyzer::store::WorkspaceId(
                conn.query_row(
                    "SELECT workspace_id FROM workspace_heads WHERE lang='rust'",
                    [],
                    |row| row.get(0),
                )
                .unwrap(),
            )
        };
        let snapshots = store
            .workspace_snapshots_for_current_languages(&workspace, &["rust".into()])
            .unwrap();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                &[SelectedResolutionOverlayMask::removal("rust", removed)],
                &CancellationToken::default(),
            )
            .unwrap()
        else {
            panic!("complete selection");
        };
        selection
            .connection()
            .prepare(
                "SELECT DISTINCT member.rel_path FROM temp.selected_rust_unplaced_placements AS unplaced
                 JOIN main.resolution_unit_summary_members AS member
                   ON member.summary_id=unplaced.summary_id AND member.member_ordinal=unplaced.member_ordinal
                 ORDER BY 1",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// `host_b.rs` includes `shared.rs`, and so does the root. A removed host
    /// kills the files it alone includes, but a file that a live host still
    /// includes keeps its placement: the dead host's edge is not the file's.
    #[test]
    #[hardwon("#11752: removing one host's include unplaced a file the root still includes")]
    fn selected_rust_removed_include_host_unplaces_only_what_no_live_host_includes() {
        let fixture = |lib: &str| {
            InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[package]\nname = \"shared_include\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
                .file("src/lib.rs", lib)
                .file("src/host_b.rs", "include!(\"shared.rs\");\n")
                .file("src/shared.rs", "pub fn shared() {}\n")
                .build()
        };
        // The root includes shared.rs itself: only host_b.rs goes.
        assert_eq!(
            unplaced_files_after_removing(
                &fixture("include!(\"shared.rs\");\ninclude!(\"host_b.rs\");\n"),
                "src/host_b.rs"
            ),
            ["src/host_b.rs"]
        );
        // Control: host_b.rs alone includes shared.rs, so both go.
        assert_eq!(
            unplaced_files_after_removing(&fixture("include!(\"host_b.rs\");\n"), "src/host_b.rs"),
            ["src/host_b.rs", "src/shared.rs"]
        );
    }

    /// Whether the reverse set of `target` is `Complete` and holds no edge from
    /// `caller`: the answer the disk workspace refutes once `caller` is mounted.
    fn reverse_misses_caller(
        selected: &RustAnalyzer,
        target: &CodeUnit,
        caller: &brokk_bifrost_core::analyzer::model::ProjectFile,
    ) -> bool {
        match build_rust_selected_reference_index(selected, &CancellationToken::default()) {
            RustSelectedReferenceIndexOutcome::Ready(index) => {
                let answer = index.inverse_for(target);
                answer.completeness == EdgeCompleteness::Complete
                    && !answer.edges.iter().any(|edge| edge.site.file == *caller)
            }
            // A typed non-answer is also fail closed.
            RustSelectedReferenceIndexOutcome::Unavailable(_)
            | RustSelectedReferenceIndexOutcome::Stale(_)
            | RustSelectedReferenceIndexOutcome::StoreError(_) => false,
            RustSelectedReferenceIndexOutcome::Cancelled => panic!("cancelled"),
        }
    }

    #[test]
    #[hardwon(
        "#11682: reverse references missed a caller in a file the overlay mounted or re-activated"
    )]
    fn selected_rust_reverse_references_do_not_miss_a_caller_in_an_added_module() {
        for (case, lib_disk, lib_added, lib_control) in [
            (
                "re-activated",
                "pub fn top() {}\n#[cfg(any())] mod caller;\n",
                "pub fn top() {}\nmod caller;\n",
                "pub fn top() {}\n// edited\n#[cfg(any())] mod caller;\n",
            ),
            (
                "orphan on disk",
                "pub fn top() {}\n",
                "pub fn top() {}\nmod caller;\n",
                "pub fn top() {}\n// edited\n",
            ),
        ] {
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[package]\nname = \"added_reverse\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
                .file("src/lib.rs", lib_disk)
                .file("src/caller.rs", "pub fn call() { crate::top(); }\n")
                .build();
            let disk = RustAnalyzer::new(fixture.project_dyn());
            super::super::ensure_test_analyzer_resolution(&disk);
            let target = disk
                .all_declarations()
                .find(|unit| unit.identifier() == "top")
                .expect("disk target");
            let caller = fixture.file("src/caller.rs");
            // A file that no edge mounts is in no crate: Complete with no caller is right.
            let control = edited_selected(&fixture, &disk, &[("src/lib.rs", lib_control)]);
            assert!(
                reverse_misses_caller(&control, &target, &caller),
                "{case}: an unmounted caller is correctly absent from a complete set"
            );
            let added = edited_selected(&fixture, &disk, &[("src/lib.rs", lib_added)]);
            assert!(
                !reverse_misses_caller(&added, &target, &caller),
                "{case}: the overlay mounts the caller, yet the reverse set is complete without it"
            );
        }
    }
}

use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon(
    "#14384: JVM provider hooks read the analyzer's model snapshot under an explicit operation authority"
)]
fn selected_operation_jvm_hooks_preserve_explicit_model_authority() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::i_analyzer::{
        AnalyzerQueryScope, capture_query_reads, current_model_set_digest,
    };
    use brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services_for_test;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        ResolvedActiveSemanticModels, SemanticModelOverlay,
    };
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerConfig, Language, ReadKey, ReadLedger, WorkspaceAnalyzer,
    };
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_store::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        SelectedResolutionStageOutcome, take_macro_frontier_cache_counts_for_test,
    };
    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    use std::{path::Path, sync::Arc};

    // No JVM source is needed: selected provider discovery visits every linked hook.
    for language in [Language::Java, Language::Kotlin, Language::Scala] {
        assert!(brokk_bifrost_analysis::analyzer::languages::language_support(language).is_some());
    }
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"model_authority\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
        .file("src/lib.rs", "macro_rules! identity { ($value:expr) => { $value }; } pub struct Item; pub fn run() { let _ = identity!(Item); }")
        .build();
    let project = fixture.project_dyn();
    let context = ephemeral_store_context(project.as_ref()).unwrap();
    let workspace_id = context.workspace_id.clone();
    let store_owner = Arc::clone(&context.store);
    let store =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_owner.as_ref());
    let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
        Arc::clone(&project),
        AnalyzerConfig::default(),
        context,
    )
    .unwrap();
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let analyzer = workspace.analyzer();
    assert!(analyzer.active_semantic_models().is_none());
    let cancellation = CancellationToken::new();
    let mut models = ResolvedActiveSemanticModels::default();
    models.active_model_set_hash = "test-operation-authority-14384".to_owned();
    let models = Arc::new(models);
    let authority = Arc::new(
        SemanticModelOverlay::build(
            analyzer,
            &models,
            &cancellation,
            u64::MAX,
            store.retention_budget(),
        )
        .unwrap(),
    );
    let snapshots = store
        .workspace_snapshots_for_current_languages(&workspace_id, &["rust".to_owned()])
        .unwrap();
    let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
    let services = selected_analyzer_services_for_test(analyzer);
    let _unit = AnalyzerQueryScope::with_policy_unit_read_ledger(
        analyzer,
        Arc::new(ReadLedger::new()),
        "policy=test.jvm-model-authority".to_owned(),
    );
    let _ = take_macro_frontier_cache_counts_for_test();
    for _ in 0..2 {
        let (_, reads) = capture_query_reads(analyzer, || {
            let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
                .open_selected_resolution_operation(
                    SelectedResolutionOperationInput::new(
                        project.as_ref(),
                        &workspace_id,
                        &snapshots,
                        &languages,
                        &[],
                    )
                    .with_analyzer(&services)
                    .with_model_authority(Some(authority.clone())),
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("selected Rust operation must open");
            };
            let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
            assert!(
                operation
                    .ensure_selected_rust_inputs(&cancellation)
                    .unwrap()
            );
            assert!(matches!(
                operation
                    .prepare_selected_macro_frontiers_for_files(
                        &[Path::new("src/lib.rs")],
                        &cancellation,
                    )
                    .unwrap(),
                SelectedResolutionStageOutcome::Ready
            ));
            operation.observe_macro_retention_result(true);
        });
        let digests = reads
            .keys()
            .into_iter()
            .filter_map(|key| match key {
                ReadKey::Models(digest) => Some(digest),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            digests,
            vec![current_model_set_digest(Some(
                models.active_model_set_hash()
            ))],
            "JVM hooks must use the operation authority; reads: {:?}",
            reads.keys()
        );
        assert!(reads.is_bounded(), "{:?}", reads.channels());
    }
    assert_eq!(
        take_macro_frontier_cache_counts_for_test(),
        (1, 1),
        "the second operation must reuse the retained frontier"
    );
}

#[test]
#[hardwon("#16949: concurrent tests attributed pending macro frontier drops to each other")]
fn pending_macro_frontier_drops_follow_store_owner_across_threads() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services_for_test;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_store::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        SelectedResolutionStageOutcome, take_pending_macro_frontier_drops_for_test,
    };
    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    use std::{
        path::Path,
        sync::{Arc, mpsc},
    };

    let fixture = || {
        InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"drop_isolation\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
        .file("src/lib.rs", "macro_rules! identity { ($value:expr) => { $value }; } pub struct Item; pub fn run() { let _ = identity!(Item); }")
        .build()
    };
    let prepare = |project: &Arc<dyn brokk_bifrost_core::analyzer::project::Project>| {
        let context = ephemeral_store_context(project.as_ref()).unwrap();
        let workspace_id = context.workspace_id.clone();
        let store_owner = Arc::clone(&context.store);
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            Arc::clone(project),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        (workspace, store_owner, workspace_id)
    };
    let drop_pending = |project: &Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
                        workspace: &WorkspaceAnalyzer,
                        store_owner: &_,
                        workspace_id: &_| {
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_owner);
        let analyzer = workspace.analyzer();
        let cancellation = CancellationToken::new();
        let snapshots = store
            .workspace_snapshots_for_current_languages(workspace_id, &["rust".to_owned()])
            .unwrap();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let services = selected_analyzer_services_for_test(analyzer);
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    project.as_ref(),
                    workspace_id,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_analyzer(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected Rust operation must open")
        };
        let operation = (*operation).with_macro_frontier_reads(Box::new(analyzer));
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        assert!(matches!(
            operation
                .prepare_selected_macro_frontiers_for_files(
                    &[Path::new("src/lib.rs")],
                    &cancellation
                )
                .unwrap(),
            SelectedResolutionStageOutcome::Ready
        ));
        drop(operation);
    };
    assert_eq!(take_pending_macro_frontier_drops_for_test(), 0);
    let own_fixture = fixture();
    let own_project = own_fixture.project_dyn();
    let (workspace, store, workspace_id) = prepare(&own_project);
    std::thread::scope(|scope| {
        let (ready_tx, ready_rx) = mpsc::channel();
        let (read_tx, read_rx) = mpsc::channel();
        let other = scope.spawn(move || {
            let other_fixture = fixture();
            let other_project = other_fixture.project_dyn();
            let (workspace, store, workspace_id) = prepare(&other_project);
            drop_pending(&other_project, &workspace, store.as_ref(), &workspace_id);
            ready_tx.send(()).unwrap();
            read_rx.recv().unwrap();
            take_pending_macro_frontier_drops_for_test()
        });
        scope
            .spawn(|| drop_pending(&own_project, &workspace, store.as_ref(), &workspace_id))
            .join()
            .unwrap();
        ready_rx.recv().unwrap();
        let own_count = take_pending_macro_frontier_drops_for_test();
        read_tx.send(()).unwrap();
        let other_count = other.join().unwrap();
        assert_eq!(own_count, 1);
        assert_eq!(other_count, 1);
    });
}
