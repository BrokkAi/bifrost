//! The Rust usage-walk tests that need a live analyzer.
//!
//! `RustUsageWalks` lives in [`brokk_bifrost_rust::usage_walks`]; the walks are
//! written against a trait, but every claim below is about what they answer
//! over a real workspace whose fact rows analysis wrote, so the fixtures need
//! an analyzer and the tests live here.

#[cfg(test)]
mod tests {

    use crate::analyzer::rust::RustAnalyzer;

    use crate::analyzer::rust::test_support::analyzed_file as file;

    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::query_token::QueryScope;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use brokk_bifrost_core::analyzer::model::ProjectFile;
    use brokk_bifrost_rust::graph_support::{RustCargoRouteError, with_usage_read_frame};
    use brokk_bifrost_rust::route_cache::{MacroEscapeKind, Walked};
    use brokk_bifrost_rust::rust_paths::{Domain, RustSymbolIdentity, RustSymbolNamespace};
    use brokk_bifrost_rust::usage::{RustMacroInvocationResolution, RustMacroInvocationRoute};
    use brokk_bifrost_rust::usage::{usage_binding_seeds, usage_importers};
    use brokk_bifrost_rust::usage_includes::RustIncludeRoutes;
    use brokk_bifrost_rust::usage_walks::RustUsageWalks;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    fn project(
        files: &[(&str, &str)],
    ) -> (
        crate::analyzer::rust::test_support::CertifiedFixture,
        RustAnalyzer,
    ) {
        let (fixture, analyzer) = crate::analyzer::rust::test_support::certified_project(files);
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        (fixture, analyzer)
    }

    use brokk_bifrost_core::analyzer::project::{Project, TestProject};
    struct UncertifiedProject(TestProject);
    impl Project for UncertifiedProject {
        fn root(&self) -> &std::path::Path {
            self.0.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.0.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.0.all_files()
        }
        fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.0.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &std::path::Path) -> Option<ProjectFile> {
            self.0.file_by_rel_path(path)
        }
        // Keep the default unknown omission: enumeration alone is not a
        // claim that this custom project's listing is certified.
    }

    fn assert_unavailable_owner_walk(missing_mount: &str, expected_roots: &[&str]) {
        use brokk_bifrost_core::analyzer::project::SelectedSourceMembership;

        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"owner-proof\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", r#"#[path = "branch/child.rs"] mod child;"#),
            ("src/branch/mod.rs", "mod child;"),
            ("src/branch/child.rs", "pub fn child() {}"),
        ]);
        let subject = file(&analyzer, "src/branch/child.rs");
        let missing_mount = file(&analyzer, missing_mount);
        assert!(matches!(
            analyzer.inner.selected_source_membership(&missing_mount),
            SelectedSourceMembership::Selected(_)
        ));
        analyzer
            .inner
            .remove_live_source_mount_for_test(&missing_mount);
        assert_eq!(
            analyzer.inner.selected_source_membership(&missing_mount),
            SelectedSourceMembership::Unavailable
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("fixture walks");
            let owners = walks.owner_roots_of(&subject).expect("owner answer");
            let expected: Vec<_> = expected_roots
                .iter()
                .map(|root| file(&analyzer, root))
                .collect();
            assert_eq!(owners.as_slice(), expected);
            assert!(!owners.is_closed(), "{owners:?}");
            assert_eq!(
                walks.has_owners(&subject).expect("open ownership"),
                !expected.is_empty()
            );
        });
        let causes = scope.captured_read_incompleteness();
        assert!(
            causes.contains(&QueryReadIncomplete::StructureUnavailable(missing_mount)),
            "{causes:?}"
        );
        assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
    }

    #[test]
    #[hardwon(
        "#14240: unavailable source membership let the Rust owner walk settle a closed empty owner set"
    )]
    fn unavailable_subject_opens_rust_ownership() {
        assert_unavailable_owner_walk("src/branch/child.rs", &[]);
    }

    #[test]
    #[hardwon(
        "#14240: unavailable source membership let the Rust owner walk settle a closed empty owner set"
    )]
    fn unavailable_potential_parent_opens_rust_ownership() {
        assert_unavailable_owner_walk("src/branch/mod.rs", &["src/lib.rs"]);
    }

    #[test]
    #[hardwon(
        "#14240: an incomplete Cargo route promoted a visibility candidate into an owner root"
    )]
    fn incomplete_route_visibility_does_not_prove_rust_ownership() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"owner-proof\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub fn rooted() {}")
            .file("src/orphan.rs", "pub fn orphan() {}")
            .build();
        let analyzer = RustAnalyzer::new(std::sync::Arc::new(UncertifiedProject(
            TestProject::new(fixture.root(), Language::Rust),
        )));
        let subject = file(&analyzer, "src/orphan.rs");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("fixture walks");
            let routes = walks.file_routes(&subject);
            assert!(!routes.is_complete() && routes.target_roots(&subject).is_empty());
            assert!(walks.is_actual_crate_root(&subject));
            let owners = walks.owner_roots_of(&subject).expect("owner answer");
            assert!(owners.is_empty() && !owners.is_closed(), "{owners:?}");
        });
        let causes = scope.captured_read_incompleteness();
        assert!(
            causes.iter().any(|cause| matches!(
                cause,
                QueryReadIncomplete::SemanticEvidenceGap(message)
                    if message.starts_with("Rust module ownership is incomplete")
            )),
            "{causes:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14240: a physical cfg-gated #[path] edge certified an ancestor crate root as owner"
    )]
    fn inactive_path_does_not_prove_rust_ownership() {
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"cfg-owner\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            (
                "src/lib.rs",
                r#"#[cfg(any())] #[path = "elsewhere.rs"] mod gated;"#,
            ),
            ("src/elsewhere.rs", "pub fn elsewhere() {}"),
        ]);
        let subject = file(&analyzer, "src/elsewhere.rs");
        let root = file(&analyzer, "src/lib.rs");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("fixture walks");
            let routes = walks.file_routes(&subject);
            assert_eq!(routes.target_roots(&subject), [root]);
            let owners = walks.owner_roots_of(&subject).expect("owner answer");
            assert!(owners.is_empty() && !owners.is_closed(), "{owners:?}");
        });
        let causes = scope.captured_read_incompleteness();
        assert!(
            causes.iter().any(|cause| matches!(
                cause,
                QueryReadIncomplete::SemanticEvidenceGap(message)
                    if message.starts_with("Rust module ownership is incomplete")
            )),
            "{causes:?}"
        );
        assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
    }

    #[test]
    #[hardwon("#14240: requiring Cargo ownership hid active modules in detached Rust crates")]
    fn detached_rust_ownership_requires_an_active_placement() {
        let (_fixture, analyzer) = project(&[
            (
                "src/lib.rs",
                r#"mod child; #[cfg(any())] #[path = "elsewhere.rs"] mod gated;"#,
            ),
            ("src/child.rs", "pub fn child() {}"),
            ("src/elsewhere.rs", "pub fn elsewhere() {}"),
        ]);
        let root = file(&analyzer, "src/lib.rs");
        let child = file(&analyzer, "src/child.rs");
        let gated = file(&analyzer, "src/elsewhere.rs");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("fixture walks");
            let owners = walks.owner_roots_of(&child).expect("detached owner answer");
            assert_eq!(owners.as_slice(), [root]);
            assert!(owners.is_closed(), "{owners:?}");
            let owners = walks.owner_roots_of(&gated).expect("gated owner answer");
            assert!(owners.is_empty() && !owners.is_closed(), "{owners:?}");
        });
        let causes = scope.captured_read_incompleteness();
        assert!(
            causes.iter().any(|cause| matches!(
                cause,
                QueryReadIncomplete::SemanticEvidenceGap(message)
                    if message.starts_with("Rust module ownership is incomplete")
                        && message.ends_with("elsewhere.rs\"")
            )),
            "{causes:?}"
        );
        assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
    }

    #[test]
    #[hardwon("#14240: discarding a detached non-root candidate closed incomplete ownership")]
    fn detached_non_root_candidate_opens_ownership() {
        let (_fixture, analyzer) = project(&[
            ("src/branch.rs", "mod child;"),
            ("src/child.rs", "pub fn child() {}"),
        ]);
        let candidate = file(&analyzer, "src/branch.rs");
        let child = file(&analyzer, "src/child.rs");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("fixture walks");
            let routes = walks.file_routes(&child);
            assert_eq!(routes.detached_owners(), (&[(candidate, true)][..], true));
            let owners = walks.owner_roots_of(&child).expect("detached owner answer");
            assert!(owners.is_empty() && !owners.is_closed(), "{owners:?}");
        });
        let causes = scope.captured_read_incompleteness();
        assert!(
            causes.iter().any(|cause| matches!(
                cause,
                QueryReadIncomplete::SemanticEvidenceGap(message)
                    if message.starts_with("Rust module ownership is incomplete")
            )),
            "{causes:?}"
        );
        assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
    }

    #[test]
    #[hardwon("#15384: per-declaration parent reads exceeded the warm receipt cap")]
    fn large_declaration_facts_fit_the_warm_receipt() {
        use super::super::{DECLARATION_FACT_DERIVATIONS, STANDALONE_DECLARATION_PARENTS};
        use brokk_bifrost_analysis::analyzer::common::complete_replayable_query_cache_value;
        use std::fmt::Write as _;

        let mut source = String::from("pub fn moved() {}\n");
        for index in 0..1300 {
            writeln!(source, "pub fn top_{index}() {{}}").unwrap();
        }
        for group in 0..10 {
            writeln!(source, "pub struct S{group};").unwrap();
            writeln!(source, "pub mod m_{group} {{").unwrap();
            if group == 0 {
                writeln!(source, "    pub fn child() {{}}").unwrap();
            }
            for index in 0..130 {
                writeln!(source, "    pub fn child_{index}() {{}}").unwrap();
            }
            writeln!(source, "}}").unwrap();
            writeln!(source, "impl S{group} {{").unwrap();
            if group == 0 {
                writeln!(source, "    pub fn method() {{}}").unwrap();
            }
            for index in 0..130 {
                writeln!(source, "    pub fn method_{index}() {{}}").unwrap();
            }
            writeln!(source, "}}").unwrap();
        }
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"memo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", source.as_str()),
        ]);
        let selected = file(&analyzer, "src/lib.rs");
        DECLARATION_FACT_DERIVATIONS.with(|count| count.set(0));
        for _ in 0..2 {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            analyzer
                .rust_declaration_facts_of(&selected)
                .expect("declaration facts");
        }
        assert_eq!(DECLARATION_FACT_DERIVATIONS.with(|count| count.get()), 1);
        let cached = analyzer
            .declaration_facts
            .get(&selected)
            .expect("warm admission");
        let optimized_bytes = cached.value.retained_receipt_bytes();
        let optimized = cached.value.value().as_ref().unwrap().arc();
        assert!(optimized_bytes < 1 << 20);
        let fallback_bytes = {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let fallback = complete_replayable_query_cache_value(&analyzer, || {
                analyzer.selected_rust_source(&selected).unwrap();
                let declarations = analyzer.declarations(&selected);
                STANDALONE_DECLARATION_PARENTS.with(|standalone| {
                    standalone.set(true);
                    let result = brokk_bifrost_rust::declaration_rows::rust_declaration_facts(
                        &analyzer,
                        &selected,
                        &declarations,
                        &|| true,
                    );
                    standalone.set(false);
                    result.unwrap().unwrap()
                })
            })
            .expect_err("standalone parent receipts exceed the cap");
            let baseline = fallback.value();
            assert_eq!(optimized.identities, baseline.identities);
            assert_eq!(
                optimized.declared_module_domains,
                baseline.declared_module_domains
            );
            assert_eq!(optimized.value_constructors, baseline.value_constructors);
            assert_eq!(optimized.domains, baseline.domains);
            assert_eq!(optimized.cfg_conditions, baseline.cfg_conditions);
            assert_eq!(
                optimized.domain_cfg_occurrences,
                baseline.domain_cfg_occurrences
            );
            assert!(
                optimized
                    .identities
                    .iter()
                    .any(|(unit, _)| unit.identifier() == "child")
            );
            assert!(
                !optimized
                    .identities
                    .iter()
                    .any(|(unit, _)| unit.identifier() == "method")
            );
            fallback.retained_receipt_bytes()
        };
        eprintln!(
            "standalone receipt: {fallback_bytes} bytes, warm receipt: {optimized_bytes} bytes"
        );
        assert!(fallback_bytes > 100 * optimized_bytes);

        std::fs::write(
            selected.abs_path(),
            source.replacen(
                "pub fn moved() {}",
                "pub mod destination { fn moved() {} }",
                1,
            ),
        )
        .expect("move declaration into an inline module");
        let updated = analyzer.update(&BTreeSet::from([selected.clone()]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&updated);
        let _scope = AnalyzerQueryScope::new(&updated);
        let facts = updated
            .rust_declaration_facts_of(&selected)
            .expect("edited declaration facts");
        let (_, moved) = facts
            .identities
            .iter()
            .find(|(unit, _)| unit.identifier() == "moved")
            .expect("moved declaration");
        assert!(
            moved.module.package().ends_with(".destination"),
            "{moved:?}"
        );
        assert_eq!(DECLARATION_FACT_DERIVATIONS.with(|count| count.get()), 2);
    }

    #[test]
    #[hardwon("#15384: a file-wide parent proof cannot cover a foreign declaration")]
    fn declaration_facts_attribute_cross_file_parent_fallback() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
        use brokk_bifrost_rust::graph_support::RustFactSource;

        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"fallback\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", "mod other; pub fn here() {}"),
            (
                "src/other.rs",
                "pub struct S; impl S { pub fn method() {} }",
            ),
        ]);
        let local = file(&analyzer, "src/lib.rs");
        let foreign = file(&analyzer, "src/other.rs");
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let method = analyzer
            .declarations(&foreign)
            .into_iter()
            .find(|unit| unit.identifier() == "method")
            .unwrap();
        let parent = analyzer.structural_parent_of(&method).unwrap();
        assert!(!parent.is_module() && !parent.is_file_scope(), "{parent:?}");
        let mut declarations = analyzer.declarations(&local);
        declarations.insert(method.clone());
        assert!(
            analyzer
                .structural_parents_in_file(&local, &declarations, &|| true)
                .unwrap()
                .is_some()
        );
        let (result, ledger) = capture_query_reads(&analyzer, || {
            brokk_bifrost_rust::declaration_rows::rust_declaration_facts(
                &analyzer,
                &local,
                &declarations,
                &|| true,
            )
        });
        let facts = result.unwrap().unwrap();
        assert!(
            facts
                .identities
                .iter()
                .all(|(unit, _)| unit.source() == &local)
        );
        let keys = ledger.keys();
        assert!(keys.iter().any(|key| matches!(
            key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/lib.rs"
        )));
        let parent_reads: Vec<_> = keys
            .into_iter()
            .filter_map(|key| match key {
                ReadKey::Lookup {
                    kind: LookupKind::DeclarationFacts,
                    question,
                    ..
                } => Some(question),
                _ => None,
            })
            .collect();
        assert_eq!(parent_reads, [LookupQuestion::declaration(&method)]);
    }

    #[test]
    #[hardwon("#15384: structural_parents_in_file must poll cancellation during both walks")]
    fn declaration_facts_cancels_while_building_parent_map() {
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"cancel_parents\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod a { pub fn one() {} pub fn two() {} }\n\
                 pub mod b { pub fn three() {} pub fn four() {} }\n",
            ),
        ]);
        let selected = file(&analyzer, "src/lib.rs");
        let _scope = AnalyzerQueryScope::new(&analyzer);
        analyzer.selected_rust_source(&selected).unwrap();
        let declarations = analyzer.declarations(&selected);
        assert!(declarations.len() >= 6);

        let polls = std::cell::Cell::new(0usize);
        let full = brokk_bifrost_rust::declaration_rows::rust_declaration_facts(
            &analyzer,
            &selected,
            &declarations,
            &|| {
                polls.set(polls.get() + 1);
                true
            },
        )
        .unwrap()
        .expect("uninterrupted declaration facts");
        assert!(!full.identities.is_empty());

        // Stop inside structural_parents_in_file (after declaration_source_properties
        // has finished, during the parent-map construction walks).
        let props_polls = std::cell::Cell::new(0usize);
        analyzer
            .declaration_source_properties(&selected, &|| {
                props_polls.set(props_polls.get() + 1);
                true
            })
            .unwrap();
        let parent_entry_poll = props_polls.get() + 2;
        let seen = std::cell::Cell::new(0usize);
        let cancelled = brokk_bifrost_rust::declaration_rows::rust_declaration_facts(
            &analyzer,
            &selected,
            &declarations,
            &|| {
                let n = seen.get();
                seen.set(n + 1);
                n < parent_entry_poll
            },
        )
        .unwrap();
        assert!(cancelled.is_none());
        assert!(seen.get() < polls.get());
    }

    #[test]
    #[hardwon("#15384: export walking bypassed the index builder's cancellation checkpoints")]
    fn export_target_walk_cancels_before_and_during_index_build() {
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"exports\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", "pub fn exported() {}"),
        ]);
        let selected = file(&analyzer, "src/lib.rs");
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let files = std::slice::from_ref(&selected);
            let remaining = std::cell::Cell::new(usize::MAX);
            let keep_going = || {
                let count = remaining.get();
                remaining.set(count.saturating_sub(1));
                count > 0
            };
            let walks = RustUsageWalks::new_while(&analyzer, scope.token(), &keep_going).unwrap();
            assert!(walks.is_analyzed(&selected));
            let before_membership = remaining.get();
            assert!(walks.is_analyzed(&selected));
            let membership_polls = before_membership - remaining.get();
            // Pass the visit, membership, and export-index entry checks, then
            // interrupt inside the cold index builder.
            for polls in [0, membership_polls + 2] {
                remaining.set(polls);
                assert_eq!(
                    walks.export_targets_from_files(&analyzer, files, "exported"),
                    Ok(None)
                );
                assert!(analyzer.export_indexes.get(&selected).is_none());
            }
            remaining.set(usize::MAX);
            assert_eq!(
                walks
                    .export_targets_from_files(&analyzer, files, "exported")
                    .unwrap()
                    .unwrap(),
                BTreeSet::from([(selected.clone(), "exported".to_owned())])
            );
            assert!(analyzer.export_indexes.get(&selected).is_some());
        });
    }

    #[test]
    fn incomplete_declaration_facts_replay_unattributed_reads_to_later_consumers() {
        use super::super::DECLARATION_FACT_DERIVATIONS;
        use brokk_bifrost_analysis::analyzer::common::capture_query_cache_build;
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;

        // An uncertified listing isolates stable source-listing incompleteness.
        let (_temp, analyzer) = crate::analyzer::rust::test_support::project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"memo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", ""),
            ("src/refused.rs", "pub fn present() {}"),
        ]);
        drop(analyzer);
        let analyzer = RustAnalyzer::new(std::sync::Arc::new(UncertifiedProject(
            TestProject::new(_temp.path(), Language::Rust),
        )));
        crate::analyzer::rust::test_support::attempt_rust_for_test(&analyzer);
        let selected = file(&analyzer, "src/lib.rs");
        let _scope = AnalyzerQueryScope::new(&analyzer);
        DECLARATION_FACT_DERIVATIONS.with(|count| count.set(0));
        let mut first_consumer = None;
        for _ in 0..4 {
            let ((facts, receipt), ledger) = capture_query_reads(&analyzer, || {
                capture_query_cache_build(&analyzer, || {
                    analyzer.rust_declaration_facts_of(&selected)
                })
            });
            facts.expect("declaration facts");
            // Each capture is a separate policy consumer in this request. The
            // cold fill and memo hits must charge the same unsafe-to-persist
            // evidence, including the keys and the unattributed crossing.
            assert_eq!(DECLARATION_FACT_DERIVATIONS.with(|count| count.get()), 1);
            assert!(ledger.unattributed_reads() > 0);
            assert!(ledger.publishable_keys().is_none());
            let evidence = (ledger.unattributed_reads(), ledger.keys());
            assert!(!evidence.1.is_empty());
            if let Some(first) = &first_consumer {
                assert_eq!(&evidence, first);
            } else {
                first_consumer = Some(evidence);
            }
            assert!(
                receipt.stable_reasons().iter().any(|reason| matches!(
                    reason,
                    QueryReadIncomplete::SemanticEvidenceGap(_)
                        | QueryReadIncomplete::RouteEvidenceGap(_)
                )),
                "{:?}",
                receipt.stable_reasons()
            );
        }
        // The listing gap is stable for the request, so one derivation serves
        // all four asks, and each hit still reports the gap.
        assert_eq!(DECLARATION_FACT_DERIVATIONS.with(|count| count.get()), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11069: wrapped declaration facts dropped the allocation's retention refusal"
    )]
    fn uncharged_declaration_facts_are_not_retained_across_requests() {
        use super::super::DECLARATION_FACT_DERIVATIONS;

        fn derivations_with_budget(budget_bytes: u64) -> usize {
            let temp = tempfile::tempdir().expect("fixture tempdir");
            let root = temp.path().canonicalize().expect("canonical fixture root");
            std::fs::create_dir_all(root.join("src")).expect("create source directory");
            std::fs::write(
                root.join("Cargo.toml"),
                "[package]\nname = \"retention\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .expect("write manifest");
            std::fs::write(root.join("src/lib.rs"), "pub struct Marker;\n").expect("write source");
            let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig {
                retention_budget_bytes: Some(budget_bytes),
                ..Default::default()
            };
            let (_workspace, analyzer) =
                crate::analyzer::rust::test_support::certified_analyzer_with_config(&root, config);
            let selected = file(&analyzer, "src/lib.rs");

            DECLARATION_FACT_DERIVATIONS.with(|count| count.set(0));
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::new(&analyzer);
                analyzer
                    .rust_declaration_facts_of(&selected)
                    .expect("declaration facts");
                assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
            }
            DECLARATION_FACT_DERIVATIONS.with(|count| count.get())
        }

        assert_eq!(derivations_with_budget(5168), 2);
        assert_eq!(derivations_with_budget(64 * 1024 * 1024), 1);
    }

    #[test]
    #[hardwon(
        "#9737: c2 named a nonexistent <dir>/lib.rs for an orphan asset and run_policy failed"
    )]
    fn orphan_asset_owner_walk_never_reads_synthetic_parent() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"bat_like\"\nversion = \"0.1.0\"\nedition = \"2024\"\nbuild = \"build/main.rs\"\n")
            .file("src/lib.rs", "pub fn library() {}\n")
            .file("build/main.rs", "mod application; fn main() {}\n")
            .file("build/application.rs", "pub fn build() {}\n")
            .file("assets/theme_preview.rs", "pub fn preview() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("fixture walks");
        walks
            .owner_roots_of(&file(&analyzer, "assets/theme_preview.rs"))
            .unwrap_or_else(|error| {
                panic!("orphan owner walk: {error:?}; {:?}", scope.store_error())
            });
        assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
        let selected = file(&analyzer, "assets/theme_preview.rs");
        let store = analyzer.analyzer_store();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .reset_parsed_blob_point_contains_queries_for_test();
        for _ in 0..32 {
            assert!(walks.is_analyzed(&selected));
            assert!(!walks.is_analyzed(&fixture.file("assets/lib.rs")));
        }
        let probes =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .parsed_blob_point_contains_queries_for_test();
        eprintln!("walker membership point queries: {probes}");
        assert_eq!(probes, 0, "membership must use the live selection");
    }

    /// Build one strongly connected module graph with `modules` nodes and the
    /// requested number of forward neighbours from each node.
    fn cyclic_project(
        modules: usize,
        neighbours: usize,
    ) -> (
        crate::analyzer::rust::test_support::CertifiedFixture,
        RustAnalyzer,
    ) {
        let mut lib = String::new();
        for index in 0..modules {
            lib.push_str(&format!("pub mod m{index};\n"));
        }
        let mut files: Vec<(String, String)> = vec![("src/lib.rs".to_string(), lib)];
        for index in 0..modules {
            let mut body = String::new();
            for step in 1..=neighbours {
                let neighbour = (index + step) % modules;
                body.push_str(&format!("pub use crate::m{neighbour}::Item{neighbour};\n"));
            }
            body.push_str(&format!("pub struct Item{index};\n"));
            files.push((format!("src/m{index}.rs"), body));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(rel, body)| (rel.as_str(), body.as_str()))
            .collect();
        project(&borrowed)
    }

    fn binding_edge_project() -> (
        (
            BuiltInlineTestProject,
            brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        ),
        RustAnalyzer,
    ) {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "pub mod service;\npub mod consumer;\n")
            .file("src/service.rs", "pub struct Widget;\n")
            .file(
                "src/consumer.rs",
                "use crate::service::Widget;\npub fn take(_: Widget) {}\n",
            )
            .build();
        let (workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        assert_eq!(analyzer.get_analyzed_files().len(), 3);
        ((project, workspace), analyzer)
    }

    fn identity_named(
        walks: &RustUsageWalks<'_>,
        file: &ProjectFile,
        name: &str,
    ) -> RustSymbolIdentity {
        walks
            .queries()
            .identities_in_file_named(file, name)
            .expect("uncancelled fixture identity lookup")
            .into_iter()
            .map(|(identity, _)| identity)
            .find(|identity| identity.namespace == RustSymbolNamespace::Type)
            .unwrap_or_else(|| panic!("{name} is declared in {file:?}"))
    }

    #[test]
    #[hardwon(
        "3dc93c95f31f: quicksilver round 3 on brokk-bifrost-rust: include host imports escaped their local scopes"
    )]
    fn include_routes_respect_host_import_extents() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                r#"mod api { pub struct Thing; }
mod other { pub struct Thing; }
use crate::api::Thing;
fn decoy() { use crate::other::Thing; include!("local.rs"); }
mod hidden { use crate::other::Thing; }include!("generated.rs");"#,
            )
            .file("src/generated.rs", "fn generated(_: Thing) {}")
            .file("src/local.rs", "fn local(_: Thing) {}")
            .build();
        let (_workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(fixture.root());
        assert_eq!(analyzer.get_analyzed_files().len(), 3);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let includes = RustIncludeRoutes::new(&analyzer, scope.token()).unwrap();
        for (path, expected) in [
            ("src/generated.rs", "crate::api"),
            ("src/local.rs", "crate::other"),
        ] {
            let routes = includes.include_routes_for(&fixture.file(path)).unwrap();
            assert_eq!(routes.len(), 1, "{path}: {routes:#?}");
            let bindings = &routes[0].host_bindings;
            assert_eq!(bindings.len(), 1, "{path}: {routes:#?}");
            assert_eq!(bindings[0].local_name, "Thing");
            assert_eq!(
                bindings[0].module_specifier, expected,
                "{path}: {routes:#?}"
            );
            assert_eq!(bindings[0].imported_name.as_deref(), Some("Thing"));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "bd33e1b59a9f: a failed inverse fact read must not cache a complete empty walk"
    )]
    fn failed_binding_edge_walk_is_retryable_without_empty_cache() {
        let (_temp, analyzer) = binding_edge_project();
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
            .expect("Cargo routes available for the fixture");
        let service = file(&analyzer, "service.rs");
        let consumer = file(&analyzer, "consumer.rs");
        let target = identity_named(&walks, &service, "Widget");

        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .with_unreadable_rust_identifier_occurrences_for_test(|| {
            assert_eq!(
                walks.edges_binding_identity(&target).unwrap_err(),
                RustCargoRouteError::Unavailable,
                "an identifier inverse-read failure must be terminal"
            );
        });
        assert!(
            analyzer_scope.store_error().is_some(),
            "the failed inverse read must remain visible at the query boundary"
        );

        let retry = walks
            .edges_binding_identity(&target)
            .expect("restoring the identifier table makes the same walk retryable");
        assert!(
            retry.iter().any(|edge| edge.importer == consumer),
            "a failed walk must not publish an empty binding-edge cache: {retry:#?}"
        );
    }

    #[test]
    #[hardwon("#13024: failed-route suppression hid cancellation and prevented resumed progress")]
    fn cancelled_file_routes_repeat_typed_cancellation_and_retry_after_progress_resumes() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub struct Widget;\n"),
        ]);
        let root = file(&analyzer, "lib.rs");
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let keep_going = AtomicBool::new(true);
            let progress = || keep_going.load(Ordering::Relaxed);
            let walks = RustUsageWalks::new_while(&analyzer, scope.token(), &progress).unwrap();
            keep_going.store(false, Ordering::Relaxed);
            for attempt in 0..2 {
                let (routes, receipt) =
                    QueryReadReceipt::capture(&analyzer, || walks.file_routes(&root));
                assert!(!routes.is_complete());
                assert!(
                    receipt
                        .incomplete_reasons()
                        .contains(&QueryReadIncomplete::Cancelled),
                    "capture {attempt} must observe typed cancellation: {:?}",
                    receipt.incomplete_reasons()
                );
            }
            // A new request-memo key may stop before its producer runs. Each
            // consumer still needs the typed cancellation, including packages.
            use brokk_bifrost_rust::graph_support::RustSource;
            let (_, package) = QueryReadReceipt::capture(&analyzer, || {
                assert!(
                    !walks
                        .files_in_module_package("routes::uncached")
                        .is_closed()
                );
            });
            let (_, membership) = QueryReadReceipt::capture(&analyzer, || {
                assert!(matches!(
                    analyzer.package_contains(scope.token(), &root, Some(&progress)),
                    Err(RustCargoRouteError::Cancelled)
                ));
            });
            let (_, libraries) = QueryReadReceipt::capture(&analyzer, || {
                assert!(matches!(
                    analyzer.unscoped_libraries("uncached", Some(&progress)),
                    Err(RustCargoRouteError::Cancelled)
                ));
            });
            for receipt in [package, membership, libraries] {
                assert!(
                    receipt
                        .incomplete_reasons()
                        .contains(&QueryReadIncomplete::Cancelled)
                );
            }
            keep_going.store(true, Ordering::Relaxed);
            let (routes, receipt) =
                QueryReadReceipt::capture(&analyzer, || walks.file_routes(&root));
            assert!(
                routes.is_complete(),
                "the same walker retries resumed progress"
            );
            assert!(
                !receipt
                    .incomplete_reasons()
                    .contains(&QueryReadIncomplete::Cancelled)
            );
        });
    }

    #[test]
    #[hardwon("#13024: suppressed unavailable routes lost nested completion evidence")]
    fn unavailable_file_routes_replay_failure_without_publishing_closed_walks() {
        use brokk_bifrost_analysis::analyzer::ReadLedger;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;

        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub mod service;\n"),
            ("src/service.rs", "pub struct Widget;\n"),
        ]);
        let root = file(&analyzer, "lib.rs");
        let other = file(&analyzer, "service.rs");
        let operation = match analyzer
            .open_selected_rust_operation_for_test(&CancellationToken::default())
            .outcome
            .unwrap()
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("selected operation: {other:?}"),
        };
        // This real operation intentionally has no read frame. The route
        // producer refuses it with Unavailable and records operational work.
        let ledger = std::sync::Arc::new(ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
        let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
        let (routes, failure) = QueryReadReceipt::capture(&analyzer, || walks.file_routes(&root));
        assert!(!routes.is_complete());
        assert!(!failure.incomplete_reasons().is_empty());
        let first = ledger.execution_dependences();
        assert!(first > 0, "the production route guard was exercised");
        // A later cache fill cannot publish even a purely filesystem answer as
        // Closed after this walker has observed the unavailable route.
        let probes = walks.caches.module_probe_computations();
        for _ in 0..2 {
            let answer = walks.probed_module_files_from_segments(&root, &["service".to_owned()]);
            assert!(
                !answer.is_closed(),
                "a failed walker cannot publish a Closed fill"
            );
        }
        assert_eq!(walks.caches.module_probe_computations(), probes + 2);
        for attempt in 0..16 {
            let (routes, later) = QueryReadReceipt::capture(&analyzer, || walks.file_routes(&root));
            assert!(!routes.is_complete());
            assert_eq!(
                later.incomplete_reasons(),
                failure.incomplete_reasons(),
                "capture {attempt} must preserve the suppressed route failure"
            );
        }
        let before_other = ledger.execution_dependences();
        assert!(!walks.file_routes(&other).is_complete());
        assert!(
            ledger.execution_dependences() > before_other,
            "failure suppression is per file"
        );
        assert!(!walks.routes_are_complete());

        // Restoring the operation's frame permits a fresh walker to retry;
        // the original walk still owns its earlier failed observation.
        let _frame = analyzer.operation_read_frame(&operation).unwrap();
        let (routes, suppressed) =
            QueryReadReceipt::capture(&analyzer, || walks.file_routes(&root));
        assert!(
            !routes.is_complete(),
            "suppression must not re-demand a now-healthy producer"
        );
        assert_eq!(
            suppressed.incomplete_reasons(),
            failure.incomplete_reasons()
        );
        let fresh = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
        assert!(fresh.file_routes(&root).is_complete());
        let healthy = fresh.probed_module_files_from_segments(&root, &["service".to_owned()]);
        assert!(
            healthy.is_closed(),
            "a fresh walker can retain the healthy answer"
        );
        let repeat = fresh.probed_module_files_from_segments(&root, &["service".to_owned()]);
        assert!(brokk_bifrost_rust::route_cache::Walked::ptr_eq(
            &healthy, &repeat
        ));
    }

    #[test]
    fn cancellation_reaches_warm_forward_and_binding_edge_walks() {
        let (_temp, analyzer) = binding_edge_project();
        with_usage_read_frame(&analyzer, || {
            let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
            let keep_going = AtomicBool::new(true);
            let should_continue = || keep_going.load(Ordering::Relaxed);
            let walks =
                RustUsageWalks::new_while(&analyzer, analyzer_scope.token(), &should_continue)
                    .expect("Cargo routes available for the fixture");
            let service = file(&analyzer, "service.rs");
            let consumer = file(&analyzer, "consumer.rs");
            let target = identity_named(&walks, &service, "Widget");

            walks
                .forward_import_edges_of(&consumer)
                .expect("healthy forward edge walk");
            walks
                .edges_binding_identity(&target)
                .expect("healthy binding edge walk");

            keep_going.store(false, Ordering::Relaxed);
            assert_eq!(
                walks.forward_import_edges_of(&consumer).unwrap_err(),
                RustCargoRouteError::Cancelled,
                "cancellation must win over a warm forward-edge cache"
            );
            assert_eq!(
                walks.edges_binding_identity(&target).unwrap_err(),
                RustCargoRouteError::Cancelled,
                "cancellation must win over a warm binding-edge cache"
            );
        });
    }

    /// The binding-edge walk first collects its importer candidates. Two loops
    /// decode the import rows of each candidate file: one over the files that
    /// import the target's module by name, one over the files with a `super`
    /// import. On a large workspace that is thousands of files and 12-15 seconds, and
    /// neither loop polled, so a walk cancelled during the collection kept
    /// going until it finished. The bound is one file's decode between two
    /// polls, counted in files rather than measured in time. Each fixture
    /// reaches only one of the loops, so each loop's poll is pinned.
    #[test]
    #[hardwon(
        "#14830: a cancelled binding-edge walk decoded every importer candidate's rows before it stopped"
    )]
    fn cancelled_binding_edge_walk_stops_candidate_collection_within_one_file() {
        const IMPORTERS: usize = 12;
        let decoded_after_stop = |owned: Vec<(String, String)>| {
            let files = owned
                .iter()
                .map(|(path, source)| (path.as_str(), source.as_str()))
                .collect::<Vec<_>>();
            let (_temp, analyzer) = project(&files);
            with_usage_read_frame(&analyzer, || {
                let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
                let polls = std::cell::Cell::new(0usize);
                let allowed = std::cell::Cell::new(usize::MAX);
                let keep_going = || {
                    polls.set(polls.get() + 1);
                    polls.get() <= allowed.get()
                };
                let walks =
                    RustUsageWalks::new_while(&analyzer, analyzer_scope.token(), &keep_going)
                        .expect("Cargo routes available for the fixture");
                let service = file(&analyzer, "service.rs");
                let target = identity_named(&walks, &service, "Widget");
                let decoded_before = walks.import_binding_computations();

                // The walk's entry check passes; every later poll sees the
                // request cancelled, as if its stop token fired right after
                // the walk began.
                allowed.set(polls.get() + 1);
                assert_eq!(
                    walks.edges_binding_identity(&target).unwrap_err(),
                    RustCargoRouteError::Cancelled
                );
                (
                    walks.import_binding_computations() - decoded_before,
                    polls.get() - allowed.get(),
                )
            })
        };
        // Files that import the module by name: `crate::service::Widget`.
        let mut lib = String::from("pub mod service;\n");
        let mut named = Vec::new();
        for index in 0..IMPORTERS {
            lib.push_str(&format!("pub mod importer{index};\n"));
            named.push((
                format!("src/importer{index}.rs"),
                "use crate::service::Widget;\npub fn take(_: Widget) {}\n".to_string(),
            ));
        }
        named.push(("src/lib.rs".to_string(), lib));
        named.push((
            "src/service.rs".to_string(),
            "pub struct Widget;\n".to_string(),
        ));
        let (named, named_polls) = decoded_after_stop(named);

        // Child modules that import it through `super::Widget`.
        let mut service = String::from("pub struct Widget;\n");
        let mut parent = Vec::new();
        for index in 0..IMPORTERS {
            service.push_str(&format!("pub mod importer{index};\n"));
            parent.push((
                format!("src/service/importer{index}.rs"),
                "use super::Widget;\npub fn take(_: Widget) {}\n".to_string(),
            ));
        }
        parent.push(("src/lib.rs".to_string(), "pub mod service;\n".to_string()));
        parent.push(("src/service.rs".to_string(), service));
        let (parent, parent_polls) = decoded_after_stop(parent);

        // Files that only name the type in code, so both import loops are
        // empty and only the analyzed-file filter visits the candidates.
        let mut lib = String::from("pub mod service;\n");
        let mut mentions = Vec::new();
        for index in 0..IMPORTERS {
            lib.push_str(&format!("pub mod mention{index};\n"));
            mentions.push((
                format!("src/mention{index}.rs"),
                "pub fn take(_: crate::service::Widget) {}\n".to_string(),
            ));
        }
        mentions.push(("src/lib.rs".to_string(), lib));
        mentions.push((
            "src/service.rs".to_string(),
            "pub struct Widget;\n".to_string(),
        ));
        let (mentioned, mention_polls) = decoded_after_stop(mentions);

        assert!(
            named <= 1 && parent <= 1 && mentioned == 0,
            "a cancelled walk may finish at most the file it was decoding: {named} named, \
             {parent} `super` and {mentioned} mention-only files decoded after the stop, of \
             {IMPORTERS} each"
        );
        // After the stop, the walk returns at its next poll instead of
        // visiting the remaining candidates. A few fixed checkpoints on the
        // way out also poll, so the bound is a small constant, not one poll
        // per candidate.
        assert!(
            named_polls <= 4 && parent_polls <= 4 && mention_polls <= 4,
            "polls after the stop: {named_polls} named, {parent_polls} `super`, \
             {mention_polls} mention-only, of {IMPORTERS} candidates each"
        );
    }

    /// The module-name supplement exists for imports that do not spell the
    /// target declaration, such as a glob. Ordinary code can use the same
    /// common module word without creating an import edge, so those files must
    /// not be offered for expensive forward-edge verification.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#2315: It prevents ordinary terminal-name mentions from entering the module-import candidate set."
    )]
    fn module_import_candidates_exclude_ordinary_terminal_name_mentions() {
        let mut files = vec![
            (
                "src/lib.rs".to_string(),
                "pub mod service;\npub mod other;\npub mod direct;\npub mod glob;\npub mod namespace;\npub mod wrong;\n"
                    .to_string(),
            ),
            (
                "src/service.rs".to_string(),
                "pub mod child;\npub struct Widget;\n".to_string(),
            ),
            (
                "src/service/child.rs".to_string(),
                "use super::*;\npub fn take(_: Widget) {}\n".to_string(),
            ),
            (
                "src/other.rs".to_string(),
                "pub mod child;\npub mod service;\n".to_string(),
            ),
            (
                "src/other/child.rs".to_string(),
                "use super::*;\npub fn unrelated() {}\n".to_string(),
            ),
            (
                "src/other/service.rs".to_string(),
                "pub struct Other;\n".to_string(),
            ),
            (
                "src/wrong.rs".to_string(),
                "use crate::other::service::*;\nuse tree_sitter::Node;\npub fn unrelated(_: Node) {}\n"
                    .to_string(),
            ),
            (
                "src/direct.rs".to_string(),
                "use crate::service::Widget;\npub fn take(_: Widget) {}\n".to_string(),
            ),
            (
                "src/glob.rs".to_string(),
                "use crate::service::*;\npub fn take(_: Widget) {}\n".to_string(),
            ),
            (
                "src/namespace.rs".to_string(),
                "use crate::service as svc;\npub fn take(_: svc::Widget) {}\n".to_string(),
            ),
        ];
        for index in 0..32 {
            files.push((
                format!("src/bystander_{index}.rs"),
                format!("pub fn service() -> usize {{ {index} }}\n"),
            ));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect();
        let (_temp, analyzer) = project(&borrowed);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
            .expect("Cargo routes available for the fixture");
        let target_file = file(&analyzer, "src/service.rs");
        let target = identity_named(&walks, &target_file, "Widget");

        let candidates: BTreeSet<ProjectFile> = walks
            .importer_candidates_for(&target)
            .expect("uncancelled fixture importer candidates")
            .into_iter()
            .collect();
        assert_eq!(
            candidates,
            BTreeSet::from([
                target_file,
                file(&analyzer, "lib.rs"),
                file(&analyzer, "service/child.rs"),
                file(&analyzer, "direct.rs"),
                file(&analyzer, "glob.rs"),
                file(&analyzer, "namespace.rs"),
            ]),
            "ordinary code mentions of `service` are not import candidates"
        );

        let importers: BTreeSet<ProjectFile> = walks
            .edges_binding_identity(&target)
            .expect("uncancelled fixture binding-edge walk")
            .into_iter()
            .map(|edge| edge.importer)
            .collect();
        assert_eq!(
            importers,
            BTreeSet::from([
                file(&analyzer, "direct.rs"),
                file(&analyzer, "glob.rs"),
                file(&analyzer, "namespace.rs"),
                file(&analyzer, "service/child.rs"),
            ])
        );
    }

    /// The export-chain walk replaced a global worklist with recursion, so it
    /// owns the termination the worklist's `visited` set used to provide. Two
    /// modules that publish each other's name are a cycle; the walk must still
    /// return the declaration each name really reaches.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#549: The test prevents export-cycle traversal from losing its declared origin or failing to terminate."
    )]
    fn an_export_chain_cycle_terminates_and_keeps_the_declared_origin() {
        let (_temp, analyzer) = project(&[
            ("src/lib.rs", "pub mod alpha;\npub mod beta;\n"),
            (
                "src/alpha.rs",
                "pub struct Value;\npub use crate::beta::Echo;\n",
            ),
            (
                "src/beta.rs",
                "pub struct Echo;\npub use crate::alpha::Value;\n",
            ),
        ]);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
            .expect("Cargo routes available for the fixture");
        let alpha = file(&analyzer, "alpha.rs");
        let beta = file(&analyzer, "beta.rs");
        let alpha_module = walks.physical_root_of(&alpha).expect("alpha is analyzed");

        let bindings = walks
            .bindings_at(&alpha, &alpha_module)
            .expect("uncancelled export-chain walk");
        let echo = bindings
            .iter()
            .find(|binding| {
                binding.name == "Echo" && binding.namespace == RustSymbolNamespace::Type
            })
            .expect("alpha republishes Echo");
        assert_eq!(
            echo.origin.file, beta,
            "the re-exported name keeps beta's declaration as its origin: {bindings:?}"
        );
    }

    /// A module that republishes a name declared beside it -- `pub(crate) use`
    /// next to the `macro_rules!` it renames -- reaches itself through its own
    /// import edge, which is a cycle of length one. The visibility upgrade the
    /// republication exists to give must survive that.
    ///
    /// This pins the answer, not the mechanism: the guard that fails when the
    /// cycle handling is removed is
    /// `usages_rust_graph_test::rust_graph_tracks_bare_macro_invocations_through_structured_visibility`,
    /// demonstrated failing before the fixed-point iteration landed.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#549: It protects import-domain selection when a module republishes a neighboring declaration name."
    )]
    fn a_module_republishing_a_name_declared_beside_it_keeps_the_import_domain() {
        let (_temp, analyzer) = project(&[
            ("src/lib.rs", "#[macro_use]\npub mod defs;\npub mod user;\n"),
            (
                "src/defs.rs",
                "macro_rules! target { () => {}; }\npub(crate) use target;\n",
            ),
            ("src/user.rs", "use crate::defs::target;\n"),
        ]);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
            .expect("Cargo routes available for the fixture");
        let defs = file(&analyzer, "defs.rs");
        let defs_module = walks.physical_root_of(&defs).expect("defs is analyzed");

        let bindings = walks
            .bindings_at(&defs, &defs_module)
            .expect("uncancelled module-binding walk");
        let republished: Vec<_> = bindings
            .iter()
            .filter(|binding| {
                binding.name == "target" && binding.namespace == RustSymbolNamespace::Macro
            })
            .collect();
        assert!(
            republished
                .iter()
                .any(|binding| matches!(binding.domain, Domain::Crate(_))),
            "`pub(crate) use` must widen the macro past its own module: {bindings:?}"
        );
    }

    /// A deep re-export chain must not exhaust the stack. This is deliberately
    /// far deeper than a normal module tree: the explicit work queue must
    /// carry the ladder instead of consuming one Rust stack frame per link.
    ///
    /// The ladder is 512 modules deep but spans only four files. One file per
    /// link made certified fixture construction, not the walk, dominate the
    /// test and pushed it into the profile-wide nextest kill (#11761); the
    /// depth is what exercises the worklist.
    #[test]
    #[hardwon("#549: The test pins target preservation through a deep re-export ladder.")]
    fn an_export_chain_survives_a_deep_re_export_ladder() {
        const LINKS: usize = 512;
        let mut links = String::new();
        for index in 1..LINKS - 1 {
            if index + 1 == LINKS - 1 {
                links.push_str(&format!(
                    "pub mod link{index} {{ pub use crate::tail::Value; }}\n"
                ));
            } else {
                links.push_str(&format!(
                    "pub mod link{index} {{ pub use crate::links::link{}::Value; }}\n",
                    index + 1
                ));
            }
        }
        let files = [
            (
                "src/lib.rs",
                "pub mod link0;\npub mod links;\npub mod tail;\n",
            ),
            ("src/link0.rs", "pub use crate::links::link1::Value;\n"),
            ("src/links.rs", links.as_str()),
            ("src/tail.rs", "pub struct Value;\n"),
        ];
        let (_temp, analyzer) = project(&files);
        with_usage_read_frame(&analyzer, || {
            let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
                .expect("Cargo routes available for the fixture");
            let head = file(&analyzer, "link0.rs");
            let tail = file(&analyzer, "tail.rs");
            let head_module = walks.physical_root_of(&head).expect("link0 is analyzed");

            let bindings = walks
                .bindings_at(&head, &head_module)
                .expect("uncancelled deep export walk");
            let value = bindings
                .iter()
                .find(|binding| binding.name == "Value")
                .expect("the head of the ladder publishes Value");
            assert_eq!(
                value.origin.file, tail,
                "the whole ladder resolves to the one real declaration"
            );
            assert!(
                walks.recursion_computations() >= LINKS,
                "the walk must visit every link in the ladder: {} for {LINKS} links",
                walks.recursion_computations()
            );
            assert!(
                walks.recursion_computations() <= 8 * LINKS + 1,
                "the explicit worklist must visit each ladder key a bounded number of times: {} for {LINKS} links",
                walks.recursion_computations()
            );
            assert!(
                walks.import_binding_computations() <= (LINKS + 1) as u64,
                "the ladder must decode each import-bearing file at most once: {} for {LINKS} links",
                walks.import_binding_computations()
            );
            let classified = walks.queries().path_identity_computations();
            let _ = walks
                .bindings_at(&head, &head_module)
                .expect("repeated uncancelled deep export walk");
            assert_eq!(
                walks.queries().path_identity_computations(),
                classified,
                "repeating the fixed-point answer must not reclassify path identities"
            );
            assert!(
                classified <= (LINKS + 1) as u64,
                "the ladder must classify each file at most once: {classified} for {LINKS} links"
            );
        });
    }

    /// The alias search stops at the longest prefix that has any route and does
    /// not fall back to a shorter alias, matching what the v1 fixed point did.
    /// Choosing the prefix before filtering by domain is what keeps a private
    /// alias from shadowing the public one the source means.
    #[test]
    #[hardwon(
        "#549: It protects longest-prefix selection and prevents searching beyond the winning alias."
    )]
    fn the_longest_alias_prefix_wins_and_the_search_stops_there() {
        let (_temp, analyzer) = project(&[
            (
                "src/lib.rs",
                "pub mod outer;\npub mod real;\npub mod other;\n",
            ),
            ("src/real.rs", "pub mod inner;\n"),
            ("src/real/inner.rs", "pub struct Deep;\n"),
            ("src/other.rs", "pub struct Shallow;\n"),
            (
                "src/outer.rs",
                "pub use crate::real as routed;\npub use crate::real::inner as routed_inner;\n",
            ),
        ]);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
            .expect("Cargo routes available for the fixture");
        let outer = file(&analyzer, "outer.rs");
        let outer_module = walks.physical_root_of(&outer).expect("outer is analyzed");

        let one = walks
            .alias_routes_at(&outer_module.with_suffix(&["routed".to_string()]))
            .expect("uncancelled alias-route walk");
        let two = walks
            .alias_routes_at(&outer_module.with_suffix(&["routed_inner".to_string()]))
            .expect("uncancelled alias-route walk");
        assert!(!one.is_empty() && !two.is_empty(), "{one:?} {two:?}");

        // `routed_inner` is a one-component alias, so the longest prefix of
        // `routed_inner` is itself and the route lands on `real::inner`, never
        // on the shorter `routed` alias.
        let resolved = walks
            .resolve_segments(
                &outer,
                &outer_module.package(),
                &["routed_inner".to_string()],
            )
            .expect("uncancelled module-route walk");
        assert_eq!(
            resolved
                .iter()
                .map(|route| route.target_file.clone())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([file(&analyzer, "real.rs"), file(&analyzer, "real/inner.rs"),]),
            "the alias routes to `real::inner`, backed by the file whose \
             package it is and by the file that declares it: {resolved:?}"
        );
        assert!(
            !resolved
                .iter()
                .any(|route| route.target_module.components == ["real"]),
            "the shorter `routed` alias must not answer: {resolved:?}"
        );
    }

    /// A file edit applied through the real update path must change the next
    /// usage answer. Every walk here is memoized, so this is the guard that the
    /// memo retires with the analyzer: the first query is deliberately made
    /// before the edit so every cache the second query reads is already
    /// populated with the pre-edit answer.
    ///
    /// The edit also must not cost whole-workspace work, which is the other
    /// half of Milestone 3 and the `2ba5dda4` counter idiom.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#549: The test prevents a usage query from reusing stale import facts after a single-file edit."
    )]
    fn a_single_file_edit_is_reflected_by_the_next_usage_query() {
        let (temp, analyzer) = project(&[
            (
                "src/lib.rs",
                "pub mod service;\npub mod decoy;\npub mod consumer;\n",
            ),
            ("src/service.rs", "pub struct Widget;\n"),
            ("src/decoy.rs", "pub struct Widget;\n"),
            (
                "src/consumer.rs",
                "use crate::decoy::Widget;\npub fn take(_: Widget) {}\n",
            ),
        ]);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let service = file(&analyzer, "service.rs");
        let consumer = file(&analyzer, "consumer.rs");
        let widget_of = |analyzer: &RustAnalyzer| {
            analyzer
                .declarations(&service)
                .into_iter()
                .find(|declaration| declaration.identifier() == "Widget")
                .expect("Widget declaration")
        };

        let before_seeds = usage_binding_seeds(
            &analyzer,
            analyzer_scope.token(),
            &BTreeSet::from([widget_of(&analyzer)]),
        )
        .expect("uncancelled fixture binding seeds");
        let before = usage_importers(&analyzer, analyzer_scope.token(), &before_seeds)
            .expect("uncancelled fixture importer walk");
        assert!(
            !before.contains(&consumer),
            "before the edit the consumer imports the decoy: {before:?}"
        );

        consumer
            .write("use crate::service::Widget;\npub fn take(_: Widget) {}\n")
            .expect("rewrite the consumer");
        let updated = analyzer.update(&BTreeSet::from([consumer.clone()]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&updated);
        let updated_scope = AnalyzerQueryScope::new(&updated);
        updated.reset_full_declaration_scan_count_for_test();

        let after_seeds = usage_binding_seeds(
            &updated,
            updated_scope.token(),
            &BTreeSet::from([widget_of(&updated)]),
        )
        .expect("uncancelled updated binding seeds");
        let after = usage_importers(&updated, updated_scope.token(), &after_seeds)
            .expect("uncancelled updated importer walk");
        assert!(
            after.contains(&consumer),
            "the edited import must bind the target: {after:?}"
        );
        assert_eq!(
            updated.full_declaration_scan_count_for_test(),
            0,
            "answering after a single-file edit must not scan every declaration"
        );
        assert!(
            updated.rust_usage_facts_ready(),
            "a single-file edit must never surface a readiness state"
        );
        drop(temp);
    }

    /// The point of the redesign: a usage question is indexed lookups plus
    /// bounded walks, never a pass over every declaration in the workspace.
    /// The counter is the `2ba5dda4` structural-pin idiom.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#549: This issue regression prevents returning to a whole-workspace declaration scan for a usage query."
    )]
    fn a_usage_query_performs_no_whole_workspace_declaration_scan() {
        let (_temp, analyzer) = project(&[
            (
                "src/lib.rs",
                "pub mod service;\npub mod consumer;\npub mod unrelated;\n",
            ),
            ("src/service.rs", "pub struct Widget;\n"),
            (
                "src/consumer.rs",
                "use crate::service::Widget;\npub fn take(_: Widget) {}\n",
            ),
            ("src/unrelated.rs", "pub struct Gadget;\n"),
        ]);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let service = file(&analyzer, "service.rs");
        let target = analyzer
            .declarations(&service)
            .into_iter()
            .find(|declaration| declaration.identifier() == "Widget")
            .expect("Widget declaration");
        let roots = BTreeSet::from([target]);
        analyzer.reset_full_declaration_scan_count_for_test();

        let seeds = usage_binding_seeds(&analyzer, analyzer_scope.token(), &roots)
            .expect("uncancelled fixture binding seeds");
        let importers = usage_importers(&analyzer, analyzer_scope.token(), &seeds)
            .expect("uncancelled fixture importer walk");

        assert!(
            importers.contains(&file(&analyzer, "consumer.rs")),
            "the query still answers: {importers:?}"
        );
        assert_eq!(
            analyzer.full_declaration_scan_count_for_test(),
            0,
            "a usage query must not scan every declaration in the workspace"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2128: raw-identifier module routes must preserve glob re-export reachability"
    )]
    fn raw_identifier_glob_reexports_reach_the_consumer() {
        let (_temp, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"raw_reexport\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "mod consumer;\nmod types;\n"),
            (
                "src/types.rs",
                "mod declaration;\npub use declaration::*;\n",
            ),
            (
                "src/types/declaration.rs",
                "mod r#struct;\npub use r#struct::*;\n",
            ),
            ("src/types/declaration/struct.rs", "pub struct Thing;\n"),
            (
                "src/consumer.rs",
                "use crate::types::Thing;\npub fn take(_: Thing) {}\n",
            ),
        ]);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let target_file = file(&analyzer, "types/declaration/struct.rs");
        let consumer = file(&analyzer, "consumer.rs");
        let target = analyzer
            .declarations(&target_file)
            .into_iter()
            .find(|declaration| declaration.identifier() == "Thing")
            .expect("Thing declaration");
        let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
            .expect("Cargo routes available for the fixture");
        let identity = identity_named(&walks, &target_file, "Thing");
        let direct_edges = walks
            .edges_binding_identity(&identity)
            .expect("uncancelled fixture binding-edge walk");
        assert!(
            direct_edges
                .iter()
                .any(|edge| edge.importer.rel_path().ends_with("types/declaration.rs")),
            "raw-module glob edge: identity={identity:#?} edges={direct_edges:#?}"
        );
        let seeds =
            usage_binding_seeds(&analyzer, analyzer_scope.token(), &BTreeSet::from([target]))
                .expect("uncancelled fixture binding seeds");
        let importers = usage_importers(&analyzer, analyzer_scope.token(), &seeds)
            .expect("uncancelled fixture importer walk");
        assert!(
            importers.contains(&consumer),
            "raw-module glob importers: {importers:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3363: macro-use visibility must select the exact invocation target"
    )]
    fn macro_use_module_route_selects_the_exact_invocation_target() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "#[macro_use]\nmod macros;\nfn use_it() { m_macro!(); }\n",
            )
            .file("src/macros.rs", "macro_rules! m_macro { () => {} }\n")
            .build();
        let (_workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(fixture.root());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("fixture walks");
        let macro_file = file(&analyzer, "macros.rs");
        let invocation_file = file(&analyzer, "lib.rs");
        let target = analyzer
            .declarations(&macro_file)
            .into_iter()
            .find(|declaration| declaration.identifier() == "m_macro")
            .expect("macro declaration");
        let seeds =
            usage_binding_seeds(&analyzer, scope.token(), &BTreeSet::from([target.clone()]))
                .expect("fixture seeds");
        let source = std::fs::read_to_string(invocation_file.abs_path()).expect("fixture source");
        let byte = source.find("m_macro!()").expect("macro invocation");
        let candidates = walks
            .selected_macro_invocation_candidates_named(&seeds, &invocation_file, "m_macro", byte)
            .expect("fixture macro candidates");

        let RustMacroInvocationResolution::Exact(exact) =
            seeds.resolve_macro_invocation_targets(&candidates)
        else {
            panic!("macro_use route must select exactly: {candidates:#?}");
        };
        assert_eq!(exact.identity.file, target.source().clone());
        assert!(matches!(
            exact.route,
            RustMacroInvocationRoute::MacroUseModule { .. }
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15837: a cfg_attr that may add macro_use in the mounted file selected the macro as an exact target"
    )]
    fn possible_macro_use_module_route_never_selects_an_exact_target() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "mod macros;\nfn use_it() { m_macro!(); }\n")
            .file(
                "src/macros.rs",
                "#![cfg_attr(feature = \"x\", macro_use)]\nmacro_rules! m_macro { () => {} }\n",
            )
            .build();
        let (_workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(fixture.root());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("fixture walks");
        let macro_file = file(&analyzer, "macros.rs");
        let invocation_file = file(&analyzer, "lib.rs");
        let target = analyzer
            .declarations(&macro_file)
            .into_iter()
            .find(|declaration| declaration.identifier() == "m_macro")
            .expect("macro declaration");
        let seeds =
            usage_binding_seeds(&analyzer, scope.token(), &BTreeSet::from([target.clone()]))
                .expect("fixture seeds");
        let source = std::fs::read_to_string(invocation_file.abs_path()).expect("fixture source");
        let byte = source.find("m_macro!()").expect("macro invocation");
        let candidates = walks
            .selected_macro_invocation_candidates_named(&seeds, &invocation_file, "m_macro", byte)
            .expect("fixture macro candidates");

        // The possible import keeps the candidate in discovery, so the answer
        // is ambiguous rather than absent, and it is never exact.
        assert!(
            matches!(
                seeds.resolve_macro_invocation_targets(&candidates),
                RustMacroInvocationResolution::Ambiguous(_)
            ),
            "{candidates:#?}"
        );
    }

    #[test]
    #[hardwon("#15384: the import inventory must find raw identifiers through canonical spellings")]
    fn raw_identifier_import_inventory_finds_written_binding() {
        let (_fixture, analyzer) = project(&[
            ("src/lib.rs", "pub mod service; mod consumer;"),
            ("src/service.rs", "pub fn r#match() {}"),
            ("src/consumer.rs", "use crate::service::r#match;"),
        ]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
        let service = file(&analyzer, "service.rs");
        let consumer = file(&analyzer, "consumer.rs");
        let target = walks
            .queries()
            .identities_in_file_named(&service, "match")
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .0;
        let facts = walks.queries().facts_of(&consumer).unwrap().unwrap();
        assert_eq!(facts.import_targets[0].module_path, ["crate", "service"]);
        assert_eq!(
            facts.import_targets[0].imported_name.as_deref(),
            Some("match")
        );
        assert!(
            facts
                .identifier_occurrences
                .iter()
                .any(|occurrence| occurrence.identifier == "match")
        );
        assert!(
            !facts
                .identifier_occurrences
                .iter()
                .any(|occurrence| occurrence.identifier == "r#match")
        );
        assert_eq!(
            walks
                .queries()
                .files_importing_module_component("match")
                .unwrap(),
            std::slice::from_ref(&consumer),
        );
        assert_eq!(
            walks
                .edges_binding_identity(&target)
                .unwrap()
                .into_iter()
                .map(|edge| edge.importer)
                .collect::<Vec<_>>(),
            [consumer],
        );
    }

    #[test]
    #[hardwon(
        "#15384: terminal-name candidate admission must preserve alias paths and retained import forms"
    )]
    fn narrowed_importers_follow_aliases_and_written_binding_forms() {
        let (_fixture, analyzer) = project(&[
            (
                "src/lib.rs",
                "pub mod service; pub use crate::service as alias_mod; pub mod barrel; pub mod inherited; pub mod inner; pub use crate::inner::sub as alias_sub; mod consumer; mod grouped; mod namespace; mod recovered; mod ancestor;",
            ),
            ("src/service.rs", "pub struct Widget; pub struct Other;"),
            ("src/barrel.rs", "pub use crate::alias_mod::*;"),
            ("src/inherited.rs", "pub use crate::*;"),
            (
                "src/consumer.rs",
                "use crate::alias_mod::*; use crate::alias_mod as local_svc; use crate::service::Widget as Alias; use crate::service::Widget as _; fn take(_: Widget) {}",
            ),
            ("src/grouped.rs", "use crate::service::{self, Other};"),
            (
                "src/namespace.rs",
                "use crate::service::{self as svc}; use crate::inherited::alias_mod::*;",
            ),
            (
                "src/recovered.rs",
                "use crate::service::Widget; use crate::; fn broken( {",
            ),
            (
                "src/inner.rs",
                "pub mod sub { pub mod leaf { pub struct Leaf; } }",
            ),
            ("src/ancestor.rs", "use crate::alias_sub::leaf::*;"),
        ]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
        let target = identity_named(&walks, &file(&analyzer, "service.rs"), "Widget");
        let candidates = walks.importer_candidates_for(&target).unwrap();
        let sources = [
            "lib.rs",
            "service.rs",
            "barrel.rs",
            "consumer.rs",
            "grouped.rs",
            "namespace.rs",
            "recovered.rs",
            "inherited.rs",
        ];
        let mut files: Vec<_> = sources.iter().map(|name| file(&analyzer, name)).collect();
        files.sort();
        let edges = walks.edges_binding_identity(&target).unwrap();
        let expected: Vec<_> = files
            .iter()
            .flat_map(|candidate| {
                let forward = walks.forward_import_edges_of(candidate).unwrap();
                forward
                    .iter()
                    .filter(|edge| fixture_edge_binds(edge, &target))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(format!("{edges:?}"), format!("{expected:?}"));
        assert!(candidates.contains(&file(&analyzer, "grouped.rs")));
        for path in ["barrel.rs", "consumer.rs", "namespace.rs", "recovered.rs"] {
            let candidate = file(&analyzer, path);
            assert!(candidates.contains(&candidate), "{path}: {candidates:?}");
            assert!(
                edges.iter().any(|edge| edge.importer == candidate),
                "{path}: {edges:?}"
            );
        }
        let target = identity_named(&walks, &file(&analyzer, "inner.rs"), "Leaf");
        let ancestor = file(&analyzer, "ancestor.rs");
        assert!(
            walks
                .edges_binding_identity(&target)
                .unwrap()
                .iter()
                .any(|edge| edge.importer == ancestor)
        );
    }

    #[test]
    #[hardwon(
        "#15384: source paths with repeated super qualifiers require indexed candidates at every depth"
    )]
    fn narrowed_importers_find_repeated_super_globs() {
        let (_fixture, analyzer) = project(&[
            ("src/lib.rs", "pub mod service;"),
            (
                "src/service/mod.rs",
                "pub struct Widget; mod child; mod named; mod relative;",
            ),
            (
                "src/service/child/mod.rs",
                "mod consumer; mod barrel; mod third; mod inline { pub use super::super::*; }",
            ),
            (
                "src/service/child/consumer.rs",
                "use super::super::*; fn take(_: Widget) {}",
            ),
            (
                "src/service/named.rs",
                "use super as parent; fn take(_: parent::Widget) {}",
            ),
            ("src/service/relative.rs", "pub use self::super::*;"),
            ("src/service/child/barrel.rs", "pub use super::super::*;"),
            ("src/service/child/third/mod.rs", "mod fourth;"),
            (
                "src/service/child/third/fourth.rs",
                "pub use super::super::super::*;",
            ),
        ]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
        let target = identity_named(&walks, &file(&analyzer, "service/mod.rs"), "Widget");
        let edges = walks.edges_binding_identity(&target).unwrap();
        for path in [
            "service/named.rs",
            "service/relative.rs",
            "service/child/consumer.rs",
            "service/child/barrel.rs",
            "service/child/third/fourth.rs",
            "service/child/mod.rs",
        ] {
            let candidate = file(&analyzer, path);
            assert!(
                edges
                    .iter()
                    .any(|edge| edge.importer == candidate && fixture_edge_binds(edge, &target)),
                "{path}: {edges:?}"
            );
        }
    }

    #[test]
    #[hardwon("#15384: dependency namespace imports bind identities declared at a crate root")]
    fn narrowed_importers_keep_extern_crate_and_its_alias() {
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\", \"dep\"]\nresolver = \"2\"",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = { path = \"../dep\" }",
            ),
            (
                "dep/Cargo.toml",
                "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"",
            ),
            ("dep/src/lib.rs", "pub struct Widget;"),
            (
                "app/src/lib.rs",
                "extern crate dep; extern crate dep as d; mod consumer;",
            ),
            ("app/src/consumer.rs", "pub use crate::d::*;"),
        ]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
        let target = identity_named(&walks, &file(&analyzer, "dep/src/lib.rs"), "Widget");
        let edges = walks.edges_binding_identity(&target).unwrap();
        let app_root = file(&analyzer, "app/src/lib.rs");
        let consumer = file(&analyzer, "app/src/consumer.rs");
        for local in ["dep", "d"] {
            assert!(edges.iter().any(|edge| edge.importer == app_root
                && matches!(&edge.kind, brokk_bifrost_rust::rust_paths::RustImportEdgeKind::Namespace { local_name } if local_name == local)), "{edges:?}");
        }
        assert!(
            edges.iter().any(|edge| edge.importer == consumer),
            "{edges:?}"
        );
    }

    #[test]
    #[hardwon("#15384: unrelated bindings in a real importer must not trigger module resolutions")]
    fn narrowed_importers_resolve_only_relevant_bindings() {
        use brokk_bifrost_rust::graph_support::RustFactSource;

        let mut consumer = String::new();
        for ordinal in 0..40 {
            consumer.push_str(&format!("use crate::decoy::Unrelated{ordinal};\n"));
        }
        consumer.push_str("use crate::service::Widget;");
        let (_fixture, analyzer) = project(&[
            (
                "src/lib.rs",
                "pub mod service; pub mod decoy; mod consumer;",
            ),
            ("src/service.rs", "pub struct Widget;"),
            ("src/decoy.rs", "pub struct Decoy;"),
            ("src/consumer.rs", &consumer),
        ]);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
        let target = identity_named(&walks, &file(&analyzer, "service.rs"), "Widget");
        let before = analyzer.walk_caches().route_resolutions();
        let edges = walks.edges_binding_identity(&target).unwrap();
        let count = analyzer.walk_caches().route_resolutions() - before;
        eprintln!("filtered binding walk: {count} route resolutions for 41 imports");
        assert!(count <= 8, "{count} route resolutions");
        let consumer = file(&analyzer, "consumer.rs");
        let forward = walks.forward_import_edges_of(&consumer).unwrap();
        let expected: Vec<_> = forward
            .iter()
            .filter(|edge| fixture_edge_binds(edge, &target))
            .cloned()
            .collect();
        assert_eq!(format!("{edges:?}"), format!("{expected:?}"));
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].import_ordinal, 40);
    }

    fn fixture_edge_binds(
        edge: &brokk_bifrost_rust::rust_paths::RustImportEdge,
        identity: &RustSymbolIdentity,
    ) -> bool {
        use brokk_bifrost_rust::rust_paths::RustImportEdgeKind;
        edge.target_file == identity.file
            && edge.target_module == identity.module
            && match &edge.kind {
                RustImportEdgeKind::Named { imported_name, .. }
                | RustImportEdgeKind::Unnamed { imported_name } => imported_name == &identity.name,
                _ => true,
            }
    }

    #[test]
    #[hardwon(
        "#15384: ordinary matches mentions exhausted the retained query receipt when proving macro identity"
    )]
    fn detached_matches_uses_a_small_import_walk_receipt() {
        use crate::test_support::standard_macro_identity_at;
        use brokk_bifrost_analysis::analyzer::common::capture_query_cache_build;
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity;

        const CALL: &str = "pub fn test(x: u8) -> bool { matches!(x, 1) }";
        let mut sources = vec![
            (
                "Cargo.toml".to_owned(),
                "[workspace]\nmembers = [\"app\"]\nresolver = \"2\"".to_owned(),
            ),
            (
                "app/Cargo.toml".to_owned(),
                "[package]\nname = \"receipt-proof\"\nversion = \"0.1.0\"\nedition = \"2021\""
                    .to_owned(),
            ),
            (
                "app/src/lib.rs".to_owned(),
                format!("pub struct Unrelated;\n{CALL}\n"),
            ),
            (
                "loose/macros.rs".to_owned(),
                "#[macro_export]\nmacro_rules! matches { ($x:expr, $p:pat) => { false }; }"
                    .to_owned(),
            ),
        ];
        for index in 0..44 {
            sources[2]
                .1
                .push_str(&format!("mod code_{index}; mod calls_{index};\n"));
            sources.push((
                format!("app/src/code_{index}.rs"),
                format!("fn matches() {{}}\nfn other(x: Dummy) {{ let _ = x.matches(); }}\n{CALL}"),
            ));
            sources.push((
                format!("app/src/calls_{index}.rs"),
                format!("use crate::Unrelated;\n{CALL}"),
            ));
        }
        let borrowed: Vec<_> = sources
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect();
        let (_fixture, analyzer) = project(&borrowed);
        let root = file(&analyzer, "app/src/lib.rs");
        let detached = file(&analyzer, "loose/macros.rs");
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        let scope = AnalyzerQueryScope::new(&analyzer);
        let ((candidates, decoded, standard), receipt) =
            capture_query_cache_build(&analyzer, || {
                with_usage_read_frame(&analyzer, || {
                    let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
                    let target = walks
                        .queries()
                        .identities_in_file_named(&detached, "matches")
                        .unwrap()
                        .into_iter()
                        .find(|(identity, _)| identity.namespace == RustSymbolNamespace::Macro)
                        .unwrap()
                        .0;
                    let candidates = walks.importer_candidates_for(&target).unwrap();
                    assert!(walks.edges_binding_identity(&target).unwrap().is_empty());
                    let decoded = walks.import_binding_computations();
                    let source = &sources[2].1;
                    let standard = standard_macro_identity_at(
                        &analyzer,
                        &root,
                        source,
                        source.find("matches!").unwrap(),
                    );
                    (candidates, decoded, standard)
                })
            });
        assert_eq!(candidates, [detached]);
        assert!(decoded <= 2, "{decoded} decoded files");
        assert!(
            matches!(standard, StandardMacroIdentity::Standard { ref member, .. } if member == "matches"),
            "{standard:?}"
        );
        // The detached file is outside every Cargo target root, so proving the
        // item macro's root now reports the documented unrooted gap (#15563).
        assert!(
            !receipt.stable_reasons().is_empty()
                && receipt.stable_reasons().iter().all(|reason| matches!(
                    reason,
                    QueryReadIncomplete::RouteEvidenceGap(gap)
                        if matches!(gap.as_ref(), brokk_bifrost_core::analyzer::query_read_incomplete::RustRouteEvidenceGap::UnrootedReachability(path) if path.as_ref() == "loose/macros.rs")
                )),
            "{:?}",
            receipt.stable_reasons()
        );
        let bytes = receipt.retained_bytes();
        eprintln!("detached matches receipt: {bytes} bytes, {decoded} imports decoded");
        assert!(bytes <= 256 * 1024, "{bytes} retained receipt bytes");
    }

    #[test]
    fn a_candidate_importer_whose_import_resolves_elsewhere_is_rejected() {
        let (_temp, analyzer) = project(&[
            (
                "src/lib.rs",
                "pub mod service;\npub mod decoy;\npub mod consumer;\npub mod bystander;\npub mod impostor;\n",
            ),
            ("src/service.rs", "pub struct Widget;\n"),
            ("src/decoy.rs", "pub struct Widget;\n"),
            (
                "src/consumer.rs",
                "use crate::service::Widget;\npub fn take(_: Widget) {}\n",
            ),
            (
                "src/impostor.rs",
                "use crate::decoy::Widget;\npub fn take(_: Widget) {}\n",
            ),
            (
                "src/bystander.rs",
                "pub fn describe() -> &'static str { \"Widget\" }\npub struct Widget;\n",
            ),
        ]);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
            .expect("Cargo routes available for the fixture");
        let service = file(&analyzer, "service.rs");
        let consumer = file(&analyzer, "consumer.rs");
        let target = identity_named(&walks, &service, "Widget");

        let candidates = walks
            .importer_candidates_for(&target)
            .expect("uncancelled fixture importer candidates");
        assert!(candidates.contains(&file(&analyzer, "impostor.rs")));
        // #15384: an ordinary identifier occurrence cannot produce an import edge.
        assert!(!candidates.contains(&file(&analyzer, "bystander.rs")));

        let importers: BTreeSet<ProjectFile> = walks
            .edges_binding_identity(&target)
            .expect("uncancelled fixture binding-edge walk")
            .into_iter()
            .map(|edge| edge.importer)
            .collect();
        assert_eq!(
            importers,
            BTreeSet::from([consumer]),
            "only the import that resolves to the declaring module binds the target"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "bd33e1b59a9f: failed Rust include-fact reads were cached as successful empty import routes"
    )]
    fn failed_include_fact_read_does_not_cache_empty_routes() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "include!(\"generated.rs\");\n")
            .file("src/generated.rs", "pub fn generated() {}\n")
            .build();
        let (_workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(fixture.root());
        assert_eq!(analyzer.get_analyzed_files().len(), 2);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let includes = RustIncludeRoutes::new(&analyzer, scope.token()).unwrap();
        let generated = fixture.file("src/generated.rs");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .with_unreadable_rust_identifier_occurrences_for_test(|| {
            // Include verification hydrates the host's complete fact families;
            // a failed family read must not publish an empty include route.
            assert_eq!(
                includes.include_routes_for(&generated).unwrap_err(),
                RustCargoRouteError::Unavailable
            );
            assert_eq!(
                includes.all_included_files().unwrap_err(),
                RustCargoRouteError::Unavailable
            );
        });
        assert!(scope.store_error().is_some());
        let routes = includes.include_routes_for(&generated).unwrap();
        assert!(
            routes
                .iter()
                .any(|route| route.root_file == fixture.file("src/lib.rs")),
            "{routes:?}"
        );
        assert_eq!(includes.all_included_files().unwrap(), vec![generated]);
    }

    #[test]
    fn walk_results_are_memoized_per_generation_and_retire_with_the_analyzer() {
        let (_temp, analyzer) = project(&[
            ("src/lib.rs", "pub mod service;\n"),
            ("src/service.rs", "pub struct Widget;\n"),
        ]);
        let first = with_usage_read_frame(&analyzer, || {
            let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
                .expect("Cargo routes available for the fixture");
            let first = walks.files_in_module_package("service");
            let second = RustUsageWalks::new(&analyzer, analyzer_scope.token())
                .expect("Cargo routes available for the fixture")
                .files_in_module_package("service");
            assert!(
                Walked::ptr_eq(&first, &second),
                "a second walker in the same generation must hit the cache"
            );
            // Both the file whose package IS the module and the file that
            // declares `mod service;` back it, which is what `RustModuleFiles`
            // held in its two maps.
            assert_eq!(
                first.as_slice(),
                vec![file(&analyzer, "lib.rs"), file(&analyzer, "service.rs")].as_slice(),
                "files were {first:?}"
            );

            first
        });

        let updated = analyzer.update_all();
        crate::analyzer::rust::test_support::prepare_rust_for_test(&updated);
        let after = with_usage_read_frame(&updated, || {
            let updated_scope = AnalyzerQueryScope::new(&updated);
            RustUsageWalks::new(&updated, updated_scope.token())
                .expect("Cargo routes available after update")
                .files_in_module_package("service")
        });
        assert!(
            !Walked::ptr_eq(&first, &after),
            "a generation bump must not serve the previous generation's entry"
        );
        assert_eq!(*after, *first, "the answer itself is unchanged");
    }

    #[test]
    #[hardwon("#15442: point and file-wide routes agree on raw names and indirect globs")]
    fn point_routes_preserve_raw_imports_and_indirect_globs() {
        use brokk_bifrost_rust::rust_paths::RustReferenceNamespace::Value;

        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"indirect_routes\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod m; pub use crate::m as renamed; mod consumer; mod raw;",
            ),
            (
                "src/m.rs",
                "pub mod mid; pub fn ordinary() {} pub fn r#type() {}",
            ),
            ("src/m/mid.rs", "pub mod leaf;"),
            (
                "src/m/mid/leaf.rs",
                "use super::super::*; pub fn run() { ordinary(); }",
            ),
            (
                "src/consumer.rs",
                "use crate::renamed::*; pub fn run() { ordinary(); }",
            ),
            (
                "src/raw.rs",
                "use crate::m::r#type; use crate::m::r#type as alias; pub fn run() { r#type(); alias(); }",
            ),
        ]);
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let target = file(&analyzer, "src/m.rs");
            let raw = file(&analyzer, "src/raw.rs");
            let raw_imports = walks.queries().import_bindings_of(&raw).unwrap();
            assert_eq!(
                raw_imports
                    .iter()
                    .map(|binding| (
                        binding.local_name.named(),
                        binding.path.last().map(String::as_str)
                    ))
                    .collect::<Vec<_>>(),
                [(Some("type"), Some("type")), (Some("alias"), Some("type"))]
            );
            assert!(
                walks
                    .queries()
                    .files_importing_module_component("type")
                    .unwrap()
                    .contains(&raw),
                "the structured import inventory uses the canonical spelling"
            );
            let identities = walks
                .queries()
                .identities_in_file_named(&target, "type")
                .unwrap();
            assert!(
                identities
                    .iter()
                    .any(|(identity, _)| identity.name == "type")
            );
            for (path, cases) in [
                (
                    "src/raw.rs",
                    &[("type", true), ("r#type", false), ("alias", true)][..],
                ),
                ("src/consumer.rs", &[("ordinary", true)][..]),
                ("src/m/mid/leaf.rs", &[("ordinary", true)][..]),
            ] {
                let source_file = file(&analyzer, path);
                let source = std::fs::read_to_string(source_file.abs_path()).unwrap();
                let byte = source.find("fn run").unwrap();
                let module = walks
                    .queries()
                    .module_at_byte(&source_file, byte)
                    .unwrap()
                    .unwrap();
                let full = walks.origin_routes_of(&source_file).unwrap();
                for &(name, has_routes) in cases {
                    let expected = full.get(name).map_or(&[][..], Vec::as_slice);
                    let projected = walks
                        .origin_routes_for_point(
                            &source_file,
                            &module,
                            byte,
                            &[name],
                            Value,
                            |_| true,
                        )
                        .unwrap();
                    assert_eq!(
                        format!("{projected:?}"),
                        format!("{expected:?}"),
                        "{path}: {name}"
                    );
                    assert_eq!(expected.is_empty(), !has_routes, "{path}: {name}");
                    assert!(
                        expected.iter().all(|route| route.origin.file == target),
                        "{path}: {expected:?}"
                    );
                    assert_eq!(
                        walks
                            .has_any_origin_route_for_first_segment(&source_file, name)
                            .unwrap(),
                        !expected.is_empty(),
                        "{path}: {name}"
                    );
                }
            }
        });
    }

    #[test]
    #[hardwon("#15442: projected declaration lookup keeps all cfg alternatives of one identity")]
    fn projected_glob_preserves_order_of_duplicate_cfg_declarations() {
        use brokk_bifrost_rust::rust_paths::RustReferenceNamespace::Value;

        const SOURCE: &str = "mod source; pub use crate::source::*; pub fn run() { same(); }";
        let (_fixture, analyzer) = project(&[
            ("src/lib.rs", SOURCE),
            (
                "src/source.rs",
                r#"
#[cfg(feature = "left")] pub fn same() {}
#[cfg(not(feature = "left"))] pub(crate) fn same() {}
pub fn unrelated() {}
mod nested { pub fn same() {} }
"#,
            ),
        ]);
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let file = file(&analyzer, "src/lib.rs");
            let byte = SOURCE.find("same()").unwrap();
            let module = walks
                .queries()
                .module_at_byte(&file, byte)
                .unwrap()
                .unwrap();
            let full = walks.origin_routes_of(&file).unwrap();
            let expected = &full["same"];
            assert_eq!(expected.len(), 2, "{expected:?}");
            assert_eq!(expected[0].origin, expected[1].origin);
            assert_ne!(expected[0].domain, expected[1].domain);
            let actual = walks
                .origin_routes_for_point(&file, &module, byte, &["same"], Value, |_| true)
                .unwrap();
            assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
        });
    }

    #[test]
    #[hardwon("#15442: point routes expanded unrelated imports and whole globbed export cycles")]
    fn point_origin_routes_project_the_export_cycle() {
        use brokk_bifrost_rust::rust_paths::RustReferenceNamespace::{
            Any, Macro, PathPrefix, Type, Value,
        };

        const SOURCE: &str = r#"
mod origin;
mod barrel;
mod noise;
use crate::origin as source;
use source::*;
use crate::origin::Renamed as Alias;
use crate::origin::Marker as _;
use crate::barrel::*;
use crate::noise::Decoy;
#[cfg(feature = "left")] use crate::origin::target as guarded;
#[cfg(not(feature = "left"))] use crate::noise::decoy_0 as guarded;
#[cfg(any())] use crate::origin::target as inactive;
mod use_parent {
    use super::*;
    pub fn child() { target(); }
}
pub fn query() { target(); let _ = source::target; }
"#;
        let barrel = "pub use crate::origin::target; pub use crate::origin::r#type; pub use crate::origin::*; pub use crate::noise::*;";
        let origin = "#[macro_export] macro_rules! check { () => { () }; } pub use crate::barrel::*; pub fn target() {} pub struct Renamed; pub trait Marker {} pub fn r#type() {}";
        let noise = (0..128)
            .map(|n| format!("pub fn decoy_{n}() {{}}\n"))
            .collect::<String>()
            + "pub struct Decoy;";
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"point-routes\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", SOURCE),
            ("src/barrel.rs", barrel),
            ("src/origin.rs", origin),
            ("src/noise.rs", &noise),
        ]);
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("routes");
            let file = file(&analyzer, "src/lib.rs");
            let byte = SOURCE.find("fn query").unwrap();
            let module = walks
                .queries()
                .module_at_byte(&file, byte)
                .unwrap()
                .unwrap();
            let no_routes = walks
                .origin_routes_for_point(
                    &file,
                    &module,
                    byte,
                    &["not_imported", "target"],
                    Value,
                    |_| true,
                )
                .unwrap();
            assert!(no_routes.is_empty());
            assert_eq!(walks.import_target_binding_visits(), 0);
            let point = walks
                .origin_routes_for_point(&file, &module, byte, &["target"], Value, |_| true)
                .unwrap();
            assert!(!point.is_empty());
            assert!(
                walks.import_target_binding_visits() < 32,
                "reading target must not expand 128 unrelated glob bindings"
            );
            let mut results = Vec::new();
            for (path, namespace, byte) in [
                (&["source", "target"][..], Value, byte),
                (&["Alias"][..], Type, byte),
                (&["target"][..], Value, byte),
                (&["target"][..], Value, SOURCE.find("fn child").unwrap()),
                (&["check"][..], Macro, byte),
                (&["guarded"][..], Value, byte),
                (&["inactive"][..], Value, byte),
                (&["Marker"][..], Any, byte),
                (&["r#type"][..], Value, byte),
                (&["type"][..], Value, byte),
                (&["source"][..], PathPrefix, byte),
            ] {
                let module = walks
                    .queries()
                    .module_at_byte(&file, byte)
                    .unwrap()
                    .unwrap();
                let point = walks
                    .origin_routes_for_point(&file, &module, byte, path, namespace, |_| true)
                    .unwrap();
                if path == ["guarded"] {
                    let origins = point
                        .iter()
                        .map(|route| route.origin.name.as_str())
                        .collect::<BTreeSet<_>>();
                    assert_eq!(origins, BTreeSet::from(["decoy_0", "target"]));
                }
                results.push((path, namespace, byte, module, point));
            }
            let point_visits = walks.import_target_binding_visits();
            let full = walks.origin_routes_of(&file).unwrap();
            assert!(walks.import_target_binding_visits() >= point_visits + 128);
            assert!(
                !results[0].4.is_empty(),
                "namespace alias must resolve its member"
            );
            assert!(
                !results[1].4.is_empty(),
                "renamed import must bind the written local name"
            );
            assert!(
                !results[2].4.is_empty(),
                "glob cycle must reach a real declaration"
            );
            for (path, namespace, byte, module, point) in results {
                let mut expected = full
                    .get(path[0])
                    .into_iter()
                    .flatten()
                    .filter(|route| {
                        route.importer_module == module
                            && route.extent.contains(byte)
                            && route.namespace.accepts(namespace)
                            && path
                                .iter()
                                .copied()
                                .eq(route.path.iter().map(String::as_str))
                    })
                    .map(|route| format!("{route:?}"))
                    .collect::<Vec<_>>();
                let mut actual = point
                    .iter()
                    .map(|route| format!("{route:?}"))
                    .collect::<Vec<_>>();
                expected.sort();
                actual.sort();
                assert_eq!(actual, expected, "{path:?} at {byte}");
            }
        });
    }

    #[test]
    #[hardwon(
        "#15442: the bare fallback must see file-wide imports outside the point's extent or namespace"
    )]
    fn first_segment_fallback_guard_preserves_the_file_wide_bucket() {
        use brokk_bifrost_rust::rust_paths::RustReferenceNamespace::{Type, Value};

        const SOURCE: &str = r#"
mod target;
pub fn other() {
    use crate::target::value as renamed;
    use crate::target as alias;
    use crate::target::*;
}
pub fn query() {}
"#;
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"fallback\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("src/lib.rs", SOURCE),
            ("src/target.rs", "pub fn value() {} pub struct Item;"),
        ]);
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let file = file(&analyzer, "src/lib.rs");
            let byte = SOURCE.find("fn query").unwrap();
            let module = walks
                .queries()
                .module_at_byte(&file, byte)
                .unwrap()
                .unwrap();
            let no_import = walks
                .origin_routes_for_point(&file, &module, byte, &["unwrap"], Value, |_| true)
                .unwrap();
            assert!(no_import.is_empty());
            assert_eq!(
                walks.import_target_binding_visits(),
                0,
                "ordinary points skip out-of-extent imports"
            );
            let full = walks.origin_routes_of(&file).unwrap();
            for (name, namespace) in [
                ("renamed", Type),
                ("renamed", Value),
                ("alias", Value),
                ("Item", Value),
                ("absent", Value),
            ] {
                let expected = name != "absent";
                assert_eq!(
                    full.get(name).is_some_and(|routes| !routes.is_empty()),
                    expected,
                    "{name}"
                );
                assert_eq!(
                    walks
                        .has_any_origin_route_for_first_segment(&file, name)
                        .unwrap(),
                    expected,
                    "{name}"
                );
                assert!(
                    walks
                        .origin_routes_for_point(&file, &module, byte, &[name], namespace, |_| true)
                        .unwrap()
                        .is_empty()
                );
            }
        });
    }

    #[test]
    #[hardwon("#15442: a point skips unrelated import failures and preserves relevant ones")]
    fn point_origin_routes_keep_only_relevant_import_failures() {
        use brokk_bifrost_rust::rust_paths::RustReferenceNamespace::Macro;

        for (import, relevant) in [
            ("use crate::child::Other;", false),
            ("use crate::child::*;", true),
        ] {
            let source = format!(r#"mod child; {import} pub fn query() {{ format!("value"); }}"#);
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname='gaps'\nversion='0.1.0'\nedition='2021'\n",
                ),
                ("src/lib.rs", &source),
                ("src/child.rs", "pub struct Other;"),
            ]);
            let caller = file(&analyzer, "src/lib.rs");
            let child = file(&analyzer, "src/child.rs");
            let byte = source.find("format!").unwrap();
            crate::analyzer::rust::test_support::with_unavailable_declaration_facts(
                child.clone(),
                || {
                    with_usage_read_frame(&analyzer, || {
                        let point_scope =
                            AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                        let walks = RustUsageWalks::new(&analyzer, point_scope.token()).unwrap();
                        let module = walks
                            .queries()
                            .module_at_byte(&caller, byte)
                            .unwrap()
                            .unwrap();
                        let point = walks.origin_routes_for_point(
                            &caller,
                            &module,
                            byte,
                            &["format"],
                            Macro,
                            |_| true,
                        );
                        let reason = QueryReadIncomplete::StructureUnavailable(child.clone());
                        if relevant {
                            assert!(matches!(point, Err(RustCargoRouteError::Unavailable)));
                            assert!(point_scope.captured_read_incompleteness().contains(&reason));
                        } else {
                            assert!(point.unwrap().is_empty());
                            assert_eq!(walks.import_target_binding_visits(), 0);
                            assert!(!point_scope.captured_read_incompleteness().contains(&reason));
                        }
                        drop(walks);
                        drop(point_scope);

                        let full_scope =
                            AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                        let full = RustUsageWalks::new(&analyzer, full_scope.token()).unwrap();
                        assert!(matches!(
                            full.origin_routes_of(&caller),
                            Err(RustCargoRouteError::Unavailable)
                        ));
                        assert!(full_scope.captured_read_incompleteness().contains(&reason));
                    });
                },
            );
        }
    }

    #[test]
    #[hardwon(
        "#15442: projected glob reads cannot certify absence across a renamed or changed target"
    )]
    fn projected_glob_reads_follow_selected_target_changes() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_rust::rust_paths::RustReferenceNamespace::Value;

        const MANIFEST: &str = "[package]\nname='glob-currency'\nversion='0.1.0'\nedition='2021'\n";
        const SOURCE: &str = "mod child; use crate::child::*; pub fn query() {}";
        let (_fixture, base) = project(&[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", SOURCE),
            ("src/child.rs", "pub fn before() {}"),
        ]);
        let query = |analyzer: &RustAnalyzer, name| {
            let caller = file(analyzer, "src/lib.rs");
            let byte = SOURCE.find("fn query").unwrap();
            let scope = AnalyzerQueryScope::new(analyzer);
            with_usage_read_frame(analyzer, || {
                let walks = RustUsageWalks::new(analyzer, scope.token()).unwrap();
                let module = walks
                    .queries()
                    .module_at_byte(&caller, byte)
                    .unwrap()
                    .unwrap();
                QueryReadReceipt::capture(analyzer, || {
                    walks
                        .origin_routes_for_point(&caller, &module, byte, &[name], Value, |_| true)
                        .map(|routes| {
                            routes
                                .into_iter()
                                .map(|route| route.origin)
                                .collect::<Vec<_>>()
                        })
                })
            })
        };
        let (first, reads) = query(&base, "before");
        assert_eq!(first.unwrap().len(), 1);
        let (warm, warm_reads) = query(&base, "before");
        assert_eq!(warm.unwrap().len(), 1);
        assert_eq!(warm_reads.digest(), reads.digest());

        let child = file(&base, "src/child.rs");
        let changed = "#[cfg(any())] pub fn before() {} pub fn renamed() {}";
        std::fs::write(child.abs_path(), changed).unwrap();
        // A saved change is observed by a new session over the file; the
        // request clone keeps the snapshot it indexed.
        let root = base.project().root().to_path_buf();
        let selected = crate::analyzer::rust::test_support::certified_analyzer(&root).1;
        let (changed_answer, changed_reads) = query(&selected, "before");
        // An unavailable selected projection is also a valid refusal, but an
        // unchanged complete answer and receipt would reuse the disk evidence.
        assert!(changed_answer.is_err() || changed_reads.digest() != reads.digest());

        std::fs::write(child.abs_path(), "pub fn renamed() {}").unwrap();
        let updated = crate::analyzer::rust::test_support::certified_analyzer(&root).1;
        assert!(query(&updated, "before").0.unwrap().is_empty());
        assert_eq!(query(&updated, "renamed").0.unwrap().len(), 1);
    }

    #[test]
    #[hardwon("#15442: an annotated glob target still supplies its authored declarations")]
    fn projected_glob_preserves_authored_bindings_in_annotated_modules() {
        use brokk_bifrost_rust::rust_paths::RustReferenceNamespace::Value;
        const SOURCE: &str = "mod child; use crate::child::*; pub fn query() { visible(); }";
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname='annotated'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", SOURCE),
            (
                "src/child.rs",
                "#[derive(Clone)] pub struct Item; #[test] fn smoke() {} macro_rules! make { () => {} } make!(); pub fn visible() {}",
            ),
        ]);
        let caller = file(&analyzer, "src/lib.rs");
        let scope = AnalyzerQueryScope::new(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).unwrap();
            let byte = SOURCE.find("visible()").unwrap();
            let module = walks
                .queries()
                .module_at_byte(&caller, byte)
                .unwrap()
                .unwrap();
            let point = walks
                .origin_routes_for_point(&caller, &module, byte, &["visible"], Value, |_| true)
                .unwrap();
            let full = walks.origin_routes_of(&caller).unwrap();
            assert_eq!(point.len(), 1);
            assert_eq!(format!("{point:?}"), format!("{:?}", full["visible"]));
        });
    }

    #[test]
    fn a_cyclic_module_graph_costs_a_bounded_number_of_recursions() {
        const MODULES: usize = 24;
        const NEIGHBOURS: usize = 4;
        let (_temp, analyzer) = cyclic_project(MODULES, NEIGHBOURS);
        with_usage_read_frame(&analyzer, || {
            let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
                .expect("Cargo routes available for the fixture");
            let head = file(&analyzer, "m0.rs");
            let head_module = walks.physical_root_of(&head).expect("m0 is analyzed");

            let bindings = walks
                .bindings_at(&head, &head_module)
                .expect("uncancelled cyclic walk");

            // The cycle must still answer, and answer with the real declarations:
            // `m0` publishes its own `Item0` and the four names it re-exports,
            // each keeping the module that declares it as its origin.
            let published: BTreeSet<(String, String)> = bindings
                .iter()
                .map(|binding| {
                    (
                        binding.name.clone(),
                        binding
                            .origin
                            .file
                            .rel_path()
                            .to_string_lossy()
                            .replace('\\', "/"),
                    )
                })
                .collect();
            assert_eq!(
                published,
                (0..=NEIGHBOURS)
                    .map(|index| (format!("Item{index}"), format!("src/m{index}.rs")))
                    .collect::<BTreeSet<_>>(),
                "the cycle must resolve every re-exported name to its declaration"
            );
            assert!(
                walks.recursion_computations() <= 16 * MODULES,
                "a cyclic module graph must cost a bounded number of recursions, \
             not one per path through the cycle: {} for {MODULES} modules",
                walks.recursion_computations()
            );
            assert!(
                walks.import_binding_computations() <= (MODULES + 1) as u64,
                "cyclic fixed-point rounds must decode each import-bearing file once: {} for {MODULES} modules",
                walks.import_binding_computations()
            );
        });
    }

    #[hardwon("#11799: the Rust usage walk re-read Cargo.toml for every non-rooted path segment")]
    #[test]
    fn the_walk_reads_each_manifest_directory_once_not_once_per_segment() {
        const MODULES: usize = 8;
        const STD_IMPORTS: [&str; 10] = [
            "std::collections::HashMap",
            "std::collections::HashSet",
            "std::collections::BTreeMap",
            "std::collections::BTreeSet",
            "std::collections::VecDeque",
            "std::fmt::Debug",
            "std::fmt::Display",
            "std::sync::Arc",
            "std::sync::Mutex",
            "std::path::PathBuf",
        ];
        let mut lib = String::new();
        for index in 0..MODULES {
            lib.push_str(&format!("pub mod m{index};\n"));
        }
        let mut files: Vec<(String, String)> = vec![("src/lib.rs".to_string(), lib)];
        for index in 0..MODULES {
            let mut body = format!(
                "pub use crate::m{}::*;\npub struct Item{index};\n",
                (index + 1) % MODULES
            );
            for import in STD_IMPORTS {
                body.push_str(&format!("use {import};\n"));
            }
            files.push((format!("src/m{index}.rs"), body));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(rel, body)| (rel.as_str(), body.as_str()))
            .collect();
        let (_temp, analyzer) = project(&borrowed);
        with_usage_read_frame(&analyzer, || {
            let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
                .expect("Cargo routes available for the fixture");
            let root = file(&analyzer, "m0.rs").root().to_path_buf();

            let before = brokk_bifrost_rust::crate_naming::manifest_probes(&root);
            for index in 0..MODULES {
                walks
                    .origin_routes_of(&file(&analyzer, &format!("m{index}.rs")))
                    .expect("uncancelled walk");
            }
            let probes = brokk_bifrost_rust::crate_naming::manifest_probes(&root) - before;

            // The fixture has two manifest directories to ask about, `src` and
            // the root, and the owner's caches remember each answer. A walk that
            // built its own caches per path segment probed on every one of the
            // MODULES * STD_IMPORTS.len() imports instead.
            assert!(
                probes <= 2,
                "{probes} manifest probes for {} imports: the walk must read the \
             owner's manifest source, memoized per directory",
                MODULES * STD_IMPORTS.len()
            );
        });
    }

    #[test]
    fn a_cancelled_walk_stops_promptly_and_memoizes_nothing() {
        let (_temp, analyzer) = cyclic_project(8, 3);
        let analyzer_scope = AnalyzerQueryScope::new(&analyzer);
        let head = file(&analyzer, "m0.rs");

        let complete = {
            let walks = RustUsageWalks::new(&analyzer, analyzer_scope.token())
                .expect("Cargo routes available for the fixture");
            let module = walks.physical_root_of(&head).expect("m0 is analyzed");
            walks
                .bindings_at(&head, &module)
                .expect("uncancelled cyclic walk")
                .iter()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert!(
            complete.iter().any(|binding| binding.name == "Item1"),
            "the uncancelled answer carries the re-exported names: {complete:?}"
        );

        let updated = analyzer.update_all();
        crate::analyzer::rust::test_support::prepare_rust_for_test(&updated);
        let updated_scope = AnalyzerQueryScope::new(&updated);
        // Warm the Cargo routes in this query scope: the constructor's own
        // cancellation point is not what this test is about, and a cold build
        // there would stop the walker before it ever walked. The route memo
        // lives in the open scope and is returned without polling keep_going.
        let module = RustUsageWalks::new(&updated, updated_scope.token())
            .expect("Cargo routes available after update")
            .physical_root_of(&head)
            .expect("m0 is analyzed");
        let keep_going = || false;
        let walks = RustUsageWalks::new_while(&updated, updated_scope.token(), &keep_going)
            .expect("routes build before the poll");
        assert_eq!(
            walks.bindings_at(&head, &module).unwrap_err(),
            RustCargoRouteError::Cancelled,
            "a cancelled walk must report cancellation, not a truncated success"
        );
        assert_eq!(
            walks.recursion_computations(),
            1,
            "a cancelled walk must stop after the frame it was already inside"
        );
        let after = RustUsageWalks::new(&updated, updated_scope.token())
            .expect("Cargo routes available after update");
        assert_eq!(
            after
                .bindings_at(&head, &module)
                .expect("uncancelled walk after cancellation")
                .as_slice(),
            complete.as_slice(),
            "a cancelled walk must not memoize its truncated answer"
        );
    }

    fn resolve_segments_vec(
        walks: &RustUsageWalks<'_>,
        importing_file: &ProjectFile,
        importing_module: &str,
        segments: &[&str],
    ) -> Vec<brokk_bifrost_rust::usage::RustResolvedModuleRoute> {
        let owned: Vec<String> = segments.iter().map(|s| (*s).to_owned()).collect();
        walks
            .resolve_segments(importing_file, importing_module, &owned)
            .expect("uncancelled resolve_segments")
    }

    #[test]
    #[hardwon(
        "#14196: 2021 extern prelude direct resolution in deeply nested a::b::c::d must stay O(1) per (module, crate) with zero synthetic ancestor probes"
    )]
    fn extern_prelude_direct_resolution_in_deep_module_avoids_ancestor_probe_storm() {
        let (_temp, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = \"1.0\"\n",
            ),
            ("src/lib.rs", "extern crate alloc;\npub mod a;\n"),
            ("src/a/mod.rs", "pub mod b;\n"),
            ("src/a/b/mod.rs", "pub mod c;\n"),
            ("src/a/b/c/mod.rs", "pub mod d;\n"),
            (
                "src/a/b/c/d.rs",
                "use std::collections::HashMap;\nuse alloc::vec::Vec;\nuse dep::Item;\n",
            ),
        ]);
        let deep = file(&analyzer, "src/a/b/c/d.rs");
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("complete routes");
            let module = walks
                .physical_root_of(&deep)
                .expect("d.rs analyzed")
                .package();
            let before = walks.recursion_computations();

            for path in [
                &["std", "collections", "HashMap"][..],
                &["std", "sync", "Arc"][..],
                &["std", "io", "Read"][..],
                &["std", "fmt", "Debug"][..],
                &["std", "path", "PathBuf"][..],
                &["std", "vec", "Vec"][..],
            ] {
                assert!(resolve_segments_vec(&walks, &deep, &module, path).is_empty());
            }
            let after_std = walks.recursion_computations() - before;
            assert_eq!(
                after_std, 1,
                "six distinct std::... paths in a::b::c::d must compute alias_routes only once (for a::b::c::d::std), got {after_std}"
            );

            // Unrenamed `extern crate alloc;` at crate root is NOT a shadowing alias.
            for path in [
                &["alloc", "vec", "Vec"][..],
                &["alloc", "string", "String"][..],
                &["alloc", "boxed", "Box"][..],
            ] {
                assert!(resolve_segments_vec(&walks, &deep, &module, path).is_empty());
            }
            let after_alloc = walks.recursion_computations() - before;
            assert_eq!(
                after_alloc, 2,
                "unrenamed `extern crate alloc;` must keep fast path enabled (1 computation for a::b::c::d::alloc), got {after_alloc}"
            );

            for path in [
                &["dep", "Item"][..],
                &["dep", "sub", "Thing"][..],
                &["dep", "other", "Alpha"][..],
                &["dep", "deep", "nested", "Beta"][..],
            ] {
                assert!(resolve_segments_vec(&walks, &deep, &module, path).is_empty());
            }
            let total = walks.recursion_computations() - before;
            assert_eq!(
                total, 3,
                "four distinct declared-dep paths in a::b::c::d must add only one alias_routes computation (for a::b::c::d::dep), got total {total}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14196: 2021 local mod dep, local use alias as dep, and local mod std shadow extern prelude inside sub"
    )]
    fn extern_prelude_fast_path_respects_local_module_and_alias_shadowing() {
        let (_temp, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = \"1.0\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod other;\npub mod local_mod_dep;\npub mod local_alias_dep;\npub mod local_mod_std;\n",
            ),
            ("src/other.rs", "pub struct FromOther;\n"),
            (
                "src/local_mod_dep.rs",
                "pub mod dep { pub struct FromLocal; }\nuse dep::FromLocal;\n",
            ),
            (
                "src/local_alias_dep.rs",
                "use crate::other as dep;\nuse dep::FromOther;\n",
            ),
            (
                "src/local_mod_std.rs",
                "pub mod std { pub struct FromLocal; }\nuse std::FromLocal;\n",
            ),
        ]);
        let other_file = file(&analyzer, "src/other.rs");
        let local_mod_dep = file(&analyzer, "src/local_mod_dep.rs");
        let local_alias_dep = file(&analyzer, "src/local_alias_dep.rs");
        let local_mod_std = file(&analyzer, "src/local_mod_std.rs");

        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("complete routes");

            // Case 2: local `mod dep` shadows extern `dep`.
            let m_dep = walks.physical_root_of(&local_mod_dep).unwrap().package();
            let routes = resolve_segments_vec(&walks, &local_mod_dep, &m_dep, &["dep"]);
            assert!(
                routes.iter().any(|r| r.target_file == local_mod_dep
                    && r.target_module.package().ends_with(".local_mod_dep.dep")),
                "local mod dep must shadow extern dep: {routes:?}"
            );

            // Case 3: local `use crate::other as dep;` shadows extern `dep`.
            let m_alias = walks.physical_root_of(&local_alias_dep).unwrap().package();
            let routes = resolve_segments_vec(&walks, &local_alias_dep, &m_alias, &["dep"]);
            assert!(
                routes.iter().any(|r| r.target_file == other_file),
                "local `use crate::other as dep` must shadow extern dep: {routes:?}"
            );

            // Case 4: local `mod std` shadows `std`.
            let m_std = walks.physical_root_of(&local_mod_std).unwrap().package();
            let routes = resolve_segments_vec(&walks, &local_mod_std, &m_std, &["std"]);
            assert!(
                routes.iter().any(|r| r.target_file == local_mod_std
                    && r.target_module.package().ends_with(".local_mod_std.std")),
                "local mod std must shadow std: {routes:?}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14196: in Rust 2021, an ancestor `use crate::other as dep;` does NOT shadow extern `dep` in outer::inner"
    )]
    fn extern_prelude_beats_ancestor_use_alias_in_2021() {
        let (_temp, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = \"1.0\"\n",
            ),
            ("src/lib.rs", "pub mod other;\npub mod outer;\n"),
            ("src/other.rs", "pub struct FromOther;\n"),
            (
                "src/outer/mod.rs",
                "use crate::other as dep;\npub mod inner;\n",
            ),
            ("src/outer/inner.rs", "use dep::FromDep;\n"),
        ]);
        let inner = file(&analyzer, "src/outer/inner.rs");
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("complete routes");
            let m_inner = walks.physical_root_of(&inner).unwrap().package();
            let routes = resolve_segments_vec(&walks, &inner, &m_inner, &["dep"]);
            assert!(
                routes.is_empty(),
                "2021 ancestor `use crate::other as dep;` in outer must NOT shadow extern `dep` in outer::inner: {routes:?}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14196: 2021 local glob `use crate::other::*;` in sub must not be bypassed by extern prelude fast path"
    )]
    fn extern_prelude_fast_path_does_not_bypass_local_glob() {
        let (_temp, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = \"1.0\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod target;\npub mod other;\npub mod sub;\n",
            ),
            ("src/target.rs", "pub struct FromGlob;\n"),
            ("src/other.rs", "pub use crate::target as dep;\n"),
            ("src/sub.rs", "use crate::other::*;\nuse dep::FromGlob;\n"),
        ]);
        let target = file(&analyzer, "src/target.rs");
        let sub = file(&analyzer, "src/sub.rs");
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("complete routes");
            let m_sub = walks.physical_root_of(&sub).unwrap().package();
            let routes = resolve_segments_vec(&walks, &sub, &m_sub, &["dep"]);
            assert!(
                routes.iter().any(|r| r.target_file == target),
                "local glob importing alias `dep` must not be bypassed: {routes:?}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14196: crate-root `extern crate other as dep;` shadows declared `--extern dep` in 2021 submodules"
    )]
    fn crate_root_extern_crate_alias_disables_extern_prelude_fast_path() {
        let (_temp, analyzer) = project(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\", \"other\"]\nresolver = \"2\"\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = \"1.0\"\nself_dep = \"1.0\"\nother = { path = \"../other\" }\n",
            ),
            // Inline `mod inline_first` starts at byte 0 so this also verifies
            // crate-root alias detection does not depend on `module_at_byte(root, 0)`.
            (
                "app/src/lib.rs",
                "pub mod inline_first { use dep::FromOther; use self_dep::FromSelf; }\nextern crate other as dep;\nextern crate self as self_dep;\npub struct FromSelf;\npub mod sub;\n",
            ),
            (
                "app/src/sub.rs",
                "use dep::FromOther;\nuse self_dep::FromSelf;\n",
            ),
            (
                "other/Cargo.toml",
                "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("other/src/lib.rs", "pub struct FromOther;\n"),
        ]);
        let app_lib = file(&analyzer, "app/src/lib.rs");
        let sub = file(&analyzer, "app/src/sub.rs");
        let other_lib = file(&analyzer, "other/src/lib.rs");
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("complete routes");
            let m_sub = walks.physical_root_of(&sub).unwrap().package();
            let routes = resolve_segments_vec(&walks, &sub, &m_sub, &["dep"]);
            assert!(
                routes.iter().any(|r| r.target_file == other_lib),
                "crate-root `extern crate other as dep;` must disable fast path and resolve to `other`: {routes:?}"
            );
            let self_routes = resolve_segments_vec(&walks, &sub, &m_sub, &["self_dep"]);
            assert!(
                self_routes.iter().any(|r| r.target_file == app_lib),
                "crate-root `extern crate self as self_dep;` must disable fast path and resolve to own crate root: {self_routes:?}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14196: Rust 2015 edition preserves crate-root-anchored module and extern-crate resolution inside submodules"
    )]
    fn edition_2015_disables_extern_prelude_fast_path() {
        let (_temp, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2015\"\n[dependencies]\ndep = \"1.0\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod other;\nuse other as dep;\npub mod sub;\n",
            ),
            ("src/other.rs", "pub struct FromRoot;\n"),
            ("src/sub.rs", "use dep::FromRoot;\n"),
        ]);
        let other = file(&analyzer, "src/other.rs");
        let sub = file(&analyzer, "src/sub.rs");
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("complete routes");
            let m_sub = walks.physical_root_of(&sub).unwrap().package();
            let routes = resolve_segments_vec(&walks, &sub, &m_sub, &["dep"]);
            assert!(
                routes.iter().any(|r| r.target_file == other),
                "Rust 2015 must disable extern-prelude fast path and preserve crate-root resolution: {routes:?}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14196: 2021 workspace dependency facade re-export resolves via resolve_external_facade_segments on the fast path with O(1) alias_routes"
    )]
    fn extern_prelude_fast_path_resolves_workspace_dependency_facade_reexport() {
        let (_temp, analyzer) = project(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\", \"dep\"]\nresolver = \"2\"\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = { path = \"../dep\" }\n",
            ),
            ("app/src/lib.rs", "pub mod a;\n"),
            ("app/src/a/mod.rs", "pub mod b;\n"),
            ("app/src/a/b/mod.rs", "pub mod c;\n"),
            ("app/src/a/b/c/mod.rs", "pub mod d;\n"),
            ("app/src/a/b/c/d.rs", "use dep::facade_mod::Item;\n"),
            (
                "dep/Cargo.toml",
                "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("dep/src/lib.rs", "mod inner;\npub use inner::facade_mod;\n"),
            ("dep/src/inner/mod.rs", "pub mod facade_mod;\n"),
            ("dep/src/inner/facade_mod.rs", "pub struct Item;\n"),
        ]);
        let deep = file(&analyzer, "app/src/a/b/c/d.rs");
        let facade_file = file(&analyzer, "dep/src/inner/facade_mod.rs");
        with_usage_read_frame(&analyzer, || {
            let scope = AnalyzerQueryScope::new(&analyzer);
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("complete routes");
            let module = walks.physical_root_of(&deep).unwrap().package();
            let before = walks.recursion_computations();
            let routes = resolve_segments_vec(&walks, &deep, &module, &["dep", "facade_mod"]);
            let computes = walks.recursion_computations() - before;
            assert!(
                routes.iter().any(|r| r.target_file == facade_file),
                "workspace dependency facade re-export must resolve to dep/src/inner/facade_mod.rs: {routes:?}"
            );
            assert_eq!(
                computes, 1,
                "facade resolution on fast path must compute alias_routes only once (for a::b::c::d::dep), got {computes}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14196: detached files and incomplete own-unit routes fail closed to owner_candidates"
    )]
    fn detached_and_incomplete_routes_fail_closed_off_extern_prelude_fast_path() {
        // Detached file (no Cargo.toml): ancestor alias `use crate::other as std;`
        // must still be reached via owner_candidates because edition is unknown.
        let (_detached_temp, detached_analyzer) = project(&[
            ("src/lib.rs", "pub mod other;\npub mod outer;\n"),
            ("src/other.rs", "pub struct FromOther;\n"),
            (
                "src/outer/mod.rs",
                "use crate::other as std;\npub mod inner;\n",
            ),
            ("src/outer/inner.rs", "use std::FromOther;\n"),
        ]);
        let detached_inner = file(&detached_analyzer, "src/outer/inner.rs");
        let detached_other = file(&detached_analyzer, "src/other.rs");
        with_usage_read_frame(&detached_analyzer, || {
            let scope = AnalyzerQueryScope::new(&detached_analyzer);
            let walks = RustUsageWalks::new(&detached_analyzer, scope.token()).expect("walks");
            let m_inner = walks.physical_root_of(&detached_inner).unwrap().package();
            let routes = resolve_segments_vec(&walks, &detached_inner, &m_inner, &["std"]);
            assert!(
                routes.iter().any(|r| r.target_file == detached_other),
                "detached file with unknown edition must fail closed to owner_candidates: {routes:?}"
            );
        });

        // Incomplete own-unit routes (UncertifiedProject has uncertified listing,
        // so routes.is_complete() is false): must fail closed to owner_candidates.
        let temp = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir_all(temp.path().join("src/outer")).unwrap();
        std::fs::write(
            temp.path().join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = \"1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            temp.path().join("src/lib.rs"),
            "pub mod other;\npub mod outer;\n",
        )
        .unwrap();
        std::fs::write(temp.path().join("src/other.rs"), "pub struct FromOther;\n").unwrap();
        std::fs::write(
            temp.path().join("src/outer/mod.rs"),
            "use crate::other as dep;\npub mod inner;\n",
        )
        .unwrap();
        std::fs::write(
            temp.path().join("src/outer/inner.rs"),
            "use dep::FromOther;\n",
        )
        .unwrap();
        let uncertified = std::sync::Arc::new(UncertifiedProject(TestProject::new(
            temp.path().to_path_buf(),
            Language::Rust,
        )));
        let incomplete_analyzer = RustAnalyzer::new(uncertified);
        crate::analyzer::rust::test_support::attempt_rust_for_test(&incomplete_analyzer);
        let inc_inner = file(&incomplete_analyzer, "src/outer/inner.rs");
        let inc_other = file(&incomplete_analyzer, "src/other.rs");
        with_usage_read_frame(&incomplete_analyzer, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&incomplete_analyzer);
            let walks = RustUsageWalks::new(&incomplete_analyzer, scope.token()).expect("walks");
            let m_inner = walks.physical_root_of(&inc_inner).unwrap().package();
            let routes = resolve_segments_vec(&walks, &inc_inner, &m_inner, &["dep"]);
            assert!(
                routes.iter().any(|r| r.target_file == inc_other),
                "incomplete own-unit routes must fail closed to owner_candidates: {routes:?}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14196: textual macro-scope candidate filtering must prune trapped and unreachable crate-local macros while keeping every rustc-reachable path"
    )]
    fn textual_macro_scope_escape_classification_and_visibility_filter() {
        // Case 1: Inline trapped `mod shadow { macro_rules! matches! {} pub fn f() { matches!(...); } }`
        // in a detached file is pruned even when `routes.is_complete() == false`
        // and even when the site crate has a dynamic `include!`.
        {
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                )
                .file(
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .file(
                    "app/src/lib.rs",
                    "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/gen.rs\"));\n\
                     pub fn site(x: u8) -> bool { matches!(x, 1) }\n",
                )
                .file("app/src/gen.rs", "pub fn generated() {}\n")
                .file(
                    "loose/trapped.rs",
                    "mod shadow {\n\
                         macro_rules! matches { ($($tokens:tt)*) => { false }; }\n\
                         pub fn f(x: u8) -> bool { matches!(x, 1) }\n\
                     }\n",
                )
                .build();
            let analyzer = RustAnalyzer::new(std::sync::Arc::new(UncertifiedProject(
                TestProject::new(fixture.root(), Language::Rust),
            )));
            crate::analyzer::rust::test_support::attempt_rust_for_test(&analyzer);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let trapped_file = file(&analyzer, "loose/trapped.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                assert!(
                    !walks.file_routes(&app_lib).is_complete(),
                    "UncertifiedProject must yield incomplete site routes"
                );
                assert!(walks.macro_visibility_roots(&app_lib).is_none());
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                assert_eq!(
                    *walks.macro_escape_kind(&decls[0]).expect("escape kind"),
                    MacroEscapeKind::TrappedInDeclaringFile
                );
                assert!(
                    !walks
                        .macro_declaration_may_be_visible_from(&app_lib, None, &decls[0])
                        .expect("visibility"),
                    "trapped macro must be pruned even with incomplete routes and dynamic include!"
                );
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(&trapped_file, None, &decls[0])
                        .expect("same-file visibility"),
                    "same-file site always keeps the declaration"
                );
                let byte = std::fs::read_to_string(app_lib.abs_path())
                    .unwrap()
                    .find("matches!(x, 1)")
                    .unwrap();
                assert!(
                    walks
                        .macro_use_invocation_candidates_named(&app_lib, "matches", byte)
                        .expect("macro_use candidates")
                        .is_empty(),
                    "macro_use_invocation_candidates_named must skip trapped declarations"
                );
            });
        }

        // Case 2: Inline `mod shadow { macro_rules! m! {} mod nested { mod external; } }`
        // is NOT TrappedInDeclaringFile; nested out-of-line `external.rs` inherits `m!`.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "mod shadow {\n\
                         macro_rules! m { () => { 1 }; }\n\
                         pub mod nested { pub mod external; }\n\
                     }\n\
                     pub mod unrelated;\n",
                ),
                (
                    "src/shadow/nested/external.rs",
                    "pub fn h() -> i32 { m!() }\n",
                ),
                ("src/unrelated.rs", "pub fn u() {}\n"),
            ]);
            let external = file(&analyzer, "src/shadow/nested/external.rs");
            let unrelated = file(&analyzer, "src/unrelated.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("m").expect("decls");
                assert_eq!(decls.len(), 1);
                assert_eq!(
                    *walks.macro_escape_kind(&decls[0]).expect("escape kind"),
                    MacroEscapeKind::CrateLocal {
                        may_reexport_via_use: false
                    }
                );
                let ext_roots = walks.macro_visibility_roots(&external);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &external,
                            ext_roots.as_deref(),
                            &decls[0]
                        )
                        .expect("external visibility")
                );
                let unrelated_roots = walks.macro_visibility_roots(&unrelated);
                assert!(
                    !walks
                        .macro_declaration_may_be_visible_from(
                            &unrelated,
                            unrelated_roots.as_deref(),
                            &decls[0]
                        )
                        .expect("unrelated visibility")
                );
            });
        }

        // Case 3: Inline `#[macro_use] mod inner { macro_rules! m! {} }` followed by `mod child;`
        // is NOT trapped and is visible in `child.rs`.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "#[macro_use]\n\
                     mod inner { macro_rules! m { () => { 1 }; } }\n\
                     pub mod child;\n",
                ),
                ("src/child.rs", "pub fn h() -> i32 { m!() }\n"),
            ]);
            let child = file(&analyzer, "src/child.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("m").expect("decls");
                assert_eq!(decls.len(), 1);
                assert_eq!(
                    *walks.macro_escape_kind(&decls[0]).expect("escape kind"),
                    MacroEscapeKind::CrateLocal {
                        may_reexport_via_use: false
                    }
                );
                let roots = walks.macro_visibility_roots(&child);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(&child, roots.as_deref(), &decls[0])
                        .expect("child visibility")
                );
            });
        }

        // Case 4: Inline `mod inner { macro_rules! m! {} pub(crate) use m; }` is NOT trapped;
        // visible in sibling `user.rs`, pruned from a different crate (even a dependent crate: rustc E0364).
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"liba\", \"app\"]\n",
                ),
                (
                    "liba/Cargo.toml",
                    "[package]\nname = \"liba\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "liba/src/lib.rs",
                    "mod inner { macro_rules! m { () => { 1 }; } pub(crate) use m; }\n\
                     pub mod user;\n",
                ),
                (
                    "liba/src/user.rs",
                    "pub fn h() -> i32 { crate::inner::m!() }\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                     [dependencies]\nliba = { path = \"../liba\" }\n",
                ),
                ("app/src/lib.rs", "pub fn other() {}\n"),
            ]);
            let user = file(&analyzer, "liba/src/user.rs");
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("m").expect("decls");
                assert_eq!(decls.len(), 1);
                assert_eq!(
                    *walks.macro_escape_kind(&decls[0]).expect("escape kind"),
                    MacroEscapeKind::CrateLocal {
                        may_reexport_via_use: true
                    }
                );
                let user_roots = walks.macro_visibility_roots(&user);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &user,
                            user_roots.as_deref(),
                            &decls[0]
                        )
                        .expect("same-crate visibility")
                );
                let app_roots = walks.macro_visibility_roots(&app_lib);
                assert!(
                    !walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            app_roots.as_deref(),
                            &decls[0]
                        )
                        .expect("cross-crate visibility"),
                    "non-#[macro_export] macro_rules! cannot cross crate boundary even along a dependency edge (rustc E0364)"
                );
            });
        }

        // Case 5: Top-level `macro_rules! matches!` in `#[macro_use] mod macros;` is visible
        // in sibling `user.rs` via `macro_visible_ranges_of`, and pruned from an unrelated crate.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"liba\", \"other\"]\n",
                ),
                (
                    "liba/Cargo.toml",
                    "[package]\nname = \"liba\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "liba/src/lib.rs",
                    "#[macro_use]\nmod macros;\npub mod user;\n",
                ),
                (
                    "liba/src/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
                (
                    "liba/src/user.rs",
                    "pub fn h(x: u8) -> bool { matches!(x, 1) }\n",
                ),
                (
                    "other/Cargo.toml",
                    "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "other/src/lib.rs",
                    "pub fn plain(x: u8) -> bool { matches!(x, 1) }\n",
                ),
            ]);
            let user = file(&analyzer, "liba/src/user.rs");
            let other = file(&analyzer, "other/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                assert_eq!(
                    *walks.macro_escape_kind(&decls[0]).expect("escape kind"),
                    MacroEscapeKind::CrateLocal {
                        may_reexport_via_use: false
                    }
                );
                let user_roots = walks.macro_visibility_roots(&user);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &user,
                            user_roots.as_deref(),
                            &decls[0]
                        )
                        .expect("sibling visibility")
                );
                let other_roots = walks.macro_visibility_roots(&other);
                assert!(
                    !walks
                        .macro_declaration_may_be_visible_from(
                            &other,
                            other_roots.as_deref(),
                            &decls[0]
                        )
                        .expect("other crate visibility")
                );
            });
        }

        // Case 6: Parent-to-child `mod` inheritance (`lib.rs` defines `macro_rules! matches!`
        // before `mod child;`) is visible in `child.rs`.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\npub mod child;\n",
                ),
                (
                    "src/child.rs",
                    "pub fn h(x: u8) -> bool { matches!(x, 1) }\n",
                ),
            ]);
            let child = file(&analyzer, "src/child.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                let roots = walks.macro_visibility_roots(&child);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(&child, roots.as_deref(), &decls[0])
                        .expect("child visibility")
                );
            });
        }

        // Case 7 (`#[cfg_attr(all(), macro_export)]`), Case 8 (`#[proc_macro]`),
        // and Case 10 (`mod outer { #[macro_use] mod inner { macro_rules! m! {} } }`),
        // plus rustc-verified edge cases (inner `#![macro_use]`, `#![cfg_attr(all(), macro_use)]`,
        // `include!` inside a fn body, macro inside a fn body, multi-range cfg export).
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "#[cfg_attr(all(), macro_export)]\n\
                     macro_rules! cfg_exported { () => {}; }\n\
                     #[proc_macro]\n\
                     pub fn proc_mac() {}\n\
                     mod outer {\n\
                         #[macro_use]\n\
                         mod inner { macro_rules! nested_trapped { () => {}; } }\n\
                     }\n\
                     mod inner_attr_escape {\n\
                         #![macro_use]\n\
                         macro_rules! escaped_by_inner_attr { () => {}; }\n\
                     }\n\
                     mod inner_cfg_attr_escape {\n\
                         #![cfg_attr(all(), macro_use)]\n\
                         macro_rules! escaped_by_inner_cfg_attr { () => {}; }\n\
                     }\n\
                     mod fn_include_escape {\n\
                         macro_rules! escaped_by_fn_include { () => { 1 }; }\n\
                         pub fn f() -> i32 { include!(\"part.rs\") }\n\
                     }\n\
                     pub fn fn_local_trap() {\n\
                         macro_rules! trapped_in_fn { () => { 1 }; }\n\
                         let _ = trapped_in_fn!();\n\
                     }\n\
                     #[cfg(unix)]\n\
                     mod multi_cfg {\n\
                         macro_rules! multi_range { () => {}; }\n\
                     }\n\
                     #[cfg(windows)]\n\
                     #[macro_export]\n\
                     macro_rules! multi_range { () => {}; }\n\
                     #[my_proc_attr]\n\
                     mod transformed_mod {\n\
                         macro_rules! proc_attr_ancestor { () => {}; }\n\
                     }\n",
                ),
                ("src/part.rs", "escaped_by_fn_include!()\n"),
            ]);
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let kind_of = |name: &str| {
                    let decls = walks.macro_declarations_named(name).expect("decls");
                    assert!(
                        !decls.is_empty(),
                        "expected at least one declaration named {name}"
                    );
                    decls
                        .iter()
                        .map(|d| *walks.macro_escape_kind(d).expect("kind"))
                        .collect::<Vec<_>>()
                };
                assert_eq!(
                    kind_of("cfg_exported"),
                    vec![MacroEscapeKind::MayExportCrossCrate]
                );
                assert_eq!(
                    kind_of("proc_mac"),
                    vec![MacroEscapeKind::MayExportCrossCrate]
                );
                assert_eq!(
                    kind_of("nested_trapped"),
                    vec![MacroEscapeKind::TrappedInDeclaringFile]
                );
                assert!(
                    kind_of("escaped_by_inner_attr")
                        .iter()
                        .all(|k| !matches!(k, MacroEscapeKind::TrappedInDeclaringFile)),
                    "inner #![macro_use] escapes inline mod"
                );
                assert!(
                    kind_of("escaped_by_inner_cfg_attr")
                        .iter()
                        .all(|k| !matches!(k, MacroEscapeKind::TrappedInDeclaringFile)),
                    "inner #![cfg_attr(..., macro_use)] escapes inline mod"
                );
                assert!(
                    kind_of("escaped_by_fn_include")
                        .iter()
                        .all(|k| !matches!(k, MacroEscapeKind::TrappedInDeclaringFile)),
                    "include! inside a fn body inside inline mod escapes to the included file"
                );
                // Function-local `macro_rules!` is trapped if registered as a macro declaration.
                for d in walks
                    .macro_declarations_named("trapped_in_fn")
                    .expect("decls")
                {
                    assert_eq!(
                        *walks.macro_escape_kind(&d).expect("kind"),
                        MacroEscapeKind::TrappedInDeclaringFile
                    );
                }
                assert!(
                    kind_of("multi_range").contains(&MacroEscapeKind::MayExportCrossCrate),
                    "#[macro_export] arm must classify as MayExportCrossCrate"
                );
                assert_eq!(
                    kind_of("proc_attr_ancestor"),
                    vec![MacroEscapeKind::MayExportCrossCrate],
                    "an expandable attribute on an ancestor mod can add #[macro_export]"
                );
            });
        }

        // Regression for review P1: an aliased include macro (or any non-self
        // macro invocation, or a self-call before the definition, or a self-call
        // whose arguments contain a nested `!`) inside a trapping module must
        // disqualify Tier 1.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "use std::include as inc;\n\
                     mod aliased_inc {\n\
                         macro_rules! m_alias { () => { 1 }; }\n\
                         pub fn f() -> i32 { crate::inc!(\"part.rs\") }\n\
                     }\n\
                     mod call_before_def {\n\
                         pub fn f() -> i32 { m_before!() }\n\
                         macro_rules! m_before { () => { 1 }; }\n\
                     }\n\
                     mod nested_bang_arg {\n\
                         macro_rules! m_nested { ($x:expr) => { $x }; }\n\
                         pub fn f() -> i32 { m_nested!(crate::inc!(\"part.rs\")) }\n\
                     }\n",
                ),
                ("src/part.rs", "m_alias!()\n"),
            ]);
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                for name in ["m_alias", "m_before", "m_nested"] {
                    let decls = walks.macro_declarations_named(name).expect("decls");
                    assert_eq!(decls.len(), 1, "expected declaration `{name}`");
                    assert_ne!(
                        *walks.macro_escape_kind(&decls[0]).expect("escape kind"),
                        MacroEscapeKind::TrappedInDeclaringFile,
                        "`{name}` must not be classified as TrappedInDeclaringFile"
                    );
                }
            });
        }

        // Case 9: `include!("macros.rs")` splicing top-level `macro_rules! matches!` is NOT pruned.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "include!(\"macros.rs\");\npub fn h(x: u8) -> bool { matches!(x, 1) }\n",
                ),
                (
                    "src/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
            ]);
            let lib = file(&analyzer, "src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                let roots = walks.macro_visibility_roots(&lib);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(&lib, roots.as_deref(), &decls[0])
                        .expect("include! visibility")
                );
            });
        }

        // Re-export via parent file after an earlier `mod other;` (`pub mod other;
        // #[macro_use] mod macros; pub(crate) use m;`): `other.rs` reaches `m` via
        // `crate::m!()` even though `other.rs` is not in `macro_visible_ranges_of(m)`
        // and `macros.rs` has no `use`.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"liba\", \"other_crate\"]\n",
                ),
                (
                    "liba/Cargo.toml",
                    "[package]\nname = \"liba\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "liba/src/lib.rs",
                    "pub mod other;\n#[macro_use]\nmod macros;\npub(crate) use m;\n",
                ),
                ("liba/src/macros.rs", "macro_rules! m { () => { 42 }; }\n"),
                ("liba/src/other.rs", "pub fn f() -> i32 { crate::m!() }\n"),
                (
                    "other_crate/Cargo.toml",
                    "[package]\nname = \"other_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                ("other_crate/src/lib.rs", "pub fn g() {}\n"),
            ]);
            let other = file(&analyzer, "liba/src/other.rs");
            let other_crate = file(&analyzer, "other_crate/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("m").expect("decls");
                assert_eq!(decls.len(), 1);
                let other_roots = walks.macro_visibility_roots(&other);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &other,
                            other_roots.as_deref(),
                            &decls[0]
                        )
                        .expect("same-crate parent re-export visibility"),
                    "parent file with #[macro_use] mod + pub(crate) use keeps macro visible in same crate"
                );
                let unrelated_roots = walks.macro_visibility_roots(&other_crate);
                assert!(
                    !walks
                        .macro_declaration_may_be_visible_from(
                            &other_crate,
                            unrelated_roots.as_deref(),
                            &decls[0]
                        )
                        .expect("other-crate visibility"),
                    "parent-reexported non-#[macro_export] macro is still pruned from another crate"
                );
            });
        }
    }

    #[test]
    #[hardwon(
        "#14196: Tier 2 loose-file pruning must fail closed for #[path] #[macro_use] mod, literal/dynamic include!, incomplete routes, and site-crate macro bodies containing mod"
    )]
    fn tier2_loose_file_negative_controls_and_macro_mod_soundness() {
        // Negative (a): `#[path = "../../loose/macros.rs"] #[macro_use] mod m;` keeps `loose/macros.rs`
        // AND `macro_visible_ranges_of` sees `app/src/lib.rs` via `module_declarations_targeting`.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "app/src/lib.rs",
                    "#[path = \"../../loose/macros.rs\"]\n\
                     #[macro_use]\n\
                     mod m;\n\
                     pub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                ),
                (
                    "loose/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
            ]);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                let visible = walks.macro_visible_ranges_of(&decls[0]).expect("visible");
                assert!(
                    visible.keys().any(|s| s.file == app_lib),
                    "macro_visible_ranges_of must follow #[path] #[macro_use] mod edges"
                );
                let roots = walks.macro_visibility_roots(&app_lib);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            roots.as_deref(),
                            &decls[0]
                        )
                        .expect("visibility")
                );
            });
        }

        // Negative (b): literal `include!("../../loose/macros.rs")` keeps `loose/macros.rs`.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "app/src/lib.rs",
                    "include!(\"../../loose/macros.rs\");\n\
                     pub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                ),
                (
                    "loose/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
            ]);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                let roots = walks.macro_visibility_roots(&app_lib);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            roots.as_deref(),
                            &decls[0]
                        )
                        .expect("visibility")
                );
            });
        }

        // Negative (c): non-literal `include!` keeps `loose/macros.rs`.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "app/src/lib.rs",
                    "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../loose/macros.rs\"));\n\
                     pub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                ),
                (
                    "loose/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
            ]);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                let roots = walks.macro_visibility_roots(&app_lib);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            roots.as_deref(),
                            &decls[0]
                        )
                        .expect("visibility")
                );
            });
        }

        // Negative (d): incomplete site routes keep `loose/macros.rs`.
        // Note: a plain `mod missing;` on a certified listing stays complete
        // because the certified listing proves `src/missing.rs` and
        // `src/missing/mod.rs` do not exist; an uncertified listing (or an
        // outside-workspace target in Cargo.toml) makes site routes incomplete.
        {
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                )
                .file(
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .file(
                    "app/src/lib.rs",
                    "mod missing;\npub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                )
                .file(
                    "loose/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                )
                .build();
            let analyzer = RustAnalyzer::new(std::sync::Arc::new(UncertifiedProject(
                TestProject::new(fixture.root(), Language::Rust),
            )));
            crate::analyzer::rust::test_support::attempt_rust_for_test(&analyzer);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                assert!(
                    !walks.file_routes(&app_lib).is_complete(),
                    "uncertified listing must make site routes incomplete"
                );
                let roots = walks.macro_visibility_roots(&app_lib);
                assert!(roots.is_none());
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            roots.as_deref(),
                            &decls[0]
                        )
                        .expect("visibility")
                );
            });
        }

        // Also check incomplete site routes on a certified project with an
        // outside-workspace Cargo `[lib]` target (`[lib] path = "../../../unavailable.rs"`).
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                     [lib]\npath = \"../../../unavailable.rs\"\n",
                ),
                (
                    "app/src/lib.rs",
                    "mod missing;\npub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                ),
                (
                    "loose/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
            ]);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                assert!(
                    !walks.file_routes(&app_lib).is_complete(),
                    "outside-workspace target must make site routes incomplete"
                );
                let roots = walks.macro_visibility_roots(&app_lib);
                assert!(roots.is_none());
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            roots.as_deref(),
                            &decls[0]
                        )
                        .expect("visibility")
                );
            });
        }

        // Soundness check (Condition 4): `macro_rules! pull { () => { #[path = "../../loose/macros.rs"] #[macro_use] mod m; } } pull!();`
        // Existing Cargo routes remain complete for `app`, so Tier 2 must detect the `mod` token
        // inside the site crate's macro body and fail closed (keep `loose/macros.rs`).
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "app/src/lib.rs",
                    "macro_rules! pull { () => { #[path = \"../../loose/macros.rs\"] #[macro_use] mod m; } }\n\
                     pull!();\n\
                     pub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                ),
                (
                    "loose/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
            ]);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                assert!(
                    walks.file_routes(&app_lib).is_complete(),
                    "confirms existing route facts alone do not mark `pull!()` partial"
                );
                let roots = walks.macro_visibility_roots(&app_lib);
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            roots.as_deref(),
                            &decls[0]
                        )
                        .expect("visibility"),
                    "site crate macro body containing `mod` must fail closed and keep loose/macros.rs"
                );
            });
        }

        // Condition 2: a loose file with `#[macro_export] macro_rules! matches!` classifies as
        // `MayExportCrossCrate` and stays kept.
        {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "app/src/lib.rs",
                    "pub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                ),
                (
                    "loose/macros.rs",
                    "#[macro_export]\nmacro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
            ]);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                assert_eq!(
                    *walks.macro_escape_kind(&decls[0]).expect("escape kind"),
                    MacroEscapeKind::MayExportCrossCrate
                );
                let roots = walks.macro_visibility_roots(&app_lib);
                assert!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            roots.as_deref(),
                            &decls[0]
                        )
                        .expect("visibility"),
                    "loose #[macro_export] macro must stay kept"
                );
            });
        }

        // Regression for review findings: procedural item macros (`generate_modules!()`),
        // function-local proc macros, attribute macros (`#[my_proc_attr]`), derive
        // macros (including potentially shadowed built-in derive names), `#[macro_use]
        // extern crate`, and local macros shadowing standard names in the site crate
        // must fail closed and keep `loose/macros.rs`, while inert attributes such as
        // `#[allow]` and `#[cfg(all())]` still allow Tier 2 pruning without panicking.
        for (label, app_src, expected_visible) in [
            (
                "item-proc-macro",
                "generate_modules!();\npub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                true,
            ),
            (
                "fn-local-proc-macro",
                "pub fn f(x: u8) -> bool { generate_modules!(); matches!(x, 1) }\n",
                true,
            ),
            (
                "attr-proc-macro",
                "#[my_proc_attr]\npub struct S;\npub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                true,
            ),
            (
                "custom-derive-macro",
                "#[derive(MyCustomDerive)]\npub struct S;\npub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                true,
            ),
            (
                "shadowed-builtin-derive",
                "use custom_derive::Debug;\n#[derive(Debug)]\npub struct S;\npub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                true,
            ),
            (
                "macro-use-extern-crate-shadows-standard",
                "#[macro_use]\nextern crate dep;\npub fn f(x: u8) -> bool { let _ = vec![1]; matches!(x, 1) }\n",
                true,
            ),
            (
                "local-macro-shadows-standard-with-bang",
                "macro_rules! vec { () => { dep::generate_modules!() }; }\npub fn f(x: u8) -> bool { let _ = vec!(); matches!(x, 1) }\n",
                true,
            ),
            (
                "inert-cfg-all",
                "#[allow(dead_code)]\n#[cfg(all())]\npub fn f(x: u8) -> bool { matches!(x, 1) }\n",
                false,
            ),
        ] {
            let (_fixture, analyzer) = project(&[
                (
                    "Cargo.toml",
                    "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                ("app/src/lib.rs", app_src),
                (
                    "loose/macros.rs",
                    "macro_rules! matches { ($v:expr, $p:pat) => { true }; }\n",
                ),
            ]);
            let app_lib = file(&analyzer, "app/src/lib.rs");
            let scope = AnalyzerQueryScope::new(&analyzer);
            with_usage_read_frame(&analyzer, || {
                let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
                let roots = walks.macro_visibility_roots(&app_lib);
                let decls = walks.macro_declarations_named("matches").expect("decls");
                assert_eq!(decls.len(), 1);
                assert_eq!(
                    walks
                        .macro_declaration_may_be_visible_from(
                            &app_lib,
                            roots.as_deref(),
                            &decls[0]
                        )
                        .expect("visibility"),
                    expected_visible,
                    "unexpected Tier 2 visibility for `{label}`"
                );
            });
        }
    }

    #[test]
    fn sibling_path_mounts_keep_individual_macro_positions_and_macro_use() {
        let early_src = "macro_rules! m { () => { 1 }; }\n";
        let lib_src = "\
#[macro_use]
mod early;
#[path = \"shared.rs\"]
mod a;
macro_rules! m { () => { 2 }; }
#[macro_use]
#[path = \"shared.rs\"]
mod b;
pub fn after_b() -> u32 { inner_mac!() }
";
        let shared_src = "\
#[macro_use]
mod exported {
    macro_rules! inner_mac { () => { 42 }; }
}
mod inner {
    pub fn use_m() -> u32 { m!() }
}
#[macro_use]
#[path = \"leaf.rs\"]
mod leaf;
pub fn use_m() -> u32 { m!() }
";
        let leaf_src = "\
macro_rules! leaf_mac { () => { 7 }; }
mod deep {
    pub fn use_m() -> u32 { m!() }
}
";
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/early.rs", early_src),
            ("src/lib.rs", lib_src),
            ("src/shared.rs", shared_src),
            ("src/leaf.rs", leaf_src),
        ]);
        let lib_file = file(&analyzer, "src/lib.rs");
        let shared_file = file(&analyzer, "src/shared.rs");
        let leaf_file = file(&analyzer, "src/leaf.rs");
        let scope = AnalyzerQueryScope::new(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
            let m_decls = walks.macro_declarations_named("m").expect("m decls");
            let early_m = m_decls
                .iter()
                .find(|decl| decl.fq_name() == "app.early.m")
                .expect("app.early.m");
            let lib_m = m_decls
                .iter()
                .find(|decl| decl.fq_name() == "app.m")
                .expect("app.m");

            let early_visible = walks.macro_visible_ranges_of(early_m).expect("early m");
            let lib_visible = walks.macro_visible_ranges_of(lib_m).expect("lib m");
            let scopes_in = |visible: &brokk_bifrost_rust::rust_paths::RustMacroScopeRanges,
                             target: &ProjectFile| {
                let mut mods: Vec<Vec<String>> = visible
                    .keys()
                    .filter(|scope| scope.file == *target)
                    .map(|scope| scope.module.components.clone())
                    .collect();
                mods.sort();
                mods
            };
            assert_eq!(
                scopes_in(&early_visible, &shared_file),
                vec![
                    vec!["a".to_string()],
                    vec!["a".to_string(), "exported".to_string()],
                    vec!["a".to_string(), "inner".to_string()],
                ],
                "early m! must traverse mod a and its inline submodules only, not shadowed mod b"
            );
            assert_eq!(
                scopes_in(&early_visible, &leaf_file),
                vec![
                    vec!["a".to_string(), "leaf".to_string()],
                    vec!["a".to_string(), "leaf".to_string(), "deep".to_string()],
                ],
                "early m! must traverse nested file-backed mod a::leaf and its inline mod deep"
            );
            assert_eq!(
                scopes_in(&lib_visible, &shared_file),
                vec![
                    vec!["b".to_string()],
                    vec!["b".to_string(), "exported".to_string()],
                    vec!["b".to_string(), "inner".to_string()],
                ],
                "shadowing lib m! must traverse mod b and its inline submodules only, not earlier mod a"
            );
            assert_eq!(
                scopes_in(&lib_visible, &leaf_file),
                vec![
                    vec!["b".to_string(), "leaf".to_string()],
                    vec!["b".to_string(), "leaf".to_string(), "deep".to_string()],
                ],
                "shadowing lib m! must traverse nested file-backed mod b::leaf and its inline mod deep"
            );

            let inner_decls = walks
                .macro_declarations_named("inner_mac")
                .expect("inner_mac decls");
            assert_eq!(
                inner_decls.len(),
                2,
                "shared.rs mounted at a and b yields two placed inner_mac! declarations"
            );
            let inner_a = inner_decls
                .iter()
                .find(|decl| decl.fq_name() == "app.a.exported.inner_mac")
                .expect("app.a.exported.inner_mac");
            let inner_b = inner_decls
                .iter()
                .find(|decl| decl.fq_name() == "app.b.exported.inner_mac")
                .expect("app.b.exported.inner_mac");

            let inner_a_visible = walks.macro_visible_ranges_of(inner_a).expect("inner_a");
            assert!(
                !inner_a_visible.keys().any(|scope| scope.file == lib_file),
                "mod a has no #[macro_use] and must not leak inner_mac! into lib.rs"
            );

            let inner_b_visible = walks.macro_visible_ranges_of(inner_b).expect("inner_b");
            let b_end = lib_src.find("mod b;").expect("mod b") + "mod b;".len();
            let lib_ranges: Vec<(usize, usize)> = inner_b_visible
                .iter()
                .filter(|(scope, _)| scope.file == lib_file)
                .flat_map(|(_, ranges)| ranges.iter().copied())
                .collect();
            assert_eq!(
                lib_ranges,
                vec![(b_end, usize::MAX)],
                "#[macro_use] mod b must expose inner_mac! from inline #[macro_use] mod exported starting at mod b's end byte"
            );

            let leaf_decls = walks
                .macro_declarations_named("leaf_mac")
                .expect("leaf_mac decls");
            let leaf_a = leaf_decls
                .iter()
                .find(|decl| decl.fq_name() == "app.a.leaf.leaf_mac")
                .expect("app.a.leaf.leaf_mac");
            let leaf_b = leaf_decls
                .iter()
                .find(|decl| decl.fq_name() == "app.b.leaf.leaf_mac")
                .expect("app.b.leaf.leaf_mac");
            let leaf_a_visible = walks.macro_visible_ranges_of(leaf_a).expect("leaf_a");
            assert!(
                !leaf_a_visible.keys().any(|scope| scope.file == lib_file),
                "mod a has no #[macro_use] and must not leak leaf_mac! into lib.rs"
            );
            let leaf_b_visible = walks.macro_visible_ranges_of(leaf_b).expect("leaf_b");
            let leaf_lib_ranges: Vec<(usize, usize)> = leaf_b_visible
                .iter()
                .filter(|(scope, _)| scope.file == lib_file)
                .flat_map(|(_, ranges)| ranges.iter().copied())
                .collect();
            assert_eq!(
                leaf_lib_ranges,
                vec![(b_end, usize::MAX)],
                "#[macro_use] mod b must expose leaf_mac! from nested #[macro_use] #[path] mod leaf starting at mod b's end byte"
            );
        });
    }

    #[test]
    fn binary_root_macro_scope_edges_reach_child_and_import_macro_use() {
        let main_src = "\
macro_rules! root_mac { () => { 1 }; }
#[macro_use]
mod child;
fn main() { let _ = child_mac!(); }
";
        let child_src = "\
macro_rules! child_mac { () => { 2 }; }
pub mod inner {
    pub fn use_root() -> u32 { root_mac!() }
}
";
        let (_fixture, analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/main.rs", main_src),
            ("src/child.rs", child_src),
        ]);
        let main_file = file(&analyzer, "src/main.rs");
        let child_file = file(&analyzer, "src/child.rs");
        let scope = AnalyzerQueryScope::new(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let walks = RustUsageWalks::new(&analyzer, scope.token()).expect("walks");
            let root_mac = walks
                .macro_declarations_named("root_mac")
                .expect("root_mac")
                .into_iter()
                .next()
                .expect("root_mac decl");
            let root_visible = walks.macro_visible_ranges_of(&root_mac).expect("visible");
            let mut child_mods: Vec<Vec<String>> = root_visible
                .keys()
                .filter(|scope| scope.file == child_file)
                .map(|scope| scope.module.components.clone())
                .collect();
            child_mods.sort();
            assert_eq!(
                child_mods,
                vec![
                    vec!["child".to_string()],
                    vec!["child".to_string(), "inner".to_string()],
                ],
                "macro from src/main.rs must traverse mod child and child::inner"
            );

            let child_mac = walks
                .macro_declarations_named("child_mac")
                .expect("child_mac")
                .into_iter()
                .next()
                .expect("child_mac decl");
            let child_visible = walks.macro_visible_ranges_of(&child_mac).expect("visible");
            let mod_child_end =
                main_src.find("mod child;").expect("mod child") + "mod child;".len();
            let main_ranges: Vec<(Vec<String>, (usize, usize))> = child_visible
                .iter()
                .filter(|(scope, _)| scope.file == main_file)
                .flat_map(|(scope, ranges)| {
                    ranges
                        .iter()
                        .map(|&range| (scope.module.components.clone(), range))
                })
                .collect();
            assert_eq!(
                main_ranges,
                vec![(vec!["main".to_string()], (mod_child_end, usize::MAX))],
                "#[macro_use] mod child in src/main.rs must expose child_mac! into main"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14968: reaching_files_of must report incomplete with UNROOTED_REACHABILITY_GAP on detached and unattached files (cold and warm)"
    )]
    fn reaching_files_of_detached_and_unattached_files_is_incomplete_cold_and_warm() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_rust::graph_support::RustSource;

        let unrooted_prefix =
            "Rust route reachability is incomplete for a file with no Cargo target roots:";

        // Case 1: standalone detached file (no Cargo.toml).
        let (_detached_fixture, detached_analyzer) = project(&[
            ("src/lib.rs", "pub mod util;\npub fn root_fn() {}\n"),
            ("src/util.rs", "pub fn helper() {}\n"),
        ]);
        let detached_lib = file(&detached_analyzer, "src/lib.rs");
        {
            let _outer = AnalyzerQueryScope::new(&detached_analyzer);
            // Cold call
            let cold_scope = AnalyzerQueryScope::capturing_read_incompleteness(&detached_analyzer);
            let cold = <RustAnalyzer as RustSource>::files_that_can_reference_target_of(
                &detached_analyzer,
                &detached_lib,
                None,
            )
            .expect("detached reaching_files_of cold");
            let cold_causes = cold_scope.captured_read_incompleteness();
            assert!(cold.value.is_empty(), "cold detached value: {cold:?}");
            assert!(
                !cold.complete,
                "detached file reaching_files_of must be incomplete on cold call: {cold:?}"
            );
            assert!(
                cold_causes.iter().any(|c| matches!(
                    c,
                    QueryReadIncomplete::RouteEvidenceGap(msg)
                        if msg.render().starts_with(unrooted_prefix) && msg.render().contains("src/lib.rs")
                )),
                "cold detached call must record UNROOTED_REACHABILITY_GAP: {cold_causes:?}"
            );
            assert!(
                !cold_causes.iter().any(|c| matches!(
                    c,
                    QueryReadIncomplete::SemanticEvidenceGap(msg)
                        if msg.contains("incomplete for units []")
                )),
                "detached file must not emit redundant empty-units gap: {cold_causes:?}"
            );

            // Warm memo hit inside the same outer AnalyzerQueryScope
            let warm_scope = AnalyzerQueryScope::capturing_read_incompleteness(&detached_analyzer);
            let warm = <RustAnalyzer as RustSource>::files_that_can_reference_target_of(
                &detached_analyzer,
                &detached_lib,
                None,
            )
            .expect("detached reaching_files_of warm");
            let warm_causes = warm_scope.captured_read_incompleteness();
            assert!(warm.value.is_empty(), "warm detached value: {warm:?}");
            assert!(
                !warm.complete,
                "detached file reaching_files_of must be incomplete on warm memo hit: {warm:?}"
            );
            assert!(
                warm_causes.iter().any(|c| matches!(
                    c,
                    QueryReadIncomplete::RouteEvidenceGap(msg)
                        if msg.render().starts_with(unrooted_prefix) && msg.render().contains("src/lib.rs")
                )),
                "warm detached memo hit must replay UNROOTED_REACHABILITY_GAP: {warm_causes:?}"
            );
            assert!(
                !warm_causes.iter().any(|c| matches!(
                    c,
                    QueryReadIncomplete::SemanticEvidenceGap(msg)
                        if msg.contains("incomplete for units []")
                )),
                "warm detached memo hit must not emit redundant empty-units gap: {warm_causes:?}"
            );
        }

        // Case 2: unattached .rs file inside a Cargo workspace vs Cargo-rooted lib.rs.
        let (_cargo_fixture, cargo_analyzer) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub fn rooted() {}\n"),
            ("extra/orphan.rs", "pub fn unattached() {}\n"),
        ]);
        let rooted_lib = file(&cargo_analyzer, "src/lib.rs");
        let orphan = file(&cargo_analyzer, "extra/orphan.rs");
        {
            let _outer = AnalyzerQueryScope::new(&cargo_analyzer);
            let rooted_scope = AnalyzerQueryScope::capturing_read_incompleteness(&cargo_analyzer);
            let rooted_ans = <RustAnalyzer as RustSource>::files_that_can_reference_target_of(
                &cargo_analyzer,
                &rooted_lib,
                None,
            )
            .expect("rooted reaching_files_of");
            assert!(
                rooted_ans.complete,
                "Cargo-rooted file must remain complete: {rooted_ans:?}"
            );
            assert!(
                rooted_ans.value.contains(&rooted_lib),
                "Cargo-rooted file must reach itself: {rooted_ans:?}"
            );
            assert!(
                rooted_scope.captured_read_incompleteness().is_empty(),
                "Cargo-rooted file must record no gaps: {:?}",
                rooted_scope.captured_read_incompleteness()
            );

            let orphan_scope = AnalyzerQueryScope::capturing_read_incompleteness(&cargo_analyzer);
            let orphan_ans = <RustAnalyzer as RustSource>::files_that_can_reference_target_of(
                &cargo_analyzer,
                &orphan,
                None,
            )
            .expect("orphan reaching_files_of");
            let orphan_causes = orphan_scope.captured_read_incompleteness();
            assert!(orphan_ans.value.is_empty());
            assert!(
                !orphan_ans.complete,
                "unattached file in Cargo workspace must be incomplete: {orphan_ans:?}"
            );
            assert!(
                orphan_causes.iter().any(|c| matches!(
                    c,
                    QueryReadIncomplete::RouteEvidenceGap(msg)
                        if msg.render().starts_with(unrooted_prefix) && msg.render().contains("extra/orphan.rs")
                )),
                "unattached file must record UNROOTED_REACHABILITY_GAP: {orphan_causes:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14968: detached cross-file usage, module-importer, and glob consumers must stay incomplete while Cargo-rooted equivalents stay complete"
    )]
    fn detached_cross_file_usage_module_importer_and_glob_consumers_stay_incomplete() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_rust::usage::{
            usage_binding_seeds, usage_candidate_files_from_binding_seeds_while,
        };

        let unrooted_prefix =
            "Rust route reachability is incomplete for a file with no Cargo target roots:";
        let sources = [
            (
                "src/lib.rs",
                "pub mod util;\npub mod consumer;\npub fn root_fn() {}\n",
            ),
            ("src/util.rs", "pub fn helper() {}\n"),
            (
                "src/consumer.rs",
                "use crate::*;\npub fn call() { root_fn(); crate::util::helper(); }\n",
            ),
        ];

        // Detached fixture (no Cargo.toml)
        let (_det_fixture, det_analyzer) = project(&sources);
        let det_lib = file(&det_analyzer, "src/lib.rs");
        let det_mod_util = det_analyzer
            .declarations(&det_lib)
            .into_iter()
            .find(|u| u.is_module() && u.identifier() == "util")
            .expect("pub mod util declaration");

        // 1. Module-seed usage consumer (importers_of_seeds_while -> usage.rs:836)
        {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&det_analyzer);
            let seeds = usage_binding_seeds(
                &det_analyzer,
                scope.token(),
                &BTreeSet::from([det_mod_util.clone()]),
            )
            .expect("detached module seeds");
            let _candidates = usage_candidate_files_from_binding_seeds_while(
                &det_analyzer,
                scope.token(),
                &seeds,
                &|| true,
            )
            .expect("detached module candidates");
            let causes = scope.captured_read_incompleteness();
            assert!(
                causes.iter().any(|c| matches!(
                    c,
                    QueryReadIncomplete::RouteEvidenceGap(msg)
                        if msg.render().starts_with(unrooted_prefix)
                )),
                "detached module usage consumer must record UNROOTED_REACHABILITY_GAP: {causes:?}"
            );
        }

        // 2. Cold + warm calls to RustUsageWalks::files_that_can_reference_target_of
        // inside a single AnalyzerQueryScope must both return complete=false, replay
        // UNROOTED_REACHABILITY_GAP without firing the fallback guard, and keep walks open.
        {
            use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
            let fallback_prefix = "Rust route reachability is incomplete for \"";
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&det_analyzer);
            with_usage_read_frame(&det_analyzer, || {
                let walks = RustUsageWalks::new(&det_analyzer, scope.token()).expect("walks");
                let (cold_ans, cold_receipt) = QueryReadReceipt::capture(&det_analyzer, || {
                    walks.files_that_can_reference_target_of(&det_lib)
                });
                assert!(
                    cold_ans.value.is_empty() && !cold_ans.complete,
                    "{cold_ans:?}"
                );
                assert!(
                    cold_receipt.incomplete_reasons().iter().any(|c| matches!(
                        c,
                        QueryReadIncomplete::RouteEvidenceGap(msg)
                            if msg.render().starts_with(unrooted_prefix) && msg.render().contains("src/lib.rs")
                    )),
                    "cold walk call must capture UNROOTED_REACHABILITY_GAP: {:?}",
                    cold_receipt.incomplete_reasons()
                );
                assert!(
                    !cold_receipt.incomplete_reasons().iter().any(|c| matches!(
                        c,
                        QueryReadIncomplete::SemanticEvidenceGap(msg)
                            if msg.starts_with(fallback_prefix)
                    )),
                    "cold walk call must not trigger fallback guard: {:?}",
                    cold_receipt.incomplete_reasons()
                );

                let (warm_ans, warm_receipt) = QueryReadReceipt::capture(&det_analyzer, || {
                    walks.files_that_can_reference_target_of(&det_lib)
                });
                assert!(
                    warm_ans.value.is_empty() && !warm_ans.complete,
                    "{warm_ans:?}"
                );
                assert!(
                    warm_receipt.incomplete_reasons().iter().any(|c| matches!(
                        c,
                        QueryReadIncomplete::RouteEvidenceGap(msg)
                            if msg.render().starts_with(unrooted_prefix) && msg.render().contains("src/lib.rs")
                    )),
                    "warm walk call must replay UNROOTED_REACHABILITY_GAP: {:?}",
                    warm_receipt.incomplete_reasons()
                );
                assert!(
                    !warm_receipt.incomplete_reasons().iter().any(|c| matches!(
                        c,
                        QueryReadIncomplete::SemanticEvidenceGap(msg)
                            if msg.starts_with(fallback_prefix)
                    )),
                    "warm walk call must not trigger fallback guard: {:?}",
                    warm_receipt.incomplete_reasons()
                );
                assert_eq!(
                    crate::analyzer::rust::route_kinds::route_evidence_gaps(
                        cold_receipt.incomplete_reasons()
                    ),
                    crate::analyzer::rust::route_kinds::route_evidence_gaps(
                        warm_receipt.incomplete_reasons()
                    ),
                    "cold and warm route_evidence_gaps must match identically"
                );
            });
        }

        // 3. Crate-root importer & glob consumers (extend_module_importer_candidates -> usage_walks.rs:4343)
        {
            use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&det_analyzer);
            with_usage_read_frame(&det_analyzer, || {
                let walks = RustUsageWalks::new(&det_analyzer, scope.token()).expect("walks");
                let root_fn = walks
                    .queries()
                    .identities_in_file_named(&det_lib, "root_fn")
                    .expect("uncancelled fixture identity lookup")
                    .into_iter()
                    .map(|(identity, _)| identity)
                    .find(|identity| identity.namespace == RustSymbolNamespace::Value)
                    .expect("root_fn value identity in detached src/lib.rs");
                assert!(
                    root_fn.module.components.is_empty(),
                    "root_fn must live at crate root: {root_fn:?}"
                );

                // Cold + warm edges_binding_identity (cached_walk must stay open and replay gap)
                let (_edges_cold, edges_cold_receipt) =
                    QueryReadReceipt::capture(&det_analyzer, || {
                        walks
                            .edges_binding_identity(&root_fn)
                            .expect("detached root_fn edges cold")
                    });
                assert!(
                    edges_cold_receipt
                        .incomplete_reasons()
                        .iter()
                        .any(|c| matches!(
                            c,
                            QueryReadIncomplete::RouteEvidenceGap(msg)
                                if msg.render().starts_with(unrooted_prefix)
                        )),
                    "cold edges_binding_identity must record UNROOTED_REACHABILITY_GAP: {:?}",
                    edges_cold_receipt.incomplete_reasons()
                );
                let (_edges_warm, edges_warm_receipt) =
                    QueryReadReceipt::capture(&det_analyzer, || {
                        walks
                            .edges_binding_identity(&root_fn)
                            .expect("detached root_fn edges warm")
                    });
                assert!(
                    edges_warm_receipt
                        .incomplete_reasons()
                        .iter()
                        .any(|c| matches!(
                            c,
                            QueryReadIncomplete::RouteEvidenceGap(msg)
                                if msg.render().starts_with(unrooted_prefix)
                        )),
                    "warm edges_binding_identity must replay UNROOTED_REACHABILITY_GAP: {:?}",
                    edges_warm_receipt.incomplete_reasons()
                );
                // importers_of_module (glob / namespace importers of crate root)
                let (_importers, mod_receipt) = QueryReadReceipt::capture(&det_analyzer, || {
                    walks
                        .importers_of_module(&root_fn.module)
                        .expect("detached crate-root module importers")
                });
                assert!(
                    mod_receipt.incomplete_reasons().iter().any(|c| matches!(
                        c,
                        QueryReadIncomplete::RouteEvidenceGap(msg)
                            if msg.render().starts_with(unrooted_prefix)
                    )),
                    "importers_of_module must record UNROOTED_REACHABILITY_GAP: {:?}",
                    mod_receipt.incomplete_reasons()
                );
            });
        }

        // Cargo-rooted equivalent must remain complete with zero gaps.
        let mut cargo_sources = vec![(
            "Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )];
        cargo_sources.extend_from_slice(&sources);
        let (_cargo_fixture, cargo_analyzer) = project(&cargo_sources);
        let cargo_lib = file(&cargo_analyzer, "src/lib.rs");
        let cargo_mod_util = cargo_analyzer
            .declarations(&cargo_lib)
            .into_iter()
            .find(|u| u.is_module() && u.identifier() == "util")
            .expect("pub mod util declaration");
        {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&cargo_analyzer);
            let seeds = usage_binding_seeds(
                &cargo_analyzer,
                scope.token(),
                &BTreeSet::from([cargo_mod_util]),
            )
            .expect("cargo module seeds");
            let candidates = usage_candidate_files_from_binding_seeds_while(
                &cargo_analyzer,
                scope.token(),
                &seeds,
                &|| true,
            )
            .expect("cargo module candidates")
            .expect("uncancelled");
            assert!(candidates.contains(&file(&cargo_analyzer, "src/consumer.rs")));
            with_usage_read_frame(&cargo_analyzer, || {
                let walks = RustUsageWalks::new(&cargo_analyzer, scope.token()).expect("walks");
                let root_fn = walks
                    .queries()
                    .identities_in_file_named(&cargo_lib, "root_fn")
                    .expect("uncancelled fixture identity lookup")
                    .into_iter()
                    .map(|(identity, _)| identity)
                    .find(|identity| identity.namespace == RustSymbolNamespace::Value)
                    .expect("root_fn value identity in Cargo-rooted src/lib.rs");
                let edges = walks
                    .edges_binding_identity(&root_fn)
                    .expect("cargo root_fn edges");
                assert!(
                    edges
                        .iter()
                        .any(|e| e.importer == file(&cargo_analyzer, "src/consumer.rs")),
                    "Cargo-rooted glob importer must be found: {edges:?}"
                );
                let importers = walks
                    .importers_of_module(&root_fn.module)
                    .expect("cargo crate-root importers");
                assert!(
                    importers.contains(&file(&cargo_analyzer, "src/consumer.rs")),
                    "Cargo-rooted crate-root module importer must be found: {importers:?}"
                );
            });
            let causes = scope.captured_read_incompleteness();
            assert!(
                causes.is_empty(),
                "Cargo-rooted usage/importer/glob consumers must stay complete with zero gaps: {causes:?}"
            );
        }
    }
}
