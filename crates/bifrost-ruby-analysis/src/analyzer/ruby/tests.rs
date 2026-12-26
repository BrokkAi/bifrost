//! Ruby test detection: the analyzer-bound half.
//!
//! The recognizer and the assertion-smell detector are
//! [`brokk_bifrost_ruby::test_detection`]. What stays here is the empty
//! `TestDetectionProvider` marker impl (the trait is analysis-owned) and the two
//! fixture suites that need a real `RubyAnalyzer`.

use crate::analyzer::ruby::*;

impl TestDetectionProvider for RubyAnalyzer {}

#[cfg(test)]
mod semantic_identifier_range_tests {

    use crate::analyzer::ruby::tests::*;
    use tree_sitter::Node;

    fn node_with_text<'tree>(root: Node<'tree>, source: &str, expected: &str) -> Node<'tree> {
        brokk_bifrost_analysis::analyzer::test_support::first_named_node_matching_reverse_preorder(
            root,
            |node| source.get(node.start_byte()..node.end_byte()) == Some(expected),
        )
        .unwrap_or_else(|| panic!("missing node for {expected:?}"))
    }

    fn selected_text(source: &str, expected_node_text: &str) -> String {
        let tree = parse_ruby_tree(source).expect("parse Ruby range fixture");
        let node = node_with_text(tree.root_node(), source, expected_node_text);
        let range = ruby_semantic_identifier_range(node, source);
        source[range.start_byte..range.end_byte].to_string()
    }

    fn selected_kind_text(source: &str, expected_kind: &str) -> String {
        let tree = parse_ruby_tree(source).expect("parse Ruby range fixture");
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == expected_kind {
                let range = ruby_semantic_identifier_range(node, source);
                return source[range.start_byte..range.end_byte].to_string();
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        panic!("missing node kind {expected_kind:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#1064: symbol reference ranges included surrounding Ruby syntax"
    )]
    fn selects_only_static_ruby_symbol_identifier_content() {
        let source = r#"audit
public_send(:audit)
public_send(:"audit")
public_send(:"au#{suffix}dit")
notify("audit")
configure(audit: true)
"#;

        assert_eq!(selected_text(source, "audit"), "audit");
        assert_eq!(selected_text(source, ":audit"), "audit");
        assert_eq!(selected_text(source, ":\"audit\""), "audit");
        assert_eq!(
            selected_text(source, ":\"au#{suffix}dit\""),
            ":\"au#{suffix}dit\""
        );
        assert_eq!(selected_text(source, "\"audit\""), "\"audit\"");
        assert_eq!(selected_kind_text(source, "hash_key_symbol"), "audit");
    }
}

#[cfg(test)]
mod dispatch_mode_tests {

    use crate::analyzer::ruby::tests::*;

    use brokk_bifrost_core::analyzer::model::RubyMethodDispatchMode;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;

    fn analyzer_with_source(source: &str) -> (AnalyzerFixture, RubyAnalyzer) {
        let fixture = AnalyzerFixture::new_for_language(Language::Ruby, &[("sample.rb", source)]);
        let analyzer = RubyAnalyzer::from_project(fixture.test_project().clone());
        (fixture, analyzer)
    }

    fn dispatch_mode(analyzer: &RubyAnalyzer, fq_name: &str) -> RubyMethodDispatchMode {
        let method = analyzer
            .definitions(fq_name)
            .next()
            .unwrap_or_else(|| panic!("missing Ruby method {fq_name}"));
        analyzer.method_dispatch_mode(&method)
    }

    #[test]
    fn classifies_bare_module_function_for_subsequent_method() {
        let (_fixture, analyzer) = analyzer_with_source(
            r#"
module Tools
  module_function

  def format
  end
end
"#,
        );

        assert_eq!(
            dispatch_mode(&analyzer, "Tools.format"),
            RubyMethodDispatchMode::ModuleFunction
        );
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    fn classifies_named_module_function_method() {
        let (_fixture, analyzer) = analyzer_with_source(
            r#"
module Tools
  def normalize
  end

  module_function :normalize
end
"#,
        );

        assert_eq!(
            dispatch_mode(&analyzer, "Tools.normalize"),
            RubyMethodDispatchMode::ModuleFunction
        );
    }
}

#[cfg(test)]
mod canonical_source_tests {

    use crate::analyzer::ruby::tests::*;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_ruby::graph_support::RubySource;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19176: binary require targets must report an unindexed boundary, not a store failure"
    )]
    fn binary_require_target_is_partial_with_and_without_outer_capture() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, capture_query_reads};
        use brokk_bifrost_ruby::graph::resolver::RubySemanticIndex;

        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", "require_relative 'ext/native.so'\n")
            .build();
        let analyzer = RubyAnalyzer::new(fixture.project_dyn());
        let main = fixture.file("main.rb");
        let binary = fixture.file("ext/native.so");
        std::fs::create_dir_all(binary.abs_path().parent().unwrap()).unwrap();
        std::fs::write(binary.abs_path(), [0xff, 0xfe, 0x00]).unwrap();
        let run = || {
            crate::analyzer::usages::ruby_graph::with_ruby_graph_source(&analyzer, |graph| {
                let semantic = RubySemanticIndex::build_for_lookup(graph, &analyzer);
                let query = AnalyzerQueryScope::new(&analyzer);
                assert!(semantic.visible_files_from(&main).unwrap().partial);
                assert_eq!(
                    query.read_completion(),
                    Err(QueryReadIncomplete::StructureUnavailable(binary.clone()))
                );
                assert!(
                    query.store_error().is_none(),
                    "unexpected store failure: {:?}",
                    query.store_error()
                );
            });
        };
        run();
        let outer = AnalyzerQueryScope::new(&analyzer);
        capture_query_reads(&analyzer, run);
        assert_eq!(
            outer.read_completion(),
            Err(QueryReadIncomplete::StructureUnavailable(binary))
        );
        assert!(
            outer.store_error().is_none(),
            "unexpected outer store failure: {:?}",
            outer.store_error()
        );
    }

    #[test]
    fn missing_relative_load_records_absent_candidate() {
        use brokk_bifrost_analysis::analyzer::capture_query_reads;
        use brokk_bifrost_ruby::graph::resolver::RubySemanticIndex;

        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", "require_relative 'missing.rb'\n")
            .build();
        let analyzer = RubyAnalyzer::new(fixture.certified_project_dyn());
        let main = fixture.file("main.rb");
        let (_, reads) = capture_query_reads(&analyzer, || {
            crate::analyzer::usages::ruby_graph::with_ruby_graph_source(&analyzer, |graph| {
                let semantic = RubySemanticIndex::build_for_lookup(graph, &analyzer);
                assert!(
                    semantic
                        .visible_files_from(&main)
                        .unwrap()
                        .files
                        .contains(&main)
                );
            });
        });
        assert!(
            reads
                .keys()
                .contains(&ReadKey::path_absent(Language::Ruby, "missing.rb")),
            "missing absent-path dependency: {:?}",
            reads.keys()
        );
    }

    #[test]
    fn require_probe_records_dirty_target_oid() {
        use brokk_bifrost_analysis::analyzer::capture_query_reads;

        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", "require_relative 'dep'\n")
            .file("dep.rb", "class Before; end\n")
            .build();
        let analyzer = RubyAnalyzer::new(fixture.project_dyn());
        let dep = fixture.file("dep.rb");
        let edited = "class ChangedAfterIndex; end\n";
        dep.write(edited).unwrap();
        let (_, reads) = capture_query_reads(&analyzer, || {
            assert!(analyzer.required_file_exists(&dep));
        });
        let expected = git2::Oid::hash_object(git2::ObjectType::Blob, edited.as_bytes()).unwrap();
        assert!(reads.keys().iter().any(|key| matches!(key,
            ReadKey::File { rel_path, blob, .. } if rel_path.as_ref() == "dep.rb" && *blob == expected
        )), "dirty target OID missing: {:?}", reads.keys());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19176: a memo hit must report the unindexed require in a nested query"
    )]
    fn require_memo_hit_reports_unindexed_target_in_nested_query() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_ruby::graph::resolver::RubySemanticIndex;

        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", "require_relative 'hidden'\n")
            .build();
        let analyzer = RubyAnalyzer::new(fixture.project_dyn());
        let main = fixture.file("main.rb");
        let hidden = fixture.file("hidden.rb");
        std::fs::write(hidden.abs_path(), "class Hidden; end\n").unwrap();
        crate::analyzer::usages::ruby_graph::with_ruby_graph_source(&analyzer, |graph| {
            let semantic = RubySemanticIndex::build_for_lookup(graph, &analyzer);
            assert!(semantic.visible_files_from(&main).unwrap().partial);
            let nested = AnalyzerQueryScope::new(&analyzer);
            assert!(semantic.visible_files_from(&main).unwrap().partial);
            assert_eq!(
                nested.read_completion(),
                Err(QueryReadIncomplete::StructureUnavailable(hidden.clone()))
            );
        });
    }

    #[test]
    fn same_ruby_source_at_different_paths_resolves_its_own_relative_load() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("a/main.rb", "require_relative 'dep'\n")
            .file("b/main.rb", "require_relative 'dep'\n")
            .file("a/dep.rb", "class First; end\n")
            .file("b/dep.rb", "class Second; end\n")
            .build();
        let analyzer = RubyAnalyzer::new(fixture.project_dyn());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let first = analyzer.required_files(scope.token(), &fixture.file("a/main.rb"));
        let second = analyzer.required_files(scope.token(), &fixture.file("b/main.rb"));
        assert!(first.contains(&fixture.file("a/dep.rb")));
        assert!(!first.contains(&fixture.file("b/dep.rb")));
        assert!(second.contains(&fixture.file("b/dep.rb")));
        assert!(!second.contains(&fixture.file("a/dep.rb")));
    }

    #[test]
    fn ruby_saved_load_and_autoload_facts_are_isolated_across_a_b_a() {
        let source_a = "module Outer\n  autoload :First, \"first\"\nend\n";
        let source_b = "module Outer\n  autoload :Second, \"second\"\nend\n";
        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", source_a)
            .file("first.rb", "class Outer::First; end\n")
            .file("second.rb", "class Outer::Second; end\n")
            .build();
        let file = fixture.file("main.rb");
        let mut analyzer = RubyAnalyzer::new(fixture.project_dyn());
        analyzer.inner.clear_retained_file_states_for_test();
        assert!(analyzer.canonical_sources_ready());
        assert!(
            analyzer
                .autoload_constant_files()
                .unwrap()
                .contains_key("Outer$First")
        );
        file.write(source_b).unwrap();
        let dirty = analyzer.update(&std::collections::BTreeSet::from([file.clone()]));
        let loads = dirty.source_facts(&file).unwrap().loads;
        assert_eq!(
            loads[0].autoload_constant.as_deref().unwrap(),
            ["Outer", "Second"]
        );
        let index = dirty.autoload_constant_files().unwrap();
        assert!(index.contains_key("Outer$Second"));
        assert!(!index.contains_key("Outer$First"));
        assert!(
            analyzer
                .autoload_constant_files()
                .unwrap()
                .contains_key("Outer$First")
        );
        file.write(source_a).unwrap();
        let again = dirty.update(&std::collections::BTreeSet::from([file.clone()]));
        assert_eq!(
            again.source_facts(&file).unwrap().loads[0]
                .autoload_constant
                .as_deref()
                .unwrap(),
            ["Outer", "First"]
        );
        let index = again.autoload_constant_files().unwrap();
        assert!(index.contains_key("Outer$First"));
        assert!(!index.contains_key("Outer$Second"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17843: incomplete Ruby importer reads produced MultiAnalyzer receipts"
    )]
    fn incomplete_ruby_importers_do_not_produce_multi_receipts() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::{AnalyzerDelegate, MultiAnalyzer};
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey, ReadLedger};
        use std::collections::BTreeMap;
        let source = "autoload :Ready, \"ready\"\n";
        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", source)
            .build();
        let file = fixture.file("main.rb");
        let mut ruby = RubyAnalyzer::new(fixture.project_dyn());
        ruby.inner.clear_retained_file_states_for_test();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            ruby.inner.analyzer_store().as_ref(),
        )
        .mark_parsed_blob_incomplete_for_test(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "ruby"),
        );
        let multi = MultiAnalyzer::new(BTreeMap::from([(
            Language::Ruby,
            AnalyzerDelegate::new(ruby),
        )]));
        for batch in [false, true] {
            let reads = Arc::new(ReadLedger::new());
            {
                let _scope = AnalyzerQueryScope::with_read_ledger(&multi, Arc::clone(&reads));
                if batch {
                    let (_, complete) = multi.referencing_files_of_targets(
                        &[file.clone()].into_iter().collect(),
                        &brokk_bifrost_core::cancellation::CancellationToken::new(),
                    );
                    assert!(!complete);
                } else {
                    multi.referencing_files_of(&file);
                }
            }
            assert!(reads.unattributed_reads() > 0);
            assert!(!reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Importers,
                    ..
                }
            )));
        }
    }

    #[test]
    fn ruby_cold_missing_publication_does_not_parse_or_cache_failed_autoload() {
        let source = "autoload :Ready, \"ready\"\n";
        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", source)
            .build();
        let file = fixture.file("main.rb");
        let mut analyzer = RubyAnalyzer::new(fixture.project_dyn());
        analyzer.inner.clear_retained_file_states_for_test();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .mark_parsed_blob_incomplete_for_test(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "ruby"),
        );
        analyzer.inner.reset_full_hydration_count_for_test();
        assert!(analyzer.source_facts(&file).is_none());
        assert!(analyzer.autoload_constant_files().is_none());
        assert!(!analyzer.canonical_sources_ready());
        let scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);

        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        assert!(
            analyzer
                .import_info_of_checked(scope.token(), &file)
                .is_none()
        );
        assert!(analyzer.import_info_of(scope.token(), &file).is_empty());
        assert!(analyzer.autoload_constant_files.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(&analyzer),
            |memo| memo.get().is_none(),
            |_| brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::SourceOf(
                &[Language::Ruby]
            ),
        ));
        assert_eq!(analyzer.inner.full_hydration_count_for_test(), 0);
        analyzer
            .inner
            .prepare_canonical_source_facts(&file, source.to_owned())
            .unwrap();
        assert!(analyzer.canonical_sources_ready());
        assert!(
            analyzer
                .autoload_constant_files()
                .unwrap()
                .contains_key("Ready")
        );
        assert_eq!(analyzer.inner.full_hydration_count_for_test(), 0);
    }
}

#[cfg(test)]
mod canonical_lookup_tests {

    use crate::analyzer::ruby::tests::*;

    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

    use crate::analyzer::usages::get_definition::ruby::resolve_ruby_bounded;

    use crate::analyzer::usages::get_type::resolve_ruby_type_bounded;

    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn ruby_edge_build_does_not_publish_missing_inputs_after_a_successful_preflight() {
        let source = "class Ready; end\n";
        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", source)
            .build();
        let mut analyzer = RubyAnalyzer::new(fixture.project_dyn());
        analyzer.inner.clear_retained_file_states_for_test();
        assert!(analyzer.canonical_sources_ready());
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .mark_parsed_blob_incomplete_for_test(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(
                git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap(),
                "ruby",
            ),
        );
        analyzer.inner.reset_full_hydration_count_for_test();
        let edges = crate::analyzer::usages::ruby_graph::build_ruby_usage_edges(
            &analyzer,
            &HashSet::default(),
            |_| true,
        );
        assert!(edges.is_none());
        assert_eq!(analyzer.inner.full_hydration_count_for_test(), 0);
    }
    #[test]
    #[hardwon("3683ce96e2db: Ruby navigation treated unavailable canonical source facts as empty")]
    fn ruby_cold_definition_and_type_lookup_report_unavailable_source_authority() {
        let source = "class Ready; end\nReady\n";
        let fixture = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", source)
            .build();
        let file = fixture.file("main.rb");
        let mut analyzer = RubyAnalyzer::new(fixture.project_dyn());
        analyzer.inner.clear_retained_file_states_for_test();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .mark_parsed_blob_incomplete_for_test(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(
                git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap(),
                "ruby",
            ),
        );
        analyzer.inner.reset_full_hydration_count_for_test();
        let tree = parse_ruby_tree(source).unwrap();
        let start = source.rfind("Ready").unwrap();
        let site = ResolvedReferenceSite {
            path: "main.rb".to_owned(),
            text: "Ready".to_owned(),
            range: Range {
                start_byte: start,
                end_byte: start + 5,
                start_line: 1,
                end_line: 1,
            },
            focus_start_byte: start,
            focus_end_byte: start + 5,
        };
        let BoundedResolution::Complete { value, .. } = resolve_ruby_bounded(
            &analyzer,
            &file,
            source,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        ) else {
            panic!("unavailable facts must produce an explicit diagnostic");
        };
        assert!(value.definitions.is_empty());
        assert!(
            value
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "ruby_source_facts_unavailable")
        );
        let BoundedResolution::Complete { value, .. } = resolve_ruby_type_bounded(
            &analyzer,
            &file,
            source,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        ) else {
            panic!("unavailable facts must produce an explicit diagnostic");
        };
        assert!(
            value
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.kind == "ruby_source_facts_unavailable")
        );
        assert_eq!(analyzer.inner.full_hydration_count_for_test(), 0);
    }
}

#[cfg(test)]
use brokk_bifrost_ruby::declarations::parse_ruby_tree;

#[cfg(test)]
use brokk_bifrost_ruby::syntax::ruby_semantic_identifier_range;

#[cfg(test)]
mod load_certificate_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::{capture_query_reads, i_analyzer::AnalyzerQueryScope};
    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_ruby::graph_support::RubySource;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2445: Ruby wrapper dropped path-probe and authority reads"
    )]
    fn evicted_load_certificates_rebuild_absent_path_inputs() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Ruby,
            &[(
                "main.rb",
                "require_relative 'later'\nautoload :Later, 'later'\n",
            )],
        );
        let analyzer = RubyAnalyzer::from_project(fixture.test_project().clone());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let autoload = || {
            assert!(
                analyzer
                    .autoload_constant_files()
                    .unwrap()
                    .contains_key("Later")
            );
        };
        let reverse = || {
            analyzer.build_reverse_import_index(scope.token());
        };
        let assert_reads = |read: &dyn Fn()| {
            let (_, reads) = capture_query_reads(&analyzer, read);
            assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::PathAbsent { rel_path, .. } if rel_path.as_ref() == "later.rb")));
            assert_eq!(reads.unattributed_reads(), 0);
        };
        autoload();
        reverse();
        assert_reads(&autoload);
        assert_reads(&reverse);
        analyzer.autoload_constant_files.read(
            &memo_attribution(&analyzer),
            |memo| {
                memo.invalidate_all();
                analyzer
                    .inner
                    .analyzer_store()
                    .retention_budget()
                    .run_pending_tasks();
            },
            |_| AuthorityInputs::SourceOf(&[Language::Ruby]),
        );
        analyzer.reverse_import_index.read(
            &memo_attribution(&analyzer),
            |memo| {
                memo.invalidate_all();
                analyzer
                    .inner
                    .analyzer_store()
                    .retention_budget()
                    .run_pending_tasks();
            },
            |_| AuthorityInputs::SourceOf(&[Language::Ruby]),
        );
        assert_reads(&autoload);
        assert_reads(&reverse);
    }
}

#[cfg(test)]
mod retention_budget_tests {
    use brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    fn evicted_ruby_mutation_result_stays_charged_until_last_holder_drops() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let baseline = budget.accounted_bytes();
        let cache = BudgetedKeyedCache::with_entry_cap(
            &budget,
            "ruby.test_mutation",
            Some(8),
            |key: &(Box<str>, Box<str>)| key.0.len() + key.1.len(),
            |_| 0,
        );
        let answer = cache.insert(("Widget".into(), "run".into()), true);
        cache.region().evict_all_for_test();
        assert!(budget.accounted_bytes() > baseline);
        drop(cache);
        assert!(budget.accounted_bytes() > baseline);
        drop(answer);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), baseline);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7210: ruby constants_by_identifier weigher omitted HashMap table slots"
    )]
    fn constants_by_identifier_charge_includes_table_slots_and_releases() {
        use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_core::retention_budget::{RetainedBytes, SelfCharged};
        use std::sync::Arc;

        let source: String = (0..64).map(|i| format!("class Widget{i}\nend\n")).collect();
        let fixture = AnalyzerFixture::new_for_language(Language::Ruby, &[("widgets.rb", &source)]);
        let analyzer =
            crate::analyzer::ruby::RubyAnalyzer::from_project(fixture.test_project().clone());
        let budget = analyzer.inner.analyzer_store().retention_budget().clone();
        let map = analyzer.constants_by_identifier();
        // This cell's own allocation charge, isolated from the rest of the budget.
        let charged = map.allocation_charge().bytes();
        let shared_estimate = (**map).retained_bytes();
        let entry_only: usize = map
            .iter()
            .map(|(name, units)| {
                name.capacity()
                    + units.capacity()
                        * std::mem::size_of::<brokk_bifrost_core::analyzer::CodeUnit>()
                    + units
                        .iter()
                        .map(|unit| unit.retained_bytes() - std::mem::size_of_val(unit))
                        .sum::<usize>()
            })
            .sum();
        assert!(map.len() >= 64, "{:?}", map.keys().collect::<Vec<_>>());
        // The old charge: the `Accounted` allocation holding the inline map,
        // plus the entry-only weigher result.
        let accounted_allocation = brokk_bifrost_core::allocation_size::allocation_size(
            std::mem::size_of::<
                brokk_bifrost_core::retention_budget::Accounted<
                    std::collections::HashMap<String, Vec<brokk_bifrost_core::analyzer::CodeUnit>>,
                >,
            >() + 2 * std::mem::size_of::<usize>(),
        );
        assert!(
            charged >= shared_estimate as u64,
            "charged {charged} < shared estimate {shared_estimate}"
        );
        let old_charge = (accounted_allocation + entry_only) as u64;
        assert!(
            charged > old_charge + 4096,
            "charged {charged} omits table slots over old entry-only charge {old_charge}"
        );

        // Releasing: once the cell is invalidated and no holder remains, the
        // allocation carrying that charge is freed and the region is empty.
        let released = Arc::downgrade(&map);
        drop(map);
        analyzer.constants_by_identifier.read(
            &memo_attribution(&analyzer),
            |memo| memo.invalidate_all(),
            |_| crate::analyzer::ruby::AuthorityInputs::SourceOf(&[Language::Ruby]),
        );
        let region = budget
            .snapshot()
            .regions
            .into_iter()
            .find(|region| region.name == "ruby.constants_by_identifier")
            .expect("constants_by_identifier region registered");
        assert_eq!(region.stats.entries, 0, "{region:?}");
        assert!(
            released.upgrade().is_none(),
            "invalidated map allocation stayed charged"
        );
        assert!(analyzer.constants_by_identifier().contains_key("Widget0"));
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19515: ledger-free Ruby authority hits hid unavailable Gemfile inputs"
)]
fn pinned_authority_inputs_are_replayed() {
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerQueryScope, capture_query_reads, multi_analyzer::resolve_analyzer,
        workspace::WorkspaceAnalyzer,
    };
    use brokk_bifrost_core::analyzer::project::FileSetProject;
    use std::{
        path::{Path, PathBuf},
        sync::{Arc, atomic::Ordering},
    };
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("app.rb"), "class App; end\n").unwrap();
    std::fs::write(root.path().join("Gemfile"), "gem 'zeitwerk'\n").unwrap();
    let project = Arc::new(FileSetProject::new(root.path(), [PathBuf::from("app.rb")]));
    let workspace =
        WorkspaceAnalyzer::build_ephemeral_footgun(project, Default::default()).unwrap();
    for _ in 0..2 {
        let view = workspace
            .pin_current_view(&brokk_bifrost_analysis::CancellationToken::new())
            .unwrap();
        let analyzer = view.analyzer().analyzer();
        let ruby = resolve_analyzer::<RubyAnalyzer>(analyzer).unwrap();
        let before = ruby.pinned_probe_count.load(Ordering::Relaxed);
        {
            let scope = AnalyzerQueryScope::new(analyzer);
            assert!(!analyzer.read_ledger_attached());
            assert!(ruby.canonical_sources_ready());
            assert_eq!(scope.read_completion(), Ok(()));
            let ((ready, receipt), _) = capture_query_reads(analyzer, || {
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                    analyzer,
                    || ruby.canonical_sources_ready(),
                )
            });
            assert!(ready);
            assert!(receipt.incomplete_reasons().is_empty());
        }
        assert_eq!(ruby.pinned_probe_count.load(Ordering::Relaxed), before);
        for _ in 0..2 {
            let _scope = AnalyzerQueryScope::new(analyzer);
            assert!(!analyzer.read_ledger_attached());
            ruby.semantic_facts();
            assert!(
                matches!(analyzer.current_query_read_completion(), Err(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(file)) if file.rel_path() == Path::new("Gemfile"))
            );
        }
        assert_eq!(ruby.pinned_probe_count.load(Ordering::Relaxed), before + 1);
        let _scope = AnalyzerQueryScope::new(analyzer);
        let (_, reads) = capture_query_reads(analyzer, || ruby.semantic_facts());
        assert!(reads.unattributed_reads() > 0);
        assert!(!reads.store_failed());
    }
}
