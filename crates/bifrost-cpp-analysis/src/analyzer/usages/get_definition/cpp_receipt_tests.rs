use super::*;
use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;

fn assert_replayed(cold: Vec<ReadKey>, warm: Vec<ReadKey>, label: &str) {
    let cold = HashSet::from_iter(cold.iter());
    let warm = HashSet::from_iter(warm.iter());
    assert!(
        cold.is_subset(&warm),
        "{label}: missing keys {:?}",
        cold.difference(&warm).collect::<Vec<_>>()
    );
}

#[test]
fn definition_class_ranges_replay_across_captures() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("target.cpp", "struct Target { int member; };\n")
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let mut state = CppDefinitionState::default();
    let CppDefinitionState {
        cpp_visibility: _, // definition_visibility_and_seed_entries_replay_independently
        cpp_live_sources_seeded: _, // definition_visibility_and_seed_entries_replay_independently
        cpp_structural_alias_paths: _, // definition_visibility_and_alias_replay_across_captures
        cpp_class_ranges: _, // definition_class_ranges_replay_across_captures
        cpp_class_range_builds: _, // instrumentation only
    } = &state;
    let (_, cold) = capture_query_reads(&analyzer, || state.cpp_class_ranges(&analyzer, &file));
    let (_, warm) = capture_query_reads(&analyzer, || state.cpp_class_ranges(&analyzer, &file));
    assert!(
        !cold.keys().is_empty(),
        "class range fill must read a dependency"
    );
    assert_replayed(cold.keys(), warm.keys(), "receipt");
    assert_eq!(cold.unattributed_reads(), 0);
    assert_eq!(warm.unattributed_reads(), 0);
    assert_eq!(state.cpp_class_range_builds, 1);
}

#[test]
fn visibility_selected_memos_replay_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::VisibilityIndex;
    for cache in [
        "callable_metadata",
        "macro_include_protection",
        "macro_environment",
        "compile_proven_guard_cells",
        "structured_include_fact_cells",
    ] {
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("target.cpp", "#ifndef TARGET_H\n#define TARGET_H\n#define VALUE 7\nint answer(int x) { return x + VALUE; }\n#endif\n")
            .build();
        let analyzer = CppAnalyzer::from_project(project.project().clone());
        let file = project.file("target.cpp");
        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.identifier() == "answer")
            .expect("answer");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let dispatch = CppDispatch::new(&analyzer, scope.token());
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            scope.token(),
            &dispatch.source(),
            &HashSet::from_iter([file.clone()]),
        );
        let run = || match cache {
            "callable_metadata" => {
                assert!(visibility.callable_arity(&target).is_some());
            }
            "macro_include_protection" => {
                visibility.macro_include_protection(&file);
            }
            "macro_environment" => {
                visibility.macro_environment(&file, usize::MAX);
            }
            "compile_proven_guard_cells" => {
                visibility.compile_proven_guards(&file);
            }
            "structured_include_fact_cells" => {
                visibility.has_unresolved_include_visible_before(&file, usize::MAX);
            }
            _ => unreachable!(),
        };
        let identity = || {
            brokk_bifrost_cpp::graph::resolver::receipt_test_support::selected_entry_identity(
                &visibility,
                &file,
                &target,
                cache,
            )
        };
        let inspect_entry = matches!(cache, "callable_metadata" | "macro_include_protection");
        if inspect_entry {
            assert_eq!(identity(), 0, "{cache}");
        }
        let (_, cold) = capture_query_reads(&analyzer, run);
        let filled = inspect_entry.then(identity);
        if let Some(entry) = filled {
            assert_ne!(entry, 0, "{cache}");
        }
        let (_, warm) = capture_query_reads(&analyzer, run);
        if let Some(entry) = filled {
            assert_eq!(identity(), entry, "{cache}");
        }
        assert!(!cold.keys().is_empty(), "{cache}: empty cold receipt");
        assert_replayed(cold.keys(), warm.keys(), cache);
        assert_eq!(cold.unattributed_reads(), 0, "{cache}");
        assert_eq!(warm.unattributed_reads(), 0, "{cache}");
    }
}

#[test]
fn definition_visibility_and_alias_replay_across_captures() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("target.cpp", "struct Target {}; using Alias = Target;\n")
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let alias = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Alias")
        .expect("alias");
    let scope = AnalyzerQueryScope::new(&analyzer);
    let mut state = CppDefinitionState::default();
    let (_, cold) = capture_query_reads(&analyzer, || {
        state.cpp_visibility(&analyzer, scope.token(), &analyzer, &file)
    });
    let (_, warm) = capture_query_reads(&analyzer, || {
        state.cpp_visibility(&analyzer, scope.token(), &analyzer, &file)
    });
    assert!(!cold.keys().is_empty());
    assert_replayed(cold.keys(), warm.keys(), "receipt");
    let mut context = DefinitionBatchContext::new(&analyzer, scope.token());
    let (first, cold) = capture_query_reads(&analyzer, || {
        cpp_structural_alias_paths(&mut context, &analyzer, &alias)
    });
    let (second, warm) = capture_query_reads(&analyzer, || {
        cpp_structural_alias_paths(&mut context, &analyzer, &alias)
    });
    assert!(!first.is_empty());
    assert_eq!(first, second);
    assert!(!cold.keys().is_empty());
    assert_replayed(cold.keys(), warm.keys(), "receipt");
}

#[test]
fn namespace_alias_cell_replays_across_captures() {
    use brokk_bifrost_cpp::graph::namespace_alias::NamespaceQualifierBinding;
    use brokk_bifrost_cpp::graph::resolver::VisibilityIndex;
    use brokk_bifrost_cpp::graph_support::CppSource;
    const SOURCE: &str =
        "namespace real { struct Target {}; }\nnamespace alias = real;\nalias::Target value;\n";
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("target.cpp", SOURCE)
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let scope = AnalyzerQueryScope::new(&analyzer);
    let dispatch = CppDispatch::new(&analyzer, scope.token());
    let visibility = VisibilityIndex::build(
        analyzer.read_capability(),
        &analyzer,
        scope.token(),
        &dispatch.source(),
        &HashSet::from_iter([file.clone()]),
    );
    let syntax = CppSource::prepared_syntax(&analyzer, scope.token(), &file).expect("syntax");
    let start = SOURCE.rfind("alias::Target").unwrap();
    let reference = syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(start, start + "alias::Target".len())
        .unwrap();
    let parts = vec!["alias".to_string(), "Target".to_string()];
    let run = || visibility.bind_namespace_qualifier(&file, reference, &parts, false, &[]);
    let identity = || {
        brokk_bifrost_cpp::graph::resolver::receipt_test_support::namespace_inner_identity(
            &visibility,
            &file,
        )
    };
    assert_eq!(identity(), 0);
    let (first, cold) = capture_query_reads(&analyzer, run);
    let filled = identity();
    assert_ne!(filled, 0);
    let (second, warm) = capture_query_reads(&analyzer, run);
    assert_eq!(identity(), filled);
    assert!(matches!(first, NamespaceQualifierBinding::Bound { .. }));
    assert_eq!(first, second);
    assert!(!cold.keys().is_empty());
    assert_replayed(cold.keys(), warm.keys(), "receipt");
}

#[test]
fn effective_using_projection_replays_across_captures() {
    use brokk_bifrost_cpp::graph::extractor::effective_using_bindings_for_name;
    use brokk_bifrost_cpp::graph::resolver::VisibilityIndex;
    use brokk_bifrost_cpp::graph_support::CppSource;
    const SOURCE: &str = "namespace ns { struct Target {}; }\nusing ns::Target;\nTarget value;\n";
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("target.cpp", SOURCE)
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let scope = AnalyzerQueryScope::new(&analyzer);
    let dispatch = CppDispatch::new(&analyzer, scope.token());
    let visibility = VisibilityIndex::build(
        analyzer.read_capability(),
        &analyzer,
        scope.token(),
        &dispatch.source(),
        &HashSet::from_iter([file.clone()]),
    );
    let syntax = CppSource::prepared_syntax(&analyzer, scope.token(), &file).expect("syntax");
    let imports = visibility.ordinary_type_import_cell(&file);
    let run = || {
        effective_using_bindings_for_name(
            &visibility,
            &imports,
            &file,
            syntax.tree().root_node(),
            SOURCE,
            "Target",
        )
    };
    let identity = || {
        brokk_bifrost_cpp::graph::resolver::receipt_test_support::using_projection_inner_identity(
            &imports, "Target",
        )
    };
    assert_eq!(identity(), 0);
    let (first, cold) = capture_query_reads(&analyzer, run);
    let filled = identity();
    assert_ne!(filled, 0);
    let (second, warm) = capture_query_reads(&analyzer, run);
    assert_eq!(identity(), filled);
    assert!(!first.is_empty());
    assert_eq!(first.len(), second.len());
    assert!(!cold.keys().is_empty());
    assert_replayed(cold.keys(), warm.keys(), "receipt");
}

#[test]
fn private_visibility_accessors_replay_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support};
    for (case, identifier) in [
        ("alias_cells", "Target"),
        ("visible_parser_alias_name_sets", "Target"),
        ("include_path_admission_cells", "Target"),
        ("field_type_facts", "member"),
        ("structured_alias_targets", "Alias"),
        ("callable_comparables", "answer"),
        ("precise_parent_cache", "member"),
        ("c_tag_kind_cache", "Target"),
        ("macro_event_name_sets", "Target"),
        ("callable_reference_specs", "answer"),
        ("callable_parameter_macro_arities", "answer"),
        ("comparable_name_declarations", "Target"),
        ("c_tag_complete_definition_cache", "Target"),
    ] {
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("target.cpp", "#define VALUE 7\nstruct Target { int member; };\nusing Alias = Target;\nint answer(int x) { return x + VALUE; }\n")
            .build();
        let analyzer = CppAnalyzer::from_project(project.project().clone());
        let file = project.file("target.cpp");
        let unit = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.identifier() == identifier)
            .expect("fixture declaration");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let dispatch = CppDispatch::new(&analyzer, scope.token());
        let graph = dispatch.source();
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            scope.token(),
            &graph,
            &HashSet::from_iter([file.clone()]),
        );
        let run = || receipt_test_support::exercise(&visibility, &graph, &file, &unit, case);
        assert_eq!(
            receipt_test_support::entry_identity(&visibility, &file, &unit, case),
            0,
            "{case}: unexpectedly warm"
        );
        let (_, cold) = capture_query_reads(&analyzer, run);
        let filled = receipt_test_support::entry_identity(&visibility, &file, &unit, case);
        assert_ne!(filled, 0, "{case}: no cached fill");
        let (_, warm) = capture_query_reads(&analyzer, run);
        assert_eq!(
            receipt_test_support::entry_identity(&visibility, &file, &unit, case),
            filled,
            "{case}: entry replaced"
        );
        assert!(!cold.keys().is_empty(), "{case}: empty fill receipt");
        assert_replayed(cold.keys(), warm.keys(), case);
        assert_eq!(cold.unattributed_reads(), 0, "{case}");
        assert_eq!(warm.unattributed_reads(), 0, "{case}");
    }
}

#[test]
fn parser_alias_match_replays_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::VisibilityIndex;
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("types.h", "struct Hidden {};\nusing Public = Hidden;\n")
        .file("consumer.cpp", "#include \"types.h\"\nPublic value;\n")
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("consumer.cpp");
    let scope = AnalyzerQueryScope::new(&analyzer);
    let dispatch = CppDispatch::new(&analyzer, scope.token());
    let visibility = VisibilityIndex::build(
        analyzer.read_capability(),
        &analyzer,
        scope.token(),
        &dispatch.source(),
        &HashSet::from_iter([file.clone()]),
    );
    let target = visibility
        .visible_identifier_candidates(&file, "Hidden")
        .next()
        .expect("visible type");
    let run = || visibility.parser_alias_name_may_resolve_to_target(&file, "Public", target);
    let (first, cold) = capture_query_reads(&analyzer, run);
    let traversals = visibility.parser_alias_fallback_file_count_for_test();
    let (second, warm) = capture_query_reads(&analyzer, run);
    assert!(first && second);
    assert!(traversals > 0);
    assert_eq!(
        visibility.parser_alias_fallback_file_count_for_test(),
        traversals
    );
    assert!(!cold.keys().is_empty());
    assert_replayed(cold.keys(), warm.keys(), "receipt");
}

#[test]
fn macro_parse_memos_replay_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support};
    for case in [
        "macro_replacements",
        "macro_local_binding_templates",
        "macro_replacement_bodies",
        "macro_type_parameters",
    ] {
        let project = InlineTestProject::with_language(Language::Cpp)
            .file(
                "target.cpp",
                "#define DECL(T) T local\nvoid f() { DECL(int); }\n",
            )
            .build();
        let analyzer = CppAnalyzer::from_project(project.project().clone());
        let file = project.file("target.cpp");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let dispatch = CppDispatch::new(&analyzer, scope.token());
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            scope.token(),
            &dispatch.source(),
            &HashSet::from_iter([file.clone()]),
        );
        let binding = receipt_test_support::macro_binding(&visibility, &file);
        let run = || receipt_test_support::exercise_macro(&visibility, &binding, case);
        assert_eq!(
            receipt_test_support::macro_entry_identity(&visibility, &binding, case),
            0,
            "{case}"
        );
        let (_, cold) = capture_query_reads(&analyzer, run);
        let filled = receipt_test_support::macro_entry_identity(&visibility, &binding, case);
        assert_ne!(filled, 0, "{case}");
        let (_, warm) = capture_query_reads(&analyzer, run);
        assert_eq!(
            receipt_test_support::macro_entry_identity(&visibility, &binding, case),
            filled,
            "{case}"
        );
        assert_replayed(cold.keys(), warm.keys(), case);
        assert_eq!(cold.unattributed_reads(), 0, "{case}");
        assert_eq!(warm.unattributed_reads(), 0, "{case}");
    }
}

#[test]
fn syntax_visibility_memos_replay_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support};
    use brokk_bifrost_cpp::graph_support::CppSource;
    for case in [
        "structured_include_fact_cells",
        "include_activation_cells",
        "conditional_include_projection_cells",
        "indexed_structural_class_scopes",
        "indexed_enclosing_owner_scopes",
        "macro_lexical_indexes",
    ] {
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("types.h", "struct Parent {};\n")
            .file(
                "target.cpp",
                "#include \"types.h\"\nstruct Target : Parent { int member; };\n",
            )
            .build();
        let analyzer = CppAnalyzer::from_project(project.project().clone());
        let file = project.file("target.cpp");
        let donor = project.file("types.h");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let dispatch = CppDispatch::new(&analyzer, scope.token());
        let graph = dispatch.source();
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            scope.token(),
            &graph,
            &HashSet::from_iter([file.clone()]),
        );
        let syntax = CppSource::prepared_syntax(&analyzer, scope.token(), &file).expect("syntax");
        let mut stack = vec![syntax.tree().root_node()];
        let class = loop {
            let node = stack.pop().expect("class node");
            if node.kind() == "struct_specifier" {
                break node;
            }
            stack.extend((0..node.named_child_count()).filter_map(|i| node.named_child(i)));
        };
        let run = || {
            receipt_test_support::exercise_syntax(
                &visibility,
                &graph,
                &file,
                &donor,
                &syntax,
                class,
                case,
            )
        };
        assert_eq!(
            receipt_test_support::syntax_entry_identity(&visibility, &file, &donor, class, case),
            0,
            "{case}"
        );
        let (_, cold) = capture_query_reads(&analyzer, run);
        let filled =
            receipt_test_support::syntax_entry_identity(&visibility, &file, &donor, class, case);
        assert_ne!(filled, 0, "{case}");
        let (_, warm) = capture_query_reads(&analyzer, run);
        assert_eq!(
            receipt_test_support::syntax_entry_identity(&visibility, &file, &donor, class, case),
            filled,
            "{case}"
        );
        assert_replayed(cold.keys(), warm.keys(), case);
        assert_eq!(cold.unattributed_reads(), 0, "{case}");
        assert_eq!(warm.unattributed_reads(), 0, "{case}");
    }
}

#[test]
fn outer_visibility_cells_replay_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support};
    for case in [
        "ordinary_type_import_cells",
        "namespace_alias_sites",
        "macro_event_cells",
        "macro_environment_checkpoints",
        "project_using_index",
    ] {
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("target.cpp", "namespace ns { struct Target {}; }\nusing ns::Target;\n#define VALUE 7\nTarget value;\n")
            .build();
        let analyzer = CppAnalyzer::from_project(project.project().clone());
        let file = project.file("target.cpp");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let dispatch = CppDispatch::new(&analyzer, scope.token());
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            scope.token(),
            &dispatch.source(),
            &HashSet::from_iter([file.clone()]),
        );
        let run = || receipt_test_support::exercise_outer_cell(&visibility, &file, case);
        assert_eq!(
            receipt_test_support::outer_cell_identity(&visibility, &file, case),
            0,
            "{case}"
        );
        let (_, cold) = capture_query_reads(&analyzer, run);
        let filled = receipt_test_support::outer_cell_identity(&visibility, &file, case);
        assert_ne!(filled, 0, "{case}");
        let (_, warm) = capture_query_reads(&analyzer, run);
        assert_eq!(
            receipt_test_support::outer_cell_identity(&visibility, &file, case),
            filled,
            "{case}"
        );
        assert_replayed(cold.keys(), warm.keys(), case);
        assert_eq!(cold.unattributed_reads(), 0, "{case}");
        assert_eq!(warm.unattributed_reads(), 0, "{case}");
    }
}

#[test]
fn nested_macro_cells_replay_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support as support};
    for checkpoint in [false, true] {
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("target.cpp", "#define VALUE 7\nint value = VALUE;\n")
            .build();
        let analyzer = CppAnalyzer::from_project(project.project().clone());
        let file = project.file("target.cpp");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let dispatch = CppDispatch::new(&analyzer, scope.token());
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            scope.token(),
            &dispatch.source(),
            &HashSet::from_iter([file.clone()]),
        );
        let fixture = support::prepare_nested_macro(&visibility, &file, checkpoint);
        let run = || support::exercise_nested_macro(&visibility, &file, &fixture, checkpoint);
        assert_eq!(support::nested_macro_identity(&fixture, checkpoint), 0);
        let (_, cold) = capture_query_reads(&analyzer, run);
        let filled = support::nested_macro_identity(&fixture, checkpoint);
        assert_ne!(filled, 0);
        let (_, warm) = capture_query_reads(&analyzer, run);
        assert_eq!(support::nested_macro_identity(&fixture, checkpoint), filled);
        assert_replayed(cold.keys(), warm.keys(), "nested macro");
        assert_eq!(cold.unattributed_reads(), 0);
        assert_eq!(warm.unattributed_reads(), 0);
    }
}

#[test]
fn macro_lexical_template_replays_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support as support};
    use brokk_bifrost_cpp::graph_support::CppSource;
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "target.cpp",
            "#define DECL(T) T local\nvoid f() { DECL(int); }\n",
        )
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let scope = AnalyzerQueryScope::new(&analyzer);
    let dispatch = CppDispatch::new(&analyzer, scope.token());
    let visibility = VisibilityIndex::build(
        analyzer.read_capability(),
        &analyzer,
        scope.token(),
        &dispatch.source(),
        &HashSet::from_iter([file.clone()]),
    );
    let syntax = CppSource::prepared_syntax(&analyzer, scope.token(), &file).expect("syntax");
    let root = syntax.tree().root_node();
    let node = (0..root.named_child_count())
        .filter_map(|i| root.named_child(i))
        .find(|node| node.kind() == "preproc_function_def")
        .expect("macro definition");
    let run = || support::exercise_lexical_template(&visibility, &file, node, syntax.source());
    assert_eq!(
        support::lexical_template_identity(&visibility, &file, node),
        0
    );
    let (_, cold) = capture_query_reads(&analyzer, run);
    let filled = support::lexical_template_identity(&visibility, &file, node);
    assert_ne!(filled, 0);
    let (_, warm) = capture_query_reads(&analyzer, run);
    assert_eq!(
        support::lexical_template_identity(&visibility, &file, node),
        filled
    );
    assert_replayed(cold.keys(), warm.keys(), "receipt");
}

#[test]
fn class_agreement_replays_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support as support};
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("a.h", "struct Shared { int value; };\n")
        .file("b.h", "struct Shared { int value; };\n")
        .file(
            "target.cpp",
            "#include \"a.h\"\n#include \"b.h\"\nShared x;\n",
        )
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let mut units = analyzer
        .get_all_declarations()
        .into_iter()
        .filter(|unit| unit.identifier() == "Shared")
        .collect::<Vec<_>>();
    units.sort();
    assert_eq!(units.len(), 2);
    let scope = AnalyzerQueryScope::new(&analyzer);
    let dispatch = CppDispatch::new(&analyzer, scope.token());
    let graph = dispatch.source();
    let visibility = VisibilityIndex::build(
        analyzer.read_capability(),
        &analyzer,
        scope.token(),
        &graph,
        &HashSet::from_iter([file]),
    );
    let run = || support::exercise_class_pair(&visibility, &graph, &units[0], &units[1]);
    assert_eq!(
        support::class_pair_identity(&visibility, &units[0], &units[1]),
        0
    );
    let (_, cold) = capture_query_reads(&analyzer, run);
    let filled = support::class_pair_identity(&visibility, &units[0], &units[1]);
    assert_ne!(filled, 0);
    let (_, warm) = capture_query_reads(&analyzer, run);
    assert_eq!(
        support::class_pair_identity(&visibility, &units[0], &units[1]),
        filled
    );
    assert!(!cold.keys().is_empty());
    assert_replayed(cold.keys(), warm.keys(), "receipt");
}

#[test]
fn definition_visibility_and_seed_entries_replay_independently() {
    fn check<K: Eq + std::hash::Hash + Clone, V: Clone>(
        analyzer: &CppAnalyzer,
        memo: &mut DefinitionMemo<K, V>,
        key: K,
        label: &str,
    ) {
        let mut expected = None;
        memo.read_mut(&memo_attribution(analyzer), |entries, _| {
            let entry = Arc::clone(entries.get(&key).expect("entry filled"));
            expected = Some(entry.captured_reads().materialize_keys());
            Ok::<_, std::convert::Infallible>(entry)
        })
        .expect("entry inspection");
        let expected = expected.expect("receipt");
        assert!(!expected.is_empty(), "{label}: empty fill receipt");
        let (_, replayed) = capture_query_reads(analyzer, || {
            definition_memo_value(memo, analyzer, key, || {
                panic!("{label}: unexpected rebuild")
            })
        });
        assert_eq!(
            HashSet::from_iter(replayed.keys().iter()),
            HashSet::from_iter(expected.iter()),
            "{label}"
        );
        assert_eq!(replayed.unattributed_reads(), 0, "{label}");
    }
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("target.cpp", "struct Target {};\n")
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let scope = AnalyzerQueryScope::new(&analyzer);
    let mut state = CppDefinitionState::default();
    let (_, cold) = capture_query_reads(&analyzer, || {
        state.cpp_visibility(&analyzer, scope.token(), &analyzer, &file)
    });
    assert!(!cold.keys().is_empty());
    check(
        &analyzer,
        &mut state.cpp_live_sources_seeded,
        (),
        "cpp_live_sources_seeded",
    );
    check(&analyzer, &mut state.cpp_visibility, file, "cpp_visibility");
}

#[test]
fn effective_using_projection_cell_map_replays_across_captures() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support as support};
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "target.cpp",
            "namespace ns { struct Target {}; }\nusing ns::Target;\nTarget value;\n",
        )
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let scope = AnalyzerQueryScope::new(&analyzer);
    let dispatch = CppDispatch::new(&analyzer, scope.token());
    let visibility = VisibilityIndex::build(
        analyzer.read_capability(),
        &analyzer,
        scope.token(),
        &dispatch.source(),
        &HashSet::from_iter([file.clone()]),
    );
    let imports = visibility.ordinary_type_import_cell(&file);
    let identity = || support::using_projection_outer_identity(&imports, "Target");
    let run = || support::exercise_using_projection_cell(&imports, "Target");
    assert_eq!(identity(), 0);
    let (_, cold) = capture_query_reads(&analyzer, run);
    let filled = identity();
    assert_ne!(filled, 0);
    let (_, warm) = capture_query_reads(&analyzer, run);
    assert_eq!(identity(), filled);
    assert_replayed(cold.keys(), warm.keys(), "using projection cell map");
}

#[test]
fn namespace_alias_inner_receipt_replays_without_other_reads() {
    use brokk_bifrost_cpp::graph::resolver::{VisibilityIndex, receipt_test_support as support};
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "target.cpp",
            "namespace real { struct Target {}; }\nnamespace alias = real;\nalias::Target value;\n",
        )
        .build();
    let analyzer = CppAnalyzer::from_project(project.project().clone());
    let file = project.file("target.cpp");
    let scope = AnalyzerQueryScope::new(&analyzer);
    let dispatch = CppDispatch::new(&analyzer, scope.token());
    let visibility = VisibilityIndex::build(
        analyzer.read_capability(),
        &analyzer,
        scope.token(),
        &dispatch.source(),
        &HashSet::from_iter([file.clone()]),
    );
    let identity = || support::namespace_inner_identity(&visibility, &file);
    let run = || support::exercise_namespace_inner(&visibility, &file);
    assert_eq!(identity(), 0);
    let (first, cold) = capture_query_reads(&analyzer, run);
    let filled = identity();
    assert_ne!(filled, 0);
    let (second, warm) = capture_query_reads(&analyzer, run);
    assert_eq!(identity(), filled);
    assert!(first > 0);
    assert_eq!(first, second);
    assert!(!cold.keys().is_empty());
    assert_replayed(cold.keys(), warm.keys(), "namespace alias inner cell");
}
