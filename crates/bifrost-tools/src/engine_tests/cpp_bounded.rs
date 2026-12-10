#[cfg(test)]
mod bounded_tests {
    use brokk_bifrost_analysis::analyzer::QueryScope;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::CallEvidence;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_core::analyzer::model::CodeUnit;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::CppReferenceNode;

    use brokk_bifrost_core::analyzer::cpp_facts::CppStructuredAliasTarget;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::analyzer::model::Range;

    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

    use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

    use tree_sitter::Tree;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::collapse_same_fqn_alias_spellings_with_targets;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::cpp_declarator_qualified_name_node;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::cpp_enclosing_local_scope;

    use brokk_bifrost_cpp::declarations::node_text as cpp_node_text;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::cpp_nodes_share_preprocessor_branch;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::cpp_recovered_function_declaration_scope;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::cpp_reference_node;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::cpp_type_alias_declaration_contains_node;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::cpp_written_reference_is_type_shaped;

    use brokk_bifrost_cpp::graph::resolver::is_c_source_file;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::parse_cpp_tree;

    use brokk_bifrost_core::path_utils::rel_path_string;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::resolve_cpp;

    use brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::resolve_cpp_bounded;

    use brokk_bifrost_cpp::graph::resolver::same_logical_symbol;

    use crate::searchtools::{DefinitionReferenceQuery, GetDefinitionParams};

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_core::analyzer::model::CodeUnitType;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#4271: visible same-FQN aliases with different structured targets were collapsed")]
    fn cpp_visible_same_fqn_aliases_with_different_targets_stay_distinct() {
        let root = std::env::temp_dir();
        let first_file = ProjectFile::new(&root, "first.hpp");
        let second_file = ProjectFile::new(&root, "second.hpp");
        let first = CodeUnit::with_signature(
            first_file.clone(),
            CodeUnitType::Class,
            "pkg",
            "Choice",
            Some("using Choice = Target;".to_string()),
            false,
        );
        let second = CodeUnit::with_signature(
            second_file.clone(),
            CodeUnitType::Class,
            "pkg",
            "Choice",
            Some("using Choice = Target;".to_string()),
            false,
        );
        assert!(same_logical_symbol(&first, &second));
        let first_target = CppStructuredAliasTarget::Named {
            components: vec!["FirstTarget".to_string()],
            global: false,
            arguments: None,
        };
        let second_target = CppStructuredAliasTarget::Named {
            components: vec!["SecondTarget".to_string()],
            global: false,
            arguments: None,
        };
        let mut aliases = vec![first, second];

        collapse_same_fqn_alias_spellings_with_targets(
            &mut aliases,
            |_| true,
            |_| true,
            |unit| {
                if unit.source() == &first_file {
                    Some(first_target.clone())
                } else {
                    Some(second_target.clone())
                }
            },
        );

        assert_eq!(aliases.len(), 2, "distinct targets must stay ambiguous");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4407: ABI 15 template type references must retain type identity"
    )]
    fn cpp_template_type_classifier_rejects_expression_shapes() {
        let source = r#"
namespace app {
namespace matchers {
    template <typename T> class MatcherBase {};
    namespace detail {
        template <typename... Ts> class MatchAllOfGeneric {};
    }
    using Positive = detail::MatchAllOfGeneric<int, MatcherBase<long>>;
}
}
template <typename T> constexpr int make_value();
void valid_function_body() {
    int value = make_value<int>();
    auto address = &make_value<int>;
    using CallType = decltype(make_value<int>());
    (void)value;
    (void)address;
}
namespace public_api {
template <typename T> struct Gate {};
namespace detail {
    template <typename... Ts> struct Pair {};
    template <typename T, typename U> struct Box {};
}
template <typename L, typename R>
detail::Box<L, detail::Pair<L, Gate<R>>> ready(L lhs, R rhs) { return {}; }
}
"#;
        let tree = parse_cpp_tree(source).expect("C++ tree");
        let node_for = |needle: &str, occurrence: usize| {
            let start = source
                .match_indices(needle)
                .nth(occurrence)
                .map(|(start, _)| start)
                .expect("needle occurrence");
            tree.root_node()
                .named_descendant_for_byte_range(start, start + needle.len())
                .expect("named node at needle")
        };

        let positive = node_for("MatcherBase<long>", 0);
        assert_eq!(positive.kind(), "template_type");
        let positive_name = positive.child_by_field_name("name").expect("positive name");
        assert!(matches!(
            cpp_reference_node(positive_name),
            Some(CppReferenceNode::Type(_))
        ));

        let public_positive = node_for("Gate<R>", 0);
        assert_eq!(public_positive.kind(), "template_function");
        let public_arguments = public_positive
            .parent()
            .expect("public positive template arguments");
        assert_eq!(public_arguments.kind(), "template_argument_list");
        let public_template = public_arguments
            .parent()
            .expect("public positive template type");
        assert_eq!(public_template.kind(), "template_type");
        assert_eq!(
            public_template.child_by_field_name("arguments"),
            Some(public_arguments)
        );
        let public_qualified = public_template
            .parent()
            .expect("public positive qualified identifier");
        assert_eq!(public_qualified.kind(), "qualified_identifier");
        assert_eq!(
            public_qualified.child_by_field_name("name"),
            Some(public_template)
        );
        let public_descriptor = public_qualified
            .parent()
            .expect("public positive type descriptor");
        assert_eq!(public_descriptor.kind(), "type_descriptor");
        assert_eq!(
            public_descriptor.child_by_field_name("type"),
            Some(public_qualified)
        );
        let public_name = public_positive
            .child_by_field_name("name")
            .expect("public positive name");
        assert!(matches!(
            cpp_reference_node(public_name),
            Some(CppReferenceNode::Type(_))
        ));

        let call = node_for("make_value<int>", 0);
        assert_eq!(call.kind(), "template_function");
        let call_name = call.child_by_field_name("name").expect("call name");
        assert!(matches!(
            cpp_reference_node(call_name),
            Some(CppReferenceNode::Call(_))
        ));

        let address = node_for("make_value<int>", 1);
        assert_eq!(address.kind(), "template_function");
        let address_name = address.child_by_field_name("name").expect("address name");
        assert!(cpp_reference_node(address_name).is_none());

        let decltype_call = node_for("make_value<int>", 2);
        assert_eq!(decltype_call.kind(), "template_function");
        let decltype_name = decltype_call
            .child_by_field_name("name")
            .expect("decltype call name");
        assert!(matches!(
            cpp_reference_node(decltype_name),
            Some(CppReferenceNode::Call(_))
        ));
    }

    #[test]
    #[hardwon(
        "cd472d9c1eff: Checks a focused C++ namespace qualifier does not navigate to a neighboring type with similar range context"
    )]
    fn focused_namespace_qualifier_does_not_return_the_adjacent_type() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Cpp,
            &[(
                "main.cpp",
                "namespace helpers { struct Pool {}; }\nvoid owner() { helpers::Pool p; }\n",
            )],
        );
        let result = crate::searchtools::get_definitions_by_reference(
            fixture.analyzer.analyzer(),
            crate::searchtools::GetDefinitionByReferenceParams {
                references: vec![crate::searchtools::DefinitionContextReferenceQuery {
                    symbol: "owner".to_string(),
                    context: "void owner() { helpers::Pool p; }".to_string(),
                    target: "helpers".to_string(),
                }],
            },
        );

        assert!(
            result.results[0]
                .definitions
                .iter()
                .all(|definition| definition.name != "Pool"),
            "{result:#?}"
        );
    }

    #[test]
    #[hardwon(
        "1c570a35813e: Parser-recovery case verifies a recovered C++ function declaration still defines a local scope boundary"
    )]
    fn recovered_function_declaration_is_a_local_scope() {
        let source =
            "namespace n {\nprivate:\nvoid flatten(const T& value) BROKEN {\n{ value.type(); }\n";
        let tree = parse_cpp_tree(source).expect("C++ recovery tree");
        let focus = source.find("value.type").expect("parameter receiver");
        let node = tree
            .root_node()
            .named_descendant_for_byte_range(focus, focus + "value".len())
            .expect("focused receiver node");
        let scope = cpp_enclosing_local_scope(node).expect("recovered function scope");

        assert_eq!(scope.kind(), "declaration");
        assert!(cpp_recovered_function_declaration_scope(scope));
        assert_eq!(
            scope
                .child_by_field_name("declarator")
                .map(|node| node.kind()),
            Some("function_declarator")
        );
    }

    #[test]
    #[hardwon(
        "31982bd4d78a: Preprocessor fixture ensures recovered local declarations bind only within the same conditional branch"
    )]
    fn local_binding_recovery_matches_only_the_same_preprocessor_branch() {
        let source = r#"void use(int value);
void run(void) {
#if OUTER
    int same = 1;
#if INNER
    int nested = 2;
#else
    int sibling = 3;
#endif
    use(same);
#else
    int other = 4;
#endif
}
"#;
        let tree = parse_cpp_tree(source).expect("C++ tree");
        let node_at = |needle: &str, token: &str| {
            let start = source.find(needle).expect("fixture needle")
                + needle.find(token).expect("token in fixture needle");
            tree.root_node()
                .named_descendant_for_byte_range(start, start + token.len())
                .expect("fixture token node")
        };
        let reference = node_at("use(same)", "same");
        let same = node_at("int same", "same");
        let nested = node_at("int nested", "nested");
        let sibling = node_at("int sibling", "sibling");
        let other = node_at("int other", "other");

        assert!(cpp_nodes_share_preprocessor_branch(same, reference));
        assert!(!cpp_nodes_share_preprocessor_branch(nested, reference));
        assert!(!cpp_nodes_share_preprocessor_branch(sibling, reference));
        assert!(!cpp_nodes_share_preprocessor_branch(other, reference));
    }

    #[test]
    #[hardwon(
        "0e6df36dfa5d: C++ template fixture prevents a class alias from resolving recursively inside its own declaration argument"
    )]
    fn class_alias_is_not_visible_in_its_own_template_argument() {
        let source = r#"
namespace lib {
template<typename T> struct wrapper {};
struct value_type {};
struct holder {
    using value_type = wrapper<value_type>;
};
}
"#;
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("alias.hpp", source)]);
        let analyzer = fixture.analyzer.analyzer();
        let alias = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.fq_name().ends_with("holder$value_type"))
            .expect("member alias");
        let tree = parse_cpp_tree(source).expect("C++ tree");
        let start = source
            .find("wrapper<value_type>")
            .expect("alias right-hand type")
            + "wrapper<".len();
        let node = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + "value_type".len())
            .expect("alias right-hand type node");

        assert_eq!(node.kind(), "type_identifier");
        assert!(cpp_type_alias_declaration_contains_node(
            analyzer, &alias, node
        ));
    }

    #[test]
    fn capitalized_c_api_names_keep_the_c_cpp_shape_split() {
        let root = std::env::temp_dir();
        let c_file = ProjectFile::new(root.clone(), "main.c");
        let cpp_file = ProjectFile::new(root, "main.cpp");

        assert!(is_c_source_file(&c_file));
        assert!(!is_c_source_file(&cpp_file));
        assert!(cpp_written_reference_is_type_shaped("PQexec"));
        assert!(!cpp_written_reference_is_type_shaped("getenv"));
        assert!(is_c_source_file(&c_file) || !cpp_written_reference_is_type_shaped("PQexec"));
        assert!(!(is_c_source_file(&cpp_file) || !cpp_written_reference_is_type_shaped("PQexec")));
        assert!(is_c_source_file(&cpp_file) || !cpp_written_reference_is_type_shaped("getenv"));
    }

    #[test]
    #[hardwon(
        "0029e7d9886a: an unknown-arity C macro suppressed unanimous call-result receiver inference"
    )]
    fn unknown_macro_arity_uses_unanimous_c_call_return_type_for_receiver() {
        let source = r#"#include UNKNOWN_BUILD_HEADER
struct pending { struct pending *next; };
typedef struct pending pending_t;
struct ring { pending_t items[4]; int count; };
typedef struct ring ring_t;
pending_t *get(ring_t *ring, int index) { return &ring->items[index]; }
void advance(ring_t *ring) { get(ring, ring->count - 2)->next = 0; }
"#;
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("issue.c", source)]);
        let start = source.find("->next").expect("member use") + "->".len();
        let prefix = &source[..start];
        let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
        let column = prefix
            .rsplit_once('\n')
            .map_or(prefix, |(_, current)| current)
            .chars()
            .count()
            + 1;

        let result = crate::searchtools::get_definitions_by_location(
            fixture.analyzer.analyzer(),
            GetDefinitionParams {
                references: vec![DefinitionReferenceQuery {
                    path: "issue.c".to_string(),
                    line: Some(line),
                    column: Some(column),
                }],
            },
        );

        assert_eq!(result.results[0].status, "resolved", "{result:#?}");
        assert_eq!(
            result.results[0].definitions[0].fqn.as_deref(),
            Some("pending.next")
        );
    }

    #[test]
    #[hardwon("8ff0108f8253: definition navigation entered a non-callable prototype declaration")]
    fn definition_navigation_enters_only_callable_prototype_declarations() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Cpp,
            &[(
                "main.cpp",
                "struct Owner { int value; };\nvoid run();\nvoid run() {}\n",
            )],
        );
        let result = crate::searchtools::get_definitions_by_location(
            fixture.analyzer.analyzer(),
            GetDefinitionParams {
                references: vec![
                    DefinitionReferenceQuery {
                        path: "main.cpp".to_string(),
                        line: Some(1),
                        column: Some(20),
                    },
                    DefinitionReferenceQuery {
                        path: "main.cpp".to_string(),
                        line: Some(2),
                        column: Some(6),
                    },
                ],
            },
        );

        assert_ne!(result.results[0].status, "resolved", "{result:#?}");
        assert_eq!(result.results[1].status, "resolved", "{result:#?}");
        assert_eq!(
            result.results[1].definitions[0].start_line, 3,
            "{result:#?}"
        );
    }

    #[test]
    #[hardwon(
        "a787c7778210: canonical navigation lost a tagged struct body behind an identical typedef"
    )]
    fn reachable_identical_typedef_navigates_to_its_reachable_copy() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Cpp,
            &[
                (
                    "visible.hpp",
                    "typedef struct internal_tag public_name;\nstruct internal_tag { static void member(); };\n",
                ),
                (
                    "hidden.hpp",
                    "typedef struct internal_tag public_name;\nstruct internal_tag { static void member(); };\n",
                ),
                (
                    "use.cpp",
                    "#include \"visible.hpp\"\nvoid use() { public_name::member(); }\n",
                ),
            ],
        );

        let result = crate::searchtools::get_definitions_by_location(
            fixture.analyzer.analyzer(),
            GetDefinitionParams {
                references: vec![DefinitionReferenceQuery {
                    path: "use.cpp".to_string(),
                    line: Some(2),
                    column: Some(14),
                }],
            },
        );

        assert_eq!(result.results[0].status, "resolved", "{result:#?}");
        // Navigation answers with the alias the reference spells (#2430), and
        // of the two identical copies only the included one is reachable.
        let definitions = &result.results[0].definitions;
        assert!(
            definitions.iter().all(|definition| {
                definition.fqn.as_deref() == Some("public_name") && definition.path == "visible.hpp"
            }) && !definitions.is_empty(),
            "the typedef must navigate to its reachable copy: {result:#?}"
        );
    }

    #[test]
    #[hardwon("2cdd8b65c095: owner lookup failed through a reference declarator")]
    fn qualified_name_descends_through_reference_declarator() {
        let source = "C& C::operator<<(bool) { return helper(); }";
        let tree = parse_cpp_tree(source).expect("C++ tree");
        let function = tree
            .root_node()
            .named_child(0)
            .expect("function definition");
        let declarator = function
            .child_by_field_name("declarator")
            .expect("outer declarator");
        let qualified = cpp_declarator_qualified_name_node(declarator)
            .expect("qualified operator name through reference declarator");

        assert_eq!(qualified.kind(), "qualified_identifier");
        assert_eq!(cpp_node_text(qualified, source), "C::operator<<");
    }

    fn wide_deep_member_fixture() -> (
        AnalyzerFixture,
        ProjectFile,
        String,
        Tree,
        ResolvedReferenceSite,
    ) {
        let statements = (0..96)
            .map(|index| format!("    int value{index} = {index};\n"))
            .collect::<String>();
        let expression = format!("{}service{}->run()", "(".repeat(24), ")".repeat(24));
        let source = format!(
            "struct Service {{ void run() {{}} }};\n\n\
             void use(Service* service) {{\n{statements}    {expression};\n}}\n"
        );
        brokk_bifrost_analysis::analyzer::usages::test_support::wide_deep_member_fixture(
            Language::Cpp,
            "receiver.cpp",
            source,
            &expression,
            "run",
            parse_cpp_tree,
        )
    }

    #[test]
    #[hardwon(
        "eff59cd0d2a2: initializer inference rebuilt C++ bindings instead of reusing the seeded binding"
    )]
    fn initializer_inference_reuses_seeded_bindings() {
        let declarations = (1..=16)
            .map(|index| format!("    auto& value{index} = value{}.next();\n", index - 1))
            .collect::<String>();
        let source = format!(
            "class Node {{\npublic:\n    static Node& GetInstance();\n    Node& next();\n    int value();\n}};\n\n\
             int read(Node& value0) {{\n{declarations}    return value16.value();\n}}\n"
        );
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("chain.cpp", &source)]);
        let file = ProjectFile::new(fixture.project_root(), "chain.cpp");
        let tree = parse_cpp_tree(&source).expect("C++ tree");
        let start_byte = source.rfind("value()").expect("final member");
        let start_line = source[..start_byte]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count()
            + 1;
        let site = ResolvedReferenceSite {
            path: rel_path_string(&file),
            text: "value".to_string(),
            range: Range {
                start_byte,
                end_byte: start_byte + "value".len(),
                start_line,
                end_line: start_line,
            },
            focus_start_byte: start_byte,
            focus_end_byte: start_byte + "value".len(),
        };

        brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::reset_cpp_bindings_build_count_for_test();
        let analyzer = fixture.analyzer.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut context = DefinitionBatchContext::new(analyzer, scope.token());
        context.bounded_support.set_language(Language::Cpp);
        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let outcome = resolve_cpp(
            analyzer,
            token,
            &mut context,
            &file,
            &source,
            Some(&tree),
            &site,
            false,
            None,
            &mut CallEvidence::default(),
        );
        let builds = brokk_bifrost_cpp_analysis::analyzer::usages::get_definition::cpp::cpp_bindings_build_count_for_test();

        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Resolved,
            "unexpected lookup outcome: {outcome:?}"
        );
        assert_eq!(outcome.definitions.len(), 1);
        assert_eq!(outcome.definitions[0].fq_name(), "Node.value");
        assert_eq!(
            builds, 1,
            "initializer inference must reuse the source-ordered binding engine"
        );
    }

    #[test]
    fn bounded_cpp_wide_deep_walk_honors_mid_walk_cancellation() {
        let (fixture, file, source, tree, site) = wide_deep_member_fixture();
        let cancellation = CancellationToken::cancel_after_checks_for_test(12);
        let outcome = resolve_cpp_bounded(
            fixture.analyzer.analyzer(),
            &file,
            &source,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            Some(&cancellation),
        );

        assert!(matches!(outcome, BoundedResolution::Cancelled { .. }));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: prefetched C++ sibling dispatch cache hits dropped the chunk read receipt"
    )]
    fn cpp_prefetched_sibling_navigation_read_gap_receipt_18728() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationService, test_support::call_span,
        };
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            cpp_retained_censuses, dispatch_batch_sizes, with_navigation_gap,
        };
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use std::sync::Arc;
        let source: Arc<str> =
            Arc::from("void first() {}\nvoid second() {}\nvoid caller() { first(); second(); }\n");
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("sample.cpp", &source)]);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "sample.cpp");
        let mut first = call_span(&source, "first();");
        first.end_byte -= 1;
        let mut second = call_span(&source, "second();");
        second.end_byte -= 1;
        let gap_byte = source.rfind("second();").unwrap();
        let mut session = CallRelationService::dispatch_session_retained_across_calls(
            file.clone(),
            Arc::clone(&source),
        );
        let before = dispatch_batch_sizes().len();
        let ((first_answer, first_receipt), (second_answer, second_receipt), (_, cold_receipt)) =
            with_navigation_gap(gap_byte, || {
                let first_result = QueryReadReceipt::capture(analyzer, || {
                    let scope = AnalyzerQueryScope::new(analyzer);
                    session.dispatch_at_bounded(analyzer, scope.token(), &first, 100, None)
                });
                let second_result = QueryReadReceipt::capture(analyzer, || {
                    let scope = AnalyzerQueryScope::new(analyzer);
                    session.dispatch_at_bounded(analyzer, scope.token(), &second, 100, None)
                });
                let mut cold = CallRelationService::dispatch_session_retained_across_calls(
                    file.clone(),
                    Arc::clone(&source),
                );
                let cold_result = QueryReadReceipt::capture(analyzer, || {
                    let scope = AnalyzerQueryScope::new(analyzer);
                    cold.dispatch_at_bounded(analyzer, scope.token(), &second, 100, None)
                });
                (first_result, second_result, cold_result)
            });
        assert!(
            dispatch_batch_sizes()[before..].contains(&2),
            "batch did not run"
        );
        assert!(!first_answer.targets.is_empty() && !second_answer.targets.is_empty());
        assert!(first_answer.work.scanned_files > 0);
        assert_eq!(second_answer.work.scanned_files, 0);
        let censuses = cpp_retained_censuses();
        let retained = session.retained_bytes();
        for _ in 0..3 {
            let scope = AnalyzerQueryScope::new(analyzer);
            session.dispatch_at_bounded(analyzer, scope.token(), &second, 100, None);
            assert_eq!(session.retained_bytes(), retained);
        }
        assert_eq!(
            cpp_retained_censuses(),
            censuses,
            "cache hits must not repeat the batch census"
        );
        // A different candidate limit rebuilds the chunk at that limit, so a
        // warm session answers like a cold one at the same limit.
        let ((warm_limit_answer, warm_limit_receipt), (cold_limit_answer, cold_limit_receipt)) =
            with_navigation_gap(gap_byte, || {
                let warm = QueryReadReceipt::capture(analyzer, || {
                    let scope = AnalyzerQueryScope::new(analyzer);
                    session.dispatch_at_bounded(analyzer, scope.token(), &first, 1, None)
                });
                let mut cold = CallRelationService::dispatch_session_retained_across_calls(
                    file.clone(),
                    Arc::clone(&source),
                );
                let cold = QueryReadReceipt::capture(analyzer, || {
                    let scope = AnalyzerQueryScope::new(analyzer);
                    cold.dispatch_at_bounded(analyzer, scope.token(), &first, 1, None)
                });
                (warm, cold)
            });
        assert!(!cold_limit_receipt.incomplete_reasons().is_empty());
        assert_eq!(
            warm_limit_receipt.incomplete_reasons(),
            cold_limit_receipt.incomplete_reasons(),
            "a chunk held at another candidate limit must answer like a cold session"
        );
        assert_eq!(
            warm_limit_answer.targets.len(),
            cold_limit_answer.targets.len()
        );
        assert_eq!(session.cpp_limit_rebuilds_for_test(), 1);
        let scope = AnalyzerQueryScope::new(analyzer);
        session.dispatch_at_bounded(analyzer, scope.token(), &first, 100, None);
        session.dispatch_at_bounded(analyzer, scope.token(), &first, 1, None);
        assert_eq!(session.cpp_limit_rebuilds_for_test(), 1);
        assert!(!first_receipt.incomplete_reasons().is_empty());
        assert!(!cold_receipt.incomplete_reasons().is_empty());
        assert_eq!(
            second_receipt.incomplete_reasons(),
            cold_receipt.incomplete_reasons(),
            "prefetched sibling must retain its read gap"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: prefetched C++ sibling dispatch cache hits dropped the chunk read receipt"
    )]
    fn cpp_prefetch_chunk_receipts_are_demand_order_independent_18728() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            cpp_index_visits, dispatch_batch_sizes, with_cpp_prefetch_cap, with_navigation_gap,
        };
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use std::sync::Arc;
        let source: Arc<str> = Arc::from(format!(
            "void target() {{}} void caller() {{ {} }}",
            "target(); ".repeat(6)
        ));
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("sample.cpp", &source)]);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "sample.cpp");
        let facts = analyzer
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(&file))
            .expect("indexed C++ facts");
        assert_eq!(
            brokk_bifrost_analysis::analyzer::usages::call_shape::call_shapes_in_file(
                &facts,
                &file,
                usize::MAX
            )
            .len(),
            6
        );

        let spans = source
            .match_indices("target();")
            .map(|(start, _)| Range {
                start_byte: start,
                end_byte: start + "target()".len(),
                start_line: 0,
                end_line: 0,
            })
            .collect::<Vec<_>>();
        let last = *spans.last().unwrap();
        let mut warm = CallRelationService::dispatch_session_retained_across_calls(
            file.clone(),
            Arc::clone(&source),
        );
        let mut cold = CallRelationService::dispatch_session_retained_across_calls(file, source);
        let before = dispatch_batch_sizes().len();
        let visits = cpp_index_visits();
        let run = |session: &mut brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchSession, span: &Range| QueryReadReceipt::capture(analyzer, || {
            let scope = AnalyzerQueryScope::new(analyzer);
            session.dispatch_at_bounded(analyzer, scope.token(), span, 100, None)
        });
        with_cpp_prefetch_cap(4, || {
            with_navigation_gap(last.start_byte, || {
                let first = run(&mut warm, &spans[0]);
                let warm_last = run(&mut warm, &last);
                let cold_last = run(&mut cold, &last);
                assert!(
                    !first.0.targets.is_empty(),
                    "over-cap scalar lookup={:#?}; receipt={:?}",
                    first.0,
                    first.1.incomplete_reasons()
                );
                assert!(first.1.incomplete_reasons().is_empty());
                assert!(!cold_last.1.incomplete_reasons().is_empty());
                assert_eq!(warm_last.0.targets, cold_last.0.targets);
                assert_eq!(warm_last.1.digest(), cold_last.1.digest());
                assert_eq!(warm_last.1.channels(), cold_last.1.channels());
                assert_eq!(
                    warm_last.1.incomplete_reasons(),
                    cold_last.1.incomplete_reasons()
                );
            })
        });
        assert_eq!(
            cpp_index_visits() - visits,
            10,
            "each file index must stop after five distinct sites"
        );
        assert_eq!(
            &dispatch_batch_sizes()[before..],
            &[1, 1, 1],
            "above-cap calls must be scalar"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: optional C++ index failures polluted scalar dispatch receipts"
    )]
    fn cpp_failed_index_preparation_does_not_change_scalar_receipt_18728() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationService, test_support::call_span,
        };
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            dispatch_batch_sizes, with_cpp_index_failure,
        };
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use std::sync::Arc;
        let source: Arc<str> = Arc::from("void first() {} void caller() { first(); }");
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("sample.cpp", &source)]);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "sample.cpp");
        let mut span = call_span(&source, "first();");
        span.end_byte -= 1;
        let mut session = CallRelationService::dispatch_session_retained_across_calls(
            file.clone(),
            Arc::clone(&source),
        );
        let mut cold = CallRelationService::dispatch_session_for_one_call(file, source);
        let run = |session: &mut brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchSession| QueryReadReceipt::capture(analyzer, || {
            let scope = AnalyzerQueryScope::new(analyzer);
            session.dispatch_at_bounded(analyzer, scope.token(), &span, 100, None)
        });
        let before = dispatch_batch_sizes().len();
        let first = with_cpp_index_failure(|| run(&mut session));
        let second = run(&mut session);
        let cold = run(&mut cold);
        assert!(!first.0.targets.is_empty());
        assert_eq!(first.0.targets, second.0.targets);
        assert_eq!(first.0.targets, cold.0.targets);
        for receipt in [&second.1, &cold.1] {
            assert_eq!(first.1.digest(), receipt.digest());
            assert_eq!(first.1.channels(), receipt.channels());
            assert_eq!(first.1.incomplete_reasons(), receipt.incomplete_reasons());
        }
        assert_eq!(&dispatch_batch_sizes()[before..], &[1, 1, 1]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: operational batch failures were retained for later dispatches"
    )]
    fn cpp_operational_batch_is_not_retained_18728() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationService, test_support::call_span,
        };
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            dispatch_batch_sizes, dispatch_parse_count, with_navigation_failure,
        };
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use std::sync::Arc;
        let source: Arc<str> =
            Arc::from("void first() {} void second() {} void caller() { first(); second(); }");
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("sample.cpp", &source)]);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "sample.cpp");
        let mut first = call_span(&source, "first();");
        first.end_byte -= 1;
        let mut second = call_span(&source, "second();");
        second.end_byte -= 1;
        let mut session = CallRelationService::dispatch_session_retained_across_calls(
            file.clone(),
            Arc::clone(&source),
        );
        let before_batch = dispatch_batch_sizes().len();
        let before_parse = dispatch_parse_count();
        let (_, failed) = with_navigation_failure(second.start_byte, || {
            QueryReadReceipt::capture(analyzer, || {
                let scope = AnalyzerQueryScope::new(analyzer);
                session.dispatch_at_bounded(analyzer, scope.token(), &first, 100, None)
            })
        });
        assert!(failed.incomplete_reasons().iter().any(|r| matches!(
            r,
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StoreFailure(_)
        )));
        assert_eq!(
            dispatch_parse_count() - before_parse,
            1,
            "batch must reuse session parse"
        );
        assert_eq!(&dispatch_batch_sizes()[before_batch..], &[2]);
        let mut cold = CallRelationService::dispatch_session_retained_across_calls(file, source);
        let run = |session: &mut brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchSession| QueryReadReceipt::capture(analyzer, || {
            let scope = AnalyzerQueryScope::new(analyzer);
            session.dispatch_at_bounded(analyzer, scope.token(), &second, 100, None)
        });
        let (_, later) = run(&mut session);
        let (_, cold_receipt) = with_navigation_failure(first.start_byte, || run(&mut cold));
        assert!(later.incomplete_reasons().is_empty());
        // Cold's failed speculative batch replays the injected failure; compare with a
        // second cold request after it has discarded that batch.
        assert!(!cold_receipt.incomplete_reasons().is_empty());
        let (_, cold_scalar) = run(&mut cold);
        assert_eq!(later.digest(), cold_scalar.digest());
        assert_eq!(later.channels(), cold_scalar.channels());
        assert_eq!(later.incomplete_reasons(), cold_scalar.incomplete_reasons());
        assert_eq!(&dispatch_batch_sizes()[before_batch..], &[2, 1, 2, 1]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: automatic C++ batch receipts depended on demand order"
    )]
    fn cpp_whole_file_receipts_are_order_independent_18728() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationService, test_support::call_span,
        };
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::with_navigation_gap;
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use std::sync::Arc;
        let source: Arc<str> =
            Arc::from("void first() {} void second() {} void caller() { first(); second(); }");
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("sample.cpp", &source)]);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "sample.cpp");
        let mut first = call_span(&source, "first();");
        first.end_byte -= 1;
        let mut second = call_span(&source, "second();");
        second.end_byte -= 1;
        let mut a = CallRelationService::dispatch_session_retained_across_calls(
            file.clone(),
            Arc::clone(&source),
        );
        let mut b = CallRelationService::dispatch_session_retained_across_calls(file, source);
        let run = |session: &mut brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchSession, span: &Range| QueryReadReceipt::capture(analyzer, || {
            let scope = AnalyzerQueryScope::new(analyzer);
            session.dispatch_at_bounded(analyzer, scope.token(), span, 100, None)
        });
        with_navigation_gap(second.start_byte, || {
            let a1 = run(&mut a, &first);
            let a2 = run(&mut a, &second);
            let b2 = run(&mut b, &second);
            let b1 = run(&mut b, &first);
            for (left, right) in [(&a1, &b1), (&a2, &b2)] {
                assert!(!left.0.targets.is_empty());
                assert_eq!(left.0.targets, right.0.targets);
                assert_eq!(left.1.digest(), right.1.digest());
                assert_eq!(left.1.channels(), right.1.channels());
                assert_eq!(left.1.incomplete_reasons(), right.1.incomplete_reasons());
                assert!(!left.1.incomplete_reasons().is_empty());
            }
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: cancelled automatic batches disabled later requests"
    )]
    fn cpp_cancelled_batch_can_retry_18728() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationService, test_support::call_span,
        };
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            dispatch_batch_sizes, with_navigation_cancellation,
        };
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;
        use std::sync::Arc;
        let source: Arc<str> =
            Arc::from("void first() {} void second() {} void caller() { first(); second(); }");
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("sample.cpp", &source)]);
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "sample.cpp");
        let mut first = call_span(&source, "first();");
        first.end_byte -= 1;
        let token = CancellationToken::default();
        let mut session = CallRelationService::dispatch_session_retained_across_calls(file, source);
        let before = dispatch_batch_sizes().len();
        with_navigation_cancellation(first.start_byte, &token, || {
            let scope = AnalyzerQueryScope::new(analyzer);
            session.dispatch_at_bounded(analyzer, scope.token(), &first, 100, Some(&token));
        });
        assert!(token.is_cancelled());
        let scope = AnalyzerQueryScope::new(analyzer);
        let answer = session.dispatch_at_bounded(analyzer, scope.token(), &first, 100, None);
        assert!(!answer.targets.is_empty());
        assert_eq!(&dispatch_batch_sizes()[before..], &[2, 2]);
    }
    #[test]
    #[hardwon("#19624: callable member fields must hide same-named base methods")]
    fn cpp_bounded_callable_field_hides_base_method_19624() {
        let source = "struct Fun { void operator()(int); }; struct Base { void fp(int); void fun(int); void inherited(int); }; struct Derived : Base { void (*fp)(int); Fun fun; }; void use(Derived obj) { (obj.fp)(1); obj.fp(1); (obj.fun)(1); obj.fun(1); (obj.inherited)(1); }";
        let fixture = AnalyzerFixture::new_for_language(Language::Cpp, &[("field.cpp", source)]);
        let file = ProjectFile::new(fixture.project_root(), "field.cpp");
        let tree = parse_cpp_tree(source).expect("C++ tree");
        let mut failures = Vec::new();
        for (anchor, name, expected, is_field) in [
            ("(obj.fp)(1)", "fp", "Derived.fp", true),
            ("obj.fp(1)", "fp", "Derived.fp", true),
            ("(obj.fun)(1)", "fun", "Derived.fun", true),
            ("obj.fun(1)", "fun", "Derived.fun", true),
            ("(obj.inherited)(1)", "inherited", "Base.inherited", false),
        ] {
            let start = source.find(anchor).expect("anchor") + anchor.find(name).unwrap();
            let site = ResolvedReferenceSite {
                path: rel_path_string(&file),
                text: name.to_string(),
                range: Range {
                    start_byte: start,
                    end_byte: start + name.len(),
                    start_line: 1,
                    end_line: 1,
                },
                focus_start_byte: start,
                focus_end_byte: start + name.len(),
            };
            let result = resolve_cpp_bounded(
                fixture.analyzer.analyzer(),
                &file,
                source,
                Some(&tree),
                &site,
                ReceiverAnalysisBudget::default(),
                None,
            );
            match result {
                BoundedResolution::Complete { value, .. }
                    if value.definitions.len() == 1
                        && value.definitions[0].is_field() == is_field
                        && value.definitions[0].fq_name() == expected => {}
                _ => failures.push(anchor),
            }
        }
        assert!(failures.is_empty(), "wrong results: {failures:?}");
    }
}
