//! The analyzer-bound half of [`brokk_bifrost_cpp::graph::resolver`]'s tests.
//!
//! They build real `CppAnalyzer`/`WorkspaceAnalyzer` fixtures and assert on the
//! resolver's interior memo counters, so they cannot follow the resolver across
//! the crate line -- the C++ crate names no analyzer type. The counters they
//! read are `test-support`-gated in the crate and reachable here because this
//! crate's dev-dependency on it turns that feature on.

use crate::analyzer::usages::cpp_graph::CppAuthoritativeUsageBatch;

use crate::analyzer::usages::cpp_graph::CppDispatch;

use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::CodeUnitType;

use crate::analyzer::CppAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_core::analyzer::model::{
    CppTemplateExpression, CppTemplateParameterMetadata, CppTemplateTerm,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_cpp::declarations::node_text;
use brokk_bifrost_cpp::graph::CppGraphSource;
use brokk_bifrost_cpp::graph::resolver::*;
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tree_sitter::{Node, Parser};

#[cfg(test)]
mod tests {

    use crate::analyzer::usages::cpp_graph::resolver_tests::*;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks;

    use brokk_bifrost_core::analyzer::fq_name::FqName;

    use brokk_bifrost_core::analyzer::fq_name::SegmentKind;

    use brokk_bifrost_core::analyzer::fq_name::segment_interner;
    use brokk_bifrost_core::analyzer::model::CallableArity;
    use brokk_bifrost_core::analyzer::model::CppTemplateParameterKind;
    use brokk_bifrost_test_macros::hardwon;
    use std::fs;

    fn structured_cpp_unit(
        source: ProjectFile,
        kind: CodeUnitType,
        segments: &[(&str, SegmentKind)],
        signature: Option<&str>,
    ) -> CodeUnit {
        let interner = segment_interner();
        let mut fq = FqName::new();
        for &(text, segment_kind) in segments {
            fq.push(interner.intern(text, segment_kind));
        }
        CodeUnit::from_fq(source, kind, fq, 1, signature.map(str::to_string), false)
    }

    fn template_atom(text: &str) -> CppTemplateExpression {
        CppTemplateExpression {
            text: text.to_string(),
            term: CppTemplateTerm::Atom {
                kind: "type_identifier".to_string(),
                text: text.to_string(),
            },
        }
    }

    fn assert_macro_environment_checkpoint_budget(
        visibility: &VisibilityIndex<'_>,
        event_count: usize,
        included_event_count: usize,
        initial_events: usize,
        checkpoint_message: &str,
        replay_message: &str,
    ) {
        let requests = visibility
            .macro_environment_request_count
            .load(Ordering::Relaxed);
        let applications = visibility
            .macro_event_application_count
            .load(Ordering::Relaxed);
        let bound = event_count
            + included_event_count
            + initial_events
            + requests * MACRO_ENVIRONMENT_CHECKPOINT_STRIDE;
        assert_eq!(
            visibility
                .macro_environment_checkpoint_build_count
                .load(Ordering::Relaxed),
            1,
            "{checkpoint_message}"
        );
        assert!(
            applications <= bound,
            "{replay_message}: {requests} requests applied {applications} events, above {bound}"
        );
    }

    #[test]
    fn ordinary_macro_resolution_selects_the_definition_after_undef() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let source = "#define VALUE 1\nint first[VALUE];\n#undef VALUE\n#define VALUE 2\nint second[VALUE];\n";
        fs::write(root.join("temporal.c"), source).expect("write temporal fixture");
        let file = ProjectFile::new(root.clone(), "temporal.c");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let token = query_scope.token();
        let graph = CppGraphSource::from_source(&cpp, token);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            token,
            &graph,
            &HashSet::from_iter([file.clone()]),
        );
        let prepared = cpp
            .prepared_syntax(token, &file)
            .expect("prepared temporal source");

        let reference = source.rfind("VALUE").expect("later reference");
        let node = prepared
            .tree()
            .root_node()
            .descendant_for_byte_range(reference, reference + "VALUE".len())
            .expect("later macro node");
        let OrdinaryMacroReferenceResolution::Resolved(target) =
            visibility.resolve_ordinary_macro_reference(&graph, &file, node, prepared.source())
        else {
            panic!("later macro reference must resolve");
        };

        assert_eq!(target.signature(), Some("#define VALUE 2"));
        assert_eq!(cpp.ranges(&target)[0].start_line, 4);
    }

    #[test]
    #[hardwon(
        "19d67be8be9c: Operation-count regression ensures repeated lookups within a small macro event frontier reuse work instead of replaying it"
    )]
    fn repeated_small_macro_frontier_requests_need_no_replay() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let source = "#define S(value) value\nint values[] = { S(1), S(2) };\n#undef S\n";
        fs::write(root.join("table.c"), source).expect("write macro table fixture");
        let file = ProjectFile::new(root.clone(), "table.c");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let token = query_scope.token();
        let graph = CppGraphSource::from_source(&cpp, token);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            token,
            &graph,
            &HashSet::from_iter([file.clone()]),
        );
        let frontiers = [
            source.find("S(1)").expect("first macro use"),
            source.find("S(2)").expect("second macro use"),
        ];

        for frontier in frontiers.into_iter().cycle().take(1_000) {
            drop(visibility.macro_environment(&file, frontier));
        }

        assert_eq!(
            visibility
                .macro_environment_checkpoint_build_count
                .load(Ordering::Relaxed),
            1,
            "one file builds one shared checkpoint vector"
        );
        assert_eq!(
            visibility
                .macro_environment_copy_count
                .load(Ordering::Relaxed),
            0,
            "references sharing a frontier in a small event set must reuse its checkpoint"
        );
        assert_eq!(
            visibility
                .macro_event_application_count
                .load(Ordering::Relaxed),
            2,
            "the define and undef are applied once while checkpoints are built"
        );
    }

    #[test]
    fn ordinary_macro_resolution_evaluates_exact_integer_conditions() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let source = "#define BITS 5\n#define LIMIT ((1U << BITS) - 1)\n#define VALUE (16 + 3)\n#if VALUE > LIMIT\n#define SELECTED VALUE\n#else\n#define SELECTED LIMIT\n#endif\nint selected[SELECTED];\n#if CONFIG_VALUE > LIMIT\n#define UNKNOWN 1\n#else\n#define UNKNOWN 2\n#endif\nint unknown[UNKNOWN];\n";
        fs::write(root.join("integer-condition.c"), source).expect("write integer fixture");
        let file = ProjectFile::new(root.clone(), "integer-condition.c");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let token = query_scope.token();
        let graph = CppGraphSource::from_source(&cpp, token);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            token,
            &graph,
            &HashSet::from_iter([file.clone()]),
        );
        let prepared = cpp
            .prepared_syntax(token, &file)
            .expect("prepared integer source");
        let resolve = |name: &str, start: usize| {
            let node = prepared
                .tree()
                .root_node()
                .descendant_for_byte_range(start, start + name.len())
                .expect("macro reference node");
            visibility.resolve_ordinary_macro_reference(&graph, &file, node, prepared.source())
        };

        let selected_start = source.rfind("SELECTED").expect("selected reference");
        let OrdinaryMacroReferenceResolution::Resolved(selected) =
            resolve("SELECTED", selected_start)
        else {
            panic!("decidable integer branch must resolve");
        };
        assert_eq!(selected.signature(), Some("#define SELECTED LIMIT"));

        let unknown_start = source.rfind("UNKNOWN").expect("unknown reference");
        assert!(matches!(
            resolve("UNKNOWN", unknown_start),
            OrdinaryMacroReferenceResolution::Ambiguous
        ));
    }

    #[test]
    #[hardwon(
        "#19577: macro replay re-evaluated arm conditions against macros changed inside the arm"
    )]
    fn macro_replay_selects_arms_before_their_macro_changes() {
        let cases = [
            (
                "ifdef",
                "#define FLAG 1\n#ifdef FLAG\n#undef FLAG\n#define RESULT 1\n#endif\n",
                true,
            ),
            (
                "if",
                "#define FLAG 1\n#if FLAG\n#undef FLAG\n#define RESULT 1\n#endif\n",
                true,
            ),
            (
                "elifdef",
                "#define FLAG 1\n#if 0\n#elifdef FLAG\n#undef FLAG\n#define RESULT 1\n#endif\n",
                true,
            ),
            (
                "elif",
                "#define FLAG 1\n#if 0\n#elif FLAG\n#undef FLAG\n#define RESULT 1\n#endif\n",
                true,
            ),
            (
                "ifndef",
                "#undef FLAG\n#ifndef FLAG\n#define FLAG 1\n#define RESULT 1\n#endif\n",
                true,
            ),
            (
                "elifndef",
                "#undef FLAG\n#if 0\n#elifndef FLAG\n#define FLAG 1\n#define RESULT 1\n#endif\n",
                true,
            ),
            (
                "absent",
                "#define FLAG 1\n#undef FLAG\n#ifdef FLAG\n#define RESULT 1\n#endif\n",
                false,
            ),
            (
                "nested",
                "#define OUTER 1\n#define INNER 1\n#ifdef OUTER\n#undef OUTER\n#ifdef INNER\n#define RESULT 1\n#endif\n#endif\n",
                true,
            ),
            (
                "repeated_include",
                "#define FLAG 1\n#include \"replay.h\"\n#undef RESULT\n#define FLAG 0\n#include \"replay.h\"\n",
                false,
            ),
            (
                "else",
                "#define FLAG 1\n#ifdef FLAG\n#undef FLAG\n#else\n#define RESULT 1\n#endif\n",
                false,
            ),
        ];
        // With 35 events the adaptive stride is two. RESULT is replayed
        // after a checkpoint taken immediately after FLAG was undefined.
        let mut cases = cases
            .into_iter()
            .map(|(label, source, expected)| (label, source.to_string(), expected))
            .collect::<Vec<_>>();
        let mut checkpoint_source = String::from("#define FLAG 1\n");
        for index in 0..32 {
            checkpoint_source.push_str(&format!("#define FILLER_{index} 1\n"));
        }
        checkpoint_source.push_str("#ifdef FLAG\n#undef FLAG\n#define RESULT 1\n#endif\n");
        cases.push(("checkpoint", checkpoint_source, true));
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::write(
            root.join("replay.h"),
            "#if FLAG\n#undef FLAG\n#define RESULT 1\n#endif\n",
        )
        .unwrap();
        let mut failures = Vec::new();
        for (label, source, expected) in cases {
            let file = ProjectFile::new(root.clone(), format!("{label}.cpp"));
            file.write(&source).unwrap();
            let cpp =
                CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                    root.clone(),
                    brokk_bifrost_core::analyzer::model::Language::Cpp,
                ));
            let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
            let token = scope.token();
            let graph = CppGraphSource::from_source(&cpp, token);
            let visibility = VisibilityIndex::build(
                cpp.read_capability(),
                &cpp,
                token,
                &graph,
                &HashSet::from_iter([file.clone()]),
            );
            let bound = visibility.names_a_macro_at(&file, "RESULT", usize::MAX);
            let replacement = visibility.object_macro_replacement_at(&file, "RESULT", usize::MAX);
            if bound != expected || replacement.as_deref() != expected.then_some("1") {
                failures.push((label, bound, replacement, expected));
            }
        }
        assert!(failures.is_empty(), "arm replay failures: {failures:?}");
    }

    #[test]
    fn unresolved_conditional_computed_include_taints_an_earlier_macro() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let source = "#define NUMPRI 5\n#if UNKNOWN_BACKEND\n#include UNKNOWN_BACKEND_HEADER\n#endif\nint pending[NUMPRI];\n";
        fs::write(root.join("missing-include.c"), source).expect("write include fixture");
        let file = ProjectFile::new(root.clone(), "missing-include.c");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let token = query_scope.token();
        let graph = CppGraphSource::from_source(&cpp, token);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            token,
            &graph,
            &HashSet::from_iter([file.clone()]),
        );
        let prepared = cpp
            .prepared_syntax(token, &file)
            .expect("prepared include source");
        let reference = source.rfind("NUMPRI").expect("macro reference");
        let node = prepared
            .tree()
            .root_node()
            .descendant_for_byte_range(reference, reference + "NUMPRI".len())
            .expect("macro reference node");

        assert!(matches!(
            visibility.resolve_ordinary_macro_reference(&graph, &file, node, prepared.source()),
            OrdinaryMacroReferenceResolution::Ambiguous
        ));
    }

    #[test]
    fn external_conditional_quoted_include_leaves_an_earlier_macro_exact() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let source = "#define NUMPRI 5\n#if UNKNOWN_BACKEND\n#include \"missing-backend.c\"\n#endif\nint pending[NUMPRI];\n";
        fs::write(root.join("external-include.c"), source).expect("write include fixture");
        let file = ProjectFile::new(root.clone(), "external-include.c");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let token = query_scope.token();
        let graph = CppGraphSource::from_source(&cpp, token);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            token,
            &graph,
            &HashSet::from_iter([file.clone()]),
        );
        let prepared = cpp
            .prepared_syntax(token, &file)
            .expect("prepared include source");
        let reference = source.rfind("NUMPRI").expect("macro reference");
        let node = prepared
            .tree()
            .root_node()
            .descendant_for_byte_range(reference, reference + "NUMPRI".len())
            .expect("macro reference node");

        let OrdinaryMacroReferenceResolution::Resolved(target) =
            visibility.resolve_ordinary_macro_reference(&graph, &file, node, prepared.source())
        else {
            panic!("an external include must leave the earlier definition exact");
        };
        assert_eq!(target.signature(), Some("#define NUMPRI 5"));
    }

    fn template_parameter(
        name: &str,
        variadic: bool,
        default: Option<&str>,
    ) -> CppTemplateParameterMetadata {
        CppTemplateParameterMetadata {
            name: name.to_string(),
            kind: CppTemplateParameterKind::Type,
            variadic,
            default: default.map(template_atom),
        }
    }

    fn template_pack_expansion(name: &str) -> CppTemplateExpression {
        CppTemplateExpression {
            text: format!("{name}..."),
            term: CppTemplateTerm::Node {
                kind: "parameter_pack_expansion".to_string(),
                children: vec![
                    CppTemplateTerm::Parameter(name.to_string()),
                    CppTemplateTerm::Atom {
                        kind: "...".to_string(),
                        text: "...".to_string(),
                    },
                ],
            },
        }
    }

    #[test]
    fn template_argument_binding_supports_terminal_parameter_packs() {
        let pack_only = [template_parameter("Args", true, None)];
        for arguments in [
            Vec::new(),
            vec![template_atom("One")],
            vec![template_atom("One"), template_atom("Two")],
        ] {
            let (expanded, bindings) = cpp_bind_template_arguments(&pack_only, &arguments)
                .expect("terminal pack must consume every remaining argument");
            assert_eq!(
                expanded
                    .iter()
                    .map(|argument| argument.text.as_str())
                    .collect::<Vec<_>>(),
                arguments
                    .iter()
                    .map(|argument| argument.text.as_str())
                    .collect::<Vec<_>>()
            );
            assert!(matches!(
                bindings.get("Args"),
                Some(CppTemplateTerm::Node { kind, children })
                    if kind == "parameter_pack" && children.len() == arguments.len()
            ));
        }

        let fixed_and_pack = [
            template_parameter("Head", false, Some("Default")),
            template_parameter("Tail", true, None),
        ];
        let (defaulted, _) = cpp_bind_template_arguments(&fixed_and_pack, &[])
            .expect("the fixed default must precede an empty pack");
        assert_eq!(defaulted[0].text, "Default");
        let (many, bindings) = cpp_bind_template_arguments(
            &fixed_and_pack,
            &[
                template_atom("Head"),
                template_atom("One"),
                template_atom("Two"),
            ],
        )
        .expect("fixed parameter plus trailing pack");
        assert_eq!(many.len(), 3);
        assert!(matches!(
            bindings.get("Tail"),
            Some(CppTemplateTerm::Node { children, .. }) if children.len() == 2
        ));

        assert!(
            cpp_bind_template_arguments(&[template_parameter("Only", false, None)], &[]).is_none(),
            "a missing fixed argument without a default must fail"
        );
        assert!(
            cpp_bind_template_arguments(
                &[template_parameter("Only", false, None)],
                &[template_atom("One"), template_atom("Extra")],
            )
            .is_none(),
            "extra arguments without a pack must fail"
        );
        assert!(
            cpp_bind_template_arguments(
                &[
                    template_parameter("Pack", true, None),
                    template_parameter("Trailing", false, Some("Default")),
                ],
                &[template_atom("One")],
            )
            .is_none(),
            "a non-terminal pack is ambiguous and must fail closed"
        );
    }

    #[test]
    fn template_alias_target_expands_bound_parameter_packs() {
        let parameters = [
            template_parameter("Head", false, None),
            template_parameter("Tail", true, None),
        ];
        for arguments in [
            vec![template_atom("Head")],
            vec![template_atom("Head"), template_atom("One")],
            vec![
                template_atom("Head"),
                template_atom("One"),
                template_atom("Two"),
            ],
        ] {
            let (_, bindings) = cpp_bind_template_arguments(&parameters, &arguments)
                .expect("a fixed parameter and terminal pack must bind");
            let expanded = cpp_substitute_template_arguments(
                &[template_atom("Head"), template_pack_expansion("Tail")],
                &bindings,
            )
            .expect("a root pack expansion must flatten into target arguments");
            assert_eq!(
                expanded
                    .iter()
                    .map(|argument| &argument.term)
                    .collect::<Vec<_>>(),
                arguments
                    .iter()
                    .map(|argument| &argument.term)
                    .collect::<Vec<_>>()
            );
        }
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "a72b5d43660a: Complex Abseil-style conditional header fixture checks alternate same-FQN candidates are accepted only with single-source-file evidence and complementary guards"
    )]
    fn alternate_same_fqn_type_candidates_require_one_source_file() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let source_location = root.join("source_location.h");
        let consumer = root.join("consumer.cpp");
        let other_header = root.join("other_source_location.h");
        let other_namespace = root.join("other_namespace.h");
        fs::write(
            &source_location,
            r#"#pragma once
namespace absl {
#if defined(ABSL_USES_STD_SOURCE_LOCATION) && defined(ABSL_HAVE_STD_SOURCE_LOCATION)
ABSL_NAMESPACE_BEGIN
using SourceLocation = std::source_location;
ABSL_NAMESPACE_END
#else
ABSL_NAMESPACE_BEGIN
class SourceLocation {};
ABSL_NAMESPACE_END
#endif
}

"#,
        )
        .expect("write source-location fixture");
        fs::write(
            &consumer,
            "#include \"source_location.h\"\nvoid Use(absl::SourceLocation loc) {}\n",
        )
        .expect("write consumer fixture");
        fs::write(
            &other_header,
            "namespace absl {\n#if defined(OTHER)\nclass SourceLocation {};\n#endif\n}\n",
        )
        .expect("write duplicate source fixture");
        fs::write(
            &other_namespace,
            "namespace other {\n#if defined(OTHER)\nusing SourceLocation = int;\n#endif\n}\n",
        )
        .expect("write distinct-namespace fixture");
        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        let source_location = ProjectFile::new(root.clone(), "source_location.h");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let declarations = analyzer
            .get_all_declarations()
            .into_iter()
            .filter(|unit| {
                unit.kind() == CodeUnitType::Class
                    && unit.fq_name() == "absl.SourceLocation"
                    && unit.source() == &source_location
            })
            .collect::<Vec<_>>();
        assert_eq!(
            declarations.len(),
            2,
            "conditional class/alias declarations"
        );
        let class_decl = declarations
            .iter()
            .find(|unit| unit.signature().is_none())
            .expect("fallback class declaration");
        let alias_decl = declarations
            .iter()
            .find(|unit| {
                unit.signature()
                    .is_some_and(|signature| signature.starts_with("using"))
            })
            .expect("standard-library alias declaration");
        let roots = HashSet::from_iter([consumer.clone()]);
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            query_token,
            &CppGraphSource::from_source(&analyzer, query_token),
            &roots,
        );
        assert_eq!(
            visibility.unique_type_candidate_preserving_target(
                &CppGraphSource::from_source(&analyzer, query_token),
                &consumer,
                &[class_decl, alias_decl],
                class_decl,
            ),
            Some((*class_decl).clone()),
            "same-file conditional declarations preserve the selected target identity"
        );
        assert!(visibility.alternate_same_fqn_type_declarations(
            &CppGraphSource::from_source(&analyzer, query_token),
            &[class_decl, alias_decl],
            class_decl,
        ));
        assert!(visibility.complementary_same_fqn_type_declarations(
            &CppGraphSource::from_source(&analyzer, query_token),
            &[class_decl, alias_decl],
            class_decl,
        ));
        let unguarded_duplicate = CodeUnit::with_signature(
            source_location.clone(),
            CodeUnitType::Class,
            "absl",
            "SourceLocation",
            Some("using SourceLocation = int;".to_string()),
            false,
        );
        assert!(
            !visibility.alternate_same_fqn_type_declarations(
                &CppGraphSource::from_source(&analyzer, query_token),
                &[class_decl, alias_decl, &unguarded_duplicate],
                class_decl,
            ),
            "every candidate pair must be mutually exclusive"
        );

        let duplicate = CodeUnit::with_signature(
            ProjectFile::new(root.clone(), "other_source_location.h"),
            CodeUnitType::Class,
            "absl",
            "SourceLocation",
            Some("class SourceLocation".to_string()),
            false,
        );
        assert!(!visibility.alternate_same_fqn_type_declarations(
            &CppGraphSource::from_source(&analyzer, query_token),
            &[class_decl, &duplicate],
            class_decl,
        ));
        let other_namespace_decl = CodeUnit::with_signature(
            source_location.clone(),
            CodeUnitType::Class,
            "other",
            "SourceLocation",
            Some("using SourceLocation = std::source_location;".to_string()),
            false,
        );
        assert!(!visibility.alternate_same_fqn_type_declarations(
            &CppGraphSource::from_source(&analyzer, query_token),
            &[class_decl, &other_namespace_decl],
            class_decl,
        ));
    }

    #[test]
    #[hardwon(
        "#6325: a displaced #else under #ifdef gave the recovered class the first branch's guard; a displaced #elif must stay unproven"
    )]
    fn displaced_branch_directives_keep_conditional_same_fqn_candidates_exact() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        // Grammar 0.24.4 reads each `END #else|#elif BEGIN class` run as one
        // declaration holding the directive in an ERROR.
        fs::write(
            root.join("ifdef_location.h"),
            "namespace ifdef_ns {\n#ifdef USE_STD\nABSL_NAMESPACE_BEGIN\nusing SourceLocation = std::source_location;\nABSL_NAMESPACE_END\n#else\nABSL_NAMESPACE_BEGIN\nclass SourceLocation {};\nABSL_NAMESPACE_END\n#endif\n}\n",
        )
        .expect("write #ifdef fixture");
        fs::write(
            root.join("elif_location.h"),
            "namespace elif_ns {\n#if USE_STD\nABSL_NAMESPACE_BEGIN\nusing SourceLocation = std::source_location;\nABSL_NAMESPACE_END\n#elif USE_OTHER\nABSL_NAMESPACE_BEGIN\nclass SourceLocation {};\nABSL_NAMESPACE_END\n#endif\n}\n",
        )
        .expect("write #elif fixture");
        let consumer = root.join("consumer.cpp");
        fs::write(
            &consumer,
            "#include \"ifdef_location.h\"\n#include \"elif_location.h\"\nvoid Use(ifdef_ns::SourceLocation a, elif_ns::SourceLocation b) {}\n",
        )
        .expect("write consumer fixture");
        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            query_token,
            &CppGraphSource::from_source(&analyzer, query_token),
            &HashSet::from_iter([consumer]),
        );
        let all = analyzer.get_all_declarations();
        let pair = |header: &str, namespace: &str| {
            let source = ProjectFile::new(root.clone(), header);
            let declarations = all
                .iter()
                .filter(|unit| {
                    unit.kind() == CodeUnitType::Class
                        && unit.fq_name() == format!("{namespace}.SourceLocation")
                        && unit.source() == &source
                })
                .collect::<Vec<_>>();
            assert_eq!(declarations.len(), 2, "{header}: {declarations:#?}");
            let class_decl = *declarations
                .iter()
                .find(|unit| unit.signature().is_none())
                .expect("recovered class declaration");
            let alias_decl = *declarations
                .iter()
                .find(|unit| {
                    unit.signature()
                        .is_some_and(|signature| signature.starts_with("using"))
                })
                .expect("alias declaration");
            (class_decl, alias_decl)
        };

        let (class_decl, alias_decl) = pair("ifdef_location.h", "ifdef_ns");
        let source = CppGraphSource::from_source(&analyzer, query_token);
        assert!(
            visibility.alternate_same_fqn_type_declarations(
                &source,
                &[class_decl, alias_decl],
                class_decl
            ),
            "the #ifdef branches are mutually exclusive"
        );
        assert!(
            visibility.complementary_same_fqn_type_declarations(
                &source,
                &[class_decl, alias_decl],
                class_decl
            ),
            "the displaced #else completes the #ifdef family"
        );

        let (class_decl, alias_decl) = pair("elif_location.h", "elif_ns");
        assert!(
            !visibility.alternate_same_fqn_type_declarations(
                &source,
                &[class_decl, alias_decl],
                class_decl
            ),
            "a displaced #elif has no readable condition, so the class is not proven exclusive"
        );
        assert!(!visibility.complementary_same_fqn_type_declarations(
            &source,
            &[class_decl, alias_decl],
            class_decl
        ));
    }

    #[test]
    #[hardwon(
        "214260884c3e: Checks dependency traversal deduplicates a shared declaration dependency across lookup paths"
    )]
    fn bounded_visibility_walks_shared_declaration_dependencies_once() {
        const ROOT_COUNT: usize = 8;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        fs::write(
            root.join("types.h"),
            "struct Leaf {};\nstruct Selected { Leaf value; };\n",
        )
        .expect("write shared declarations");
        let mut roots = HashSet::default();
        for index in 0..ROOT_COUNT {
            let file = ProjectFile::new(root.clone(), format!("consumer_{index}.cpp"));
            file.write(format!("#include \"types.h\"\nSelected value_{index};\n"))
                .expect("write consumer");
            roots.insert(file);
        }

        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let graph = CppGraphSource::from_source(&cpp, query_token);

        reset_bounded_visibility_dependency_ast_node_count_for_test();
        let one_root = HashSet::from_iter([roots.iter().next().expect("one root").clone()]);
        let one_visibility =
            VisibilityIndex::build(cpp.read_capability(), &cpp, query_token, &graph, &one_root);
        let one_root_nodes = bounded_visibility_dependency_ast_node_count_for_test();
        assert_eq!(
            one_visibility
                .visible_identifier_candidates(one_root.iter().next().unwrap(), "Leaf")
                .count(),
            1
        );
        assert!(
            one_root_nodes > 0,
            "the fixture must walk dependency syntax"
        );

        reset_bounded_visibility_dependency_ast_node_count_for_test();
        reset_bounded_visibility_declaration_read_count_for_test();
        let all_visibility =
            VisibilityIndex::build(cpp.read_capability(), &cpp, query_token, &graph, &roots);
        let all_root_nodes = bounded_visibility_dependency_ast_node_count_for_test();
        for file in &roots {
            assert_eq!(
                all_visibility
                    .visible_identifier_candidates(file, "Leaf")
                    .count(),
                1
            );
        }
        assert_eq!(
            all_root_nodes, one_root_nodes,
            "dependency syntax is a property of the selected CodeUnit, not of each root that sees it"
        );
        assert_eq!(
            bounded_visibility_declaration_read_count_for_test(),
            ROOT_COUNT + 1,
            "each root and the shared donor source must be read once per visibility build"
        );
    }

    #[test]
    #[hardwon(
        "#1707+b2cb8b9315c2: Ensures field-source candidates are indexed for type visibility without incorrectly requiring global linkage"
    )]
    fn visible_identifier_index_skips_linkage_for_reachable_field_sources() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let left = ProjectFile::new(root.clone(), "left.cpp");
        let right = ProjectFile::new(root.clone(), "right.cpp");
        let shared = ProjectFile::new(root.clone(), "shared.h");
        let local = CodeUnit::new(shared.clone(), CodeUnitType::Field, "", "local_value");
        let external = CodeUnit::new(shared.clone(), CodeUnitType::Field, "", "shared_value");
        let visible = HashSet::from_iter([local.clone(), external.clone()]);
        let visible_by_file =
            HashMap::from_iter([(left.clone(), visible.clone()), (right.clone(), visible)]);
        let visible_source_files_by_root = HashMap::from_iter([
            (
                left.clone(),
                HashSet::from_iter([left.clone(), local.source().clone()]),
            ),
            (
                right.clone(),
                HashSet::from_iter([right.clone(), local.source().clone()]),
            ),
        ]);
        let cpp = visibility_analyzer(&visible_by_file);
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let (by_identifier, classification_count) =
            with_cpp_global_field_internal_linkage_classification_counter_for_test(|| {
                build_visible_identifier_index(
                    &CppGraphSource::from_source(&cpp, query_token),
                    &visible_by_file,
                    &visible_source_files_by_root,
                    &mut HashMap::default(),
                )
            });

        assert_eq!(
            classification_count, 0,
            "a field from a reachable source does not need linkage classification"
        );
        // issue_1184 exercises the authoritative internal-linkage/root-isolation behavior.
        // This fixture only guards that sharing the cache across roots preserves the buckets.
        for root in [&left, &right] {
            let bucket = by_identifier
                .get(root)
                .expect("visible identifier bucket for root");
            assert_eq!(
                bucket
                    .get("local_value")
                    .expect("shared field bucket")
                    .len(),
                1,
                "sharing the classification cache must not change the per-root local_value bucket"
            );
            assert_eq!(
                bucket
                    .get("shared_value")
                    .expect("shared field bucket")
                    .len(),
                1,
                "sharing the classification cache must not change the per-root shared_value bucket"
            );
        }
    }

    /// Owns the analyzer the borrowed index points at; keep it alive for as
    /// long as the returned index is used.
    fn visibility_analyzer(
        visible_by_file: &HashMap<ProjectFile, HashSet<CodeUnit>>,
    ) -> CppAnalyzer {
        let root = visible_by_file
            .keys()
            .next()
            .expect("test visibility needs at least one file")
            .root()
            .to_path_buf();
        CppAnalyzer::new(Arc::new(
            brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ),
        ))
    }

    fn visibility_index<'a>(
        cpp: &'a CppAnalyzer,
        token: QueryToken<'a>,
        visible_by_file: HashMap<ProjectFile, HashSet<CodeUnit>>,
    ) -> VisibilityIndex<'a> {
        VisibilityIndex::from_visible_files_for_test(
            cpp.read_capability(),
            cpp,
            token,
            visible_by_file,
        )
    }

    #[test]
    #[hardwon(
        "4c36b5b86e83: Checks template-id lookup keeps the resolved primary template when specialization metadata is absent"
    )]
    fn template_id_without_specialization_metadata_keeps_resolved_primary() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let legacy = CodeUnit::new(
            ProjectFile::new(root, "legacy.h"),
            CodeUnitType::Class,
            "",
            "legacy",
        );
        let visible_by_file =
            HashMap::from_iter([(consumer.clone(), HashSet::from_iter([legacy.clone()]))]);
        let cpp = visibility_analyzer(&visible_by_file);
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let visibility = visibility_index(&cpp, query_token, visible_by_file);
        let source = "legacy<int> value;";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("set C++ grammar");
        let tree = parser.parse(source, None).expect("parse template-id");
        let mut stack = vec![tree.root_node()];
        let mut type_node = None;
        while let Some(node) = stack.pop() {
            if node.kind() == "template_type" {
                type_node = Some(node);
                break;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert_eq!(
            visibility.resolve_type_node_result(
                &consumer,
                type_node.expect("template type node"),
                source,
            ),
            Ok(Some(legacy))
        );
    }

    #[test]
    #[hardwon(
        "4c36b5b86e83: Five hundred twelve nested terms must unify and substitute without recursive stack growth; no parser integration exercises these hand-built deep terms"
    )]
    fn deeply_nested_cpp_template_terms_use_stack_safe_matching_and_substitution() {
        let mut pattern = CppTemplateTerm::Parameter("T".to_string());
        let mut argument = CppTemplateTerm::Atom {
            kind: "primitive_type".to_string(),
            text: "int".to_string(),
        };
        for _ in 0..512 {
            pattern = CppTemplateTerm::Node {
                kind: "template_argument".to_string(),
                children: vec![pattern],
            };
            argument = CppTemplateTerm::Node {
                kind: "template_argument".to_string(),
                children: vec![argument],
            };
        }

        let parameters = std::iter::once("T").collect::<HashSet<_>>();
        let mut bindings = HashMap::default();
        assert!(cpp_unify_template_term(
            &pattern,
            &argument,
            &parameters,
            &mut bindings,
        ));
        let substituted =
            cpp_substitute_template_term(&pattern, &bindings).expect("bound deep template term");
        assert!(cpp_unify_template_term(
            &substituted,
            &argument,
            &HashSet::default(),
            &mut HashMap::default(),
        ));
    }

    #[test]
    #[hardwon(
        "#1496: Concurrent readers must share one macro checkpoint build, verified through counts and returned arities"
    )]
    fn concurrent_macro_arity_scans_share_one_checkpoint_build() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "consumer.cpp");
        let exact_header = ProjectFile::new(root.clone(), "exact.h");
        exact_header
            .write("#pragma once\n#define PAIR(value) value, value\n")
            .expect("write exact macro header");
        let conditional_header = ProjectFile::new(root.clone(), "conditional.h");
        conditional_header
            .write("#pragma once\n#define MAYBE_PAIR(value) value, value\n")
            .expect("write conditional macro header");
        file.write(
            "#include \"exact.h\"\n\
             #if ENABLE_CONDITIONAL\n\
             #include \"conditional.h\"\n\
             #endif\n\
             int target(int left, int right);\n\
             void use() {\n\
               target(PAIR(0));\n\
               target(MAYBE_PAIR(0));\n\
             }\n",
        )
        .expect("write macro consumer");

        let project = Arc::new(brokk_bifrost_core::analyzer::project::TestProject::new(
            &root,
            brokk_bifrost_core::analyzer::model::Language::Cpp,
        ));
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace should build");
        let cpp = resolve_analyzer::<CppAnalyzer>(workspace.analyzer()).expect("C++ analyzer");
        let query_scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(
            workspace.analyzer(),
        );
        let query_token = query_scope.token();
        let roots = HashSet::from_iter([file.clone()]);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            cpp,
            query_token,
            &CppDispatch::new(workspace.analyzer(), query_token).source(),
            &roots,
        );

        // Two workers race for the same file's macro environment. The checkpoint vector that
        // replaced the per-worker forward cursors is immutable once built, so both must reach
        // the same exact and fail-closed evidence off one build, one prepared tree, and one
        // parsed replacement.
        const WORKER_COUNT: usize = 2;
        let start = std::sync::Barrier::new(WORKER_COUNT);
        let evidence_by_worker = std::thread::scope(|scope| {
            let workers = (0..WORKER_COUNT)
                .map(|_| {
                    let worker_file = &file;
                    let worker_visibility = &visibility;
                    let start = &start;
                    scope.spawn(move || {
                        let prepared = cpp
                            .prepared_syntax(query_token, worker_file)
                            .expect("prepared macro consumer");
                        let mut stack = vec![prepared.tree().root_node()];
                        let mut calls = Vec::new();
                        while let Some(node) = stack.pop() {
                            if node.kind() == "call_expression"
                                && node
                                    .child_by_field_name("function")
                                    .is_some_and(|function| {
                                        node_text(function, prepared.source()) == "target"
                                    })
                            {
                                calls.push(node);
                            }
                            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(
                                node, &mut stack,
                            );
                        }
                        calls.sort_by_key(Node::start_byte);
                        start.wait();
                        calls
                            .into_iter()
                            .map(|call| {
                                worker_visibility.call_arity_evidence(
                                    worker_file,
                                    call,
                                    prepared.source(),
                                )
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("macro arity worker"))
                .collect::<Vec<_>>()
        });

        let expected = vec![CallArityEvidence::Exact(2), CallArityEvidence::Unknown];
        for evidence in &evidence_by_worker {
            assert_eq!(
                evidence, &expected,
                "a shared checkpoint vector must preserve exact and fail-closed evidence"
            );
        }
        assert_eq!(
            cpp.prepared_syntax_parse_count_for_test(&file),
            1,
            "concurrent macro replay must retain the request-scoped prepared tree"
        );
        assert_eq!(
            visibility
                .macro_environment_checkpoint_build_count
                .load(Ordering::Relaxed),
            1,
            "racing workers must share one checkpoint build per file, not one per worker"
        );
    }

    /// The cost contract the checkpoints exist for: however the requested
    /// positions jump around, one file costs its own event count once plus at
    /// most one stride of replay per request (#1496).
    #[test]
    #[hardwon(
        "#1496: Checks random macro positions replay no more than one stride each rather than rescanning event history"
    )]
    fn random_macro_environment_positions_replay_at_most_one_stride_each() {
        const EVENT_COUNT: usize = 256;
        const INCLUDED_EVENT_COUNT: usize = 40;
        const REQUEST_COUNT: usize = 300;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let header = ProjectFile::new(root.clone(), "bank.h");
        let mut header_source = String::from("#pragma once\n");
        for index in 0..INCLUDED_EVENT_COUNT {
            header_source.push_str(&format!("#define BANK_{index} {index}\n"));
        }
        header.write(&header_source).expect("write macro bank");
        let file = ProjectFile::new(root.clone(), "positions.cpp");
        let mut source = String::from("#include \"bank.h\"\n");
        for index in 0..EVENT_COUNT {
            source.push_str(&format!("#define EVENT_{index} {index}\n"));
        }
        file.write(&source).expect("write macro fixture");

        let project = Arc::new(brokk_bifrost_core::analyzer::project::TestProject::new(
            &root,
            brokk_bifrost_core::analyzer::model::Language::Cpp,
        ));
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace should build");
        let cpp = resolve_analyzer::<CppAnalyzer>(workspace.analyzer()).expect("C++ analyzer");
        let query_scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(
            workspace.analyzer(),
        );
        let query_token = query_scope.token();
        let roots = HashSet::from_iter([file.clone()]);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            cpp,
            query_token,
            &CppDispatch::new(workspace.analyzer(), query_token).source(),
            &roots,
        );

        let event_bytes = {
            let cell = visibility.macro_event_cell(&file);
            drop(visibility.macro_environment(&file, 0));
            cell.get()
                .expect("prepared macro events")
                .iter()
                .map(MacroEvent::byte)
                .collect::<Vec<_>>()
        };
        assert_eq!(event_bytes.len(), EVENT_COUNT + 1);

        // A fixed linear congruential sequence, so the positions jump both ways
        // and the pin replays identically on every run.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..REQUEST_COUNT {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let position = (state >> 33) as usize % event_bytes.len();
            drop(visibility.macro_environment(&file, event_bytes[position] + 1));
        }

        assert_macro_environment_checkpoint_budget(
            &visibility,
            EVENT_COUNT,
            INCLUDED_EVENT_COUNT,
            1,
            "the checkpoint vector must be built once for the requested file",
            "random-position requests must replay at most one stride each",
        );
    }

    #[test]
    #[hardwon(
        "#1707+b2cb8b9315c2: Checks unconditional include reachability is reused across separately built visibility indexes"
    )]
    fn unconditional_include_reachability_is_reused_across_visibility_indexes() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let bridge = ProjectFile::new(root.clone(), "bridge.h");
        let donor = ProjectFile::new(root.clone(), "donor.h");
        consumer
            .write("#include \"bridge.h\"\nint consume() { return target(); }\n")
            .expect("write consumer");
        bridge
            .write("#include \"donor.h\"\n")
            .expect("write bridge");
        donor.write("int target();\n").expect("write donor");

        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        let roots = HashSet::from_iter([consumer.clone()]);
        let first = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            query_token,
            &CppGraphSource::from_source(&analyzer, query_token),
            &roots,
        );
        let prepared = analyzer
            .prepared_syntax(query_token, &consumer)
            .expect("prepared consumer");
        assert!(
            first
                .include_activation_for_source(&analyzer, &consumer, prepared.as_ref(), &donor)
                .is_some(),
            "the direct include must reach the donor through the bridge"
        );

        let second = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            query_token,
            &CppGraphSource::from_source(&analyzer, query_token),
            &roots,
        );
        assert!(
            second
                .include_activation_for_source(&analyzer, &consumer, prepared.as_ref(), &donor)
                .is_some(),
            "the shared analyzer cache must preserve the include activation"
        );
        assert_eq!(
            analyzer.unconditional_include_reachability_cache_len_for_test(),
            1,
            "separate visibility indexes must reuse one reachability result"
        );
    }

    #[test]
    #[hardwon(
        "e3c20990a105: quicksilver round 4 on brokk-bifrost-cpp: include antichain lost the admissible complete-family path"
    )]
    fn conditional_include_projection_is_invariant_under_include_order() {
        for reverse in [false, true] {
            let temp = tempfile::tempdir().expect("temp dir");
            let root = temp.path().canonicalize().expect("canonical root");
            let complete =
                "#if defined(F)\n#include \"good.h\"\n#else\n#include \"empty.h\"\n#endif\n";
            let partial = "#if defined(F)\n#include \"bad.h\"\n#endif\n";
            let router = if reverse {
                format!("{partial}{complete}")
            } else {
                format!("{complete}{partial}")
            };
            for (path, source) in [
                ("consumer.cpp", "#include \"router.h\"\nTarget value;\n"),
                ("router.h", router.as_str()),
                ("good.h", "#include \"leaf.h\"\n"),
                ("bad.h", "#include \"leaf.h\"\n"),
                ("empty.h", ""),
                ("leaf.h", "#pragma once\nstruct Target {};\n"),
            ] {
                ProjectFile::new(root.clone(), path)
                    .write(source)
                    .expect("write fixture");
            }
            let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
            let leaf = ProjectFile::new(root.clone(), "leaf.h");
            let analyzer =
                CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                    root,
                    brokk_bifrost_core::analyzer::model::Language::Cpp,
                ));
            let scope =
                brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
            let token = scope.token();
            let visibility = VisibilityIndex::build(
                analyzer.read_capability(),
                &analyzer,
                token,
                &CppGraphSource::from_source(&analyzer, token),
                &HashSet::from_iter([consumer.clone()]),
            );
            let prepared = analyzer
                .prepared_syntax(token, &consumer)
                .expect("consumer tree");
            let target = analyzer
                .declarations(&leaf)
                .into_iter()
                .find(|unit| unit.identifier() == "Target")
                .expect("target declaration");
            let start = prepared
                .source()
                .find("Target value")
                .expect("type reference");
            let reference = prepared
                .tree()
                .root_node()
                .descendant_for_byte_range(start, start + "Target".len())
                .expect("type node");
            assert!(
                !visibility.external_type_candidate_visible_in_context(
                    &CppGraphSource::from_source(&analyzer, token),
                    &consumer,
                    &target,
                    reference
                ),
                "an unproved F must not establish visibility in either include order: reverse={reverse}"
            );
            let projections = visibility.conditional_include_projections_for_source(
                &consumer,
                prepared.as_ref(),
                &leaf,
            );
            // Both routes require F for proof. Candidate discovery still keeps
            // the complete-family route, which dominates the lone #if route.
            assert_eq!(projections.len(), 1, "reverse={reverse}");
            assert!(
                projections[0].partial_guards.is_empty(),
                "complete-family path lost: reverse={reverse}, partial={:?}",
                projections[0].partial_guards
            );
            assert_eq!(
                projections[0].required_guards,
                HashSet::from_iter([PreprocessorGuard::Defined("F".to_string())])
            );
        }
    }

    /// #2365: one guarded root include that fans out through a header diamond
    /// reaches `target.h` with both `{A}` and `{A, B}` guard sets at the same
    /// activation byte. Consumers only ask existence questions that are
    /// monotone in the guard set, so the index must keep only the
    /// inclusion-minimal set. Dense `#ifdef` lattices otherwise enumerate the
    /// powerset of path-union guard sets, which is what hung the QMK C
    /// forward differential with memory growing without bound.
    #[test]
    #[hardwon(
        "#2365: Checks guard projection removes supersets while preserving minimal conditions needed for visibility"
    )]
    fn conditional_include_projection_index_keeps_only_minimal_guard_sets() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let mid = ProjectFile::new(root.clone(), "mid.h");
        let x = ProjectFile::new(root.clone(), "x.h");
        let target = ProjectFile::new(root.clone(), "target.h");
        consumer
            .write("#if defined(A)\n#include \"mid.h\"\n#endif\n")
            .expect("write consumer");
        mid.write("#include \"x.h\"\n#if defined(B)\n#include \"target.h\"\n#endif\n")
            .expect("write mid");
        x.write("#include \"target.h\"\n").expect("write x");
        target.write("struct Target {};\n").expect("write target");

        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        let roots = HashSet::from_iter([consumer.clone()]);
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            query_token,
            &CppGraphSource::from_source(&analyzer, query_token),
            &roots,
        );
        let prepared = analyzer
            .prepared_syntax(query_token, &consumer)
            .expect("prepared consumer");

        let target_projections = visibility.conditional_include_projections_for_source(
            &consumer,
            prepared.as_ref(),
            &target,
        );
        assert_eq!(
            target_projections.len(),
            1,
            "the subsumed {{A, B}} path must be evicted by its {{A}} subset"
        );
        assert_eq!(
            target_projections[0].required_guards,
            HashSet::from_iter([PreprocessorGuard::Defined("A".to_string())]),
        );
        assert_eq!(
            visibility
                .conditional_include_projections_for_source(&consumer, prepared.as_ref(), &x)
                .len(),
            1
        );
        assert_eq!(
            visibility.conditional_include_projection_work_counts_for_test(),
            (1, 4),
            "one traversal: mid, x, target with {{A, B}} (later evicted), target with {{A}}"
        );
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "#1707+b2cb8b9315c2: Ensures shared include reachability does not merge distinct C and C++ compilation contexts"
    )]
    fn unconditional_include_reachability_keeps_c_and_cpp_contexts_separate() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let c_consumer = ProjectFile::new(root.clone(), "consumer.c");
        let cpp_consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let immutable_consumer = ProjectFile::new(root.clone(), "immutable.cpp");
        let mutated_consumer = ProjectFile::new(root.clone(), "mutated.cpp");
        let bridge = ProjectFile::new(root.clone(), "bridge.h");
        let donor = ProjectFile::new(root.clone(), "donor.h");
        c_consumer
            .write("#include \"bridge.h\"\nint consume_c() { return 0; }\n")
            .expect("write C consumer");
        cpp_consumer
            .write("#include \"bridge.h\"\nint consume_cpp() { return target(); }\n")
            .expect("write C++ consumer");
        immutable_consumer
            .write("#include \"bridge.h\"\nint consume_immutable() { return target(); }\n")
            .expect("write immutable C++ consumer");
        mutated_consumer
            .write(
                "#undef __cplusplus\n#include \"bridge.h\"\nint consume_mutated() { return target(); }\n",
            )
            .expect("write mutated C++ consumer");
        bridge
            .write("#ifdef __cplusplus\n#include \"donor.h\"\n#endif\n")
            .expect("write bridge");
        donor.write("int target();\n").expect("write donor");

        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        for (consumer, reaches) in [(c_consumer, false), (cpp_consumer, true)] {
            let roots = HashSet::from_iter([consumer.clone()]);
            let visibility = VisibilityIndex::build(
                analyzer.read_capability(),
                &analyzer,
                query_token,
                &CppGraphSource::from_source(&analyzer, query_token),
                &roots,
            );
            let prepared = analyzer
                .prepared_syntax(query_token, &consumer)
                .expect("prepared consumer");
            assert_eq!(
                visibility
                    .include_activation_for_source(&analyzer, &consumer, prepared.as_ref(), &donor)
                    .is_some(),
                reaches,
                "the include closure must respect the reference language"
            );
        }
        assert_eq!(
            analyzer.unconditional_include_reachability_cache_len_for_test(),
            2,
            "the cache must not reuse a C result for a C++ reference"
        );
        for (consumer, reaches) in [(&mutated_consumer, false), (&immutable_consumer, true)] {
            let roots = HashSet::from_iter([consumer.clone()]);
            let visibility = VisibilityIndex::build(
                analyzer.read_capability(),
                &analyzer,
                query_token,
                &CppGraphSource::from_source(&analyzer, query_token),
                &roots,
            );
            let prepared = analyzer
                .prepared_syntax(query_token, consumer)
                .expect("prepared shared-bridge consumer");
            assert_eq!(
                visibility
                    .include_activation_for_source(&analyzer, consumer, prepared.as_ref(), &donor,)
                    .is_some(),
                reaches,
                "the shared bridge must retain the consumer's mutation proof"
            );
        }
        assert_eq!(
            analyzer.unconditional_include_reachability_cache_len_for_test(),
            4,
            "each consumer retains its immutable root guard context"
        );
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    #[hardwon(
        "1c570a35813e: Real declaration/definition pair verifies a header default argument applies to the body target’s callable arity"
    )]
    fn cpp_callable_arity_applies_defaulted_header_to_definition_target() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let definition_file = ProjectFile::new(root.clone(), "api.cpp");
        let header_file = ProjectFile::new(root.clone(), "api.hpp");
        fs::write(
            header_file.abs_path(),
            "#define API\n".to_string()
                + "class XMLNode; class XMLElement;\n"
                + "class API XMLElement : public XMLNode {\n"
                + "public:\n"
                + "  const char* Name() const { return Value(); }\n"
                + "  const char* Attribute(const char* name, const char* value = 0) const;\n"
                + "};\n}\n",
        )
        .expect("write declaration fixture");
        fs::write(
            root.join("api.cpp"),
            "#include \"api.hpp\"\n".to_string()
                + "const char* XMLElement::Attribute(const char* name, const char* value) const {\n"
                + "  return value ? value : name;\n"
                + "}\n",
        )
        .expect("write definition fixture");
        let consumer_file = ProjectFile::new(root.clone(), "consumer.cpp");
        fs::write(
            consumer_file.abs_path(),
            "#include \"api.hpp\"\n".to_string()
                + "const char* consume(const XMLElement* element) {\n"
                + "  return element->Attribute(\"name\");\n"
                + "}\n",
        )
        .expect("write consumer fixture");
        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                &root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| {
                unit.is_function()
                    && unit.identifier() == "Attribute"
                    && unit.source() == &definition_file
            })
            .expect("out-of-line definition");
        let header_attribute = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| {
                unit.is_function()
                    && unit.identifier() == "Attribute"
                    && unit.source() == &header_file
            })
            .expect("header declaration");
        assert_eq!(
            header_attribute.fq_name(),
            "XMLElement.Attribute",
            "fragmented export-macro members keep their recovered class owner"
        );
        let roots = HashSet::from_iter([consumer_file.clone()]);
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            query_token,
            &CppGraphSource::from_source(&analyzer, query_token),
            &roots,
        );
        let prepared = analyzer
            .prepared_syntax(query_token, &consumer_file)
            .expect("prepared consumer");
        let spec = TargetSpec::from_target(
            &CppGraphSource::from_source(&analyzer, query_token),
            &target,
        )
        .expect("target spec")
        .with_visible_callable_arities(
            &CppGraphSource::from_source(&analyzer, query_token),
            &analyzer,
            &visibility,
            &consumer_file,
            prepared.as_ref(),
        )
        .into_owned();
        let arity = spec.callable_arity_at(usize::MAX).expect("callable arity");
        assert!(
            arity.accepts(1),
            "header default must remain callable: {arity:?}"
        );
        assert!(
            arity.accepts(2),
            "full parameter list must remain callable: {arity:?}"
        );
        assert!(
            !arity.accepts(0),
            "required parameter must remain enforced: {arity:?}"
        );
    }

    #[test]
    fn const_global_with_extern_peer_remains_external_with_exact_fqn_peer_bound() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let write = |path: &str, contents: &str| {
            let full = root.join(path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent directories");
            }
            fs::write(&full, contents).expect("write fixture");
            ProjectFile::new(root.clone(), path)
        };
        let _header = write(
            "shared.hpp",
            "#pragma once\nextern const int shared_value;\n",
        );
        let definition = write(
            "definition.cpp",
            "#include \"shared.hpp\"\nconst int shared_value = 0;\n",
        );
        for index in 0..32 {
            let path = format!("noise_{index}.cpp");
            let source = format!("const int unrelated_{index} = {index};\n");
            let _ = write(&path, &source);
        }
        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| {
                unit.kind() == CodeUnitType::Field
                    && unit.identifier() == "shared_value"
                    && unit.source() == &definition
            })
            .expect("definition global field");
        analyzer.reset_full_hydration_count_for_test();
        let (internal, inspected_peers) =
            with_cpp_global_field_linkage_peer_inspection_counter_for_test(|| {
                cpp_global_field_has_internal_linkage(
                    &CppGraphSource::from_source(&analyzer, query_token),
                    &target,
                )
            });

        assert!(
            !internal,
            "an extern peer in the exact-fqn bucket must keep the const definition externally visible"
        );
        assert_eq!(
            inspected_peers, 1,
            "exact-fqn peer lookup should inspect only the matching extern peer, not unrelated globals from the rest of the workspace"
        );
        assert_eq!(
            analyzer.full_hydration_count_for_test(),
            0,
            "persisted field linkage must avoid preparing source syntax during global-field resolution"
        );
    }

    #[test]
    fn bounded_visibility_does_not_hydrate_unreachable_same_name_donors() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        fs::create_dir_all(root.join("unreachable")).expect("create donor directory");
        fs::write(
            root.join("consumer.cpp"),
            "#include \"aggregator.h\"\n#include \"reachable.h\"\nCollision value;\n",
        )
        .expect("write consumer");
        fs::write(root.join("reachable.h"), "struct Collision {};\n")
            .expect("write reachable declaration");
        let mut aggregator = String::new();
        for index in 0..64 {
            aggregator.push_str(&format!("#include \"noise_{index}.h\"\n"));
            fs::write(
                root.join(format!("noise_{index}.h")),
                format!("struct Unrelated{index} {{}};\n"),
            )
            .expect("write reachable unrelated declaration");
        }
        fs::write(root.join("aggregator.h"), aggregator).expect("write include aggregator");
        for index in 0..16 {
            fs::write(
                root.join(format!("unreachable/collision_{index}.h")),
                "struct Collision {};\n",
            )
            .expect("write unreachable declaration");
        }

        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let consumer = ProjectFile::new(root, "consumer.cpp");
        cpp.reset_full_hydration_count_for_test();
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            query_token,
            &CppGraphSource::from_source(&cpp, query_token),
            &HashSet::from_iter([consumer.clone()]),
        );
        let candidates = visibility
            .visible_identifier_candidates(&consumer, "Collision")
            .collect::<Vec<_>>();

        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].source().rel_path().to_string_lossy(),
            "reachable.h"
        );
        let hydration_count = cpp.full_hydration_count_for_test();
        assert!(
            hydration_count <= 2,
            "building one root may prepare the root and selected reachable declaration syntax, but reachable unrelated declarations and unreachable same-name donors must not be hydrated; observed {hydration_count} full hydrations"
        );
    }

    #[test]
    fn bounded_visibility_batches_many_names_from_one_donor_read() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let mut declarations = String::new();
        let mut uses = String::from("#include \"types.h\"\n");
        for index in 0..32 {
            declarations.push_str(&format!("struct Selected{index} {{}};\n"));
            uses.push_str(&format!("Selected{index} value_{index};\n"));
        }
        fs::write(root.join("types.h"), declarations).expect("write selected declarations");
        fs::write(root.join("consumer.cpp"), uses).expect("write consumer");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let consumer = ProjectFile::new(root, "consumer.cpp");
        reset_bounded_visibility_declaration_read_count_for_test();
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            query_token,
            &CppGraphSource::from_source(&cpp, query_token),
            &HashSet::from_iter([consumer.clone()]),
        );

        assert_eq!(
            visibility
                .visible_identifier_candidates(&consumer, "Selected31")
                .count(),
            1
        );
        assert_eq!(
            bounded_visibility_declaration_read_count_for_test(),
            2,
            "the root is read once and all 32 names from types.h share one donor read"
        );
    }

    #[test]
    fn bounded_visibility_ignores_ordinary_identifiers_in_selected_function_bodies() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        fs::write(
            root.join("public.h"),
            "struct Public { void method() { helper(); } };\n",
        )
        .expect("write selected declaration");
        fs::write(root.join("donor.h"), "void helper();\n").expect("write reachable donor");
        fs::write(
            root.join("consumer.cpp"),
            "#include \"public.h\"\n#include \"donor.h\"\nPublic value;\n",
        )
        .expect("write consumer");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let consumer = ProjectFile::new(root, "consumer.cpp");
        reset_bounded_visibility_declaration_read_count_for_test();
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            query_token,
            &CppGraphSource::from_source(&cpp, query_token),
            &HashSet::from_iter([consumer.clone()]),
        );

        assert_eq!(
            visibility
                .visible_identifier_candidates(&consumer, "Public")
                .count(),
            1
        );
        assert_eq!(
            bounded_visibility_declaration_read_count_for_test(),
            2,
            "an ordinary callee inside a selected function body must not trigger a donor declaration read"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "f56ae0812886: bounded C++ visibility dropped the included alias right-hand-side type"
    )]
    fn bounded_visibility_retains_included_alias_rhs_type() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        fs::write(
            root.join("types.h"),
            "struct Hidden {};\nusing Public = Hidden;\nusing AlsoPublic = Hidden;\n",
        )
        .expect("write types header");
        fs::write(
            root.join("consumer.cpp"),
            "#include \"types.h\"\nPublic value;\n",
        )
        .expect("write consumer");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let consumer = ProjectFile::new(root, "consumer.cpp");
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            query_token,
            &CppGraphSource::from_source(&cpp, query_token),
            &HashSet::from_iter([consumer.clone()]),
        );
        let hidden = visibility
            .visible_identifier_candidates(&consumer, "Hidden")
            .next()
            .expect("alias RHS type remains visible");
        assert!(
            visibility.parser_alias_name_may_resolve_to_target(&consumer, "Public", hidden,),
            "an encountered parser alias must still resolve to its target"
        );
        let files_after_first_alias = visibility.parser_alias_fallback_file_count_for_test();
        assert!(
            visibility.parser_alias_name_may_resolve_to_target(&consumer, "Public", hidden,),
            "a repeated parser alias lookup must retain its match"
        );
        assert_eq!(
            visibility.parser_alias_fallback_file_count_for_test(),
            files_after_first_alias,
            "a repeated alias spelling for one target must reuse the visible-file traversal"
        );
        assert!(
            visibility.parser_alias_name_may_resolve_to_target(&consumer, "AlsoPublic", hidden,),
            "another parser alias spelling must still resolve to its target"
        );
    }

    #[test]
    fn bounded_visibility_retains_included_member_field_type() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        fs::write(
            root.join("types.h"),
            "struct Hidden {};\nstruct Holder { Hidden field; };\n",
        )
        .expect("write types header");
        fs::write(
            root.join("consumer.cpp"),
            "#include \"types.h\"\nHolder holder;\nauto value = holder.field;\n",
        )
        .expect("write consumer");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let consumer = ProjectFile::new(root, "consumer.cpp");
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            query_token,
            &CppGraphSource::from_source(&cpp, query_token),
            &HashSet::from_iter([consumer.clone()]),
        );

        assert!(visibility.resolve_type(&consumer, "Hidden").is_some());
    }

    #[test]
    fn type_visibility_builds_macro_environment_only_for_guard_evidence() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        fs::write(root.join("types.h"), "struct Direct {};\n").expect("write type declarations");
        let source = "#include \"types.h\"\nDirect direct_value;\n#if FEATURE\nstruct Guarded {};\nGuarded guarded_same_branch;\n#else\nGuarded guarded_other_branch;\n#endif\n";
        fs::write(root.join("consumer.cpp"), source).expect("write consumer");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            query_token,
            &CppGraphSource::from_source(&cpp, query_token),
            &HashSet::from_iter([consumer.clone()]),
        );
        let prepared = cpp
            .prepared_syntax(query_token, &consumer)
            .expect("prepared consumer");
        let reference_node = |needle: &str| {
            let start = source.find(needle).expect("reference spelling");
            let type_len = needle.find(' ').unwrap_or(needle.len());
            prepared
                .tree()
                .root_node()
                .descendant_for_byte_range(start, start + type_len)
                .expect("reference node")
        };
        let direct = visibility
            .visible_identifier_candidates(&consumer, "Direct")
            .next()
            .expect("direct candidate");
        let guarded = visibility
            .visible_identifier_candidates(&consumer, "Guarded")
            .next()
            .expect("guarded candidate");

        visibility
            .macro_environment_request_count
            .store(0, Ordering::Relaxed);
        assert!(visibility.external_type_candidate_visible_in_context(
            &CppGraphSource::from_source(&cpp, query_token),
            &consumer,
            direct,
            reference_node("Direct"),
        ));
        assert_eq!(
            visibility
                .macro_environment_request_count
                .load(Ordering::Relaxed),
            0,
            "an unguarded declaration reached by an unconditional include must not hydrate the macro environment"
        );

        assert!(visibility.external_type_candidate_visible_in_context(
            &CppGraphSource::from_source(&cpp, query_token),
            &consumer,
            guarded,
            reference_node("Guarded guarded_same_branch"),
        ));
        assert!(!visibility.external_type_candidate_visible_in_context(
            &CppGraphSource::from_source(&cpp, query_token),
            &consumer,
            guarded,
            reference_node("Guarded guarded_other_branch"),
        ));
        assert_eq!(
            visibility
                .macro_environment_request_count
                .load(Ordering::Relaxed),
            1,
            "only the matching guarded branch needs macro-environment validation"
        );
    }

    #[test]
    fn compile_proven_include_guard_skips_reference_macro_environment() {
        fn run_case(
            database: Option<&str>,
            prefix: &str,
            expected: bool,
            expected_requests: usize,
        ) {
            let temp = tempfile::tempdir().expect("temp dir");
            let root = temp.path().canonicalize().expect("canonical temp dir");
            let consumer = ProjectFile::new(root.clone(), "consumer.c");
            fs::write(root.join("guarded.h"), "struct Selected {};\n")
                .expect("write guarded declaration");
            let source = format!(
                "{prefix}#if defined(DRIVER)\n#include \"guarded.h\"\n#endif\nSelected value;\n"
            );
            fs::write(root.join("consumer.c"), &source).expect("write consumer");
            if let Some(database) = database {
                fs::write(root.join("compile_commands.json"), database)
                    .expect("write compile database");
            }
            let cpp =
                CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                    root,
                    brokk_bifrost_core::analyzer::model::Language::Cpp,
                ));
            let query_scope =
                brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
            let query_token = query_scope.token();
            let visibility = VisibilityIndex::build(
                cpp.read_capability(),
                &cpp,
                query_token,
                &CppGraphSource::from_source(&cpp, query_token),
                &HashSet::from_iter([consumer.clone()]),
            );
            let candidate = visibility
                .visible_identifier_candidates(&consumer, "Selected")
                .next()
                .expect("selected candidate");
            let prepared = cpp
                .prepared_syntax(query_token, &consumer)
                .expect("prepared consumer");
            let start = source.rfind("Selected").expect("type reference");
            let reference = prepared
                .tree()
                .root_node()
                .descendant_for_byte_range(start, start + "Selected".len())
                .expect("type node");
            visibility
                .macro_environment_request_count
                .store(0, Ordering::Relaxed);
            if expected && expected_requests == 0 {
                assert!(
                    !visibility.compile_proven_guards(&consumer).is_empty(),
                    "compile database define must reach the consumer"
                );
            }

            let actual = visibility.external_type_candidate_visible_in_context(
                &CppGraphSource::from_source(&cpp, query_token),
                &consumer,
                candidate,
                reference,
            );
            assert_eq!(
                actual,
                expected,
                "database={} prefix={prefix:?}",
                database.is_some()
            );
            assert_eq!(
                visibility
                    .macro_environment_request_count
                    .load(Ordering::Relaxed),
                expected_requests,
                "source={source}"
            );
        }

        const DATABASE: &str = r#"[{"directory":".","file":"consumer.c","arguments":["cc","-DDRIVER","-c","consumer.c"]}]"#;
        run_case(Some(DATABASE), "", true, 0);
        run_case(None, "", false, 0);
        const CANCELLED_DATABASE: &str = r#"[{"directory":".","file":"consumer.c","arguments":["cc","-DDRIVER","-UDRIVER","-c","consumer.c"]}]"#;
        run_case(Some(CANCELLED_DATABASE), "", false, 0);
    }

    #[test]
    fn compile_proven_driver_disambiguates_conditional_type_headers() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let consumer = ProjectFile::new(root.clone(), "consumer.c");
        fs::write(root.join("rgb.h"), "struct DriverType { int rgb; };\n")
            .expect("write RGB declaration");
        fs::write(root.join("mono.h"), "struct DriverType { int mono; };\n")
            .expect("write mono declaration");
        let source = "#if defined(RGB_DRIVER)\n#include \"rgb.h\"\n#elif defined(MONO_DRIVER)\n#include \"mono.h\"\n#endif\nDriverType value;\n";
        fs::write(root.join("consumer.c"), source).expect("write consumer");
        fs::write(
            root.join("compile_commands.json"),
            r#"[{"directory":".","file":"consumer.c","arguments":["cc","-DRGB_DRIVER","-c","consumer.c"]}]"#,
        )
        .expect("write compile database");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            query_token,
            &CppGraphSource::from_source(&cpp, query_token),
            &HashSet::from_iter([consumer.clone()]),
        );
        let prepared = cpp
            .prepared_syntax(query_token, &consumer)
            .expect("prepared consumer");
        let start = source.rfind("DriverType").expect("type reference");
        let reference = prepared
            .tree()
            .root_node()
            .descendant_for_byte_range(start, start + "DriverType".len())
            .expect("type node");
        let candidates = visibility
            .visible_identifier_candidates(&consumer, "DriverType")
            .collect::<Vec<_>>();
        assert_eq!(candidates.len(), 2);
        let rgb = candidates
            .iter()
            .find(|candidate| candidate.source().rel_path().ends_with("rgb.h"))
            .expect("RGB candidate");
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.source().rel_path().ends_with("mono.h"))
        );

        visibility
            .macro_environment_request_count
            .store(0, Ordering::Relaxed);
        assert!(
            !visibility.compile_proven_guards(&consumer).is_empty(),
            "RGB compile define must reach the consumer"
        );
        assert!(visibility.external_type_candidate_visible_in_context(
            &CppGraphSource::from_source(&cpp, query_token),
            &consumer,
            rgb,
            reference,
        ));
        assert_eq!(
            visibility
                .macro_environment_request_count
                .load(Ordering::Relaxed),
            0
        );
        assert!(matches!(
            visibility.resolve_type_components_lexically_for_forward(
                &CppGraphSource::from_source(&cpp, query_token),
                &consumer,
                &["DriverType".to_string()],
                false,
                &[],
            ),
            LexicalTypeResolution::Resolved { .. }
        ));
    }

    #[test]
    fn raw_reference_guards_gate_macro_environment_hydration() {
        fn run_case(
            source: &str,
            expected: bool,
            expected_requests: usize,
            expected_projection_builds: usize,
        ) {
            let temp = tempfile::tempdir().expect("temp dir");
            let root = temp.path().canonicalize().expect("canonical temp dir");
            let consumer = ProjectFile::new(root.clone(), "consumer.c");
            fs::write(root.join("guarded.h"), "struct Selected {};\n")
                .expect("write guarded declaration");
            fs::write(root.join("consumer.c"), source).expect("write consumer");
            let cpp =
                CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                    root,
                    brokk_bifrost_core::analyzer::model::Language::Cpp,
                ));
            let query_scope =
                brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
            let query_token = query_scope.token();
            let visibility = VisibilityIndex::build(
                cpp.read_capability(),
                &cpp,
                query_token,
                &CppGraphSource::from_source(&cpp, query_token),
                &HashSet::from_iter([consumer.clone()]),
            );
            let candidate = visibility
                .visible_identifier_candidates(&consumer, "Selected")
                .next()
                .expect("selected candidate");
            let prepared = cpp
                .prepared_syntax(query_token, &consumer)
                .expect("prepared consumer");
            let start = source.rfind("Selected").expect("type reference");
            let reference = prepared
                .tree()
                .root_node()
                .descendant_for_byte_range(start, start + "Selected".len())
                .expect("type node");
            visibility
                .macro_environment_request_count
                .store(0, Ordering::Relaxed);

            assert_eq!(
                visibility.external_type_candidate_visible_in_context(
                    &CppGraphSource::from_source(&cpp, query_token),
                    &consumer,
                    candidate,
                    reference,
                ),
                expected
            );
            assert_eq!(
                visibility
                    .macro_environment_request_count
                    .load(Ordering::Relaxed),
                expected_requests,
                "source={source}"
            );
            assert_eq!(
                visibility
                    .conditional_include_projection_work_counts_for_test()
                    .0,
                expected_projection_builds,
                "raw-incompatible paths must not materialize the full conditional include index; source={source}"
            );
        }

        run_case(
            "#ifdef DRIVER\n#include \"guarded.h\"\n#endif\n#ifdef OTHER\nSelected value;\n#endif\n",
            false,
            0,
            0,
        );
        run_case(
            "#ifdef DRIVER\n#include \"guarded.h\"\nSelected value;\n#endif\n",
            true,
            1,
            1,
        );
        run_case(
            "#define DRIVER 1\n#ifdef DRIVER\n#include \"guarded.h\"\n#endif\n#undef DRIVER\n#ifdef DRIVER\nSelected value;\n#endif\n",
            false,
            1,
            0,
        );
    }

    #[test]
    fn shared_authoritative_batch_keeps_same_named_anonymous_namespace_globals_root_local() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let left = ProjectFile::new(root.clone(), "left.cpp");
        let right = ProjectFile::new(root.clone(), "right.cpp");
        let left_source = "namespace {\nconstexpr int local_value = 1;\n}\nint read_left() { return local_value; }\n";
        let right_source = "namespace {\nconstexpr int local_value = 2;\n}\nint read_right() { return local_value; }\n";
        fs::write(root.join("left.cpp"), left_source).expect("write left fixture");
        fs::write(root.join("right.cpp"), right_source).expect("write right fixture");
        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let target_for = |source: &ProjectFile| {
            cpp.get_all_declarations()
                .into_iter()
                .find(|unit| {
                    unit.kind() == CodeUnitType::Field
                        && unit.identifier() == "local_value"
                        && unit.source() == source
                })
                .expect("fixture global field declaration")
        };
        let left_global = target_for(&left);
        let right_global = target_for(&right);
        let roots = HashSet::from_iter([left.clone(), right.clone()]);
        let batch =
            CppAuthoritativeUsageBatch::new(&cpp, query_token, &roots).expect("shared cpp batch");
        let candidate_files = HashSet::from_iter([left.clone(), right.clone()]);
        let expected_hit = |file: &ProjectFile, source: &str| {
            let start = source.rfind("local_value;").expect("usage marker");
            (file.clone(), start, start + "local_value".len())
        };
        let hit_ranges = |result: FuzzyResult| match result {
            FuzzyResult::Success {
                hits_by_overload, ..
            } => hits_by_overload
                .into_values()
                .flatten()
                .map(|hit| (hit.file, hit.start_offset, hit.end_offset))
                .collect::<HashSet<_>>(),
            other => panic!("expected shared authoritative success, got {other:?}"),
        };
        let left_hits = hit_ranges(
            batch
                .find_usages(std::slice::from_ref(&left_global), &candidate_files, 1000)
                .into_fuzzy_result(),
        );
        let right_hits = hit_ranges(
            batch
                .find_usages(std::slice::from_ref(&right_global), &candidate_files, 1000)
                .into_fuzzy_result(),
        );

        assert_eq!(
            left_hits,
            HashSet::from_iter([expected_hit(&left, left_source)]),
        );
        assert_eq!(
            right_hits,
            HashSet::from_iter([expected_hit(&right, right_source)]),
        );

        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            &cpp,
            query_token,
            &CppGraphSource::from_source(&cpp, query_token),
            &roots,
        );
        assert!(visibility.is_visible(&left, &left_global));
        assert!(visibility.is_visible(&right, &right_global));
        assert!(
            !visibility.is_visible(&left, &right_global),
            "shared authoritative visibility must not treat a sibling anonymous-namespace global as visible by logical name alone"
        );
        assert!(
            !visibility.is_visible(&right, &left_global),
            "shared authoritative visibility must not treat a sibling anonymous-namespace global as visible by logical name alone"
        );
    }

    #[test]
    fn shared_type_family_admits_each_owners_alias_spelling() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let forward_a = ProjectFile::new(root.clone(), "forward_a.h");
        let forward_b = ProjectFile::new(root.clone(), "forward_b.h");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        fs::write(root.join("forward_a.h"), "namespace gfx { class Size; }\n")
            .expect("write first forward declaration");
        fs::write(root.join("forward_b.h"), "namespace gfx { class Size; }\n")
            .expect("write second forward declaration");
        let consumer_source = "\
#include \"forward_a.h\"
#include \"forward_b.h\"
namespace first { using FirstAlias = gfx::Size; }
namespace second { using SecondAlias = gfx::Size; }
first::FirstAlias first_use;
second::SecondAlias second_use;
";
        fs::write(root.join("consumer.cpp"), consumer_source).expect("write consumer");

        let cpp =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let target_for = |file: &ProjectFile| {
            cpp.get_definitions("gfx.Size")
                .into_iter()
                .find(|unit| unit.source() == file)
                .expect("gfx::Size forward declaration")
        };
        let first_target = target_for(&forward_a);
        let second_target = target_for(&forward_b);
        assert_eq!(
            first_target.signature(),
            second_target.signature(),
            "both forward declarations must share one TypeScanKey family"
        );

        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let roots = HashSet::from_iter([consumer.clone()]);
        let batch =
            CppAuthoritativeUsageBatch::new(&cpp, query_token, &roots).expect("shared cpp batch");
        let candidate_files = HashSet::from_iter([consumer.clone()]);
        cpp.reset_target_spec_scan_count_for_test();
        let result = batch
            .find_usages(&[first_target, second_target], &candidate_files, 1000)
            .into_fuzzy_result();
        let hits = result.all_hits_including_imports();
        let hit_texts = hits
            .iter()
            .filter(|hit| hit.file == consumer)
            .map(|hit| &consumer_source[hit.start_offset..hit.end_offset])
            .collect::<Vec<_>>();
        assert!(
            hit_texts.iter().any(|text| text.contains("FirstAlias")),
            "the first declaration's alias spelling must survive family admission: {hit_texts:?}"
        );
        assert!(
            hit_texts.iter().any(|text| text.contains("SecondAlias")),
            "a sibling declaration's alias spelling must not be dropped by the family prefilter: {hit_texts:?}"
        );
        assert_eq!(
            cpp.target_spec_scan_count_for_test(),
            1,
            "two declarations in one TypeScanKey family must scan the consumer once: {result:?}"
        );
    }

    #[test]
    fn qualified_type_lookup_inspects_only_exact_fqn_candidates() {
        const UNRELATED_DECLARATIONS: usize = 256;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        fs::create_dir_all(root.join("include")).expect("create alias header directory");
        fs::write(
            root.join("include/alias.h"),
            "namespace perf { using Alias = Exact; }\n",
        )
        .expect("write canonical alias fixture");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let target_a_file = ProjectFile::new(root.clone(), "include/target_a.h");
        let target_b_file = ProjectFile::new(root.clone(), "include/target_b.h");
        let target_a = CodeUnit::new(target_a_file, CodeUnitType::Class, "perf", "Exact");
        let target_b = CodeUnit::new(target_b_file, CodeUnitType::Class, "perf", "Exact");
        let same_fqn_function = CodeUnit::with_signature(
            ProjectFile::new(root.clone(), "include/function.h"),
            CodeUnitType::Function,
            "perf",
            "Exact",
            Some("void Exact()".to_string()),
            false,
        );
        // Keep the alias mounted in the producer's canonical source arena. The
        // resolver now classifies aliases from source facts, so a hand-minted
        // CodeUnit with the same spelling is not a valid stand-in for the
        // declaration the fixture wrote.
        let alias_file = ProjectFile::new(root.clone(), "include/alias.h");
        let global = CodeUnit::new(
            ProjectFile::new(root.clone(), "include/global.h"),
            CodeUnitType::Class,
            "",
            "Global",
        );
        let hidden_same_fqn = CodeUnit::new(
            ProjectFile::new(root.clone(), "hidden/target.h"),
            CodeUnitType::Class,
            "perf",
            "Exact",
        );

        let cpp = CppAnalyzer::new(Arc::new(
            brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ),
        ));
        let alias = cpp
            .declarations(&alias_file)
            .into_iter()
            .find(|unit| unit.identifier() == "Alias")
            .expect("canonical alias declaration");

        let mut visible = HashSet::default();
        for index in 0..UNRELATED_DECLARATIONS {
            visible.insert(CodeUnit::new(
                ProjectFile::new(root.clone(), format!("include/unrelated_{index}.h")),
                CodeUnitType::Class,
                format!("unrelated{index}"),
                format!("Type{index}"),
            ));
        }
        visible.extend([
            target_a.clone(),
            target_b.clone(),
            same_fqn_function.clone(),
            alias.clone(),
            global.clone(),
        ]);
        let visible_by_file = HashMap::from_iter([
            (consumer.clone(), visible.clone()),
            (alias.source().clone(), visible),
        ]);
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let visibility = visibility_index(&cpp, query_token, visible_by_file);

        visibility.reset_qualified_candidate_inspections();
        let candidates = visibility.type_candidates(&consumer, "perf::Exact");
        let inspected = visibility.qualified_candidate_inspections();
        assert_eq!(
            candidates.len(),
            2,
            "qualified type candidates: {candidates:#?}"
        );
        assert!(candidates.contains(&&target_a));
        assert!(candidates.contains(&&target_b));
        assert!(!candidates.contains(&&hidden_same_fqn));
        let raw_type_candidates = visibility.type_name_candidates(&consumer, "perf::Exact");
        assert_eq!(raw_type_candidates.len(), 3);
        assert!(raw_type_candidates.contains(&&same_fqn_function));
        assert_eq!(
            visibility.named_candidates_for_normalized(
                &consumer,
                "perf::Exact",
                TargetKind::FreeFunction
            ),
            vec![&same_fqn_function],
            "target-kind filtering must distinguish a same-FQN free function from types"
        );
        assert_eq!(
            visibility.resolve_type(&consumer, "::Global"),
            Some(global),
            "a leading global qualifier must still resolve the visible global type"
        );
        assert_eq!(
            visibility.resolve_type(&consumer, "perf::Alias"),
            Some(alias.clone()),
            "a namespace-qualified alias must remain a type candidate"
        );
        assert_eq!(
            visibility.alias_target(&alias).map(|unit| unit.fq_name()),
            Some("perf.Exact".to_string()),
            "a qualified namespace alias must resolve its namespace-relative target"
        );
        assert_eq!(
            inspected, 3,
            "qualified lookup should inspect only the two visible type declarations and the same-FQN non-type declaration"
        );
    }

    #[test]
    fn qualified_lookup_uses_the_final_cpp_scope_component_verbatim() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let header = ProjectFile::new(root, "include/types.h");
        let nested = structured_cpp_unit(
            header.clone(),
            CodeUnitType::Class,
            &[
                ("ns", SegmentKind::Package),
                ("Outer", SegmentKind::Type),
                ("Inner", SegmentKind::Nested),
            ],
            None,
        );
        let constructor = structured_cpp_unit(
            header.clone(),
            CodeUnitType::Function,
            &[
                ("ns", SegmentKind::Package),
                ("Widget", SegmentKind::Type),
                ("Widget", SegmentKind::Member),
            ],
            Some("Widget()"),
        );
        let arrow = structured_cpp_unit(
            header.clone(),
            CodeUnitType::Function,
            &[
                ("ns", SegmentKind::Package),
                ("Widget", SegmentKind::Type),
                ("operator->", SegmentKind::Member),
            ],
            Some("Widget* operator->()"),
        );
        let destructor = structured_cpp_unit(
            header,
            CodeUnitType::Function,
            &[
                ("ns", SegmentKind::Package),
                ("Widget", SegmentKind::Type),
                ("~Widget", SegmentKind::Member),
            ],
            Some("~Widget()"),
        );
        let visible_by_file = HashMap::from_iter([(
            consumer.clone(),
            HashSet::from_iter([
                nested.clone(),
                constructor.clone(),
                arrow.clone(),
                destructor.clone(),
            ]),
        )]);
        let cpp = visibility_analyzer(&visible_by_file);
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&cpp);
        let query_token = query_scope.token();
        let visibility = visibility_index(&cpp, query_token, visible_by_file);

        assert_eq!(
            visibility.candidate_units(&consumer, "ns::Outer::Inner", TargetKind::Type),
            vec![&nested]
        );
        assert_eq!(
            visibility.resolve_type(&consumer, "ns::Outer::Inner<int>"),
            Some(nested),
            "template arguments must be removed before selecting the final identifier bucket"
        );
        assert_eq!(
            visibility.candidate_units(&consumer, "ns::Widget::Widget", TargetKind::Constructor),
            vec![&constructor]
        );
        assert_eq!(
            visibility.candidate_units(&consumer, "ns::Widget::operator->", TargetKind::Method),
            vec![&arrow],
            "operator-> must not be reduced with terminal_name-style punctuation splitting"
        );
        assert_eq!(
            visibility.candidate_units(&consumer, "ns::Widget::~Widget", TargetKind::Method),
            vec![&destructor]
        );
        assert!(
            visibility
                .candidate_units(&consumer, "::", TargetKind::Type)
                .is_empty(),
            "a degenerate qualified name must fail closed"
        );
    }

    #[test]
    fn owner_candidate_collapse_prefers_one_full_and_rejects_unknown_or_duplicate_full() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let forward = CodeUnit::new(
            ProjectFile::new(root.clone(), "forward.h"),
            CodeUnitType::Class,
            "demo",
            "Widget",
        );
        let full = CodeUnit::new(
            ProjectFile::new(root.clone(), "full.h"),
            CodeUnitType::Class,
            "demo",
            "Widget",
        );
        let duplicate = CodeUnit::new(
            ProjectFile::new(root, "duplicate.h"),
            CodeUnitType::Class,
            "demo",
            "Widget",
        );

        assert!(matches!(
            collapse_owner_candidates(
                [
                    (forward, CppClassDeclarationStrength::Forward),
                    (full.clone(), CppClassDeclarationStrength::Full),
                ]
                .into_iter()
            ),
            DirectOwnerResolution::UniqueFull(owner) if owner == full
        ));
        assert!(matches!(
            collapse_owner_candidates(
                [(full.clone(), CppClassDeclarationStrength::Unknown)].into_iter()
            ),
            DirectOwnerResolution::Ambiguous
        ));
        assert!(matches!(
            collapse_owner_candidates(
                [
                    (full, CppClassDeclarationStrength::Full),
                    (duplicate, CppClassDeclarationStrength::Full),
                ]
                .into_iter()
            ),
            DirectOwnerResolution::Ambiguous
        ));
    }

    #[test]
    fn precise_parent_forward_owner_deduplicates_one_logical_class() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let first = CodeUnit::new(
            ProjectFile::new(root.clone(), "first.h"),
            CodeUnitType::Class,
            "proton::codec",
            "encoder",
        );
        let second = CodeUnit::new(
            ProjectFile::new(root.clone(), "second.h"),
            CodeUnitType::Class,
            "proton::codec",
            "encoder",
        );
        let other = CodeUnit::new(
            ProjectFile::new(root, "other.h"),
            CodeUnitType::Class,
            "other",
            "encoder",
        );

        assert_eq!(
            unique_logical_forward_owner_for_test(vec![first.clone(), second.clone()]),
            Some(second.clone())
        );
        assert_eq!(
            unique_logical_forward_owner_for_test(vec![first, other]),
            None
        );

        assert!(matches!(
            collapse_owner_candidates(
                [
                    (second.clone(), CppClassDeclarationStrength::Forward),
                    (second, CppClassDeclarationStrength::Forward),
                ]
                .into_iter()
            ),
            DirectOwnerResolution::ForwardsOnly(forwards) if forwards.len() == 2
        ));
    }

    #[test]
    fn class_strength_reuses_one_prepared_tree_for_qgis_sized_sibling_set() {
        const SIBLING_COUNT: usize = 113;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "siblings.h");
        let mut source = String::from("#pragma once\nnamespace qgis {\n");
        for index in 0..SIBLING_COUNT {
            if index % 2 == 0 {
                source.push_str(&format!("class Sibling{index};\n"));
            } else {
                source.push_str(&format!("struct Sibling{index} {{ int value; }};\n"));
            }
        }
        source.push_str("}\n");
        file.write(&source).expect("write sibling fixture");

        let project = Arc::new(brokk_bifrost_core::analyzer::project::TestProject::new(
            &root,
            brokk_bifrost_core::analyzer::model::Language::Cpp,
        ));
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace should build");
        let cpp = resolve_analyzer::<CppAnalyzer>(workspace.analyzer()).expect("C++ analyzer");
        let mut candidates = cpp
            .get_all_declarations()
            .into_iter()
            .filter(|candidate| {
                candidate.is_class()
                    && candidate.package_name() == "qgis"
                    && candidate.short_name().starts_with("Sibling")
            })
            .collect::<Vec<_>>();
        candidates.sort_by_key(|candidate| {
            candidate
                .short_name()
                .trim_start_matches("Sibling")
                .parse::<usize>()
                .expect("numeric sibling suffix")
        });
        assert_eq!(candidates.len(), SIBLING_COUNT, "physical siblings");
        assert!(
            candidates
                .iter()
                .all(|candidate| candidate.source() == &file),
            "every candidate must share the same source: {candidates:#?}"
        );

        let query_scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(
            workspace.analyzer(),
        );
        let query_token = query_scope.token();
        assert!(
            cpp.prepared_syntax(query_token, &file).is_some(),
            "prepare shared syntax"
        );
        cpp.reset_cpp_owner_resolution_counts_for_test();
        let strengths = candidates
            .iter()
            .map(|candidate| {
                cpp_class_declaration_strength(
                    &CppDispatch::new(workspace.analyzer(), query_token).source(),
                    candidate,
                )
            })
            .collect::<Vec<_>>();
        for (index, strength) in strengths.into_iter().enumerate() {
            let expected = if index % 2 == 0 {
                CppClassDeclarationStrength::Forward
            } else {
                CppClassDeclarationStrength::Full
            };
            assert!(
                strength == expected,
                "Sibling{index} strength changed: expected {}, got {}",
                if expected == CppClassDeclarationStrength::Forward {
                    "forward"
                } else {
                    "full"
                },
                if strength == CppClassDeclarationStrength::Forward {
                    "forward"
                } else if strength == CppClassDeclarationStrength::Full {
                    "full"
                } else {
                    "unknown"
                }
            );
        }
        assert_eq!(
            cpp.cpp_class_strength_parse_count_for_test(),
            0,
            "class strength must not reparse an already-prepared source"
        );
        assert_eq!(
            cpp.prepared_syntax_parse_count_for_test(&file),
            1,
            "all candidates must share the request-scoped prepared tree"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#925: the C++ macro environment cache grew with call sites instead of shared event frontiers"
    )]
    fn macro_environment_cache_scales_with_event_frontiers_not_call_sites() {
        const REPEATED_CALL_COUNT: usize = 1_000;
        const EVENT_COUNT: usize = 1_000;
        const INCLUDED_EVENT_COUNT: usize = 100;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "many_calls.cpp");
        let header = ProjectFile::new(root.clone(), "macro_bank.h");
        let mut header_source = String::new();
        for index in 0..INCLUDED_EVENT_COUNT {
            header_source.push_str(&format!("#define BANK_{index} {index}\n"));
        }
        header.write(&header_source).expect("write macro bank");
        let mut source = String::from(
            "#include \"macro_bank.h\"\n#define PAIR(value) value, value\nint target(int left, int right);\nvoid use() {\n  int value = 0;\n",
        );
        source.push_str("  target(PAIR(0));\n  target(value, value);\n}\n");
        for index in 0..EVENT_COUNT {
            source.push_str(&format!("#define EVENT_{index} {index}\n"));
        }
        file.write(&source).expect("write macro fixture");

        let project = Arc::new(brokk_bifrost_core::analyzer::project::TestProject::new(
            &root,
            brokk_bifrost_core::analyzer::model::Language::Cpp,
        ));
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace should build");
        let cpp = resolve_analyzer::<CppAnalyzer>(workspace.analyzer()).expect("C++ analyzer");
        let query_scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(
            workspace.analyzer(),
        );
        let query_token = query_scope.token();
        let roots = [file.clone()].into_iter().collect();
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            cpp,
            query_token,
            &CppDispatch::new(workspace.analyzer(), query_token).source(),
            &roots,
        );
        let prepared = cpp
            .prepared_syntax(query_token, &file)
            .expect("prepared macro fixture");
        let mut stack = vec![prepared.tree().root_node()];
        let mut calls = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression"
                && node
                    .child_by_field_name("function")
                    .is_some_and(|function| node_text(function, prepared.source()) == "target")
            {
                calls.push(node);
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
        }

        calls.sort_by_key(Node::start_byte);
        assert_eq!(calls.len(), 2);
        for _ in 0..REPEATED_CALL_COUNT {
            for call in &calls {
                assert_eq!(
                    visibility.call_arity_evidence(&file, *call, prepared.source()),
                    CallArityEvidence::Exact(2)
                );
            }
        }
        let event_cell = visibility.macro_event_cell(&file);
        let events = event_cell.get().expect("prepared macro events");
        let event_frontiers = events
            .iter()
            .filter(|event| event.byte() > calls[1].end_byte())
            .map(|event| event.byte() + 1)
            .collect::<Vec<_>>();
        assert_eq!(event_frontiers.len(), EVENT_COUNT);
        for frontier in event_frontiers {
            drop(visibility.macro_environment(&file, frontier));
        }
        assert_eq!(
            visibility
                .macro_replacement_parse_count
                .load(Ordering::Relaxed),
            1,
            "repeated uses of one macro binding must share one parsed replacement"
        );
        assert_macro_environment_checkpoint_budget(
            &visibility,
            EVENT_COUNT,
            INCLUDED_EVENT_COUNT,
            2,
            "the file's events must be applied once into one shared checkpoint vector",
            "the include closure and each request must replay within the checkpoint stride bound",
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#925: include-guard cache reuse ignored the one covering outer guard"
    )]
    fn include_guard_cache_requires_one_outer_file_covering_guard() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let guarded = ProjectFile::new(root.clone(), "guarded.h");
        guarded
            .write("#pragma once\n#ifndef GUARDED_H\n#define GUARDED_H\n#define VALUE 1\n#endif\n")
            .expect("write guarded header");
        let macro_guarded = ProjectFile::new(root.clone(), "macro_guarded.h");
        macro_guarded
            .write(
                "#ifndef MACRO_GUARDED_H\n// guard comment\n#define MACRO_GUARDED_H\n#define VALUE 1\n#endif\n",
            )
            .expect("write macro-guarded header");
        let nested = ProjectFile::new(root.clone(), "nested.h");
        nested
            .write(
                "#define BEFORE 1\n#ifndef FEATURE_H\n#define FEATURE_H\n#endif\n#define AFTER 2\n",
            )
            .expect("write nested guard header");
        let pushed = ProjectFile::new(root.clone(), "pushed.h");
        pushed
            .write(
                "#pragma push_macro(\"VALUE\")\n#ifndef PUSHED_H\n#define PUSHED_H\n#define VALUE 3\n#endif\n",
            )
            .expect("write push-macro header");
        let non_once = ProjectFile::new(root.clone(), "non_once.h");
        non_once
            .write("#pragma GCC diagnostic push\n#define VALUE 4\n")
            .expect("write non-once pragma header");

        let project = Arc::new(brokk_bifrost_core::analyzer::project::TestProject::new(
            &root,
            brokk_bifrost_core::analyzer::model::Language::Cpp,
        ));
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace should build");
        let cpp = resolve_analyzer::<CppAnalyzer>(workspace.analyzer()).expect("C++ analyzer");
        let query_scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(
            workspace.analyzer(),
        );
        let query_token = query_scope.token();
        let roots = [
            guarded.clone(),
            macro_guarded.clone(),
            nested.clone(),
            pushed.clone(),
            non_once.clone(),
        ]
        .into_iter()
        .collect();
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            cpp,
            query_token,
            &CppDispatch::new(workspace.analyzer(), query_token).source(),
            &roots,
        );

        for _ in 0..100 {
            assert_eq!(
                visibility.macro_include_protection(&guarded),
                MacroIncludeProtection::PragmaOnce
            );
            assert_eq!(
                visibility.macro_include_protection(&macro_guarded),
                MacroIncludeProtection::MacroGuard("MACRO_GUARDED_H".to_string())
            );
            assert_eq!(
                visibility.macro_include_protection(&nested),
                MacroIncludeProtection::None
            );
            assert_eq!(
                visibility.macro_include_protection(&pushed),
                MacroIncludeProtection::None
            );
            assert_eq!(
                visibility.macro_include_protection(&non_once),
                MacroIncludeProtection::None
            );
        }
        assert_eq!(
            visibility.macro_include_protection_cells.account(|cells| {
                cells
                    .lock()
                    .expect("C++ include protection cache poisoned")
                    .len()
            }),
            5,
            "include protection classification must be cached once per file"
        );
    }

    #[test]
    fn callable_targets_without_differing_redeclarations_skip_include_activation_work() {
        const TARGET_COUNT: usize = 128;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let header = ProjectFile::new(root.clone(), "api.h");
        let consumer = ProjectFile::new(root.clone(), "consumer.cc");
        let mut declarations = String::from("#pragma once\n");
        for index in 0..TARGET_COUNT {
            declarations.push_str(&format!("int candidate_{index}(int value);\n"));
        }
        header.write(&declarations).expect("write declarations");
        consumer
            .write("#include \"api.h\"\nint consume() { return 0; }\n")
            .expect("write consumer");

        let project = Arc::new(brokk_bifrost_core::analyzer::project::TestProject::new(
            &root,
            brokk_bifrost_core::analyzer::model::Language::Cpp,
        ));
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace should build");
        let analyzer = workspace.analyzer();
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
        let query_token = query_scope.token();
        let cpp = resolve_analyzer::<CppAnalyzer>(analyzer).expect("C++ analyzer");
        let roots = HashSet::from_iter([consumer.clone()]);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            cpp,
            query_token,
            &CppDispatch::new(analyzer, query_token).source(),
            &roots,
        );
        let prepared = cpp
            .prepared_syntax(query_token, &consumer)
            .expect("prepared consumer");
        let targets = cpp
            .get_all_declarations()
            .into_iter()
            .filter(|candidate| {
                candidate.is_function()
                    && candidate.source() == &header
                    && candidate.short_name().starts_with("candidate_")
            })
            .collect::<Vec<_>>();
        assert_eq!(targets.len(), TARGET_COUNT, "scale fixture targets");
        for target in &targets {
            let spec =
                TargetSpec::from_target(&CppDispatch::new(analyzer, query_token).source(), target)
                    .expect("target spec");
            assert!(matches!(
                spec.with_visible_callable_arities(
                    &CppDispatch::new(analyzer, query_token).source(),
                    cpp,
                    &visibility,
                    &consumer,
                    prepared.as_ref(),
                ),
                Cow::Borrowed(_)
            ));
        }
        assert_eq!(
            visibility.include_activation_build_count_for_test(),
            0,
            "zero-donor targets must not inspect the include graph"
        );
    }

    #[test]
    fn conditional_include_projection_index_walks_each_guard_state_once_for_all_donors() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let left = ProjectFile::new(root.clone(), "left.h");
        let right = ProjectFile::new(root.clone(), "right.h");
        let shared = ProjectFile::new(root.clone(), "shared.h");
        let cycle = ProjectFile::new(root.clone(), "cycle.h");
        let absent = ProjectFile::new(root.clone(), "absent.h");
        consumer
            .write(
                "#if defined(LEFT)\n#include \"left.h\"\n#endif\n\
                 #if defined(RIGHT)\n#include \"right.h\"\n#endif\n",
            )
            .expect("write consumer");
        left.write("#include \"shared.h\"\n").expect("write left");
        right.write("#include \"shared.h\"\n").expect("write right");
        shared
            .write("#include \"cycle.h\"\nstruct Shared {};\n")
            .expect("write shared");
        cycle
            .write("#include \"shared.h\"\nstruct Cycle {};\n")
            .expect("write cycle");

        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        let roots = HashSet::from_iter([consumer.clone()]);
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            query_token,
            &CppGraphSource::from_source(&analyzer, query_token),
            &roots,
        );
        let prepared = analyzer
            .prepared_syntax(query_token, &consumer)
            .expect("prepared consumer");

        let [
            left_projections,
            right_projections,
            shared_projections,
            cycle_projections,
        ] = std::thread::scope(|scope| {
            let handles = [&left, &right, &shared, &cycle].map(|donor| {
                scope.spawn(|| {
                    visibility.conditional_include_projections_for_source(
                        &consumer,
                        prepared.as_ref(),
                        donor,
                    )
                })
            });
            handles.map(|handle| handle.join().expect("projection query"))
        });

        assert_eq!(left_projections.len(), 1);
        assert_eq!(right_projections.len(), 1);
        assert_eq!(shared_projections.len(), 2);
        assert_eq!(cycle_projections.len(), 2);
        assert!(
            left_projections[0]
                .required_guards
                .contains(&PreprocessorGuard::Defined("LEFT".to_string()))
        );
        assert!(
            right_projections[0]
                .required_guards
                .contains(&PreprocessorGuard::Defined("RIGHT".to_string()))
        );
        assert!(shared_projections.iter().any(|projection| {
            projection
                .required_guards
                .contains(&PreprocessorGuard::Defined("LEFT".to_string()))
        }));
        assert!(shared_projections.iter().any(|projection| {
            projection
                .required_guards
                .contains(&PreprocessorGuard::Defined("RIGHT".to_string()))
        }));
        assert_eq!(
            visibility.conditional_include_projection_work_counts_for_test(),
            (1, 6),
            "four concurrent donor queries must single-flight one six-state graph traversal"
        );

        assert!(
            visibility
                .conditional_include_projections_for_source(&consumer, prepared.as_ref(), &absent,)
                .is_empty()
        );
        assert_eq!(
            visibility.conditional_include_projection_work_counts_for_test(),
            (1, 6),
            "an absent donor is a map miss, not a new graph traversal"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#932: C++ callable arity changed with the order of incompatible default-argument donors"
    )]
    fn callable_arity_keeps_compatible_defaults_independent_of_incompatible_donor_order() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let target = CodeUnit::with_signature(
            ProjectFile::new(root, "target.cc"),
            CodeUnitType::Function,
            "demo",
            "route",
            Some("(int, int)".to_string()),
            false,
        );
        for activated_callable_arities in [
            vec![
                ActivatedCallableArity {
                    activation_byte: 1,
                    arity: CallableArity::new(1, 2, false),
                },
                ActivatedCallableArity {
                    activation_byte: 1,
                    arity: CallableArity::new(1, 3, false),
                },
            ],
            vec![
                ActivatedCallableArity {
                    activation_byte: 1,
                    arity: CallableArity::new(1, 3, false),
                },
                ActivatedCallableArity {
                    activation_byte: 1,
                    arity: CallableArity::new(1, 2, false),
                },
            ],
        ] {
            let mut spec = TargetSpec::new(
                target.clone(),
                TargetKind::FreeFunction,
                None,
                "route".to_string(),
                Some(CallableArity::exact(2)),
                Some(vec!["int".to_string(), "int".to_string()]),
            );
            spec.activated_callable_arities = activated_callable_arities;
            let arity = spec.callable_arity_at(1).expect("callable arity");
            assert!(arity.accepts(1), "compatible default must remain active");
            assert!(arity.accepts(2), "full arity must remain active");
            assert!(!arity.accepts(0), "under-arity must remain rejected");
            assert!(!arity.accepts(3), "incompatible donor must remain ignored");
        }
    }

    #[test]
    #[hardwon(
        "cc3ba5988555: C++ callable lookup scanned global fields instead of stored comparable-name candidates"
    )]
    fn same_logical_callable_uses_stored_comparable_name_candidates() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let header = root.join("api.hpp");
        let body = root.join("api.cpp");
        let consumer = root.join("consumer.cpp");
        fs::write(
            &header,
            "namespace api { class Value {}; void consume(Value value); }\n",
        )
        .expect("write declaration fixture");
        fs::write(
            &body,
            "#include \"api.hpp\"\nvoid api::consume(api::Value value) {}\n",
        )
        .expect("write definition fixture");
        fs::write(
            &consumer,
            "#include \"api.hpp\"\nvoid use() { api::Value value; api::consume(value); }\n",
        )
        .expect("write consumer fixture");

        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                &root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let header_file = ProjectFile::new(root.clone(), "api.hpp");
        let body_file = ProjectFile::new(root.clone(), "api.cpp");
        let header_consume = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| {
                unit.is_function()
                    && unit.identifier() == "consume"
                    && unit.source() == &header_file
            })
            .expect("header declaration");
        let body_consume = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| {
                unit.is_function() && unit.identifier() == "consume" && unit.source() == &body_file
            })
            .expect("out-of-line definition");
        assert_eq!(header_consume.fq_name(), body_consume.fq_name());
        assert_ne!(header_consume.signature(), body_consume.signature());

        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let token = query_scope.token();
        let graph = CppGraphSource::from_source(&analyzer, token);
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            token,
            &graph,
            &HashSet::from_iter([ProjectFile::new(root, "consumer.cpp")]),
        );
        analyzer.reset_relational_definition_batch_call_count_for_test();

        assert!(visibility.same_logical_callable(&graph, &header_consume, &body_consume));
        assert!(visibility.same_logical_callable(&graph, &header_consume, &body_consume));
        assert_eq!(
            analyzer.relational_definition_batch_call_count_for_test(),
            0,
            "comparable type-name resolution must not materialize generated fields through relational batches"
        );
    }

    #[test]
    fn visibility_build_reuses_identifier_candidates_across_roots() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        fs::write(root.join("shared.h"), "struct Shared {};\n").expect("write shared header");
        fs::write(
            root.join("first.cpp"),
            "#include \"shared.h\"\nShared *first;\n",
        )
        .expect("write first consumer");
        fs::write(
            root.join("second.cpp"),
            "#include \"shared.h\"\nShared *second;\n",
        )
        .expect("write second consumer");

        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                &root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let token = query_scope.token();
        let graph = CppGraphSource::from_source(&analyzer, token);
        let first_file = ProjectFile::new(root.clone(), "first.cpp");
        let second_file = ProjectFile::new(root, "second.cpp");
        let visibility = VisibilityIndex::build(
            analyzer.read_capability(),
            &analyzer,
            token,
            &graph,
            &HashSet::from_iter([first_file.clone(), second_file]),
        );

        assert_eq!(
            visibility.visibility_identifier_lookup_count(),
            3,
            "the shared `Shared` spelling and each root's variable spelling must each query once"
        );
        assert_eq!(
            visibility.visibility_identifier_batch_count(),
            2,
            "each root contributes one batch while the shared spelling remains memoized"
        );
        assert_eq!(visibility.type_candidates(&first_file, "Shared").len(), 1);
    }

    #[test]
    fn recovered_c_precision_membership_keeps_roles_bounded_and_structured() {
        let source = r#"typedef struct Widget Widget;
struct Widget { int field; };
#define C16N 1
#define MACRO_ALIAS C16N
#define TYPE_USE ((Widget *)0)
#define FUNCTION_MACRO(parameter) C16N
#define STRING_LITERAL "C16N"
#define THIS(type) type *self

int trigger(Widget *value) { return value->field; }
int recovered(void) { THIS(const Widget); return 0; }

struct Stamp { int sec; };
struct State { struct Stamp timestamp; };
enum Status { I_NULL };
#define DISCARD(value) 0
int recovered_member(struct State *state) {
    DISCARD(const int = state->timestamp);
    return 0;
}
int recovered_enum(void) {
    DISCARD(const int = I_NULL);
    return 0;
}
STATIC
EFI_STATUS
Encode (
  );
STATIC
EFI_STATUS
Encode ()
{
    return 0;
}

int recovered_call_target(int value) { return value; }
int recovered_explicit_assignment(void) {
    int explicit = 0;
    if (explicit == 0) {
        explicit = recovered_call_target(1);
    }
    if (explicit == 0) {
        explicit = unindexed_recovery_name(2);
    }
    return explicit;
}
"#;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp root");
        let file = ProjectFile::new(&root, "recovered.c");
        fs::write(file.abs_path(), source).expect("write recovery fixture");
        let analyzer =
            CppAnalyzer::from_project(brokk_bifrost_core::analyzer::project::TestProject::new(
                &root,
                brokk_bifrost_core::analyzer::model::Language::Cpp,
            ));
        assert!(
            analyzer
                .get_all_declarations()
                .iter()
                .any(|unit| unit.is_function() && unit.identifier() == "recovered_call_target"),
            "fixture declarations: {:#?}",
            analyzer.get_all_declarations()
        );
        let query_scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let query_token = query_scope.token();
        let roots = HashSet::from_iter([file.clone()]);
        let batch =
            CppAuthoritativeUsageBatch::new(&analyzer, query_token, &roots).expect("C batch");
        let ranges = batch
            .recovered_c_reference_ranges(&file, 100)
            .expect("complete recovered ranges");
        let ranges = ranges
            .into_iter()
            .map(|range| (range.start_byte, range.end_byte))
            .collect::<HashSet<_>>();

        let recovered_type = source.rfind("Widget").expect("recovered Widget");
        let recovered_member = source.rfind("timestamp").expect("recovered timestamp");
        let recovered_macro_alias = source
            .find("MACRO_ALIAS C16N")
            .expect("macro alias replacement")
            + "MACRO_ALIAS ".len();
        let recovered_macro_type = source
            .find("TYPE_USE ((Widget *)0)")
            .expect("macro type replacement")
            + "TYPE_USE ((".len();
        let function_macro_replacement = source
            .find("FUNCTION_MACRO(parameter) C16N")
            .expect("function-like macro replacement")
            + "FUNCTION_MACRO(parameter) ".len();
        let function_macro_parameter = source
            .find("parameter")
            .expect("function-like macro parameter");
        let string_literal_replacement = source
            .find("STRING_LITERAL \"C16N\"")
            .expect("string macro replacement")
            + "STRING_LITERAL ".len();
        let recovered_enum = source.rfind("I_NULL").expect("recovered enum value");
        let recovered_prototype = source.find("Encode (").expect("recovered prototype name");
        let recovered_definition = source
            .rfind("Encode ()")
            .expect("recovered definition name");
        let recovered_callee = source
            .find("recovered_call_target(1)")
            .expect("recovered call target");
        let unindexed_recovery = source
            .find("unindexed_recovery_name(2)")
            .expect("unindexed recovery name");
        assert!(
            ranges.contains(&(recovered_type, recovered_type + "Widget".len())),
            "the macro-shaped type remains a structured reference: {ranges:?}"
        );
        assert!(
            ranges.contains(&(recovered_member, recovered_member + "timestamp".len())),
            "the recovered selected member remains a structured reference: {ranges:?}"
        );
        assert!(
            ranges.contains(&(recovered_macro_alias, recovered_macro_alias + "C16N".len())),
            "an object-macro alias replacement remains an exact reference: {ranges:?}"
        );
        assert!(
            ranges.contains(&(recovered_macro_type, recovered_macro_type + "Widget".len())),
            "an object-macro type replacement remains an exact reference: {ranges:?}"
        );
        assert!(
            ranges.contains(&(
                function_macro_replacement,
                function_macro_replacement + "C16N".len()
            )),
            "function-like macro replacement values remain exact references: {ranges:?}"
        );
        assert!(
            !ranges.contains(&(
                function_macro_parameter,
                function_macro_parameter + "parameter".len()
            )),
            "function-like macro formal parameters are not references: {ranges:?}"
        );
        assert!(
            !ranges.contains(&(
                string_literal_replacement,
                string_literal_replacement + "\"C16N\"".len()
            )),
            "literal object-macro replacements are not parsed identifier references: {ranges:?}"
        );
        assert!(
            ranges.contains(&(recovered_enum, recovered_enum + "I_NULL".len())),
            "a visible enum value under expression recovery remains a reference: {ranges:?}"
        );
        assert!(
            !ranges.contains(&(recovered_prototype, recovered_prototype + "Encode".len())),
            "a recovered prototype binder is not a precision membership reference: {ranges:?}"
        );
        assert!(
            !ranges.contains(&(recovered_definition, recovered_definition + "Encode".len())),
            "a recovered definition binder is not a precision membership reference: {ranges:?}"
        );
        assert!(
            ranges.contains(&(
                recovered_callee,
                recovered_callee + "recovered_call_target".len()
            )),
            "a visible callable after a C identifier misparsed as `explicit` remains a structured reference: {ranges:?}"
        );
        assert!(
            !ranges.contains(&(
                unindexed_recovery,
                unindexed_recovery + "unindexed_recovery_name".len()
            )),
            "an arbitrary direct recovery identifier is not admitted: {ranges:?}"
        );

        let macro_definition =
            source.find("#define THIS").expect("THIS definition") + "#define ".len();
        let macro_formal = source.find("THIS(type)").expect("THIS formal") + "THIS(".len();
        assert!(
            !ranges.contains(&(macro_definition, macro_definition + "THIS".len())),
            "macro definition names are not references"
        );
        assert!(
            !ranges.contains(&(macro_formal, macro_formal + "type".len())),
            "macro formal parameters are not references"
        );
        assert!(
            batch.recovered_c_reference_ranges(&file, 0).is_none(),
            "a cap hit makes the whole recovery membership unavailable"
        );
    }
}
