//! Fact extraction: parse one file and normalize it through a language spec.
//!
//! The tree is parsed from the in-memory source, walked iteratively (explicit
//! stack, per the repo's no-recursive-tree-walk rule), and dropped before
//! returning — only the flat fact arena survives, mirroring how the usage
//! inverted-edge builders treat their per-file trees.

use super::facts::FileFacts;
use super::spec::{CompiledKinds, StructuralSpec};
use crate::cancellation::CancellationToken;
use crate::hash::HashMap;
use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
use brokk_bifrost_core::analyzer::structural::collector::{
    StructuralFactCollector, StructuralFactCollectorStop,
};
use brokk_bifrost_core::analyzer::structural::spec::{EmbeddedSyntaxForest, EmbeddedSyntaxStop};
use tree_sitter::{Language as TsLanguage, ParseOptions, Parser};

type ReserveConstruction<'a> = dyn FnMut(usize) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    + 'a;

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum LimitedFileFacts {
    Complete(FileFacts),
    /// Exact live-node mapping and full-facts work count for semantic lowering.
    CompleteWithNodeIndex {
        work_items: usize,
        node_ids: HashMap<usize, u32>,
    },
    Exceeded {
        minimum_fact_nodes: usize,
    },
    Cancelled,
    Unavailable,
    MissingPreprocessor,
    Memory(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded),
    IndexOverflow,
}

/// Parse `source` with `grammar` and extract normalized facts through `spec`.
/// Returns `None` only when the parser cannot be constructed; an empty source
/// yields an empty fact set (#1459), and parse *errors* still yield facts for
/// the recoverable parts of the tree (tree-sitter trees are total).
pub fn extract_file_facts(
    spec: &dyn StructuralSpec,
    grammar: &TsLanguage,
    source: &str,
) -> Option<FileFacts> {
    match extract_file_facts_limited(spec, grammar, source, usize::MAX, None) {
        LimitedFileFacts::Complete(facts) => Some(facts),
        LimitedFileFacts::CompleteWithNodeIndex { .. } => {
            unreachable!("ordinary extraction does not request an index")
        }
        LimitedFileFacts::Exceeded { .. }
        | LimitedFileFacts::Cancelled
        | LimitedFileFacts::IndexOverflow
        | LimitedFileFacts::Unavailable => None,
        LimitedFileFacts::MissingPreprocessor => {
            unreachable!("unbounded extraction does not require a resident preprocessor")
        }
        LimitedFileFacts::Memory(_) => unreachable!("unbounded extraction has no memory admission"),
    }
}

/// Extract normalized facts while refusing to materialize more than
/// `max_fact_nodes` normalized nodes plus semantic role edges. The source-byte
/// admission gate remains the bound on parser and raw-syntax work; this
/// function makes both normalized arenas cancellable and bounded before
/// allocation can run past the shared CodeQuery budget.
pub(crate) fn extract_file_facts_limited(
    spec: &dyn StructuralSpec,
    grammar: &TsLanguage,
    source: &str,
    max_fact_nodes: usize,
    cancellation: Option<&CancellationToken>,
) -> LimitedFileFacts {
    // An empty source is a legitimate file with zero facts (empty __init__.py
    // and placeholder .ts fixtures are real workspace members). Rejecting it
    // as Unavailable made one empty file abort the whole provider index and
    // demote its language slice to scan mode for the session (#1459); the
    // general extraction path below handles it as an empty tree.
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return LimitedFileFacts::Cancelled;
    }
    if max_fact_nodes == 0 {
        return LimitedFileFacts::Exceeded {
            minimum_fact_nodes: 1,
        };
    }
    let parsed_tree = {
        let mut parser = Parser::new();
        if parser.set_language(grammar).is_err() {
            return LimitedFileFacts::Unavailable;
        }
        // C# hides preprocessor directive lines and inactive conditional
        // branches from the parser; every other language parses the whole
        // file.
        if let Some(ranges) = spec.parser_included_ranges(source)
            && parser.set_included_ranges(&ranges).is_err()
        {
            return LimitedFileFacts::Unavailable;
        }
        let parsed = if let Some(cancellation) = cancellation {
            let mut read = |offset: usize, _| &source.as_bytes()[offset..];
            let mut progress = |_: &tree_sitter::ParseState| cancellation.is_cancelled();
            parser.parse_with_options(
                &mut read,
                None,
                Some(ParseOptions::new().progress_callback(&mut progress)),
            )
        } else {
            parser.parse(source, None)
        };
        // Go's grammar cannot represent `new(expr)`; the repaired tree is the
        // one its facts must come from.
        parsed.map(|tree| {
            spec.reparse_grammar_gap(source, &tree, cancellation)
                .unwrap_or(tree)
        })
    };
    let Some(tree) = parsed_tree.as_ref() else {
        return if cancellation.is_some_and(CancellationToken::is_cancelled) {
            LimitedFileFacts::Cancelled
        } else {
            LimitedFileFacts::Unavailable
        };
    };
    let forest = match EmbeddedSyntaxForest::parse(
        spec,
        tree.root_node(),
        source,
        max_fact_nodes,
        cancellation,
    ) {
        Ok(forest) => forest,
        Err(EmbeddedSyntaxStop::Cancelled) => return LimitedFileFacts::Cancelled,
        Err(EmbeddedSyntaxStop::Memory(error)) => return LimitedFileFacts::Memory(error),
        Err(EmbeddedSyntaxStop::Exceeded) => {
            return LimitedFileFacts::Exceeded {
                minimum_fact_nodes: max_fact_nodes.saturating_add(1),
            };
        }
    };
    collect_admitted_tree(
        spec,
        grammar,
        source,
        tree,
        &forest,
        None,
        max_fact_nodes,
        cancellation,
        false,
        None,
        None,
        None,
    )
}

/// Extract facts and live-node joins from the same primary and embedded trees
/// retained by semantic lowering. Synthetic wrappers are excluded.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_file_facts_from_forest_limited<'tree>(
    spec: &dyn StructuralSpec,
    grammar: &TsLanguage,
    tree: &'tree tree_sitter::Tree,
    forest: &'tree EmbeddedSyntaxForest,
    source: &str,
    preprocessor: Option<&dyn brokk_bifrost_core::analyzer::prepared_syntax::SourcePreprocessor>,
    max_fact_nodes: usize,
    cancellation: Option<&CancellationToken>,
    hooks: Option<&dyn brokk_bifrost_core::analyzer::structural::spec::StructuralFileHooks<'tree>>,
    reserve_index: &mut ReserveConstruction<'_>,
    scratch: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
) -> LimitedFileFacts {
    collect_admitted_tree(
        spec,
        grammar,
        source,
        tree,
        forest,
        preprocessor,
        max_fact_nodes,
        cancellation,
        true,
        hooks,
        Some(reserve_index),
        Some(scratch),
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_admitted_tree<'tree>(
    spec: &dyn StructuralSpec,
    grammar: &TsLanguage,
    source: &str,
    tree: &'tree tree_sitter::Tree,
    forest: &'tree EmbeddedSyntaxForest,
    preprocessor: Option<&dyn brokk_bifrost_core::analyzer::prepared_syntax::SourcePreprocessor>,
    max_fact_nodes: usize,
    cancellation: Option<&CancellationToken>,
    include_node_index: bool,
    hooks: Option<&dyn brokk_bifrost_core::analyzer::structural::spec::StructuralFileHooks<'tree>>,
    reserve_index: Option<&mut ReserveConstruction<'_>>,
    mut scratch: Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    >,
) -> LimitedFileFacts {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return LimitedFileFacts::Cancelled;
    }
    if scratch.is_some() && spec.requires_preprocessor() && preprocessor.is_none() {
        return LimitedFileFacts::MissingPreprocessor;
    }
    if max_fact_nodes == 0 {
        return LimitedFileFacts::Exceeded {
            minimum_fact_nodes: 1,
        };
    }
    if let Some(admission) = scratch.as_deref_mut() {
        let Some(count) = grammar.node_kind_count().checked_add(1) else {
            return LimitedFileFacts::Memory(
                brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded {
                    scope: brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::Request,
                    attempted_bytes: usize::MAX,
                    live_bytes: 0,
                    capacity_bytes: usize::MAX,
                },
            );
        };
        if let Err(error) = brokk_bifrost_core::analyzer::structural::admission::reserve_array::<
            Option<brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind>,
        >(count, admission)
        {
            return LimitedFileFacts::Memory(error);
        }
    }
    let compiled = CompiledKinds::compile(grammar, spec.kind_table());
    // One per-file scan, before any call site is classified: a language whose
    // call shapes depend on file-wide facts (C/C++ function-like macros) reads
    // the whole tree once here instead of once per call.
    let call_site_context = match spec.call_site_context_limited_with_admission(
        tree.root_node(),
        source,
        max_fact_nodes,
        cancellation,
        scratch.as_mut().map(|a| &mut **a as &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission),
    ) {
        Ok(context) => context,
        Err(StructuralFactCollectorStop::Cancelled) => return LimitedFileFacts::Cancelled,
        Err(StructuralFactCollectorStop::IndexOverflow) => return LimitedFileFacts::IndexOverflow,
        Err(StructuralFactCollectorStop::MissingPreprocessor) => {
            return LimitedFileFacts::MissingPreprocessor;
        }
        Err(StructuralFactCollectorStop::Memory(error)) => return LimitedFileFacts::Memory(error),
        Err(StructuralFactCollectorStop::Exceeded) => {
            return LimitedFileFacts::Exceeded {
                minimum_fact_nodes: max_fact_nodes.saturating_add(1),
            };
        }
    };
    let mut source_facts = if let Some(admission) = scratch.as_deref_mut() {
        match PrimarySourceFactCollector::try_new_with_admission(source, admission) {
            Ok(facts) => facts,
            Err(error) => return LimitedFileFacts::Memory(error),
        }
    } else {
        PrimarySourceFactCollector::new(source)
    };

    let registered = if let Some(admission) = scratch.as_deref_mut() {
        forest.try_register_occurrences_with_admission(&mut source_facts, cancellation, admission)
    } else {
        forest.try_register_occurrences(&mut source_facts, cancellation)
    };
    match registered {
        Ok(()) => {}
        Err(StructuralFactCollectorStop::Cancelled) => return LimitedFileFacts::Cancelled,
        Err(StructuralFactCollectorStop::IndexOverflow) => return LimitedFileFacts::IndexOverflow,
        Err(StructuralFactCollectorStop::MissingPreprocessor) => {
            return LimitedFileFacts::MissingPreprocessor;
        }
        Err(StructuralFactCollectorStop::Memory(error)) => return LimitedFileFacts::Memory(error),
        Err(StructuralFactCollectorStop::Exceeded) => {
            unreachable!("registering occurrences does not check a row budget")
        }
    }

    // The parser and the iterative walk remain language-owned. The collector
    // assembles rows at each event and retains exact AST node keys for role
    // targets until the walk is complete.
    let mut collector = StructuralFactCollector::new(
        spec,
        source,
        &call_site_context,
        brokk_bifrost_core::analyzer::tree_walk::ParentIndex::unindexed(),
        max_fact_nodes,
        cancellation,
    )
    .with_file_hooks(hooks)
    .with_preprocessor(preprocessor);
    if let Some(scratch) = scratch {
        collector = collector.with_admission(scratch);
    }
    match collector.collect_syntax(tree.root_node(), None, forest, &compiled, &mut source_facts) {
        Ok(()) => {}
        Err(StructuralFactCollectorStop::Exceeded) => {
            return LimitedFileFacts::Exceeded {
                minimum_fact_nodes: max_fact_nodes.saturating_add(1),
            };
        }
        Err(StructuralFactCollectorStop::Cancelled) => return LimitedFileFacts::Cancelled,
        Err(StructuralFactCollectorStop::IndexOverflow) => return LimitedFileFacts::IndexOverflow,
        Err(StructuralFactCollectorStop::MissingPreprocessor) => {
            return LimitedFileFacts::MissingPreprocessor;
        }
        Err(StructuralFactCollectorStop::Memory(error)) => return LimitedFileFacts::Memory(error),
    }
    let node_ids = if include_node_index {
        let capacity = collector.node_index().capacity();
        let bytes = brokk_bifrost_core::allocation_size::hash_table_heap_bytes(
            capacity,
            std::mem::size_of::<(usize, u32)>(),
        );
        if let Some(reserve) = reserve_index
            && let Err(error) = reserve(bytes)
        {
            return LimitedFileFacts::Memory(error);
        }
        Some(collector.node_index().clone())
    } else {
        None
    };

    let rows = match collector.finish(tree.root_node()) {
        Ok(rows) => rows,
        Err(StructuralFactCollectorStop::Exceeded) => {
            return LimitedFileFacts::Exceeded {
                minimum_fact_nodes: max_fact_nodes.saturating_add(1),
            };
        }
        Err(StructuralFactCollectorStop::Cancelled) => return LimitedFileFacts::Cancelled,
        Err(StructuralFactCollectorStop::IndexOverflow) => return LimitedFileFacts::IndexOverflow,
        Err(StructuralFactCollectorStop::MissingPreprocessor) => {
            return LimitedFileFacts::MissingPreprocessor;
        }
        Err(StructuralFactCollectorStop::Memory(error)) => return LimitedFileFacts::Memory(error),
    };

    if let Some(node_ids) = node_ids {
        // Full facts append one synthetic node per recovered region and no
        // roles. The node index does not need their materialized projection.
        let work_items = rows
            .work_item_count()
            .saturating_add(rows.recovered_regions().len());
        LimitedFileFacts::CompleteWithNodeIndex {
            work_items,
            node_ids,
        }
    } else {
        LimitedFileFacts::Complete(FileFacts::from_source_and_rows(
            source.to_string(),
            source_facts.finish(),
            rows,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::occurrences::OccurrenceRole;
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn nested_member_lists_preserve_declarators_and_order() {
        use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};

        let cases: [(&dyn StructuralSpec, TsLanguage, &str, &str); 2] = [
            (
                &brokk_bifrost_jvm::java::structural::JAVA_STRUCTURAL_SPEC,
                tree_sitter_java::LANGUAGE.into(),
                "enum E { A; int first, second; void run() {} }",
                "E",
            ),
            (
                &brokk_bifrost_csharp::structural::CSHARP_STRUCTURAL_SPEC,
                tree_sitter_c_sharp::LANGUAGE.into(),
                "class E { int first, second; void run() {} }",
                "E",
            ),
        ];
        for (spec, grammar, source, owner_name) in cases {
            let facts = extract_file_facts(spec, &grammar, source).expect("facts");
            let owner = facts
                .nodes()
                .iter()
                .enumerate()
                .find_map(|(id, node)| {
                    (node.kind == NormalizedKind::Class
                        && facts.node_name_text(id as u32).as_deref() == Some(owner_name))
                    .then_some(id as u32)
                })
                .expect("class fact");
            let names: Vec<_> = facts
                .role_targets(owner, Role::Members)
                .filter_map(|target| target.node)
                .filter_map(|id| facts.node_name_text(id).map(|name| name.into_owned()))
                .collect();
            assert_eq!(names, ["first", "second", "run"], "{source}");
        }
    }

    #[test]
    #[hardwon("#10389: raw Rust syntax depth cannot reject admitted cold facts")]
    fn rust_raw_syntax_budget_matches_hydrated_warm_facts() {
        let spec = &brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC;
        let grammar = tree_sitter_rust::LANGUAGE.into();
        let source = format!(
            "fn f() {{ let x: i32; let _ = {}1{}; }}",
            "(".repeat(256),
            ")".repeat(256)
        );
        let full = extract_file_facts(spec, &grammar, &source).unwrap();
        let limit = full.work_item_count();
        let mut parser = Parser::new();
        parser.set_language(&grammar).unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let mut raw_count = 0usize;
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            raw_count += 1;
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert!(raw_count > limit, "raw={raw_count}, normalized={limit}");
        let LimitedFileFacts::Complete(cold) =
            extract_file_facts_limited(spec, &grammar, &source, limit, None)
        else {
            panic!("cold extraction must admit the normalized fact budget");
        };
        let warm =
            FileFacts::from_persisted_rows(source.clone(), cold.persisted_rows().unwrap()).unwrap();
        let shape = |facts: &FileFacts| {
            facts
                .nodes()
                .iter()
                .map(|node| (node.kind, node.range, node.construct.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(shape(&cold), shape(&warm));
        assert_eq!(cold.work_item_count(), warm.work_item_count());
    }

    /// #1459: an empty file is a legitimate workspace member with zero facts
    /// (empty `__init__.py`, placeholder `.ts` fixtures). It must extract as
    /// an empty fact set, not `Unavailable` -- the all-or-nothing index build
    /// aborts the whole provider slice on any unavailable file.
    #[test]
    #[hardwon("#1459: empty files aborted structural indexing before other providers ran")]
    fn empty_source_extracts_zero_facts() {
        let spec = &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC;
        let grammar = tree_sitter_python::LANGUAGE.into();
        let facts = extract_file_facts(spec, &grammar, "").expect("empty source yields facts");
        assert_eq!(facts.work_item_count(), 0);
        assert_eq!(facts.source(), "");
        let rows = facts
            .persisted_rows()
            .expect("empty facts convert to relational rows");
        let decoded = FileFacts::from_persisted_rows(String::new(), rows)
            .expect("empty relational facts hydrate");
        assert_eq!(decoded.work_item_count(), 0);
    }

    #[test]
    #[hardwon("#1612: deferred Python annotations lost their inner AST facts")]
    fn embedded_facts_preserve_identity_containment_limits_and_snapshots() {
        let spec = &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC;
        let grammar = tree_sitter_python::LANGUAGE.into();
        let source = concat!(
            "class Widget:\n",
            "    pass\n",
            "def render(widget: \"Widget\") -> None:\n",
            "    pass\n",
        );
        let facts = extract_file_facts(spec, &grammar, source).expect("python fixture extracts");
        let deferred_start = source.find("Widget\"").expect("deferred Widget");
        let embedded_id = facts
            .nodes()
            .iter()
            .position(|node| {
                node.kind == super::super::kinds::NormalizedKind::Identifier
                    && node.range.start_byte == deferred_start
                    && node.range.end_byte == deferred_start + "Widget".len()
            })
            .expect("embedded identifier fact") as u32;
        let parent = facts.node(embedded_id).parent.expect("embedded parent");
        assert_eq!(
            facts.node(parent).kind,
            super::super::kinds::NormalizedKind::StringLiteral
        );
        assert_eq!(
            facts.occurrence_roles(embedded_id),
            &[OccurrenceRole::TypeOperand]
        );

        let repeated = extract_file_facts(spec, &grammar, source).expect("repeat extracts");
        assert_eq!(
            repeated.node(embedded_id).range,
            facts.node(embedded_id).range
        );
        assert_eq!(
            repeated.occurrence_roles(embedded_id),
            facts.occurrence_roles(embedded_id)
        );

        let rows = facts
            .persisted_rows()
            .expect("facts become relational rows");
        let decoded = FileFacts::from_persisted_rows(source.to_owned(), rows)
            .expect("relational facts hydrate");
        assert_eq!(
            decoded.node(embedded_id).range,
            facts.node(embedded_id).range
        );
        assert_eq!(
            decoded.occurrence_roles(embedded_id),
            facts.occurrence_roles(embedded_id)
        );

        assert!(matches!(
            extract_file_facts_limited(spec, &grammar, source, facts.nodes().len() - 1, None,),
            LimitedFileFacts::Exceeded { .. }
        ));
    }

    #[test]
    #[hardwon("#19257: wrapped member calls lost their structural receiver")]
    fn jsts_wrapped_member_call_roles_keep_receiver() {
        use super::super::kinds::{NormalizedKind, Role};

        for (spec, grammar, calls) in [
            (
                &brokk_bifrost_js_ts::structural::JAVASCRIPT_STRUCTURAL_SPEC,
                tree_sitter_javascript::LANGUAGE.into(),
                vec!["obj.m()", "(obj.m)()", "(0, obj.m)()"],
            ),
            (
                &brokk_bifrost_js_ts::structural::TYPESCRIPT_STRUCTURAL_SPEC,
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                vec![
                    "obj.m()",
                    "(obj.m)()",
                    "(obj.m as Fn)()",
                    "((obj.m) satisfies Fn)()",
                    "(0, obj.m)()",
                    "(obj.m @)()",
                    "(obj.m as )()",
                    "new ns.C()",
                    "new (ns.C as any)()",
                ],
            ),
        ] {
            for source in calls {
                let facts = extract_file_facts(spec, &grammar, source).unwrap();
                let call = facts
                    .nodes()
                    .iter()
                    .position(|node| node.kind == NormalizedKind::Call)
                    .unwrap() as u32;
                let role = |kind| {
                    facts
                        .role_targets(call, kind)
                        .map(|target| target.span.text(source))
                        .collect::<Vec<_>>()
                };
                if source.starts_with("(0,") || source.contains(" @") || source.contains(" as )") {
                    assert!(role(Role::Receiver).is_empty(), "{source}");
                } else if source.starts_with("new ") {
                    assert_eq!(role(Role::Callee), ["C"], "{source}");
                    assert_eq!(role(Role::Receiver), ["ns"], "{source}");
                } else {
                    assert_eq!(role(Role::Callee), ["m"], "{source}");
                    assert_eq!(role(Role::Receiver), ["obj"], "{source}");
                }
            }
        }
    }

    #[test]
    fn role_target_to_forward_child_resolves_after_one_collection_walk() {
        use super::super::kinds::{NormalizedKind, Role};

        let spec = &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC;
        let grammar = tree_sitter_python::LANGUAGE.into();
        let source = "def call(value):\n    return target(value)\n";
        let facts = extract_file_facts(spec, &grammar, source).expect("python fixture extracts");
        let call_id = facts
            .nodes()
            .iter()
            .position(|node| node.kind == NormalizedKind::Call)
            .expect("call fact") as u32;
        let callee = facts
            .role_targets(call_id, Role::Callee)
            .next()
            .expect("callee role");
        let target_id = callee.node.expect("callee identifier is normalized");

        assert!(target_id > call_id, "callee is a forward child fact");
        assert_eq!(facts.node(target_id).kind, NormalizedKind::Identifier);
        assert_eq!(callee.span.text(source), "target");
        assert_eq!(
            facts.node(call_id).name.map(|span| span.text(source)),
            Some("target")
        );
    }
    #[test]
    fn extracted_occurrence_roles_round_trip_through_the_snapshot_codec() {
        let spec = &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC;
        let grammar = tree_sitter_python::LANGUAGE.into();
        let source = "def render(label):\n    return label\n";
        let facts = extract_file_facts(spec, &grammar, source).expect("python fixture extracts");
        assert!(facts.occurrence_role_count() > 0);

        let rows = facts
            .persisted_rows()
            .expect("facts become relational rows");
        let decoded = FileFacts::from_persisted_rows(source.to_owned(), rows)
            .expect("relational facts hydrate");
        for id in 0..facts.nodes().len() as u32 {
            assert_eq!(decoded.occurrence_roles(id), facts.occurrence_roles(id));
        }
    }
    #[test]
    fn extraction_budget_matches_unrestricted_normalized_rows() {
        let spec = &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC;
        let grammar = tree_sitter_python::LANGUAGE.into();
        for source in ["", "# comment\n", "x = 1\n"] {
            let expected = extract_file_facts(spec, &grammar, source).unwrap();
            let count = expected.work_item_count();
            for limit in [0, 1, 2, count.saturating_sub(1), count, count + 1] {
                let result = extract_file_facts_limited(spec, &grammar, source, limit, None);
                if limit > 0 && limit >= count {
                    let LimitedFileFacts::Complete(actual) = result else {
                        panic!("complete at {limit} for {source:?}")
                    };
                    assert_eq!(actual.work_item_count(), expected.work_item_count());
                    let rows = |facts: &FileFacts| {
                        facts
                            .nodes()
                            .iter()
                            .map(|node| (node.kind, node.range))
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(rows(&actual), rows(&expected));
                } else {
                    assert!(matches!(result, LimitedFileFacts::Exceeded { .. }));
                }
            }
        }
    }
}
