use crate::analyzer::kotlin::semantic::control::kotlin_range_has_first_iteration;

use crate::analyzer::kotlin::semantic::syntax::body_contains_free_this;

use crate::analyzer::kotlin::semantic::*;

#[test]
fn free_this_scan_honors_cancellation() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .expect("Kotlin grammar must load");
    let tree = parser
        .parse(
            "class Example {\n    fun value(): Any {\n        val first = 1\n        val second = 2\n        return this\n    }\n}\n",
            None,
        )
        .expect("Kotlin source must parse");
    let mut body = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "statements" {
                body = Some(node);
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );

    let cancellation = CancellationToken::cancel_after_checks_for_test(2);
    assert_eq!(
        body_contains_free_this(body.expect("function body"), &cancellation),
        Err(LoweringCancelled)
    );
}

use brokk_bifrost_test_macros::hardwon;

/// Whether the adapter proves a first iteration for `for (i in <iterable>)`.
fn proves_first_iteration(iterable: &str) -> bool {
    let source =
        format!("fun run() {{\n    for (i in {iterable}) {{\n        use(i)\n    }}\n}}\n");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .expect("Kotlin grammar must load");
    let tree = parser
        .parse(source.as_str(), None)
        .expect("Kotlin source must parse");
    let mut statement = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "for_statement" {
                statement = Some(node);
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );
    let statement = statement.expect("for statement");
    let (_, iterable, _) =
        crate::analyzer::kotlin::semantic::syntax::for_statement_parts(statement)
            .expect("for-in parts");
    kotlin_range_has_first_iteration(&source, iterable)
}

#[test]
#[hardwon("#2660: literal Kotlin ranges were treated as possibly empty")]
fn literal_bounded_ranges_prove_a_first_iteration() {
    for iterable in [
        "0..3",
        "3..3",
        "0..<3",
        "0 until 3",
        "3 downTo 0",
        "3 downTo 3",
    ] {
        assert!(
            proves_first_iteration(iterable),
            "`{iterable}` yields at least one element"
        );
    }
}

#[test]
#[hardwon("#2660: empty or unknown Kotlin ranges were treated as guaranteed non-empty")]
fn empty_or_unprovable_ranges_prove_nothing() {
    for iterable in [
        // Provably empty, so the body may never run.
        "3..0",
        "3..<3",
        "3 until 3",
        "0 downTo 3",
        // No literal bound, or a builder the adapter declines to unwrap.
        "0..limit",
        "0..10 step 2",
        "0 until 10 step 2",
        "items",
        "listOf(1, 2)",
        "0 rangeTo 3",
    ] {
        assert!(
            !proves_first_iteration(iterable),
            "`{iterable}` must not be claimed non-empty"
        );
    }
}

/// A unique constructor still needs evidence that its actual fits the carrier.
#[test]
fn value_class_construction_requires_known_actual_compatibility() {
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::Language;

    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "value.kt",
            "import kotlin.jvm.JvmInline\n@JvmInline value class Value(val raw: Long)\nfun known(raw: Long): Value = Value(raw)\nfun <T> unknown(raw: T): Value = Value(raw)\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("value.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("Kotlin semantic materialization succeeds")
        .available_value()
        .cloned()
        .expect("Kotlin semantic artifact is available");
    for (name, expected) in [("known", true), ("unknown", false)] {
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .expect("fixture procedure");
        let transfers: Vec<_> = procedure
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .filter_map(|event| match event.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Transfer(transfer),
                    ..
                } => Some(transfer),
                _ => None,
            })
            .collect();
        assert_eq!(!transfers.is_empty(), expected, "{name}: {transfers:#?}");
        if !expected {
            assert!(
                procedure.gaps().iter().any(|gap| {
                    gap.detail.as_ref()
                        == KotlinAdaptationIncomplete::UnderlyingTypeUnknown.detail()
                }),
                "missing typed compatibility gap: {procedure:#?}"
            );
        }
    }
}

#[test]
fn compound_indexed_assignments_validate_with_one_calls_gap() {
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::Language;

    let source = r#"
class Box(var x: Int)

fun indexed(a: IntArray, i: Int) {
    a[i] += 1
}

fun matrix(m: Matrix, i: Int, j: Int, x: Int) {
    m[i, j] /= x
}

fun member(o: Box) {
    o.x += 1
}
"#;
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("assignments.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("assignments.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("Kotlin semantic materialization succeeds")
        .available_value()
        .cloned()
        .expect("compound assignments must leave a valid semantic artifact");

    for (name, indexed) in [("indexed", true), ("matrix", true), ("member", false)] {
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .unwrap_or_else(|| panic!("missing fixture procedure {name}"));
        let calls = procedure
            .gaps()
            .iter()
            .filter(|gap| {
                gap.subject == SemanticGapSubject::Point
                    && gap.capability == SemanticCapability::Calls
            })
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 1, "{name}: {calls:#?}");
        assert_eq!(calls[0].kind, SemanticGapKind::Unsupported, "{name}");
        if indexed {
            assert!(
                calls[0].detail.contains("compound")
                    && calls[0].detail.contains("indexed")
                    && calls[0].detail.contains("set"),
                "{name}: combined operator details must remain visible: {calls:#?}"
            );
        } else {
            assert!(
                calls[0].detail.contains("compound") && calls[0].detail.contains("op or opAssign"),
                "{name}: compound operator detail must remain visible: {calls:#?}"
            );
        }
    }
}

#[test]
#[hardwon(
    "#18958: Kotlin lambdas read enclosing formal parameters as undefined temporaries with no capture gap"
)]
fn enclosing_formal_captures() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;

    // The selected lambda is identified by its source span, not by iteration order.
    for (source, selected, captures, gap) in [
        ("fun f(x: Int) = { x }", "{ x }", 1, None),
        (
            "inline fun f(block: () -> Unit) { contract { callsInPlace(block) } }",
            "{ callsInPlace(block) }",
            1,
            None,
        ),
        ("fun f(x: Int) { invoke { x } }", "{ x }", 1, None),
        ("fun f(vararg xs: Int) = { xs }", "{ xs }", 1, None),
        ("fun f(x: Int = 1) = { x }", "{ x }", 1, None),
        (
            "class C { var p: Int = 0; set(value) { val a = { value } } }",
            "{ value }",
            1,
            None,
        ),
        ("fun f(x: Int) = fun() = x", "fun() = x", 1, None),
        (
            "fun f() = { val it = 1; fun() = it }",
            "fun() = it",
            1,
            None,
        ),
        ("fun f() = { x: Int -> { x } }", "{ x }", 1, None),
        (
            "fun f(x: Int) { val a: suspend () -> Int = { x } }",
            "{ x }",
            1,
            None,
        ),
        (
            "fun f(x: Int) = { x: Int -> x }",
            "{ x: Int -> x }",
            0,
            None,
        ),
        ("fun f(x: Int) { val x = run { x } }", "{ x }", 1, None),
        (
            "fun f(x: Int) { val a = { x }; val x = 2; val b = { x } }",
            "{ x }",
            1,
            None,
        ),
        (
            "fun f(x: Int) { val a = { x }; val x = 2; val b = { x + 1 } }",
            "{ x + 1 }",
            1,
            None,
        ),
        (
            "fun f() { val y = 1; val a = { x: Int -> { x + y } } }",
            "{ x + y }",
            1,
            Some("outside its direct lexical parent"),
        ),
        (
            "fun f() { var x = 1; val a = { x += 2 } }",
            "{ x += 2 }",
            1,
            Some("mutable cell"),
        ),
        (
            "class C(val x: Int) { val p get() = { x } }",
            "{ x }",
            0,
            Some("#19217"),
        ),
        (
            "fun f(x: Int) = { { x } }",
            "{ x }",
            0,
            Some("relayed formal"),
        ),
        ("fun f(it: Int) = { it }", "{ it }", 0, Some("implicit it")),
        (
            "fun f(): () -> () -> Int { var it = 1; return { { it } } }",
            "{ it }",
            0,
            Some("implicit it"),
        ),
        (
            "fun f() = { (x, y): Pair<Int, Int> -> { x } }",
            "{ x }",
            0,
            Some("destructured"),
        ),
        (
            "fun f(x: Int, y: () -> Int = { x }) {}",
            "{ x }",
            0,
            Some("outside the callable body"),
        ),
        (
            "class C(val f: () -> Int) { constructor(x: Int): this({ x }) }",
            "{ x }",
            0,
            Some("outside the callable body"),
        ),
        (
            "class C(val f: () -> Int) { constructor(x: Int): this({ x }) {} }",
            "{ x }",
            0,
            Some("outside the callable body"),
        ),
        (
            "class C(x: Int) { init { val a = { x } } }",
            "{ x }",
            0,
            Some("class initializer reads a constructor parameter or class member"),
        ),
        (
            "fun f(x: Int) { class C(x: Int) { val read = { x } } }",
            "{ x }",
            0,
            Some("class initializer reads a constructor parameter or class member"),
        ),
        (
            "class C(x: Int, val read: () -> Int = { x })",
            "{ x }",
            0,
            Some("class initializer reads a constructor parameter or class member"),
        ),
        (
            "fun f(x: Int) { val o = object { val x = 2; val r = { x } } }",
            "{ x }",
            0,
            Some("class initializer reads a constructor parameter or class member"),
        ),
        (
            "open class Base(val read: () -> Int); fun f(): Base { val x = 1; return object : Base({ x }) { val x = 2 } }",
            "{ x }",
            1,
            None,
        ),
        (
            "open class Base(val read: () -> Int); fun g() { class C(x: Int) : Base({ x }) }",
            "{ x }",
            0,
            Some("class initializer reads a constructor parameter or class member"),
        ),
        (
            "fun f(x: Int) = object { val r = { x } }",
            "{ x }",
            0,
            Some("relayed formal"),
        ),
        (
            "fun f(x: Int) { fun g() = x }",
            "fun g() = x",
            1,
            Some("capture source"),
        ),
        (
            "fun f(x: Int) { val o = object { fun g() = x } }",
            "fun g() = x",
            1,
            Some("capture source"),
        ),
        (
            "fun f(x: Int) { class C { fun g() = x } }",
            "fun g() = x",
            1,
            Some("capture source"),
        ),
    ] {
        let source: Arc<str> = source.into();
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
            .file("C.kt", source.as_ref())
            .build();
        let file = fixture.file("C.kt");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source.as_ref(), None).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::clone(&source)),
            tree,
            compute_line_starts(&source),
            LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
            PreparedSourceOrigin::Disk,
        );
        let parts = match KotlinSemanticLowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &CancellationToken::default(),
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap()
        {
            SemanticOutcome::Complete { value, .. } => value,
            other => panic!("{source}: {other:?}"),
        };
        let offset = source.find(selected).unwrap();
        let part = parts
            .iter()
            .find(|part| {
                part.locator
                    .declaration()
                    .segments()
                    .last()
                    .is_some_and(|segment| {
                        segment.anchor().span().start().byte_offset() as usize == offset
                    })
            })
            .unwrap_or_else(|| panic!("missing {selected} in {source}"));
        if source.starts_with("fun f(): () -> () -> Int { var it = 1") {
            let owner = parts
                .iter()
                .find(|owner| owner.locator.declaration().last_segment_name() == Some("f"))
                .unwrap();
            assert!(
                owner
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::Captures
                        && gap.detail.contains("outside its direct lexical parent")),
                "{:?}",
                owner.gaps
            );
            assert!(
                owner.memory_locations.iter().any(|location| matches!(
                    location.kind,
                    MemoryLocationKind::LexicalCell { .. }
                )),
                "{:?}",
                owner.memory_locations
            );
        }
        if source.contains("fun g() { class C(x: Int) : Base({ x }) }") {
            let owner = parts
                .iter()
                .find(|owner| owner.locator.declaration().last_segment_name() == Some("g"))
                .unwrap();
            assert!(
                !owner
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::Captures),
                "{:?}",
                owner.gaps
            );
        }
        if source.starts_with("fun f(x: Int) { class C(x: Int)") {
            let owner = parts
                .iter()
                .find(|owner| owner.locator.declaration().last_segment_name() == Some("f"))
                .unwrap();
            assert!(
                !owner
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::Captures),
                "{source}: {:?}",
                owner.gaps
            );
        }
        let slots = part
            .memory_locations
            .iter()
            .filter(|location| matches!(location.kind, MemoryLocationKind::Capture { .. }))
            .count();
        assert_eq!(slots, captures, "{source}");
        if source.contains("val it = 1; fun() = it") {
            let owner = parts
                .iter()
                .find(|owner| Some(owner.id) == part.lexical_parent)
                .unwrap();
            let binding = owner
                .captures
                .iter()
                .find(|capture| capture.target == part.id)
                .unwrap();
            let CaptureSource::Value(value) = binding.captured else {
                panic!("expected local capture")
            };
            assert!(matches!(
                owner.values[value.index()].kind,
                SemanticValueKind::Local
            ));
            assert!(
                !part
                    .gaps
                    .iter()
                    .any(|gap| gap.detail.contains("implicit it"))
            );
        }
        if source.contains("val a = { x }; val x = 2") {
            let owner = parts
                .iter()
                .find(|owner| Some(owner.id) == part.lexical_parent)
                .unwrap();
            let binding = owner
                .captures
                .iter()
                .find(|capture| capture.target == part.id)
                .unwrap();
            let CaptureSource::Value(value) = binding.captured else {
                panic!("expected value capture")
            };
            if selected == "{ x }" {
                assert!(matches!(
                    owner.values[value.index()].kind,
                    SemanticValueKind::Parameter { .. }
                ));
            } else {
                assert!(matches!(
                    owner.values[value.index()].kind,
                    SemanticValueKind::Local
                ));
            }
        }
        let gaps: Vec<_> = part
            .gaps
            .iter()
            .filter(|gap| gap.capability == SemanticCapability::Captures)
            .collect();
        if source.as_ref() == "fun f(x: Int) = object { val r = { x } }" {
            assert!(
                !gaps.iter().any(|gap| gap
                    .detail
                    .contains("class initializer reads a constructor parameter or class member")),
                "{gaps:?}"
            );
        }
        if gap == Some("mutable cell") {
            let owner = parts
                .iter()
                .find(|owner| owner.id == part.lexical_parent.unwrap())
                .unwrap();
            assert!(
                owner
                    .gaps
                    .iter()
                    .any(|gap| gap.capability == SemanticCapability::Captures
                        && gap.detail.contains("writes a captured mutable local"))
            );
            assert!(
                owner.memory_locations.iter().any(|location| matches!(
                    location.kind,
                    MemoryLocationKind::LexicalCell { .. }
                ))
            );
            assert!(
                owner
                    .captures
                    .iter()
                    .any(|capture| capture.target == part.id
                        && matches!(capture.mode, CaptureMode::MutableCell)
                        && matches!(capture.captured, CaptureSource::Location(_)))
            );
        } else if gap == Some("#19217") {
            // #19217: the implicit property read remains unresolved.
            assert_eq!(part.strict_temporary_census().len(), 1, "{source}");
            assert!(
                !gaps.iter().any(|gap| gap
                    .detail
                    .contains("class initializer reads a constructor parameter or class member")),
                "{gaps:?}"
            );
        } else if let Some(reason) = gap {
            assert!(
                gaps.iter().any(|gap| gap.detail.contains(reason)),
                "{source}: {gaps:?}"
            );
            if reason == "capture source" {
                assert!(
                    !parts
                        .iter()
                        .flat_map(|owner| &owner.captures)
                        .any(|capture| capture.target == part.id),
                    "{source}"
                );
            }
        } else {
            assert!(
                part.strict_temporary_census().is_empty(),
                "{source}: {:?}",
                part.strict_temporary_census()
            );
            assert!(gaps.is_empty(), "{source}: {gaps:?}");
        }
    }
}

#[test]
#[hardwon("#18958: Kotlin expression and loop results were consumed without definitions")]
fn expression_results_have_strict_temporary_coverage() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;

    let source: Arc<str> = r#"
class Base { open fun f() = 1 }
class Child : Base() {
    override fun f() = super.f()
    fun typed() = super<Base>.f()
    fun String.extension() = super.f()
    val String.extensionProperty: String get() = this
    inner class Nested {
        fun labelled() = super@Child.f()
        fun labelledTyped() = super<Base>@Child.f()
    }
}
val String.first: String get() = this
var String.other: String
    get() = this
    set(value) { use(this, value) }
fun run(a: Boolean, b: Boolean, c: Boolean, xs: List<Int>) {
    use(a && b, a || b, (a && b) || c)
    use({ if (true) use(true) })
    use({ while (condition()) { if (condition()) break } })
    use({ do { if (condition()) break } while (condition()) })
    use({ for (x in 0..1) { if (condition()) break } })
    use({ when { true -> {} else -> {} } })
    use({ when { condition() -> 1 } })
    use(if (a) b else throw Exception())
    use(when { a -> b else -> throw Exception() })
}
"#
    .into();
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
        .file("C.kt", source.as_ref())
        .build();
    let file = fixture.file("C.kt");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source.as_ref(), None).unwrap();
    let mut binder_span = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "for_statement" {
                let (binder, _, _) =
                    crate::analyzer::kotlin::semantic::syntax::for_statement_parts(node).unwrap();
                binder_span = Some((binder.start_byte(), binder.end_byte()));
            }
            WalkControl::Continue
        },
    );
    let binder_span = binder_span.expect("fixture for binder");
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        compute_line_starts(&source),
        LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    let parts = match KotlinSemanticLowerer
        .lower(
            &file,
            &prepared,
            &SemanticBudget::default(),
            &CancellationToken::default(),
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
        )
        .unwrap()
    {
        SemanticOutcome::Complete { value, .. } => value,
        other => panic!("fixture lowering must complete: {other:?}"),
    };
    assert!(!parts.is_empty());
    let mut checked_loops = 0;
    for part in &parts {
        let reads = part.strict_temporary_census();
        let binder = part.values.iter().find(|value| {
            let span = part.source_mappings[value.source.index()]
                .locator
                .anchor()
                .span();
            matches!(value.kind, SemanticValueKind::Temporary)
                && (
                    span.start().byte_offset() as usize,
                    span.end().byte_offset() as usize,
                ) == binder_span
                && part.points.iter().any(|point| {
                    point.events.iter().any(|event| {
                        matches!(event.effect,
                    SemanticEffect::Assignment { value: operand, .. } if operand == value.id)
                    })
                })
        });
        let negative_receiver_case = part
            .locator
            .declaration()
            .last_segment_name()
            .is_some_and(|name| matches!(name, "extension" | "labelled" | "labelledTyped"));
        if let Some(binder) = binder {
            // #19214 tracks the iterator-element binder temporary separately.
            assert_eq!(reads.len(), 2, "{reads:?}");
            assert!(
                reads.iter().all(|read| read.value == binder.id),
                "{reads:?}"
            );
            assert!(reads.iter().any(|read| read.role == "assignment_source"));
            assert!(reads.iter().any(|read| read.role == "value_flow_source"));
            assert!(part.points.iter().any(|point| point.events.iter().any(|event| matches!(event.effect,
                SemanticEffect::ValueFlow { kind: ValueFlowKind::Local, source, .. } if source == binder.id))));
        } else if !negative_receiver_case {
            assert!(reads.is_empty(), "{:?}: {reads:?}", part.locator);
        }
        for point in &part.points {
            let Some(target) = point.events.iter().find_map(|event| match event.effect {
                SemanticEffect::ValueFlow { kind: ValueFlowKind::LanguageDefined, source, target }
                    if matches!(&part.values[source.index()].kind, SemanticValueKind::LanguageDefined(name) if name.as_ref() == "kotlin.unit") => Some(target),
                _ => None,
            }) else { continue };
            let incoming: Vec<_> = part
                .control_edges
                .iter()
                .filter(|edge| edge.target_point == point.id)
                .collect();
            if incoming
                .iter()
                .any(|edge| edge.kind == ControlEdgeKind::ConditionalFalse)
                && incoming
                    .iter()
                    .any(|edge| edge.kind == ControlEdgeKind::Normal)
            {
                checked_loops += 1;
                assert!(!reads.iter().any(|read| read.value == target));
            }
        }
    }
    assert_eq!(
        checked_loops, 3,
        "every loop has normal and break exits through Unit"
    );
    // The unmatched edge of a potentially exhaustive value when is not Unit.
    let unmatched = parts
        .iter()
        .flat_map(|part| part.gaps.iter().map(move |gap| (part, gap)))
        .find(|(_, gap)| gap.detail.contains("unmatched when subject"))
        .expect("value-position unmatched when gap");
    let (part, gap) = unmatched;
    let SemanticGapSubject::Point = gap.subject else {
        panic!("point gap")
    };
    let point = &part.points[gap.point.index()];
    assert!(!point.events.iter().any(|event| matches!(event.effect,
        SemanticEffect::ValueFlow { source, .. } if matches!(&part.values[source.index()].kind,
            SemanticValueKind::LanguageDefined(name) if name.as_ref() == "kotlin.unit"))));

    // Match syntax occurrences to values through their source mappings; inspect
    // receiver flow rather than merely checking that lowering completed.
    for (snippet, expected) in [
        ("super.f()", Some(true)),
        ("super<Base>.f()", Some(true)),
        ("super@Child.f()", None),
        ("super<Base>@Child.f()", None),
    ] {
        let offset = source.find(snippet).unwrap();
        let (part, target) = parts
            .iter()
            .find_map(|part| {
                part.values
                    .iter()
                    .find(|value| {
                        let span = part.source_mappings[value.source.index()]
                            .locator
                            .anchor()
                            .span();
                        span.start().byte_offset() as usize == offset
                            && span.end().byte_offset() as usize
                                == offset + snippet.len() - ".f()".len()
                            && matches!(value.kind, SemanticValueKind::Temporary)
                    })
                    .map(|value| (part, value.id))
            })
            .expect("super expression value");
        let receivers: Vec<_> = part
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .filter_map(|event| match event.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Receiver,
                    source,
                    target: to,
                } if to == target => Some(&part.values[source.index()].kind),
                _ => None,
            })
            .collect();
        match expected {
            Some(dispatch) => assert!(receivers.iter().any(|kind| matches!(kind, SemanticValueKind::Receiver { dispatch: d, .. } if *d == dispatch)), "{snippet}: {receivers:?}"),
            None => assert!(receivers.is_empty(), "{snippet}: {receivers:?}"),
        }
    }
    for (snippet, dispatch) in [
        ("val String.first: String get() = this", false),
        ("get() = this\n    set(value)", false),
        ("set(value) { use(this, value) }", false),
    ] {
        let offset = source.find(snippet).unwrap() + snippet.find("this").unwrap();
        let (part, target) = parts
            .iter()
            .find_map(|part| {
                part.values
                    .iter()
                    .find(|value| {
                        let span = part.source_mappings[value.source.index()]
                            .locator
                            .anchor()
                            .span();
                        span.start().byte_offset() as usize == offset
                            && span.end().byte_offset() as usize == offset + "this".len()
                            && matches!(value.kind, SemanticValueKind::Temporary)
                    })
                    .map(|value| (part, value.id))
            })
            .expect("accessor this value");
        assert!(part.points.iter().flat_map(|point| point.events.iter()).any(|event| match event.effect {
            SemanticEffect::ValueFlow { kind: ValueFlowKind::Receiver, source, target: to } if to == target =>
                matches!(part.values[source.index()].kind, SemanticValueKind::Receiver { dispatch: d, .. } if d == dispatch),
            _ => false,
        }), "{snippet}: receiver must have dispatch={dispatch}");
    }
    // Unqualified `this` in member-extension accessors currently flows from
    // the dispatch receiver, which is wrong and tracked by #19219.
    let member_accessor_offset = source
        .find("val String.extensionProperty: String get() = this")
        .unwrap();
    let member_this_offset =
        member_accessor_offset + source[member_accessor_offset..].find("this").unwrap();
    let member_accessor = parts
        .iter()
        .find(|part| {
            part.kind == ProcedureKind::Accessor
                && part.values.iter().any(|value| {
                    let span = part.source_mappings[value.source.index()]
                        .locator
                        .anchor()
                        .span();
                    span.start().byte_offset() as usize == member_this_offset
                        && span.end().byte_offset() as usize == member_this_offset + "this".len()
                })
        })
        .expect("member extension accessor");
    let receivers: Vec<_> = member_accessor
        .values
        .iter()
        .filter(|value| matches!(value.kind, SemanticValueKind::Receiver { .. }))
        .collect();
    assert_eq!(receivers.len(), 1, "{receivers:?}");
    assert!(matches!(
        receivers[0].kind,
        SemanticValueKind::Receiver { dispatch: true, .. }
    ));
    let extension_offset = source.find("fun String.extension()").unwrap();
    let extension_super = extension_offset + source[extension_offset..].find("super.f()").unwrap();
    let (part, target) = parts
        .iter()
        .find_map(|part| {
            part.values
                .iter()
                .find(|value| {
                    let span = part.source_mappings[value.source.index()]
                        .locator
                        .anchor()
                        .span();
                    span.start().byte_offset() as usize == extension_super
                        && span.end().byte_offset() as usize == extension_super + "super".len()
                        && matches!(value.kind, SemanticValueKind::Temporary)
                })
                .map(|value| (part, value.id))
        })
        .expect("member extension super");
    assert!(!part.points.iter().flat_map(|point| point.events.iter()).any(|event| matches!(event.effect,
        SemanticEffect::ValueFlow { kind: ValueFlowKind::Receiver, target: to, .. } if to == target)));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20286: Kotlin formal-parameter emission ignored cancellation"
)]
fn formal_parameter_emission_honors_cancellation() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use std::sync::Arc;
    let params = (0..20)
        .map(|i| format!("p{i}: Int"))
        .collect::<Vec<_>>()
        .join(", ");
    let source: Arc<str> = format!("fun f({params}) {{}}").into();
    let file = ProjectFile::new(std::env::temp_dir(), "C.kt");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source.as_ref(), None).unwrap();
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        brokk_bifrost_core::text_utils::compute_line_starts(&source),
        LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    let lower = |token: &CancellationToken| {
        KotlinSemanticLowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                token,
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap()
    };
    assert!(matches!(
        lower(&CancellationToken::default()),
        SemanticOutcome::Complete { .. }
    ));
    assert!(
        (1..10000).any(
            |checks| matches!(lower(&CancellationToken::cancel_after_checks_for_test(checks)),
        SemanticOutcome::Cancelled { work, .. } if (5..15).contains(&work.values))
        ),
        "cancellation must stop after some but before all 20 formal values are emitted"
    );
}
