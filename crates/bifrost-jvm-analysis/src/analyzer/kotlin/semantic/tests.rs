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

#[test]
#[hardwon("#22029: Kotlin anonymous object initialization was not linked to construction")]
fn anonymous_object_initialization_gaps_follow_allocation() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;
    for (body, executable, property) in [
        ("", false, false),
        ("fun f() {}", false, false),
        ("val x: String", false, false),
        ("val x = t", true, true),
        ("val x by lazy { t }", true, true),
        ("init { consume(t) }", true, false),
        ("class Inner { val x = t }", false, false),
    ] {
        let source: Arc<str> =
            format!("fun run(t: String) {{ val o = object {{ {body} }} }}").into();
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
        let SemanticOutcome::Complete { value: parts, .. } = KotlinSemanticLowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &CancellationToken::default(),
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap()
        else {
            panic!("lowering incomplete: {body}")
        };
        let run = parts
            .iter()
            .find(|p| p.locator.declaration().last_segment_name() == Some("run"))
            .unwrap();
        let calls = run
            .gaps
            .iter()
            .filter(|g| g.detail.contains("anonymous object initializer execution"))
            .collect::<Vec<_>>();
        let fields = run
            .gaps
            .iter()
            .filter(|g| g.detail.contains("anonymous object initialized properties"))
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), usize::from(executable), "{body}");
        assert_eq!(fields.len(), usize::from(property), "{body}");
        if let Some(gap) = calls.first() {
            for impact in [
                SemanticGapImpact::HeapRead,
                SemanticGapImpact::HeapWrite,
                SemanticGapImpact::Aliasing,
                SemanticGapImpact::CallEvaluation,
                SemanticGapImpact::DispatchCoverage,
            ] {
                assert!(gap.impacts.contains(impact), "{body}: {gap:?}");
            }
            assert!(
                run.control_edges
                    .iter()
                    .any(|e| e.source_point == gap.point && e.kind == ControlEdgeKind::Exceptional),
                "{body}"
            );
            assert!(
                run.control_edges.iter().any(|e| e.target_point == gap.point
                    && run.points[e.source_point.index()]
                        .events
                        .iter()
                        .any(|event| matches!(event.effect, SemanticEffect::Allocation { .. }))),
                "{body}"
            );
        }
        if let Some(gap) = fields.first() {
            assert!(
                matches!(gap.subject, SemanticGapSubject::Value(_)),
                "{body}"
            );
            assert!(gap.impacts.contains(SemanticGapImpact::HeapWrite));
        }
    }
}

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
        assert_eq!(
            calls.len(),
            if indexed { 2 } else { 1 },
            "{name}: {calls:#?}"
        );
        assert!(
            calls
                .iter()
                .all(|gap| gap.kind == SemanticGapKind::Unsupported),
            "{name}"
        );
        if indexed {
            assert_ne!(
                calls[0].point, calls[1].point,
                "{name}: get and write need distinct fault sites"
            );
            assert!(
                calls.iter().any(|gap| gap.detail.contains("get"))
                    && calls
                        .iter()
                        .any(|gap| gap.detail.contains("set")
                            && gap.detail.contains("op or opAssign")),
                "{name}: {calls:#?}"
            );
            for gap in &calls {
                assert!(
                    procedure
                        .control_edges()
                        .iter()
                        .any(|edge| edge.source_point == gap.point
                            && edge.kind == ControlEdgeKind::Exceptional),
                    "{name}: {gap:#?}"
                );
            }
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

#[test]
#[hardwon("#22028: Kotlin multi-index reads and writes omitted operands or evaluated them twice")]
fn multi_index_operands_execute_once_and_keep_unsupported_effects_open() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
fun receiver(): Matrix = Matrix()
fun maybeReceiver(): Matrix? = Matrix()
fun first(): Int = 0
fun second(): Int = 1
fun rhs(): Int = 1
fun caught(value: Any) {}
class Matrix {
    var field: Any = 0
    operator fun get(a: Int): Int = a
    operator fun get(a: Int, b: Int): Int = a + b
    operator fun set(a: Int, v: Int) {}
    operator fun set(a: Int, b: Int, v: Int) {}
}
class Holder(val matrix: Matrix)
fun read() { receiver()[first(), /* comment */ second(),] }
fun read1() { receiver()[first()] }
fun write() { receiver()[first(), second()] = rhs() }
fun write1() { receiver()[first()] = rhs() }
fun compound() { receiver()[first(), second()] += rhs() }
fun compound1() { receiver()[first()] += rhs() }
fun post() { receiver()[first(), second()]++ }
fun pre() { ++receiver()[first(), second()] }
fun parenPost() { (receiver()[first(), second()])++ }
fun parenPre() { ++(receiver()[first(), second()]) }
fun nonNullWrite() { maybeReceiver()!![first(), second()] = rhs() }
fun tryCompound() {
    try {
        receiver()[first(), second()] += rhs()
    } catch (e: RuntimeException) {
        caught(e)
    }
}
fun tryBoolUpdate() {
    var flag = true
    try {
        flag++
    } catch (e: RuntimeException) {
        caught(e)
    }
}
fun tryParenIntPostUpdate() {
    var x: Int = 1
    try {
        val ignored = (x)++
    } catch (e: RuntimeException) {
        caught(e)
    }
}
fun tryParenIntPreUpdate() {
    var x: Int = 1
    try {
        ++(x)
    } catch (e: RuntimeException) {
        caught(e)
    }
}
"#;
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("materialization")
        .available_value()
        .cloned()
        .expect("artifact");
    let find_proc = |name: &str| {
        artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some(name))
            .unwrap_or_else(|| panic!("missing procedure {name}"))
    };
    let reaches = |p: &ProcedureSemantics, from: ProgramPointId, to: ProgramPointId| {
        brokk_bifrost_analysis::analyzer::test_support::graph_reaches(from, to, |point, pending| {
            pending.extend(
                p.control_edges()
                    .iter()
                    .filter(|edge| edge.source_point == point)
                    .map(|edge| edge.target_point),
            );
        })
    };
    let reaches_normal = |p: &ProcedureSemantics, from: ProgramPointId, to: ProgramPointId| {
        brokk_bifrost_analysis::analyzer::test_support::graph_reaches(from, to, |point, pending| {
            pending.extend(
                p.control_edges()
                    .iter()
                    .filter(|edge| {
                        edge.source_point == point && edge.kind != ControlEdgeKind::Exceptional
                    })
                    .map(|edge| edge.target_point),
            );
        })
    };
    let call_point = |p: &ProcedureSemantics, name: &str, needle: &str| {
        let calls: Vec<_> = p
            .call_sites()
            .iter()
            .filter(|call| {
                let span = p.source_mappings()[call.source.index()]
                    .locator
                    .anchor()
                    .span();
                source
                    .get(span.start_byte() as usize..span.end_byte() as usize)
                    .is_some_and(|text| text == needle)
            })
            .collect();
        assert_eq!(calls.len(), 1, "{name}: {needle}: {calls:?}");
        calls[0].point
    };

    for (name, multi, has_get, has_write) in [
        ("read", true, true, false),
        ("read1", false, true, false),
        ("write", true, false, true),
        ("write1", false, false, true),
        ("compound", true, true, true),
        ("compound1", false, true, true),
        ("post", true, true, true),
        ("pre", true, true, true),
        ("parenPost", true, true, true),
        ("parenPre", true, true, true),
    ] {
        let p = find_proc(name);
        let first = call_point(p, name, "first()");
        let last_index = if multi {
            let second = call_point(p, name, "second()");
            assert!(
                reaches(p, call_point(p, name, "receiver()"), first),
                "{name} receiver precedes indices"
            );
            assert!(
                reaches(p, first, second),
                "{name} must evaluate indices in order"
            );
            second
        } else {
            assert!(
                reaches(p, call_point(p, name, "receiver()"), first),
                "{name} receiver precedes index"
            );
            first
        };
        if matches!(name, "write" | "write1" | "compound" | "compound1") {
            assert!(
                reaches(p, last_index, call_point(p, name, "rhs()")),
                "{name} RHS follows indices"
            );
        }
        assert!(
            !p.points()
                .iter()
                .flat_map(|point| &point.events)
                .any(|event| matches!(
                    event.effect,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Index,
                        ..
                    } | SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Index,
                        ..
                    }
                )),
            "{name} must not invent concrete indexed heap effects without a receiver proof"
        );
        assert!(
            p.gaps()
                .iter()
                .any(|gap| gap.capability == SemanticCapability::Calls),
            "{name}"
        );

        if has_get {
            let get_fault = p
                .gaps()
                .iter()
                .find(|gap| {
                    gap.subject == SemanticGapSubject::Point
                        && gap.capability == SemanticCapability::IndexMemory
                })
                .unwrap_or_else(|| panic!("{name} missing IndexMemory getter fault gap"));
            assert!(
                get_fault.impacts.contains(SemanticGapImpact::HeapRead)
                    && get_fault.impacts.contains(SemanticGapImpact::HeapWrite)
                    && get_fault.impacts.contains(SemanticGapImpact::Aliasing),
                "{name} getter fault gap must keep heap read/write/aliasing open"
            );
            assert!(
                p.control_edges().iter().any(|edge| {
                    edge.source_point == get_fault.point
                        && edge.kind == ControlEdgeKind::Exceptional
                }),
                "{name} getter heap gap must sit on the exceptional edge source"
            );
            assert!(
                p.points()[get_fault.point.index()]
                    .events
                    .iter()
                    .all(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::Gap { .. } | SemanticEffect::Throw { .. }
                        )
                    }),
                "{name} getter fault point must carry no successful concrete effect: {:?}",
                p.points()[get_fault.point.index()].events
            );
            assert!(
                !p.gaps().iter().any(|gap| {
                    gap.point == get_fault.point && gap.capability == SemanticCapability::Values
                }),
                "{name} getter normal result gap must stay off the throwing fault point"
            );
            let get_normal = p
                .control_edges()
                .iter()
                .find(|edge| {
                    edge.source_point == get_fault.point && edge.kind == ControlEdgeKind::Normal
                })
                .expect("getter normal successor")
                .target_point;
            assert!(
                p.gaps().iter().any(|gap| {
                    gap.point == get_normal && gap.capability == SemanticCapability::Values
                }),
                "{name} getter result uncertainty must sit on the normal successor"
            );
            assert!(
                reaches(p, last_index, get_fault.point),
                "{name} getter follows indices"
            );
            if matches!(name, "compound" | "compound1") {
                let rhs = call_point(p, name, "rhs()");
                assert!(
                    reaches_normal(p, get_normal, rhs),
                    "{name} RHS follows successful get"
                );
                let abort_target = p
                    .control_edges()
                    .iter()
                    .find(|edge| {
                        edge.source_point == get_fault.point
                            && edge.kind == ControlEdgeKind::Exceptional
                    })
                    .expect("getter exceptional edge")
                    .target_point;
                assert!(
                    !reaches(p, abort_target, rhs),
                    "{name} throwing get must not reach RHS"
                );
            }
        }

        if has_write {
            let write_fault = p
                .gaps()
                .iter()
                .find(|gap| {
                    gap.subject == SemanticGapSubject::Point
                        && gap.capability == SemanticCapability::Assignments
                })
                .unwrap_or_else(|| panic!("{name} missing Assignments write fault gap"));
            assert!(
                write_fault.impacts.contains(SemanticGapImpact::HeapRead)
                    && write_fault.impacts.contains(SemanticGapImpact::HeapWrite)
                    && write_fault.impacts.contains(SemanticGapImpact::Aliasing),
                "{name} write fault gap must keep heap read/write/aliasing open"
            );
            assert!(
                p.control_edges().iter().any(|edge| {
                    edge.source_point == write_fault.point
                        && edge.kind == ControlEdgeKind::Exceptional
                }),
                "{name} write heap gap must sit on the exceptional edge source"
            );
            assert!(
                p.points()[write_fault.point.index()]
                    .events
                    .iter()
                    .all(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::Gap { .. } | SemanticEffect::Throw { .. }
                        )
                    }),
                "{name} write fault point must carry no successful concrete effect: {:?}",
                p.points()[write_fault.point.index()].events
            );
            assert!(
                reaches(p, last_index, write_fault.point)
                    && !reaches(p, write_fault.point, last_index),
                "{name} write fault follows all indices"
            );
            if matches!(name, "write" | "write1" | "compound" | "compound1") {
                let rhs = call_point(p, name, "rhs()");
                assert!(
                    reaches(p, rhs, write_fault.point),
                    "{name} write fault follows RHS"
                );
            }
            if matches!(name, "post" | "pre" | "parenPost" | "parenPre") {
                let write_normal = p
                    .control_edges()
                    .iter()
                    .find(|edge| {
                        edge.source_point == write_fault.point
                            && edge.kind == ControlEdgeKind::Normal
                    })
                    .expect("update normal successor")
                    .target_point;
                if matches!(name, "post" | "parenPost") {
                    assert!(
                        p.points()[write_normal.index()]
                            .events
                            .iter()
                            .any(|event| matches!(event.effect, SemanticEffect::Assignment { .. })),
                        "postfix update must publish saved getter result on normal successor"
                    );
                } else {
                    assert!(
                        p.gaps().iter().any(|gap| {
                            gap.point == write_normal
                                && gap.capability == SemanticCapability::Values
                        }),
                        "prefix update must publish unproven result on normal successor"
                    );
                }
            }
        }
    }

    // `maybeReceiver()!![first(), second()] = rhs()` must check `!!` before
    // evaluating indices or RHS.
    let nn = find_proc("nonNullWrite");
    let nn_recv = call_point(nn, "nonNullWrite", "maybeReceiver()");
    let nn_first = call_point(nn, "nonNullWrite", "first()");
    let nn_second = call_point(nn, "nonNullWrite", "second()");
    let nn_rhs = call_point(nn, "nonNullWrite", "rhs()");
    let nn_check = nn
        .control_edges()
        .iter()
        .find(|edge| {
            if edge.kind != ControlEdgeKind::Exceptional {
                return false;
            }
            let point = &nn.points()[edge.source_point.index()];
            let span = nn.source_mappings()[point.source.index()]
                .locator
                .anchor()
                .span();
            source.get(span.start_byte() as usize..span.end_byte() as usize) == Some("!!")
        })
        .expect("missing !! receiver check on indexed assignment")
        .source_point;
    assert!(
        reaches(nn, nn_recv, nn_check)
            && reaches_normal(nn, nn_check, nn_first)
            && reaches_normal(nn, nn_first, nn_second)
            && reaches_normal(nn, nn_second, nn_rhs),
        "!! check must precede indices and RHS on indexed assignment"
    );

    // A throwing compound getter must reach catch directly from its heap-gapped
    // fault point without evaluating RHS.
    let tc = find_proc("tryCompound");
    let tc_get = tc
        .gaps()
        .iter()
        .find(|gap| {
            gap.subject == SemanticGapSubject::Point
                && gap.capability == SemanticCapability::IndexMemory
        })
        .expect("tryCompound getter fault")
        .point;
    let tc_rhs = call_point(tc, "tryCompound", "rhs()");
    let tc_caught = call_point(tc, "tryCompound", "caught(e)");
    let tc_abort = tc
        .control_edges()
        .iter()
        .find(|edge| edge.source_point == tc_get && edge.kind == ControlEdgeKind::Exceptional)
        .expect("tryCompound getter exceptional edge")
        .target_point;
    assert!(
        reaches(tc, tc_abort, tc_caught) && !reaches(tc, tc_abort, tc_rhs),
        "compound getter abort must reach catch without evaluating RHS"
    );

    // An unproved local update (`Boolean++`) must rebind the local to an
    // unknown value only on normal completion, leaving the prior binding intact
    // when `inc` throws into `catch`.
    let tb = find_proc("tryBoolUpdate");
    let flag_binding = tb
        .values()
        .iter()
        .find(|value| {
            value.kind == SemanticValueKind::Local && {
                let span = tb.source_mappings()[value.source.index()]
                    .locator
                    .anchor()
                    .span();
                source
                    .get(span.start_byte() as usize..span.end_byte() as usize)
                    .is_some_and(|text| text.contains("flag"))
            }
        })
        .expect("tryBoolUpdate flag local")
        .id;
    let tb_fault = tb
        .gaps()
        .iter()
        .find(|gap| {
            gap.subject == SemanticGapSubject::Point
                && gap.capability == SemanticCapability::Assignments
        })
        .expect("tryBoolUpdate writeback fault")
        .point;
    let tb_normal = tb
        .control_edges()
        .iter()
        .find(|edge| edge.source_point == tb_fault && edge.kind == ControlEdgeKind::Normal)
        .expect("tryBoolUpdate normal successor")
        .target_point;
    let tb_abort = tb
        .control_edges()
        .iter()
        .find(|edge| edge.source_point == tb_fault && edge.kind == ControlEdgeKind::Exceptional)
        .expect("tryBoolUpdate exceptional edge")
        .target_point;
    let tb_caught = call_point(tb, "tryBoolUpdate", "caught(e)");
    let rebind_value = tb.points()[tb_normal.index()]
        .events
        .iter()
        .find_map(|event| match event.effect {
            SemanticEffect::Assignment { target, value } if target == flag_binding => Some(value),
            _ => None,
        })
        .expect("tryBoolUpdate normal successor must rebind flag");
    assert!(
        tb.gaps().iter().any(|gap| {
            gap.point == tb_normal
                && gap.subject == SemanticGapSubject::Value(rebind_value)
                && gap.capability == SemanticCapability::Values
        }),
        "tryBoolUpdate rebound value must carry an unknown Values gap"
    );
    assert!(
        reaches(tb, tb_abort, tb_caught) && !reaches(tb, tb_abort, tb_normal),
        "tryBoolUpdate throwing path must reach catch without executing the normal rebinding"
    );

    for name in ["tryParenIntPostUpdate", "tryParenIntPreUpdate"] {
        let tp = find_proc(name);
        let tp_calls = tp
            .gaps()
            .iter()
            .find(|gap| {
                gap.subject == SemanticGapSubject::Point
                    && gap.capability == SemanticCapability::Calls
            })
            .unwrap_or_else(|| panic!("{name} missing inc/dec Calls gap; gaps={:#?}", tp.gaps()));
        let tp_abort = tp
            .control_edges()
            .iter()
            .find(|edge| {
                edge.source_point == tp_calls.point && edge.kind == ControlEdgeKind::Exceptional
            })
            .unwrap_or_else(|| panic!("{name} must keep exceptional edge into catch"))
            .target_point;
        let tp_caught = call_point(tp, name, "caught(e)");
        assert!(
            reaches(tp, tp_abort, tp_caught),
            "{name} throwing update must reach catch"
        );
    }
}

#[test]
#[hardwon(
    "#22136: Kotlin parenthesized and chained assignment destinations lost ordered operations"
)]
fn assignment_target_descriptor_preserves_steps_and_grouping() {
    use crate::analyzer::kotlin::semantic::syntax::{
        AssignmentAccessStep, AssignmentTarget, assignment_target,
    };
    for (target, expected) in [
        ("(box.field)", "box .field"),
        ("(x++.field)", "x ++ .field"),
        ("box++.field", "box ++ .field"),
        ("box--.field", "box -- .field"),
        ("box++[i()]", "box ++ [i()]"),
        ("a[i()]++.field", "a [i()] ++ .field"),
        ("a.b++.c", "a .b ++ .c"),
        ("holder?.box++.field", "holder ?.box ++ .field"),
        ("box++!!.field", "box ++ !! .field"),
        ("(box?.field)", "box ?.field"),
        ("(box!!.field)", "box !! .field"),
        ("((box.field))", "box .field"),
        ("(/* c */ box.field)", "box .field"),
        ("holder.matrix[i, j]", "holder .matrix [i, j]"),
        ("holder?.child?.field", "holder ?.child ?.field"),
        ("holder?.matrix[i(), j()]", "holder ?.matrix [i(), j()]"),
        ("holder.matrix[i].field", "holder .matrix [i] .field"),
        ("holder?.matrix[i]?.field", "holder ?.matrix [i] ?.field"),
        ("(holder.matrix[i]).field", "(holder.matrix[i]) .field"),
        ("a[i][j]", "a [i] [j]"),
        ("a[i]!![j]", "a [i] !! [j]"),
        ("((box)).field", "((box)) .field"),
        ("box!!.field", "box !! .field"),
        ("box?.field", "box ?.field"),
        ("getHolder()?.field", "getHolder() ?.field"),
        ("holder?.child!!.field", "holder ?.child !! .field"),
        ("box?.field!!.sub", "box ?.field !! .sub"),
        ("arr[i]?.field", "arr [i] ?.field"),
        ("(box?.field)!!.sub", "(box?.field) !! .sub"),
        (
            "holder?.matrix[i, j]?.field",
            "holder ?.matrix [i, j] ?.field",
        ),
    ] {
        let source = format!("fun f() {{ {target} = rhs() }}");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{source}: {}",
            tree.root_node().to_sexp()
        );
        let mut assignment = None;
        brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
            tree.root_node(),
            true,
            |node| {
                if node.kind() == "directly_assignable_expression" {
                    assignment = Some(node);
                    WalkControl::Break
                } else {
                    WalkControl::Continue
                }
            },
        );
        let AssignmentTarget::Stepped(descriptor) = assignment_target(assignment.unwrap()) else {
            panic!("unrecognized: {target}")
        };
        let mut actual = vec![descriptor.base.utf8_text(source.as_bytes()).unwrap()];
        for step in descriptor.steps {
            let node = match step {
                AssignmentAccessStep::Navigation { suffix, .. }
                | AssignmentAccessStep::Index { suffix } => suffix,
                AssignmentAccessStep::Assert { token }
                | AssignmentAccessStep::PostfixUpdate { token } => token,
            };
            actual.push(node.utf8_text(source.as_bytes()).unwrap());
        }
        assert_eq!(actual.join(" "), expected, "{target}");
    }
}

#[test]
#[hardwon("#22136: stepped assignment lost safe skips and repeated or skipped target operations")]
fn stepped_assignment_cfg_evaluates_operands_and_guards_in_order() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
class Box { var field: Int = 0; var sub: Box = this }
class Matrix {
    operator fun get(i: Int): Box = Box()
    operator fun get(i: Int, j: Int): Int = 0
    operator fun set(i: Int, value: Int) {}
    operator fun set(i: Int, j: Int, value: Int) {}
}
class Holder { val child: Holder = this; val matrix: Matrix = Matrix(); var field: Int = 0 }
fun getHolder(): Holder = Holder()
fun i(): Int = 0
fun j(): Int = 0
fun rhs(): Int = 1
fun paren(box: Box) { (box.field) += rhs() }
fun comment(box: Box) { (/* c */ box.field) += rhs() }
fun safe(box: Box?) { ((box?.field)) = rhs() }
fun asserted(box: Box?) { (box!!.field) += rhs() }
fun matrixWrite(holder: Holder) { holder.matrix[i(), j()] += rhs() }
fun chain(holder: Holder?) { holder?.child?.field += rhs() }
fun safeIndex(holder: Holder?) { holder?.matrix[i(), j()] = rhs() }
fun indexField(holder: Holder) { holder.matrix[i()].field = rhs() }
fun safeIndexField(holder: Holder?) { holder?.matrix[i()]?.field = rhs() }
fun grouped(holder: Holder) { (holder.matrix[i()]).field = rhs() }
fun flatAssert(box: Box?) { box?.sub!!.field = rhs() }
fun groupedAssert(box: Box?) { (box?.sub)!!.field = rhs() }
fun indices(a: Matrix) { a[i()][j()] = rhs() }
fun assertedIndices(a: Matrix) { a[i()]!![j()] = rhs() }
fun called() { getHolder()?.field = rhs() }
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("materialization")
        .available_value()
        .cloned()
        .expect("artifact");
    for (name, calls, min_guards) in [
        ("paren", &["rhs()"][..], 0),
        ("comment", &["rhs()"], 0),
        ("safe", &["rhs()"], 1),
        ("asserted", &["rhs()"], 0),
        ("matrixWrite", &["i()", "j()", "rhs()"], 0),
        ("chain", &["rhs()"], 2),
        ("safeIndex", &["i()", "j()", "rhs()"], 1),
        ("indexField", &["i()", "rhs()"], 0),
        ("safeIndexField", &["i()", "rhs()"], 2),
        ("grouped", &["i()", "rhs()"], 0),
        ("flatAssert", &["rhs()"], 1),
        ("groupedAssert", &["rhs()"], 0),
        ("indices", &["i()", "j()", "rhs()"], 0),
        ("assertedIndices", &["i()", "j()", "rhs()"], 0),
        ("called", &["getHolder()", "rhs()"], 1),
    ] {
        let p = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some(name))
            .unwrap();
        let points: Vec<_> = calls
            .iter()
            .map(|needle| {
                let matched: Vec<_> = p
                    .call_sites()
                    .iter()
                    .filter(|call| {
                        let span = p.source_mappings()[call.source.index()]
                            .locator
                            .anchor()
                            .span();
                        source.get(span.start_byte() as usize..span.end_byte() as usize)
                            == Some(*needle)
                    })
                    .collect();
                assert_eq!(
                    matched.len(),
                    1,
                    "{name}: {needle}; all calls: {:?}",
                    p.call_sites()
                        .iter()
                        .map(|call| {
                            let span = p.source_mappings()[call.source.index()]
                                .locator
                                .anchor()
                                .span();
                            source.get(span.start_byte() as usize..span.end_byte() as usize)
                        })
                        .collect::<Vec<_>>()
                );
                matched[0].point
            })
            .collect();
        for pair in points.windows(2) {
            assert!(
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    pair[0],
                    pair[1],
                    |point, pending| {
                        pending.extend(
                            p.control_edges()
                                .iter()
                                .filter(|edge| {
                                    edge.source_point == point
                                        && edge.kind != ControlEdgeKind::Exceptional
                                })
                                .map(|edge| edge.target_point),
                        );
                    }
                ),
                "{name}: operands must execute in order"
            );
        }
        assert!(
            p.guard_facts().len() >= min_guards,
            "{name}: {:?}",
            p.guard_facts()
        );
        for guard in p.guard_facts() {
            assert!(
                guard.subject.is_some(),
                "{name}: guard must test the receiver value"
            );
            let skip = &p.control_edges()[guard.false_edge.expect("null arm").index()];
            assert!(
                !brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    skip.target_point,
                    *points.last().unwrap(),
                    |point, pending| {
                        pending.extend(
                            p.control_edges()
                                .iter()
                                .filter(|edge| {
                                    edge.source_point == point
                                        && edge.kind != ControlEdgeKind::Exceptional
                                })
                                .map(|edge| edge.target_point),
                        );
                    }
                ),
                "{name}: null arm must skip the RHS"
            );
        }
        if matches!(name, "paren" | "comment") {
            assert_eq!(
                p.points()
                    .iter()
                    .flat_map(|point| &point.events)
                    .filter(|event| matches!(
                        event.effect,
                        SemanticEffect::MemoryLoad {
                            kind: MemoryAccessKind::Field,
                            ..
                        }
                    ))
                    .count(),
                1,
                "{name}: compound reads once"
            );
        }
        if name == "asserted" {
            let getters: Vec<_> = p
                .call_sites()
                .iter()
                .filter(|call| {
                    let span = p.source_mappings()[call.source.index()]
                        .locator
                        .anchor()
                        .span();
                    &source[span.start_byte() as usize..span.end_byte() as usize] == "box!!.field"
                })
                .collect();
            assert_eq!(getters.len(), 1, "asserted getter");
            let getter = getters[0];
            assert!(getter.receiver.is_some() && getter.result.is_some());
            assert_eq!(
                p.points()
                    .iter()
                    .flat_map(|point| &point.events)
                    .filter(|event| matches!(
                        event.effect,
                        SemanticEffect::MemoryLoad {
                            kind: MemoryAccessKind::Field,
                            ..
                        }
                    ))
                    .count(),
                0
            );
            assert!(
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    getter.normal_continuation.target().unwrap(),
                    points[0],
                    |point, pending| pending.extend(
                        p.control_edges()
                            .iter()
                            .filter(|edge| edge.source_point == point
                                && edge.kind != ControlEdgeKind::Exceptional)
                            .map(|edge| edge.target_point)
                    )
                )
            );
        }
    }
}

#[test]
#[hardwon("#22136: grouped safe receiver must reach its assertion and exceptional handler")]
fn grouped_safe_receiver_assertion_reaches_catch() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
class Box { var sub: Box? = null; var field: Int = 0 }
fun rhs(): Int = 1
fun caught() {}
fun run(box: Box?) { try { (box?.sub)!!.field = rhs() } catch (e: NullPointerException) { caught() } }
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    let p = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
        .unwrap();
    let text = |source_id: usize| {
        let span = p.source_mappings()[source_id].locator.anchor().span();
        &source[span.start_byte() as usize..span.end_byte() as usize]
    };
    let assertion = p
        .points()
        .iter()
        .find(|point| {
            text(point.source.index()) == "!!"
                && p.control_edges()
                    .iter()
                    .any(|e| e.source_point == point.id && e.kind == ControlEdgeKind::Exceptional)
        })
        .unwrap();
    let caught = p
        .call_sites()
        .iter()
        .find(|call| text(call.source.index()) == "caught()")
        .unwrap()
        .point;
    let reaches = |from, to| {
        brokk_bifrost_analysis::analyzer::test_support::graph_reaches(from, to, |point, pending| {
            pending.extend(
                p.control_edges()
                    .iter()
                    .filter(|edge| edge.source_point == point)
                    .map(|edge| edge.target_point),
            )
        })
    };
    assert!(
        p.points()
            .iter()
            .filter(|point| text(point.source.index()) == "(box?.sub)")
            .any(|point| reaches(point.id, assertion.id))
    );
    assert!(
        p.control_edges()
            .iter()
            .filter(|edge| edge.source_point == assertion.id
                && edge.kind == ControlEdgeKind::Exceptional)
            .any(|edge| reaches(edge.target_point, caught))
    );
}

#[test]
#[hardwon("#22136: chained property stores lost the resolved value-class destination type")]
fn chained_assignment_uses_resolved_member_carrier() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use brokk_bifrost_jvm::kotlin::value_classes::KotlinAdaptationIncomplete;
    let source = r#"
@JvmInline value class Money(val cents: Int)
class AnyCtor(var payload: Any)
class MoneyCtor(var payload: Money)
class AnyBody { var payload: Any = 0 }
class MoneyBody { var payload: Money = Money(0) }
class HC(val child: AnyCtor)
class HM(val child: MoneyCtor)
class HB(val child: AnyBody)
class HMB(val child: MoneyBody)
fun anyCtor(holder: HC) { holder.child.payload = Money(1) }
fun moneyCtor(holder: HM) { holder.child.payload = Money(1) }
fun anyBody(holder: HB) { holder.child.payload = Money(1) }
fun moneyBody(holder: HMB) { holder.child.payload = Money(1) }
fun unknown(holder: Unknown) { holder.child.payload = Money(1) }
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    for (name, boxing, foreign) in [
        ("anyCtor", true, false),
        ("moneyCtor", false, false),
        ("anyBody", true, false),
        ("moneyBody", false, false),
        ("unknown", false, true),
    ] {
        let p = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some(name))
            .unwrap();
        let boxed = p.points().iter().flat_map(|p| &p.events).any(|e| matches!(e.effect, SemanticEffect::ValueFlow { kind: ValueFlowKind::Transfer(transfer), .. } if matches!(transfer.kind, TransferKind::Boxing)));
        assert_eq!(boxed, boxing, "{name}");
        assert_eq!(
            p.gaps()
                .iter()
                .any(|g| g.detail.as_ref()
                    == KotlinAdaptationIncomplete::ForeignDestination.detail()),
            foreign,
            "{name}: {:?}",
            p.gaps()
        );
    }
}

#[test]
#[hardwon(
    "#22136: compound and postfix target operations must retain uncertain effects and old receivers"
)]
fn stepped_compound_and_postfix_attempts_preserve_effects() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
class Counter { operator fun plusAssign(d: Int) {} }
class Box { var counter: Counter = Counter(); var field: Int = 0; var customSet: Int = 0
    set(value) { field = value; throw RuntimeException() }
    operator fun inc(): Box = this
    operator fun dec(): Box = this
    operator fun set(i: Int, v: Int) {} }
class Holder { val child: Box = Box(); val box: Box = Box(); val b: Box = Box() }
class ArrayBox { operator fun get(i: Int): Box = Box() }
fun rhs(): Int = 1
fun read(b: Box): Int = 1
fun i(): Int = 0
fun caught() {}
fun observes(box: Box) { var b = box; b++.field = read(b) }
fun compound(holder: Holder) { holder.child.counter += rhs() }
fun single(box: Box) { box.counter += rhs() }
fun setter(holder: Holder) { try { holder.child.customSet = rhs() } catch (e: Exception) { caught() } }
fun throwing(holder: Holder) { try { holder.child.counter += rhs() } catch (e: Exception) { caught() } }
fun flat(box: Box) { var b = box; b++.field = rhs() }
fun grouped(box: Box) { var b = box; (b++.field) = rhs() }
fun decrementCase(box: Box) { var b = box; b--.field = rhs() }
fun comments(b: Box) { ((/* c */ b)++.field) = rhs() }
fun index(box: Box) { var b = box; b++[i()] = rhs() }
fun middle(a: ArrayBox) { a[i()]++.field = rhs() }
fun navigation(a: Holder) { a.b++.field = rhs() }
fun safe(holder: Holder?) { holder?.box++.field = rhs() }
fun assertion(box: Box?) { var b = box; b++!!.field = rhs() }
fun assertFirst(box: Box?) { var b = box; b!!++.field = rhs() }
fun captured(box: Box) { var b = box; val f = { b++.field = rhs() }; f() }
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    let find = |name: &str| {
        artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some(name))
            .unwrap()
    };
    for name in ["compound", "single", "throwing", "setter"] {
        let p = find(name);
        let fault = p
            .gaps()
            .iter()
            .find(|g| {
                g.capability == SemanticCapability::Assignments
                    && g.detail.as_ref() == if name == "setter" { "property setter side effects are unproven" } else { "compound property assignment operator or setter side effects are unproven" }
            })
            .unwrap_or_else(|| panic!("{name}: {:?}", p.gaps()));
        for impact in [
            SemanticGapImpact::HeapRead,
            SemanticGapImpact::HeapWrite,
            SemanticGapImpact::Aliasing,
        ] {
            assert!(fault.impacts.contains(impact), "{name}: {fault:?}");
        }
        assert!(
            p.gaps()
                .iter()
                .any(|g| g.point == fault.point && g.capability == SemanticCapability::Calls),
            "{name}"
        );
        assert!(
            p.control_edges()
                .iter()
                .any(|e| e.source_point == fault.point && e.kind == ControlEdgeKind::Exceptional),
            "{name}"
        );
        let rhs = p
            .call_sites()
            .iter()
            .find(|call| {
                let span = p.source_mappings()[call.source.index()]
                    .locator
                    .anchor()
                    .span();
                &source[span.start_byte() as usize..span.end_byte() as usize] == "rhs()"
            })
            .unwrap()
            .point;
        let reaches = |from, to| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        p.control_edges()
                            .iter()
                            .filter(|edge| {
                                edge.source_point == point
                                    && edge.kind != ControlEdgeKind::Exceptional
                            })
                            .map(|edge| edge.target_point),
                    )
                },
            )
        };
        assert!(reaches(rhs, fault.point), "{name}: rhs precedes fault");
        if name != "setter" {
            let loads: Vec<_> = p
                .points()
                .iter()
                .filter(|point| {
                    let span = p.source_mappings()[point.source.index()]
                        .locator
                        .anchor()
                        .span();
                    &source[span.start_byte() as usize..span.end_byte() as usize] == ".counter"
                        && point.events.iter().any(|event| {
                            matches!(
                                event.effect,
                                SemanticEffect::MemoryLoad {
                                    kind: MemoryAccessKind::Field,
                                    ..
                                }
                            )
                        })
                })
                .collect();
            assert_eq!(loads.len(), 1, "{name}: old value read once");
            assert!(reaches(loads[0].id, rhs), "{name}: getter precedes rhs");
            assert!(
                !p.points()
                    .iter()
                    .flat_map(|p| &p.events)
                    .any(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. })),
                "{name}"
            );
            assert!(
                p.points().iter().flat_map(|p| &p.events).any(|e| matches!(
                    e.effect,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Field,
                        ..
                    }
                )),
                "{name}"
            );
        }
    }
    for name in [
        "flat",
        "grouped",
        "decrementCase",
        "comments",
        "index",
        "middle",
        "navigation",
        "safe",
        "assertion",
        "assertFirst",
    ] {
        let p = find(name);
        assert!(
            p.gaps().iter().any(|g| g
                .detail
                .contains("postfix update side effects are unproven")),
            "{name}: {:?}",
            p.gaps()
        );
        assert_eq!(
            p.call_sites()
                .iter()
                .filter(|c| {
                    let span = p.source_mappings()[c.source.index()]
                        .locator
                        .anchor()
                        .span();
                    &source[span.start_byte() as usize..span.end_byte() as usize] == "i()"
                })
                .count(),
            usize::from(matches!(name, "index" | "middle")),
            "{name}"
        );
        let fault = p
            .gaps()
            .iter()
            .find(|g| {
                g.detail
                    .contains("postfix update side effects are unproven")
            })
            .unwrap();
        let rhs = p
            .call_sites()
            .iter()
            .find(|call| {
                let span = p.source_mappings()[call.source.index()]
                    .locator
                    .anchor()
                    .span();
                &source[span.start_byte() as usize..span.end_byte() as usize] == "rhs()"
            })
            .unwrap()
            .point;
        let exception = p
            .control_edges()
            .iter()
            .find(|edge| {
                edge.source_point == fault.point && edge.kind == ControlEdgeKind::Exceptional
            })
            .unwrap();
        assert!(
            !brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                exception.target_point,
                rhs,
                |point, pending| pending.extend(
                    p.control_edges()
                        .iter()
                        .filter(|edge| edge.source_point == point)
                        .map(|edge| edge.target_point)
                )
            ),
            "{name}: throwing update must skip RHS"
        );
        let updates = p
            .points()
            .iter()
            .filter(|point| {
                p.gaps().iter().any(|g| {
                    g.point == point.id && g.detail.contains("postfix update result is unproven")
                })
            })
            .count();
        if matches!(name, "flat" | "grouped" | "decrementCase" | "comments") {
            let point = p
                .points()
                .iter()
                .find(|point| {
                    p.gaps().iter().any(|g| {
                        g.point == point.id
                            && g.detail.contains("postfix update result is unproven")
                    })
                })
                .unwrap();
            let (binding, updated) = point
                .events
                .iter()
                .find_map(|e| match e.effect {
                    SemanticEffect::Assignment { target, value } => Some((target, value)),
                    _ => None,
                })
                .unwrap();
            assert!(point.events.iter().any(|e| matches!(e.effect, SemanticEffect::ValueFlow { source, target, .. } if source == updated && target == binding)), "{name}: writeback flow");
            let base = p
                .points()
                .iter()
                .flat_map(|point| &point.events)
                .find_map(|e| match e.effect {
                    SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Field,
                        location,
                        ..
                    } => match &p.memory_location(location).unwrap().kind {
                        MemoryLocationKind::Field { base, .. } => Some(*base),
                        _ => None,
                    },
                    _ => None,
                })
                .unwrap();
            let mut reached = std::collections::HashSet::from([binding]);
            loop {
                let before = reached.len();
                for event in p.points().iter().flat_map(|point| &point.events) {
                    if let SemanticEffect::ValueFlow { source, target, .. } = event.effect
                        && reached.contains(&source)
                    {
                        reached.insert(target);
                    }
                }
                if reached.len() == before {
                    break;
                }
            }
            assert!(
                reached.contains(&base),
                "{name}: store must use old receiver"
            );
        }
        if name == "middle" {
            let parameter = p.values().iter().find(|value| matches!(&value.kind, SemanticValueKind::Parameter { name: Some(name), .. } if name.as_ref() == "a")).expect("a parameter").id;
            assert!(!p.points().iter().flat_map(|point| &point.events).any(|event| matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == parameter)), "intermediate update must not rebind a");
        }
        assert_eq!(
            updates, 1,
            "{name}: each unproved update has an unknown result"
        );
    }
    {
        let signature = |name: &str| {
            let p = find(name);
            let start = p
                .gaps()
                .iter()
                .find(|gap| {
                    gap.detail
                        .contains("postfix update side effects are unproven")
                })
                .unwrap()
                .point;
            let mut ids = std::collections::HashMap::from([(start, 0usize)]);
            let mut pending = vec![start];
            let mut nodes = Vec::new();
            let mut cursor = 0;
            while cursor < pending.len() {
                let point = pending[cursor];
                cursor += 1;
                let mut events: Vec<_> = p.points()[point.index()]
                    .events
                    .iter()
                    .map(|event| format!("{:?}", std::mem::discriminant(&event.effect)))
                    .collect();
                events.sort();
                let mut outgoing: Vec<_> = p
                    .control_edges()
                    .iter()
                    .filter(|edge| edge.source_point == point)
                    .collect();
                outgoing.sort_by_key(|edge| format!("{:?}", edge.kind));
                let mut edges = Vec::new();
                for edge in outgoing {
                    let next = if let Some(id) = ids.get(&edge.target_point) {
                        *id
                    } else {
                        let id = pending.len();
                        ids.insert(edge.target_point, id);
                        pending.push(edge.target_point);
                        id
                    };
                    edges.push((format!("{:?}", edge.kind), next));
                }
                nodes.push((events, edges));
            }
            nodes
        };
        let expected = signature("flat");
        for name in ["grouped", "decrementCase", "comments"] {
            assert_eq!(
                signature(name),
                expected,
                "{name}: postfix continuation CFG parity"
            );
        }
    }
    {
        let p = find("observes");
        let update = p
            .points()
            .iter()
            .find(|point| {
                p.gaps().iter().any(|g| {
                    g.point == point.id && g.detail.contains("postfix update result is unproven")
                })
            })
            .unwrap();
        let (binding, updated) = update
            .events
            .iter()
            .find_map(|event| match event.effect {
                SemanticEffect::Assignment { target, value } => Some((target, value)),
                _ => None,
            })
            .unwrap();
        assert!(update.events.iter().any(|event| matches!(event.effect, SemanticEffect::ValueFlow { source, target, .. } if source == updated && target == binding)));
        let read = p
            .call_sites()
            .iter()
            .find(|call| {
                let span = p.source_mappings()[call.source.index()]
                    .locator
                    .anchor()
                    .span();
                &source[span.start_byte() as usize..span.end_byte() as usize] == "read(b)"
            })
            .unwrap();
        let span = p.source_mappings()[read.source.index()]
            .locator
            .anchor()
            .span();
        let argument = p.points().iter().find(|point| { let inner = p.source_mappings()[point.source.index()].locator.anchor().span(); inner.start_byte() > span.start_byte() && inner.end_byte() < span.end_byte() && &source[inner.start_byte() as usize..inner.end_byte() as usize] == "b" && point.events.iter().any(|event| matches!(event.effect, SemanticEffect::ValueFlow { source, .. } if source == binding)) }).unwrap();
        let reaches = |from, to| {
            brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                from,
                to,
                |point, pending| {
                    pending.extend(
                        p.control_edges()
                            .iter()
                            .filter(|edge| {
                                edge.source_point == point
                                    && edge.kind != ControlEdgeKind::Exceptional
                            })
                            .map(|edge| edge.target_point),
                    )
                },
            )
        };
        assert!(
            reaches(update.id, argument.id) && reaches(argument.id, read.point),
            "read(b) must follow writeback"
        );
        let old_base = p
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .find_map(|event| match event.effect {
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Field,
                    location,
                    ..
                } => match &p.memory_location(location).unwrap().kind {
                    MemoryLocationKind::Field { base, .. } => Some(*base),
                    _ => None,
                },
                _ => None,
            })
            .unwrap();
        assert!(p.points().iter().flat_map(|point| &point.events).any(|event| matches!(event.effect, SemanticEffect::ValueFlow { source, target, .. } if source == binding && target == old_base)), "store uses old receiver occurrence");
    }
    assert!(
        artifact
            .procedures()
            .iter()
            .any(|p| p.points().iter().any(|point| {
                p.gaps().iter().any(|g| {
                    g.point == point.id && g.detail.contains("postfix update result is unproven")
                }) && point
                    .events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. }))
            })),
        "captured postfix update must write the shared binding"
    );
}

#[test]
#[hardwon("#22136: grouped assignment reads must call the original getter with the planned values")]
fn grouped_assignment_getters_share_the_ordinary_call_path() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
class Box { var field: Int = 0 }
class Middle { val b: Box get() = Box() }
class Holder { val child: Box get() = Box(); val a: Middle get() = Middle() }
class Plain { val child: Box = Box() }
fun rhs(): Int = 1
fun ordinary(holder: Holder) { holder.child }
fun grouped(holder: Holder) { (holder.child.field) = rhs() }
fun safe(holder: Holder?) { (holder?.child?.field) = rhs() }
fun chain(holder: Holder) { (holder.a.b.field) = rhs() }
fun compound(holder: Holder) { (holder.child.field) += rhs() }
fun defaultField(holder: Plain) { (holder.child.field) = rhs() }
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    for (name, expected) in [
        ("ordinary", &["holder.child"][..]),
        ("grouped", &["holder.child"]),
        ("safe", &["holder?.child"]),
        ("chain", &["holder.a", "holder.a.b"]),
        ("compound", &["holder.child", "holder.child.field"]),
        ("defaultField", &[][..]),
    ] {
        let p = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some(name))
            .unwrap();
        let text = |id: usize| {
            let span = p.source_mappings()[id].locator.anchor().span();
            &source[span.start_byte() as usize..span.end_byte() as usize]
        };
        let mut getters: Vec<_> = p
            .call_sites()
            .iter()
            .filter(|call| text(call.source.index()) != "rhs()")
            .collect();
        getters.sort_by_key(|call| text(call.source.index()).len());
        assert_eq!(
            getters
                .iter()
                .map(|call| text(call.source.index()))
                .collect::<Vec<_>>(),
            expected,
            "{name}"
        );
        for call in &getters {
            assert!(call.receiver.is_some() && call.result.is_some(), "{name}");
        }
        for pair in getters.windows(2) {
            assert_eq!(
                pair[0].result, pair[1].receiver,
                "{name}: getter result feeds next receiver"
            );
        }
        if matches!(name, "grouped" | "safe" | "chain") {
            let last = getters.last().unwrap();
            assert!(p.points().iter().flat_map(|point| &point.events).any(|event| match event.effect {
                SemanticEffect::MemoryStore { kind: MemoryAccessKind::Field, location, .. } => matches!(&p.memory_location(location).unwrap().kind, MemoryLocationKind::Field { base, .. } if Some(*base) == last.result),
                _ => false,
            }), "{name}: getter result must be store receiver");
        }
        if let Some(last) = getters.last()
            && name != "ordinary"
        {
            let rhs = p
                .call_sites()
                .iter()
                .find(|call| text(call.source.index()) == "rhs()")
                .unwrap();
            let reaches = |from, to| {
                brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    from,
                    to,
                    |point, pending| {
                        pending.extend(
                            p.control_edges()
                                .iter()
                                .filter(|edge| {
                                    edge.source_point == point
                                        && edge.kind != ControlEdgeKind::Exceptional
                                })
                                .map(|edge| edge.target_point),
                        )
                    },
                )
            };
            assert!(
                reaches(last.normal_continuation.target().unwrap(), rhs.point),
                "{name}: getter before RHS"
            );
            assert!(
                !reaches(last.exceptional_continuation.target().unwrap(), rhs.point),
                "{name}: throwing getter skips RHS"
            );
        }
    }
}

#[test]
#[hardwon("#22136: stepped postfix updates must share integral proof and preserve old receivers")]
fn stepped_postfix_integral_proof_matches_ordinary_update() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
class Int { operator fun inc(): Int { throw Exception() }; operator fun dec(): Int = this }
fun rhs() = 1
fun index() = 0
fun ordinary() { var i = 0; i++ }
fun stepped() { var i = 0; i++.slot = rhs() }
fun grouped() { var i = 0; (i++.slot) = rhs() }
fun decrement() { var i = 0; (i--.slot) = rhs() }
fun indexed() { var i = 0; i++[index()] = rhs() }
fun customOrdinary() { var i: Int = Int(); i++ }
fun custom() { var i: Int = Int(); i++.slot = rhs() }
fun customGrouped() { var i: Int = Int(); (i++.slot) = rhs() }
fun customDecrement() { var i: Int = Int(); (i--.slot) = rhs() }
fun customIndexed() { var i: Int = Int(); i++[index()] = rhs() }
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    for name in [
        "ordinary",
        "stepped",
        "grouped",
        "decrement",
        "indexed",
        "customOrdinary",
        "custom",
        "customGrouped",
        "customDecrement",
        "customIndexed",
    ] {
        let p = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some(name))
            .unwrap();
        let offsets: Vec<_> = p
            .points()
            .iter()
            .flat_map(|point| {
                point
                    .events
                    .iter()
                    .filter_map(move |event| match event.effect {
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::IntegerOffset { offset },
                            source,
                            target,
                        } => Some((point, offset, source, target)),
                        _ => None,
                    })
            })
            .collect();
        if name.starts_with("custom") {
            assert!(offsets.is_empty());
            let fault = p
                .gaps()
                .iter()
                .find(|gap| {
                    gap.detail.contains(if name == "customOrdinary" {
                        "update writeback is unmodeled"
                    } else {
                        "postfix update side effects are unproven"
                    })
                })
                .unwrap();
            assert!(
                p.control_edges()
                    .iter()
                    .any(|edge| edge.source_point == fault.point
                        && edge.kind == ControlEdgeKind::Exceptional)
            );
            let exceptional = p
                .control_edges()
                .iter()
                .find(|edge| {
                    edge.source_point == fault.point && edge.kind == ControlEdgeKind::Exceptional
                })
                .unwrap()
                .target_point;
            let update = p
                .gaps()
                .iter()
                .find(|gap| {
                    gap.detail.contains(if name == "customOrdinary" {
                        "update operator result is unproven"
                    } else {
                        "postfix update result is unproven"
                    })
                })
                .unwrap()
                .point;
            assert!(
                !brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                    exceptional,
                    update,
                    |point, pending| pending.extend(
                        p.control_edges()
                            .iter()
                            .filter(|edge| edge.source_point == point)
                            .map(|edge| edge.target_point)
                    )
                ),
                "{name}: exception cannot reach binding writeback"
            );
        } else {
            assert_eq!(offsets.len(), 1, "{name}: {offsets:?}");
            let (point, offset, old, updated) = offsets[0];
            assert_eq!(offset, SignedIntegerMagnitude::new(name == "decrement", 1));
            if name != "ordinary" {
                let call = p
                    .call_sites()
                    .iter()
                    .find(|call| {
                        let span = p.source_mappings()[call.source.index()]
                            .locator
                            .anchor()
                            .span();
                        &source[span.start_byte() as usize..span.end_byte() as usize]
                            == if name == "indexed" {
                                "index()"
                            } else {
                                "rhs()"
                            }
                    })
                    .unwrap();
                assert!(
                    brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                        point.id,
                        call.point,
                        |point, pending| pending.extend(
                            p.control_edges()
                                .iter()
                                .filter(|edge| edge.source_point == point
                                    && edge.kind != ControlEdgeKind::Exceptional)
                                .map(|edge| edge.target_point)
                        )
                    ),
                    "{name}: update must precede index or RHS"
                );
            }
            assert!(point.events.iter().any(|event| matches!(event.effect, SemanticEffect::Assignment { value, .. } if value == updated)), "{name}: writeback");
            assert!(
                !p.control_edges()
                    .iter()
                    .any(|edge| edge.source_point == point.id
                        && edge.kind == ControlEdgeKind::Exceptional),
                "{name}: proven update cannot throw"
            );
            if matches!(name, "stepped" | "grouped" | "decrement") {
                assert!(p.points().iter().flat_map(|point| &point.events).any(|event| match event.effect { SemanticEffect::MemoryStore { kind: MemoryAccessKind::Field, location, .. } => matches!(&p.memory_location(location).unwrap().kind, MemoryLocationKind::Field { base, .. } if *base == old), _ => false }), "{name}: old receiver");
            }
        }
    }
}

#[test]
#[hardwon("#22136: grouped value-class assignment receivers must project the underlying value")]
fn grouped_assignment_projects_value_class_receiver() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
class Box { var field: Int = 0 }
@JvmInline value class Wrap(val box: Box)
fun rhs(): Int = 1
fun run(wrap: Wrap) { (wrap.box.field) = rhs() }
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    let p = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
        .unwrap();
    assert!(
        !p.points()
            .iter()
            .flat_map(|point| &point.events)
            .any(|event| matches!(
                event.effect,
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Field,
                    ..
                }
            )),
        "underlying .box must not load a field"
    );
    assert!(
        !p.call_sites().iter().any(|call| {
            let span = p.source_mappings()[call.source.index()]
                .locator
                .anchor()
                .span();
            &source[span.start_byte() as usize..span.end_byte() as usize] == "wrap.box"
        }),
        "projection must not dispatch a getter"
    );
    assert!(
        p.points()
            .iter()
            .flat_map(|point| &point.events)
            .any(|event| matches!(
                event.effect,
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Field,
                    ..
                }
            )),
        "assignment must emit its final store"
    );
}

#[test]
#[hardwon("#22165: Kotlin lambda parenthesized captured update omitted enclosing Captures gap")]
fn captured_update_inventory_and_writeback_are_scope_aware() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let gap_detail =
        "a lambda writes a captured mutable local, so its value may change across the call";
    for (body, expect_gap, expect_capture, update) in [
        ("val ignored = x++", true, true, true),
        ("val ignored = (x)++", true, true, true),
        ("val ignored = ((x))++", true, true, true),
        ("val ignored = (/* c */ x)++", true, true, true),
        ("val ignored = ++(x)", true, true, true),
        ("val ignored = ((x))--", true, true, true),
        ("val y = x; val ignored = ((x))++", true, true, true),
        ("var x = 1; val ignored = (x)++", false, false, false),
        ("x: Int -> val ignored = (x)++", false, false, false),
        ("x = 9", false, true, false),
        (
            "val inner = { val marker = 0; val ignored = (x)++ }; inner()",
            true,
            false,
            false,
        ),
        (
            "val inner = { var x = 1; val ignored = (x)++ }; inner()",
            false,
            false,
            false,
        ),
        ("x += 2", true, true, false),
        ("val y = x; x += 2", true, true, false),
        ("label@ (x)++", true, true, true),
        ("((x))++", true, true, true),
        ("val ignored = (`x`)++", true, true, true),
        ("x++.field = 1", true, true, false),
        ("(((x)))++", true, true, true),
        ("(((x))) = 1", true, true, false),
        ("((x)) += 1", true, true, false),
    ] {
        let lambda_body = if let Some(body) = body.strip_prefix("x: Int -> ") {
            format!("x: Int -> val marker = 0; {body}")
        } else {
            format!("val marker = 0; {body}")
        };
        let source =
            format!("fun run() {{ var x = 0; val action = {{ {lambda_body} }}; action() }}");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{body}: {}",
            tree.root_node().to_sexp()
        );
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("artifact");
        let owner = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        let creation = owner
            .points()
            .iter()
            .find(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::CallableCreation { .. }))
            })
            .expect("closure creation");
        let has_gap = owner.gaps().iter().any(|gap| {
            gap.point == creation.id
                && gap.capability == SemanticCapability::Captures
                && &*gap.detail == gap_detail
        });
        assert_eq!(
            has_gap,
            expect_gap,
            "{body}: {:?}; {}",
            owner.gaps(),
            tree.root_node().to_sexp()
        );
        assert_eq!(
            !owner.captures().is_empty(),
            expect_capture,
            "{body}: {:?}",
            owner.captures()
        );
        if update {
            let [capture] = owner.captures() else {
                panic!("{body}: {:?}", owner.captures())
            };
            let CaptureSource::Location(cell) = capture.captured else {
                panic!("{body}: {capture:?}")
            };
            assert!(
                matches!(
                    owner.memory_locations()[cell.index()].kind,
                    MemoryLocationKind::LexicalCell { .. }
                ),
                "{body}"
            );
            let child = artifact
                .procedures()
                .iter()
                .find(|p| p.id() == capture.target)
                .unwrap();
            assert!(matches!(
                child.memory_locations()[capture.destination.index()].kind,
                MemoryLocationKind::Capture { .. }
            ));
            let stores: Vec<_> = child.points().iter().filter(|point| point.events.iter().any(|event| matches!(event.effect, SemanticEffect::MemoryStore { location, .. } if location == capture.destination))).collect();
            assert_eq!(stores.len(), 1, "{body}: {stores:?}");
            let fault = child
                .gaps()
                .iter()
                .find(|gap| {
                    gap.capability == SemanticCapability::Assignments
                        && gap.detail.contains("update writeback is unmodeled")
                })
                .expect("operator fault")
                .point;
            let abort = child
                .control_edges()
                .iter()
                .find(|edge| {
                    edge.source_point == fault && edge.kind == ControlEdgeKind::Exceptional
                })
                .expect("exceptional edge")
                .target_point;
            let reaches_store = brokk_bifrost_analysis::analyzer::test_support::graph_reaches(
                abort,
                stores[0].id,
                |point, pending| {
                    pending.extend(
                        child
                            .control_edges()
                            .iter()
                            .filter(|edge| edge.source_point == point)
                            .map(|edge| edge.target_point),
                    );
                },
            );
            assert!(
                !reaches_store,
                "{body}: exceptional path must not write back"
            );
        }
    }
    for (declarations, body) in [
        ("var box = Box()", "box.field = 1"),
        ("var arr = intArrayOf(0)", "arr[0] = 1"),
    ] {
        let source = format!(
            "class Box {{ var field = 0 }}\nfun run() {{ {declarations}; val action = {{ val marker = 0; {body} }}; action() }}"
        );
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("artifact");
        let owner = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        assert!(
            !owner.captures().is_empty(),
            "{body}: production path must capture base"
        );
        assert!(
            !owner.gaps().iter().any(|gap| &*gap.detail == gap_detail),
            "{body}: {:?}",
            owner.gaps()
        );
    }
}

#[test]
#[hardwon(
    "#22165: Kotlin capture write detection missed header and pre-binding initializer writes"
)]
fn captured_writes_in_headers_and_before_local_binding() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let gap_detail =
        "a lambda writes a captured mutable local, so its value may change across the call";
    for (body, expected) in [
        ("fun local(n: Int = x++) {}; local()", true),
        ("fun local(n: Int = (x)++) {}; local()", true),
        ("fun local(x: Int = x++) {}; local()", true),
        ("fun local(x: Int, n: Int = x++) {}; local(1)", false),
        (
            "class C { var p: Int = 0; set(x) { val ignored = (x)++; field = x } }",
            false,
        ),
        ("val local = fun(x: Int) { x++ }", false),
        (
            "class Local(val n: Int = x++) : Base(x++) {}; Local()",
            true,
        ),
        (
            "class Local(val x: Int, val n: Int = x++) : Base(x++) {}; Local(1)",
            false,
        ),
        (
            "class Local { constructor(n: Int = x++) : this(x++) {} }; Local()",
            true,
        ),
        ("val (x, y) = Pair(x++, 1)", true),
        ("val (x, y) = Pair((x)++, 1)", true),
        ("var (x, y) = Pair(x++, 1)", true),
        ("for (x in listOf(x++)) {}", true),
        ("for ((x, y) in listOf(Pair(x++, 1))) {}", true),
        ("val (x, y) = Pair(1, 2); val ignored = x++", false),
        ("var (x, y) = Pair(1, 2); val ignored = x++", false),
    ] {
        let source = format!(
            "open class Base(n: Int)\nfun run() {{ var x = 1; val f = {{ {body} }}; f() }}"
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{body}: {}",
            tree.root_node().to_sexp()
        );
        if body.starts_with("class C { var p") {
            let mut pending = vec![tree.root_node()];
            let mut setter_parameter = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "setter" {
                    setter_parameter = crate::analyzer::kotlin::semantic::syntax::child_of_kind(
                        node,
                        "parameter_with_optional_type",
                    );
                }
                pending.extend(crate::analyzer::kotlin::semantic::syntax::named_children(
                    node,
                ));
            }
            assert!(
                setter_parameter.is_some(),
                "setter must expose its parameter directly: {}",
                tree.root_node().to_sexp()
            );
        }
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("artifact");
        let owner = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        let creation = owner
            .points()
            .iter()
            .find(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::CallableCreation { .. }))
            })
            .expect("closure creation");
        let found = owner.gaps().iter().any(|gap| {
            gap.point == creation.id
                && gap.capability == SemanticCapability::Captures
                && &*gap.detail == gap_detail
        });
        assert_eq!(found, expected, "{body}: {:?}", owner.gaps());
    }
    let source = "fun run() { var x = 1; fun local(n: Int = x++) {} }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .expect("direct local function must materialize");
}

#[test]
#[hardwon("#22165: Kotlin destructuring and loop binders became visible before their initializer")]
fn local_binder_visibility_starts_after_initializer_or_iterable() {
    use crate::analyzer::kotlin::semantic::syntax::{
        child_of_kind, variable_declaration_visible_from,
    };
    let source = "fun f() { val a = f(); val (b, c) = f(); var (d, e) = f(); for (g in f()) {}; for ((h, i) in f()) {} }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let mut stack = vec![tree.root_node()];
    let mut checked = 0;
    while let Some(node) = stack.pop() {
        if node.kind() == "variable_declaration" {
            let parent = node.parent().unwrap();
            let owner = if parent.kind() == "multi_variable_declaration" {
                parent.parent().unwrap()
            } else {
                parent
            };
            let expected = match owner.kind() {
                "property_declaration" | "destructuring_declaration" => owner.end_byte(),
                "for_statement" => child_of_kind(owner, "control_structure_body")
                    .unwrap()
                    .start_byte(),
                other => panic!("unexpected owner {other}"),
            };
            assert_eq!(variable_declaration_visible_from(node), expected);
            checked += 1;
        }
        stack.extend(crate::analyzer::kotlin::semantic::syntax::named_children(
            node,
        ));
    }
    assert_eq!(checked, 8);
}

#[test]
#[hardwon("#22165: Kotlin nested headers must resolve writes against the actual lexical binder")]
fn captured_header_write_sites_respect_lexical_shadowing() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let detail =
        "a lambda writes a captured mutable local, so its value may change across the call";
    for update in ["x++", "((x))++"] {
        let cases = [
            (
                format!(
                    "fun local(n: Int = if (true) {{ var x = 0; val z = {update}; 0 }} else 0) {{}}; local()"
                ),
                false,
            ),
            (
                "fun local(n: Int = if (true) { val x = 0; x } else 0) {}; local()".to_owned(),
                false,
            ),
            (
                format!(
                    "fun local(n: Int = if (true) {{ var x = 0; val g = {{ val z = {update}; 0 }}; g(); 0 }} else 0) {{}}; local()"
                ),
                false,
            ),
            (
                format!(
                    "fun local(step: () -> Int = {{ val z = {update}; 0 }}, x: Int = 1) {{ step() }}; local()"
                ),
                true,
            ),
            (
                format!("fun local(x: Int = 1, y: Int = {update}) {{}}; local()"),
                false,
            ),
            (
                format!(
                    "class Local(val step: () -> Int = {{ val z = {update}; 0 }}, x: Int = 1) {{}}; Local()"
                ),
                true,
            ),
            (
                format!(
                    "class Local(x: Int, val read: () -> Int = {{ val z = {update}; 0 }}) {{}}; Local(1)"
                ),
                false,
            ),
            (
                format!(
                    "class Local {{ constructor(y: Int) : this({update}, 0) {{}}; constructor(a: Int, b: Int) {{}} }}; Local(1)"
                ),
                true,
            ),
            (
                format!("class Local(val x: Int) : Base({update}) {{}}; Local(1)"),
                false,
            ),
            (
                format!("class Local(val y: Int) : Base({update}) {{}}; Local(1)"),
                true,
            ),
            (
                format!("class Local(x: Int) {{ fun m() {{ val z = {update} }} }}; Local(1)"),
                true,
            ),
            (
                format!("class Local(var x: Int) {{ fun m() {{ val z = {update} }} }}; Local(1)"),
                false,
            ),
            (
                format!("class Local {{ var x = 0; fun m() {{ val z = {update} }} }}; Local()"),
                false,
            ),
            (
                format!("abstract class Local {{ abstract fun m(n: Int = {update}) }}"),
                true,
            ),
            (
                format!("val obj = object : Base({update}) {{ var x = 2 }}"),
                true,
            ),
            (format!("val (x, y) = Pair({update}, 1)"), true),
        ];
        for (body, expected) in cases {
            let source = format!(
                "open class Base(n: Int)\nfun run() {{ var x = 0; val f = {{ {body} }}; f() }}"
            );
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(
                !tree.root_node().has_error(),
                "{body}: {}",
                tree.root_node().to_sexp()
            );
            let project = InlineTestProject::with_language(Language::Kotlin)
                .file("App.kt", &source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("App.kt"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .expect("artifact");
            let owner = artifact
                .procedures()
                .iter()
                .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
                .unwrap();
            let creation = owner
                .points()
                .iter()
                .find(|p| {
                    p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::CallableCreation { .. }))
                })
                .expect("f creation");
            let found = owner.gaps().iter().any(|g| {
                g.point == creation.id
                    && g.capability == SemanticCapability::Captures
                    && &*g.detail == detail
            });
            assert_eq!(found, expected, "{body}: {:?}", owner.gaps());
            if body.starts_with("fun local(n: Int = if") {
                assert!(
                    owner.captures().is_empty(),
                    "{body}: {:?}",
                    owner.captures()
                );
                assert!(
                    !owner.memory_locations().iter().any(|location| matches!(
                        location.kind,
                        MemoryLocationKind::LexicalCell { .. }
                    )),
                    "{body}: {:?}",
                    owner.memory_locations()
                );
                assert!(
                    !owner
                        .gaps()
                        .iter()
                        .any(|g| g.detail.contains("outside its direct lexical parent")),
                    "{body}: {:?}",
                    owner.gaps()
                );
            }
        }
    }
}

#[test]
#[hardwon(
    "#22165: Kotlin destructured mutable captures and escaped names must identify the written binder"
)]
fn captured_destructuring_and_escaped_identifier_writes() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    for (declaration, update) in [
        ("var (x, y) = Pair(0, 1)", "((x))++"),
        ("var x = 0", "(`x`)++"),
    ] {
        let source = format!("fun run() {{ {declaration}; val f = {{ val z = {update} }}; f() }}");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("artifact");
        let owner = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        let creation = owner
            .points()
            .iter()
            .find(|p| {
                p.events
                    .iter()
                    .any(|e| matches!(e.effect, SemanticEffect::CallableCreation { .. }))
            })
            .expect("f creation");
        assert!(owner.gaps().iter().any(|g| g.point == creation.id && &*g.detail == "a lambda writes a captured mutable local, so its value may change across the call"), "{source}: {:?}", owner.gaps());
    }
}

#[test]
#[hardwon(
    "#22165: Kotlin escaped and unescaped names must resolve the same captured update binder"
)]
fn captured_update_mixed_quoting_preserves_binding_and_writeback() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    for (body, capture_expected) in [
        ("val ignored = (`x`)++", true),
        ("var `x` = 1; val ignored = x++", false),
    ] {
        let source = format!("fun run() {{ var x = 0; val action = {{ {body} }}; action() }}");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("artifact");
        let owner = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        assert_eq!(
            !owner.captures().is_empty(),
            capture_expected,
            "{source}: {:?}",
            owner.captures()
        );
        if capture_expected {
            let [capture] = owner.captures() else {
                panic!("{source}: {:?}", owner.captures())
            };
            let CaptureSource::Location(cell) = capture.captured else {
                panic!("{capture:?}")
            };
            assert!(matches!(
                owner.memory_locations()[cell.index()].kind,
                MemoryLocationKind::LexicalCell { .. }
            ));
            let child = artifact
                .procedures()
                .iter()
                .find(|p| p.id() == capture.target)
                .unwrap();
            assert!(child.points().iter().flat_map(|p| &p.events).any(|event| matches!(event.effect, SemanticEffect::MemoryStore { location, .. } if location == capture.destination)), "{source}");
        }
    }
}

#[test]
#[hardwon("#22165: escaped Kotlin receiver names must resolve the same property owner")]
fn escaped_receiver_names_resolve_property_owner() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
class Box { var field: Int = 0 }
fun plain(box: Box) { box.field = 1 }
fun escaped(`box`: Box) { `box`.field = 1 }
fun local() { val `box`: Box = Box(); `box`.field = 1 }
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("artifact");
    for name in ["plain", "escaped", "local"] {
        let proc = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some(name))
            .unwrap();
        assert!(
            proc.points()
                .iter()
                .flat_map(|p| &p.events)
                .any(|e| matches!(e.effect, SemanticEffect::MemoryStore { .. })),
            "{name}: {:?}",
            proc.gaps()
        );
        assert!(
            !proc
                .gaps()
                .iter()
                .any(|gap| gap.capability == SemanticCapability::FieldMemory),
            "{name}: {:?}",
            proc.gaps()
        );
    }
}

#[test]
#[hardwon(
    "#22165: Kotlin plain primary-constructor parameters must not shadow property accessors or extension properties"
)]
fn accessor_and_class_initialization_scope_captures_and_writes() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let creation_detail =
        "a lambda writes a captured mutable local, so its value may change across the call";
    let unmodeled_nested_detail =
        "a nested Kotlin declaration may write an enclosing mutable local";

    for update in ["x++", "((x))++"] {
        let cases = [
            // Positive: plain constructor param is NOT in scope in nested or sibling accessors
            (
                format!(
                    "class Local(x: Int) {{ val value: Int get() = {update} }}; Local(1).value"
                ),
                true,
                false,
            ),
            (
                format!(
                    "class Local(x: Int) {{ val value: Int\n get() = {update} }}; Local(1).value"
                ),
                true,
                false,
            ),
            (
                format!(
                    "class Local(x: Int) {{ val value: Int = x\n get() = {update} }}; Local(1).value"
                ),
                true,
                false,
            ),
            (
                format!(
                    "class Local(x: Int) {{ var value: Int = 0\n set(v) {{ val z = {update} }} }}; Local(1).value = 2"
                ),
                true,
                false,
            ),
            (
                format!(
                    "class Local(x: Int) {{ val value: Int get() {{ fun bump(n: Int = {update}) = n; return bump() }} }}; Local(0).value"
                ),
                true,
                false,
            ),
            // Positive: receiver-qualified extension property must not suppress bare outer write
            (
                format!(
                    "class Local {{ val String.x: Int get() = 0; fun m() {{ val z = {update} }} }}; Local().m()"
                ),
                true,
                false,
            ),
            // Positive: plain primary-constructor param is NOT in scope in secondary constructor
            (
                format!("class Local(x: Int) {{ constructor() : this({update}) }}; Local()"),
                true,
                false,
            ),
            // Controls: plain constructor param IS in scope in initializer, delegate, init block
            (
                format!("class Local(x: Int) {{ val value = {update} }}; Local(1)"),
                false,
                true,
            ),
            (
                format!("class Local(x: Int) {{ val value by lazy {{ {update} }} }}; Local(1)"),
                false,
                true,
            ),
            (
                format!("class Local(x: Int) {{ init {{ val z = {update} }} }}; Local(1)"),
                false,
                true,
            ),
            // Controls: property param, member property, setter param, and getter local shadow outer x
            (
                format!(
                    "class Local(var x: Int) {{ fun m() {{ val z = {update} }}; val value: Int get() = {update} }}; Local(1).value"
                ),
                false,
                true,
            ),
            (
                format!(
                    "class Local {{ var x = 0; val value: Int get() = {update} }}; Local().value"
                ),
                false,
                true,
            ),
            (
                format!(
                    "class Local(x: Int) {{ var value: Int = 0\n set(x) {{ val z = {update} }} }}; Local(1).value = 2"
                ),
                false,
                true,
            ),
            (
                format!(
                    "class Local(x: Int) {{ val value: Int get() {{ var x = 0; return {update} }} }}; Local(1).value"
                ),
                false,
                true,
            ),
        ];

        for (body, expect_write_gap, expect_clean_owner) in cases {
            let source = format!("fun run() {{ var x = 0; val action = {{ {body} }}; action() }}");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(
                !tree.root_node().has_error(),
                "{body}: {}",
                tree.root_node().to_sexp()
            );
            let project = InlineTestProject::with_language(Language::Kotlin)
                .file("App.kt", &source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("App.kt"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .expect("artifact");
            let owner = artifact
                .procedures()
                .iter()
                .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
                .unwrap();
            let creation = owner
                .points()
                .iter()
                .find(|p| {
                    p.events
                        .iter()
                        .any(|e| matches!(e.effect, SemanticEffect::CallableCreation { .. }))
                })
                .expect("action creation");
            let has_creation_gap = owner.gaps().iter().any(|g| {
                g.point == creation.id
                    && g.capability == SemanticCapability::Captures
                    && &*g.detail == creation_detail
            });
            assert_eq!(
                has_creation_gap,
                expect_write_gap,
                "{body}: gaps={:?}",
                owner.gaps()
            );
            if expect_clean_owner {
                assert!(
                    owner.captures().is_empty(),
                    "{body}: unexpected owner captures={:?}",
                    owner.captures()
                );
                assert!(
                    !owner
                        .memory_locations()
                        .iter()
                        .any(|loc| matches!(loc.kind, MemoryLocationKind::LexicalCell { .. })),
                    "{body}: unexpected LexicalCell={:?}",
                    owner.memory_locations()
                );
                assert!(
                    !owner
                        .gaps()
                        .iter()
                        .any(|g| g.capability == SemanticCapability::Captures),
                    "{body}: unexpected owner Captures gap={:?}",
                    owner.gaps()
                );
            }
        }
    }

    // Direct-in-run default-inside-getter case (no intermediate lambda):
    // must record owner-level UnmodeledNestedWrite gap.
    let direct_source = "fun run() { var x = 0; class Local(x: Int) { val value: Int get() { fun bump(n: Int = x++) = n; return bump() } }; Local(0).value }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(direct_source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", direct_source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("artifact");
    let owner = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
        .unwrap();
    assert!(
        owner.gaps().iter().any(|g| {
            g.capability == SemanticCapability::Captures
                && g.detail.contains(unmodeled_nested_detail)
        }),
        "direct default-inside-getter must flag run: {:?}",
        owner.gaps()
    );

    // Mixed-quoting abort control: normal path writes LexicalCell while exceptional
    // path leaves update before MemoryStore.
    let abort_source = "class Box { operator fun inc(): Box = throw RuntimeException() }\nfun run() { var x = Box(); val action = { try { val z = (`x`)++ } catch (e: RuntimeException) {} }; action() }";
    let tree = parser.parse(abort_source, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", abort_source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("artifact");
    let owner = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
        .unwrap();
    let [capture] = owner.captures() else {
        panic!("expected single capture: {:?}", owner.captures());
    };
    let child = artifact
        .procedures()
        .iter()
        .find(|p| p.id() == capture.target)
        .unwrap();
    let store_point = child
        .points()
        .iter()
        .find(|p| {
            p.events.iter().any(|e| {
                matches!(
                    e.effect,
                    SemanticEffect::MemoryStore { location, .. } if location == capture.destination
                )
            })
        })
        .expect("normal path must retain MemoryStore to captured cell");
    let inc_gap = child
        .gaps()
        .iter()
        .find(|g| {
            g.capability == SemanticCapability::Calls
                && g.detail
                    .contains("update operator resolves through `inc`/`dec`")
        })
        .expect("inc() Calls gap");
    assert_ne!(
        inc_gap.point, store_point.id,
        "exceptional inc() point must precede normal MemoryStore"
    );
    assert!(
        child.control_edges().iter().any(|edge| {
            edge.source_point == inc_gap.point && edge.kind == ControlEdgeKind::Exceptional
        }),
        "inc() point must branch exceptionally before writeback"
    );
}

#[test]
#[hardwon(
    "#22165: Kotlin lexical scope table must scale linearly and obey inventory budget and cancellation"
)]
fn lexical_scope_table_scales_linearly_and_respects_budget_and_cancellation() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum OutcomeSummary {
        Complete(usize),
        ExceededBudget,
        Cancelled,
        Unknown,
    }

    let parse_and_enumerate =
        |source: String, budget: &SemanticBudget, cancellation: &CancellationToken| {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(
                !tree.root_node().has_error(),
                "generated scaling fixture must parse cleanly"
            );
            let source_arc: Arc<str> = source.into();
            let fixture = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
                .file("Scale.kt", source_arc.as_ref())
                .build();
            let file = fixture.file("Scale.kt");
            let prepared = PreparedSyntaxTree::new(
                PreparedSyntaxSource::Exact(Arc::clone(&source_arc)),
                tree,
                compute_line_starts(&source_arc),
                LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
                PreparedSourceOrigin::Disk,
            );
            let (outcome, stats) =
                crate::analyzer::kotlin::semantic::inventory::enumerate_procedures_with_scope_stats(
                    &file,
                    &prepared,
                    budget,
                    cancellation,
                )
                .expect("enumerate");
            let summary = match outcome {
                ProcedureInventoryOutcome::Complete { inventory_work, .. } => {
                    OutcomeSummary::Complete(inventory_work.nested_entries)
                }
                ProcedureInventoryOutcome::ExceededBudget { .. } => OutcomeSummary::ExceededBudget,
                ProcedureInventoryOutcome::Cancelled { .. } => OutcomeSummary::Cancelled,
                ProcedureInventoryOutcome::Unknown { .. } => OutcomeSummary::Unknown,
            };
            (summary, stats)
        };

    // Shape A: N vs 2N independent same-name functions with writes (no closures).
    let make_functions = |count: usize| -> String {
        (0..count)
            .map(|i| format!("fun f_{i}() {{ var x = 0; x++ }}\n"))
            .collect()
    };
    let n_funcs = 64;
    let src_f1 = make_functions(n_funcs);
    let src_f2 = make_functions(n_funcs * 2);
    let default_budget = SemanticBudget::default();
    let open_cancel = CancellationToken::default();
    let (out_f1, stats_f1) = parse_and_enumerate(src_f1.clone(), &default_budget, &open_cancel);
    let (out_f2, stats_f2) = parse_and_enumerate(src_f2.clone(), &default_budget, &open_cancel);
    let OutcomeSummary::Complete(work_f1) = out_f1 else {
        panic!("f1 must complete: {out_f1:?}");
    };
    let OutcomeSummary::Complete(work_f2) = out_f2 else {
        panic!("f2 must complete: {out_f2:?}");
    };
    assert_eq!(stats_f1.binders_stored, n_funcs);
    assert_eq!(stats_f2.binders_stored, n_funcs * 2);
    assert_eq!(stats_f1.binder_comparisons, 0);
    assert_eq!(stats_f2.binder_comparisons, 0);
    assert_eq!(stats_f1.scope_steps, 0);
    assert_eq!(stats_f2.scope_steps, 0);
    assert!(
        work_f2 * 10 <= work_f1 * 23,
        "independent functions inventory work must scale linearly: work_n={work_f1} work_2n={work_f2}"
    );

    // Shape B: N plain primary-constructor params x N properties with zero writes.
    let make_class = |count: usize| -> String {
        let params = (0..count)
            .map(|i| format!("p_{i}: Int"))
            .collect::<Vec<_>>()
            .join(", ");
        let props = (0..count)
            .map(|i| format!("    val prop_{i} = 0\n"))
            .collect::<String>();
        format!("class Big({params}) {{\n{props}}}\n")
    };
    let n_members = 32;
    let src_c1 = make_class(n_members);
    let src_c2 = make_class(n_members * 2);
    let (out_c1, stats_c1) = parse_and_enumerate(src_c1.clone(), &default_budget, &open_cancel);
    let (out_c2, stats_c2) = parse_and_enumerate(src_c2.clone(), &default_budget, &open_cancel);
    let OutcomeSummary::Complete(work_c1) = out_c1 else {
        panic!("c1 must complete: {out_c1:?}");
    };
    let OutcomeSummary::Complete(work_c2) = out_c2 else {
        panic!("c2 must complete: {out_c2:?}");
    };
    assert_eq!(stats_c1.binders_stored, n_members * 3);
    assert_eq!(stats_c2.binders_stored, n_members * 2 * 3);
    assert_eq!(stats_c1.binder_comparisons, 0);
    assert_eq!(stats_c2.binder_comparisons, 0);
    assert!(
        work_c2 * 10 <= work_c1 * 23,
        "N params x N properties inventory work must scale linearly: work_n={work_c1} work_2n={work_c2}"
    );

    // Low budget and pre-cancelled checks on both shapes.
    let tight_budget = SemanticBudget::new(SemanticWork {
        nested_entries: 16,
        ..default_budget.limits()
    })
    .expect("tight budget");
    let cancelled = CancellationToken::default();
    cancelled.cancel();
    for (label, src) in [("functions", src_f1), ("class", src_c1)] {
        let (budget_out, _) = parse_and_enumerate(src.clone(), &tight_budget, &open_cancel);
        assert_eq!(
            budget_out,
            OutcomeSummary::ExceededBudget,
            "{label}: tight budget must stop with ExceededBudget"
        );
        let (cancel_out, _) = parse_and_enumerate(src, &default_budget, &cancelled);
        assert_eq!(
            cancel_out,
            OutcomeSummary::Cancelled,
            "{label}: cancelled token must stop with Cancelled"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: grouped write inventory must charge each parenthesis and comment and observe cancellation"
)]
fn grouped_writes_obey_inventory_budget_and_cancellation() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;

    let run = |source: String, budget: &SemanticBudget, cancellation: &CancellationToken| {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let source: Arc<str> = source.into();
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
            .file("Deep.kt", source.as_ref())
            .build();
        let file = fixture.file("Deep.kt");
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::clone(&source)),
            tree,
            compute_line_starts(&source),
            LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
            PreparedSourceOrigin::Disk,
        );
        crate::analyzer::kotlin::semantic::syntax::reset_grouped_unwrap_steps();
        let (outcome, stats) =
            crate::analyzer::kotlin::semantic::inventory::enumerate_procedures_with_scope_stats(
                &file,
                &prepared,
                budget,
                cancellation,
            )
            .unwrap();
        let steps = crate::analyzer::kotlin::semantic::syntax::grouped_unwrap_steps();
        let outcome = match outcome {
            ProcedureInventoryOutcome::Complete { .. } => "complete",
            ProcedureInventoryOutcome::ExceededBudget { .. } => "budget",
            ProcedureInventoryOutcome::Cancelled { .. } => "cancelled",
            _ => "unknown",
        };
        (outcome, steps, stats.write_sites)
    };
    let limits = SemanticBudget::default().limits();
    let source = |target: String, operator: &str| {
        format!(
            "fun outer() {{ var x = 0; fun child() {{ val marker = 0; {}{target}{operator} }} }}",
            if operator == "++" {
                "val ignored = "
            } else {
                ""
            }
        )
    };
    let minimum = |operator: &str| {
        let short = source("(x)".to_string(), operator);
        (1..1000)
            .find(|&entries| {
                let budget = SemanticBudget::new(SemanticWork {
                    nested_entries: entries,
                    ..limits
                })
                .unwrap();
                run(short.clone(), &budget, &CancellationToken::default()).0 == "complete"
            })
            .expect("shallow fixture must complete")
    };
    let deep = format!("{}x{}", "(".repeat(96), ")".repeat(96));
    for (target, operator) in [
        (deep.clone(), "++"),
        (deep.clone(), " = 1"),
        (format!("({}x)", "/*c*/ ".repeat(100)), "++"),
    ] {
        let tight = SemanticBudget::new(SemanticWork {
            nested_entries: minimum(operator),
            ..limits
        })
        .unwrap();
        let (outcome, steps, writes) = run(
            source(target, operator),
            &tight,
            &CancellationToken::default(),
        );
        assert_eq!(outcome, "budget", "tight budget must stop");
        assert!(
            steps < 96,
            "budget stop must precede full grouped unwrap: steps={steps}"
        );
        assert_eq!(writes, 0, "budget stop must precede the x write");
    }
    let short = source("(x)".to_string(), "++");
    let deep = source(deep, "++");
    let cancelled_during = (1..1500).find_map(|checks| {
        let shallow = run(
            short.clone(),
            &SemanticBudget::default(),
            &CancellationToken::cancel_after_checks_for_test(checks),
        );
        if shallow.0 != "complete" {
            return None;
        }
        let deep = run(
            deep.clone(),
            &SemanticBudget::default(),
            &CancellationToken::cancel_after_checks_for_test(checks),
        );
        (deep.0 == "cancelled" && deep.1 > 0 && deep.1 < 96 && deep.2 == 0)
            .then_some((checks, deep.1))
    });
    assert!(
        cancelled_during.is_some(),
        "deep grouped walk must stop during traversal after a shallow walk completes"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: grouped non-name targets must not become captured local writes"
)]
fn grouped_non_name_targets_do_not_create_captured_write_gaps() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    for expression in ["(a + b)++", "(obj.x) = 1"] {
        let source = format!(
            "class Box(var x: Int)\nfun run() {{ var a = 0; var b = 0; var obj = Box(0); val action = {{ {expression} }}; action() }}"
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{expression}: {}",
            tree.root_node().to_sexp()
        );
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("artifact");
        let owner = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        assert!(
            !owner
                .gaps()
                .iter()
                .any(|gap| gap.capability == SemanticCapability::Captures
                    && gap
                        .detail
                        .contains("lambda writes a captured mutable local")),
            "{expression}: {:?}",
            owner.gaps()
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: a bare identifier target is opaque to assignment lowering"
)]
fn bare_identifier_assignment_target_is_not_a_plain_name() {
    use crate::analyzer::kotlin::semantic::syntax::{
        AssignmentTarget, DirectAssignmentHead, assignment_target, direct_assignment_head,
    };
    let source = "fun f() { var x = 0; x = 1 }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(!tree.root_node().has_error());
    let mut target = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "assignment" {
                target = node.named_child(0).and_then(|child| child.named_child(0));
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );
    let id = target.expect("assignment identifier");
    assert_eq!(id.kind(), "simple_identifier");
    assert!(matches!(assignment_target(id), AssignmentTarget::Opaque(_)));
    assert!(matches!(
        direct_assignment_head(id, &[]),
        DirectAssignmentHead::Other
    ));
}

fn empty_for_inventory_case(body: &str) -> (bool, bool, Vec<String>, bool, bool) {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;

    let source: Arc<str> = format!("fun outer() {{ var x = 0; val action = {{ val xs = listOf(0); val flag = true; {body} }} }}").into();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source.as_ref(), None).unwrap();
    let root_error = tree.root_node().has_error();
    let mut recovered_x = false;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "for_statement" && node.has_error() {
                let mut cursor = node.walk();
                recovered_x |= node.named_children(&mut cursor).any(|child| {
                    child.kind() == "variable_declaration"
                        && child.utf8_text(source.as_bytes()).ok() == Some("x")
                });
            }
            WalkControl::Continue
        },
    );
    let project = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
        .file("Gap.kt", source.as_ref())
        .build();
    let file = project.file("Gap.kt");
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        compute_line_starts(&source),
        LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    let (outcome, _) =
        crate::analyzer::kotlin::semantic::inventory::enumerate_procedures_with_scope_stats(
            &file,
            &prepared,
            &SemanticBudget::default(),
            &CancellationToken::default(),
        )
        .expect("inventory");
    let ProcedureInventoryOutcome::Complete { value: specs, .. } = outcome else {
        panic!("inventory must complete")
    };
    let lambda = specs
        .iter()
        .find(|spec| spec.callable.kind() == "lambda_literal")
        .expect("lambda inventory");
    (
        root_error,
        recovered_x,
        lambda
            .captures
            .iter()
            .map(|capture| capture.name.to_owned())
            .collect(),
        lambda.capture_scope_gap,
        lambda.writes_unmodeled_mutable_local,
    )
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: a valid empty for loop must not shadow later reads and writes"
)]
fn empty_for_loop_preserves_capture_precision() {
    let body = "for (x in xs) { consume(x) }";
    let (has_error, _, captures, gap, _) = empty_for_inventory_case(body);
    assert!(!has_error, "{body}");
    assert!(
        !captures.iter().any(|name| name == "x"),
        "{body}: {captures:?}"
    );
    assert!(!gap, "{body}");

    for body in [
        "consume(x); if (flag) { for (x in xs); consume(x) }",
        "if (flag) { for (x in xs); consume(x) }; consume(x)",
        "for (x in x); consume(x)",
        "for ((x, y) in xs); consume(x)",
        "for (x in xs) { consume(x) }; consume(x)",
        "for (x in xs); x = 1",
    ] {
        let (has_error, _, captures, gap, writes) = empty_for_inventory_case(body);
        assert!(!has_error, "{body}");
        assert_eq!(captures, ["x"], "{body}");
        assert!(!gap, "{body}");
        if body == "for (x in xs); x = 1" {
            assert!(!writes, "{body}");
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: preserve capture-scope gaps after an earlier resolved read"
)]
fn capture_scope_gap_survives_an_earlier_read_in_another_scope() {
    for body in [
        "consume(x); if (flag) { for (x in ); consume(x) }",
        "if (flag) { for (x in ); consume(x) }; consume(x)",
    ] {
        let (has_error, recovered_x, captures, gap, _) = empty_for_inventory_case(body);
        assert!(
            has_error && recovered_x,
            "{body}: must retain erroneous for_statement with x binder"
        );
        assert_eq!(captures, ["x"], "{body}");
        assert!(gap, "{body}: ambiguous branch read must be reported");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: grouped updates must not emit unbounded IntegerOffset on Int.MAX_VALUE"
)]
fn grouped_and_escaped_updates_preserve_unknown_writeback() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = "fun f() { var x = 2147483647; val a = ++(x); val b = (x)++; `x`++ }";
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    assert!(!parser.parse(source, None).unwrap().root_node().has_error());
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("complete semantics");
    let procedure = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("f"))
        .expect("f");
    let mut local_targets = std::collections::HashMap::new();
    for (point, event) in procedure
        .points()
        .iter()
        .flat_map(|point| point.events.iter().map(move |event| (point.id, event)))
    {
        if let SemanticEffect::ValueFlow { kind, target, .. } = event.effect {
            assert!(
                !matches!(kind, ValueFlowKind::IntegerOffset { .. }),
                "grouped and escaped updates must not claim an integer offset"
            );
            if kind == ValueFlowKind::Local {
                local_targets
                    .entry(target)
                    .or_insert_with(std::collections::HashSet::new)
                    .insert(point);
            }
        }
    }
    assert!(
        local_targets.values().any(|points| points.len() == 4),
        "all three updates must write back to the same local: {local_targets:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#22165: top-level body writes must not walk lexical scopes")]
fn top_level_body_writes_do_not_walk_lexical_scopes() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;
    let source: Arc<str> = format!(
        "fun f(flag: Boolean) {{ var x = 0; {}{} }}",
        "if (flag) { x++; ".repeat(64),
        "}".repeat(64)
    )
    .into();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source.as_ref(), None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    let project = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
        .file("Scale.kt", source.as_ref())
        .build();
    let file = project.file("Scale.kt");
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        compute_line_starts(&source),
        LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    let (outcome, stats) =
        crate::analyzer::kotlin::semantic::inventory::enumerate_procedures_with_scope_stats(
            &file,
            &prepared,
            &SemanticBudget::default(),
            &CancellationToken::default(),
        )
        .expect("inventory");
    assert!(matches!(
        outcome,
        ProcedureInventoryOutcome::Complete { .. }
    ));
    assert_eq!(
        stats.scope_steps, 0,
        "top-level writes must not query lexical scopes"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: escaped numeric local must not alias integer literal in bound_value or self-comparison"
)]
fn escaped_numeric_local_does_not_alias_integer_literal() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = "fun f(): Int { var `1` = 2; if (`1` == 1) return 1; return 0 }";
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("complete semantics");
    let p = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("f"))
        .expect("f");
    assert!(
        !p.guard_facts()
            .iter()
            .any(|guard| matches!(guard.predicate, GuardPredicate::ConstantBoolean { .. })),
        "{:?}",
        p.guard_facts()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: mixed-quoting and escaped-declaration updates must stay out of unbounded IntegerOffset"
)]
fn escaped_scalar_declarations_and_operands_do_not_prove_offsets() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let source = r#"
        fun compoundEscapedOperand() { var x = 2147483647; `x` += 1 }
        fun updateEscapedDecl() { var `x` = 2147483647; x++; `x`++; x += 1 }
        fun escapedSelfCompare(): Int { var `x` = 1; if (`x` == x) return 1; return 0 }
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    assert!(!parser.parse(source, None).unwrap().root_node().has_error());
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file("App.kt", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("App.kt"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("complete semantics");
    for (name, expected) in [("compoundEscapedOperand", 2), ("updateEscapedDecl", 4)] {
        let p = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some(name))
            .expect(name);
        let mut targets = std::collections::HashMap::new();
        for point in p.points() {
            for event in &point.events {
                if let SemanticEffect::ValueFlow { kind, target, .. } = event.effect {
                    assert!(
                        !matches!(kind, ValueFlowKind::IntegerOffset { .. }),
                        "{name}: {:?}",
                        event.effect
                    );
                    if kind == ValueFlowKind::Local {
                        targets
                            .entry(target)
                            .or_insert_with(std::collections::HashSet::new)
                            .insert(point.id);
                    }
                }
            }
        }
        assert!(
            targets.values().any(|points| points.len() == expected),
            "{name}: {targets:?}"
        );
    }
    let p = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("escapedSelfCompare"))
        .expect("comparison");
    assert!(
        !p.guard_facts()
            .iter()
            .any(|guard| matches!(guard.predicate, GuardPredicate::ConstantBoolean { .. })),
        "{:?}",
        p.guard_facts()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: linear lexical capture resolution must match the parent-walk oracle"
)]
fn linear_capture_resolution_matches_reference() {
    use crate::analyzer::kotlin::semantic::inventory::{
        check_resolution_for_test, straddling_children_for_test,
    };
    check_resolution_for_test(true);
    for body in [
        "consume(x); val y = x; consume(y); x++",
        "consume(\x60x\x60); if (flag) { val x = x; consume(x) }; consume(x)",
        "consume(x); for (x in xs); consume(x)",
        "consume(x); if (flag) { for (x in ); consume(x) }",
        "listOf(1).map { consume(it); listOf(2).map { consume(it); consume(x) } }",
    ] {
        let _ = empty_for_inventory_case(body);
    }
    for source in [
        "fun f(x: Int, y: Int = x) { val a = { consume(x); consume(y) } }",
        "class C(p: Int, val q: Int, var r: Int) { val s = p; init { val f = { consume(p); consume(q); consume(r) } }; val t get() = q }",
        "fun f(flag: Boolean) { var x = 0; val a = { val (x, y) = Pair(x, x); consume(x); consume(y) } }",
        "fun f() { var x = 0; val a = { var `x` = x; consume(x); `x`++ } }",
    ] {
        linear_resolution_scale_fixture(source.to_owned(), None);
    }
    enclosing_formal_captures();
    captured_writes_in_headers_and_before_local_binding();
    captured_destructuring_and_escaped_identifier_writes();
    accessor_and_class_initialization_scope_captures_and_writes();
    assert_eq!(
        straddling_children_for_test(),
        0,
        "existing differential fixtures straddle a binder boundary"
    );
    check_resolution_for_test(false);
}

fn linear_resolution_scale_fixture(
    source: String,
    limit: Option<usize>,
) -> (
    usize,
    crate::analyzer::kotlin::semantic::inventory::LexicalScopeStats,
) {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;
    let source: Arc<str> = source.into();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source.as_ref(), None).unwrap();
    assert!(!tree.root_node().has_error(), "{}", source);
    let project = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
        .file("Scale.kt", source.as_ref())
        .build();
    let file = project.file("Scale.kt");
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        compute_line_starts(&source),
        LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    let default_budget = SemanticBudget::default();
    let budget = limit.map_or_else(
        || default_budget.clone(),
        |nested_entries| {
            SemanticBudget::new(SemanticWork {
                nested_entries,
                ..default_budget.limits()
            })
            .unwrap()
        },
    );
    let (outcome, stats) =
        crate::analyzer::kotlin::semantic::inventory::enumerate_procedures_with_scope_stats(
            &file,
            &prepared,
            &budget,
            &CancellationToken::default(),
        )
        .unwrap();
    let ProcedureInventoryOutcome::Complete {
        value: specs,
        inventory_work,
        ..
    } = outcome
    else {
        panic!("must complete under budget {limit:?}")
    };
    if source.starts_with("fun outer(flag: Boolean) { val f = { var x = 0;") {
        let child = specs
            .iter()
            .find(|spec| spec.callable.kind() == "lambda_literal")
            .unwrap();
        assert_eq!(
            child
                .captures
                .iter()
                .map(|capture| capture.name)
                .collect::<Vec<_>>(),
            ["flag"]
        );
        assert!(!child.capture_scope_gap && !child.writes_unmodeled_mutable_local);
    }
    if source.starts_with("fun outer() { var x = 0; val f = { val nested") {
        let owner = specs
            .iter()
            .find(|spec| spec.lexical_parent.is_none())
            .unwrap();
        let direct = specs
            .iter()
            .find(|spec| spec.lexical_parent == Some(owner.id))
            .unwrap();
        assert!(direct.writes_unmodeled_mutable_local);
        assert!(owner.shared_bindings.iter().any(|(name, _)| *name == "x"));
    }
    (inventory_work.nested_entries, stats)
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: nested-callable writes, staircase reads, distinct unresolved names, and deep nonlocal writes must scale linearly"
)]
fn capture_resolution_scales_for_nested_scopes_and_writes() {
    let shapes: Vec<Box<dyn Fn(usize) -> String>> = vec![
        Box::new(|n| {
            format!(
                "fun outer(flag: Boolean) {{ val f = {{ var x = 0; {} {} {} }} }}",
                "if (flag) { ".repeat(n),
                "x++; ".repeat(n),
                "} ".repeat(n)
            )
        }),
        Box::new(|n| {
            format!(
                "fun outer(flag: Boolean) {{ var x = 0; val f = {{ {} {} }} }}",
                "consume(x); if (flag) { ".repeat(n),
                "} ".repeat(n)
            )
        }),
        Box::new(|n| {
            format!(
                "fun outer(flag: Boolean) {{ val f = {{ {} {} {} }} }}",
                "if (flag) { ".repeat(n),
                (0..n)
                    .map(|i| format!("consume(missing_{i}); "))
                    .collect::<String>(),
                "} ".repeat(n)
            )
        }),
        Box::new(|n| {
            format!(
                "fun outer() {{ var x = 0; val f = {{ {} {} {} }} }}",
                "val nested = { ".repeat(n),
                "x++; ".repeat(n),
                "}; ".repeat(n)
            )
        }),
    ];
    let deep = (shapes[0])(96);
    let (deep_work, _) = linear_resolution_scale_fixture(deep.clone(), None);
    eprintln!("R13 tight depth 96 work {deep_work}, old scope-walk lower bound 9216");
    assert!(
        deep_work < 96 * 96,
        "new work {deep_work} must fit below the old 96*96 scope walks"
    );
    let (tight_deep_work, _) = linear_resolution_scale_fixture(deep, Some(deep_work));
    assert_eq!(deep_work, tight_deep_work);

    for make in shapes {
        let (work_a, a) = linear_resolution_scale_fixture(make(12), None);
        let (work_b, b) = linear_resolution_scale_fixture(make(24), None);
        eprintln!(
            "R13 scale work {work_a}/{work_b}, scopes {}/{}, binders {}/{}, procedures {}/{}",
            a.scope_steps,
            b.scope_steps,
            a.binder_comparisons,
            b.binder_comparisons,
            a.procedure_steps,
            b.procedure_steps
        );
        let (tight_work, _) = linear_resolution_scale_fixture(make(24), Some(work_b));
        assert_eq!(tight_work, work_b);
        assert!(work_b <= work_a * 3, "work {work_a}/{work_b}");
        assert!(b.scope_steps <= a.scope_steps * 3 + 4, "{a:?}/{b:?}");
        assert!(
            b.binder_comparisons <= a.binder_comparisons * 3 + 4,
            "{a:?}/{b:?}"
        );
        assert!(
            b.procedure_steps <= a.procedure_steps * 3 + 4,
            "{a:?}/{b:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: cancellation during lexical scope resolution must propagate"
)]
fn capture_resolution_cancellation_is_reported() {
    use crate::analyzer::kotlin::semantic::inventory::{
        cancel_resolution_for_test, enumerate_procedures_with_scope_stats,
    };
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use std::sync::Arc;
    let source: Arc<str> = "fun f() { var x = 0; val g = { x++ } }".into();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source.as_ref(), None).unwrap();
    assert!(!tree.root_node().has_error());
    let project = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
        .file("A.kt", source.as_ref())
        .build();
    let file = project.file("A.kt");
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        compute_line_starts(&source),
        LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    let cancellation = CancellationToken::default();
    cancel_resolution_for_test(true);
    let outcome = enumerate_procedures_with_scope_stats(
        &file,
        &prepared,
        &SemanticBudget::default(),
        &cancellation,
    )
    .unwrap()
    .0;
    cancel_resolution_for_test(false);
    assert!(matches!(
        outcome,
        ProcedureInventoryOutcome::Cancelled { .. }
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: lambdas must not fold file-level const val over implicit it or contextual receivers"
)]
fn lambda_context_must_shadow_file_constants() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let fixtures = [
        (
            "escaped it",
            "const val it = 0\nfun f(): (Int) -> Int = { if (\x60it\x60 < 1) 10 else 20 }",
        ),
        (
            "bare it",
            "const val it = 0\nfun fBare(): (Int) -> Int = { if (it < 1) 10 else 20 }",
        ),
        (
            "escaped length",
            "const val length = 0\nfun g(): String.() -> Int = { if (\x60length\x60 > 0) 10 else 20 }",
        ),
        (
            "bare length",
            "const val length = 0\nfun gBare(): String.() -> Int = { if (length > 0) 10 else 20 }",
        ),
    ];
    let mut failures = Vec::new();
    for (label, source) in fixtures {
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("complete semantics");
        let mut lambdas = artifact
            .procedures()
            .iter()
            .filter(|p| p.kind() == ProcedureKind::Lambda);
        let p = lambdas.next().expect("lambda procedure");
        assert!(lambdas.next().is_none(), "{label}");
        let constant = p
            .guard_facts()
            .iter()
            .any(|guard| matches!(guard.predicate, GuardPredicate::ConstantBoolean { .. }));
        let edges = p.control_edges();
        let both = edges
            .iter()
            .filter(|e| e.kind == ControlEdgeKind::ConditionalTrue)
            .any(|yes| {
                edges.iter().any(|no| {
                    no.kind == ControlEdgeKind::ConditionalFalse
                        && no.source_point == yes.source_point
                        && no.target_point != yes.target_point
                })
            });
        if constant || !both {
            failures.push(format!(
                "{label}: constant={constant}, both_arms={both}, guards={:?}",
                p.guard_facts()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22165: immutable mixed-quoting comparisons remain open while wrapped integer expressions fold"
)]
fn mixed_quoting_immutable_comparisons_and_wrap() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    let fixtures = [
        (
            "escaped_decl_eq",
            "fun f(): Int { val \x60x\x60 = 1; return if (x == 1) 1 else 2 }",
            false,
        ),
        (
            "escaped_use_eq",
            "fun f(): Int { val x = 1; return if (\x60x\x60 == 1) 1 else 2 }",
            false,
        ),
        (
            "escaped_decl_wrap",
            "fun f(): Int { val \x60x\x60 = 2147483647; return if (x + 1 < 0) 1 else 2 }",
            true,
        ),
        (
            "escaped_use_wrap",
            "fun f(): Int { val x = 2147483647; return if (\x60x\x60 + 1 < 0) 1 else 2 }",
            true,
        ),
    ];
    for (label, source, fold) in fixtures {
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("complete semantics");
        let p = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("f"))
            .expect("f");
        let constants: Vec<_> = p
            .guard_facts()
            .iter()
            .filter_map(|guard| match guard.predicate {
                GuardPredicate::ConstantBoolean { value } => Some(value),
                _ => None,
            })
            .collect();
        if fold {
            assert_eq!(constants, [true], "{label}: {:?}", p.guard_facts());
        } else {
            assert!(constants.is_empty(), "{label}: {:?}", p.guard_facts());
            let edges = p.control_edges();
            assert!(
                edges
                    .iter()
                    .filter(|e| e.kind == ControlEdgeKind::ConditionalTrue)
                    .any(|yes| edges
                        .iter()
                        .any(|no| no.kind == ControlEdgeKind::ConditionalFalse
                            && no.source_point == yes.source_point
                            && no.target_point != yes.target_point)),
                "{label}: {edges:?}"
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#23464: `!x` and `+x` on a user operator class lowered with no Calls gap for `not`/`unaryPlus`"
)]
fn unary_operators_on_unproven_operands_report_calls_gaps() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    // Each fixture lists procedures and their operator-convention Calls gaps.
    // The shadowing fixtures declare `Boolean` in the same file; a shadowing
    // declaration in another file belongs to #22165 Slice 2.
    let fixtures: [(&str, &[(&str, usize)]); 3] = [
        (
            "class Flag {\n operator fun not(): Flag = this\n operator fun unaryPlus(): Flag = this\n}\n\
            class Cond { operator fun not(): Boolean = true }\nfun sink() {}\n\
            fun notFlag(f: Flag): Flag = !f\nfun plusFlag(f: Flag): Flag = +f\n\
            fun notCond(c: Cond) { if (!c) sink() }\n\
            fun notBoolean(b: Boolean): Boolean = !b\n\
            fun notBooleanCond(b: Boolean) { if (!b) sink() }\n\
            fun notComposed(a: Int, p: Boolean, q: Boolean) { if (!(a < 1) || !(p && !q)) sink() }\n\
            fun notNotBoolean(b: Boolean): Boolean = !!b\n\
            fun delegatedCond() { val x by lazy { true }; if (!x) sink() }\n\
            operator fun UInt.unaryPlus(): UInt = this\n\
            fun plusUnsigned(): UInt = +1u\nfun plusReal(): Double = +1.0\nfun minusFloat(): Float = -1.0f\n",
            &[
                ("notFlag", 1),
                ("plusFlag", 1),
                ("notCond", 1),
                ("notBoolean", 0),
                ("notBooleanCond", 0),
                ("notComposed", 0),
                ("notNotBoolean", 1),
                ("delegatedCond", 1),
                ("plusUnsigned", 1),
                ("plusReal", 0),
                ("minusFloat", 0),
            ],
        ),
        (
            "class Boolean { operator fun not(): kotlin.Boolean = true }\nfun sink() {}\n\
            fun notShadowed(x: Boolean): kotlin.Boolean = !x\n\
            fun notShadowedCond(x: Boolean) { if (!x) sink() }\n",
            &[("notShadowed", 1), ("notShadowedCond", 1)],
        ),
        (
            "class Flag { operator fun not(): kotlin.Boolean = true }\ntypealias Boolean = Flag\nfun sink() {}\n\
            fun notAliased(x: Boolean): kotlin.Boolean = !x\n\
            fun notAliasedCond(x: Boolean) { if (!x) sink() }\n",
            &[("notAliased", 1), ("notAliasedCond", 1)],
        ),
    ];
    for (source, expectations) in fixtures {
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("App.kt", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.kt"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("complete semantics");
        for &(name, expected) in expectations {
            let p = artifact
                .procedures()
                .iter()
                .find(|p| p.locator().declaration().last_segment_name() == Some(name))
                .expect(name);
            let operator_gaps = p
                .gaps()
                .iter()
                .filter(|gap| {
                    gap.capability == SemanticCapability::Calls
                        && gap.detail.as_ref().contains("operator-convention")
                })
                .count();
            assert_eq!(operator_gaps, expected, "{name}: {:?}", p.gaps());
            // The delegate read keeps its own gap beside the `not()` gap
            // rather than colliding with it at one point.
            if name == "delegatedCond" {
                assert!(
                    p.gaps()
                        .iter()
                        .any(|gap| gap.detail.as_ref().contains("getValue")),
                    "{name}: {:?}",
                    p.gaps()
                );
            }
            // Condition cases still lower their branch, so a zero count comes
            // from a guarded condition rather than a skipped body.
            if name.ends_with("Cond") || name == "notComposed" {
                assert!(!p.guard_facts().is_empty(), "{name}: no guard lowered");
            }
        }
    }
}
