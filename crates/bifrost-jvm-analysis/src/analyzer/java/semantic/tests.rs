use crate::analyzer::java::semantic::syntax::body_contains_free_this;

use crate::analyzer::java::semantic::syntax::is_sole_initializer_fragment;

use crate::analyzer::java::semantic::syntax::java_field_access_is_type_qualifier;

use crate::analyzer::java::semantic::syntax::java_field_access_segments;

use crate::analyzer::java::semantic::syntax::java_type_name_prefix_len;

use crate::analyzer::java::semantic::*;
use brokk_bifrost_analysis::analyzer::semantic::floating_value_for_test as floating;

use brokk_bifrost_analysis::test_support::procedure_named as method;

fn parse_java(source: &str) -> tree_sitter::Tree {
    brokk_bifrost_jvm::java::declarations::parse_tree(source).expect("Java source must parse")
}

fn first_kind<'a>(root: tree_sitter::Node<'a>, kind: &str) -> tree_sitter::Node<'a> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(root, kind)
        .unwrap_or_else(|| panic!("missing {kind}"))
}

use brokk_bifrost_test_macros::hardwon;
#[test]
#[hardwon(
    "#2363: A package-qualified type name used as a call object must not be lowered as heap memory"
)]
fn qualified_stdlib_method_object_is_a_type_qualifier() {
    let source = r#"class App {
  void run(String value) {
    java.net.URLDecoder.decode(value, "UTF-8");
  }
}
"#;
    let tree = parse_java(source);
    let invocation = first_kind(tree.root_node(), "method_invocation");
    let access = invocation
        .child_by_field_name("object")
        .expect("qualified call object");
    let segments = java_field_access_segments(access, source);
    assert_eq!(segments, ["java", "net", "URLDecoder"]);
    assert!(java_field_access_is_type_qualifier(
        access,
        source,
        |_| false,
        |_| false,
    ));
}

/// #2452: an uppercase field inherited from another file is invisible to the
/// intrafile value inventory. Unknown roots must retain heap identity; positive
/// type evidence may still classify the same spelling as a qualifier.
#[test]
#[hardwon(
    "#2452: Parses real Java source with Tree-sitter and checks semantic lowerer output; fix regression: a cross-file uppercase field chain lost heap identity because its spelling was mistaken for a type qualifier"
)]
fn uppercase_cross_file_inherited_field_requires_positive_type_evidence() {
    let source = r#"class App {
  void run() {
    CONFIG.DEFAULTS.value();
  }
}
"#;
    let tree = parse_java(source);
    let invocation = first_kind(tree.root_node(), "method_invocation");
    let access = invocation
        .child_by_field_name("object")
        .expect("selector object");
    assert!(
        !java_field_access_is_type_qualifier(access, source, |_| false, |_| false),
        "an unknown uppercase root must keep its Field lowering"
    );
    assert!(
        !java_field_access_is_type_qualifier(access, source, |root| root == "CONFIG", |_| false,),
        "a root the scope knows as a value must keep its Field lowering"
    );
    assert!(
        java_field_access_is_type_qualifier(access, source, |_| false, |root| root == "CONFIG",),
        "a root proven to be a type may omit qualifier-only Field lowering"
    );
}

#[test]
#[hardwon("#2363: An inherited field chain must remain heap memory when type evidence is absent")]
fn inherited_field_chain_is_not_a_type_qualifier() {
    let source = r#"class App {
  void run() {
    inheritedField.nested.method();
  }
}
"#;
    let tree = parse_java(source);
    let access = first_kind(tree.root_node(), "field_access");
    assert!(
        !java_field_access_is_type_qualifier(access, source, |_| false, |_| false),
        "an inherited field chain must keep Field lowering"
    );
}

/// The `variable_declarator` node that declares `name`, found anywhere in
/// the tree. Distinguishes sibling field declarations by their declared
/// name, since `first_kind` alone cannot pick a specific one among several.
fn declarator_named<'a>(
    root: tree_sitter::Node<'a>,
    source: &str,
    name: &str,
) -> tree_sitter::Node<'a> {
    let mut found = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(root, true, |node| {
        if node.kind() == "variable_declarator"
            && node
                .child_by_field_name("name")
                .is_some_and(|id| &source[id.byte_range()] == name)
        {
            found = Some(node);
            WalkControl::Break
        } else {
            WalkControl::Continue
        }
    });
    found.unwrap_or_else(|| panic!("missing variable_declarator named {name}"))
}

// #2553: `is_sole_initializer_fragment` is the structural predicate that
// decides whether the whole-procedure `DeferredExecution` gap still applies
// to one initializer fragment. These cases pin its documented contract
// directly, independent of the gap-emission wiring in `control.rs`.

#[test]
#[hardwon(
    "#2480: Parses real Java source with Tree-sitter and checks semantic lowerer output; regression: the ubiquitous lone serialVersionUID initializer incorrectly carried a DeferredExecution gap"
)]
fn a_lone_static_field_initializer_is_the_sole_fragment_in_its_group() {
    // The corpus's own dominant shape (#2545's census): boilerplate
    // `serialVersionUID`, nothing else in the static group.
    let source = "class App {\n  private static final long serialVersionUID = 1L;\n}\n";
    let tree = parse_java(source);
    let declarator = declarator_named(tree.root_node(), source, "serialVersionUID");
    assert!(is_sole_initializer_fragment(declarator, true));
}

#[test]
#[hardwon(
    "#2480: Parses real Java source with Tree-sitter and checks semantic lowerer output; regression: interacting static initializer fragments must retain their source-order DeferredExecution gap"
)]
fn two_static_field_initializers_are_not_sole_in_their_shared_group() {
    // A genuine source-order-composition case: `b`'s value can depend on
    // `a` having already run. Both fragments must keep the gap.
    let source = "class App {\n  private static int a = 1;\n  private static int b = a + 1;\n}\n";
    let tree = parse_java(source);
    let a = declarator_named(tree.root_node(), source, "a");
    let b = declarator_named(tree.root_node(), source, "b");
    assert!(!is_sole_initializer_fragment(a, true));
    assert!(!is_sole_initializer_fragment(b, true));
}

#[test]
#[hardwon(
    "#2480: Parses real Java source with Tree-sitter and checks semantic lowerer output; regression: a static field and static block compose in the same initializer order group"
)]
fn a_static_field_and_a_static_initializer_block_share_one_group() {
    let source = "class App {\n  private static int a = 1;\n  static { a = a + 1; }\n}\n";
    let tree = parse_java(source);
    let a = declarator_named(tree.root_node(), source, "a");
    let block = first_kind(tree.root_node(), "static_initializer");
    assert!(!is_sole_initializer_fragment(a, true));
    assert!(!is_sole_initializer_fragment(block, true));
}

#[test]
#[hardwon(
    "#2480: Parses real Java source with Tree-sitter and checks semantic lowerer output; regression: static and instance initializer fragments belong to separate ordering groups"
)]
fn static_and_instance_groups_are_independent() {
    // One member in each group: neither fragment has a sibling to compose
    // with, even though the class has two initializer fragments overall.
    let source = "class App {\n  private static final long serialVersionUID = 1L;\n  private int count = 0;\n}\n";
    let tree = parse_java(source);
    let statik = declarator_named(tree.root_node(), source, "serialVersionUID");
    let instance = declarator_named(tree.root_node(), source, "count");
    assert!(is_sole_initializer_fragment(statik, true));
    assert!(is_sole_initializer_fragment(instance, false));
}

#[test]
#[hardwon(
    "#2480: Parses real Java source with Tree-sitter and checks semantic lowerer output; regression: interacting instance initializer fragments must retain their source-order gap"
)]
fn two_instance_field_initializers_are_not_sole_in_their_shared_group() {
    let source = "class App {\n  private int a = 1;\n  private int b = a + 1;\n}\n";
    let tree = parse_java(source);
    let a = declarator_named(tree.root_node(), source, "a");
    let b = declarator_named(tree.root_node(), source, "b");
    assert!(!is_sole_initializer_fragment(a, false));
    assert!(!is_sole_initializer_fragment(b, false));
}

#[test]
#[hardwon(
    "#2480: Parses real Java source with Tree-sitter and checks semantic lowerer output; regression: a field with no initializer must not make a lone initialized field look compositional"
)]
fn an_uninitialized_sibling_field_does_not_count_as_a_fragment() {
    // `plain` has no `value`, so `callable_shape` never lowers it as an
    // Initializer procedure at all; it must not inflate the group count
    // either.
    let source = "class App {\n  private static final long serialVersionUID = 1L;\n  private static String plain;\n}\n";
    let tree = parse_java(source);
    let declarator = declarator_named(tree.root_node(), source, "serialVersionUID");
    assert!(is_sole_initializer_fragment(declarator, true));
}

#[test]
#[hardwon(
    "#2480: Parses real Java source with Tree-sitter and checks semantic lowerer output; regression: one field declaration can contain multiple ordered initializer fragments"
)]
fn multiple_declarators_in_one_field_declaration_each_count() {
    // `private static int a = 1, b = 2;` is two composed fragments in JLS
    // source order, even though they share one `field_declaration`.
    let source = "class App {\n  private static int a = 1, b = 2;\n}\n";
    let tree = parse_java(source);
    let a = declarator_named(tree.root_node(), source, "a");
    let b = declarator_named(tree.root_node(), source, "b");
    assert!(!is_sole_initializer_fragment(a, true));
    assert!(!is_sole_initializer_fragment(b, true));
}

/// Materialize and validate the Java artifact for `source`.
fn java_semantics(source: &str) -> std::sync::Arc<SemanticArtifact> {
    let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("Fixture.java", source)
        .build();
    let workspace =
        project.workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    workspace
        .materialize_program_semantics(
            &project.file("Fixture.java"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("Java semantic materialization")
        .available_value()
        .cloned()
        .expect("Java semantic artifact")
}

fn mapping_text<'s>(
    procedure: &ProcedureSemantics,
    source: &'s str,
    mapping: SourceMappingId,
) -> &'s str {
    brokk_bifrost_analysis::analyzer::test_support::source_mapping_text(
        &procedure.source_mappings()[mapping.index()],
        source,
    )
}

#[test]
fn assertion_control_skips_disabled_and_successful_detail_evaluation() {
    let source = "class Fixture { void run() { assert test() : detail(); after(); } void literal() { assert true : detail(); after(); } }";
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    let reaches =
        |procedure: &ProcedureSemantics, start: ProgramPointId, target: ProgramPointId| {
            let mut visited = HashSet::default();
            let mut pending = vec![start];
            while let Some(point) = pending.pop() {
                if point == target {
                    return true;
                }
                if visited.insert(point) {
                    pending.extend(
                        procedure
                            .control_edges()
                            .iter()
                            .filter(|edge| edge.source_point == point)
                            .map(|edge| edge.target_point),
                    );
                }
            }
            false
        };
    let call_point = |procedure: &ProcedureSemantics, text| {
        procedure
            .call_sites()
            .iter()
            .find(|call| mapping_text(procedure, source, call.source) == text)
            .unwrap_or_else(|| panic!("missing call {text}"))
            .point
    };
    let status = run
        .guard_facts()
        .iter()
        .find(|guard| {
            guard.subject.is_none()
                && mapping_text(run, source, guard.source).starts_with("assert ")
        })
        .expect("assertion enablement");
    let disabled = run
        .control_edge(status.false_edge.expect("disabled edge"))
        .unwrap()
        .target_point;
    assert!(reaches(run, disabled, call_point(run, "after()")));
    assert!(!reaches(run, disabled, call_point(run, "test()")));
    assert!(!reaches(run, disabled, call_point(run, "detail()")));
    let condition = run
        .guard_facts()
        .iter()
        .find(|guard| mapping_text(run, source, guard.source) == "test()")
        .expect("assertion condition");
    let success = run
        .control_edge(condition.true_edge.unwrap())
        .unwrap()
        .target_point;
    let failure = run
        .control_edge(condition.false_edge.unwrap())
        .unwrap()
        .target_point;
    assert!(!reaches(run, success, call_point(run, "detail()")));
    assert!(reaches(run, failure, call_point(run, "detail()")));
    assert!(!reaches(run, failure, call_point(run, "after()")));
    let literal = method(&artifact, "literal");
    assert!(!reaches(
        literal,
        literal.entry_point(),
        call_point(literal, "detail()")
    ));
    assert!(reaches(
        literal,
        literal.entry_point(),
        call_point(literal, "after()")
    ));
    assert!(run.gaps().iter().all(|gap| !matches!(
        gap.capability,
        SemanticCapability::NormalControlFlow | SemanticCapability::ExceptionalControlFlow
    )));
    assert!(
        run.gaps()
            .iter()
            .any(|gap| gap.capability == SemanticCapability::Calls)
    );
}

#[test]
fn assertion_unboxing_aborts_after_evaluating_the_condition() {
    let source = "class Fixture { void boxed(Boolean flag) { Boolean x; assert (x = flag); } void primitive(boolean flag) { assert flag; } void conjunction(Boolean left, Boolean right) { assert left && right; } void disjunction(Boolean left, Boolean right) { assert left || right; } }";
    let artifact = java_semantics(source);
    let boxed = method(&artifact, "boxed");
    let decision = boxed
        .guard_facts()
        .iter()
        .find(|guard| guard.subject.is_some())
        .expect("condition decision")
        .point;
    assert!(
        boxed
            .control_edges()
            .iter()
            .any(|edge| edge.source_point == decision && edge.kind == ControlEdgeKind::Exceptional)
    );
    let write = boxed
        .points()
        .iter()
        .find(|point| {
            point
                .events
                .iter()
                .any(|event| matches!(event.effect, SemanticEffect::Assignment { .. }))
        })
        .expect("condition assignment")
        .id;
    let mut visited = HashSet::default();
    let mut pending = vec![boxed.entry_point()];
    while let Some(point) = pending.pop() {
        if point == write || !visited.insert(point) {
            continue;
        }
        assert_ne!(point, decision, "unboxing must not precede the assignment");
        pending.extend(
            boxed
                .control_edges()
                .iter()
                .filter(|edge| edge.source_point == point)
                .map(|edge| edge.target_point),
        );
    }
    for name in ["conjunction", "disjunction"] {
        let procedure = method(&artifact, name);
        for operand in ["left", "right"] {
            let decision = procedure
                .guard_facts()
                .iter()
                .find(|guard| mapping_text(procedure, source, guard.source) == operand)
                .expect("short-circuit operand decision")
                .point;
            assert!(
                procedure
                    .control_edges()
                    .iter()
                    .any(|edge| edge.source_point == decision
                        && edge.kind == ControlEdgeKind::Exceptional),
                "{name}: {operand} must unbox after evaluation"
            );
        }
    }
    let primitive = method(&artifact, "primitive");
    let decision = primitive
        .guard_facts()
        .iter()
        .find(|guard| guard.subject.is_some())
        .unwrap()
        .point;
    assert!(
        !primitive
            .control_edges()
            .iter()
            .any(|edge| edge.source_point == decision && edge.kind == ControlEdgeKind::Exceptional)
    );
}

#[test]
fn lambda_captures_snapshot_exact_bindings_without_running_the_body() {
    let source = "class Fixture { Runnable f(int parameter) { int local = 1; return () -> { int observed = local + parameter; deferred(); }; } Runnable names(Object target) { int member = 1; return () -> target.member(); } Runnable empty() { int deferred = 1; return () -> deferred(); } Runnable mixed(int value) { return () -> { Object receiver = this; int observed = value; }; } Runnable loop(int[] values) { for (int value : values) { return () -> { int observed = value; }; } return null; } Runnable caught() { try { fail(); } catch (RuntimeException problem) { return () -> { Object observed = problem; }; } return null; } }";
    let artifact = java_semantics(source);
    let outer = method(&artifact, "f");
    let mixed = method(&artifact, "mixed");
    assert_eq!(mixed.captures().len(), 2);
    assert_ne!(
        mixed.captures()[0].destination,
        mixed.captures()[1].destination,
        "receiver and lexical inputs need distinct slots"
    );
    assert_eq!(outer.captures().len(), 2);
    assert_eq!(
        method(&artifact, "loop").captures().len(),
        1,
        "enhanced-for binder"
    );
    assert_eq!(
        method(&artifact, "caught").captures().len(),
        1,
        "catch binder"
    );
    assert!(
        outer.call_sites().is_empty(),
        "lambda body must remain deferred"
    );
    let mut values = HashSet::default();
    for capture in outer.captures() {
        assert_eq!(capture.mode, CaptureMode::Value);
        let CaptureSource::Value(source) = capture.captured else {
            panic!("value snapshot")
        };
        assert!(
            values.insert(source),
            "distinct declarations remain distinct"
        );
        let lambda = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.id() == capture.target)
            .unwrap();
        let location = lambda.memory_location(capture.destination).unwrap();
        let MemoryLocationKind::Capture {
            lexical_parent,
            binding: None,
        } = location.kind
        else {
            panic!("capture input")
        };
        assert_eq!(lexical_parent, outer.id());
        let incoming = lambda
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .find_map(|event| match event.effect {
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Capture,
                    location,
                    result,
                } if location == capture.destination => Some(result),
                _ => None,
            })
            .expect("capture environment load");
        let value = lambda
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .find_map(|event| match event.effect {
                SemanticEffect::Assignment { target, value } if value == incoming => Some(target),
                _ => None,
            })
            .expect("capture input establishes its local binding");
        assert!(lambda.points().iter().flat_map(|point| &point.events).any(|event|
            matches!(event.effect, SemanticEffect::ValueFlow { source, .. } if source == value)
        ), "the lambda reads its captured input");
        assert!(
            lambda
                .gaps()
                .iter()
                .all(|gap| gap.capability != SemanticCapability::Captures)
        );
    }
    assert!(
        outer
            .gaps()
            .iter()
            .all(|gap| gap.capability != SemanticCapability::Captures)
    );
    assert_eq!(
        method(&artifact, "names").captures().len(),
        1,
        "member names are not local reads"
    );
    assert!(
        method(&artifact, "empty").captures().is_empty(),
        "method names use a separate namespace"
    );
    assert!(
        method(&artifact, "empty")
            .gaps()
            .iter()
            .all(|gap| gap.capability != SemanticCapability::Captures)
    );
}

#[test]
fn lambda_captures_relay_through_lambdas_and_keep_unsupported_binders_open() {
    let source = "class Fixture { java.util.function.Supplier<java.util.function.IntSupplier> nested(int value) { return () -> () -> value; } void siblings() { { int x = 1; consume(() -> x); } { int x = 2; consume(() -> x); } } java.util.function.Supplier<String> pattern(Object value) { if (value instanceof String text) return () -> text; return null; } Object localClass(int value) { class Local { java.util.function.IntSupplier factory() { return () -> value; } } return new Local(); } void reassigned() { int value = 1; Runnable task = () -> { int observed = value; }; value = 2; } Runnable assignedParameter(int value) { value++; return () -> { int observed = value; }; } }";
    let artifact = java_semantics(source);
    let outer = method(&artifact, "nested");
    let [first] = outer.captures() else {
        panic!("outer capture: {:?}", outer.captures())
    };
    let middle = artifact
        .procedures()
        .iter()
        .find(|procedure| procedure.id() == first.target)
        .unwrap();
    let [second] = middle.captures() else {
        panic!("relay capture: {:?}", middle.captures())
    };
    let incoming = middle
        .points()
        .iter()
        .flat_map(|point| &point.events)
        .find_map(|event| match event.effect {
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Capture,
                location,
                result,
            } if location == first.destination => Some(result),
            _ => None,
        })
        .expect("relay environment load");
    assert!(
        middle.points().iter().flat_map(|point| &point.events).any(
            |event| matches!(event.effect, SemanticEffect::Assignment { target, value }
            if value == incoming && second.captured == CaptureSource::Value(target))
        ),
        "the relay snapshots its established input"
    );
    assert_ne!(first.target, second.target);
    let siblings = method(&artifact, "siblings");
    assert_eq!(siblings.captures().len(), 2);
    assert_ne!(
        siblings.captures()[0].captured,
        siblings.captures()[1].captured
    );
    let pattern = method(&artifact, "pattern");
    assert_eq!(
        pattern.captures().len(),
        1,
        "visible effectively-final pattern is captured"
    );
    assert!(
        pattern
            .gaps()
            .iter()
            .all(|gap| gap.capability != SemanticCapability::Captures)
    );
    for name in ["factory", "reassigned", "assignedParameter"] {
        assert!(
            method(&artifact, name)
                .gaps()
                .iter()
                .any(|gap| gap.capability == SemanticCapability::Captures),
            "{name} must retain its missing capture proof"
        );
    }
}

/// A header binder ends with its statement, so a lambda after the statement
/// reads the same-named field and needs no lexical capture. Before #7632 the
/// lexical lookup still answered the expired loop variable, catch parameter
/// or resource there, and the lowered lambda kept an open capture gap.
#[test]
#[hardwon("#7632: lambdas after a header statement captured its expired binder")]
fn lambdas_after_header_statements_read_fields_not_expired_binders() {
    let source = "class Fixture { String s; RuntimeException e; AutoCloseable r; Runnable afterLoop(String[] values) { for (String s : values) { } return () -> s.length(); } Runnable afterCatch() { try { fail(); } catch (RuntimeException e) { } return () -> e.getMessage(); } Runnable afterResource() throws Exception { try (AutoCloseable r = open()) { } return () -> close(r); } Runnable inLoop(String[] values) { for (String s : values) { return () -> s.length(); } return null; } void fail() {} AutoCloseable open() { return null; } void close(AutoCloseable value) {} }";
    let artifact = java_semantics(source);
    for name in ["afterLoop", "afterCatch", "afterResource"] {
        let procedure = method(&artifact, name);
        assert!(
            procedure
                .gaps()
                .iter()
                .all(|gap| gap.capability != SemanticCapability::Captures),
            "{name}: {:?}",
            procedure.gaps()
        );
    }
    // Inside the loop body the lambda still captures the loop variable.
    let in_loop = method(&artifact, "inLoop");
    assert_eq!(in_loop.captures().len(), 1, "{:?}", in_loop.captures());
    assert!(
        in_loop
            .gaps()
            .iter()
            .all(|gap| gap.capability != SemanticCapability::Captures),
        "{:?}",
        in_loop.gaps()
    );
}

#[test]
#[hardwon(
    "9daed0f91751: a malformed resource recovery node tripped the declared-resource lowering"
)]
fn malformed_resource_recovery_keeps_best_effort_lowering() {
    let source = r#"class Fixture {
  AutoCloseable open() { return null; }

  void run() {
    try (AutoCloseable first = open(); AutoCloseable second) {}
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    assert!(
        !run.points().is_empty(),
        "the recovered procedure keeps its control flow"
    );
}

#[test]
fn labeled_loop_header_keeps_its_own_source_mapping() {
    let source =
        "class Fixture { void f(boolean again) { outer: while (again) { continue outer; } } }";
    let artifact = java_semantics(source);
    let procedure = method(&artifact, "f");
    let edge = procedure
        .control_edges()
        .iter()
        .find(|edge| edge.kind == ControlEdgeKind::LoopBack)
        .expect("continue returns to the loop header");
    let header = procedure.point(edge.target_point).unwrap();
    assert_eq!(
        mapping_text(procedure, source, header.source),
        "while (again) { continue outer; }"
    );
    assert!(
        procedure.control_edges().iter().any(|incoming| {
            let point = procedure.point(incoming.source_point).unwrap();
            incoming.kind == ControlEdgeKind::Normal
                && incoming.target_point == header.id
                && mapping_text(procedure, source, point.source)
                    == "outer: while (again) { continue outer; }"
        }),
        "the label enters its separately mapped loop header"
    );
}

#[test]
fn free_this_scan_honors_cancellation() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .expect("Java grammar must load");
    let tree = parser
        .parse(
            "class Example { Object value() { int first = 1; int second = 2; return this; } }",
            None,
        )
        .expect("Java source must parse");
    let mut body = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
        tree.root_node(),
        true,
        |node| {
            if node.kind() == "block" {
                body = Some(node);
                WalkControl::Break
            } else {
                WalkControl::Continue
            }
        },
    );

    let cancellation = CancellationToken::cancel_after_checks_for_test(2);
    assert_eq!(
        body_contains_free_this(body.expect("method body"), &cancellation),
        Err(LoweringCancelled)
    );
}

fn value_text<'s>(procedure: &ProcedureSemantics, source: &'s str, value: ValueId) -> &'s str {
    mapping_text(procedure, source, procedure.values()[value.index()].source)
}

fn value_kind(procedure: &ProcedureSemantics, value: ValueId) -> SemanticValueKind {
    procedure.values()[value.index()].kind.clone()
}

/// The normalized shape of one guard, with its constant resolved to the
/// published value kind.
#[derive(Debug, PartialEq)]
enum Shape {
    Integer(IntegerComparison, SemanticValueKind),
    Float(IntegerComparison, SemanticValueKind),
    Equality(bool, SemanticValueKind),
    Nan(bool),
    Constant(bool),
    Opaque,
}

/// The one guard recorded for `condition`, and its subject's spelling.
fn guard_shape<'s>(
    procedure: &ProcedureSemantics,
    source: &'s str,
    condition: &str,
) -> (Shape, Option<&'s str>) {
    let guards = procedure
        .guard_facts()
        .iter()
        .filter(|guard| mapping_text(procedure, source, guard.source) == condition)
        .collect::<Vec<_>>();
    let [guard] = guards[..] else {
        panic!("expected one guard for {condition}: {guards:?}");
    };
    let shape = match guard.predicate {
        GuardPredicate::OrderedIntegerComparison { relation, constant } => {
            Shape::Integer(relation, value_kind(procedure, constant))
        }
        GuardPredicate::OrderedFloatComparison { relation, constant } => {
            Shape::Float(relation, value_kind(procedure, constant))
        }
        GuardPredicate::ConstantEquality { negated, constant } => {
            Shape::Equality(negated, value_kind(procedure, constant))
        }
        GuardPredicate::NanComparison { nan_on_true } => Shape::Nan(nan_on_true),
        GuardPredicate::ConstantBoolean { value } => Shape::Constant(value),
        GuardPredicate::Opaque { .. } => Shape::Opaque,
        ref other => panic!("unexpected guard for {condition}: {other:?}"),
    };
    let subject = match shape {
        Shape::Opaque | Shape::Constant(_) => None,
        _ => guard
            .subject
            .map(|subject| value_text(procedure, source, subject)),
    };
    (shape, subject)
}

/// The control-edge kind of the arm on which `condition`'s predicate holds.
fn true_arm_kind(procedure: &ProcedureSemantics, source: &str, condition: &str) -> ControlEdgeKind {
    let guard = procedure
        .guard_facts()
        .iter()
        .find(|guard| mapping_text(procedure, source, guard.source) == condition)
        .unwrap_or_else(|| panic!("no guard for {condition}"));
    procedure
        .control_edge(guard.true_edge.expect("true arm"))
        .expect("guard arm edge")
        .kind
}

#[test]
fn primitive_integral_comparisons_publish_typed_integer_guards() {
    use IntegerComparison::*;
    use SemanticValueKind::{SignedInteger, UnsignedInteger};
    let source = r#"class Fixture {
  int count;
  void run(int x, long y, byte b, char c, Integer boxed, int[] values) {
    var inferred = 1;
    if (x < -1L) {}
    if (5 >= x) {}
    if (!(x < 3)) {}
    if (y > 0x7FFFFFFFFFFFFFFFL) {}
    if (x <= 0xFFFFFFFF) {}
    if (b == 0xF) {}
    if (c != 65) {}
    if (y == -9223372036854775808L) {}
    if (x < 1.5) {}
    if (x == 1.5) {}
    if (boxed < 5) {}
    if (inferred < 5) {}
    if (count < 5) {}
    if (values.length < 5) {}
    if (x < x) {}
    if (x <= x) {}
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    let guard = |condition| guard_shape(run, source, condition);
    assert_eq!(
        guard("x < -1L"),
        (Shape::Integer(LessThan, SignedInteger(-1)), Some("x"))
    );
    assert_eq!(
        guard("5 >= x"),
        (
            Shape::Integer(LessThanOrEqual, UnsignedInteger(5)),
            Some("x")
        )
    );
    assert_eq!(
        guard("!(x < 3)"),
        (
            Shape::Integer(GreaterThanOrEqual, UnsignedInteger(3)),
            Some("x")
        )
    );
    assert_eq!(
        guard("y > 0x7FFFFFFFFFFFFFFFL"),
        (
            Shape::Integer(GreaterThan, UnsignedInteger(i64::MAX as u128)),
            Some("y")
        )
    );
    assert_eq!(
        guard("x <= 0xFFFFFFFF"),
        (
            Shape::Integer(LessThanOrEqual, SignedInteger(-1)),
            Some("x")
        )
    );
    assert_eq!(
        guard("b == 0xF"),
        (Shape::Equality(false, UnsignedInteger(15)), Some("b"))
    );
    assert_eq!(
        guard("c != 65"),
        (Shape::Equality(true, UnsignedInteger(65)), Some("c"))
    );
    assert_eq!(
        guard("y == -9223372036854775808L"),
        (
            Shape::Equality(false, SignedInteger(i128::from(i64::MIN))),
            Some("y")
        )
    );
    // A floating literal promotes the integral subject: no integer guard,
    // and equality keeps an unrepresented constant.
    assert_eq!(guard("x < 1.5"), (Shape::Opaque, None));
    assert_eq!(
        guard("x == 1.5"),
        (
            Shape::Equality(false, SemanticValueKind::Constant),
            Some("x")
        )
    );
    // An ordering unboxes a boxed subject to its primitive type; a null one
    // throws before the guard decides.
    assert_eq!(
        guard("boxed < 5"),
        (Shape::Integer(LessThan, UnsignedInteger(5)), Some("boxed"))
    );
    // Field and array-length subjects stay open. A `var` local initialized
    // with a literal is an effectively final constant (#13763), so it folds.
    for condition in ["count < 5", "values.length < 5"] {
        assert_eq!(guard(condition), (Shape::Opaque, None), "{condition}");
    }
    assert_eq!(guard("inferred < 5"), (Shape::Constant(true), None));
    assert_eq!(guard("x < x"), (Shape::Constant(false), None));
    assert_eq!(guard("x <= x"), (Shape::Constant(true), None));
}

#[test]
fn primitive_floating_comparisons_publish_float_and_nan_guards() {
    use IntegerComparison::*;
    let source = r#"class Fixture {
  void run(double d, float f, Double boxed, double[] values) {
    if (d < 0.5) {}
    if (2 < d) {}
    if (f <= 0.1f) {}
    if (f < 16777216) {}
    if (f < 16777217) {}
    if (d < 16777217) {}
    if (d < 9007199254740993L) {}
    if (!(d < 1.0)) {}
    if (d == 1.5) {}
    if (f != 3) {}
    if (d != d) {}
    if (d == d) {}
    if (!(f <= f)) {}
    if (d >= d) {}
    if (d < d) {}
    if (boxed == boxed) {}
    if (boxed < 1.0) {}
    if (boxed <= boxed) {}
    if (values[0] < 1.0) {}
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    let guard = |condition| guard_shape(run, source, condition);
    assert_eq!(
        guard("d < 0.5"),
        (Shape::Float(LessThan, floating(0.5)), Some("d"))
    );
    assert_eq!(
        guard("2 < d"),
        (Shape::Float(GreaterThan, floating(2.0)), Some("d"))
    );
    assert_eq!(
        guard("f <= 0.1f"),
        (
            Shape::Float(LessThanOrEqual, floating(f64::from(0.1_f32))),
            Some("f")
        )
    );
    assert_eq!(
        guard("f < 16777216"),
        (Shape::Float(LessThan, floating(16_777_216.0)), Some("f"))
    );
    // `float` promotion would round 2^24 + 1; `double` holds it exactly but
    // not 2^53 + 1.
    assert_eq!(guard("f < 16777217"), (Shape::Opaque, None));
    assert_eq!(
        guard("d < 16777217"),
        (Shape::Float(LessThan, floating(16_777_217.0)), Some("d"))
    );
    assert_eq!(guard("d < 9007199254740993L"), (Shape::Opaque, None));
    // NaN fails both `d < 1.0` and `d >= 1.0`, so the negation keeps the
    // un-negated predicate on swapped arms: it holds on the false successor.
    assert_eq!(
        guard("!(d < 1.0)"),
        (Shape::Float(LessThan, floating(1.0)), Some("d"))
    );
    assert_eq!(
        true_arm_kind(run, source, "!(d < 1.0)"),
        ControlEdgeKind::ConditionalFalse
    );
    assert_eq!(
        true_arm_kind(run, source, "d < 0.5"),
        ControlEdgeKind::ConditionalTrue
    );
    assert_eq!(
        guard("d == 1.5"),
        (Shape::Equality(false, floating(1.5)), Some("d"))
    );
    assert_eq!(
        guard("f != 3"),
        (Shape::Equality(true, floating(3.0)), Some("f"))
    );
    assert_eq!(guard("d != d"), (Shape::Nan(true), Some("d")));
    assert_eq!(guard("d == d"), (Shape::Nan(false), Some("d")));
    assert_eq!(guard("!(f <= f)"), (Shape::Nan(true), Some("f")));
    assert_eq!(guard("d >= d"), (Shape::Nan(false), Some("d")));
    assert_eq!(guard("d < d"), (Shape::Constant(false), None));
    // A boxed value compares by reference identity under `==` and unboxes
    // under an ordering, where a null one throws before the guard decides.
    assert_eq!(guard("boxed == boxed"), (Shape::Constant(true), None));
    assert_eq!(
        guard("boxed < 1.0"),
        (Shape::Float(LessThan, floating(1.0)), Some("boxed"))
    );
    assert_eq!(guard("boxed <= boxed"), (Shape::Nan(false), Some("boxed")));
    assert_eq!(guard("values[0] < 1.0"), (Shape::Opaque, None));
}

#[test]
#[hardwon("#2363: qualified external Java calls lost their owner type prefix")]
fn type_name_prefix_recognizes_qualified_stdlib_types() {
    assert_eq!(java_type_name_prefix_len(&["java", "net", "URLDecoder"]), 3);
    assert_eq!(
        java_type_name_prefix_len(&["java", "net", "URLDecoder", "SOME_CONST"]),
        3
    );
    assert_eq!(java_type_name_prefix_len(&["inheritedField", "nested"]), 0);
    assert_eq!(java_type_name_prefix_len(&["Outer", "Inner"]), 2);
}

/// Every value flow of `kind` in `procedure`, as the spelling of its source and
/// its target.
fn value_flows(
    procedure: &ProcedureSemantics,
    source: &str,
    kind: ValueFlowKind,
) -> Vec<(String, String)> {
    procedure
        .points()
        .iter()
        .flat_map(|point| point.events.iter())
        .filter_map(|event| match event.effect {
            SemanticEffect::ValueFlow {
                kind: flow,
                source: from,
                target: to,
            } if flow == kind => Some((
                value_text(procedure, source, from).to_owned(),
                value_text(procedure, source, to).to_owned(),
            )),
            _ => None,
        })
        .collect()
}

/// Whether `procedure` publishes a flow of `kind` from `from` to `to`.
fn has_flow(
    procedure: &ProcedureSemantics,
    source: &str,
    kind: ValueFlowKind,
    from: &str,
    to: &str,
) -> bool {
    value_flows(procedure, source, kind)
        .iter()
        .any(|(candidate_from, candidate_to)| candidate_from == from && candidate_to == to)
}

/// Whether the assignment `to = from` is published, the identity transfer of a
/// value that passes through unchanged.
fn has_assignment(procedure: &ProcedureSemantics, source: &str, from: &str, to: &str) -> bool {
    procedure
        .points()
        .iter()
        .flat_map(|point| point.events.iter())
        .any(|event| match event.effect {
            SemanticEffect::Assignment { target, value } => {
                value_text(procedure, source, value) == from
                    && value_text(procedure, source, target) == to
            }
            _ => false,
        })
}

#[test]
#[hardwon(
    "#6523: a narrowing or unboxing cast dropped its operand's flow, and a cast publishes only after its check"
)]
fn casts_derive_their_result_from_the_operand_after_the_check() {
    let source = r#"class Fixture {
  void run(Object value, int wide, int small, Integer boxed) {
    Object reference = (String) value;
    byte narrow = (byte) wide;
    int unboxed = (int) boxed;
    long widened = (long) small;
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    // A reference cast, a narrowing and an unboxing derive a result from the
    // operand: a language-defined flow, never an identity transfer.
    for (operand, result) in [
        ("value", "(String) value"),
        ("wide", "(byte) wide"),
        ("boxed", "(int) boxed"),
    ] {
        assert!(
            has_flow(run, source, ValueFlowKind::LanguageDefined, operand, result),
            "{result} must derive from {operand}"
        );
        assert!(
            !has_flow(run, source, ValueFlowKind::Local, operand, result),
            "{result} is not a local copy of {operand}"
        );
        assert!(
            !has_assignment(run, source, operand, result),
            "{result} is not an assignment from {operand}"
        );
    }
    // A widening cast of a primitive binding still copies it exactly.
    assert!(has_flow(
        run,
        source,
        ValueFlowKind::Local,
        "small",
        "(long) small"
    ));
    // The result is published after the check: the point that holds the flow
    // has no exceptional successor, and its only predecessor, the check, does.
    let flow_point = run
        .points()
        .iter()
        .find(|point| {
            point.events.iter().any(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source: from,
                        target: to,
                    } if value_text(run, source, from) == "boxed"
                        && value_text(run, source, to) == "(int) boxed"
                )
            })
        })
        .expect("the unboxing flow has a point");
    assert!(
        run.successor_edges(flow_point.id)
            .all(|(_, edge)| edge.kind != ControlEdgeKind::Exceptional),
        "the flow must not sit on the point that can throw"
    );
    let checks = run
        .predecessor_edges(flow_point.id)
        .map(|(_, edge)| edge.source_point)
        .collect::<Vec<_>>();
    let [check] = checks[..] else {
        panic!("the flow point has exactly one predecessor: {checks:?}");
    };
    assert!(
        run.successor_edges(check)
            .any(|(_, edge)| edge.kind == ControlEdgeKind::Exceptional),
        "the check carries the unboxing NullPointerException edge"
    );
    assert!(run.gaps().is_empty(), "{:?}", run.gaps());
}

#[test]
#[hardwon("#17532: short-circuit boolean results inherited operand taint")]
fn short_circuit_results_do_not_take_operand_flows() {
    let source = r#"class Fixture {
  void run(boolean first, boolean second, boolean third) {
    boolean pair = first && second;
    boolean chain = (first && second) || third;
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    for result in ["first && second", "(first && second) || third"] {
        for operand in ["first", "second", "third"] {
            assert!(!has_flow(
                run,
                source,
                ValueFlowKind::LanguageDefined,
                operand,
                result
            ));
        }
    }
    assert!(
        run.control_edges()
            .iter()
            .any(|edge| edge.kind == ControlEdgeKind::ConditionalTrue)
    );
    assert!(
        run.control_edges()
            .iter()
            .any(|edge| edge.kind == ControlEdgeKind::ConditionalFalse)
    );
}

#[test]
#[hardwon("#6523: a switch expression's rules and yields had no flow into the switch value")]
fn switch_rules_and_yields_feed_the_value_of_their_own_switch() {
    let source = r#"class Fixture {
  Object run(int selector, Object first, Object second, Object third) {
    return switch (selector) {
      case 0 -> first;
      case 1 -> {
        yield second;
      }
      default -> {
        Object inner = switch (selector) {
          case 5 -> third;
          default -> "other";
        };
        yield inner;
      }
    };
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    let local = value_flows(run, source, ValueFlowKind::Local);
    let into = |target_prefix: &str, from: &str| {
        local
            .iter()
            .filter(|(candidate, target)| candidate == from && target.starts_with(target_prefix))
            .map(|(_, target)| target.clone())
            .collect::<Vec<_>>()
    };
    let outer_first = into("switch (selector) {\n      case 0", "first");
    let outer_second = into("switch (selector) {\n      case 0", "second");
    let outer_inner = into("switch (selector) {\n      case 0", "inner");
    assert_eq!(outer_first.len(), 1, "{local:?}");
    assert_eq!(outer_second.len(), 1, "{local:?}");
    assert_eq!(outer_inner.len(), 1, "{local:?}");
    // The nested switch's own rule feeds the nested switch, and its `yield`
    // inside the outer rule feeds the outer one.
    let inner_third = into("switch (selector) {\n          case 5", "third");
    assert_eq!(inner_third.len(), 1, "{local:?}");
    assert!(into("switch (selector) {\n          case 5", "inner").is_empty());
    assert!(into("switch (selector) {\n      case 0", "third").is_empty());
}

#[test]
#[hardwon("#6523: a switch block that always yields still reported a missing yield")]
fn missing_yield_gap_remains_only_when_a_rule_or_group_can_fall_off_its_end() {
    let source = r#"class Fixture {
  Object yieldsInRules(int selector, boolean flag, Object first) {
    return switch (selector) {
      case 0 -> {
        yield first;
      }
      case 1 -> {
        if (flag) {
          yield first;
        } else {
          throw new IllegalStateException();
        }
      }
      case 2 -> {
        try {
          yield first;
        } finally {
          flag = true;
        }
      }
      default -> first;
    };
  }

  Object yieldsInGroups(int selector, Object first) {
    return switch (selector) {
      case 0:
        yield first;
      default:
        throw new IllegalStateException();
    };
  }

  Object fallsOffTheEnd(int selector, boolean flag, Object first) {
    return switch (selector) {
      case 0 -> {
        if (flag) {
          yield first;
        }
      }
      case 1 -> {
        try {
          yield first;
        } catch (RuntimeException failure) {
          flag = true;
        }
      }
      default -> first;
    };
  }
}
"#;
    let artifact = java_semantics(source);
    let missing_yield = |name: &str| {
        method(&artifact, name)
            .gaps()
            .iter()
            .filter(|gap| gap.detail.contains("without a represented yield"))
            .count()
    };
    assert_eq!(missing_yield("yieldsInRules"), 0);
    assert_eq!(missing_yield("yieldsInGroups"), 0);
    assert_eq!(
        missing_yield("fallsOffTheEnd"),
        2,
        "an `if` without `else` and a `catch` that completes normally both fall off the end"
    );
}

#[test]
#[hardwon("#7369: instanceof visible pattern values need source flows")]
fn instanceof_establishes_visible_pattern_bindings_without_result_flow() {
    let source = r#"class Fixture {
  void run(Object value) {
    boolean plain = value instanceof String;
    boolean matched = value instanceof String text;
    if (value instanceof String shown) {
      use(shown);
    }
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    for result in [
        "value instanceof String",
        "value instanceof String text",
        "value instanceof String shown",
    ] {
        assert!(!has_flow(
            run,
            source,
            ValueFlowKind::LanguageDefined,
            "value",
            result
        ));
    }
    assert!(has_flow(
        run,
        source,
        ValueFlowKind::Local,
        "value",
        "shown"
    ));
    assert!(
        run.gaps()
            .iter()
            .all(|gap| gap.capability != SemanticCapability::Values),
        "simple successful patterns now establish their values: {:?}",
        run.gaps()
    );
}

#[test]
#[hardwon("#6523: array creation had no allocation and an array initializer no element stores")]
fn array_creation_allocates_and_an_initializer_stores_its_elements() {
    let source = r#"class Fixture {
  void run(int count, Object first, Object second) {
    int[] sized = new int[count];
    Object[] listed = new Object[] { first, second };
    Object read = listed[1];
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    let allocated = run
        .allocations()
        .iter()
        .map(|allocation| value_text(run, source, allocation.result))
        .collect::<Vec<_>>();
    assert_eq!(
        allocated,
        ["new int[count]", "{ first, second }"],
        "the sized array and the initializer's array are the two allocations"
    );
    assert!(
        run.allocations()
            .iter()
            .all(|allocation| allocation.kind == AllocationKind::Array)
    );
    // The length derives from the dimension expression.
    assert!(has_flow(
        run,
        source,
        ValueFlowKind::LanguageDefined,
        "count",
        "new int[count]"
    ));
    // `new T[] { ... }` is the array its initializer builds.
    assert!(has_flow(
        run,
        source,
        ValueFlowKind::Local,
        "{ first, second }",
        "new Object[] { first, second }"
    ));
    // Each element is stored at its own position of the fresh array, and the
    // constant-index read of position 1 names the location that stored `second`.
    let index_of = |location: MemoryLocationId| match run
        .memory_location(location)
        .expect("location row")
        .kind
    {
        MemoryLocationKind::Index { base, index, .. } => (base, index.expect("element index")),
        ref other => panic!("not an indexed location: {other:?}"),
    };
    let stores = run
        .points()
        .iter()
        .flat_map(|point| point.events.iter())
        .filter_map(|event| match event.effect {
            SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Index,
                location,
                value,
            } => Some((value_text(run, source, value), index_of(location))),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [
        (first_text, (first_base, first_index)),
        (second_text, (second_base, second_index)),
    ] = stores[..]
    else {
        panic!("expected one store per initializer element: {stores:?}");
    };
    assert_eq!((first_text, second_text), ("first", "second"));
    assert_eq!(value_text(run, source, first_base), "{ first, second }");
    assert_eq!(first_base, second_base);
    assert_ne!(first_index, second_index);
    let read_index = run
        .points()
        .iter()
        .flat_map(|point| point.events.iter())
        .find_map(|event| match event.effect {
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Index,
                location,
                ..
            } => Some(index_of(location).1),
            _ => None,
        })
        .expect("the constant-index read");
    assert_eq!(read_index, second_index);
    assert!(run.gaps().is_empty(), "{:?}", run.gaps());
}

#[test]
#[hardwon(
    "#6523: a nested array initializer stored as a bare allocation lost its elements on read"
)]
fn nested_array_initializer_is_stored_through_an_identity_transfer() {
    let source = r#"class Fixture {
  void run(Object first) {
    Object[][] grid = { { first } };
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    // The nested initializer is an implicit array creation (JLS 10.6): the
    // outer array stores the creation's result, which is the nested array
    // through an identity transfer. Stored as the bare allocation, a read
    // through both positions finds nothing.
    assert!(has_flow(
        run,
        source,
        ValueFlowKind::Local,
        "{ first }",
        "{ { first } }"
    ));
    assert!(has_assignment(run, source, "{ first }", "{ { first } }"));
    assert!(run.gaps().is_empty(), "{:?}", run.gaps());
}

#[test]
#[hardwon("#6523: an oversized array initializer must not give one procedure unbounded locations")]
fn array_initializer_past_the_element_cap_stores_the_cap_and_leaves_a_write_gap() {
    let elements = (0..1030)
        .map(|index| format!("\"e{index}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let source = format!(
        "class Fixture {{\n  void run() {{\n    String[] table = {{ {elements} }};\n  }}\n}}\n"
    );
    let artifact = java_semantics(&source);
    let run = method(&artifact, "run");
    let stores = run
        .points()
        .iter()
        .flat_map(|point| point.events.iter())
        .filter(|event| {
            matches!(
                event.effect,
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Index,
                    ..
                }
            )
        })
        .count();
    assert_eq!(stores, 1024);
    let [gap] = run.gaps() else {
        panic!("expected exactly the residual write gap: {:?}", run.gaps());
    };
    assert_eq!(gap.capability, SemanticCapability::IndexMemory);
    assert_eq!(
        gap.impacts,
        SemanticGapImpacts::single(SemanticGapImpact::HeapWrite)
    );
}

#[test]
#[hardwon("#6523: a string template had no joined result, no processor call and no gap")]
fn string_template_joins_its_embedded_expressions_and_leaves_a_call_gap() {
    let source = r#"class Fixture {
  void run(Object value) {
    String text = STR."k=\{value}";
  }
}
"#;
    let artifact = java_semantics(source);
    let run = method(&artifact, "run");
    let template = "STR.\"k=\\{value}\"";
    let fragment = "\"k=\\{value}\"";
    let embedded = "\\{value}";
    assert!(has_flow(
        run,
        source,
        ValueFlowKind::LanguageDefined,
        "value",
        embedded
    ));
    assert!(has_flow(
        run,
        source,
        ValueFlowKind::LanguageDefined,
        embedded,
        fragment
    ));
    assert!(has_flow(
        run,
        source,
        ValueFlowKind::LanguageDefined,
        fragment,
        template
    ));
    let [gap] = run.gaps() else {
        panic!("expected exactly the processor-call gap: {:?}", run.gaps());
    };
    assert_eq!(gap.capability, SemanticCapability::Calls);
    let SemanticGapSubject::Value(subject) = gap.subject else {
        panic!("the gap names the template result: {gap:?}");
    };
    assert_eq!(value_text(run, source, subject), template);
}

#[test]
#[hardwon(
    "#11165: normal and exceptional try-with-resources implicit closes shared occurrence 0 on one resource"
)]
fn implicit_resource_closes_have_distinct_locators_per_completion_route_and_share_span_and_receiver()
 {
    let source = r#"class Fixture {
  static AutoCloseable firstOpen() throws Exception { return null; }
  static AutoCloseable secondOpen() throws Exception { return null; }
  static void mayThrow() throws Exception {}

  static void singleResourceRoutes(boolean early) throws Exception {
    try (AutoCloseable resource = firstOpen()) {
      mayThrow();
      if (early) {
        return;
      }
    }
  }

  static void multiResourceReverseOrder(AutoCloseable existing) throws Exception {
    try (
      existing;
      AutoCloseable first = firstOpen();
      AutoCloseable second = secondOpen()
    ) {
      mayThrow();
    }
  }
}
"#;
    let artifact = java_semantics(source);

    let single = method(&artifact, "singleResourceRoutes");
    let acquired = single
        .call_sites()
        .iter()
        .find(|call| mapping_text(single, source, call.source) == "firstOpen()")
        .and_then(|call| call.result)
        .expect("resource initializer call result");
    let closes = single
        .call_sites()
        .iter()
        .filter(|call| {
            call.member_selection
                .as_ref()
                .is_some_and(|selection| selection.member.as_ref() == "close")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        closes.len(),
        3,
        "normal fallthrough, return, and exceptional exit each emit one implicit close: {closes:?}"
    );
    let expected_resource_text = "AutoCloseable resource = firstOpen()";
    let expected_span = single
        .source_mapping(closes[0].source)
        .expect("first close mapping")
        .locator
        .anchor()
        .span();
    assert_eq!(
        &source[expected_span.start_byte() as usize..expected_span.end_byte() as usize],
        expected_resource_text
    );
    let mut locators = HashSet::default();
    let mut points = HashSet::default();
    let mut occurrences = Vec::new();
    for close in &closes {
        let mapping = single
            .source_mapping(close.source)
            .expect("implicit close source mapping");
        assert_eq!(mapping.kind, SourceMappingKind::Exact);
        assert_eq!(mapping.locator.anchor().span(), expected_span);
        assert_eq!(
            mapping_text(single, source, close.source),
            expected_resource_text
        );
        assert_eq!(close.receiver, Some(acquired));
        assert!(
            locators.insert(mapping.locator.clone()),
            "duplicate implicit close locator: {:?}",
            mapping.locator
        );
        assert!(
            points.insert(close.point),
            "duplicate implicit close invoke point: {:?}",
            close.point
        );
        occurrences.push(mapping.locator.anchor().occurrence());
    }
    occurrences.sort_unstable();
    // Occurrence 0 on the resource span is the resource variable's own
    // assignment point; the three closes follow it.
    assert_eq!(occurrences, [1, 2, 3]);

    let multi = method(&artifact, "multiResourceReverseOrder");
    let first_value = multi
        .call_sites()
        .iter()
        .find(|call| mapping_text(multi, source, call.source) == "firstOpen()")
        .and_then(|call| call.result)
        .expect("first resource value");
    let second_value = multi
        .call_sites()
        .iter()
        .find(|call| mapping_text(multi, source, call.source) == "secondOpen()")
        .and_then(|call| call.result)
        .expect("second resource value");
    let multi_closes = multi
        .call_sites()
        .iter()
        .filter(|call| {
            call.member_selection
                .as_ref()
                .is_some_and(|selection| selection.member.as_ref() == "close")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        multi_closes.len(),
        6,
        "three resources across normal and exceptional body completions emit six closes"
    );
    let by_point = multi_closes
        .iter()
        .copied()
        .map(|call| (call.point, call))
        .collect::<HashMap<_, _>>();
    let mut all_locators = HashSet::default();
    for call in &multi_closes {
        let mapping = multi
            .source_mapping(call.source)
            .expect("multi-resource close mapping");
        assert_eq!(mapping.kind, SourceMappingKind::Exact);
        assert!(
            all_locators.insert(mapping.locator.clone()),
            "duplicate multi-resource implicit close locator: {:?}",
            mapping.locator
        );
    }
    let existing_receivers = multi_closes
        .iter()
        .filter(|call| mapping_text(multi, source, call.source) == "existing")
        .filter_map(|call| call.receiver)
        .collect::<Vec<_>>();
    assert_eq!(existing_receivers.len(), 2);
    assert_eq!(existing_receivers[0], existing_receivers[1]);
    let existing_value = existing_receivers[0];

    let second_closes = multi_closes
        .iter()
        .copied()
        .filter(|call| {
            mapping_text(multi, source, call.source) == "AutoCloseable second = secondOpen()"
        })
        .collect::<Vec<_>>();
    assert_eq!(second_closes.len(), 2);
    // Each resource owns a nested cleanup region, so on every route a close
    // resumes the next region's close through a cleanup edge.
    let next_close = |continuation: ControlContinuation| {
        let edges = multi
            .control_edges()
            .iter()
            .filter(|edge| ControlContinuation::Target(edge.source_point) == continuation)
            .collect::<Vec<_>>();
        let [edge] = edges.as_slice() else {
            panic!("a close continues to exactly one point: {edges:?}");
        };
        (edge.kind, edge.target_point)
    };
    for head in second_closes {
        assert_eq!(head.receiver, Some(second_value));
        let (kind, next_point) = next_close(head.normal_continuation);
        assert_eq!(kind, ControlEdgeKind::Cleanup);
        let second_step = by_point
            .get(&next_point)
            .expect("first resource close invoke point");
        assert_eq!(
            mapping_text(multi, source, second_step.source),
            "AutoCloseable first = firstOpen()"
        );
        assert_eq!(second_step.receiver, Some(first_value));
        let (third_kind, third_point) = next_close(second_step.normal_continuation);
        assert_eq!(third_kind, ControlEdgeKind::Cleanup);
        let third_step = by_point
            .get(&third_point)
            .expect("existing resource close invoke point");
        assert_eq!(mapping_text(multi, source, third_step.source), "existing");
        assert_eq!(third_step.receiver, Some(existing_value));
    }

    // JLS 14.20.3.1: when a later initializer throws, Java closes the
    // resources already initialized, in reverse order, and never the resource
    // whose initializer failed.
    let reached_closes = |call_text: &str| {
        let call = multi
            .call_sites()
            .iter()
            .find(|call| mapping_text(multi, source, call.source) == call_text)
            .expect("resource initializer call");
        let ControlContinuation::Target(start) = call.exceptional_continuation else {
            panic!("an initializer call can throw: {call:?}");
        };
        let mut reached = Vec::new();
        let mut seen = HashSet::default();
        let mut pending = vec![start];
        while let Some(point) = pending.pop() {
            if !seen.insert(point) {
                continue;
            }
            if let Some(close) = by_point.get(&point) {
                reached.push(mapping_text(multi, source, close.source));
            }
            pending.extend(
                multi
                    .control_edges()
                    .iter()
                    .filter(|edge| edge.source_point == point)
                    .map(|edge| edge.target_point),
            );
        }
        reached.sort_unstable();
        reached.dedup();
        reached
    };
    assert_eq!(reached_closes("firstOpen()"), ["existing"]);
    assert_eq!(
        reached_closes("secondOpen()"),
        ["AutoCloseable first = firstOpen()", "existing"]
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#20286: Java formal-parameter emission ignored cancellation")]
fn formal_parameter_emission_honors_cancellation() {
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource,
    };
    use std::sync::Arc;
    let params = (0..20)
        .map(|i| format!("int p{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let source: Arc<str> = format!("class C {{ static void f({params}) {{}} }}").into();
    let file = ProjectFile::new(std::env::temp_dir(), "C.java");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_java::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source.as_ref(), None).unwrap();
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        brokk_bifrost_core::text_utils::compute_line_starts(&source),
        LanguageDialect::for_path(Language::Java, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    let lower = |token: &CancellationToken| {
        JavaSemanticLowerer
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
