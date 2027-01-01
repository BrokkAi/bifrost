use super::*;

use brokk_bifrost_core::analyzer::model::LanguageDialect;
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSourceOrigin, PreparedSyntaxSource};
use brokk_bifrost_core::text_utils::compute_line_starts;
use brokk_bifrost_test_macros::hardwon;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::semantic::{ProcedureHandle, ValueId};
use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::model::ProjectFile;

fn lower(source: &str) -> Vec<ProcedureSemanticsParts> {
    lower_files(&[("C.kt", source)], "C.kt")
}

fn lower_files(files: &[(&str, &str)], target: &str) -> Vec<ProcedureSemanticsParts> {
    let mut builder = crate::inline_project::InlineTestProject::with_language(Language::Kotlin);
    for (path, source) in files {
        builder = builder.file(*path, *source);
    }
    let fixture = builder.build();
    let file = fixture.file(target);
    let source: Arc<str> = files
        .iter()
        .find_map(|(path, source)| (*path == target).then_some(*source))
        .expect("target source is in the fixture")
        .into();
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .expect("Kotlin grammar loads");
    let tree = parser
        .parse(source.as_ref(), None)
        .expect("Kotlin source parses");
    let prepared = PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::clone(&source)),
        tree,
        compute_line_starts(&source),
        LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
        PreparedSourceOrigin::Disk,
    );
    match KotlinSemanticLowerer
        .lower(
            &file,
            &prepared,
            &SemanticBudget::default(),
            &CancellationToken::default(),
            &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
        )
        .expect("Kotlin lowering succeeds")
    {
        SemanticOutcome::Complete { value, .. } => value,
        other => panic!("Kotlin lowering must complete: {other:?}"),
    }
}

fn procedure<'a>(parts: &'a [ProcedureSemanticsParts], name: &str) -> &'a ProcedureSemanticsParts {
    parts
        .iter()
        .find(|part| part.locator.declaration().last_segment_name() == Some(name))
        .unwrap_or_else(|| panic!("missing procedure {name}: {parts:#?}"))
}

fn mapped_text<'a>(
    part: &ProcedureSemanticsParts,
    source: &'a str,
    mapping: SourceMappingId,
) -> &'a str {
    let span = part.source_mappings[mapping.index()]
        .locator
        .anchor()
        .span();
    let start = span.start().byte_offset() as usize;
    let end = span.end().byte_offset() as usize;
    source.get(start..end).unwrap_or("")
}

fn call_point(part: &ProcedureSemanticsParts, source: &str, name: &str) -> ProgramPointId {
    part.call_sites
        .iter()
        .find(|call| {
            let text = mapped_text(part, source, call.source).trim_start();
            text == name || text.starts_with(format!("{name}(").as_str())
        })
        .map(|call| call.point)
        .unwrap_or_else(|| panic!("missing {name} call site: {part:#?}"))
}

fn can_reach(
    part: &ProcedureSemanticsParts,
    start: ProgramPointId,
    target: ProgramPointId,
) -> bool {
    let mut pending = vec![start];
    let mut visited = std::collections::HashSet::new();
    while let Some(point) = pending.pop() {
        if point == target {
            return true;
        }
        if !visited.insert(point) {
            continue;
        }
        pending.extend(
            part.control_edges
                .iter()
                .filter(|edge| edge.source_point == point)
                .map(|edge| edge.target_point),
        );
    }
    false
}

fn assert_constant_branch(
    part: &ProcedureSemanticsParts,
    source: &str,
    expected: bool,
    sink_reachable: bool,
) {
    let [guard] = part.guard_facts.as_slice() else {
        panic!("expected one guard: {:#?}", part.guard_facts);
    };
    assert_eq!(
        guard.predicate,
        GuardPredicate::ConstantBoolean { value: expected }
    );
    let selected = if expected {
        guard.true_arm.expect("true branch is selected")
    } else {
        guard.false_arm.expect("false branch is selected")
    };
    let omitted = if expected {
        guard.false_arm
    } else {
        guard.true_arm
    };
    assert!(omitted.is_none(), "unselected arm remains: {guard:#?}");
    let edges = part
        .control_edges
        .iter()
        .filter(|edge| {
            edge.source_point == guard.point
                && matches!(
                    edge.kind,
                    ControlEdgeKind::ConditionalTrue | ControlEdgeKind::ConditionalFalse
                )
        })
        .collect::<Vec<_>>();
    let [edge] = edges.as_slice() else {
        panic!("expected one conditional edge: {edges:#?}");
    };
    assert_eq!(edge.target_point, selected.target_point);
    assert_eq!(edge.kind, selected.kind);

    let sink = call_point(part, source, "sink");
    assert_eq!(can_reach(part, selected.target_point, sink), sink_reachable);
}

fn assert_unknown_guard(part: &ProcedureSemanticsParts) -> (GuardArm, GuardArm) {
    let [guard] = part.guard_facts.as_slice() else {
        panic!("expected one guard: {:#?}", part.guard_facts);
    };
    assert!(
        !matches!(guard.predicate, GuardPredicate::ConstantBoolean { .. }),
        "unknown condition was marked constant: {guard:#?}"
    );
    let true_arm = guard.true_arm.expect("unknown true arm is retained");
    let false_arm = guard.false_arm.expect("unknown false arm is retained");
    assert_ne!(true_arm.target_point, false_arm.target_point);
    for arm in [true_arm, false_arm] {
        assert!(part.control_edges.iter().any(|edge| {
            edge.source_point == guard.point
                && edge.target_point == arm.target_point
                && edge.kind == arm.kind
        }));
    }
    (true_arm, false_arm)
}

fn assert_unknown_branch(part: &ProcedureSemanticsParts, source: &str, sink_on_true: bool) {
    let (true_arm, false_arm) = assert_unknown_guard(part);
    let sink = call_point(part, source, "sink");
    let sink_arm = if sink_on_true { true_arm } else { false_arm };
    let other_arm = if sink_on_true { false_arm } else { true_arm };
    assert!(can_reach(part, sink_arm.target_point, sink));
    assert!(!can_reach(part, other_arm.target_point, sink));
}

fn assert_issue_witness(part: &ProcedureSemanticsParts, source: &str, condition_value: bool) {
    let [guard] = part.guard_facts.as_slice() else {
        panic!("expected one guard: {:#?}", part.guard_facts);
    };
    assert_eq!(
        guard.predicate,
        GuardPredicate::ConstantBoolean {
            value: condition_value
        }
    );
    let selected = if condition_value {
        guard.true_arm.expect("true branch is selected")
    } else {
        guard.false_arm.expect("false branch is selected")
    };
    let omitted = if condition_value {
        guard.false_arm
    } else {
        guard.true_arm
    };
    assert!(omitted.is_none(), "unselected arm remains: {guard:#?}");
    let conditional_edges = part
        .control_edges
        .iter()
        .filter(|edge| {
            edge.source_point == guard.point
                && matches!(
                    edge.kind,
                    ControlEdgeKind::ConditionalTrue | ControlEdgeKind::ConditionalFalse
                )
        })
        .collect::<Vec<_>>();
    let [edge] = conditional_edges.as_slice() else {
        panic!("expected one conditional edge: {conditional_edges:#?}");
    };
    assert_eq!(edge.target_point, selected.target_point);
    assert_eq!(edge.kind, selected.kind);

    let source_call = part
        .call_sites
        .iter()
        .find(|call| {
            mapped_text(part, source, call.source)
                .trim_start()
                .starts_with("dfbSource(")
        })
        .expect("fixture source call site");
    let sink_call = part
        .call_sites
        .iter()
        .find(|call| {
            mapped_text(part, source, call.source)
                .trim_start()
                .starts_with("dfbSink(")
        })
        .expect("fixture sink call site");
    assert_eq!(sink_call.arguments.len(), 1);
    let source_value = source_call.result.expect("source call has a result");
    let sink_value = sink_call.arguments[0].value;
    let mut flows = Vec::new();
    for point in &part.points {
        for event in &point.events {
            match event.effect {
                SemanticEffect::Assignment { target, value } => flows.push((value, target)),
                SemanticEffect::ValueFlow { source, target, .. } => flows.push((source, target)),
                _ => {}
            }
        }
    }
    let mut pending = vec![source_value];
    let mut visited = std::collections::HashSet::new();
    let mut source_reaches_sink_argument = false;
    while let Some(value) = pending.pop() {
        if value == sink_value {
            source_reaches_sink_argument = true;
            break;
        }
        if visited.insert(value) {
            pending.extend(
                flows
                    .iter()
                    .filter_map(|(source, target)| (*source == value).then_some(*target)),
            );
        }
    }
    assert!(
        source_reaches_sink_argument,
        "source value reaches sink arg"
    );
    assert!(can_reach(part, selected.target_point, sink_call.point));
    assert_eq!(
        can_reach(part, selected.target_point, source_call.point),
        !condition_value,
        "the DFB source is selected only by the false arm"
    );
    if !condition_value {
        let normal = source_call
            .normal_continuation
            .target()
            .expect("the source call has a normal continuation");
        assert!(
            can_reach(part, normal, sink_call.point),
            "{}: a feasible source result continues to the sink call",
            part.locator
                .declaration()
                .last_segment_name()
                .unwrap_or("<procedure>")
        );
    }
}

#[test]
#[hardwon(
    "#21797: Kotlin kept an infeasible source branch for folded immutable integer conditions"
)]
fn immutable_integer_conditions_prune_statement_and_expression_if_branches() {
    let source = r#"
const val DFB_FACTOR: Int = 7
fun sink() {}
fun inert() {}
fun dfbSource(): Int = 1
fun dfbSink(value: Int) {}

fun issuePositiveStatement() {
    val num = 100
    val limit = 200
    var value = 0
    if ((DFB_FACTOR * 42) - num > limit) {
        value = 0
    } else {
        value = dfbSource()
    }
    dfbSink(value)
}

fun issueNegativeStatement() {
    val num = 86
    val limit = 200
    var value = 0
    if ((DFB_FACTOR * 42) - num > limit) {
        value = 0
    } else {
        value = dfbSource()
    }
    dfbSink(value)
}

fun issuePositiveExpression() {
    val num = 100
    val limit = 200
    var value = 0
    value = if ((DFB_FACTOR * 42) - num > limit) 0 else dfbSource()
    dfbSink(value)
}

fun issueNegativeExpression() {
    val num = 86
    val limit = 200
    var value = 0
    value = if ((DFB_FACTOR * 42) - num > limit) 0 else dfbSource()
    dfbSink(value)
}

fun wrappedBoundary() {
    if ((2147483647 + 1) > 0) inert() else sink()
}

fun multiOperandChain() {
    if (1 + 2 + 3 > 5) sink() else inert()
}

fun aliasBeforeLaterShadow() {
    val before = DFB_FACTOR
    val DFB_FACTOR = -7
    if (before > 0) inert() else sink()
}

fun inferredBooleanGuard() {
    val choose = false
    if (choose) sink() else inert()
}

fun unknownInt(): Int = 0
"#;
    let parts = lower(source);
    for (name, expected) in [
        ("issuePositiveStatement", false),
        ("issueNegativeStatement", true),
        ("issuePositiveExpression", false),
        ("issueNegativeExpression", true),
    ] {
        assert_issue_witness(procedure(&parts, name), source, expected);
    }
    for (name, expected, sink_reachable) in [
        ("wrappedBoundary", false, true),
        ("multiOperandChain", true, true),
        ("aliasBeforeLaterShadow", true, false),
    ] {
        assert_constant_branch(procedure(&parts, name), source, expected, sink_reachable);
    }
    assert_constant_branch(
        procedure(&parts, "inferredBooleanGuard"),
        source,
        false,
        false,
    );
}

#[test]
#[hardwon("#21797: unproven or shadowed Kotlin integer conditions must retain both branches")]
fn unknown_mutable_exception_and_shadowed_integer_conditions_keep_both_arms() {
    let source = r#"
const val LIMIT: Int = 7
fun sink() {}
fun inert() {}

fun unknownParameter(num: Int) {
    if (num > 1) sink() else inert()
}

fun mutableLocal() {
    var num = 7
    num += 1
    if (num > 1) sink() else inert()
}

fun divisionByZero() {
    if ((1 / 0) > 1) sink() else inert()
}

class NumberLike {
    operator fun plus(other: Int): Int = other
}
fun overloadedOperator(value: NumberLike) {
    if (value + 1 > 0) sink() else inert()
}

fun localShadowOfConstant() {
    val LIMIT = unknownInt()
    if (LIMIT > 0) sink() else inert()
}

fun unknownInt(): Int = 0

"#;
    let parts = lower(source);
    for name in [
        "unknownParameter",
        "mutableLocal",
        "divisionByZero",
        "overloadedOperator",
        "localShadowOfConstant",
    ] {
        assert_unknown_branch(procedure(&parts, name), source, true);
    }
}

#[test]
#[hardwon("#21797: Kotlin import aliases can reverse the apparent primitive integer width")]
fn reverse_imported_primitive_alias_keeps_ambiguous_overflow_open() {
    let source = r#"
import kotlin.Long as Int
fun sink() {}
fun inert() {}
fun reverseImportedTypeAlias() {
    val num: Int = 2147483647
    if (num + 1 > 0) sink() else inert()
}
"#;
    let parts = lower(source);
    assert_unknown_branch(procedure(&parts, "reverseImportedTypeAlias"), source, true);
}

#[test]
#[hardwon("#21797: local type aliases must not be mistaken for Kotlin built-in integer types")]
fn file_type_alias_and_implicit_receiver_shadow_builtin_or_package_constants() {
    for source in [
        r#"
typealias Int = Long
fun sink() {}
fun inert() {}
fun fileTypeAlias() {
    val num: Int = 2147483647
    if (num + 1 > 0) sink() else inert()
}
"#,
        r#"
const val LIMIT: Int = 7
fun sink() {}
fun inert() {}
class Owner {
    val LIMIT: Int get() = 0
    fun memberShadow() {
        if (LIMIT > 0) sink() else inert()
    }
}
"#,
        r#"
const val LIMIT: Int = 7
fun sink() {}
fun inert() {}
class Owner {
    fun implicitReceiverScope() {
        if (LIMIT > 0) sink() else inert()
    }
}
"#,
    ] {
        let parts = lower(source);
        let function = if source.contains("fileTypeAlias") {
            "fileTypeAlias"
        } else if source.contains("implicitReceiverScope") {
            "implicitReceiverScope"
        } else {
            "memberShadow"
        };
        assert_unknown_branch(procedure(&parts, function), source, true);
    }
}

#[test]
#[hardwon("#21797: Kotlin same-package aliases can shadow primitive types in sibling files")]
fn sibling_type_alias_folds_only_when_signed_width_results_agree() {
    let main = r#"
package sample
const val DFB_FACTOR: Int = 7
fun dfbSource(): kotlin.Int = 1
fun dfbSink(value: kotlin.Int) {}
fun smallResult() {
    val num = 100
    val limit = 200
    var value: kotlin.Int = 0
    if ((DFB_FACTOR * 42) - num > limit) value = 0 else value = dfbSource()
    dfbSink(value)
}
fun widthDependentOverflow() {
    val num = 2147483647
    var value: kotlin.Int = 0
    if (DFB_FACTOR + num > 0) value = dfbSource() else value = 0
    dfbSink(value)
}
"#;
    let sibling = "package sample\ntypealias Int = Long\n";
    let parts = lower_files(
        &[("sample/Main.kt", main), ("sample/Alias.kt", sibling)],
        "sample/Main.kt",
    );
    assert_issue_witness(procedure(&parts, "smallResult"), main, false);
    let overflow = procedure(&parts, "widthDependentOverflow");
    let (true_arm, false_arm) = assert_unknown_guard(overflow);
    let source_call = overflow
        .call_sites
        .iter()
        .find(|call| {
            mapped_text(overflow, main, call.source)
                .trim_start()
                .starts_with("dfbSource(")
        })
        .expect("overflow source call");
    let sink_call = overflow
        .call_sites
        .iter()
        .find(|call| {
            mapped_text(overflow, main, call.source)
                .trim_start()
                .starts_with("dfbSink(")
        })
        .expect("overflow sink call");
    assert!(can_reach(
        overflow,
        true_arm.target_point,
        source_call.point
    ));
    assert!(!can_reach(
        overflow,
        false_arm.target_point,
        source_call.point
    ));
    assert!(can_reach(overflow, true_arm.target_point, sink_call.point));
    assert!(can_reach(overflow, false_arm.target_point, sink_call.point));
}

#[test]
#[hardwon("#21797: a sibling alias to Number can give a typed local a user-defined plus operator")]
fn sibling_nonprimitive_alias_keeps_user_defined_operator_conditions_open() {
    let main = r#"
package sample
fun sink() {}
fun inert() {}
fun customPlus() {
    val value: Int = 7
    if (value + 1 > 0) sink() else inert()
}
"#;
    let sibling = r#"
package sample
typealias Int = Number
operator fun Number.plus(other: kotlin.Int): kotlin.Int = -1
"#;
    let parts = lower_files(
        &[("sample/Main.kt", main), ("sample/Custom.kt", sibling)],
        "sample/Main.kt",
    );
    assert_unknown_branch(procedure(&parts, "customPlus"), main, true);
}

#[test]
fn equality_only_folds_same_exact_literal_domains() {
    let source = r#"
fun sink() {}
fun inert() {}

fun sameIntEquality() {
    if (1 == 1) sink() else inert()
}

fun sameIntInequality() {
    if (1 != 1) sink() else inert()
}

fun sameLongInequality() {
    if (1L != 2L) sink() else inert()
}

fun booleanEquality() {
    if (true == false) sink() else inert()
}

fun mixedIntLongEquality() {
    if (1 == 1L) sink() else inert()
}

fun mixedLongIntInequality() {
    if (1L != 1) sink() else inert()
}
"#;
    let parts = lower(source);

    assert_constant_branch(procedure(&parts, "sameIntEquality"), source, true, true);
    assert_constant_branch(procedure(&parts, "sameIntInequality"), source, false, false);
    assert_constant_branch(procedure(&parts, "sameLongInequality"), source, true, true);
    assert_constant_branch(procedure(&parts, "booleanEquality"), source, false, false);
    assert_unknown_branch(procedure(&parts, "mixedIntLongEquality"), source, true);
    assert_unknown_branch(procedure(&parts, "mixedLongIntInequality"), source, true);
}

#[test]
#[hardwon("#22165: shadowed scalar names allowed primitive comparisons and offsets")]
fn written_scalar_shadows() {
    let int = "class Int { operator fun compareTo(o: Int): kotlin.Int = -1; operator fun plus(o: kotlin.Int): Int = this }";
    for (prefix, ty, primitive) in [
        (int, "Int", false),
        ("import other.Int", "Int", false),
        ("import other.Foo as Int", "Int", false),
        (
            "import kotlin.Int as Result\nclass kotlin { class Int { operator fun compareTo(o: Int): Result = -1; operator fun plus(o: Result): Int = this } }",
            "kotlin.Int",
            false,
        ),
        (
            "class Long { operator fun compareTo(o: Long): kotlin.Int = -1; operator fun plus(o: kotlin.Int): Long = this }",
            "Long",
            false,
        ),
        (
            "class Boolean { override fun equals(other: Any?): kotlin.Boolean = false }",
            "Boolean",
            false,
        ),
        // An aliased import hides its target from the default imports.
        ("import kotlin.Int as Result", "Int", false),
        // A plain import selects the built-in, unless the file rebinds `kotlin`.
        ("import kotlin.Int", "Int", true),
        ("import kotlin.Int\nclass kotlin", "Int", false),
        ("import other.kotlin\nimport kotlin.Int", "Int", false),
        ("import kotlin.Int\nimport other.Int", "Int", false),
        // A type parameter binds only inside its own declaration.
        ("fun <Int> identity(x: Int): Int = x", "Int", true),
        ("class Box<Int>(val v: Int)", "Int", true),
        // A local class binds only inside its own body.
        (format!("fun other() {{ {int} }}").as_str(), "Int", true),
        ("import other.Int as Result", "Int", true),
        (int, "kotlin.Int", true),
        ("", "Int", true),
    ] {
        let boolean = ty == "Boolean";
        let op = if boolean { "==" } else { "<" };
        let update = if boolean {
            String::new()
        } else {
            format!("var y: {ty} = x; y += 1;")
        };
        let source = format!("{prefix}\nfun f(x: {ty}) {{ {update} if (x {op} x) return }}\n");
        let parts = lower(&source);
        let p = procedure(&parts, "f");
        let [guard] = p.guard_facts.as_slice() else {
            panic!("{source}")
        };
        assert!(guard.true_arm.is_some() && guard.false_arm.is_some());
        if primitive {
            assert_eq!(
                guard.predicate,
                GuardPredicate::ConstantBoolean { value: false }
            );
        } else {
            assert!(
                matches!(guard.predicate, GuardPredicate::Opaque { .. }),
                "{source}"
            );
        }
        assert_eq!(
            p.gaps
                .iter()
                .filter(|g| g.capability == SemanticCapability::Calls)
                .count(),
            if primitive {
                0
            } else if boolean {
                1
            } else {
                2
            },
            "{source}"
        );
        assert_eq!(
            p.points.iter().flat_map(|pt| &pt.events).any(|e| matches!(
                e.effect,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::IntegerOffset { .. },
                    ..
                }
            )),
            primitive,
            "{source}"
        );
    }
}

/// The scalar types the RQL seed path derives for the procedure `name`, using
/// the free function that builds its own index.
fn declared_scalars(
    source: &str,
    name: &str,
) -> Vec<(
    ValueId,
    brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType,
)> {
    let project = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
        .file("C.kt", source)
        .build();
    let file = project.file("C.kt");
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let handle = procedure_handle(&workspace, &file, name);
    crate::analyzer::kotlin::kotlin_declared_scalar_types(&handle, &prepared_kotlin(source, &file))
}

fn procedure_handle(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    name: &str,
) -> ProcedureHandle {
    let artifact = workspace
        .materialize_program_semantics(
            file,
            &mut SemanticRequest::new(
                &mut SemanticBudget::default(),
                &CancellationToken::default(),
            ),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    let procedure = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some(name))
        .unwrap_or_else(|| panic!("missing procedure {name}"));
    artifact.procedure_handle(procedure.id()).unwrap()
}

fn prepared_kotlin(source: &str, file: &ProjectFile) -> PreparedSyntaxTree {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    assert!(!tree.root_node().has_error(), "{source}");
    PreparedSyntaxTree::new(
        PreparedSyntaxSource::Exact(Arc::from(source)),
        tree,
        compute_line_starts(source),
        LanguageDialect::for_path(Language::Kotlin, file.rel_path()),
        PreparedSourceOrigin::Disk,
    )
}

#[test]
#[hardwon("#22165: scalar conditions classified shadowed Int parameters as signed integers")]
fn written_scalar_parameters() {
    use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType;
    for (prefix, ty, primitive) in [
        ("class Int", "Int", false),
        ("import kotlin.Int as Result", "Int", false),
        ("fun other() { class Int }", "Int", true),
        ("import other.Int as Result", "Int", true),
        ("class Int", "kotlin.Int", true),
        ("import kotlin.Int", "Int", true),
        ("import kotlin.Int\nclass kotlin", "Int", false),
        ("fun <Int> identity(x: Int) = x", "Int", true),
        (
            "class Box<Int>(val v: Int) { fun m(x: Int) = x }",
            "Int",
            true,
        ),
    ] {
        let source = format!("{prefix}\nfun f(x: {ty}) {{ if (x == x) return }}\n");
        let types = declared_scalars(&source, "f");
        if !primitive {
            assert!(types.is_empty(), "{source}");
        } else {
            assert!(
                matches!(types.as_slice(), [(_, DeclaredScalarType::Signed(32))]),
                "{source}"
            );
        }
    }
}

#[test]
fn written_scalar_type_parameter_binds_only_its_declaration() {
    use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType;
    let source = r#"
fun <Int> identity(x: Int): Int { if (x < x) return x; return x }
class Box<Int>(val v: Int) { fun m(x: Int) { if (x < x) return } }
fun f(x: Int) { if (x < x) return }
"#;
    let parts = lower(source);
    for (name, primitive) in [("identity", false), ("m", false), ("f", true)] {
        let [guard] = procedure(&parts, name).guard_facts.as_slice() else {
            panic!("one guard in {name}")
        };
        if primitive {
            assert_eq!(
                guard.predicate,
                GuardPredicate::ConstantBoolean { value: false },
                "{name}"
            );
        } else {
            assert!(
                matches!(guard.predicate, GuardPredicate::Opaque { .. }),
                "{name}"
            );
        }
        let types = declared_scalars(source, name);
        if primitive {
            assert!(
                matches!(types.as_slice(), [(_, DeclaredScalarType::Signed(32))]),
                "{name}: {types:?}"
            );
        } else {
            assert!(types.is_empty(), "{name}: {types:?}");
        }
    }
}

#[test]
#[hardwon("#22165: shadowed scalar names allowed primitive comparisons and offsets")]
fn written_scalar_local_class_binds_only_its_own_body() {
    let source = r#"
fun f(x: Int) { if (x < x) return }
fun g(x: kotlin.Int) {
    class Int { operator fun compareTo(o: Int): kotlin.Int = -1 }
    val y: Int = Int()
    if (y < y) return
}
"#;
    let parts = lower(source);
    let [outside] = procedure(&parts, "f").guard_facts.as_slice() else {
        panic!("one guard in f")
    };
    assert_eq!(
        outside.predicate,
        GuardPredicate::ConstantBoolean { value: false }
    );
    let [inside] = procedure(&parts, "g").guard_facts.as_slice() else {
        panic!("one guard in g")
    };
    assert!(matches!(inside.predicate, GuardPredicate::Opaque { .. }));
}

/// What the analyzer-level (cached) path derives for `f` from `source`.
fn analyzer_scalars(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    handle: &ProcedureHandle,
    source: &str,
) -> Vec<brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType> {
    workspace
        .analyzer()
        .file_declared_scalar_types(file, handle, &prepared_kotlin(source, file))
        .expect("Kotlin answers declared scalar types")
        .into_iter()
        .map(|(_, scalar)| scalar)
        .collect()
}

#[test]
fn file_declared_scalar_types_follow_warm_edits() {
    use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType::Signed;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    let plain = "fun f(x: Int) { if (x < x) return }\n";
    let shadowed = format!("class Int\n{plain}");
    let project = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
        .file("C.kt", plain)
        .build();
    let file = project.file("C.kt");
    let mut workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut edited = false;
    for (source, expected) in [
        (plain, vec![Signed(32)]),
        (shadowed.as_str(), vec![]),
        (plain, vec![Signed(32)]),
    ] {
        if edited {
            std::fs::write(file.abs_path(), source).unwrap();
            workspace = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        }
        let handle = procedure_handle(&workspace, &file, "f");
        let analyzer = resolve_analyzer::<crate::analyzer::KotlinAnalyzer>(workspace.analyzer())
            .expect("Kotlin delegate");
        let key = (file.clone(), prepared_kotlin(source, &file).source_sha256());
        assert!(
            analyzer.type_names_by_file.get(&key).is_none(),
            "a new generation starts with an empty index cache"
        );
        assert_eq!(
            analyzer_scalars(&workspace, &file, &handle, source),
            expected
        );
        assert_eq!(
            analyzer_scalars(&workspace, &file, &handle, source),
            expected
        );
        let entry = analyzer
            .type_names_by_file
            .get(&key)
            .expect("the first call retains the file's index");
        assert!(
            brokk_bifrost_core::retention_budget::SelfCharged::allocation_charge(&*entry).bytes()
                >= crate::analyzer::kotlin::semantic::TypeNames::retained_bytes(&entry) as u64
        );
        edited = true;
    }
}

#[test]
fn file_declared_scalar_types_key_the_index_by_source_bytes() {
    use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType::Signed;
    // Two prepared trees with equal length and different bytes on one analyzer.
    let other = "class Ixt\nfun f(x: Int) { if (x < x) return }\n";
    let shadowed = "class Int\nfun f(x: Int) { if (x < x) return }\n";
    let project = crate::inline_project::InlineTestProject::with_language(Language::Kotlin)
        .file("C.kt", other)
        .build();
    let file = project.file("C.kt");
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let handle = procedure_handle(&workspace, &file, "f");
    for (source, expected) in [
        (other, vec![Signed(32)]),
        (shadowed, vec![]),
        (other, vec![Signed(32)]),
    ] {
        assert_eq!(
            analyzer_scalars(&workspace, &file, &handle, source),
            expected
        );
    }
}

#[test]
fn written_scalar_member_and_property_type_names_veto_the_whole_file() {
    let member = "class Int { operator fun compareTo(o: Int): kotlin.Int = -1 }";
    for source in [
        // A property's getter can be a sibling of the property node, so its
        // type parameter cannot be bounded by the property's range.
        "val <Int> List<Int>.head: Int\n    get() { val y: Int = this[0]; if (y < y) return y; return y }\nfun f(x: Int) { if (x < x) return }\n".to_string(),
        // A nested type is visible in subclasses, not only in its owner.
        format!("open class Container {{ {member} }}\nclass Sub : Container() {{ fun f(x: Int) {{ if (x < x) return }} }}\n"),
        // `import Owner.*` makes a nested type visible at the top level.
        format!("package p\nimport p.Container.*\nopen class Container {{ {member} }}\nfun f(x: Int) {{ if (x < x) return }}\n"),
    ] {
        let parts = lower(&source);
        let guards = parts
            .iter()
            .flat_map(|part| &part.guard_facts)
            .collect::<Vec<_>>();
        assert!(!guards.is_empty(), "{source}");
        assert!(
            guards
                .iter()
                .all(|guard| matches!(guard.predicate, GuardPredicate::Opaque { .. })),
            "{source}: {guards:?}"
        );
        assert_eq!(procedure(&parts, "f").guard_facts.len(), 1, "{source}");
        assert!(declared_scalars(&source, "f").is_empty(), "{source}");
    }
}
