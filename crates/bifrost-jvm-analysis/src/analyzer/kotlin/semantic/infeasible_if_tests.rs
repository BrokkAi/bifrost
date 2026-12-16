use super::*;

use brokk_bifrost_core::analyzer::model::LanguageDialect;
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSourceOrigin, PreparedSyntaxSource};
use brokk_bifrost_core::text_utils::compute_line_starts;
use brokk_bifrost_test_macros::hardwon;
use std::sync::Arc;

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
