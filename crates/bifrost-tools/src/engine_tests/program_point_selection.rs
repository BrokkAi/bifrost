use brokk_bifrost_analysis::test_support::AnalyzerFixture;
use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_test_macros::hardwon;

use crate::program_point_selection::{PointSelectionRefusal, SourcePosition, select_program_point};
use crate::site_context::{SiteLocation, SiteRole, SiteValue, UnknownValueCause};

const SOURCE: &str = "struct Marker;\n\nasync fn work() -> i64 {\n    7\n}\n\nasync fn run() -> i64 {\n    work().await\n}\n";

const CSHARP: &str = "class Cleanup {\n    static void Close() {}\n    static int Run(bool flag) {\n        try {\n            if (flag) {\n                return 1;\n            }\n            return 2;\n        } finally {\n            Close();\n        }\n    }\n}\n";

fn select(
    position: SourcePosition,
    role: SiteRole,
) -> Result<crate::program_point_selection::SelectedProgramPoint, PointSelectionRefusal> {
    select_in(Language::Rust, "src/lib.rs", SOURCE, position, role)
}

fn select_in(
    language: Language,
    path: &str,
    source: &str,
    position: SourcePosition,
    role: SiteRole,
) -> Result<crate::program_point_selection::SelectedProgramPoint, PointSelectionRefusal> {
    let fixture = AnalyzerFixture::new_for_language(language, &[(path, source)]);
    let file = ProjectFile::new(fixture.project_root(), path);
    select_program_point(
        &fixture.analyzer,
        &file,
        position,
        role,
        &CancellationToken::default(),
    )
}

#[test]
fn exact_await_selects_one_point_with_its_source_site() {
    let offset = SOURCE.find("await").expect("await keyword");
    let selected = select(SourcePosition::ByteOffset(offset), SiteRole::Value)
        .unwrap_or_else(|refusal| panic!("await selection refused: {refusal:?}"));
    let SiteLocation::Source {
        text,
        start_line,
        start_column,
        ..
    } = &selected.site.site
    else {
        panic!("a source site: {:?}", selected.site.site);
    };
    assert_eq!(text, "work().await");
    assert_eq!((*start_line, *start_column), (8, 5));
    assert_eq!(
        selected.site.value,
        SiteValue::Unknown(UnknownValueCause::NotConstant)
    );
    // The same node by line and column.
    let by_line = select(
        SourcePosition::LineColumn {
            line: 8,
            column: 12,
        },
        SiteRole::Value,
    )
    .expect("line/column selection");
    assert_eq!(by_line.point.id(), selected.point.id());
}

#[test]
fn a_call_lowered_twice_is_ambiguous() {
    let offset = CSHARP.find("Close();").expect("finally call");
    let refusal = select_in(
        Language::CSharp,
        "Cleanup.cs",
        CSHARP,
        SourcePosition::ByteOffset(offset),
        SiteRole::Call,
    )
    .expect_err("the finally block is lowered once per exit route");
    match refusal {
        PointSelectionRefusal::Ambiguous(points) => assert!(points.len() > 1, "{points:?}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_position_outside_every_admissible_node_is_refused() {
    let refusal = select(SourcePosition::ByteOffset(0), SiteRole::Call)
        .expect_err("no call contains the struct keyword");
    assert!(matches!(refusal, PointSelectionRefusal::NoNodeAtPosition));
}

#[test]
fn a_node_without_a_program_point_is_unsupported_not_nearest() {
    let offset = SOURCE.find("Marker").expect("struct name");
    let refusal = select(SourcePosition::ByteOffset(offset), SiteRole::Value)
        .expect_err("a struct declaration has no program point");
    assert!(
        matches!(refusal, PointSelectionRefusal::UnsupportedNode(_)),
        "{refusal:?}"
    );
}

const METHODS: &str = "struct Inner;\nstruct Holder { a: Inner, f: fn(i64) -> i64 }\nimpl Holder {\n    fn method(&self, y: i64) -> i64 {\n        let x = self.a.foo(y);\n        let w = (self.f)(y);\n        let c = |arg: i64| arg;\n        x\n    }\n    fn none() -> i64 {\n        7\n    }\n}\n";

fn methods_at(needle: &str, delta: usize) -> SourcePosition {
    SourcePosition::ByteOffset(METHODS.find(needle).expect("needle") + delta)
}

fn select_methods(
    position: SourcePosition,
    role: SiteRole,
) -> Result<crate::program_point_selection::SelectedProgramPoint, PointSelectionRefusal> {
    select_in(Language::Rust, "src/lib.rs", METHODS, position, role)
}

fn site_text(selected: &crate::program_point_selection::SelectedProgramPoint) -> &str {
    let SiteLocation::Source { text, .. } = &selected.site.site else {
        panic!("a source site: {:?}", selected.site.site);
    };
    text
}

#[test]
#[hardwon(
    "#20264: a position on a method name selected the unlowered callee expression, not the call"
)]
fn a_method_name_selects_its_call_and_a_receiver_still_selects_its_field_load() {
    let call = select_methods(methods_at("foo(y)", 1), SiteRole::Value)
        .expect("the method name selects its call");
    assert_eq!(call.node_kind, NormalizedKind::Call);
    assert_eq!(site_text(&call), "self.a.foo(y)");
    let field = select_methods(methods_at("self.a.foo", 5), SiteRole::Value)
        .expect("the receiver field selects its load");
    assert_eq!(field.node_kind, NormalizedKind::FieldAccess);
    assert_eq!(site_text(&field), "self.a");
    // A call without a receiver evaluates its callee: `(self.f)(y)` loads `f`.
    let callee =
        select_methods(methods_at("self.f", 5), SiteRole::Value).expect("a called field is a load");
    assert_eq!(callee.node_kind, NormalizedKind::FieldAccess);
    assert_eq!(site_text(&callee), "self.f");
    // The call is not a field site: a field read at the method name is refused,
    // not resolved to the call under a role the call does not have.
    let field_read = select_methods(
        methods_at("foo(y)", 1),
        SiteRole::FieldRead {
            member: "foo".to_owned(),
        },
    )
    .expect_err("the call is not a field read");
    assert!(
        matches!(
            field_read,
            PointSelectionRefusal::UnsupportedNode(NormalizedKind::FieldAccess)
        ),
        "{field_read:?}"
    );
}

const LINES: &str = "fn a() -> i64 {\n    1\n}\n\nfn b(p: i64, q: i64, r: i64, s: i64, t: i64, u: i64, v: i64, w: i64, x: i64, y: i64) -> i64 {\n    p\n}\n";

#[test]
#[hardwon("#20264: a column past the end of a line selected the next line")]
fn a_column_past_the_end_of_a_line_is_refused_not_carried_to_the_next_line() {
    let fixture = AnalyzerFixture::new_for_language(Language::Rust, &[("src/lib.rs", LINES)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let cancellation = CancellationToken::default();
    let at = |line, column| SourcePosition::LineColumn { line, column };
    // `    1` has five characters: column 6 is just past the last, column 7 is
    // not on the line.
    for column in [7, 8] {
        let refusal = select_program_point(
            &fixture.analyzer,
            &file,
            at(2, column),
            SiteRole::Value,
            &cancellation,
        )
        .expect_err("a column past the end of the line names nothing");
        assert!(
            matches!(refusal, PointSelectionRefusal::NoNodeAtPosition),
            "{column}: {refusal:?}"
        );
    }
    // The blank line before `fn b` is empty: column 1 is its terminator, column
    // 2 would be `fn b`.
    let blank = select_program_point(
        &fixture.analyzer,
        &file,
        at(4, 2),
        SiteRole::Value,
        &cancellation,
    )
    .expect_err("column 2 of an empty line names nothing");
    assert!(
        matches!(blank, PointSelectionRefusal::NoNodeAtPosition),
        "{blank:?}"
    );
}

#[test]
fn a_syntax_error_does_not_hide_the_enclosing_nodes() {
    const BROKEN: &str = "fn a(v: i64) -> i64 {\n    let x = foo(1 @ 2);\n    v\n}\n";
    let fixture = AnalyzerFixture::new_for_language(Language::Rust, &[("src/lib.rs", BROKEN)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let at = SourcePosition::ByteOffset(BROKEN.find('@').expect("the stray token"));
    let select = |role| {
        select_program_point(
            &fixture.analyzer,
            &file,
            at,
            role,
            &CancellationToken::default(),
        )
    };
    // The smallest node that contains the stray token is the error region.
    let region = select(SiteRole::Value).expect_err("an error region has no point");
    assert!(
        matches!(
            region,
            PointSelectionRefusal::UnsupportedNode(NormalizedKind::SyntaxError)
        ),
        "{region:?}"
    );
    // For a role the region does not suit, the smallest suitable node is the
    // call around it.
    let call = select(SiteRole::Call).expect("the call encloses the error region");
    assert_eq!(call.node_kind, NormalizedKind::Call);
    assert_eq!(site_text(&call), "foo(1 @ 2)");
}

#[test]
fn python_binding_and_cleanup_return_select_their_effects() {
    use brokk_bifrost_analysis::analyzer::semantic::SemanticEffect;

    let source =
        "def f(v):\n    x = v\n    x = v\n    try:\n        return x\n    finally:\n        pass\n";
    let assignment = source.find("x = v").unwrap() + 2;
    let selected = select_in(
        Language::Python,
        "main.py",
        source,
        SourcePosition::ByteOffset(assignment),
        SiteRole::Binding,
    )
    .expect("assignment point");
    let semantics = selected.point.procedure();
    let semantics = semantics.semantics();
    let point = semantics.point(selected.point.id()).unwrap();
    assert!(point.events.iter().any(|event| match event.effect {
        SemanticEffect::Assignment { target, .. } =>
            semantics.value(target).is_some_and(|v| v.kind.is_binding()),
        _ => false,
    }));

    let offset = source.find("return x").unwrap();
    let selected = select_in(
        Language::Python,
        "main.py",
        source,
        SourcePosition::ByteOffset(offset),
        SiteRole::Return,
    )
    .expect("return point after cleanup");
    let procedure = selected.point.procedure();
    let point = procedure.semantics().point(selected.point.id()).unwrap();
    assert!(point.events.iter().any(|event| matches!(
        event.effect,
        SemanticEffect::ProcedureReturn { value: Some(_) }
    )));
}

#[test]
fn java_update_point_has_one_observable_value() {
    use brokk_bifrost_analysis::analyzer::semantic::SemanticEffect;

    let source = "class Counter { int run(int x) { return x++; } }";
    let offset = source.find("x++").unwrap() + 1;
    let selected = select_in(
        Language::Java,
        "Counter.java",
        source,
        SourcePosition::ByteOffset(offset),
        SiteRole::Value,
    )
    .expect("Java update point");
    let procedure = selected.point.procedure();
    let semantics = procedure.semantics();
    let values = semantics
        .values()
        .iter()
        .filter(|value| {
            semantics
                .source_mapping(value.source)
                .is_some_and(|mapping| mapping.ast_identity == Some(selected.identity))
        })
        .collect::<Vec<_>>();
    let [value] = values.as_slice() else {
        panic!("update identity must select exactly one value: {values:?}");
    };
    let point = semantics.point(selected.point.id()).unwrap();
    assert!(
        point.events.iter().any(|event| matches!(
            event.effect,
            SemanticEffect::Assignment { target, .. } if target == value.id
        )),
        "selected point must publish the update value"
    );
}

#[test]
fn scala_return_crossing_cleanup_is_not_attested() {
    let source =
        "class Test { def run(x: Int): Int = { try { return x } finally { println(x) }; 0 } }";
    let offset = source.find("return x").unwrap();
    let refusal = select_in(
        Language::Scala,
        "Test.scala",
        source,
        SourcePosition::ByteOffset(offset),
        SiteRole::Return,
    )
    .expect_err("a return crossing cleanup is not the final return point");
    assert!(
        matches!(refusal, PointSelectionRefusal::UnsupportedNode(_)),
        "{refusal:?}"
    );
}

#[test]
fn scala_explicit_type_arguments_select_call_invoke() {
    let source = "class Test { def work[A](n: Int): Int = n; def run(item: Test, n: Int): Int = item.work[Int](n) }";
    let offset = source.find("work[Int]").unwrap();
    let selected = select_in(
        Language::Scala,
        "Test.scala",
        source,
        SourcePosition::ByteOffset(offset),
        SiteRole::Call,
    )
    .expect("a generic member call selects its invoke");
    let procedure = selected.point.procedure();
    assert!(
        procedure
            .semantics()
            .call_sites()
            .iter()
            .any(|call| call.point == selected.point.id()),
        "the selected point must own the call site"
    );
}

#[test]
fn scala_bare_return_selects_local_return_and_refuses_nonlocal() {
    use brokk_bifrost_analysis::analyzer::semantic::SemanticEffect;

    let source = "class Test { def stop(): Unit = { return }; def outer(): Unit = { val f = () => { return }; () } }";
    let offset = source.find("return").unwrap();
    let selected = select_in(
        Language::Scala,
        "Test.scala",
        source,
        SourcePosition::ByteOffset(offset),
        SiteRole::Return,
    )
    .expect("bare local return selects its point");
    let procedure = selected.point.procedure();
    let point = procedure.semantics().point(selected.point.id()).unwrap();
    assert!(point.events.iter().any(|event| matches!(
        event.effect,
        SemanticEffect::ProcedureReturn { value: None }
    )));

    let nonlocal = source.rfind("return").unwrap();
    let refusal = select_in(
        Language::Scala,
        "Test.scala",
        source,
        SourcePosition::ByteOffset(nonlocal),
        SiteRole::Return,
    )
    .expect_err("bare non-local return stays unattested");
    assert!(
        matches!(refusal, PointSelectionRefusal::UnsupportedNode(_)),
        "{refusal:?}"
    );
}
