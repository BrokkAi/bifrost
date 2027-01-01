use brokk_bifrost_analysis::test_support::AnalyzerFixture;
use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_test_macros::hardwon;

use crate::program_point_selection::{PointSelectionRefusal, SourcePosition, select_program_point};
use crate::site_context::{SiteLocation, SiteRole, SiteValue, UnknownValueCause};

const SOURCE: &str = "struct Marker;\n\nasync fn work() -> i64 {\n    7\n}\n\nasync fn run() -> i64 {\n    work().await\n}\n";

const CSHARP: &str = "class Cleanup {\n    static void Close() {}\n    static int Run(bool flag) {\n        try {\n            if (flag) {\n                return 1;\n            }\n            return 2;\n        } finally {\n            Close();\n        }\n    }\n}\n";

/// Point selection reads persisted semantic IR, which its callers prepare.
fn prepared_fixture(language: Language, files: &[(&str, &str)]) -> AnalyzerFixture {
    let fixture = AnalyzerFixture::new_for_language(language, files);
    let live = CancellationToken::default();
    let outcome = fixture
        .analyzer
        .ensure_semantic_ir_for_languages(&[language], &live, &live)
        .expect("fixture semantic IR");
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
    fixture
}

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
    let fixture = prepared_fixture(language, &[(path, source)]);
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

#[test]
#[hardwon("#20400: field loads and stores selected under the opposite role")]
fn field_roles_select_only_matching_operations_and_retries() {
    use crate::program_point_selection::point_candidates;

    let source = "struct A { f: i32 }\nfn run(a: &mut A, v: i32) -> i32 {\n    a.f = v;\n    a.f += v;\n    a.f\n}\n";
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let cancel = CancellationToken::default();
    let read = SiteRole::FieldRead {
        member: "A::f".to_owned(),
    };
    let write = SiteRole::FieldWrite {
        member: "A::f".to_owned(),
    };
    let at = |line| SourcePosition::LineColumn { line, column: 7 };
    let select =
        |line, role| select_program_point(&fixture.analyzer, &file, at(line), role, &cancel);
    for (line, expected, wrong) in [(3, &write, &read), (5, &read, &write)] {
        let hints = |role| {
            point_candidates(&fixture.analyzer, &file, at(line), role, &cancel)
                .unwrap()
                .expect("available field hints")
        };
        assert_eq!(site_text(&select(line, expected.clone()).unwrap()), "a.f");
        assert!(!hints(expected).candidates.is_empty());
        let retries = hints(wrong);
        let result = select(line, wrong.clone());
        assert!(
            matches!(
                result,
                Err(PointSelectionRefusal::UnsupportedNode(
                    NormalizedKind::FieldAccess
                ))
            ) && retries.candidates.is_empty(),
            "line {line}: {result:?}, {retries:?}"
        );
    }
    // Both operations run at the compound assignment. A role disambiguates them.
    assert_ne!(
        select(4, read).unwrap().point.id(),
        select(4, write).unwrap().point.id()
    );
    assert!(matches!(
        select(4, SiteRole::Value),
        Err(PointSelectionRefusal::Ambiguous(_))
    ));
}

const LINES: &str = "fn a() -> i64 {\n    1\n}\n\nfn b(p: i64, q: i64, r: i64, s: i64, t: i64, u: i64, v: i64, w: i64, x: i64, y: i64) -> i64 {\n    p\n}\n";

#[test]
#[hardwon("#20264: a column past the end of a line selected the next line")]
fn a_column_past_the_end_of_a_line_is_refused_not_carried_to_the_next_line() {
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", LINES)]);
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
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", BROKEN)]);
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

#[test]
#[hardwon("#20450: refusal hints must select the same point across source spans and roles")]
fn point_candidate_hints_round_trip() {
    use crate::program_point_selection::point_candidates;
    let source = "package main\nfunc f(x int) int {\n\tif x, err := g(\n x,\n 2); err != nil { return x }; return x\n}\nfunc g(a, b int) (int, error) { return a, nil }\n";
    let fixture = prepared_fixture(Language::Go, &[("main.go", source)]);
    let file = ProjectFile::new(fixture.project_root(), "main.go");
    let cancel = CancellationToken::default();
    let expected_call = select_program_point(
        &fixture.analyzer,
        &file,
        SourcePosition::ByteOffset(source.find("g(\n").unwrap()),
        SiteRole::Call,
        &cancel,
    )
    .expect("call point");
    for (line, role) in [
        (3, SiteRole::Call),
        (5, SiteRole::Call),
        (5, SiteRole::Value),
        (5, SiteRole::Binding),
        (5, SiteRole::Return),
    ] {
        let hints = point_candidates(
            &fixture.analyzer,
            &file,
            SourcePosition::LineColumn { line, column: 1 },
            &role,
            &cancel,
        )
        .unwrap()
        .expect("available");
        if matches!(role, SiteRole::Call) {
            assert!(!hints.candidates.is_empty(), "line {line}: {hints:?}");
        }
        for candidate in hints.candidates {
            let selected = select_program_point(
                &fixture.analyzer,
                &file,
                SourcePosition::LineColumn {
                    line: candidate.line,
                    column: candidate.column,
                },
                role.clone(),
                &cancel,
            )
            .expect("hint must select");
            assert_eq!(selected.node_kind, candidate.kind);
            if matches!(role, SiteRole::Call) {
                assert_eq!(selected.point.id(), expected_call.point.id());
                assert_eq!(
                    selected.point.procedure().durable_key(),
                    expected_call.point.procedure().durable_key()
                );
            }
        }
    }
}

#[test]
#[hardwon("#20450: point hints must bound work and report truncated lines")]
fn point_candidate_hints_bounds() {
    use crate::program_point_selection::{MAX_HINT_LINE_BYTES, point_candidates};
    let calls = |n| format!("fn g() {{}}\nfn f() {{ {} }}\n\n", "g(); ".repeat(n));
    for n in [8, 9] {
        let source = calls(n);
        let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", &source)]);
        let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
        let cancel = CancellationToken::default();
        let result = point_candidates(
            &fixture.analyzer,
            &file,
            SourcePosition::LineColumn { line: 2, column: 1 },
            &SiteRole::Call,
            &cancel,
        )
        .unwrap()
        .unwrap();
        assert_eq!(result.candidates.len(), 8, "{result:?}");
        assert_eq!(result.truncated, n == 9);
        let blank = point_candidates(
            &fixture.analyzer,
            &file,
            SourcePosition::LineColumn { line: 3, column: 1 },
            &SiteRole::Call,
            &cancel,
        )
        .unwrap()
        .unwrap();
        assert!(blank.candidates.is_empty() && !blank.truncated);
    }
    let source = format!("fn f() {{ {} }}\n", " ".repeat(MAX_HINT_LINE_BYTES + 1));
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", &source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let result = point_candidates(
        &fixture.analyzer,
        &file,
        SourcePosition::LineColumn { line: 1, column: 1 },
        &SiteRole::Call,
        &CancellationToken::default(),
    )
    .unwrap()
    .unwrap();
    assert!(result.candidates.is_empty() && result.truncated);
}

#[test]
#[hardwon("#20450: recovered and embedded structural nodes must not hide a visible call")]
fn point_candidate_hints_recovered_and_embedded_nodes() {
    use crate::program_point_selection::point_candidates;
    for (language, path, source, line) in [
        (
            Language::Rust,
            "src/lib.rs",
            "fn f() { call(); let = ; }\nfn call() {}\n",
            1,
        ),
        (
            Language::Java,
            "Example.java",
            "class Example { void f() { java.util.regex.Pattern.compile(\"x+\"); } }\n",
            1,
        ),
        (
            Language::Rust,
            "src/lib.rs",
            "fn f() { call(\r\n 1); }\r\nfn call(_: i32) {}\r\n",
            1,
        ),
    ] {
        let fixture = prepared_fixture(language, &[(path, source)]);
        let file = ProjectFile::new(fixture.project_root(), path);
        let cancel = CancellationToken::default();
        let result = point_candidates(
            &fixture.analyzer,
            &file,
            SourcePosition::LineColumn { line, column: 1 },
            &SiteRole::Call,
            &cancel,
        )
        .unwrap()
        .expect("available");
        assert!(!result.candidates.is_empty(), "{language:?}: {result:?}");
        for candidate in result.candidates {
            assert!(!candidate.text.contains('\r') && !candidate.text.contains('\n'));
            let selected = select_program_point(
                &fixture.analyzer,
                &file,
                SourcePosition::LineColumn {
                    line: candidate.line,
                    column: candidate.column,
                },
                SiteRole::Call,
                &cancel,
            )
            .expect("candidate round-trips");
            assert_eq!(candidate.kind, selected.node_kind);
        }
    }
}

#[test]
#[hardwon("#20450: dense lines must not expose candidates from an incomplete node window")]
fn point_candidate_hints_dense_lines_fail_closed() {
    use crate::program_point_selection::point_candidates;
    let source = format!("fn g() {{}}\nfn f() {{ {} }}\n", "g();".repeat(513));
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", &source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let result = point_candidates(
        &fixture.analyzer,
        &file,
        SourcePosition::LineColumn { line: 2, column: 1 },
        &SiteRole::Call,
        &CancellationToken::default(),
    )
    .unwrap()
    .unwrap();
    assert!(
        result.candidates.is_empty() && result.truncated,
        "{result:?}"
    );
}

#[test]
#[hardwon("#20450: refusal hints reuse selection facts and preserve retryable points")]
fn selection_with_hints_matches_selection_and_retries_refusals() {
    use crate::program_point_selection::select_program_point_with_hints;
    let source = "struct Marker; fn f() { g(); } fn g() {}\n";
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let cancellation = CancellationToken::default();
    let call = SourcePosition::ByteOffset(source.find("g();").unwrap());
    let ordinary = select_program_point(
        &fixture.analyzer,
        &file,
        call,
        SiteRole::Call,
        &cancellation,
    )
    .unwrap();
    let hinted = select_program_point_with_hints(
        &fixture.analyzer,
        &file,
        call,
        SiteRole::Call,
        &SiteRole::Call,
        |_| true,
        &cancellation,
    )
    .unwrap();
    assert_eq!(ordinary.point.id(), hinted.point.id());
    assert_eq!(
        ordinary.point.procedure().durable_key(),
        hinted.point.procedure().durable_key()
    );
    for (position, role, unsupported) in [
        (SourcePosition::ByteOffset(0), SiteRole::Call, false),
        (
            SourcePosition::ByteOffset(source.find("Marker").unwrap()),
            SiteRole::Value,
            true,
        ),
    ] {
        let failure = select_program_point_with_hints(
            &fixture.analyzer,
            &file,
            position,
            role.clone(),
            &role,
            |_| true,
            &cancellation,
        )
        .unwrap_err();
        if unsupported {
            assert!(matches!(
                failure.refusal,
                PointSelectionRefusal::UnsupportedNode(_)
            ));
        } else {
            assert!(matches!(
                failure.refusal,
                PointSelectionRefusal::NoNodeAtPosition
            ));
        }
        let hints = failure.hints.unwrap().unwrap();
        assert!(!hints.candidates.is_empty(), "{hints:?}");
        for candidate in hints.candidates {
            let result = select_program_point(
                &fixture.analyzer,
                &file,
                SourcePosition::LineColumn {
                    line: candidate.line,
                    column: candidate.column,
                },
                role.clone(),
                &cancellation,
            )
            .expect("hint selects");
            assert_eq!(result.node_kind, candidate.kind);
        }
    }
}

#[test]
#[hardwon("#20450: hint filtering respects caller-supplied endpoint predicate")]
fn selection_with_hints_respects_accept_hint_predicate() {
    use crate::program_point_selection::select_program_point_with_hints;
    let source = "package main\ntype R struct{}\nfunc (r R) m(x int) {}\nfunc f() {}\nfunc g(x int) {}\nfunc run(r R, x int) { f(); g(x); r.m(x) }\n";
    let fixture = prepared_fixture(Language::Go, &[("main.go", source)]);
    let file = ProjectFile::new(fixture.project_root(), "main.go");
    let cancel = CancellationToken::default();
    let unfiltered = select_program_point_with_hints(
        &fixture.analyzer,
        &file,
        SourcePosition::LineColumn { line: 6, column: 1 },
        SiteRole::Receiver,
        &SiteRole::Receiver,
        |_| true,
        &cancel,
    )
    .unwrap_err()
    .hints
    .unwrap()
    .unwrap();
    assert_eq!(
        unfiltered
            .candidates
            .iter()
            .map(|hint| hint.text.as_str())
            .collect::<Vec<_>>(),
        vec!["f()", "g(x)", "r.m(x)"]
    );
    let filtered = select_program_point_with_hints(
        &fixture.analyzer,
        &file,
        SourcePosition::LineColumn { line: 6, column: 1 },
        SiteRole::Receiver,
        &SiteRole::Receiver,
        |point| {
            point
                .procedure()
                .semantics()
                .call_sites()
                .iter()
                .any(|call| call.point == point.id() && call.receiver.is_some())
        },
        &cancel,
    )
    .unwrap_err()
    .hints
    .unwrap()
    .unwrap();
    assert_eq!(
        filtered
            .candidates
            .iter()
            .map(|hint| hint.text.as_str())
            .collect::<Vec<_>>(),
        vec!["r.m(x)"]
    );
}

#[test]
#[hardwon("#20450: batched await and method-call mappings must match point selection")]
fn point_candidate_hints_batch_await_and_method_parity() {
    use crate::program_point_selection::point_candidates;
    let source = "struct R; impl R { async fn method(&self) -> i32 { 1 } async fn run(&self) { let a = self.method().await; let b = self.method().await; } }\n";
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let cancel = CancellationToken::default();
    let hints = point_candidates(
        &fixture.analyzer,
        &file,
        SourcePosition::LineColumn { line: 1, column: 1 },
        &SiteRole::Value,
        &cancel,
    )
    .unwrap()
    .unwrap();
    let method_pos = source.find("self.method().await").unwrap() + "self.".len();
    let await_pos = source.find(".await;").unwrap() + 1;
    let method = select_program_point(
        &fixture.analyzer,
        &file,
        SourcePosition::ByteOffset(method_pos),
        SiteRole::Value,
        &cancel,
    )
    .expect("method fallback");
    let await_point = select_program_point(
        &fixture.analyzer,
        &file,
        SourcePosition::ByteOffset(await_pos),
        SiteRole::Value,
        &cancel,
    )
    .expect("await point");
    let mut has_await = false;
    let mut has_call = false;
    for hint in hints.candidates {
        let result = select_program_point(
            &fixture.analyzer,
            &file,
            SourcePosition::LineColumn {
                line: hint.line,
                column: hint.column,
            },
            SiteRole::Value,
            &cancel,
        )
        .expect("hint round trip");
        assert_eq!(result.node_kind, hint.kind);
        has_await |= result.point.id() == await_point.point.id()
            && result.point.procedure().durable_key()
                == await_point.point.procedure().durable_key();
        has_call |= result.point.id() == method.point.id()
            && result.point.procedure().durable_key() == method.point.procedure().durable_key();
    }
    assert!(
        has_await && has_call,
        "await and method call must be emitted"
    );
}

#[test]
#[hardwon("#20388: callable origins select the innermost enclosing entry")]
fn enclosing_entry_selects_signatures_body_and_closures() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    use crate::site_context::NotAnalyzedCause;
    let source = "// café\nfn outer() {\n    let x = 0;\n    \n    let f = || {\n        let s = \"é\";\n        x\n    };\n}\n";
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let token = CancellationToken::default();
    let entry = |position| {
        select_enclosing_procedure_entry(&fixture.analyzer, &file, position, &token)
            .expect("enclosing entry")
    };
    let outer = entry(SourcePosition::ByteOffset(source.find("outer").unwrap()));
    let blank = entry(SourcePosition::LineColumn { line: 4, column: 3 });
    let inner = entry(SourcePosition::ByteOffset(source.find("é\";").unwrap()));
    let inner_column = entry(SourcePosition::LineColumn {
        line: 6,
        column: 18,
    });
    assert_eq!(outer.point.procedure().id(), blank.point.procedure().id());
    assert_ne!(outer.point.procedure().id(), inner.point.procedure().id());
    assert_eq!(
        inner.point.procedure().id(),
        inner_column.point.procedure().id()
    );
    assert!(matches!(
        select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(source.len()),
            &token
        ),
        Err(PointSelectionRefusal::NoNodeAtPosition)
    ));
    token.cancel();
    assert!(matches!(
        select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(0),
            &token
        ),
        Err(PointSelectionRefusal::ProcedureUnavailable(
            NotAnalyzedCause::Cancelled
        ))
    ));
    let python = "def helper():\n    return 1\n\nvalue = helper()\n";
    let fixture = prepared_fixture(Language::Python, &[("app.py", python)]);
    let file = ProjectFile::new(fixture.project_root(), "app.py");
    assert!(matches!(
        select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(python.find("value =").unwrap()),
            &CancellationToken::default()
        ),
        Err(PointSelectionRefusal::NoNodeAtPosition)
    ));
}

#[test]
fn enclosing_entry_trims_line_terminators_and_handles_last_line() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    for newline in ["\n", "\r\n"] {
        let source =
            format!("fn first() {{{newline}    let x = 0;{newline}}}{newline}fn last() {{}}\n");
        let source = source.trim_end_matches('\n');
        let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
        let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
        for (needle, expected) in [("first", "fn first() {"), ("last", "fn last() {}")] {
            let selected = select_enclosing_procedure_entry(
                &fixture.analyzer,
                &file,
                SourcePosition::ByteOffset(source.find(needle).unwrap()),
                &CancellationToken::default(),
            )
            .unwrap();
            let SiteLocation::Source { text, .. } = selected.site.site else {
                panic!("source site")
            };
            assert_eq!(text, expected);
        }
    }
}

#[test]
#[hardwon("#20388: enclosing entry selection must honor source_range_holes")]
fn enclosing_entry_excludes_nested_class_body_holes() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    let source = "def outer():\n    class Inner:\n        x = 1\n        def method(self):\n            return 2\n    return 3\n";
    let fixture = prepared_fixture(Language::Python, &[("app.py", source)]);
    let file = ProjectFile::new(fixture.project_root(), "app.py");
    let token = CancellationToken::default();
    let select = |needle: &str| {
        select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(source.find(needle).unwrap()),
            &token,
        )
    };
    assert!(matches!(
        select("x = 1"),
        Err(PointSelectionRefusal::NoNodeAtPosition)
    ));
    for (position, expected) in [
        ("return 2", "def method(self):"),
        ("return 3", "def outer():"),
    ] {
        let selected = select(position).expect("enclosing entry");
        let SiteLocation::Source { text, .. } = selected.site.site else {
            panic!("source site")
        };
        assert_eq!(text, expected);
    }
}

#[test]
#[hardwon("#20388: enclosing entry selection must reject Rust nested const and impl items")]
fn enclosing_entry_rejects_nested_rust_items() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    let source = "fn outer() {\n    const X: i32 = { 1 };\n    struct S;\n    impl S {\n        fn method(&self) {\n            let m = 2;\n        }\n    }\n    let y = 3;\n    \n    target();\n}\nfn target() {}\n";
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let token = CancellationToken::default();
    let select = |offset| {
        select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(offset),
            &token,
        )
    };
    for pos in [
        source.find("1 }").unwrap(),
        source.find("impl S").unwrap() + 5,
    ] {
        assert!(matches!(
            select(pos),
            Err(PointSelectionRefusal::NoNodeAtPosition)
        ));
    }
    for (pos, expected) in [
        (source.find("let m").unwrap(), "fn method(&self) {"),
        (source.find("let y").unwrap(), "fn outer() {"),
        (source.find("    \n    target").unwrap() + 2, "fn outer() {"),
    ] {
        let selected = select(pos).expect("enclosing entry");
        let SiteLocation::Source { text, .. } = selected.site.site else {
            panic!("source site")
        };
        assert_eq!(text, expected);
    }
}

#[test]
#[hardwon("#20388: compile-time expressions are not callable body origins")]
fn enclosing_entry_refuses_compile_time_regions() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    let source = "fn outer() {\n    const X: i32 = { 1 };\n    let n = const {   2 };\n    enum E { A = { 3 } }\n    struct S;\n    impl S {\n        fn method(&self) { let m = 4; }\n    }\n    let y = 5;\n    \n    target();\n}\nfn target() {}\n";
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let token = CancellationToken::default();
    let select = |offset| {
        select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(offset),
            &token,
        )
    };
    for pos in [
        source.find("1 }").unwrap(),
        source.find("2 }").unwrap(),
        source.find("const {   2").unwrap(),
        source.find("{   2").unwrap() + 2,
        source.find("3 }").unwrap(),
        source.find("impl S").unwrap() + 5,
    ] {
        assert!(
            matches!(select(pos), Err(PointSelectionRefusal::NoNodeAtPosition)),
            "offset {pos}: {:?}",
            select(pos)
        );
    }
    for (offset, expected) in [
        (
            source.find("let m").unwrap(),
            "fn method(&self) { let m = 4; }",
        ),
        (source.find("let y").unwrap(), "fn outer() {"),
        (source.find("    \n    target").unwrap() + 2, "fn outer() {"),
    ] {
        let selected = select(offset).unwrap_or_else(|e| panic!("offset {offset}: {e:?}"));
        let SiteLocation::Source { text, .. } = selected.site.site else {
            panic!("source site")
        };
        assert_eq!(text, expected);
    }
}

#[test]
#[hardwon("#20388: Go local consts are not callable body origins")]
fn enclosing_entry_go_const_and_blank_lines() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    let source = "package p\nfunc outer() {\n    const N = 1\n\n    a()\n\n    b()\n}\nfunc a() {}\nfunc b() {}\n";
    let fixture = prepared_fixture(Language::Go, &[("main.go", source)]);
    let file = ProjectFile::new(fixture.project_root(), "main.go");
    let token = CancellationToken::default();
    let select = |offset| {
        select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(offset),
            &token,
        )
    };
    assert!(matches!(
        select(source.find("1\n").unwrap()),
        Err(PointSelectionRefusal::NoNodeAtPosition)
    ));
    for offset in [
        source.find("outer").unwrap(),
        source.find("\n\n    a()").unwrap() + 1,
        source.find("\n\n    b()").unwrap() + 1,
        source.find("a()\n").unwrap() + 1,
    ] {
        let selected = select(offset).unwrap_or_else(|e| panic!("offset {offset}: {e:?}"));
        let SiteLocation::Source { text, .. } = selected.site.site else {
            panic!("source site")
        };
        assert_eq!(text, "func outer() {");
    }
}

#[test]
#[hardwon("#20388: enclosing entry selection must not impose 1 MiB statement cap")]
fn enclosing_entry_large_source() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    let source = format!(
        "// {}\nfunc outer() {{\n\n    target()\n}}\nfunc target() {{}}\n",
        "padding padding padding padding padding padding padding padding padding padding\n// "
            .repeat(14_000)
    );
    let fixture = prepared_fixture(Language::Go, &[("main.go", &source)]);
    let file = ProjectFile::new(fixture.project_root(), "main.go");
    for offset in [
        source.find("target()\n").unwrap() + "target".len(),
        source.find("outer").unwrap(),
        source.find("func outer").unwrap(),
        source.find("\n\n    target").unwrap() + 1,
    ] {
        let selected = select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(offset),
            &CancellationToken::default(),
        )
        .unwrap_or_else(|e| panic!("offset {offset}: {e:?}"));
        let SiteLocation::Source { text, .. } = selected.site.site else {
            panic!("source site")
        };
        assert_eq!(text, "func outer() {");
    }
}

#[test]
#[hardwon("#20388: direct callee ownership must not admit compile-time calls")]
fn enclosing_entry_refuses_compile_time_callee() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    let source = "fn outer() { let n = const { sink() }; }\nconst fn sink() -> i32 { 1 }\n";
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    assert!(matches!(
        select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(source.find("sink()").unwrap()),
            &CancellationToken::default()
        ),
        Err(PointSelectionRefusal::NoNodeAtPosition)
    ));
}

#[test]
#[hardwon("#20388: nested callable headers select the inner procedure")]
fn enclosing_entry_nested_callable_headers() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    for (language, file_name, source, needle, expected) in [
        (
            Language::Go,
            "main.go",
            "package p\nfunc outer() { inner := func() { sink() }; _ = inner }\nfunc sink() {}\n",
            "func()",
            "func() { sink() }",
        ),
        (
            Language::Python,
            "app.py",
            "def outer():\n    def inner():\n        return 1\n    return inner()\n",
            "inner():",
            "def inner():",
        ),
    ] {
        let fixture = prepared_fixture(language, &[(file_name, source)]);
        let file = ProjectFile::new(fixture.project_root(), file_name);
        let point = select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(source.find(needle).unwrap()),
            &CancellationToken::default(),
        )
        .unwrap();
        let SiteLocation::Source { text, .. } = point.site.site else {
            panic!("source site")
        };
        assert_eq!(text, expected);
    }
}

#[test]
#[hardwon("#20388: nested declarations must not acquire their enclosing callable entry")]
fn enclosing_entry_rejects_nested_declaration_names() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    for (language, path, source, needle) in [
        (
            Language::Rust,
            "src/lib.rs",
            "fn outer() { const X: i32 = 1; }\n",
            "X:",
        ),
        (
            Language::Rust,
            "src/lib.rs",
            "fn outer() { const outer: i32 = 1; }\n",
            "outer:",
        ),
        (
            Language::Python,
            "app.py",
            "def outer():\n    class Inner:\n        x = 1\n",
            "Inner:",
        ),
    ] {
        let fixture = prepared_fixture(language, &[(path, source)]);
        let file = ProjectFile::new(fixture.project_root(), path);
        let result = select_enclosing_procedure_entry(
            &fixture.analyzer,
            &file,
            SourcePosition::ByteOffset(source.find(needle).unwrap()),
            &CancellationToken::default(),
        );
        assert!(
            matches!(result, Err(PointSelectionRefusal::NoNodeAtPosition)),
            "{result:?}"
        );
    }
}

#[test]
#[hardwon("#20388: callable signatures do not authorize compile-time expressions")]
fn enclosing_entry_narrow_signature_evidence() {
    use crate::program_point_selection::select_enclosing_procedure_entry;
    for (language, path, source, allowed, refused) in [
        (
            Language::Rust,
            "src/lib.rs",
            "const fn size() -> usize { 1 }\nfn outer(x: [u8; size()]) { target(); }\nfn target() {}\n",
            vec!["outer(", "x:"],
            vec!["size()]"],
        ),
        (
            Language::Rust,
            "src/lib.rs",
            "fn outer(x: [u8; 1]) { target(); }\nfn target() {}\n",
            vec!["outer(", "x:"],
            vec!["1]"],
        ),
        (
            Language::Rust,
            "src/lib.rs",
            "fn outer(x: [u8; const { 1 }]) -> i32 { 0 }\n",
            vec!["outer(", "x:"],
            vec!["const", "1 }", "i32"],
        ),
        (
            Language::Go,
            "main.go",
            "package p\nfunc target() {}\nfunc outer(x [len(\"ab\")]int) { target() }\n",
            vec!["func outer", "outer(", "target() }"],
            vec!["x [", "len(", ")]int"],
        ),
        (
            Language::Python,
            "app.py",
            "def make(): return 1\ndef target(): pass\ndef outer(x=make()):\n    target()\n",
            vec!["def outer", "outer(", "target()\n"],
            vec!["x=", "make()):"],
        ),
        (
            Language::Kotlin,
            "main.kt",
            "fun helper() {}\nfun target() {}\nfun f(): Int {\n    helper()\n\n    target()\n    return 0\n}\n",
            vec!["fun f()", "f():", "helper()\n", "target()\n"],
            vec!["Int", "\n\n    target"],
        ),
    ] {
        let fixture = prepared_fixture(language, &[(path, source)]);
        let file = ProjectFile::new(fixture.project_root(), path);
        let token = CancellationToken::default();
        let select = |offset| {
            select_enclosing_procedure_entry(
                &fixture.analyzer,
                &file,
                SourcePosition::ByteOffset(offset),
                &token,
            )
        };
        for needle in allowed {
            let offset = source.rfind(needle).unwrap();
            let selected =
                select(offset).unwrap_or_else(|error| panic!("{language:?} {needle}: {error:?}"));
            let SiteLocation::Source { text, .. } = selected.site.site else {
                panic!("source site")
            };
            assert!(
                text.contains(if language == Language::Kotlin {
                    "fun f()"
                } else {
                    "outer("
                }),
                "{text}"
            );
        }
        for needle in refused {
            let offset = source.rfind(needle).unwrap()
                + if needle == ")]int" {
                    2
                } else {
                    usize::from(needle.starts_with("\n\n"))
                };
            let result = select(offset);
            assert!(
                matches!(result, Err(PointSelectionRefusal::NoNodeAtPosition)),
                "{language:?} {needle}: {result:?}"
            );
        }
    }
}

/// The parameters of a compact record constructor stand in the record header,
/// outside the extent of the constructor that owns their points.
#[test]
fn a_compact_constructor_parameter_selects_its_point() {
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::procedure_source_extent;
    let source =
        "record Point(int x) {\n    Point { check(x); }\n    static void check(int v) {}\n}\n";
    let selected = select_in(
        Language::Java,
        "Point.java",
        source,
        SourcePosition::ByteOffset(source.find("int x").unwrap()),
        SiteRole::Binding,
    )
    .expect("the parameter has one point");
    let (start, end) = procedure_source_extent(selected.point.procedure().semantics());
    assert_eq!(&source[start..end], "Point { check(x); }");
}

/// A position selects the body of its owner once, and of no other procedure:
/// a refusal of an enclosing or a sibling body must not refuse the position.
#[test]
fn a_position_selects_only_its_owning_body_once() {
    use crate::program_point_selection::{
        select_enclosing_procedure_entry, select_program_point_with_hints,
    };
    use brokk_bifrost_analysis::analyzer::semantic::service::measure_candidate_selections;
    let source = "fn g() -> bool { true }\nfn outer() {\n    let _a = matches!(g(), true);\n    let _f = || { let _b = matches!(g(), true); g() };\n}\nfn sibling() { let _c = matches!(g(), true); }\n";
    let fixture = prepared_fixture(Language::Rust, &[("src/lib.rs", source)]);
    let file = ProjectFile::new(fixture.project_root(), "src/lib.rs");
    let token = CancellationToken::default();
    let in_closure = source.find("g() };").unwrap();
    let position = SourcePosition::ByteOffset(in_closure);
    let (selected, selections) = measure_candidate_selections(|| {
        select_program_point(&fixture.analyzer, &file, position, SiteRole::Call, &token)
    });
    selected.expect("the closure call has one point");
    assert_eq!(selections, 1, "call in a closure");
    let (selected, selections) = measure_candidate_selections(|| {
        select_enclosing_procedure_entry(&fixture.analyzer, &file, position, &token)
    });
    selected.expect("the closure encloses the call");
    assert_eq!(selections, 1, "entry of the closure");
    // The macro call has no point of its own. Its refusal selected the body, and
    // the hints of the line reuse it.
    let refused = SourcePosition::ByteOffset(source.rfind("matches").unwrap());
    let (result, selections) = measure_candidate_selections(|| {
        select_program_point_with_hints(
            &fixture.analyzer,
            &file,
            refused,
            SiteRole::Call,
            &SiteRole::Call,
            |_| true,
            &token,
        )
    });
    let refusal = result.expect_err("the macro call has no point");
    assert!(
        matches!(refusal.refusal, PointSelectionRefusal::UnsupportedNode(_)),
        "{refusal:?}"
    );
    assert_eq!(selections, 1, "{refusal:?}");
}
