use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupRequest;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_type::resolve_type_batch_with_budget;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::test_support::AnalyzerFixture;
use brokk_bifrost_test_macros::hardwon;

const MEMBER_SOURCE: &str = r#"class Engine:
    def start(self):
        pass


class Car:
    def __init__(self, engine: Engine):
        self.engine = engine


def drive(car: Car):
    car.engine.start()
"#;

const WIDGET_SOURCE: &str = "class Widget:\n    def paint(self):\n        pass\n";

const CONSUMER_SOURCE: &str =
    "from widget import Widget\n\n\ndef render(value: Widget):\n    return value\n";

fn resolve(
    files: &[(&str, &str)],
    path: &str,
    start_byte: usize,
    length: usize,
    budget: ReceiverAnalysisBudget,
) -> TypeLookupOutcome {
    let fixture = AnalyzerFixture::new_for_language(Language::Python, files);
    crate::prepare_python_workspace_for_test(&fixture.analyzer);
    let file = ProjectFile::new(fixture.project_root(), path);
    let mut outcomes = resolve_type_batch_with_budget(
        fixture.analyzer.analyzer(),
        vec![TypeLookupRequest {
            file,
            source: None,
            line: None,
            column: None,
            start_byte: Some(start_byte),
            end_byte: Some(start_byte + length),
        }],
        budget,
    );
    assert_eq!(outcomes.len(), 1);
    outcomes.pop().unwrap().0
}

/// The caret sits on `engine` in `car.engine.start()`.
fn member_expression(budget: ReceiverAnalysisBudget) -> TypeLookupOutcome {
    let start = MEMBER_SOURCE.find("car.engine").expect("member expression") + "car.".len();
    resolve(
        &[("app.py", MEMBER_SOURCE)],
        "app.py",
        start,
        "engine".len(),
        budget,
    )
}

/// The caret sits on `value`, a parameter annotated with an imported class.
fn imported_annotation(budget: ReceiverAnalysisBudget) -> TypeLookupOutcome {
    let start = CONSUMER_SOURCE.find("return value").expect("return") + "return ".len();
    resolve(
        &[
            ("widget.py", WIDGET_SOURCE),
            ("consumer.py", CONSUMER_SOURCE),
        ],
        "consumer.py",
        start,
        "value".len(),
        budget,
    )
}

/// Exhausting a budget axis on either shape stays a typed incomplete
/// outcome that names the axis, not a silent "no type".
#[test]
fn budget_exhaustion_on_either_python_shape_names_the_axis() {
    let no_rounds = ReceiverAnalysisBudget {
        max_resolution_rounds: 0,
        ..ReceiverAnalysisBudget::default()
    };
    for outcome in [member_expression(no_rounds), imported_annotation(no_rounds)] {
        assert_eq!(
            outcome.status,
            TypeLookupStatus::ExceededBudget(ReceiverBudgetLimit::ResolutionRounds),
            "{outcome:#?}"
        );
        assert!(outcome.types.is_empty(), "{outcome:#?}");
        assert_eq!(
            outcome.diagnostics[0].kind, "resolution_budget_exhausted",
            "{outcome:#?}"
        );
    }
}
#[test]
#[hardwon(
    "a0d8f4fd9414: Facade-imported Python class identity resolves through its explicit re-export chain within budget"
)]
fn facade_imported_class_identity_is_exact_and_budgeted() {
    let source =
        "from facade import PublicWidget\n\ndef render(value: PublicWidget):\n    return value\n";
    let files = [
        ("widget.py", WIDGET_SOURCE),
        (
            "package/__init__.py",
            "from widget import Widget as PublicWidget\n",
        ),
        ("facade.py", "from package import PublicWidget\n"),
        ("consumer.py", source),
    ];
    let start = source.find("return value").expect("return") + "return ".len();
    let result = resolve(
        &files,
        "consumer.py",
        start,
        "value".len(),
        INTERACTIVE_TYPE_LOOKUP_BUDGET,
    );
    assert_eq!(result.status, TypeLookupStatus::Resolved, "{result:#?}");
    assert_eq!(result.types.len(), 1, "{result:#?}");
    assert_eq!(result.types[0].fqn, "widget.Widget", "{result:#?}");
}

#[test]
fn later_class_declaration_replaces_a_wildcard_import_binding() {
    let start = CONSUMER_SOURCE.find("return value").expect("return") + "return ".len();
    for (declaration, expected) in [
        (
            "from external import *\nclass Widget: pass\n",
            vec!["widget.Widget"],
        ),
        (
            "class Widget: pass\nfrom external import *\n",
            vec!["widget.Widget"],
        ),
    ] {
        let result = resolve(
            &[("widget.py", declaration), ("consumer.py", CONSUMER_SOURCE)],
            "consumer.py",
            start,
            "value".len(),
            INTERACTIVE_TYPE_LOOKUP_BUDGET,
        );
        // #7764: an earlier class remains only an incomplete candidate
        // when the later star import can overwrite its name.
        if declaration.starts_with("class Widget") {
            assert_eq!(result.status, TypeLookupStatus::Incomplete, "{result:#?}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.kind == "python_lexical_selection_open"),
                "{result:#?}"
            );
        }
        assert_eq!(
            result
                .types
                .iter()
                .map(|ty| ty.fqn.as_str())
                .collect::<Vec<_>>(),
            expected,
            "{declaration}: {result:#?}",
        );
    }
}

/// A subscripted annotation names its outer class, never a type argument.
///
/// `-> Generator[Result, None, None]` on a generator method used to
/// resolve to `Result`, so a call to it was treated as returning the
/// yielded class and every generator member read after it was reported
/// absent. Only `Optional[X]` and a union name their arguments.
#[test]
fn a_subscripted_annotation_resolves_to_its_outer_class_not_its_arguments() {
    const PRELUDE: &str = concat!(
        "from typing import (\n",
        "    AsyncGenerator,\n",
        "    Awaitable,\n",
        "    Coroutine,\n",
        "    Generator,\n",
        "    Iterable,\n",
        "    Iterator,\n",
        "    Optional,\n",
        "    Union,\n",
        ")\n",
        "\n",
        "\n",
        "class Result:\n",
        "    pass\n",
        "\n",
        "\n",
        "class Other:\n",
        "    pass\n",
        "\n",
        "\n",
        "class Box:\n",
        "    pass\n",
        "\n",
        "\n",
    );
    for (annotation, expected) in [
        ("Result", vec!["app.Result"]),
        ("Optional[Result]", vec!["app.Result"]),
        ("Union[Result, None]", vec!["app.Result"]),
        ("Result | None", vec!["app.Result"]),
        ("Box[Result]", vec!["app.Box"]),
        ("Generator[Result, None, None]", vec![]),
        ("Iterator[Result]", vec![]),
        ("Iterable[Result]", vec![]),
        ("AsyncGenerator[Result, None]", vec![]),
        ("Awaitable[Result]", vec![]),
        ("Coroutine[None, None, Result]", vec![]),
        ("list[Result]", vec![]),
        ("dict[str, Result]", vec![]),
        ("Union[Result, Other]", vec![]),
    ] {
        let source = format!(
            "{PRELUDE}class Client:\n    def make(self) -> {annotation}:\n        raise NotImplementedError\n\n    def caller(self):\n        return self.make()\n"
        );
        let start = source.rfind("make").expect("call site");
        let result = resolve(
            &[("app.py", source.as_str())],
            "app.py",
            start,
            "make".len(),
            INTERACTIVE_TYPE_LOOKUP_BUDGET,
        );
        // #3813: without a selected typing provider Optional and Union
        // cannot be treated as proven standard-library symbols.
        if matches!(annotation, "Optional[Result]" | "Union[Result, None]") {
            assert_eq!(result.status, TypeLookupStatus::Incomplete, "{result:#?}");
            assert!(result.types.is_empty(), "{result:#?}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.kind == "python_provider_open"),
                "{result:#?}"
            );
            continue;
        }
        assert_eq!(
            result
                .types
                .iter()
                .map(|ty| ty.fqn.as_str())
                .collect::<Vec<_>>(),
            expected,
            "-> {annotation}: {result:#?}",
        );
    }
}

/// The reported types drop `types.NoneType` beside another type, but an
/// answer whose only type is NoneType still reports it.
#[test]
fn a_none_only_answer_still_reports_none_type() {
    let source = "def f():\n    value = None\n    return value\n";
    let start = source.rfind("value").expect("use site");
    let result = resolve(
        &[("app.py", source)],
        "app.py",
        start,
        "value".len(),
        INTERACTIVE_TYPE_LOOKUP_BUDGET,
    );
    assert_eq!(
        result
            .types
            .iter()
            .map(|ty| ty.fqn.as_str())
            .collect::<Vec<_>>(),
        ["types.NoneType"],
        "{result:#?}",
    );
}

const CLS_SOURCE: &str = concat!(
    "class Service:\n",
    "    @classmethod\n",
    "    def member(cls):\n",
    "        return 1\n",
    "\n",
    "    @classmethod\n",
    "    def build(cls):\n",
    "        return cls.member()\n",
    "\n",
    "\n",
    "class Sub(Service):\n",
    "    @classmethod\n",
    "    def member(cls):\n",
    "        return 2\n",
);

/// `cls` in a classmethod is the class Service or a subclass. Its type is a
/// complete type reference to Service even though a subclass may override
/// the member the call reaches.
#[test]
fn cls_in_a_classmethod_reports_its_class_as_a_complete_type_reference() {
    let start = CLS_SOURCE.find("cls.member").expect("cls receiver");
    let result = resolve(
        &[("app.py", CLS_SOURCE)],
        "app.py",
        start,
        "cls".len(),
        INTERACTIVE_TYPE_LOOKUP_BUDGET,
    );
    assert_eq!(result.status, TypeLookupStatus::Resolved, "{result:#?}");
    assert_eq!(
        result.target_kind,
        brokk_bifrost_analysis::analyzer::usages::target_kind::TypeLookupTargetKind::TypeReference,
        "{result:#?}"
    );
    assert_eq!(
        result
            .types
            .iter()
            .map(|ty| ty.fqn.as_str())
            .collect::<Vec<_>>(),
        ["app.Service"],
        "{result:#?}"
    );
}

fn definition_for_selection_reason(
    source: &str,
    name: &str,
) -> brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source,
    };
    let fixture = AnalyzerFixture::new_for_language(Language::Python, &[("app.py", source)]);
    crate::prepare_python_workspace_for_test(&fixture.analyzer);
    let file = ProjectFile::new(fixture.project_root(), "app.py");
    let start = source.rfind(name).expect("reference");
    let request = DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(start),
        end_byte: Some(start + name.len()),
    };
    resolve_definition_batch_with_source(
        fixture.analyzer.analyzer(),
        vec![request],
        file,
        std::sync::Arc::from(source),
    )
    .remove(0)
}

#[test]
#[hardwon("#21805: a Python receiver-prefix content bound lost its selection label")]
fn receiver_prefix_bound_declares_selection_reason() {
    let mut source = String::from("def run(value):\n    value");
    for _ in 0..129 {
        source.push_str(".next()");
    }
    source.push_str(".find()\n");
    let outcome = definition_for_selection_reason(&source, "find");
    assert_eq!(outcome.status, brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete, "{outcome:#?}");
    assert_eq!(
        outcome.selection_reason,
        Some("python_receiver_prefix_bound"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon("#21805: a module-qualified Python external provider gap lost its selection label")]
fn external_provider_open_declares_selection_reason() {
    let source =
        "import missing_m2_provider\n\ndef probe():\n    missing_m2_provider.qualified()\n";
    let outcome = definition_for_selection_reason(source, "qualified");
    // The consumer certifies this particular import as an unindexed boundary
    // after projection; the producer's binding reason remains available.
    assert_eq!(outcome.status, brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::UnresolvableImportBoundary, "{outcome:#?}");
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|d| d.kind == "python_provider_open"),
        "{outcome:#?}"
    );
    assert_eq!(
        outcome.selection_reason,
        Some("python_provider_open"),
        "{outcome:#?}"
    );
}

#[test]
#[hardwon(
    "#21925: direct deletion opens an initialized Python instance field while value-less writes preserve it"
)]
fn direct_del_opens_initialized_instance_field() {
    for (statement, opened) in [
        ("pass", false),
        ("del self.x", true),
        ("del (self).x", true),
        ("self.x += 1", false),
        ("self.x, _ = pair", false),
        ("for self.x in xs: pass", false),
        ("with cm as self.x: pass", false),
    ] {
        let source = format!(
            "class Value:\n    pass\nclass Owner:\n    x: Value\n    def __init__(self):\n        self.x = Value()\n    def modify(self, pair, xs, cm):\n        {statement}\n    def read(self):\n        return self.x\n"
        );
        let start = source.rfind("self.x").unwrap() + 5;
        let outcome = resolve(
            &[("app.py", &source)],
            "app.py",
            start,
            1,
            INTERACTIVE_TYPE_LOOKUP_BUDGET,
        );
        if opened {
            assert_eq!(
                outcome.status,
                TypeLookupStatus::Incomplete,
                "{statement}: {outcome:#?}"
            );
        } else {
            assert_eq!(
                outcome.status,
                TypeLookupStatus::Resolved,
                "{statement}: {outcome:#?}"
            );
            assert!(
                outcome.types.iter().any(|ty| ty.fqn.ends_with(".Value")),
                "{statement}: {outcome:#?}"
            );
        }
    }
}

#[test]
#[hardwon("#21925: direct deletions nominate their real reference once in reverse navigation")]
fn direct_delete_unproven_candidates_are_not_duplicated() {
    use brokk_bifrost_analysis::analyzer::usages::find_usages;
    let source = "class Owner:\n    x: int = 1\n    def drop(self):\n        del self.x\n        del Owner.x\n";
    let fixture = AnalyzerFixture::new_for_language(Language::Python, &[("app.py", source)]);
    crate::prepare_python_workspace_for_test(&fixture.analyzer);
    let analyzer = fixture.analyzer.analyzer();
    let declarations = analyzer.get_all_declarations();
    let target = declarations
        .iter()
        .find(|unit| unit.is_field() && unit.short_name().ends_with(".x"))
        .unwrap_or_else(|| panic!("field declaration: {declarations:?}"))
        .clone();
    let result = find_usages(analyzer, &[target]);
    let hits = match &result {
        brokk_bifrost_analysis::analyzer::usages::FuzzyResult::Incomplete {
            unproven_by_overload,
            ..
        } => unproven_by_overload
            .values()
            .flat_map(|hits| hits.iter())
            .collect::<Vec<_>>(),
        _ => panic!("missing usage evidence: {result:?}"),
    };
    for needle in ["del self.x", "del Owner.x"] {
        let start = source.find(needle).unwrap() + needle.len() - 1;
        assert_eq!(
            hits.iter().filter(|hit| hit.start_offset == start).count(),
            1,
            "{needle}: {result:?}"
        );
    }
}

#[test]
#[hardwon(
    "#21925: definition navigation for direct deletes keeps one source-backed candidate while incomplete"
)]
fn direct_delete_definition_retains_single_candidate() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, DefinitionLookupStatus, resolve_definition_batch_with_source,
    };
    let source = "class Owner:\n    x: int = 1\n    def drop(self):\n        del self.x\n        del Owner.x\n";
    let fixture = AnalyzerFixture::new_for_language(Language::Python, &[("app.py", source)]);
    crate::prepare_python_workspace_for_test(&fixture.analyzer);
    let file = ProjectFile::new(fixture.project_root(), "app.py");
    let requests = ["del self.x", "del Owner.x"].map(|needle| {
        let start = source.find(needle).unwrap() + needle.len() - 1;
        DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 1),
        }
    });
    let outcomes = resolve_definition_batch_with_source(
        fixture.analyzer.analyzer(),
        requests.into_iter().collect(),
        file,
        std::sync::Arc::from(source),
    );
    assert_eq!(outcomes.len(), 2);
    for outcome in outcomes {
        assert_eq!(
            outcome.status,
            DefinitionLookupStatus::Incomplete,
            "{outcome:#?}"
        );
        assert_eq!(outcome.definitions.len(), 1, "{outcome:#?}");
        assert!(
            outcome.definitions[0].short_name().ends_with(".x"),
            "{outcome:#?}"
        );
    }
}

#[test]
#[hardwon(
    "#21925: persisted and incrementally refreshed deletion facts agree with a fresh workspace"
)]
fn direct_delete_persistent_reopen_and_update_agree() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    let before = "class Value:\n    pass\nclass Owner:\n    x: Value\n    def __init__(self):\n        self.x = Value()\n    def modify(self):\n        pass\n    def read(self):\n        return self.x\n";
    let after = before.replace(
        "        pass\n    def read",
        "        del self.x\n    def read",
    );
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("app.py", before)
        .build();
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("workspace.db");
    let build = || {
        let project = fixture.project_dyn();
        let context = store_context_from_store(
            project.as_ref(),
            Arc::new(AnalyzerStore::open_persistent(&database).unwrap()),
            false,
        );
        WorkspaceAnalyzer::build_with_store_context_for_test(project, Default::default(), context)
            .unwrap()
    };
    let query = |workspace: &WorkspaceAnalyzer, source: &str| {
        crate::prepare_python_workspace_for_test(workspace);
        let file = ProjectFile::new(fixture.root(), "app.py");
        let start = source.rfind("self.x").unwrap() + 5;
        resolve_type_batch_with_budget(
            workspace.analyzer(),
            vec![TypeLookupRequest {
                file,
                source: None,
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + 1),
            }],
            INTERACTIVE_TYPE_LOOKUP_BUDGET,
        )
        .pop()
        .unwrap()
        .0
        .status
    };
    let workspace = build();
    assert_eq!(query(&workspace, before), TypeLookupStatus::Resolved);
    std::fs::write(fixture.root().join("app.py"), &after).unwrap();
    let workspace = workspace.update(&BTreeSet::from([ProjectFile::new(
        fixture.root(),
        "app.py",
    )]));
    let updated = query(&workspace, &after);
    assert_eq!(updated, TypeLookupStatus::Incomplete);
    let offset = after.rfind("self.x").unwrap() + 5;
    assert_eq!(
        updated,
        resolve(
            &[("app.py", &after)],
            "app.py",
            offset,
            1,
            INTERACTIVE_TYPE_LOOKUP_BUDGET
        )
        .status
    );
    drop(workspace);
    let reopened = build();
    assert_eq!(query(&reopened, &after), updated);
}
