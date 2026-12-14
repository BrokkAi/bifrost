//! Python declaration steps on one large file: a request reads and parses the
//! file at most once, however many declarations it visits.

use super::super::python_rule_facts::{list_concatenation_scans, python_parses};
use super::*;
use brokk_bifrost_test_macros::hardwon;
use std::fmt::Write as _;

/// One base class and `classes` subclasses in one module. Each subclass has
/// an undocumented public method, a mutable default, a branching destructor
/// that exits and handles a module-local exception, the iterator protocol, an
/// ordering method, an implicitly concatenated string, a not-implemented
/// raise and an item lookup that raises the wrong exception. So every
/// declaration, seed and procedure step below visits many rows of this one
/// file, and the hierarchy steps reach the base class in the same file.
fn many_class_module(classes: usize) -> String {
    let mut source = String::from(
        "class LocalError(Exception):\n    pass\n\n\nclass Base:\n    def __init__(self):\n        self.value = 1\n\n    def __ne__(self, other):\n        return not self == other\n\n\n",
    );
    for index in 0..classes {
        writeln!(
            source,
            "class Derived{index}(Base):\n    def value(self):\n        return {index}\n\n    def collect(self, items=[]):\n        items.append(self)\n        return items\n\n    def __del__(self):\n        if self.value:\n            exit()\n        elif self.value is None:\n            print(2)\n        for item in range(3):\n            if item:\n                print(item)\n        try:\n            raise LocalError()\n        except LocalError:\n            pass\n\n    def __iter__(self):\n        return self\n\n    def __next__(self):\n        raise StopIteration\n\n    def __lt__(self, other):\n        return False\n\n    def labels(self):\n        return [\"a\" \"b\", \"c\"]\n\n    def todo(self):\n        raise NotImplemented\n\n    def __getitem__(self, key):\n        raise ValueError(key)\n\n"
        )
        .expect("write to a String");
    }
    source
}

#[test]
#[hardwon(
    "#14584: Python declaration steps copied and re-parsed the whole file for every declaration"
)]
fn python_declaration_steps_parse_each_file_once_per_request() {
    let classes = 20;
    let source = many_class_module(classes);
    let (_project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    for (query, minimum_rows) in [
        (
            "(python-documentation (enclosing-decl (union (language python (function)) (language python (method)))))",
            classes * 6,
        ),
        (
            "(python-useless-class (enclosing-decl (language python (class))))",
            classes,
        ),
        (
            "(python-attribute-shadows-method (enclosing-decl (language python (class))))",
            classes,
        ),
        (
            "(python-modification-of-default-value (enclosing-decl (union (language python (function)) (language python (method)))))",
            classes,
        ),
        (
            "(python-overly-complex-delete (enclosing-decl (language python (method :name \"__del__\"))))",
            classes,
        ),
        (
            "(mro-members (enclosing-decl (language python (class))))",
            classes,
        ),
        (
            "(python-iterator-return-protocol (procedure-of (language python (method :name \"__iter__\"))))",
            classes,
        ),
        (
            "(python-implicit-string-concatenation (language python (string_literal)))",
            classes,
        ),
        (
            "(python-raise-not-implemented (language python (throw)))",
            classes,
        ),
        ("(python-raise-legality (language python (throw)))", classes),
        (
            "(python-special-method-raise (language python (throw)))",
            classes,
        ),
        (
            "(procedure-return-profile (procedure-of (language python (callable))))",
            classes,
        ),
    ] {
        let mut code_query = CodeQuery::from_source(query).expect("query");
        code_query.limit = 1000;
        let before = python_parses::count(&source);
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &code_query,
        );
        let parses = python_parses::count(&source) - before;
        assert!(
            result.results.len() >= minimum_rows,
            "{query}: expected at least {minimum_rows} rows from one file, got {}: {}",
            result.results.len(),
            result.render_text()
        );
        // Exactly one: every step parses the file, and none parses it twice.
        assert_eq!(
            parses, 1,
            "{query}: Python parses of one file in one request"
        );
    }
}

/// The request memo holds one file. A step that alternates between a class's
/// file and its base class's file in another module reads each file again at
/// every switch. This reports that count and holds it to the cost before the
/// memo existed: one read and parse of each file per class visited.
#[test]
fn cross_file_ancestors_parse_at_most_once_per_class_and_file() {
    let classes = 40;
    let module = many_class_module(classes);
    let (base, derived) = module
        .split_once("class Derived0(Base):")
        .expect("the module starts with its base class");
    let base = base.to_owned();
    let derived = format!("from base import Base, LocalError\n\n\nclass Derived0(Base):{derived}");
    let (_project, workspace) =
        inline_project::python_workspace(&[("base.py", &base), ("derived.py", &derived)]);
    let query = "(python-attribute-shadows-method (enclosing-decl (where \"derived.py\" (language python (class)))))";
    let (base_before, derived_before) =
        (python_parses::count(&base), python_parses::count(&derived));
    let mut code_query = CodeQuery::from_source(query).expect("query");
    code_query.limit = 1000;
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &code_query,
    );
    let base_parses = python_parses::count(&base) - base_before;
    let derived_parses = python_parses::count(&derived) - derived_before;
    eprintln!(
        "{classes} classes: {derived_parses} parses of derived.py, {base_parses} of base.py, {} rows",
        result.results.len()
    );
    assert!(result.results.len() >= classes, "{}", result.render_text());
    assert!(derived_parses <= classes && base_parses <= classes);
}

/// Every seed of a list looks the list up in a memo: a 10-part concatenation
/// has 11 seeds, and the list is examined once whether or not it qualifies.
#[test]
#[hardwon(
    "#20454: every seed of a concatenation rescanned the whole list, quadratic in its parts and elements"
)]
fn each_list_is_examined_once_however_many_seeds_it_has() {
    let run = |source: &str| {
        let (_project, workspace) = inline_project::python_workspace(&[("lists.py", source)]);
        let mut code_query = CodeQuery::from_source(
            "(python-implicit-string-concatenation (language python (string_literal)))",
        )
        .expect("query");
        code_query.limit = 1000;
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &code_query,
        )
        .results
        .len()
    };
    let parts = (0..10)
        .map(|index| format!("\"part{index}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let others = (0..20)
        .map(|index| format!("\"other{index}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let qualifying =
        format!("# each_list_is_examined_once qualifying\nvalues = [{parts}, {others}]\n");
    assert_eq!(run(&qualifying), 1);
    assert_eq!(list_concatenation_scans::count(&qualifying), 1);

    // Ten two-part groups in one list reach the memo from twenty seeds.
    let groups = (0..10)
        .map(|index| format!("\"group{index}a\" \"group{index}b\""))
        .collect::<Vec<_>>()
        .join(", ");
    let many_groups =
        format!("# each_list_is_examined_once groups\nvalues = [{groups}, {others}]\n");
    assert_eq!(run(&many_groups), 10);
    assert_eq!(list_concatenation_scans::count(&many_groups), 1);

    let lonely =
        format!("# each_list_is_examined_once lonely\nvalues = [{parts}, first, second]\n");
    assert_eq!(run(&lonely), 0);
    assert_eq!(list_concatenation_scans::count(&lonely), 1);
}
