use super::*;
use brokk_bifrost_test_macros::hardwon;

fn definitions(source: &str) -> CodeQueryResult {
    let (_project, workspace) = inline_project::python_workspace(&[("sample.py", source)]);
    execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &CodeQuery::from_source("(python-variable-definitions (python-variable-of (bindings)))")
            .expect("query"),
    )
}

#[test]
#[hardwon("c3f43da338ee: qualified ancestry borrowed an unrelated local base's methods")]
fn qualified_bases_do_not_borrow_local_methods() {
    let result = definitions(
        "class Base:\n    def m(self): pass\nclass Child(ns.Base):\n    def m(self): pass\nclass Local(Base):\n    def m(self): pass\n",
    );
    for (line, expected) in [(4, None), (6, Some(true))] {
        let rows = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::PythonRuleFact { value }
                    if value.range.start_line == line =>
                {
                    Some(value)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1, "{result:#?}");
        assert_eq!(rows[0].is_overriding_method, expected, "{result:#?}");
    }
}

#[test]
#[hardwon("c3f43da338ee: transitive builtin object ancestry made override answers unknown")]
fn transitive_object_is_a_known_root() {
    let result = definitions("class A(object):\n    pass\nclass B(A):\n    def m(self): pass\n");
    let rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonRuleFact { value } if value.range.start_line == 4 => {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1, "{result:#?}");
    assert_eq!(rows[0].is_overriding_method, Some(false), "{result:#?}");
}

#[test]
fn definitions_preserve_parameter_assignment_and_decorator_flags() {
    let source = "import pytest as p\nimport unittest as u\ndef f(x, y=y, z=other): pass\ndef g():\n    x=x\n    y=x\n    a: int\n    b: int = 1\n    n=1\n    n=n+1\n@decorate\nclass C: pass\nclass D: pass\n@p.fixture\ndef fixture(): pass\n@u.fixture\ndef nonfixture(): pass\n@p.mark\ndef marked(): pass\ndef plain(): pass\n";
    let result = definitions(source);
    let facts = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::PythonRuleFact { value } => value.as_ref(),
            other => panic!("unexpected {other:?}"),
        })
        .collect::<Vec<_>>();
    for (line, name, optimizing, assignment, annotation, decorated) in [
        (3, "x", false, false, false, false),
        (3, "y", true, false, false, false),
        (3, "z", false, false, false, false),
        (5, "x", false, true, false, false),
        (6, "y", false, false, false, false),
        (7, "a", false, false, true, false),
        (8, "b", false, false, false, false),
    ] {
        let rows = facts
            .iter()
            .filter(|fact| fact.range.start_line == line && fact.name.as_deref() == Some(name))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1, "{line}:{name}: {result:#?}");
        let row = rows[0];
        assert_eq!(
            (
                row.optimizing_parameter,
                row.self_assignment,
                row.annotation_only,
                row.is_decorated
            ),
            (
                Some(optimizing),
                Some(assignment),
                Some(annotation),
                Some(decorated)
            ),
            "{line}:{name}: {result:#?}"
        );
    }
    let last = facts
        .iter()
        .find(|fact| fact.range.start_line == 10)
        .expect("final assignment");
    assert_eq!(last.definition_is_unused, Some(true), "{result:#?}");
}

#[test]
fn local_methods_distinguish_both_override_directions() {
    let result = definitions(
        "class A(object):\n    def m(self): pass\nclass B(A, metaclass=type):\n    def m(self): pass\n",
    );
    for (line, expected) in [
        (2, (Some(false), Some(true))),
        (4, (Some(true), Some(false))),
    ] {
        let rows = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::PythonRuleFact { value }
                    if value.range.start_line == line =>
                {
                    Some(value)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1, "{result:#?}");
        assert_eq!(
            (rows[0].is_overriding_method, rows[0].is_overridden_method),
            expected,
            "{result:#?}"
        );
    }
}

#[test]
fn abstract_like_callable_definitions() {
    let source = r#"from typing import overload, overload as tov, Protocol as P, TYPE_CHECKING
from typing_extensions import overload as ov, Protocol as EP
import typing as t
import typing_extensions
from abc import abstractmethod
if TYPE_CHECKING:
    from typing import overload as checked, Protocol as CP
@overload
def a(a): return 1
@ov
def b(b): return 1
@t.overload
def c(c): return 1
@typing_extensions.overload
def d(d): return 1
@checked
def e(e): return 1
@tov
def u(u): return 1
@abstractmethod
def f(f): pass
class A(P):
    def g(g): return 1
class B(EP[int]):
    def h(h): return 1
class C(t.Protocol):
    def i(i): return 1
class D(typing_extensions.Protocol[int]):
    def j(j): return 1
class E(CP):
    def k(k): return 1
class Child(A):
    def l(l): pass
class Protocol: pass
class Ordinary(Protocol):
    def m(m): pass
def n(n): ...
def o(o): 'doc'
def p(p):
    'doc'
    ...
def q(q): pass
def r(r): raise NotImplementedError
def s(s): return 1
"#;
    for (case, expected) in [
        (
            "from typing import Protocol as P\nP = ConcreteBase\nclass C(P):\n    def method(arg): return 1\n",
            false,
        ),
        (
            "from typing import Protocol\nclass Protocol: pass\nclass C(Protocol):\n    def method(arg): return 1\n",
            false,
        ),
        (
            "from typing import overload as ov\nov = other\n@ov\ndef method(arg): return 1\n",
            false,
        ),
        (
            "@ov\ndef method(arg): return 1\nfrom typing import overload as ov\n",
            false,
        ),
        (
            "class C(P):\n    def method(arg): return 1\nfrom typing import Protocol as P\n",
            false,
        ),
        (
            "def outer():\n    from typing import Protocol as P\n    class C(P):\n        def method(arg): return 1\n",
            true,
        ),
        (
            "try:\n    from typing_extensions import Protocol as P\nexcept ImportError:\n    from typing import Protocol as P\nclass C(P):\n    def method(arg): return 1\n",
            true,
        ),
        (
            "from typing import overload as ov\ndef helper():\n    global ov\n    from other import decorator as ov\n@ov\ndef method(arg): return 1\n",
            false,
        ),
        (
            "def outer():\n    from typing import overload as ov\n    def helper():\n        nonlocal ov\n        from other import decorator as ov\n    @ov\n    def method(arg): return 1\n",
            false,
        ),
        (
            "import typing as t\nt.overload = instrument\n@t.overload\ndef method(arg): return 1\n",
            false,
        ),
        (
            "import typing as t\nt.Protocol = ConcreteBase\nclass C(t.Protocol):\n    def method(arg): return 1\n",
            false,
        ),
        (
            "import typing\ntyping.overload = instrument\nfrom typing import overload as ov\n@ov\ndef method(arg): return 1\n",
            false,
        ),
        (
            "import typing\ntyping.Protocol = ConcreteBase\nfrom typing import Protocol as P\nclass C(P):\n    def method(arg): return 1\n",
            false,
        ),
        (
            "import typing_extensions as t\nt.Protocol = ConcreteBase\ntry:\n    from typing_extensions import Protocol as P\nexcept ImportError:\n    from typing import Protocol as P\nclass C(P):\n    def method(arg): return 1\n",
            false,
        ),
        (
            "import other as o\n@o.overload\ndef earlier(unused): return 1\nimport typing_extensions as t\nt.overload = instrument\n@t.overload\ndef method(arg): return 1\n",
            false,
        ),
        (
            "from proj import deco as ov\nclass Outer:\n    from typing import overload as ov\n    class Inner:\n        @ov\n        def method(self, arg): return 1\n",
            false,
        ),
        (
            "from typing import overload as ov\n@(ov)\ndef method(arg): return 1\n",
            true,
        ),
        (
            "from typing import Protocol as P\nclass C((P[int])):\n    def method(arg): return 1\n",
            true,
        ),
        ("def method(arg): (...)\n", true),
        ("def method(arg):\n    'doc'\n    ((...))\n", true),
        ("def method(arg): f'{notify()}'\n", false),
        ("def method(arg): b'bytes'\n", false),
        ("def method(arg): 'first ' 'second'\n", true),
    ] {
        let result = definitions(case);
        let row = result
            .results
            .iter()
            .find_map(|item| match &item.value {
                CodeQueryResultValue::PythonRuleFact { value }
                    if value.name.as_deref() == Some("arg")
                        && value.definition_kind == Some("parameter") =>
                {
                    Some(value)
                }
                _ => None,
            })
            .expect("parameter row");
        assert_eq!(row.is_abstract, Some(expected), "{case}");
    }
    let bare_protocol =
        definitions("from typing import Protocol\nclass Bare(Protocol):\n    def v(v): return 1\n");
    assert!(
        bare_protocol
            .results
            .iter()
            .any(|item| matches!(&item.value,
        CodeQueryResultValue::PythonRuleFact { value } if value.name.as_deref() == Some("v")
            && value.definition_kind == Some("parameter") && value.is_abstract == Some(true)))
    );
    let result = definitions(source);
    for (name, expected) in [
        ('a', true),
        ('b', true),
        ('c', true),
        ('d', true),
        ('e', true),
        ('f', true),
        ('g', true),
        ('h', true),
        ('i', true),
        ('j', true),
        ('k', true),
        ('l', false),
        ('m', false),
        ('n', true),
        ('o', true),
        ('p', true),
        ('q', false),
        ('r', false),
        ('s', false),
        ('u', true),
    ] {
        let name = name.to_string();
        let rows: Vec<_> = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::PythonRuleFact { value }
                    if value.name.as_deref() == Some(&name)
                        && value.definition_kind == Some("parameter") =>
                {
                    Some(value)
                }
                _ => None,
            })
            .collect();
        assert_eq!(rows.len(), 1, "{name}: {result:#?}");
        assert_eq!(rows[0].is_abstract, Some(expected), "{name}");
    }
}
