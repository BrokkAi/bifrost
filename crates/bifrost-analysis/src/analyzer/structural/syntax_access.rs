//! Syntax-level access classification shared by structural consumers.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDisposition {
    Read,
    Write,
    ReadWrite,
    WriteReadUndecided,
    Neither,
    Transparent,
    Undecided,
}

use crate::analyzer::Language;
use brokk_bifrost_core::analyzer::tree_walk::is_field_child as field_is;
use tree_sitter::Node;

// Every entry describes the relationship between an immediate child and its
// parent. Position-dependent rules are interpreted by the same walk.
#[derive(Clone, Copy)]
enum Rule {
    Container,
    Read,
    First,
    Field(&'static str),
    Member(&'static str),
    Assignment,
    Augmented,
    For,
    Delete,
    Unary,
    Update,
    Argument,
    AsPattern,
    Named,
    NamedMember,
    AttributeArgument,
    Ref,
    UnknownReference,
    FixedInitializer,
    TypePath,
    TypeOnly,
    TypeField(&'static str),
    TypeUncertain,
    ComputedKey,
    ConditionalAccess,
    Second,
}

const PYTHON: &[(&str, Rule)] = &[
    ("type", Rule::UnknownReference),
    ("attribute", Rule::Member("attribute")),
    ("assignment", Rule::Assignment),
    ("augmented_assignment", Rule::Augmented),
    ("named_expression", Rule::Named),
    ("for_statement", Rule::For),
    ("for_in_clause", Rule::For),
    ("delete_statement", Rule::Delete),
    ("as_pattern", Rule::AsPattern),
    ("as_pattern_target", Rule::Container),
    ("parenthesized_expression", Rule::First),
    ("pattern_list", Rule::Container),
    ("expression_list", Rule::Container),
    ("tuple", Rule::Container),
    ("list", Rule::Container),
    ("list_splat", Rule::Container),
    ("parenthesized_list_splat", Rule::Container),
    ("list_pattern", Rule::Container),
    ("tuple_pattern", Rule::Container),
    ("list_splat_pattern", Rule::Container),
    ("dictionary_splat_pattern", Rule::Container),
];
const CSHARP: &[(&str, Rule)] = &[
    ("initializer_expression", Rule::Read),
    ("attribute_argument", Rule::AttributeArgument),
    ("with_initializer", Rule::NamedMember),
    ("anonymous_object_creation_expression", Rule::NamedMember),
    ("ref_expression", Rule::Ref),
    ("makeref_expression", Rule::UnknownReference),
    ("variable_declarator", Rule::FixedInitializer),
    ("member_access_expression", Rule::Member("name")),
    ("member_binding_expression", Rule::Member("name")),
    ("element_binding_expression", Rule::Read),
    ("conditional_access_expression", Rule::ConditionalAccess),
    ("assignment_expression", Rule::Assignment),
    ("foreach_statement", Rule::For),
    ("parenthesized_expression", Rule::First),
    ("tuple_expression", Rule::Container),
    ("argument", Rule::Argument),
    ("prefix_unary_expression", Rule::Unary),
    ("postfix_unary_expression", Rule::Unary),
];
const JS: &[(&str, Rule)] = &[
    ("member_expression", Rule::Member("property")),
    ("assignment_expression", Rule::Assignment),
    ("augmented_assignment_expression", Rule::Augmented),
    ("for_in_statement", Rule::For),
    ("update_expression", Rule::Update),
    ("unary_expression", Rule::Unary),
    ("parenthesized_expression", Rule::First),
    ("array_pattern", Rule::Container),
    ("object_pattern", Rule::Container),
    ("rest_pattern", Rule::Container),
    ("assignment_pattern", Rule::Field("left")),
    ("object_assignment_pattern", Rule::Field("left")),
    ("pair_pattern", Rule::Field("value")),
];
const TS: &[(&str, Rule)] = &[
    ("computed_property_name", Rule::ComputedKey),
    ("type_query", Rule::TypeOnly),
    ("type_annotation", Rule::TypeOnly),
    ("type_alias_declaration", Rule::TypeField("value")),
    ("subscript_expression", Rule::TypePath),
    ("call_expression", Rule::TypePath),
    ("arguments", Rule::TypePath),
    ("instantiation_expression", Rule::TypePath),
    ("adding_type_annotation", Rule::TypeUncertain),
    ("asserts_annotation", Rule::TypeUncertain),
    ("omitting_type_annotation", Rule::TypeUncertain),
    ("opting_type_annotation", Rule::TypeUncertain),
    ("type_predicate_annotation", Rule::TypeUncertain),
    ("array_type", Rule::TypeUncertain),
    ("conditional_type", Rule::TypeUncertain),
    ("constraint", Rule::TypeUncertain),
    ("constructor_type", Rule::TypeUncertain),
    ("default_type", Rule::TypeUncertain),
    ("flow_maybe_type", Rule::TypeUncertain),
    ("function_type", Rule::TypeUncertain),
    ("generic_type", Rule::TypeUncertain),
    ("implements_clause", Rule::TypeUncertain),
    ("index_type_query", Rule::TypeUncertain),
    ("infer_type", Rule::TypeUncertain),
    ("intersection_type", Rule::TypeUncertain),
    ("lookup_type", Rule::TypeUncertain),
    ("mapped_type_clause", Rule::TypeUncertain),
    ("optional_type", Rule::TypeUncertain),
    ("parenthesized_type", Rule::TypeUncertain),
    ("readonly_type", Rule::TypeUncertain),
    ("rest_type", Rule::TypeUncertain),
    ("template_type", Rule::TypeUncertain),
    ("tuple_type", Rule::TypeUncertain),
    ("type_arguments", Rule::TypeUncertain),
    ("type_predicate", Rule::TypeUncertain),
    ("union_type", Rule::TypeUncertain),
    ("type_assertion", Rule::Second),
    ("as_expression", Rule::First),
    ("satisfies_expression", Rule::First),
    ("non_null_expression", Rule::First),
];

fn named_non_extra(parent: Node<'_>, index: usize) -> Option<Node<'_>> {
    let mut cursor = parent.walk();
    parent
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .nth(index)
}

fn next_non_extra(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(next) = node.next_sibling() {
        if !next.is_extra() {
            return Some(next);
        }
        node = next;
    }
    None
}

fn ref_disposition(node: Node<'_>) -> AccessDisposition {
    use AccessDisposition::{Read, ReadWrite, Undecided};
    let Some(declarator) = node
        .parent()
        .filter(|parent| parent.kind() == "variable_declarator")
    else {
        return Undecided;
    };
    let Some(declaration) = declarator
        .parent()
        .filter(|parent| parent.kind() == "variable_declaration")
    else {
        return Undecided;
    };
    if !declaration
        .parent()
        .is_some_and(|parent| parent.kind() == "local_declaration_statement")
    {
        return Undecided;
    }
    let Some(ref_type) = declaration
        .child_by_field_name("type")
        .filter(|ty| !ty.has_error())
        .and_then(|ty| {
            if ty.kind() == "scoped_type" {
                ty.child_by_field_name("type")
            } else {
                Some(ty)
            }
        })
        .filter(|ty| ty.kind() == "ref_type" && !ty.has_error())
    else {
        return Undecided;
    };
    let mut previous = node.prev_sibling();
    while previous.is_some_and(|sibling| sibling.is_extra()) {
        previous = previous.and_then(|sibling| sibling.prev_sibling());
    }
    if previous.is_none_or(|sibling| sibling.kind() != "=") {
        return Undecided;
    }
    let mut cursor = ref_type.walk();
    if ref_type
        .children(&mut cursor)
        .any(|child| child.kind() == "readonly")
    {
        Read
    } else {
        ReadWrite
    }
}

// A runtime computed key is read; declarations in erased TS contexts cannot
// prove a runtime access. Limit the ancestry scan and fail closed at the cap.
fn computed_key_disposition(node: Node<'_>) -> AccessDisposition {
    use AccessDisposition::{Read, Undecided};
    let Some(owner) = node.parent() else {
        return Undecided;
    };
    if matches!(
        owner.kind(),
        "property_signature" | "method_signature" | "abstract_method_signature" | "index_signature"
    ) {
        return Undecided;
    }
    if owner.kind() != "public_field_definition" {
        return Read;
    }
    let mut cursor = owner.walk();
    if owner
        .children(&mut cursor)
        .any(|child| matches!(child.kind(), "declare" | "abstract"))
    {
        return Undecided;
    }
    let mut ancestor = Some(owner);
    for _ in 0..32 {
        let Some(current) = ancestor else { return Read };
        if current.kind() == "ambient_declaration" {
            return Undecided;
        }
        ancestor = current.parent();
    }
    Undecided
}

fn token(parent: Node<'_>, field: &str) -> Option<&'static str> {
    parent.child_by_field_name(field).map(|n| n.kind())
}

fn operator(parent: Node<'_>) -> Option<&str> {
    token(parent, "operator").or_else(|| {
        let mut cursor = parent.walk();
        parent
            .children(&mut cursor)
            .find(|n| {
                !n.is_named()
                    && matches!(
                        n.kind(),
                        "=" | "++"
                            | "--"
                            | "ref"
                            | "out"
                            | "in"
                            | "+"
                            | "-"
                            | "!"
                            | "~"
                            | "^"
                            | "*"
                            | "&"
                    )
            })
            .map(|n| n.kind())
    })
}

// Existing annotation recognition is shared with Python resolution. The
// grammar's `type` node also covers lazy PEP 695 alias values and bounds.
fn python_type_context(mut node: Node<'_>) -> bool {
    if node.kind() == "type" || brokk_bifrost_python::syntax::python_node_is_in_annotation(node) {
        return true;
    }
    while let Some(parent) = node.parent() {
        if parent.kind() == "type" {
            return true;
        }
        if parent.kind().ends_with("_statement")
            || matches!(
                parent.kind(),
                "block" | "module" | "function_definition" | "class_definition"
            )
        {
            return false;
        }
        node = parent;
    }
    false
}

// The grammar represents `nameof` as an invocation, so syntax cannot rule
// out a user-defined method with that name. Keep every argument segment open.
fn csharp_in_bare_nameof_argument(mut node: Node<'_>, source: &str) -> bool {
    while let Some(parent) = node.parent() {
        if parent.kind() == "invocation_expression" && field_is(parent, node, "arguments") {
            let recognized =
                brokk_bifrost_csharp::syntax::csharp_nameof_type_candidates(parent, source)
                    .is_some();
            let bare_name = parent
                .child_by_field_name("function")
                .is_some_and(|function| {
                    function.kind() == "identifier"
                        && source.get(function.start_byte()..function.end_byte()) == Some("nameof")
                });
            if recognized || bare_name {
                return true;
            }
        }
        node = parent;
    }
    false
}

fn unary_disposition(language: Language, node: Node<'_>) -> AccessDisposition {
    use AccessDisposition::{Neither, Read, ReadWrite, Undecided};
    match operator(node) {
        Some("++" | "--") => ReadWrite,
        Some("delete") => Neither,
        Some("&") if language == Language::CSharp => Undecided,
        Some("!" | "+" | "-" | "~" | "typeof" | "void" | "^" | "*" | "&") => Read,
        _ => Undecided,
    }
}

/// Classify an exact syntax occurrence according to its destination position.
/// Unknown target forms and malformed syntax fail closed.
pub fn syntax_access_disposition(
    language: Language,
    mut node: Node<'_>,
    source: &str,
) -> AccessDisposition {
    use AccessDisposition::{Neither, Read, ReadWrite, Undecided, Write};
    let rules = match language {
        Language::Python => PYTHON,
        Language::CSharp => CSHARP,
        Language::JavaScript | Language::TypeScript => JS,
        _ => return Undecided,
    };
    if node.has_error() {
        return Undecided;
    }
    if language == Language::Python && python_type_context(node) {
        return Undecided;
    }
    if language == Language::CSharp && csharp_in_bare_nameof_argument(node, source) {
        return Undecided;
    }
    let mut pending_read = false;
    while let Some(parent) = node.parent() {
        if parent.has_error() {
            return Undecided;
        }
        // The C# grammar can attach a prefix operator to the leftmost receiver of an
        // unparenthesized access chain. Parenthesized `(&a).X` differs.
        if language == Language::CSharp {
            let mut receiver = node;
            while matches!(
                receiver.kind(),
                "member_access_expression" | "element_access_expression"
            ) {
                let Some(next) = receiver.child_by_field_name("expression") else {
                    break;
                };
                receiver = next;
            }
            if receiver.kind() == "prefix_unary_expression" && receiver != node {
                return if matches!(
                    parent.kind(),
                    "member_access_expression" | "element_access_expression"
                ) && field_is(parent, node, "expression")
                {
                    Read
                } else {
                    unary_disposition(language, receiver)
                };
            }
        }
        let rule = rules
            .iter()
            .chain(if language == Language::TypeScript {
                TS
            } else {
                &[]
            })
            .find(|(kind, _)| *kind == parent.kind())
            .map(|(_, rule)| *rule);
        let Some(rule) = rule else {
            return Read;
        };
        if pending_read
            && !matches!(
                rule,
                Rule::Container
                    | Rule::First
                    | Rule::Second
                    | Rule::Field(_)
                    | Rule::Member(_)
                    | Rule::TypePath
                    | Rule::TypeOnly
                    | Rule::TypeField(_)
                    | Rule::TypeUncertain
                    | Rule::ComputedKey
            )
        {
            return Read;
        }
        match rule {
            Rule::TypePath => pending_read = true,
            Rule::TypeOnly => {
                return if named_non_extra(parent, 0) == Some(node) {
                    Neither
                } else {
                    Undecided
                };
            }
            Rule::TypeField(field) => {
                return if field_is(parent, node, field) {
                    Neither
                } else {
                    Read
                };
            }
            Rule::TypeUncertain => {
                return if pending_read
                    || matches!(
                        node.kind(),
                        "member_expression"
                            | "subscript_expression"
                            | "call_expression"
                            | "instantiation_expression"
                    ) {
                    Undecided
                } else {
                    Read
                };
            }
            Rule::ComputedKey => return computed_key_disposition(parent),
            Rule::ConditionalAccess => {
                if field_is(parent, node, "condition") {
                    return Read;
                }
                if !matches!(
                    node.kind(),
                    "member_binding_expression" | "element_binding_expression"
                ) {
                    return Undecided;
                }
            }
            Rule::Container => {}
            Rule::Read => return Read,
            Rule::First => {
                if named_non_extra(parent, 0) != Some(node) {
                    return if language == Language::TypeScript
                        && matches!(parent.kind(), "as_expression" | "satisfies_expression")
                        && (pending_read
                            || matches!(
                                node.kind(),
                                "member_expression" | "subscript_expression" | "call_expression"
                            ))
                    {
                        Undecided
                    } else {
                        Read
                    };
                }
            }
            Rule::Second => {
                if named_non_extra(parent, 1) != Some(node) {
                    return Read;
                }
            }
            Rule::NamedMember | Rule::AttributeArgument => {
                if node.kind() != "identifier"
                    || (matches!(rule, Rule::AttributeArgument) && !field_is(parent, node, "name"))
                {
                    return Read;
                }
                let delimiter = next_non_extra(node);
                if parent.kind() == "with_initializer"
                    && delimiter.is_some_and(|token| {
                        token.kind() == "="
                            && next_non_extra(token)
                                .is_some_and(|value| value.kind() == "initializer_expression")
                    })
                {
                    return Read;
                }
                return match delimiter.map(|sibling| sibling.kind()) {
                    Some("=") => Write,
                    Some(":") if matches!(rule, Rule::AttributeArgument) => Read,
                    _ if matches!(rule, Rule::NamedMember) => Read,
                    _ => Undecided,
                };
            }
            Rule::Ref => return ref_disposition(parent),
            Rule::UnknownReference => return Undecided,
            Rule::FixedInitializer => {
                if parent
                    .parent()
                    .and_then(|declaration| declaration.parent())
                    .is_some_and(|owner| owner.kind() == "fixed_statement")
                    && !field_is(parent, node, "name")
                {
                    return Undecided;
                }
                return Read;
            }
            Rule::Field(field) => {
                if !field_is(parent, node, field) {
                    return Read;
                }
            }
            Rule::Member(field) => {
                if !field_is(parent, node, field) {
                    if language != Language::TypeScript {
                        return Read;
                    }
                    pending_read = true;
                }
            }
            Rule::Assignment | Rule::Augmented => {
                if !field_is(parent, node, "left") {
                    return Read;
                }
                if language == Language::CSharp
                    && parent.kind() == "assignment_expression"
                    && parent
                        .parent()
                        .is_some_and(|owner| owner.kind() == "initializer_expression")
                    && parent
                        .child_by_field_name("right")
                        .is_some_and(|right| right.kind() == "initializer_expression")
                {
                    return Read;
                }
                if matches!(rule, Rule::Augmented) {
                    return match operator(parent) {
                        Some(
                            "+=" | "-=" | "*=" | "/=" | "%=" | "**=" | "//=" | "@=" | "&=" | "|="
                            | "^=" | "<<=" | ">>=" | ">>>=" | "&&=" | "||=" | "??=",
                        ) => ReadWrite,
                        _ => Undecided,
                    };
                }
                if language == Language::Python
                    && parent.child_by_field_name("type").is_some()
                    && parent.child_by_field_name("right").is_none()
                    && operator(parent).is_none()
                {
                    return Neither;
                }
                return match operator(parent) {
                    Some("=") => Write,
                    Some(
                        "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>="
                        | ">>>=" | "??=",
                    ) => ReadWrite,
                    _ => Undecided,
                };
            }
            Rule::For => {
                return if !field_is(parent, node, "left") {
                    Read
                } else if matches!(language, Language::JavaScript | Language::TypeScript)
                    && !matches!(operator(parent), Some("in" | "of"))
                {
                    Undecided
                } else {
                    Write
                };
            }
            Rule::Delete => return Neither,
            Rule::Named => {
                return if field_is(parent, node, "name") {
                    Write
                } else {
                    Read
                };
            }
            Rule::AsPattern => {
                return if field_is(parent, node, "alias") {
                    Write
                } else {
                    Read
                };
            }
            Rule::Update => {
                return if field_is(parent, node, "argument")
                    && matches!(operator(parent), Some("++" | "--"))
                {
                    ReadWrite
                } else {
                    Undecided
                };
            }
            Rule::Unary => {
                if language == Language::CSharp
                    && parent.kind() == "postfix_unary_expression"
                    && operator(parent) == Some("!")
                {
                    if named_non_extra(parent, 0) != Some(node) {
                        return Read;
                    }
                    node = parent;
                    continue;
                }
                return if language == Language::CSharp
                    && parent.kind() == "prefix_unary_expression"
                    && parent.parent().is_some_and(|access| {
                        matches!(
                            access.kind(),
                            "member_access_expression" | "element_access_expression"
                        ) && field_is(access, parent, "expression")
                    }) {
                    Read
                } else {
                    unary_disposition(language, parent)
                };
            }
            Rule::Argument => {
                if field_is(parent, node, "name") {
                    return Read;
                }
                if parent
                    .parent()
                    .is_some_and(|p| p.kind() == "tuple_expression")
                {
                    node = parent;
                    continue;
                }
                return match operator(parent) {
                    Some("out") => Write,
                    Some("ref") => ReadWrite,
                    Some("in") | None => Read,
                    _ => Undecided,
                };
            }
        }
        node = parent;
    }
    Read
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grammar(language: Language) -> tree_sitter::Language {
        match language {
            Language::Python => tree_sitter_python::LANGUAGE.into(),
            Language::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn syntax_access_positions() {
        use AccessDisposition::{Neither, Read, ReadWrite, Undecided, Write};
        use Language::{CSharp as C, JavaScript as J, Python as P, TypeScript as T};
        let cases = [
            (P, "a.x = ;\n", "a.x", Undecided),
            (P, "b.y = 1\na.x = ;\n", "b.y", Write),
            (C, "class C { void F() { a.x = ; } }", "a.x", Undecided),
            (C, "class C { void F() { b.y = 1; a.x = ; } }", "b.y", Write),
            (T, "a.x = ;", "a.x", Undecided),
            (T, "[a.x = ] = t;", "a.x", Undecided),
            (T, "b.y = 1; a.x = ;", "b.y", Write),
            (P, "def f(x: models.User): pass", "models.User", Undecided),
            (P, "def f() -> models.User: pass", "models.User", Undecided),
            (P, "x: models.User = value", "models.User", Undecided),
            (
                P,
                "def f(x: models.User.Nested): pass",
                "models.User",
                Undecided,
            ),
            (
                P,
                "def f(x: list[models.User]): pass",
                "models.User",
                Undecided,
            ),
            (P, "type T = models.User", "models.User", Undecided),
            (P, "type T = list[models.User]", "models.User", Undecided),
            (P, "def f[T: models.User](): pass", "models.User", Undecided),
            (
                P,
                "def f[T = models.User](): pass",
                "models.User",
                Undecided,
            ),
            (P, "def f(x=models.User): pass", "models.User", Read),
            (
                P,
                "def f(x=models.User): pass\nbroken = ;\n",
                "models.User",
                Read,
            ),
            (P, "a.x = b.y = v", "a.x", Write),
            (P, "a.x = b.y = v", "b.y", Write),
            (P, "a.x += 1", "a.x", ReadWrite),
            (P, "data.X: int", "data.X", Neither),
            (P, "data.X: int = value", "data.X", Write),
            (P, "data.X: int", "data", Read),
            (P, "data.obj.X: int", "data.obj", Read),
            (P, "(x := v)", "x", Write),
            (P, "del a.x", "a.x", Neither),
            (P, "del (a.x, b.y)", "a.x", Neither),
            (P, "del [a.x, b.y]", "b.y", Neither),
            (P, "for a.x in xs: pass", "a.x", Write),
            (
                P,
                "async def f():\n async for a.x in xs: pass",
                "a.x",
                Write,
            ),
            (P, "[x for a.x in xs]", "a.x", Write),
            (P, "with f() as a.x: pass", "a.x", Write),
            (P, "(a.x) = v", "a.x", Write),
            (P, "(\n# note\n a.x) = v", "a.x", Write),
            (J, "a.b.c = x", "a.b", Read),
            (J, "a[b.c] = x", "b.c", Read),
            (J, "[a.b = c.d] = xs", "a.b", Write),
            (J, "[a.b = c.d] = xs", "c.d", Read),
            (J, "({[c.d]: a.b} = xs)", "c.d", Read),
            (J, "({[c.d]: a.b} = xs)", "a.b", Write),
            (J, "a.x ||= 1", "a.x", ReadWrite),
            (J, "a.x++", "a.x", ReadWrite),
            (J, "--a.x", "a.x", ReadWrite),
            (J, "for (a.x of xs) {}", "a.x", Write),
            (J, "delete a.x", "a.x", Neither),
            (J, "typeof a.x", "a.x", Read),
            (
                T,
                "function f(req: Request) { let x: typeof req.body; }",
                "req.body",
                Neither,
            ),
            (T, "type T = typeof obj.Field.Sub;", "obj.Field", Neither),
            (T, "const x = typeof obj.Field;", "obj.Field", Read),
            (
                T,
                "let x: import('pkg').Member;",
                "import('pkg').Member",
                Neither,
            ),
            (
                T,
                "type T = import('pkg').A.Member;",
                "import('pkg').A",
                Neither,
            ),
            (
                T,
                "type T = import('pkg').Member | string;",
                "import('pkg').Member",
                Undecided,
            ),
            (
                T,
                "let x: import('pkg').Member[];",
                "import('pkg').Member",
                Undecided,
            ),
            (
                T,
                "const x = import('pkg').Member;",
                "import('pkg').Member",
                Read,
            ),
            (
                T,
                "const x = value as import('pkg').Member;",
                "import('pkg').Member",
                Undecided,
            ),
            (T, "a.b.c = x", "a.b", Read),
            (T, "a[b.c] = x", "b.c", Read),
            (T, "f(a.b)", "a.b", Read),
            (T, "declare class C { [obj.Key]: T; }", "obj.Key", Undecided),
            (T, "class C { declare [obj.Key]: T; }", "obj.Key", Undecided),
            (
                T,
                "declare namespace N { class C { [obj.Key]: T; } }",
                "obj.Key",
                Undecided,
            ),
            (T, "type T = { [obj.Key]: string }", "obj.Key", Undecided),
            (
                T,
                "interface C { [obj.Key](): void; }",
                "obj.Key",
                Undecided,
            ),
            (
                T,
                "abstract class C { abstract [req.key]: string; }",
                "req.key",
                Undecided,
            ),
            (
                T,
                "abstract class C { abstract [req.key](): void; }",
                "req.key",
                Undecided,
            ),
            (
                T,
                "abstract class C { abstract get [req.key](): string; }",
                "req.key",
                Undecided,
            ),
            (
                T,
                "abstract class C { abstract set [req.key](v: string); }",
                "req.key",
                Undecided,
            ),
            (T, "class C { [obj.Key]!: T }", "obj.Key", Read),
            (T, "class C { [obj.Key]() {} }", "obj.Key", Read),
            (T, "const x = { [obj.Key]: 1 };", "obj.Key", Read),
            (T, "<T>a.b = x", "a.b", Write),
            (T, "<T>a.b = x", "T", Read),
            (T, "(/* note */ a.b) = x", "a.b", Write),
            (T, "<T> /* note */ a.b = x", "a.b", Write),
            (T, "(a.b as T) = x", "a.b", Write),
            (T, "a.b! = x", "a.b", Write),
            (T, "(a.b satisfies T) = x", "a.b", Write),
            (C, "class C { void F() { box?.X = 1; } }", "X", Write),
            (C, "class C { void F() { box?.X = 1; } }", "box?.X", Write),
            (C, "class C { void F() { box?.X = 1; } }", "box", Read),
            (
                C,
                "class C { void F() { a?.Branch?.Leaf = 1; } }",
                "Branch",
                Read,
            ),
            (
                C,
                "class C { void F() { a?.Branch?.Leaf = 1; } }",
                "Leaf",
                Write,
            ),
            (C, "class C { void F() { box?.Arr[i] = 1; } }", "Arr", Read),
            (
                C,
                "class C { void F() { box?.Arr[i] = 1; } }",
                "box?.Arr[i]",
                Write,
            ),
            (C, "class C { void F() { box?[i] = 1; } }", "[i]", Write),
            (
                C,
                "class C { void F() { box?[index] = 1; } }",
                "index",
                Read,
            ),
            (C, "class C { void F() { box?.X += 1; } }", "X", ReadWrite),
            (C, "class C { void F() { box?.X ??= v; } }", "X", ReadWrite),
            (C, "class C { void F() { box?.X++; } }", "X", Undecided),
            (C, "class C { void F() { F(out box?.X); } }", "X", Write),
            (C, "class C { void F() { F(ref box?.X); } }", "X", ReadWrite),
            (C, "class C { void F() { box?.X.Y = 1; } }", "X", Read),
            (C, "class C { void F() { box?.X.Y = 1; } }", "Y", Write),
            (C, "class C { void F() { box?[i].X = 1; } }", "[i]", Read),
            (
                C,
                "class C { void F() { TryGet(out obj.Value!); } }",
                "obj.Value",
                Write,
            ),
            (
                C,
                "class C { void F() { TryGet(ref obj.Value!); } }",
                "obj.Value",
                ReadWrite,
            ),
            (
                C,
                "class C { void F() { var x = obj.Value!; } }",
                "obj.Value",
                Read,
            ),
            (
                C,
                "class C { void F() { var x = __makeref(obj.Field); } }",
                "obj.Field",
                Undecided,
            ),
            (
                C,
                "class C { unsafe void F() { fixed (int* p = obj.Field) {} } }",
                "obj.Field",
                Undecided,
            ),
            (
                C,
                "class C { unsafe void F() { var p = stackalloc int[obj.Count]; } }",
                "obj.Count",
                Read,
            ),
            (
                C,
                "class C { void F() { var p = __refvalue(obj.Field, int); } }",
                "obj.Field",
                Read,
            ),
            (
                C,
                "class C { void F() { var p = __reftype(obj.Field); } }",
                "obj.Field",
                Read,
            ),
            (
                C,
                "class C { void F() { var x = obj.Field as T; } }",
                "obj.Field",
                Read,
            ),
            (
                C,
                "class C { void F() { var x = (T)obj.Field; } }",
                "obj.Field",
                Read,
            ),
            (
                C,
                "class C { void M() { var b = new Box { Child = { X = 1 }, Items = { a, b } }; } }",
                "Child",
                Read,
            ),
            (
                C,
                "class C { void M() { var b = new Box { Child = { X = 1 }, Items = { a, b } }; } }",
                "Items",
                Read,
            ),
            (
                C,
                "class C { void M() { var b = new Box { Child = { X = 1 } }; } }",
                "X",
                Write,
            ),
            (
                C,
                "class C { void M() { var b = p with { Child = { X = 1 } }; } }",
                "Child",
                Read,
            ),
            (
                C,
                "class C { void M() { var x = nameof(box.X.Y); } }",
                "box.X.Y",
                Undecided,
            ),
            (
                C,
                "class C { void M() { var x = nameof(box.X.Y); } }",
                "box.X",
                Undecided,
            ),
            (
                C,
                "class C { void M() { var x = nameof(box.X.Y); } }",
                "box",
                Undecided,
            ),
            (
                C,
                "class C { void M() { var x = nameof(/* comment */ box.X); } }",
                "box.X",
                Undecided,
            ),
            (
                C,
                "class C { int nameof(int x) => x; void M() { var a = nameof(box.X); } }",
                "box.X",
                Undecided,
            ),
            (
                C,
                "class C { void M() { var x = helper.nameof(box.X); } }",
                "box.X",
                Read,
            ),
            (
                C,
                "class C { void M() { var x = @nameof(box.X); } }",
                "box.X",
                Read,
            ),
            (C, "[Foo(Bar = 1)] class C {}", "Bar", Write),
            (C, "[Foo(Bar /* note */ = 1)] class C {}", "Bar", Write),
            (
                C,
                "class C { void M() { var x = p with { X /* note */ = v }; } }",
                "X",
                Write,
            ),
            (
                C,
                "class C { void M() { var x = new { X /* note */ = v }; } }",
                "X",
                Write,
            ),
            (C, "[Foo(bar: 1)] class C {}", "bar", Read),
            (C, "[Foo(Bar = a.X)] class C {}", "a.X", Read),
            (
                C,
                "class C { void M() { var x = p with { X = v }; } }",
                "X",
                Write,
            ),
            (
                C,
                "class C { void M() { var x = p with { X = a.Y }; } }",
                "a.Y",
                Read,
            ),
            (
                C,
                "class C { void M() { var x = new { X = v }; } }",
                "X",
                Write,
            ),
            (
                C,
                "class C { void M() { var x = new { a.B }; } }",
                "a.B",
                Read,
            ),
            (
                C,
                "class C { void M() { var x = new { a, X = v }; } }",
                "X",
                Write,
            ),
            (
                C,
                "class C { void M() { ref int x = ref a.X; } }",
                "a.X",
                ReadWrite,
            ),
            (
                C,
                "class C { void M() { ref readonly int x = ref a.X; } }",
                "a.X",
                Read,
            ),
            (
                C,
                "class C { ref int M() { return ref a.X; } }",
                "a.X",
                Undecided,
            ),
            (
                C,
                "class C { void M() { ref int x = ref (c ? ref a.X : ref b.Y); } }",
                "a.X",
                Undecided,
            ),
            (
                C,
                "class C { void M() { ref int x = ref (c ? ref a.X : ref b.Y); } }",
                "b.Y",
                Undecided,
            ),
            (
                C,
                "class C { void M() { scoped ref int x = ref a.X; } }",
                "a.X",
                ReadWrite,
            ),
            (
                C,
                "class C { void M() { scoped ref readonly int x = ref a.X; } }",
                "a.X",
                Read,
            ),
            (
                C,
                "class C { void M() { ref var x = ref a.X; } }",
                "a.X",
                ReadWrite,
            ),
            (
                C,
                "class C { unsafe void M() { var x = &a.X; } }",
                "a.X",
                Undecided,
            ),
            (
                C,
                "class C { unsafe void M() { var x = &a.X.Y; } }",
                "a.X",
                Read,
            ),
            (
                C,
                "class C { unsafe void M() { var x = &obj.X; } }",
                "obj",
                Read,
            ),
            (
                C,
                "class C { unsafe void M() { var x = &obj.X; } }",
                "X",
                Undecided,
            ),
            (
                C,
                "class C { unsafe void M() { var x = &obj.X.Y; } }",
                "obj.X.Y",
                Undecided,
            ),
            (
                C,
                "class C { unsafe void M() { var x = &obj.X.Y; } }",
                "Y",
                Undecided,
            ),
            (
                C,
                "class C { unsafe void M() { var x = &obj.X[0]; } }",
                "obj.X[0]",
                Undecided,
            ),
            (
                C,
                "class C { unsafe void M() { var x = (&obj).X; } }",
                "(&obj).X",
                Read,
            ),
            (
                C,
                "class C { unsafe void M() { var x = *a.X; } }",
                "a.X",
                Read,
            ),
            (C, "class C { void M() { ++a.X; } }", "a.X", ReadWrite),
            (C, "class C { void M() { a.X++; } }", "a.X", ReadWrite),
            (C, "class C { void M() { --a.X; } }", "a.X", ReadWrite),
            (C, "class C { void M() { a.X--; } }", "a.X", ReadWrite),
            (C, "class C { void M() { F(out a.X); } }", "a.X", Write),
            (C, "class C { void M() { F(ref a.X); } }", "a.X", ReadWrite),
            (C, "class C { void M() { F(in a.X); } }", "a.X", Read),
            (C, "class C { void M() { var x = -a.X; } }", "a.X", Read),
            (C, "class C { void M() { (a.X, b) = t; } }", "a.X", Write),
            (C, "class C { void M() { var t = (a.X, b); } }", "a.X", Read),
            (
                C,
                "class C { void M() { var t = new T { [a.X] = v }; } }",
                "a.X",
                Read,
            ),
            (
                C,
                "class C { void M() { var x = new T { X = v }; } }",
                "X",
                Write,
            ),
            (
                C,
                "class C { void M() { var x = new T { X = { Y = v } }; } }",
                "Y",
                Write,
            ),
            (
                C,
                "class C { void M() { var x = new T { a.X }; } }",
                "a.X",
                Read,
            ),
        ];
        let mut failures = Vec::new();
        for (language, source, selection, expected) in cases {
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&grammar(language)).unwrap();
            let tree = parser.parse(source, None).unwrap();
            let start = source.find(selection).unwrap();
            let node = tree
                .root_node()
                .descendant_for_byte_range(start, start + selection.len())
                .unwrap();
            let actual = syntax_access_disposition(language, node, source);
            if actual != expected {
                failures.push(format!(
                    "{language:?} {source}: {selection}: expected {expected:?}, got {actual:?}; {}",
                    tree.root_node().to_sexp()
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));

        let source = "type T = models.User";
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar(P)).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let alias = tree.root_node().named_child(0).unwrap();
        let ty = alias.child_by_field_name("right").unwrap();
        assert_eq!(ty.kind(), "type");
        assert_eq!(syntax_access_disposition(P, ty, source), Undecided);
    }
    // These grammar nodes were reviewed as not carrying a member destination.
    // This inventory is intentionally explicit: a new grammar node must be reviewed.
    const REVIEWED_PYTHON: &[&str] = &[
        "argument_list",
        "import_prefix",
        "global_statement",
        "nonlocal_statement",
        "binary_operator",
        "boolean_operator",
        "case_pattern",
        "class_pattern",
        "complex_pattern",
        "dict_pattern",
        "keyword_argument",
        "keyword_pattern",
        "pattern",
        "splat_pattern",
        "type_alias_statement",
        "union_pattern",
        "with_clause",
        "with_item",
        "with_statement",
    ];
    const REVIEWED_CSHARP: &[&str] = &[
        "and_pattern",
        "argument_list",
        "global_statement",
        "fixed_statement",
        "implicit_stackalloc_expression",
        "stackalloc_expression",
        "file_scoped_namespace_declaration",
        "scoped_type",
        "ref_type",
        "reftype_expression",
        "refvalue_expression",
        "unary_expression",
        "as_expression",
        "attribute_argument_list",
        "binary_expression",
        "bracketed_argument_list",
        "constant_pattern",
        "constructor_initializer",
        "declaration_pattern",
        "for_statement",
        "is_expression",
        "is_pattern_expression",
        "list_pattern",
        "negated_pattern",
        "or_pattern",
        "parenthesized_pattern",
        "pattern",
        "positional_pattern_clause",
        "property_pattern_clause",
        "recursive_pattern",
        "relational_pattern",
        "slice_pattern",
        "subpattern",
        "tuple_pattern",
        "type_argument_list",
        "type_pattern",
        "var_pattern",
        "with_expression",
    ];
    const REVIEWED_JS: &[&str] = &[
        "field_definition",
        "variable_declarator",
        "html_character_reference",
        "arguments",
        "binary_expression",
        "for_statement",
        "pattern",
        "regex",
        "regex_pattern",
        "shorthand_property_identifier_pattern",
        "with_statement",
    ];
    const REVIEWED_TS: &[&str] = &[
        "public_field_definition",
        "variable_declarator",
        "adding_type_annotation",
        "asserts_annotation",
        "omitting_type_annotation",
        "opting_type_annotation",
        "type_annotation",
        "type_predicate_annotation",
        "html_character_reference",
        "arguments",
        "binary_expression",
        "conditional_type",
        "enum_assignment",
        "for_statement",
        "optional_parameter",
        "pattern",
        "regex",
        "regex_pattern",
        "required_parameter",
        "shorthand_property_identifier_pattern",
        "type_arguments",
        "with_statement",
    ];

    #[test]
    fn syntax_access_grammar_boundary() {
        type GrammarBoundaryCase<'a> = (
            &'a str,
            &'a [(&'a str, Rule)],
            &'a [(&'a str, Rule)],
            &'a [&'a str],
        );
        let grammars: &[GrammarBoundaryCase<'_>] = &[
            (tree_sitter_python::NODE_TYPES, PYTHON, &[], REVIEWED_PYTHON),
            (
                tree_sitter_c_sharp::NODE_TYPES,
                CSHARP,
                &[],
                REVIEWED_CSHARP,
            ),
            (tree_sitter_javascript::NODE_TYPES, JS, &[], REVIEWED_JS),
            (
                tree_sitter_typescript::TYPESCRIPT_NODE_TYPES,
                JS,
                TS,
                REVIEWED_TS,
            ),
            (tree_sitter_typescript::TSX_NODE_TYPES, JS, TS, REVIEWED_TS),
        ];
        for (json, rules, extra, reviewed) in grammars {
            let nodes: Vec<serde_json::Value> = serde_json::from_str(json).unwrap();
            for node in nodes {
                if node["named"] != true {
                    continue;
                }
                let kind = node["type"].as_str().unwrap();
                let suspect = matches!(
                    kind,
                    "named_expression" | "global_statement" | "nonlocal_statement"
                ) || [
                    "assignment",
                    "annotation",
                    "fixed",
                    "stackalloc",
                    "null_forgiving",
                    "variable_declarator",
                    "field_definition",
                    "scoped",
                    "ref",
                    "unary_expression",
                    "anonymous_object",
                    "binding_expression",
                    "conditional_access_expression",
                    "type_assertion",
                    "type_query",
                    "type_alias",
                    "instantiation_expression",
                    "update",
                    "for_",
                    "with_",
                    "delete",
                    "pattern",
                    "initializer",
                    "argument",
                ]
                .iter()
                .any(|part| kind.contains(part))
                    || ["left", "target", "pattern"]
                        .iter()
                        .any(|field| node["fields"].get(field).is_some());
                if suspect {
                    assert!(
                        rules
                            .iter()
                            .chain(extra.iter())
                            .any(|(name, _)| *name == kind)
                            || reviewed.contains(&kind),
                        "unreviewed target-related grammar node: {kind}"
                    );
                }
            }
        }
    }

    #[test]
    fn syntax_access_error_fails_closed() {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar(Language::JavaScript)).unwrap();
        let source = "const = ;";
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let mut cursor = root.walk();
        let error = root
            .children(&mut cursor)
            .find(|n| n.is_error())
            .expect("expected ERROR");
        assert_eq!(
            syntax_access_disposition(Language::JavaScript, error, source),
            AccessDisposition::Undecided
        );
    }
}
