//! Narrow dynamic member observations. Syntax nominates; consumers prove API authority.
use super::*;
use crate::bindings::python_semantic_name;
use crate::source_facts::PythonDynamicHazards;
use crate::structural::{
    PYTHON_STRUCTURAL_SPEC, python_assignment_name_node, python_unwrap_parenthesized,
};
use crate::syntax::is_python_member_path;
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use std::collections::VecDeque;

/// The expression that a call invokes, past grouping parentheses.
fn callee(call: Node<'_>) -> Option<Node<'_>> {
    call.child_by_field_name("function")
        .map(python_unwrap_parenthesized)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemberApi {
    Ordinary(PythonMemberForm),
    Hasattr,
    Dataclass,
}

fn named_form(node: Node<'_>, source: &str) -> Option<MemberApi> {
    let name = match node.kind() {
        "identifier" => node,
        "attribute" => node.child_by_field_name("attribute")?,
        _ => return None,
    };
    let spelling = name.utf8_text(source.as_bytes()).ok()?;
    // Python normalizes identifier tokens, including reflective read APIs.
    // Keep write recognition aligned with setter_object's operand selection.
    match brokk_bifrost_core::text_utils::nfkc_normalize(spelling).as_ref() {
        "hasattr" => return Some(MemberApi::Hasattr),
        "getattr" => return Some(MemberApi::Ordinary(PythonMemberForm::Getattr)),
        _ => {}
    }
    match spelling {
        "dataclass" => return Some(MemberApi::Dataclass),
        "setattr" => Some(PythonMemberForm::Setattr),
        "delattr" => Some(PythonMemberForm::Delattr),
        // The object may be an unbound type (`object.__setattr__(x, ...)`) or
        // the written value itself (`x.__setattr__(...)`); `setter_operands`
        // tells them apart by argument count.
        "__setattr__" if node.kind() == "attribute" => Some(PythonMemberForm::Setattr),
        "__delattr__" if node.kind() == "attribute" => Some(PythonMemberForm::Delattr),
        "patch" => Some(PythonMemberForm::PatchPath),
        "object"
            if node.kind() == "attribute"
                && node
                    .child_by_field_name("object")
                    .map(python_unwrap_parenthesized)
                    .and_then(|object| {
                        if object.kind() == "identifier" {
                            Some(object)
                        } else {
                            object.child_by_field_name("attribute")
                        }
                    })
                    .is_some_and(|name| name.utf8_text(source.as_bytes()) == Ok("patch")) =>
        {
            Some(PythonMemberForm::PatchObject)
        }
        _ => None,
    }
    .map(MemberApi::Ordinary)
}

/// `getattr` for the binding `g` in `from m import getattr as g`. Any module may
/// re-export a member API under its own name, so the module does not matter.
fn imported_member(binding: Node<'_>) -> Option<Node<'_>> {
    let import = binding
        .parent()
        .filter(|import| import.kind() == "aliased_import")?;
    if import.child_by_field_name("alias") != Some(binding)
        || import.parent()?.kind() != "import_from_statement"
    {
        return None;
    }
    let name = import.child_by_field_name("name")?;
    // `from m import getattr.x as g` is malformed and imports no `getattr`.
    (name.named_child_count() == 1)
        .then(|| name.named_child(0))
        .flatten()
}

/// The value that an assignment or walrus binds to its own target. Every target
/// of `g = h = getattr` takes the innermost value; `values` keeps it for the rest
/// of the chain.
fn assigned_value<'tree>(
    node: Node<'tree>,
    values: &mut HashMap<usize, Node<'tree>>,
) -> Option<Node<'tree>> {
    let mut chain = Vec::new();
    let mut value = node;
    while matches!(value.kind(), "assignment" | "named_expression") {
        if let Some(known) = values.get(&value.id()) {
            value = *known;
            break;
        }
        chain.push(value.id());
        value = value
            .child_by_field_name("right")
            .or_else(|| value.child_by_field_name("value"))
            .map(python_unwrap_parenthesized)?;
    }
    values.extend(chain.into_iter().map(|id| (id, value)));
    Some(value)
}

/// The scope and semantic name of a binding.
type BoundName = (ResolutionScopeId, String);

/// The binding that an identifier reads. In a scope of `redirects`, `global` or
/// `nonlocal` selects a binding elsewhere.
fn bound_name(
    parents: &[Option<ResolutionScopeId>],
    bindings: &HashMap<ResolutionScopeId, HashSet<String>>,
    redirects: &HashMap<BoundName, ResolutionScopeId>,
    t: &Typed<'_, '_, '_, '_>,
    identifier: Node<'_>,
) -> BoundName {
    let name = python_semantic_name(identifier, t.p.source).into_owned();
    let scope = find_scope_in_chain(
        Some(t.scopes[&identifier.id()]),
        |scope| parents[scope.index()],
        |scope| {
            bindings
                .get(&scope)
                .is_some_and(|names| names.contains(&name))
        },
    )
    .unwrap_or(ResolutionScopeId::new(0));
    let mut key = (scope, name);
    if let Some(target) = redirects.get(&key) {
        key.0 = *target;
    }
    key
}

/// The name whose member forms `node` takes: `p` for both `p` and `p.object`.
/// The flag tells whether `node` reads `object` from that name.
fn form_source<'tree>(node: Node<'tree>, source: &str) -> Option<(Node<'tree>, bool)> {
    if node.kind() == "identifier" {
        return Some((node, false));
    }
    let member = node.child_by_field_name("attribute")?;
    let object = python_unwrap_parenthesized(node.child_by_field_name("object")?);
    (object.kind() == "identifier" && member.utf8_text(source.as_bytes()) == Ok("object"))
        .then_some((object, true))
}

/// The form that a reader selected by `form_source` takes from a name holding
/// `form`. Of the member APIs, only `patch` has an `object` attribute that is one.
fn taken_form(form: MemberApi, through_object: bool) -> Option<MemberApi> {
    match (form, through_object) {
        (form, false) => Some(form),
        (MemberApi::Ordinary(PythonMemberForm::PatchPath), true) => {
            Some(MemberApi::Ordinary(PythonMemberForm::PatchObject))
        }
        (_, true) => None,
    }
}

fn reference(t: &Typed<'_, '_, '_, '_>, node: Node<'_>) -> Option<ResolutionSiteId> {
    let node = if node.kind() == "attribute" {
        node.child_by_field_name("attribute")?
    } else {
        node
    };
    t.references
        .get(&(node.start_byte(), node.end_byte()))
        .copied()
}

// API authority asks for the callee value, not the result of invoking it.
// Keep the original call reference and publish an independent binding read at
// the structurally selected token, using the ordinary value/member contracts.
fn callee_binding_reference(
    t: &mut Typed<'_, '_, '_, '_>,
    node: Node<'_>,
) -> Option<ResolutionSiteId> {
    let original = reference(t, node)?;
    let mut identifier =
        *t.p.facts
            .identifiers
            .iter()
            .find(|id| id.site == original)
            .expect("callee reference identifier");
    let token = if node.kind() == "attribute" {
        node.child_by_field_name("attribute")?
    } else {
        node
    };
    let site = t.p.site(
        token,
        t.scopes[&token.id()],
        ResolutionSiteKind::ValueReference,
    );
    identifier.site = site;
    identifier.namespace = ResolutionNamespace::Value;
    let qualified = identifier.qualifier.is_some();
    t.p.facts.identifiers.push(identifier);
    if qualified {
        let slot =
            t.p.facts
                .allocate_type_slot(site, ResolutionTypeSlotRole::ExpressionValue);
        t.p.facts
            .binding_projections
            .push(BindingProjectionFact::target_declared_value_type(
                site, slot,
            ));
    }
    Some(site)
}

fn names(t: &mut Typed<'_, '_, '_, '_>, node: Node<'_>) -> PythonMemberNames {
    let node = python_unwrap_parenthesized(node);
    let literal = PYTHON_STRUCTURAL_SPEC.string_literal_value(node, t.p.source);
    // An empty literal (`getattr(x, "")`) names no member: it stays dynamic.
    if let Some(name) = literal.and_then(|literal| t.p.facts.intern_name(&mut t.p.names, &literal))
    {
        return PythonMemberNames::Exact(vec![name]);
    }
    if node.kind() == "binary_operator"
        && node
            .child_by_field_name("operator")
            .is_some_and(|op| op.utf8_text(t.p.source.as_bytes()) == Ok("+"))
        && let Some(prefix) = node
            .child_by_field_name("left")
            .and_then(|left| PYTHON_STRUCTURAL_SPEC.string_literal_value(left, t.p.source))
            .filter(|prefix| !prefix.is_empty())
    {
        let prefix = t.p.facts.intern_name(&mut t.p.names, &prefix);
        return prefix.map_or(PythonMemberNames::Any, PythonMemberNames::Prefix);
    }
    PythonMemberNames::Any
}

fn call_arguments(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    if arguments.kind() == "generator_expression" {
        vec![arguments]
    } else {
        named_children_iter(arguments)
            .filter(|argument| !argument.is_extra())
            .collect()
    }
}

// A later option cannot change an earlier positional actual. A spread before
// the requested position can, so only explicit keywords can identify it then.
fn actual<'tree>(
    args: &[Node<'tree>],
    index: usize,
    keyword: Option<&str>,
    source: &str,
) -> Option<Node<'tree>> {
    if let Some(argument) = args.get(index)
        && args[..=index].iter().all(|arg| {
            !matches!(
                arg.kind(),
                "keyword_argument" | "list_splat" | "dictionary_splat"
            )
        })
    {
        return Some(python_unwrap_parenthesized(*argument));
    }
    let keyword = keyword?;
    args.iter().find_map(|arg| {
        (arg.kind() == "keyword_argument"
            && arg
                .child_by_field_name("name")?
                .utf8_text(source.as_bytes())
                .ok()?
                == keyword)
            .then(|| arg.child_by_field_name("value"))
            .flatten()
            .map(python_unwrap_parenthesized)
    })
}

/// The object whose namespace dictionary this expression reads, or
/// `Some(None)` when `vars(*args)` reads one that syntax does not show. The
/// hazard graph recognizes `vars` through aliases, imports and local
/// definitions.
fn dictionary_owner<'tree>(
    node: Node<'tree>,
    source: &str,
    hazards: &PythonDynamicHazards,
) -> Option<Option<Node<'tree>>> {
    if node.kind() == "call" && hazards.may_read_namespace(node) {
        let argument = *call_arguments(node).first()?;
        return match argument.kind() {
            "keyword_argument" | "dictionary_splat" => None,
            "list_splat" => Some(None),
            _ => Some(Some(argument)),
        };
    }
    (node.kind() == "attribute"
        && node
            .child_by_field_name("attribute")?
            .utf8_text(source.as_bytes())
            .ok()?
            == "__dict__")
        .then(|| node.child_by_field_name("object"))
}

/// Whether an expression is a target that its statement stores to or deletes.
fn is_store_target(node: Node<'_>) -> bool {
    let mut target = node;
    while let Some(parent) = target.parent() {
        match parent.kind() {
            "tuple_pattern"
            | "pattern_list"
            | "list_pattern"
            | "list_splat_pattern"
            | "splat_pattern"
            | "as_pattern_target"
            | "tuple"
            | "list"
            | "list_splat"
            | "expression_list"
            | "parenthesized_expression" => target = parent,
            "delete_statement" => return true,
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                return parent.child_by_field_name("left") == Some(target);
            }
            "as_pattern" => return parent.child_by_field_name("alias") == Some(target),
            _ => return false,
        }
    }
    false
}

/// The expression that consumes this value, past grouping parentheses.
fn consumer<'tree>(node: Node<'tree>) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut value = node;
    while let Some(parent) = value.parent() {
        if parent.kind() != "parenthesized_expression" {
            return Some((value, parent));
        }
        value = parent;
    }
    None
}

/// Whether a comparison cannot pass `value` to other code. `==` passes it to
/// the other operand's `__eq__`, and `value in items` to the `__eq__` of each
/// item. `is` and `key in value` pass it to nothing.
fn comparison_only_reads(
    value: Node<'_>,
    comparison: Node<'_>,
    source: &str,
    hazards: &PythonDynamicHazards,
) -> bool {
    let mut cursor = comparison.walk();
    let operators = comparison
        .children_by_field_name("operators", &mut cursor)
        .collect::<Vec<_>>();
    let operands = named_children_iter(comparison)
        .filter(|child| child.kind() != "comment")
        .collect::<Vec<_>>();
    let Some(index) = operands.iter().position(|operand| *operand == value) else {
        return false;
    };
    if operands.len() != operators.len() + 1 {
        return false;
    }
    // Another namespace, another setter or a literal has a builtin `__eq__`.
    let builtin = |operand: Node<'_>| {
        let operand = python_unwrap_parenthesized(operand);
        dictionary_owner(operand, source, hazards).is_some()
            || setter_object(operand, source).is_some()
            || matches!(
                operand.kind(),
                "dictionary"
                    | "list"
                    | "tuple"
                    | "set"
                    | "string"
                    | "integer"
                    | "float"
                    | "none"
                    | "true"
                    | "false"
            )
    };
    let is_identity = |operator: Node<'_>| matches!(operator.kind(), "is" | "is not");
    (index == 0
        || is_identity(operators[index - 1])
        || matches!(operators[index - 1].kind(), "in" | "not in")
        || builtin(operands[index - 1]))
        && (index + 1 == operands.len()
            || is_identity(operators[index])
            || (!matches!(operators[index].kind(), "in" | "not in")
                && builtin(operands[index + 1])))
}

/// What a namespace dictionary's immediate consumer can do to it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DictionaryUse {
    Read,
    /// A keyed write or delete, which its own syntax names.
    Write,
    /// The mapping is mutated as a whole or outlives the expression, so any
    /// name can be written later.
    Escape,
}

fn dictionary_use(node: Node<'_>, source: &str, hazards: &PythonDynamicHazards) -> DictionaryUse {
    let Some((value, parent)) = consumer(node) else {
        return DictionaryUse::Escape;
    };
    match parent.kind() {
        "subscript" if parent.child_by_field_name("value") == Some(value) => {
            if is_store_target(parent) {
                DictionaryUse::Write
            } else {
                DictionaryUse::Read
            }
        }
        "dictionary_splat" | "expression_statement" | "interpolation" => DictionaryUse::Read,
        "type" if crate::syntax::python_annotation_discards_value(parent) => DictionaryUse::Read,
        "comparison_operator" if comparison_only_reads(value, parent, source, hazards) => {
            DictionaryUse::Read
        }
        "for_statement" | "for_in_clause" if parent.child_by_field_name("right") == Some(value) => {
            DictionaryUse::Read
        }
        // A condition only tests whether the mapping is empty.
        "if_statement" | "elif_clause" | "while_statement"
            if parent.child_by_field_name("condition") == Some(value) =>
        {
            DictionaryUse::Read
        }
        "not_operator" => DictionaryUse::Read,
        "attribute" => {
            let method = parent
                .child_by_field_name("attribute")
                .and_then(|name| name.utf8_text(source.as_bytes()).ok());
            let called = consumer(parent).is_some_and(|(callee, call)| {
                call.kind() == "call" && call.child_by_field_name("function") == Some(callee)
            });
            match method {
                Some(
                    "get" | "keys" | "values" | "items" | "copy" | "__contains__" | "__getitem__"
                    | "__len__" | "__iter__",
                ) if called => DictionaryUse::Read,
                Some("update" | "setdefault" | "__setitem__" | "pop" | "__delitem__") if called => {
                    DictionaryUse::Write
                }
                _ => DictionaryUse::Escape,
            }
        }
        // `x.__dict__ |= other` also changes the mapping in place.
        "augmented_assignment" => DictionaryUse::Escape,
        // `x.__dict__ = value` writes the attribute and has its own row.
        _ if is_store_target(node) => DictionaryUse::Read,
        _ => DictionaryUse::Escape,
    }
}

/// Whether an `exec` or `eval` call binds names only in a new dictionary:
/// `globals` is a dictionary literal, and `locals` is one too or defaults to it.
/// Any other argument, or one that unpacking can hide, keeps the call open.
fn executes_in_new_namespace(call: Node<'_>, source: &str) -> bool {
    let mut globals = None;
    let mut locals = None;
    for (index, argument) in call_arguments(call).into_iter().enumerate() {
        let (name, value) = match argument.kind() {
            "list_splat" | "dictionary_splat" => return false,
            "keyword_argument" => (
                argument
                    .child_by_field_name("name")
                    .and_then(|name| name.utf8_text(source.as_bytes()).ok()),
                argument.child_by_field_name("value"),
            ),
            _ => (
                ["source", "globals", "locals"].get(index).copied(),
                Some(argument),
            ),
        };
        let kind = value.map(|value| python_unwrap_parenthesized(value).kind());
        match name {
            Some("source") => {}
            Some("globals") => globals = kind,
            Some("locals") => locals = kind,
            _ => return false,
        }
    }
    globals == Some("dictionary") && matches!(locals, None | Some("none" | "dictionary"))
}

/// Whether this expression runs in a class body and can bind that body's names:
/// it runs `exec` or `eval`, or it changes or passes on the body's namespace.
/// The hazard graph recognizes these builtins, as in `dictionary_owner`.
fn binds_class_body_names(
    t: &Typed<'_, '_, '_, '_>,
    node: Node<'_>,
    hazards: &PythonDynamicHazards,
) -> bool {
    if node.kind() != "call"
        || t.p.facts.scopes[t.scopes[&node.id()].index()].kind != ResolutionScopeKind::TypeBody
    {
        return false;
    }
    if hazards.may_execute_code(node) {
        return !executes_in_new_namespace(node, t.p.source);
    }
    hazards.may_read_namespace(node)
        // `vars(x)` returns the namespace of `x`; `vars(*args)` can have no `x`.
        && call_arguments(node)
            .iter()
            .all(|argument| matches!(argument.kind(), "list_splat" | "dictionary_splat"))
        && dictionary_use(node, t.p.source, hazards) != DictionaryUse::Read
}

/// The object whose `__setattr__` or `__delattr__` this attribute reads.
fn setter_object<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    (node.kind() == "attribute"
        && matches!(
            node.child_by_field_name("attribute")?
                .utf8_text(source.as_bytes()),
            Ok("__setattr__" | "__delattr__")
        ))
    .then(|| node.child_by_field_name("object"))
    .flatten()
}

/// The objects and names that a setter call can write.
///
/// `x.__setattr__(name, value)` writes `x`, but `T.__setattr__(x, name, value)`
/// writes `x` through its class. Syntax cannot tell them apart: a class can
/// define a setter with other parameters, and any name can hold an instance.
/// So a call records both readings, unless its first argument is a string,
/// which cannot be written, or no second argument can name the attribute.
fn setter_operands<'tree>(
    function: Node<'tree>,
    args: &[Node<'tree>],
    source: &str,
) -> Vec<(Option<Node<'tree>>, Option<Node<'tree>>)> {
    let object = setter_object(function, source);
    let first = actual(args, 0, None, source);
    let string_first = first.is_some_and(|first| {
        PYTHON_STRUCTURAL_SPEC
            .string_literal_value(first, source)
            .is_some()
    });
    let mut operands = Vec::new();
    // An alias (`put = x.__setattr__`) does not retain its object. The setter
    // that was not called there already counts as a write of any name on `x`.
    if object.is_some() || (function.kind() == "identifier" && string_first) {
        operands.push((object, first));
    }
    let second = actual(args, 1, None, source);
    let hidden = args.iter().any(|arg| {
        matches!(
            arg.kind(),
            "keyword_argument" | "list_splat" | "dictionary_splat"
        )
    });
    if object.is_some() && !string_first && (second.is_some() || hidden) {
        operands.push((first, second));
    }
    operands
}

fn mapping_names(t: &mut Typed<'_, '_, '_, '_>, args: &[Node<'_>]) -> PythonMemberNames {
    let mut keys = Vec::new();
    let mut seen = HashSet::default();
    for arg in args {
        match arg.kind() {
            "dictionary" => {
                for pair in named_children_iter(*arg) {
                    let Some(key) = (pair.kind() == "pair")
                        .then(|| pair.child_by_field_name("key"))
                        .flatten()
                        .and_then(|key| {
                            PYTHON_STRUCTURAL_SPEC.string_literal_value(key, t.p.source)
                        })
                        .and_then(|key| t.p.facts.intern_name(&mut t.p.names, &key))
                    else {
                        return PythonMemberNames::Any;
                    };
                    if seen.insert(key) {
                        keys.push(key);
                    }
                }
            }
            "keyword_argument" => {
                let Some(key) = arg
                    .child_by_field_name("name")
                    .and_then(|name| name.utf8_text(t.p.source.as_bytes()).ok())
                    .and_then(|key| t.p.facts.intern_name(&mut t.p.names, key))
                else {
                    return PythonMemberNames::Any;
                };
                if seen.insert(key) {
                    keys.push(key);
                }
            }
            _ => return PythonMemberNames::Any,
        }
    }
    PythonMemberNames::Exact(keys)
}

pub(super) fn produce(
    t: &mut Typed<'_, '_, '_, '_>,
    nodes: &[Node<'_>],
    events: &HashMap<usize, u32>,
    hazards: &PythonDynamicHazards,
) {
    let mut parents: Vec<_> = t.p.facts.scopes.iter().map(|scope| scope.parent).collect();
    for continuation in &t.p.facts.scope_continuations {
        parents[continuation.scope.index()] = continuation.parent;
    }
    let identifiers: HashMap<_, _> =
        t.p.facts
            .identifiers
            .iter()
            .map(|id| (id.site, id.name))
            .collect();
    let mut bindings: HashMap<ResolutionScopeId, HashSet<String>> = HashMap::default();
    for slot in &t.p.facts.binding_slots {
        let scope = t.p.facts.sites[slot.declaration.index()].scope;
        bindings.entry(scope).or_default().insert(
            t.p.facts.names[identifiers[&slot.declaration].index()]
                .spelling
                .clone(),
        );
    }
    // Edges come only from direct assignment events. Rebinding does not prove that
    // an alias is live; all of these observations still need forward selection.
    let mut aliases: HashMap<BoundName, Vec<MemberApi>> = HashMap::default();
    // Each edge holds the flag of `form_source`.
    let mut edges: HashMap<BoundName, Vec<(BoundName, bool)>> = HashMap::default();
    // The two rules of the store's `lexical_parent`: a directive redirects reads
    // in its scope and below, and a class-body name that is not bound yet falls
    // back to the module, past any enclosing function.
    let module = ResolutionScopeId::new(0);
    let mut redirects = HashMap::default();
    for directive in &t.p.facts.binding_directives {
        let Some(name) = identifiers.get(&directive.reference) else {
            continue;
        };
        let name = &t.p.facts.names[name.index()].spelling;
        let scope = t.p.facts.sites[directive.reference.index()].scope;
        let target = directive
            .target
            .map_or(module, |slot| t.p.facts.sites[slot.index()].scope);
        bindings.entry(scope).or_default().insert(name.clone());
        redirects.insert((scope, name.clone()), target);
    }
    for slot in &t.p.facts.binding_slots {
        let scope = t.p.facts.sites[slot.declaration.index()].scope;
        if slot.lookup == ResolutionBindingLookup::Ordered && scope != module {
            let name = &t.p.facts.names[identifiers[&slot.declaration].index()].spelling;
            edges
                .entry((module, name.clone()))
                .or_default()
                .push(((scope, name.clone()), false));
        }
    }
    let mut values = HashMap::default();
    for token in nodes
        .iter()
        .copied()
        .filter(|node| events.contains_key(&node.id()))
    {
        let event = t.p.facts.binding_events[events[&token.id()] as usize];
        if !matches!(
            event.kind,
            ResolutionBindingEventKind::Assign | ResolutionBindingEventKind::Import
        ) {
            continue;
        }
        let target = (
            t.p.facts.sites[event.slot.index()].scope,
            python_semantic_name(token, t.p.source).into_owned(),
        );
        if event.kind == ResolutionBindingEventKind::Import {
            if let Some(form) = imported_member(token).and_then(|m| named_form(m, t.p.source)) {
                let forms = aliases.entry(target).or_default();
                if !forms.contains(&form) {
                    forms.push(form);
                }
            }
            continue;
        }
        let assignment = binding_operation(token).1;
        let binder = assignment
            .child_by_field_name("left")
            .and_then(python_assignment_name_node)
            .or_else(|| assignment.child_by_field_name("name"));
        if binder != Some(token) {
            continue;
        }
        let Some(rhs) = assigned_value(assignment, &mut values) else {
            continue;
        };
        if let Some(form) = named_form(rhs, t.p.source) {
            let forms = aliases.entry(target.clone()).or_default();
            if !forms.contains(&form) {
                forms.push(form);
            }
        }
        if let Some((name, through_object)) = form_source(rhs, t.p.source) {
            edges
                .entry(bound_name(&parents, &bindings, &redirects, t, name))
                .or_default()
                .push((target, through_object));
        }
    }
    let mut queue: VecDeque<_> = aliases
        .iter()
        .flat_map(|(key, forms)| forms.iter().map(|form| (key.clone(), *form)))
        .collect();
    while let Some((source, form)) = queue.pop_front() {
        for (target, through_object) in edges.get(&source).into_iter().flatten() {
            let Some(form) = taken_form(form, *through_object) else {
                continue;
            };
            let forms = aliases.entry(target.clone()).or_default();
            if !forms.contains(&form) {
                forms.push(form);
                queue.push_back((target.clone(), form));
            }
        }
    }
    for node in nodes.iter().copied() {
        if node.kind() == "assignment"
            && let Some(left) = node
                .child_by_field_name("left")
                .filter(|left| left.kind() == "subscript")
            && let Some(key) = left.child_by_field_name("subscript").filter(|key| {
                key.kind() == "identifier" && key.utf8_text(t.p.source.as_bytes()) == Ok("__name__")
            })
            && let Some(registry) = left
                .child_by_field_name("value")
                .filter(|value| value.kind() == "attribute")
            && registry
                .child_by_field_name("attribute")
                .is_some_and(|name| name.utf8_text(t.p.source.as_bytes()) == Ok("modules"))
            && let Some(owner) = registry
                .child_by_field_name("object")
                .filter(|owner| owner.kind() == "identifier")
            && let Some(value) = node.child_by_field_name("right")
        {
            let registry_reference = t.reference(
                owner,
                ResolutionSiteKind::ValueReference,
                ResolutionNamespace::Value,
            );
            let key_reference = t.reference(
                key,
                ResolutionSiteKind::ValueReference,
                ResolutionNamespace::Value,
            );
            let value_slot = t.expression(value);
            let value_site = t.p.facts.type_slots[value_slot.index()].site;
            let value_reference = t
                .p
                .facts
                .identifiers
                .iter()
                .any(|identifier| {
                    identifier.site == value_site && identifier.role.publishes_semantic_reference()
                })
                .then_some(value_site);
            let statement = node
                .parent()
                .filter(|parent| parent.kind() == "expression_statement")
                .unwrap_or(node);
            let top_level = statement
                .parent()
                .is_some_and(|parent| parent.kind() == "module");
            t.p.facts
                .python_module_registry_writes
                .push(PythonModuleRegistryWriteFact {
                    registry_reference,
                    key_reference,
                    value_reference,
                    top_level,
                });
        }
        // Unevaluated annotations write nothing. An evaluated annotation runs
        // when its owner executes, like a statement. A simple name's or a
        // def's annotation then escapes into `__annotations__`, as with
        // `x: obj.__dict__` or `x: C.__setattr__`; any other is dropped.
        if python_node_is_in_annotation(node)
            && !crate::syntax::python_node_is_in_evaluated_annotation(node, t.future_annotations)
        {
            continue;
        }
        let module =
            crate::source_facts::python_module_dynamic_write_candidate(node, t.p.source, hazards);
        let class_body = binds_class_body_names(t, node, hazards);
        if module || class_body {
            let scope = t.scopes[&node.id()];
            let site = t.p.site(node, scope, ResolutionSiteKind::UnsupportedRoute);
            for scope in module
                .then_some(ResolutionScopeId::new(0))
                .into_iter()
                .chain(class_body.then_some(scope))
            {
                t.p.facts.add_route_gap(
                    site,
                    ResolutionRouteGap::UnknownBinder {
                        scope,
                        name: None,
                        namespace: Some(ResolutionNamespace::Value),
                        may_publish: true,
                    },
                );
            }
        }
        if node.kind() == "delete_statement" {
            use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, walk_named_tree_preorder};
            let mut targets = Vec::new();
            let mut malformed = Vec::new();
            walk_named_tree_preorder(node, false, |target| match target.kind() {
                // `del a.b()` and `del a.` delete no named attribute.
                "attribute" if python_call_callee(target) || named_attribute(target).is_none() => {
                    malformed.push(target);
                    WalkControl::SkipChildren
                }
                "attribute" => {
                    targets.push(target);
                    WalkControl::SkipChildren
                }
                "subscript" => WalkControl::SkipChildren,
                _ => WalkControl::Continue,
            });
            for target in malformed {
                t.p.gap(
                    target,
                    t.scopes[&target.id()],
                    ResolutionGapKind::MalformedSyntax,
                );
            }
            for target in targets {
                let output = t.expression(target);
                let site = t.p.facts.type_slots[output.index()].site;
                let receiver =
                    t.p.facts
                        .identifiers
                        .iter()
                        .find(|identifier| identifier.site == site)
                        .expect("deleted attribute reference")
                        .qualifier
                        .expect("deleted attribute receiver");
                t.p.facts
                    .python_receiver_writes
                    .push(PythonNativeReceiverWriteFact {
                        site,
                        receiver,
                        value: None,
                    });
                let name =
                    t.p.facts
                        .identifiers
                        .iter()
                        .find(|identifier| identifier.site == site)
                        .expect("deleted attribute reference")
                        .name;
                let mut object = target.child_by_field_name("object");
                while let Some(node) =
                    object.filter(|node| node.kind() == "parenthesized_expression")
                {
                    object = named_children_iter(node).find(|child| !child.is_extra());
                }
                let receiver_reference = object.and_then(|object| reference(t, object));
                debug_assert!(
                    !t.p.facts
                        .python_member_operations
                        .iter()
                        .any(|operation| operation.site == site
                            && operation.form == PythonMemberForm::Delattr)
                );
                t.p.facts
                    .python_member_operations
                    .push(PythonNativeMemberOperationFact {
                        site,
                        name_site: site,
                        form: PythonMemberForm::Delattr,
                        effect: PythonMemberEffect::Delete,
                        names: PythonMemberNames::Exact(vec![name]),
                        callee_reference: None,
                        receiver_reference,
                        receiver_slot: Some(receiver),
                    });
            }
        }
        let mut observations = Vec::new();
        let mut operation = node;
        if let Some(owner) = dictionary_owner(node, t.p.source, hazards)
            && dictionary_use(node, t.p.source, hazards) == DictionaryUse::Escape
        {
            observations.push((
                PythonMemberForm::DictWrite,
                owner,
                node,
                PythonMemberNames::Any,
            ));
        }
        if let Some(object) = setter_object(node, t.p.source)
            && !is_store_target(node)
            && !consumer(node).is_some_and(|(value, parent)| {
                (parent.kind() == "comparison_operator"
                    && comparison_only_reads(value, parent, t.p.source, hazards))
                    || (parent.kind() == "call"
                        && parent.child_by_field_name("function") == Some(value))
                    // A dropped annotation value retains nothing.
                    || crate::syntax::python_annotation_discards_value(parent)
            })
        {
            // A setter that is not called here can write any name later.
            observations.push((
                match named_form(node, t.p.source) {
                    Some(MemberApi::Ordinary(form)) => form,
                    _ => unreachable!("setter form"),
                },
                Some(object),
                node,
                PythonMemberNames::Any,
            ));
        }
        if node.kind() == "call" {
            let Some(function) = callee(node) else {
                continue;
            };
            let mut forms = named_form(function, t.p.source)
                .into_iter()
                .collect::<Vec<_>>();
            if let Some((name, through_object)) = form_source(function, t.p.source) {
                let held = aliases.get(&bound_name(&parents, &bindings, &redirects, t, name));
                for form in held.into_iter().flatten() {
                    if let Some(form) = taken_form(*form, through_object)
                        && !forms.contains(&form)
                    {
                        forms.push(form);
                    }
                }
            }
            if function.kind() == "attribute" {
                let member = function
                    .child_by_field_name("attribute")
                    .expect("attribute name");
                let object = python_unwrap_parenthesized(
                    function
                        .child_by_field_name("object")
                        .expect("attribute receiver"),
                );
                if let Some(receiver) = dictionary_owner(object, t.p.source, hazards) {
                    let args = call_arguments(node);
                    match member
                        .utf8_text(t.p.source.as_bytes())
                        .expect("UTF-8 member")
                    {
                        "update" => observations.push((
                            PythonMemberForm::DictUpdate,
                            receiver,
                            node,
                            mapping_names(t, &args),
                        )),
                        "setdefault" | "__setitem__" | "pop" | "__delitem__" => {
                            if let Some(name) = args.first() {
                                observations.push((
                                    PythonMemberForm::DictWrite,
                                    receiver,
                                    *name,
                                    names(t, *name),
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }
            // Lower separately from ordinary setters: the class is the first
            // positional argument, and no argument supplies the member names.
            if forms.contains(&MemberApi::Dataclass) {
                let args = call_arguments(node);
                let mut receiver = actual(&args, 0, None, t.p.source);
                // With only option keywords the call returns a factory, and the
                // class comes from whatever applies it. Any other argument
                // shape, such as a spread or `_cls=`, may supply the class
                // itself, so its receiver stays unknown.
                let options = crate::intrinsics::MEMBER_PRESERVING_CLASS_DECORATORS
                    .iter()
                    .find(|entry| entry.module == "dataclasses" && entry.member == "dataclass")
                    .and_then(|entry| entry.call_keywords)
                    .expect("dataclass call options");
                let factory = receiver.is_none()
                    && args.iter().all(|arg| {
                        arg.kind() == "keyword_argument"
                            && arg
                                .child_by_field_name("name")
                                .and_then(|name| name.utf8_text(t.p.source.as_bytes()).ok())
                                .is_some_and(|name| options.contains(&name))
                    });
                let mut discarded = false;
                if factory {
                    match consumer(node) {
                        // The decorator path owns `@dataclass(...)`, and a
                        // dropped factory never runs.
                        Some((_, parent))
                            if matches!(parent.kind(), "decorator" | "expression_statement")
                                || crate::syntax::python_annotation_discards_value(parent) =>
                        {
                            discarded = true;
                        }
                        // The factory's own parameter takes `cls=` too.
                        Some((value, outer))
                            if outer.kind() == "call"
                                && outer.child_by_field_name("function") == Some(value) =>
                        {
                            receiver = actual(&call_arguments(outer), 0, Some("cls"), t.p.source);
                        }
                        _ => {}
                    }
                }
                if !discarded {
                    // An escaped factory can later decorate an unknown class.
                    let generated = crate::intrinsics::DATACLASS_GENERATED_MEMBERS
                        .iter()
                        .map(|name| {
                            t.p.facts
                                .intern_name(&mut t.p.names, name)
                                .expect("generated member name")
                        })
                        .collect();
                    observations.push((
                        PythonMemberForm::Setattr,
                        receiver,
                        node,
                        PythonMemberNames::Exact(generated),
                    ));
                }
            }
            // Only nominate dynamic hasattr reads. Literal names have their
            // own callee proof for builtins.getattr, which cannot prove hasattr.
            let hasattr_only = forms.contains(&MemberApi::Hasattr)
                && !forms.contains(&MemberApi::Ordinary(PythonMemberForm::Getattr));
            let mut forms: Vec<_> = forms
                .into_iter()
                .filter_map(|api| match api {
                    MemberApi::Ordinary(form) => Some(form),
                    MemberApi::Hasattr if hasattr_only => Some(PythonMemberForm::Getattr),
                    MemberApi::Hasattr | MemberApi::Dataclass => None,
                })
                .collect();
            forms.sort_unstable_by_key(|form| match form {
                PythonMemberForm::Getattr => 0,
                PythonMemberForm::Setattr => 1,
                PythonMemberForm::Delattr => 2,
                PythonMemberForm::DictWrite => 3,
                PythonMemberForm::DictUpdate => 4,
                PythonMemberForm::PatchObject => 5,
                PythonMemberForm::PatchPath => 6,
            });
            let args = if forms.is_empty() {
                Vec::new()
            } else {
                call_arguments(node)
            };
            for mut form in forms {
                if matches!(form, PythonMemberForm::Setattr | PythonMemberForm::Delattr) {
                    // `monkeypatch.setattr("module.Owner.name", value)` names a
                    // path, as `patch` does. No builtin setter accepts one.
                    if setter_object(function, t.p.source).is_none()
                        && actual(&args, 0, Some("target"), t.p.source)
                            .and_then(|target| {
                                PYTHON_STRUCTURAL_SPEC.string_literal_value(target, t.p.source)
                            })
                            .is_some_and(|target| is_python_member_path(&target))
                    {
                        form = PythonMemberForm::PatchPath;
                    } else {
                        let operands = setter_operands(function, &args, t.p.source);
                        if !operands.is_empty() {
                            for (receiver, name) in operands {
                                let set =
                                    name.map_or(PythonMemberNames::Any, |name| names(t, name));
                                observations.push((form, receiver, name.unwrap_or(node), set));
                            }
                            continue;
                        }
                    }
                }
                let path = form == PythonMemberForm::PatchPath;
                let name_keyword = match form {
                    PythonMemberForm::PatchPath => Some("target"),
                    PythonMemberForm::PatchObject => Some("attribute"),
                    _ => None,
                };
                let name = actual(&args, usize::from(!path), name_keyword, t.p.source);
                if form == PythonMemberForm::Getattr
                    && hasattr_only
                    && name.is_some_and(|name| {
                        PYTHON_STRUCTURAL_SPEC
                            .string_literal_value(name, t.p.source)
                            .is_some()
                    })
                {
                    continue;
                }
                let receiver = (!path)
                    .then(|| {
                        actual(
                            &args,
                            0,
                            (form == PythonMemberForm::PatchObject).then_some("target"),
                            t.p.source,
                        )
                    })
                    .flatten();
                let set = if path {
                    match name.and_then(|name| {
                        PYTHON_STRUCTURAL_SPEC.string_literal_value(name, t.p.source)
                    }) {
                        Some(target) => {
                            // This is a decoded API value, not source syntax.
                            // A constant URL or bare name cannot nominate a
                            // module/member path; computed targets stay open.
                            if !is_python_member_path(&target) {
                                continue;
                            }
                            let (_, member) = target
                                .rsplit_once('.')
                                .expect("validated module/member path");
                            t.p.facts
                                .intern_name(&mut t.p.names, member)
                                .map_or(PythonMemberNames::Any, |member| {
                                    PythonMemberNames::Exact(vec![member])
                                })
                        }
                        None => PythonMemberNames::Any,
                    }
                } else {
                    name.map_or(PythonMemberNames::Any, |name| names(t, name))
                };
                observations.push((form, receiver, name.unwrap_or(node), set));
            }
        } else if node.kind() == "subscript"
            && let Some(receiver) = node.child_by_field_name("value").and_then(|value| {
                dictionary_owner(python_unwrap_parenthesized(value), t.p.source, hazards)
            })
            && let Some(name) = node.child_by_field_name("subscript")
            && is_store_target(node)
        {
            operation = node
                .parent()
                .filter(|parent| matches!(parent.kind(), "assignment" | "augmented_assignment"))
                .unwrap_or(node);
            observations.push((PythonMemberForm::DictWrite, receiver, name, names(t, name)));
        }
        let callee_reference = (!observations.is_empty())
            .then(|| callee(node).and_then(|callee| callee_binding_reference(t, callee)))
            .flatten();
        for (form, receiver, name, names) in observations {
            // A named expression yields its RHS. Keep the read on that
            // expression, never on the target it is about to bind.
            let receiver = match receiver {
                Some(value)
                    if form == PythonMemberForm::Getattr
                        && !matches!(names, PythonMemberNames::Exact(_))
                        && value.kind() == "named_expression" =>
                {
                    assigned_value(value, &mut values).or(receiver)
                }
                _ => receiver,
            };
            // Produce the receiver first: an evaluated assignment annotation
            // is typed only after this pass, so its reference may not exist yet.
            let receiver_slot = receiver.map(|receiver| t.expression(receiver));
            let mut receiver_reference =
                receiver.and_then(|receiver| reference(t, python_unwrap_parenthesized(receiver)));
            let site = t.p.site(
                operation,
                t.scopes[&operation.id()],
                ResolutionSiteKind::UnsupportedExpression,
            );
            let name_site = t.p.site(
                name,
                t.scopes[&name.id()],
                ResolutionSiteKind::UnsupportedExpression,
            );
            if form == PythonMemberForm::PatchPath
                && let Some(value) = PYTHON_STRUCTURAL_SPEC.string_literal_value(name, t.p.source)
                && is_python_member_path(&value)
                && let Some((owner, _)) = value.rsplit_once('.')
                && owner.split('.').all(|part| !part.is_empty())
            {
                // A selected API string value denotes an absolute module/
                // attribute route, not Python expression syntax. Its real
                // literal site is a prerequisite, never a proved operation.
                let mut parts = owner.split('.').collect::<Vec<_>>();
                let terminal = parts.pop().expect("nonempty owner");
                let name_id =
                    t.p.facts
                        .intern_name(&mut t.p.names, terminal)
                        .expect("non-empty Python member path segment");
                let reference = t.p.site(
                    name,
                    t.scopes[&name.id()],
                    ResolutionSiteKind::ModuleReference,
                );
                t.p.facts.identifiers.push(PositionedIdentifierFact {
                    site: reference,
                    name: name_id,
                    role: ResolutionIdentifierRole::Reference,
                    namespace: ResolutionNamespace::Value,
                    qualifier: None,
                });
                let route = parts
                    .into_iter()
                    .map(|part| {
                        t.p.facts
                            .intern_name(&mut t.p.names, part)
                            .expect("non-empty Python member path segment")
                    })
                    .collect::<Vec<_>>();
                t.p.facts.push_root_reference(
                    ResolutionRootReferenceFact {
                        reference,
                        root_scope: ResolutionScopeId::new(0),
                        anchor: ResolutionRootImportAnchor::Absolute,
                        prefix_reference: None,
                        owner_continued: false,
                    },
                    route,
                );
                receiver_reference = Some(reference);
            }
            // Literal member observations use the operation's existing receiver
            // value, exactly as an attribute reference does. Unknown names keep
            // their unsupported name site and cannot prove exclusion.
            if matches!(
                form,
                PythonMemberForm::Getattr | PythonMemberForm::Setattr | PythonMemberForm::Delattr
            ) && let PythonMemberNames::Exact(exact) = &names
                && let [member] = exact.as_slice()
                && let Some(receiver_slot) = receiver_slot
            {
                t.p.facts.sites[name_site.index()].kind = ResolutionSiteKind::MemberReference;
                t.p.facts.identifiers.push(PositionedIdentifierFact {
                    site: name_site,
                    name: *member,
                    role: ResolutionIdentifierRole::Reference,
                    namespace: ResolutionNamespace::Value,
                    qualifier: Some(receiver_slot),
                });
                // Preserve the same lexical module continuation as an attribute
                // read. Receiver selection still decides namespace versus value.
                if form == PythonMemberForm::Getattr {
                    t.attribute_root(receiver.expect("member operation receiver"), name_site);
                }
                let value =
                    t.p.facts
                        .allocate_type_slot(name_site, ResolutionTypeSlotRole::ExpressionValue);
                t.p.facts.binding_projections.push(
                    BindingProjectionFact::target_declared_value_type(name_site, value),
                );
            }
            let effect = match form {
                PythonMemberForm::Getattr => PythonMemberEffect::Read,
                PythonMemberForm::Delattr => PythonMemberEffect::Delete,
                _ => PythonMemberEffect::Write,
            };
            t.p.facts
                .python_member_operations
                .push(PythonNativeMemberOperationFact {
                    site,
                    form,
                    effect,
                    callee_reference,
                    receiver_reference,
                    receiver_slot,
                    name_site,
                    names,
                });
        }
    }
}

#[cfg(test)]
mod direct_delete_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::{Language, ProjectFile, project::TestProject};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#21925: direct attribute deletions retain their exact effect and original reference"
    )]
    fn direct_deletion_preserves_receiver_and_reference() {
        let source = "def f(self, k):\n    del self.x\n    del (self.y)\n    del self.a, self.b\n    del [self.c, self.d]\n    del (self).e\n    del get_obj().f\n    del self.g.h\n    del self.i[k]\n    del Owner.j\n";
        let file = ProjectFile::new(std::env::temp_dir(), "delete.py");
        let project = TestProject::new(file.root(), Language::Python);
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let facts =
            crate::declarations::parse_python_file(&project, &file, source, &tree).resolution_facts;
        let deletes = facts
            .python_member_operations
            .iter()
            .filter(|op| op.form == PythonMemberForm::Delattr)
            .collect::<Vec<_>>();
        let mut names = Vec::new();
        for op in &deletes {
            assert_eq!(op.effect, PythonMemberEffect::Delete);
            assert_eq!(op.site, op.name_site);
            assert!(op.callee_reference.is_none());
            assert!(op.receiver_slot.is_some());
            assert_eq!(
                facts
                    .identifiers
                    .iter()
                    .filter(|id| id.site == op.site)
                    .count(),
                1
            );
            assert_eq!(
                facts
                    .python_receiver_writes
                    .iter()
                    .filter(|write| write.site == op.site && write.value.is_none())
                    .count(),
                1
            );
            assert_eq!(
                deletes.iter().filter(|other| other.site == op.site).count(),
                1
            );
            let PythonMemberNames::Exact(values) = &op.names else {
                panic!("expected exact delete name")
            };
            assert_eq!(values.len(), 1);
            let name = facts.names[values[0].index()].spelling.as_str();
            if name == "e" || name == "j" {
                assert!(op.receiver_reference.is_some());
            }
            if name == "f" {
                assert!(op.receiver_reference.is_none());
            }
            names.push(name);
        }
        assert_eq!(names, ["x", "y", "a", "b", "c", "d", "e", "f", "h", "j"]);
    }
}
