//! Conservative, syntax-local PHP value definitions.  Unknown facts are omitted.

use std::collections::{HashMap, HashSet};

use crate::cancellation::CancellationToken;
use tree_sitter::Node;

type Span = (usize, usize);
type Values<'a> = HashMap<&'a str, Span>;

fn span(node: Node<'_>) -> Span {
    (node.start_byte(), node.end_byte())
}

fn scope(kind: &str) -> bool {
    matches!(
        kind,
        "function_definition" | "method_declaration" | "anonymous_function" | "arrow_function"
    )
}

// Calls in these regions can affect reads written earlier: loops repeat,
// switch/match select arms after evaluating later tests, and PHP does not
// guarantee operand or array-element evaluation order.
fn unordered_region(kind: &str) -> bool {
    matches!(
        kind,
        "for_statement"
            | "foreach_statement"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "match_expression"
            | "binary_expression"
            | "array_creation_expression"
            | "subscript_expression"
            | "member_access_expression"
            | "scoped_property_access_expression"
    )
}

// Follow only structural lvalue wrappers, ignoring comments and other extras.
fn lvalue_root(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(
        node.kind(),
        "subscript_expression" | "parenthesized_expression" | "variadic_unpacking" | "by_ref"
    ) {
        let mut cursor = node.walk();
        node = node
            .named_children(&mut cursor)
            .find(|child| !child.is_extra())?;
    }
    Some(node)
}

fn argument_value(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "argument" {
        return Some(node);
    }
    let mut cursor = node.walk();
    let name = node.child_by_field_name("name");
    let mut children = node.named_children(&mut cursor);
    children.find(|n| {
        name.is_none_or(|v| v.id() != n.id()) && n.kind() != "reference_modifier" && !n.is_extra()
    })
}

// A plain variable is read before the callee can mutate it. Binding a
// compound argument can itself mutate its root, before the next argument.
fn argument_binding_effect(node: Node<'_>) -> Option<Option<Node<'_>>> {
    let Some(mut node) = argument_value(node) else {
        return Some(None);
    };
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let Some(child) = node.named_children(&mut cursor).find(|n| !n.is_extra()) else {
            return Some(None);
        };
        node = child;
    }
    match node.kind() {
        "variable_name"
        | "integer"
        | "float"
        | "boolean"
        | "null"
        | "string"
        | "array_creation_expression" => None,
        "subscript_expression" | "variadic_unpacking" | "by_ref" => {
            Some(lvalue_root(node).filter(|root| root.kind() == "variable_name"))
        }
        _ => Some(None),
    }
}

// The anonymous-class grammar nests constructor arguments inside the class.
// None means the construction shape is not recognized; Some(None) is `new C`.
fn construction_arguments(node: Node<'_>) -> Option<Option<Node<'_>>> {
    let mut cursor = node.walk();
    let mut target = None;
    let mut arguments = None;
    for child in node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        if child.kind() == "arguments" {
            if arguments.replace(child).is_some() {
                return None;
            }
        } else if target.replace(child).is_some() {
            return None;
        }
    }
    let target = target?;
    if target.kind() == "anonymous_class" {
        if arguments.is_some() {
            return None;
        }
        let mut cursor = target.walk();
        for child in target
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "arguments")
        {
            if arguments.replace(child).is_some() {
                return None;
            }
        }
    } else if !matches!(
        target.kind(),
        "name"
            | "qualified_name"
            | "relative_name"
            | "variable_name"
            | "dynamic_variable_name"
            | "member_access_expression"
            | "nullsafe_member_access_expression"
            | "parenthesized_expression"
            | "scoped_property_access_expression"
            | "subscript_expression"
    ) {
        return None;
    }
    Some(arguments)
}

fn callable_name(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "name" => Some(node),
        "qualified_name" | "relative_name" => {
            let mut cursor = node.walk();
            let mut children = node.named_children(&mut cursor);
            children.find(|child| child.kind() == "name")
        }
        _ => None,
    }
}

fn call(kind: &str) -> bool {
    matches!(
        kind,
        "function_call_expression"
            | "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression"
            | "object_creation_expression"
    )
}

enum Event<'a> {
    Read(Node<'a>),
    Binder(Node<'a>),
    Write(&'a str, Span),
    Call(Vec<&'a str>, bool),
    BindingEffect(Option<&'a str>),
    Region(usize),
    Nested(Node<'a>),
}

#[derive(Default)]
struct RegionEffects<'a> {
    names: HashSet<&'a str>,
    opaque: bool,
}

struct Scan<'a> {
    source: &'a str,
    events: Vec<Event<'a>>,
    regions: Vec<RegionEffects<'a>>,
    writes: HashMap<&'a str, usize>,
    invalid: HashSet<&'a str>,
    poisoned: bool,
    cancellation: Option<&'a CancellationToken>,
    cancelled: bool,
    imports: &'a HashSet<String>,
    unknown_import: bool,
}

impl<'a> Scan<'a> {
    fn name(&self, node: Node<'_>) -> &'a str {
        self.source.get(node.byte_range()).unwrap_or("")
    }

    fn visit(&mut self, node: Node<'a>, region: Option<usize>, eligible: bool) {
        enum Frame<'a> {
            Visit(Node<'a>, Option<usize>, bool),
            Emit(Event<'a>),
        }
        let mut pending = vec![Frame::Visit(node, region, eligible)];
        while let Some(frame) = pending.pop() {
            let (node, region, eligible) = match frame {
                Frame::Visit(n, c, e) => (n, c, e),
                Frame::Emit(e) => {
                    self.events.push(e);
                    continue;
                }
            };
            if self
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                self.cancelled = true;
                return;
            }
            let kind = node.kind();
            if kind == "catch_clause"
                && let Some(name) = node.child_by_field_name("name")
            {
                self.invalid.insert(self.name(name));
            }
            if kind == "property_hook" {
                continue;
            }
            if scope(kind) {
                if kind == "anonymous_function" {
                    let mut cursor = node.walk();
                    for clause in node
                        .named_children(&mut cursor)
                        .filter(|n| n.kind() == "anonymous_function_use_clause")
                    {
                        let mut c = clause.walk();
                        if clause.named_children(&mut c).any(|n| n.kind() == "by_ref") {
                            self.poisoned = true;
                        }
                    }
                }
                self.events.push(Event::Nested(node));
                continue;
            }
            if matches!(
                kind,
                "dynamic_variable_name"
                    | "global_declaration"
                    | "function_static_declaration"
                    | "static_variable_declaration"
                    | "reference_assignment_expression"
                    | "by_ref"
                    | "unset_statement"
                    | "include_expression"
                    | "include_once_expression"
                    | "require_expression"
                    | "require_once_expression"
                    | "eval_expression"
                    | "goto_statement"
                    | "named_label_statement"
                    | "throw_expression"
                    | "break_statement"
                    | "continue_statement"
                    | "text"
                    | "text_interpolation"
                    | "yield_expression"
            ) {
                self.poisoned = true;
            }
            if kind == "variable_name" {
                if node.parent().is_some_and(|p| {
                    matches!(
                        p.kind(),
                        "scoped_property_access_expression" | "property_element"
                    ) && p
                        .child_by_field_name("name")
                        .is_some_and(|name| name.id() == node.id())
                }) {
                    self.events.push(Event::Binder(node));
                    continue;
                }
                if matches!(
                    self.name(node),
                    "$GLOBALS"
                        | "$_GET"
                        | "$_POST"
                        | "$_COOKIE"
                        | "$_REQUEST"
                        | "$_SERVER"
                        | "$_ENV"
                        | "$_FILES"
                        | "$_SESSION"
                        | "$http_response_header"
                        | "$this"
                ) {
                    self.invalid.insert(self.name(node));
                    if self.name(node) == "$GLOBALS" {
                        self.poisoned = true;
                    }
                }
                self.events.push(Event::Read(node));
                continue;
            }
            if kind == "assignment_expression" {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) && left.kind() == "variable_name"
                {
                    let name = self.name(left);
                    *self.writes.entry(name).or_default() += 1;
                    if !eligible {
                        self.invalid.insert(name);
                    }
                    self.events.push(Event::Binder(left));
                    pending.push(Frame::Emit(Event::Write(name, span(right))));
                    pending.push(Frame::Visit(right, region, false));
                    continue;
                }
                // A complex lvalue may modify a local through array wrappers.
                let root = node.child_by_field_name("left").and_then(lvalue_root);
                match root {
                    Some(root) if root.kind() == "variable_name" => {
                        self.invalid.insert(self.name(root));
                    }
                    Some(root)
                        if matches!(
                            root.kind(),
                            "member_access_expression" | "scoped_property_access_expression"
                        ) => {}
                    _ => self.poisoned = true,
                }
            }
            if matches!(
                kind,
                "augmented_assignment_expression" | "update_expression"
            ) {
                let root = node
                    .child_by_field_name("left")
                    .or_else(|| node.child_by_field_name("argument"))
                    .or_else(|| node.named_child(0))
                    .and_then(lvalue_root);
                match root {
                    Some(root) if root.kind() == "variable_name" => {
                        self.invalid.insert(self.name(root));
                    }
                    Some(root)
                        if matches!(
                            root.kind(),
                            "member_access_expression" | "scoped_property_access_expression"
                        ) => {}
                    _ => self.poisoned = true,
                }
            }
            if kind == "foreach_statement" {
                let body = node.child_by_field_name("body");
                let mut cursor = node.walk();
                for target in node
                    .named_children(&mut cursor)
                    .filter(|n| !n.is_extra() && body.is_none_or(|b| b.id() != n.id()))
                    .skip(1)
                {
                    let mut stack = vec![target];
                    while let Some(n) = stack.pop() {
                        if self
                            .cancellation
                            .is_some_and(CancellationToken::is_cancelled)
                        {
                            self.cancelled = true;
                            return;
                        }
                        if n.kind() == "variable_name" {
                            self.invalid.insert(self.name(n));
                            continue;
                        }
                        let mut c = n.walk();
                        stack.extend(n.named_children(&mut c));
                    }
                }
            }

            // Direct variable assignments returned above. A compound target
            // and its RHS can be evaluated in either order, so their effects
            // share the same entry barrier.
            let region = if region.is_none()
                && (unordered_region(kind)
                    || matches!(
                        kind,
                        "assignment_expression" | "augmented_assignment_expression"
                    )) {
                let id = self.regions.len();
                self.regions.push(RegionEffects::default());
                self.events.push(Event::Region(id));
                Some(id)
            } else {
                region
            };
            if call(kind) {
                // PHP calls can mutate plain variable arguments through by-reference
                // parameters and can invoke extract or mutate globals. Their effect
                // follows argument evaluation, not the reads inside the call.
                let mut exposed = Vec::new();
                let (arguments, mut uncertain_arg) = if kind == "object_creation_expression" {
                    match construction_arguments(node) {
                        Some(arguments) => (arguments, false),
                        None => {
                            self.poisoned = true;
                            (None, true)
                        }
                    }
                } else {
                    (node.child_by_field_name("arguments"), false)
                };
                if let Some(arguments) = arguments {
                    let mut cursor = arguments.walk();
                    for argument in arguments
                        .named_children(&mut cursor)
                        .filter(|n| !n.is_extra())
                    {
                        if self
                            .cancellation
                            .is_some_and(CancellationToken::is_cancelled)
                        {
                            self.cancelled = true;
                            return;
                        }
                        let value = argument_value(argument);
                        if let Some(value) = value {
                            let root = lvalue_root(value);
                            if let Some(root) = root.filter(|n| n.kind() == "variable_name") {
                                exposed.push(self.name(root));
                            } else if root.is_some_and(|n| {
                                matches!(
                                    n.kind(),
                                    "dynamic_variable_name"
                                        | "member_access_expression"
                                        | "scoped_property_access_expression"
                                        | "nullsafe_member_access_expression"
                                )
                            }) {
                                uncertain_arg = true;
                            }
                        }
                    }
                }
                let dynamic = node.child_by_field_name("function").is_some_and(|f| {
                    let Some(name) = callable_name(f) else {
                        return true;
                    };
                    let text = self.name(name);
                    text.eq_ignore_ascii_case("eval")
                        || text.eq_ignore_ascii_case("extract")
                        || text.eq_ignore_ascii_case("parse_str")
                        || text.eq_ignore_ascii_case("mb_parse_str")
                        || text.eq_ignore_ascii_case("import_request_variables")
                        || (f.kind() == "name"
                            && (self.unknown_import
                                || self.imports.contains(&text.to_ascii_lowercase())))
                });
                if let Some(id) = region {
                    self.regions[id].names.extend(exposed.iter().copied());
                    self.regions[id].opaque |= dynamic || uncertain_arg;
                }
                pending.push(Frame::Emit(Event::Call(exposed, dynamic || uncertain_arg)));
            }
            if kind == "argument"
                && let Some(effect) = argument_binding_effect(node)
            {
                let name = effect.map(|root| self.name(root));
                if let Some(id) = region {
                    if let Some(name) = name {
                        self.regions[id].names.insert(name);
                    } else {
                        self.regions[id].opaque = true;
                    }
                }
                pending.push(Frame::Emit(Event::BindingEffect(name)));
            }
            let mut cursor = node.walk();
            let children: Vec<_> = node.named_children(&mut cursor).collect();
            let sole_expression = if kind == "expression_statement" {
                let mut semantic = children.iter().filter(|child| !child.is_extra());
                let first = semantic.next();
                if semantic.next().is_none() {
                    first.map(|child| child.id())
                } else {
                    None
                }
            } else {
                None
            };
            pending.extend(children.into_iter().rev().map(|child| {
                let child_eligible = eligible
                    && match kind {
                        "program" | "compound_statement" => true,
                        "namespace_definition" => node
                            .child_by_field_name("body")
                            .is_some_and(|body| body.id() == child.id()),
                        "expression_statement" => sole_expression == Some(child.id()),
                        _ => false,
                    };
                Frame::Visit(child, region, child_eligible)
            }));
        }
    }
}

fn certified(
    name: &str,
    invalid: &HashSet<&str>,
    clobbered: &HashSet<&str>,
    poisoned: bool,
    unknown_all: bool,
) -> bool {
    !poisoned && !unknown_all && !invalid.contains(name) && !clobbered.contains(name)
}

fn emit_variable(node: Node<'_>, value: Option<Span>, emit: &mut impl FnMut(Span, Option<Span>)) {
    emit(span(node), value);
    if let Some(name) = node.named_child(0) {
        emit(span(name), value);
    }
}

// Collect each scope's capture demand in one syntax walk.  An arrow must
// capture names demanded by a nested arrow or explicit closure at construction;
// named functions and explicit closure bodies form propagation boundaries.
fn capture_requirements<'a>(
    root: Node<'a>,
    source: &'a str,
    cancellation: Option<&CancellationToken>,
    mut step: impl FnMut(),
) -> Option<HashMap<usize, HashSet<&'a str>>> {
    enum Frame<'a> {
        Visit(Node<'a>),
        Exit(Node<'a>),
    }
    let mut requirements: HashMap<usize, HashSet<&'a str>> = HashMap::new();
    // Limit both propagated demand storage and work for adversarial nested
    // scopes. On exhaustion, no closure receives an inherited proof; local
    // proofs in all scopes remain available.
    let mut propagation_left = source.len().saturating_mul(4).max(1024);
    let mut owners = Vec::new();
    let mut pending = vec![Frame::Visit(root)];
    while let Some(frame) = pending.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        step();
        match frame {
            Frame::Visit(node) => {
                if scope(node.kind()) {
                    if matches!(node.kind(), "arrow_function" | "anonymous_function") {
                        requirements.entry(node.id()).or_default();
                    }
                    if node.kind() == "anonymous_function" {
                        let mut cursor = node.walk();
                        for clause in node
                            .named_children(&mut cursor)
                            .filter(|n| n.kind() == "anonymous_function_use_clause")
                        {
                            let mut c = clause.walk();
                            for capture in clause.named_children(&mut c).filter(|n| !n.is_extra()) {
                                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                                    return None;
                                }
                                step();
                                let variable = if capture.kind() == "by_ref" {
                                    capture.named_child(0)
                                } else {
                                    Some(capture)
                                };
                                if let Some(variable) =
                                    variable.filter(|n| n.kind() == "variable_name")
                                    && let Some(name) = source.get(variable.byte_range())
                                {
                                    requirements.entry(node.id()).or_default().insert(name);
                                }
                            }
                        }
                    }
                    owners.push(node);
                    pending.push(Frame::Exit(node));
                }
                if node.kind() == "variable_name"
                    && let Some(owner) = owners.last().copied()
                    && owner.kind() == "arrow_function"
                    && let Some(name) = source.get(node.byte_range())
                {
                    requirements.entry(owner.id()).or_default().insert(name);
                }
                let mut cursor = node.walk();
                let children: Vec<_> = node.named_children(&mut cursor).collect();
                pending.extend(children.into_iter().rev().map(Frame::Visit));
            }
            Frame::Exit(node) => {
                owners.pop();
                if node.kind() == "arrow_function"
                    && let Some(params) = node.child_by_field_name("parameters")
                {
                    let mut cursor = params.walk();
                    for parameter in params.named_children(&mut cursor) {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return None;
                        }
                        step();
                        if let Some(field) = parameter.child_by_field_name("name") {
                            let name = if field.kind() == "by_ref" {
                                field.named_child(0)
                            } else {
                                Some(field)
                            };
                            if let Some(name) = name.and_then(|n| source.get(n.byte_range()))
                                && let Some(demand) = requirements.get_mut(&node.id())
                            {
                                demand.remove(name);
                            }
                        }
                    }
                }
                if matches!(node.kind(), "arrow_function" | "anonymous_function")
                    && let Some(parent) = owners.last().copied()
                    && parent.kind() == "arrow_function"
                {
                    let names = requirements.remove(&node.id()).unwrap_or_default();
                    for &name in &names {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return None;
                        }
                        let Some(remaining) = propagation_left.checked_sub(name.len().max(1))
                        else {
                            return Some(HashMap::new());
                        };
                        propagation_left = remaining;
                        step();
                        requirements.entry(parent.id()).or_default().insert(name);
                    }
                    requirements.insert(node.id(), names);
                }
            }
        }
    }
    Some(requirements)
}

// Only program/namespace containers can contain imports. Reuse the PHP
// adapter's structured import bindings and retain a conservative file union.
fn function_import_names(
    root: Node<'_>,
    source: &str,
    cancellation: Option<&CancellationToken>,
) -> Option<(HashSet<String>, bool)> {
    use brokk_bifrost_php::aliases::{PhpUseKind, php_use_bindings_from_node};
    let mut names = HashSet::new();
    let mut unknown = false;
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        if node.kind() == "namespace_use_declaration" {
            let Some(bindings) = php_use_bindings_from_node(node, source, &mut || {
                !cancellation.is_some_and(CancellationToken::is_cancelled)
            }) else {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return None;
                }
                unknown = true;
                continue;
            };
            let parent = node.child_by_field_name("body").unwrap_or(node);
            let mut cursor = parent.walk();
            let clauses = parent
                .named_children(&mut cursor)
                .filter(|n| n.kind() == "namespace_use_clause")
                .count();
            if bindings.len() != clauses {
                unknown = true;
            }
            for binding in bindings {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return None;
                }
                if binding.kind == PhpUseKind::Function {
                    names.insert(binding.local.to_ascii_lowercase());
                }
            }
        } else if matches!(
            node.kind(),
            "program" | "namespace_definition" | "compound_statement"
        ) {
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
    }
    Some((names, unknown))
}

struct CaptureInputs<'a> {
    source: &'a str,
    requirements: &'a HashMap<usize, HashSet<&'a str>>,
    imports: &'a HashSet<String>,
    unknown_import: bool,
}

fn collect_scope<'a>(
    node: Node<'a>,
    inputs: &CaptureInputs<'a>,
    inherited: Values<'a>,
    cancellation: Option<&'a CancellationToken>,
    emit: &mut impl FnMut(Span, Option<Span>),
    tasks: &mut Vec<(Node<'a>, Values<'a>)>,
) -> bool {
    let source = inputs.source;
    let requirements = inputs.requirements;
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return false;
    }
    let mut scan = Scan {
        source,
        events: Vec::new(),
        regions: Vec::new(),
        writes: HashMap::new(),
        invalid: HashSet::new(),
        poisoned: false,
        cancellation,
        cancelled: false,
        imports: inputs.imports,
        unknown_import: inputs.unknown_import,
    };
    let mut values = inherited;
    let mut params_by_value = HashSet::new();
    debug_assert!(scope(node.kind()));
    if node.kind() == "anonymous_function" {
        let mut cursor = node.walk();
        for clause in node
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "anonymous_function_use_clause")
        {
            let mut c = clause.walk();
            for capture in clause
                .named_children(&mut c)
                .filter(|child| child.kind() == "by_ref")
            {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return false;
                }
                if let Some(name) = capture.named_child(0) {
                    if name.kind() == "variable_name" {
                        scan.invalid.insert(scan.name(name));
                    } else {
                        scan.poisoned = true;
                    }
                } else {
                    scan.poisoned = true;
                }
            }
        }
    }
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut cursor = params.walk();
        for param in params.named_children(&mut cursor) {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return false;
            }
            if let Some(field) = param.child_by_field_name("name") {
                let by_ref = field.kind() == "by_ref"
                    || param.child_by_field_name("reference_modifier").is_some();
                let Some(name) = (if field.kind() == "by_ref" {
                    field.named_child(0)
                } else {
                    Some(field)
                }) else {
                    continue;
                };
                values.remove(scan.name(name));
                if by_ref {
                    scan.invalid.insert(scan.name(name));
                } else {
                    params_by_value.insert(scan.name(name));
                }
                scan.events.push(Event::Binder(name));
            }
        }
    }
    if let Some(body) = node.child_by_field_name("body") {
        scan.visit(body, None, body.kind() == "compound_statement");
    }
    if scan.cancelled {
        return false;
    }
    for (name, count) in &scan.writes {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return false;
        }
        if *count != 1 {
            scan.invalid.insert(name);
        }
        // A write anywhere in a closure makes a captured binding unsafe.
        values.remove(name);
    }
    if scan.poisoned {
        values.clear();
    }
    let mut clobbered = HashSet::new();
    let mut unknown_all = false;
    for event in scan.events {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return false;
        }
        match event {
            Event::Binder(n) => emit_variable(n, None, emit),
            Event::Read(n) => {
                let name = source.get(n.byte_range()).unwrap_or("");
                if certified(name, &scan.invalid, &clobbered, scan.poisoned, unknown_all) {
                    if let Some(value) = values.get(name) {
                        emit_variable(n, Some(*value), emit);
                    } else if !matches!(node.kind(), "arrow_function" | "anonymous_function")
                        || params_by_value.contains(name)
                    {
                        emit_variable(n, None, emit);
                    }
                }
            }
            Event::Write(name, value) => {
                if certified(name, &scan.invalid, &clobbered, scan.poisoned, unknown_all) {
                    values.insert(name, value);
                }
            }
            Event::Region(id) => {
                let effects = &scan.regions[id];
                if effects.opaque {
                    values.clear();
                    unknown_all = true;
                }
                for &name in &effects.names {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return false;
                    }
                    values.remove(name);
                    clobbered.insert(name);
                }
            }
            Event::BindingEffect(name) => {
                if let Some(name) = name {
                    values.remove(name);
                    clobbered.insert(name);
                } else {
                    values.clear();
                    unknown_all = true;
                }
            }
            Event::Call(names, all) => {
                if all {
                    values.clear();
                    unknown_all = true;
                }
                for name in names {
                    values.remove(name);
                    clobbered.insert(name);
                }
            }
            Event::Nested(n) => {
                let mut captured = Values::new();
                if !values.is_empty()
                    && let Some(names) = requirements.get(&n.id())
                {
                    for &name in names {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return false;
                        }
                        if certified(name, &scan.invalid, &clobbered, scan.poisoned, unknown_all)
                            && let Some((key, value)) = values.get_key_value(name)
                        {
                            captured.insert(*key, *value);
                        }
                    }
                }
                tasks.push((n, captured));
            }
        }
    }
    true
}

pub(super) fn collect_php_local_values(
    root: Node<'_>,
    source: &str,
    cancellation: Option<&CancellationToken>,
    mut emit: impl FnMut(Span, Option<Span>),
) -> bool {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return false;
    }
    // Error recovery and mixed template text do not establish a complete PHP
    // execution sequence. Do not prove values through either.
    if root.has_error() {
        return true;
    }
    let Some(requirements) = capture_requirements(root, source, cancellation, || {}) else {
        return false;
    };
    let Some((imports, unknown_import)) = function_import_names(root, source, cancellation) else {
        return false;
    };
    let inputs = CaptureInputs {
        source,
        requirements: &requirements,
        imports: &imports,
        unknown_import,
    };
    // A PHP file may be included in an existing scope. Its incoming values
    // and aliases are unknown, so only analyze nested callable bodies.
    let mut tasks = Vec::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return false;
        }
        if scope(node.kind()) {
            tasks.push((node, Values::new()));
            continue;
        }
        if node.kind() == "property_hook" {
            continue;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    while let Some((node, values)) = tasks.pop() {
        if !collect_scope(node, &inputs, values, cancellation, &mut emit, &mut tasks) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::language_knowledge::{LanguageKnowledge, ParserFlavor};
    use brokk_bifrost_php::PhpKnowledge;

    fn facts(source: &str) -> HashMap<Span, Option<Span>> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&PhpKnowledge.parser_language(ParserFlavor::Default))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut result = HashMap::new();
        assert!(collect_php_local_values(
            tree.root_node(),
            source,
            None,
            |key, value| {
                result.insert(key, value);
            }
        ));
        result
    }

    fn at(source: &str, needle: &str, occurrence: usize) -> Span {
        let start = source.match_indices(needle).nth(occurrence).unwrap().0;
        (start, start + needle.len())
    }

    #[test]
    fn array_rhs_and_call_argument_before_byref_effect() {
        let source = "<?php function f() { $x = [1, 2]; sink($x); sink($x); }";
        let result = facts(source);
        assert_eq!(
            result.get(&at(source, "$x", 1)),
            Some(&Some(at(source, "[1, 2]", 0)))
        );
        assert_eq!(result.get(&at(source, "$x", 2)), None);
        assert_eq!(result.get(&at(source, "$x", 0)), Some(&None));
    }

    #[test]
    fn cases_are_distinct_and_unordered_writes_fail_closed() {
        let source =
            "<?php function f() { $x = [1]; $X = [2]; if ($p) { $x = [3]; } sink($x, $X); }";
        let result = facts(source);
        assert_eq!(result.get(&at(source, "$x", 2)), None);
        assert_eq!(
            result.get(&at(source, "$X", 1)),
            Some(&Some(at(source, "[2]", 0)))
        );
    }

    #[test]
    fn captures_are_snapshots_and_parameters_shadow() {
        let source = "<?php function f() { $x = [1]; $f = fn() => $x; $g = function() use ($x) { sink($x); }; $h = fn($x) => $x; }";
        let result = facts(source);
        let value = Some(at(source, "[1]", 0));
        assert_eq!(result.get(&at(source, "$x", 1)), Some(&value));
        assert_eq!(result.get(&at(source, "$x", 3)), Some(&value));
        assert_eq!(result.get(&at(source, "$x", 5)), Some(&None));
    }

    #[test]
    fn references_and_dynamic_names_fail_closed() {
        for source in [
            "<?php function f() { $x = [1]; $f = function() use (&$x) {}; sink($x); }",
            "<?php function f() { $x = [1]; $$p = 2; sink($x); }",
            "<?php function f() { $x = [1]; include 'f.php'; sink($x); }",
        ] {
            assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        }
    }
    #[test]
    fn rhs_calls_and_unrelated_calls_preserve_direct_definition() {
        let source = "<?php function f() { warmup(); $x = compute(); sink($x); }";
        let result = facts(source);
        assert_eq!(
            result.get(&at(source, "$x", 1)),
            Some(&Some(at(source, "compute()", 0)))
        );
    }

    #[test]
    fn static_property_slot_is_not_a_local_read() {
        let source = "<?php function f() { $x = [1]; sink(C::$x); }";
        let result = facts(source);
        assert_eq!(result.get(&at(source, "$x", 1)), Some(&None));
    }

    #[test]
    fn catch_binder_and_parenthesized_call_exposure_are_open() {
        let source = "<?php function f() { $x = [1]; try {} catch (E $x) {} sink($x); }";
        assert_eq!(facts(source).get(&at(source, "$x", 2)), None);
        let source = "<?php function f() { $x = [1]; mutate(($x)); sink($x); }";
        assert_eq!(facts(source).get(&at(source, "$x", 2)), None);
    }
    #[test]
    fn nested_assignments_do_not_prove_a_value() {
        for source in [
            "<?php function f($o) { $o?->m($x = [1]); sink($x); }",
            "<?php function f() { sink($x = [1]); sink($x); }",
        ] {
            assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        }
    }

    #[test]
    fn loop_dynamic_symbol_table_call_invalidates_earlier_reads() {
        let source = "<?php function f($p) { $x = [1]; while ($p) { sink($x); extract([]); } }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
    }

    #[test]
    fn constructor_and_unpacking_expose_argument_roots() {
        for source in [
            "<?php function f() { $x = [1]; new C($x); sink($x); }",
            "<?php function f() { $x = [1]; mutate(...$x); sink($x); }",
        ] {
            assert_eq!(facts(source).get(&at(source, "$x", 2)), None);
        }
    }

    #[test]
    fn promoted_reference_parameter_is_unknown() {
        let source = "<?php class C { function __construct(public &$x) { sink($x); } }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
    }

    #[test]
    fn property_hook_is_not_a_module_read() {
        let source = "<?php $v = 'outer'; class C { public string $p { get => $v; } }";
        assert_eq!(facts(source).get(&at(source, "$v", 1)), None);
    }
    #[test]
    fn eval_and_parenthesized_updates_invalidate_local() {
        for source in [
            "<?php function f() { $x = 1; eval(''); sink($x); }",
            "<?php function f() { $x = 1; ($x)++; sink($x); }",
            "<?php function f() { $x = [1]; ($x)[0] += 1; sink($x); }",
        ] {
            assert_eq!(
                facts(source).get(&at(source, "$x", 2 - usize::from(source.contains("eval")))),
                None
            );
        }
    }
    #[test]
    fn reference_capture_assignment_remains_unknown_inside_closure() {
        let source =
            "<?php function outer() { $x = 0; $f = function() use (&$x) { $x = 1; sink($x); }; }";
        assert_eq!(facts(source).get(&at(source, "$x", 3)), None);
    }

    #[test]
    fn module_reads_are_unknown() {
        let simple = "<?php $x = [1]; sink($x);";
        assert_eq!(facts(simple).get(&at(simple, "$x", 1)), None);
        for source in [
            "<?php $x = 1; $o->prop = 1; sink($x);",
            "<?php $x = 1; $o[0]; sink($x);",
            "<?php $x = 1; (string) $o; sink($x);",
        ] {
            assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        }
    }
    #[test]
    fn class_import_preserves_proof_but_function_alias_is_open() {
        let source = "<?php use App\\Service; function f() { $x = make(); sink($x); }";
        assert_eq!(
            facts(source).get(&at(source, "$x", 1)),
            Some(&Some(at(source, "make()", 0)))
        );
        let source = "<?php use function extract as load_vars; function f() { $x = 1; load_vars([]); sink($x); }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        let source = "<?php use App\\{Service, function extract as load_vars}; function f() { $x = 1; load_vars([]); sink($x); }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
    }
    #[test]
    fn anonymous_class_arguments_expose_local_and_loop_carries_mutation() {
        let source = "<?php function f() { $x = [1]; new class($x) { function __construct(&$v) {} }; sink($x); }";
        assert_eq!(
            facts(source).get(&at(source, "$x", 1)),
            Some(&Some(at(source, "[1]", 0)))
        );
        assert_eq!(facts(source).get(&at(source, "$x", 2)), None);
        let source = "<?php function f($p) { $x = [1]; while ($p) { sink($x); new class($x) { function __construct(&$v) {} }; } }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
    }

    #[test]
    fn implicit_http_response_header_never_proves_local_value() {
        let source =
            "<?php function f() { $http_response_header = [1]; sink($http_response_header); }";
        assert_eq!(
            facts(source).get(&at(source, "$http_response_header", 1)),
            None
        );
    }
    #[test]
    fn capture_never_inherits_uncertified_values() {
        for source in [
            "<?php function f() { $x = [1]; $f = function() use ($x) { $x[] = 2; $g = fn() => $x; }; }",
            "<?php function f(&$x) { $g = fn() => $x; }",
            "<?php function f() { $x = [1]; if ($p) { $x = [2]; } $g = fn() => $x; }",
            "<?php function f() { extract([]); $x = [1]; $g = fn() => $x; }",
            "<?php function f() { $x = [1]; mutate($x); $g = function() use ($x) { sink($x); }; }",
        ] {
            let n = source.match_indices("$x").count();
            assert_eq!(facts(source).get(&at(source, "$x", n - 1)), None);
        }
    }

    #[test]
    fn compound_argument_binding_precedes_later_reads() {
        for source in [
            "<?php function f() { $x = [1]; sink($x[1], $x); }",
            "<?php function f() { $x = [1]; sink(first: (($x)[1]), second: $x); }",
            "<?php function f() { $x = [1]; sink(...$x, $x); }",
            "<?php function f() { $x = [1]; new class($x[1], $x) {}; }",
        ] {
            assert_eq!(facts(source).get(&at(source, "$x", 2)), None);
        }
        let source = "<?php function f() { $x = [1]; sink($x); }";
        assert_eq!(
            facts(source).get(&at(source, "$x", 1)),
            Some(&Some(at(source, "[1]", 0)))
        );
    }

    #[test]
    fn module_reads_remain_unknown_after_assignments() {
        let source = "<?php $a = 1; $b = 2; sink($a);";
        assert_eq!(facts(source).get(&at(source, "$a", 1)), None);
        let source = "<?php $a = 1; sink($a);";
        assert_eq!(facts(source).get(&at(source, "$a", 1)), None);
    }
    #[test]
    fn capture_inventory_is_linear_for_one_name_in_deep_arrows() {
        fn inventory(depth: usize) -> (usize, usize) {
            let source = format!(
                "<?php function f() {{ $x = [1]; $g = {}$x; }}",
                "fn() => ".repeat(depth)
            );
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&PhpKnowledge.parser_language(ParserFlavor::Default))
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let mut visits = 0;
            let requirements =
                capture_requirements(tree.root_node(), &source, None, || visits += 1).unwrap();
            let names: usize = requirements.values().map(HashSet::len).sum();
            assert_eq!(names, depth);
            assert_eq!(
                facts(&source).get(&at(&source, "$x", 1)),
                Some(&Some(at(&source, "[1]", 0)))
            );
            (visits, names)
        }
        let (small, _) = inventory(40);
        let (large, _) = inventory(80);
        assert!(large < 3 * small, "visits grew from {small} to {large}");
    }

    #[test]
    fn nested_closure_demands_cross_only_capture_boundaries() {
        let source =
            "<?php function f() { $x = [1]; $g = fn() => function() use ($x) { return $x; }; }";
        assert_eq!(
            facts(source).get(&at(source, "$x", 2)),
            Some(&Some(at(source, "[1]", 0)))
        );
        let source = "<?php function f() { $x = [1]; $g = fn() => function() { return $x; }; }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
    }
    #[test]
    fn capture_inventory_caps_many_names_and_preserves_local_proofs() {
        let names = (0..200)
            .map(|i| format!("$v{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let source = format!(
            "<?php function f() {{ $stable = 1; sink($stable); $g = {}[{}]; }}",
            "fn() => ".repeat(120),
            names
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&PhpKnowledge.parser_language(ParserFlavor::Default))
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut visits = 0;
        let requirements =
            capture_requirements(tree.root_node(), &source, None, || visits += 1).unwrap();
        assert!(requirements.is_empty());
        assert!(visits <= source.len() * 10);
        assert_eq!(
            facts(&source).get(&at(&source, "$stable", 1)),
            Some(&Some(at(&source, "1", 0)))
        );
    }
    #[test]
    fn assignment_eligibility_survives_deep_blocks_but_not_control() {
        let source = format!(
            "<?php function f($p) {{ {} $x = [1]; {} sink($x); }}",
            "{ ".repeat(100),
            "} ".repeat(100)
        );
        assert_eq!(
            facts(&source).get(&at(&source, "$x", 1)),
            Some(&Some(at(&source, "[1]", 0)))
        );
        let source = "<?php function f($p) { if ($p) { { $x = [1]; } } sink($x); }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        let source = "<?php function f() { sink($x = [1]); sink($x); }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
    }
    #[test]
    fn literal_array_argument_does_not_poison_later_local() {
        let source = "<?php function f() { warmup([]); $v = 'x'; sink($v); }";
        assert_eq!(
            facts(source).get(&at(source, "$v", 1)),
            Some(&Some(at(source, "'x'", 0)))
        );
    }

    #[test]
    fn commented_foreach_header_keeps_iterable_and_invalidates_binder() {
        let source = "<?php function f() { $items = [1]; $v = 'x'; foreach (/* comment */ $items as $v) {} sink($items, $v); }";
        let result = facts(source);
        let items = Some(at(source, "[1]", 0));
        assert_eq!(result.get(&at(source, "$items", 1)), Some(&items));
        assert_eq!(result.get(&at(source, "$items", 2)), Some(&items));
        assert_eq!(result.get(&at(source, "$v", 2)), None);
    }
    #[test]
    fn long_capture_names_charge_bytes_before_propagation() {
        let name = format!("${}", "v".repeat(4096));
        let source = format!(
            "<?php function f() {{ $stable = 1; sink($stable); {name} = 2; $g = {}{name}; }}",
            "fn() => ".repeat(60)
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&PhpKnowledge.parser_language(ParserFlavor::Default))
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut visits = 0;
        let requirements =
            capture_requirements(tree.root_node(), &source, None, || visits += 1).unwrap();
        assert!(requirements.is_empty());
        assert!(visits < source.len());
        assert_eq!(
            facts(&source).get(&at(&source, "$stable", 1)),
            Some(&Some(at(&source, "1", 0)))
        );
    }
    #[test]
    fn assignment_with_inline_comment_extras_keeps_eligibility() {
        let source = "<?php function f() { $x = [1] /* first */ /* second */; sink($x); }";
        assert_eq!(
            facts(source).get(&at(source, "$x", 1)),
            Some(&Some(at(source, "[1]", 0)))
        );
    }
    #[test]
    fn forward_guarded_call_keeps_first_argument_and_loop_does_not() {
        let source = "<?php function f($p) { $v = 'x'; if ($p) { sink($v); } sink($v); }";
        assert_eq!(
            facts(source).get(&at(source, "$v", 1)),
            Some(&Some(at(source, "'x'", 0)))
        );
        assert_eq!(facts(source).get(&at(source, "$v", 2)), None);
        let source = "<?php function f($p) { $v = 'x'; while ($p) { if ($p) { sink($v); } } }";
        assert_eq!(facts(source).get(&at(source, "$v", 1)), None);
    }

    #[test]
    fn unrelated_function_imports_do_not_block_other_calls() {
        let source =
            "<?php use function App\\helper; function f() { $v = 'x'; warmup(); sink($v); }";
        assert_eq!(
            facts(source).get(&at(source, "$v", 1)),
            Some(&Some(at(source, "'x'", 0)))
        );
        let source = "<?php function f() { $v = 'x'; \\strlen('a'); sink($v); }";
        assert_eq!(
            facts(source).get(&at(source, "$v", 1)),
            Some(&Some(at(source, "'x'", 0)))
        );
        for source in [
            "<?php use function extract as load_vars; function f() { $v = 'x'; LOAD_VARS([]); sink($v); }",
            "<?php use App\\{function extract as load_vars}; function f() { $v = 'x'; load_vars([]); sink($v); }",
            "<?php function f() { $v = 'x'; \\extract([]); sink($v); }",
        ] {
            assert_eq!(facts(source).get(&at(source, "$v", 1)), None);
        }
    }
    #[test]
    fn switch_and_match_later_conditions_invalidate_earlier_reads_and_captures() {
        let source = "<?php function f($p) { $x = [1]; switch ($p) { default: sink($x); case mutate($x): } }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        let source = "<?php function f($p) { $x = [1]; $z = match ($p) { default => sink($x), mutate($x) => 1 }; }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        let source = "<?php function f($p) { $x = [1]; $z = match ($p) { default => fn() => $x, mutate($x) => 1 }; }";
        assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        let source = "<?php function f($p) { $x = [1]; if ($p) { sink($x); } }";
        assert_eq!(
            facts(source).get(&at(source, "$x", 1)),
            Some(&Some(at(source, "[1]", 0)))
        );
    }

    #[test]
    fn unordered_expression_effects_invalidate_earlier_operands() {
        for source in [
            "<?php function f() { $x = [1]; $v = sink($x) + mutate($x); }",
            "<?php function f() { $x = [1]; $v = [$x, mutate($x)]; }",
        ] {
            assert_eq!(facts(source).get(&at(source, "$x", 1)), None);
        }
    }
    #[test]
    fn unordered_region_effects_do_not_erase_earlier_reads() {
        let source = "<?php function f($p) { $x = [1]; $before = $x; switch ($p) { default: sink($x); case mutate($x): } }";
        let result = facts(source);
        assert_eq!(
            result.get(&at(source, "$x", 1)),
            Some(&Some(at(source, "[1]", 0)))
        );
        assert_eq!(result.get(&at(source, "$x", 2)), None);
        let source = "<?php function f($p) { $x = [1]; $before = fn() => $x; $z = match ($p) { default => fn() => $x, mutate($x) => 1 }; }";
        let result = facts(source);
        assert_eq!(
            result.get(&at(source, "$x", 1)),
            Some(&Some(at(source, "[1]", 0)))
        );
        assert_eq!(result.get(&at(source, "$x", 2)), None);
    }
    #[test]
    fn compound_assignment_target_and_rhs_are_one_unordered_region() {
        for source in [
            "<?php function f() { $x = 1; $before = $x; $out[$x] = mutate($x); }",
            "<?php function f() { $x = 1; $before = $x; $out[$x] += mutate($x); }",
        ] {
            let result = facts(source);
            assert_eq!(
                result.get(&at(source, "$x", 1)),
                Some(&Some(at(source, "1", 0)))
            );
            assert_eq!(result.get(&at(source, "$x", 2)), None);
        }
        let source = "<?php function f() { $v = make(); sink($v); }";
        assert_eq!(
            facts(source).get(&at(source, "$v", 1)),
            Some(&Some(at(source, "make()", 0)))
        );
    }
    #[test]
    fn module_values_and_captures_are_unknown_but_closure_locals_work() {
        let source = "<?php $x = [1]; sink($x); $f = fn() => $x; $g = function() use ($x) { sink($x); }; $h = function() { $y = [2]; sink($y); };";
        let result = facts(source);
        for occurrence in [1, 2, 4] {
            assert_eq!(result.get(&at(source, "$x", occurrence)), None);
        }
        assert_eq!(
            result.get(&at(source, "$y", 1)),
            Some(&Some(at(source, "[2]", 0)))
        );
    }
}
