//! File-local may-origins refuse proofs; they never certify builtin identity.
//! A zero bitset means unrecognized, not harmless. Unknown call effects belong
//! to #12522; unresolved frame libraries and self-import identities stay open.
use super::*;
use crate::bindings::{PythonLexicalNameResolution, python_binding_targets_bounded};
use std::collections::VecDeque;

const EXEC: u32 = 1;
const BUILTINS: u32 = 2;
const MAPPING: u32 = 4;
const IMPORT: u32 = 8;
const IMPORTLIB: u32 = 16;
const SYS: u32 = 32;
const MODULES: u32 = 64;
const VARS: u32 = 128;
const GLOBALS: u32 = 256;
const LOCALS: u32 = 512;
const SETATTR: u32 = 1024;
const COMPILE: u32 = 2048;
const MODULE: u32 = 4096;
const FRAME: u32 = 8192;
const GETFRAME: u32 = 16384;
const INSPECT: u32 = 32768;
const MUTATOR: u32 = 65536;
const TYPES: u32 = 131072;
const FUNCTION_FACTORY: u32 = 262144;
const MAPPING_GET: u32 = 524288;
const CURRENT_NAMESPACE: u32 = 1048576;
const NAMESPACE_COPY: u32 = 2097152;
const ESCAPES: u32 = EXEC
    | BUILTINS
    | MAPPING
    | IMPORT
    | VARS
    | GLOBALS
    | LOCALS
    | MUTATOR
    | FUNCTION_FACTORY
    | MAPPING_GET;

fn builtin(name: &str) -> u32 {
    match name {
        "exec" | "eval" => EXEC,
        "__import__" => IMPORT,
        "__builtins__" => BUILTINS | MAPPING,
        "vars" => VARS,
        "globals" => GLOBALS,
        "locals" => LOCALS,
        "setattr" | "delattr" => SETATTR,
        "compile" => COMPILE,
        _ => 0,
    }
}

fn attribute(input: u32, name: &str) -> u32 {
    let mut result = 0;
    if input & BUILTINS != 0 {
        result |= builtin(name);
    }
    if input & (BUILTINS | MODULE) != 0 && name == "__dict__" {
        result |= MAPPING;
        if input & MODULE != 0 {
            result |= CURRENT_NAMESPACE;
        }
    }
    if input & TYPES != 0 && matches!(name, "FunctionType" | "LambdaType") {
        result |= FUNCTION_FACTORY;
    }
    if input & IMPORTLIB != 0 && name == "import_module" {
        result |= IMPORT;
    }
    if input & SYS != 0 {
        result |= match name {
            "modules" => MODULES,
            "_getframe" => GETFRAME,
            _ => 0,
        };
    }
    if input & INSPECT != 0 && name == "currentframe" {
        result |= GETFRAME;
    }
    if input & FRAME != 0 && name == "f_globals" {
        result |= MAPPING | CURRENT_NAMESPACE;
    }
    if input & MAPPING != 0 && matches!(name, "get" | "__getitem__") {
        result |= MAPPING_GET;
    }
    if input & CURRENT_NAMESPACE != 0 && name == "copy" {
        result |= NAMESPACE_COPY;
    }
    if input & MAPPING != 0
        && !matches!(
            name,
            "get"
                | "keys"
                | "values"
                | "items"
                | "copy"
                | "__contains__"
                | "__getitem__"
                | "__len__"
                | "__iter__"
        )
    {
        result |= MUTATOR;
    }
    // Bound methods expose their receiver, including for otherwise read-only methods.
    if input & MAPPING != 0 {
        result |= input & (MAPPING | CURRENT_NAMESPACE);
    }

    result
}

/// The value element of a destructured `(key, value)` pair target, such as
/// `k, v`, `(k, v)` or `[k, v]`. Other targets (`box.b`, `holder[k]`, a single
/// name or another arity) are not pair destructuring, even when they have two
/// named children.
fn pair_value_target(target: Node<'_>) -> Option<Node<'_>> {
    if !matches!(
        target.kind(),
        "pattern_list" | "tuple_pattern" | "list_pattern"
    ) {
        return None;
    }
    let mut cursor = target.walk();
    let mut children = target
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let (Some(_), Some(value), None) = (children.next(), children.next(), children.next()) else {
        return None;
    };
    Some(value)
}

struct Scope<'tree> {
    owner: Node<'tree>,
    parent: Option<usize>,
    inventory: PythonLexicalScopeInventory<'tree>,
}

fn lexical_parent(
    scope: usize,
    scopes: &[Scope<'_>],
    step: &mut impl FnMut() -> bool,
) -> Option<Option<usize>> {
    let Some(mut parent) = scopes[scope].parent else {
        return Some(None);
    };
    // Bodies never close over a class namespace. Class headers were mapped
    // to their enclosing evaluation scope when the scopes were constructed.
    while scopes[parent].owner.kind() == "class_definition" {
        if !step() {
            return None;
        }
        parent = scopes[parent]
            .parent
            .expect("a class has an enclosing scope");
    }
    Some(Some(parent))
}

fn binding_scope(
    mut scope: usize,
    node: Node<'_>,
    name: &str,
    scopes: &[Scope<'_>],
    step: &mut impl FnMut() -> bool,
) -> Option<Option<usize>> {
    loop {
        if !step() {
            return None;
        }
        match scopes[scope]
            .inventory
            .name_resolution_at_bounded(name, node, &mut *step)?
        {
            PythonLexicalNameResolution::Local => return Some(Some(scope)),
            PythonLexicalNameResolution::Global => return Some(Some(0)),
            PythonLexicalNameResolution::Nonlocal | PythonLexicalNameResolution::Unbound => {}
        }
        let Some(parent) = lexical_parent(scope, scopes, step)? else {
            return Some(None);
        };
        scope = parent;
    }
}

#[derive(Clone, Copy)]
enum Transfer<'tree> {
    Identity,
    NamespaceSlot {
        receiver: usize,
        slot: usize,
    },
    Attribute(Node<'tree>),
    Call {
        module: u32,
        module_scope: bool,
        first: Option<usize>,
        member: u32,
    },
    Vars {
        callee: usize,
    },
    Subscript {
        module: u32,
        member: u32,
    },
}

impl Transfer<'_> {
    fn apply(self, input: u32, source: &str, values: &[u32]) -> u32 {
        match self {
            Self::Identity => input,
            Self::NamespaceSlot { receiver, slot } => {
                if values[receiver] & CURRENT_NAMESPACE != 0 {
                    values[slot]
                } else {
                    0
                }
            }
            Self::Attribute(name) => attribute(
                input,
                name.utf8_text(source.as_bytes()).expect("UTF-8 attribute"),
            ),
            Self::Call {
                module,
                module_scope,
                first,
                member,
            } => {
                let mut result = 0;
                // Copies retain namespace origins so subsequent loads are tracked;
                // mutations of the copy are conservatively flagged as well.
                if input & NAMESPACE_COPY != 0 {
                    result |= MAPPING | CURRENT_NAMESPACE;
                }
                if input & MAPPING_GET != 0 {
                    result |= member;
                }
                if input & IMPORT != 0 {
                    result |= module;
                }
                if input & GLOBALS != 0
                    || (module_scope
                        && (input & LOCALS != 0 || (input & VARS != 0 && first.is_none())))
                {
                    result |= MAPPING | CURRENT_NAMESPACE;
                }
                if input & GETFRAME != 0 {
                    result |= FRAME;
                }
                if input & VARS != 0
                    && first.is_some_and(|id| values[id] & (BUILTINS | MODULE) != 0)
                {
                    result |= MAPPING;
                    if first.is_some_and(|id| values[id] & MODULE != 0) {
                        result |= CURRENT_NAMESPACE;
                    }
                }
                result
            }
            Self::Vars { callee } => {
                if input & (BUILTINS | MODULE) != 0 && values[callee] & VARS != 0 {
                    MAPPING
                        | if input & MODULE != 0 {
                            CURRENT_NAMESPACE
                        } else {
                            0
                        }
                } else {
                    0
                }
            }
            Self::Subscript { module, member } => {
                let mut result = 0;
                if input & MODULES != 0 {
                    result |= module;
                }
                if input & (BUILTINS | MAPPING) != 0 {
                    result |= member;
                }
                result
            }
        }
    }
}

/// One completed source-local collection, shared by all hazard consumers.
/// Retain only module-origin node IDs; scope inventories are discarded.
pub(crate) struct PythonDynamicHazards {
    sites: HashSet<usize>,
    modules: HashSet<usize>,
    namespace_reached: bool,
}

impl PythonDynamicHazards {
    pub(crate) fn contains(&self, node: Node<'_>) -> bool {
        self.sites.contains(&node.id())
    }

    pub(crate) fn may_be_module(&self, node: Node<'_>) -> bool {
        self.modules.contains(&node.id())
    }

    /// Whether any expression may evaluate to a namespace mapping.
    pub(crate) fn namespace_reached(&self) -> bool {
        self.namespace_reached
    }

    pub(crate) fn collect_bounded(
        root: Node<'_>,
        source: &str,
        mut step: impl FnMut() -> bool,
    ) -> Option<Self> {
        let mut scopes = Vec::new();
        let mut nodes = Vec::new();
        let mut scope_at = HashMap::new();
        let mut stack = vec![(root, None)];
        while let Some((node, scope)) = stack.pop() {
            if !step() {
                return None;
            }
            let index = nodes.len();
            nodes.push(node);
            let is_scope = node == root
                || matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "lambda"
                );
            let body_scope = if is_scope {
                let mut parameters = Vec::new();
                if let Some(formals) = node.child_by_field_name("parameters") {
                    let mut cursor = formals.walk();
                    for parameter in formals.named_children(&mut cursor) {
                        if !step() {
                            return None;
                        }
                        if let Some(name) = crate::syntax::python_parameter_name_bounded(
                            parameter, source, &mut step,
                        )? {
                            parameters.push(name);
                        }
                    }
                }
                let id = scopes.len();
                scopes.push(Scope {
                    owner: node,
                    parent: scope,
                    inventory: PythonLexicalScopeInventory::collect_bounded(
                        node, source, parameters, &mut step,
                    )?,
                });
                Some(id)
            } else {
                scope
            };
            scope_at.insert(node.id(), scope.unwrap_or(0));
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !step() {
                    return None;
                }
                let child_scope = if node == root || node.child_by_field_name("body") == Some(child)
                {
                    body_scope
                } else {
                    scope
                };
                stack.push((child, child_scope));
            }
            debug_assert_eq!(nodes[index], node);
        }
        let by_id: HashMap<_, _> = nodes.iter().enumerate().map(|(i, n)| (n.id(), i)).collect();
        let mut values = vec![0u32; nodes.len()];
        let mut edges: Vec<Vec<(usize, Transfer<'_>)>> = vec![Vec::new(); nodes.len()];
        let mut slots = HashMap::new();
        let mut slot_for =
            |scope: usize,
             name: &str,
             values: &mut Vec<u32>,
             edges: &mut Vec<Vec<(usize, Transfer<'_>)>>| {
                *slots.entry((scope, name.to_owned())).or_insert_with(|| {
                    let id = values.len();
                    values.push(0);
                    edges.push(Vec::new());
                    id
                })
            };
        let text = |node: Node<'_>| node.utf8_text(source.as_bytes()).expect("UTF-8 source");
        let module_origin = |node: Node<'_>| {
            if node.kind() == "identifier" && text(node) == "__name__" {
                MODULE
            } else if crate::decode_python_string_value(node, source)
                .ok()
                .as_deref()
                == Some("builtins")
            {
                BUILTINS
            } else {
                0
            }
        };
        struct CallArguments<'tree> {
            first: Option<Node<'tree>>,
            import_name: Option<Node<'tree>>,
        }
        let mut call_arguments = HashMap::new();
        for &node in &nodes {
            if !step() {
                return None;
            }
            if node.kind() != "argument_list" {
                continue;
            }
            let mut first = None;
            let mut keyword_name = None;
            let mut positional = None;
            let mut cursor = node.walk();
            for argument in node.named_children(&mut cursor) {
                if !step() {
                    return None;
                }
                if argument.is_extra() {
                    continue;
                }
                if first.is_none() {
                    first = Some(argument);
                }
                if argument.kind() == "keyword_argument" {
                    if argument
                        .child_by_field_name("name")
                        .is_some_and(|name| text(name) == "name")
                    {
                        keyword_name = argument.child_by_field_name("value");
                    }
                } else if positional.is_none() {
                    positional = Some(argument);
                }
            }
            call_arguments.insert(
                node.id(),
                CallArguments {
                    first,
                    import_name: keyword_name.or(positional),
                },
            );
        }
        // Ordered scopes retain the first completed unconditional binding and
        // possible deletion of each builtin name. Build this once
        // instead of scanning all binders at every identifier read.
        #[derive(Default)]
        struct OrderedBinding {
            bound: Option<usize>,
            deleted: bool,
        }
        let mut first_bindings = Vec::with_capacity(scopes.len());
        for (id, scope) in scopes.iter().enumerate() {
            if !step() {
                return None;
            }
            let mut first: HashMap<&str, OrderedBinding> = HashMap::new();
            if id == 0 || scope.owner.kind() == "class_definition" {
                'bindings: for binding in scope.inventory.binding_nodes() {
                    if !step() {
                        return None;
                    }
                    let name = text(binding);
                    if builtin(name) == 0 {
                        continue;
                    }
                    let mut effect_end = None;
                    let mut enclosing = binding.parent();
                    while let Some(parent) = enclosing {
                        if !step() {
                            return None;
                        }
                        if parent.kind() == "delete_statement" {
                            // Deferred reads may execute after this deletion,
                            // regardless of their textual position. Retain the
                            // builtin candidate for the whole ordered slot.
                            first.entry(name).or_default().deleted = true;
                            continue 'bindings;
                        }
                        if effect_end.is_none()
                            && matches!(
                                parent.kind(),
                                "assignment"
                                    | "augmented_assignment"
                                    | "named_expression"
                                    | "function_definition"
                                    | "class_definition"
                                    | "import_statement"
                                    | "import_from_statement"
                                    | "type_alias_statement"
                            )
                        {
                            // A bare annotation does not bind a module value.
                            if parent.kind() == "assignment"
                                && parent.child_by_field_name("right").is_none()
                            {
                                continue 'bindings;
                            }
                            // In particular, the RHS of `eval = eval` still
                            // reads the builtin before the assignment commits.
                            effect_end = Some(parent.end_byte());
                        }
                        if parent == scope.owner {
                            let position = effect_end.unwrap_or(binding.end_byte());
                            let bound = &mut first.entry(name).or_default().bound;
                            *bound =
                                Some(bound.map_or(position, |previous| previous.min(position)));
                            break;
                        }
                        if matches!(
                            parent.kind(),
                            "if_statement"
                                | "for_statement"
                                | "while_statement"
                                | "try_statement"
                                | "with_statement"
                                | "match_statement"
                        ) {
                            break;
                        }
                        enclosing = parent.parent();
                    }
                }
            }
            first_bindings.push(first);
        }
        for (id, &node) in nodes.iter().enumerate() {
            if !step() {
                return None;
            }
            let scope = scope_at[&node.id()];
            if node.kind() == "identifier" {
                let name = text(node);
                // Comprehension targets block the enclosing slot without
                // contributing assignments to it.
                if scopes[scope]
                    .inventory
                    .comprehension_binds_name_at_bounded(name, node, &mut step)?
                {
                    continue;
                }
                if let Some(owner) = binding_scope(scope, node, name, &scopes, &mut step)? {
                    let slot = slot_for(owner, name, &mut values, &mut edges);
                    edges[slot].push((id, Transfer::Identity));
                    // A later ordered module binding cannot shadow an earlier
                    // builtin read. Function slots block fallback scope-wide.
                    if builtin(name) != 0
                        && (owner == 0 || scopes[owner].owner.kind() == "class_definition")
                    {
                        if !step() {
                            return None;
                        }
                        let earlier = first_bindings[owner].get(name).is_some_and(|binding| {
                            binding
                                .bound
                                .is_some_and(|position| position <= node.start_byte())
                                && !binding.deleted
                        });
                        if !earlier {
                            values[id] |= builtin(name);
                        }
                    }
                } else {
                    values[id] |= builtin(name);
                }
            }
            match node.kind() {
                "attribute" => {
                    if let (Some(object), Some(name)) = (
                        node.child_by_field_name("object"),
                        node.child_by_field_name("attribute"),
                    ) {
                        edges[by_id[&object.id()]].push((id, Transfer::Attribute(name)));
                    }
                }
                "parenthesized_expression" | "conditional_expression" | "boolean_operator" => {
                    let mut cursor = node.walk();
                    let mut operand = 0;
                    for child in node.named_children(&mut cursor) {
                        if !step() {
                            return None;
                        }
                        if child.is_extra() {
                            continue;
                        }
                        let condition = node.kind() == "conditional_expression" && operand == 1;
                        operand += 1;
                        if !condition {
                            edges[by_id[&child.id()]].push((id, Transfer::Identity));
                        }
                    }
                }
                "call" => {
                    if let Some(function) = node.child_by_field_name("function") {
                        let arguments = node
                            .child_by_field_name("arguments")
                            .and_then(|arguments| call_arguments.get(&arguments.id()));
                        let first = arguments.and_then(|arguments| arguments.first);
                        let module = arguments
                            .and_then(|arguments| arguments.import_name)
                            .map_or(0, module_origin);
                        edges[by_id[&function.id()]].push((
                            id,
                            Transfer::Call {
                                module,
                                module_scope: scopes[scope].owner == root,
                                first: first.map(|n| by_id[&n.id()]),
                                member: first
                                    .and_then(|n| crate::decode_python_string_value(n, source).ok())
                                    .map_or(0, |name| builtin(&name)),
                            },
                        ));
                        if let Some(first) = first {
                            edges[by_id[&first.id()]].push((
                                id,
                                Transfer::Vars {
                                    callee: by_id[&function.id()],
                                },
                            ));
                        }
                    }
                }
                "subscript" => {
                    if let (Some(value), Some(key)) = (
                        node.child_by_field_name("value"),
                        node.child_by_field_name("subscript"),
                    ) {
                        edges[by_id[&value.id()]].push((
                            id,
                            Transfer::Subscript {
                                module: module_origin(key),
                                member: crate::decode_python_string_value(key, source)
                                    .ok()
                                    .map_or(0, |name| builtin(&name)),
                            },
                        ));
                    }
                }
                "assignment" | "named_expression" => {
                    let target = node
                        .child_by_field_name("left")
                        .or_else(|| node.child_by_field_name("name"));
                    let rhs = node
                        .child_by_field_name("right")
                        .or_else(|| node.child_by_field_name("value"));
                    if let (Some(target), Some(rhs)) = (target, rhs) {
                        edges[by_id[&rhs.id()]].push((id, Transfer::Identity));
                        for binding in python_binding_targets_bounded(target, source, &mut step)? {
                            let name = text(binding.declaration);
                            let owner = binding_scope(
                                scope,
                                binding.declaration,
                                name,
                                &scopes,
                                &mut step,
                            )?
                            .unwrap_or(scope);
                            let slot = slot_for(owner, name, &mut values, &mut edges);
                            edges[by_id[&rhs.id()]].push((slot, Transfer::Identity));
                        }
                    }
                }
                "import_statement" | "import_from_statement" => {
                    let module = node.child_by_field_name("module_name");
                    let module = module.map(text);
                    let mut cursor = node.walk();
                    for imported in node.children_by_field_name("name", &mut cursor) {
                        if !step() {
                            return None;
                        }
                        let name = imported.child_by_field_name("name").unwrap_or(imported);
                        let binding = imported
                            .child_by_field_name("alias")
                            .unwrap_or_else(|| name.named_child(0).unwrap_or(name));
                        let origin = if node.kind() == "import_from_statement" {
                            match module {
                                Some("builtins") if text(name) == "__dict__" => MAPPING,
                                Some("builtins") => builtin(text(name)),
                                Some("importlib") if text(name) == "import_module" => IMPORT,
                                Some("sys") if text(name) == "modules" => MODULES,
                                Some("sys") if text(name) == "_getframe" => GETFRAME,
                                Some("inspect") if text(name) == "currentframe" => GETFRAME,
                                Some("types")
                                    if matches!(text(name), "FunctionType" | "LambdaType") =>
                                {
                                    FUNCTION_FACTORY
                                }
                                _ => 0,
                            }
                        } else {
                            match text(name) {
                                "builtins" => BUILTINS,
                                "importlib" => IMPORTLIB,
                                "sys" => SYS,
                                "inspect" => INSPECT,
                                "types" => TYPES,
                                _ => 0,
                            }
                        };
                        let owner =
                            binding_scope(scope, binding, text(binding), &scopes, &mut step)?
                                .unwrap_or(scope);
                        let slot = slot_for(owner, text(binding), &mut values, &mut edges);
                        values[slot] |= origin;
                    }
                }
                _ => {}
            }
        }
        // Any load joins all module bindings and stored values, so unrelated keys
        // over-taint; caller frames also count as this module. Both only add
        // hazard sites, never a false Complete. Both inputs have an
        // edge: either the receiver or the slot may become known later in the
        // monotone fixed point, including through cyclic aliases.
        let all_slots = values.len();
        // The interpreter supplies __builtins__ even without a source binding,
        // so `globals()[key].clear()` may mutate the builtins mapping.
        values.push(builtin("__builtins__"));
        edges.push(Vec::new());
        for (&(owner, _), &slot) in &slots {
            if !step() {
                return None;
            }
            if owner == 0 {
                edges[slot].push((all_slots, Transfer::Identity));
            }
        }
        for &node in &nodes {
            if !step() {
                return None;
            }
            let mut writes = Vec::new();
            if node.kind() == "assignment" {
                if let (Some(target), Some(rhs)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) && target.kind() == "subscript"
                    && let Some(receiver) = target.child_by_field_name("value")
                {
                    writes.push((receiver, rhs));
                }
            } else if node.kind() == "call"
                && let Some(function) = node.child_by_field_name("function")
                && let function =
                    brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(
                        function,
                    )
                && function.kind() == "attribute"
                && let Some(method) = function.child_by_field_name("attribute")
                && let (Some(receiver), Some(arguments)) = (
                    function.child_by_field_name("object"),
                    node.child_by_field_name("arguments"),
                )
            {
                match text(method) {
                    "setdefault" | "__setitem__" | "update" => {
                        let mut cursor = arguments.walk();
                        let mut position = 0;
                        for argument in arguments.named_children(&mut cursor) {
                            if !step() {
                                return None;
                            }
                            if argument.is_extra() {
                                continue;
                            }
                            if text(method) != "update" {
                                if position == 1 {
                                    writes.push((receiver, argument));
                                    break;
                                }
                                position += 1;
                            } else if argument.kind() == "keyword_argument" {
                                if let Some(value) = argument.child_by_field_name("value") {
                                    writes.push((receiver, value));
                                }
                            } else if argument.kind() == "dictionary" {
                                let mut cursor = argument.walk();
                                for pair in argument.named_children(&mut cursor) {
                                    if !step() {
                                        return None;
                                    }
                                    if pair.is_extra() {
                                        continue;
                                    }
                                    writes.push((
                                        receiver,
                                        pair.child_by_field_name("value").unwrap_or(pair),
                                    ));
                                }
                            } else {
                                writes.push((receiver, argument));
                            }
                        }
                    }
                    _ => {}
                }
            }
            for (receiver, value) in writes {
                let receiver = by_id[&receiver.id()];
                let slot = by_id[&value.id()];
                let target = all_slots;
                let transfer = Transfer::NamespaceSlot { receiver, slot };
                edges[slot].push((target, transfer));
                edges[receiver].push((target, transfer));
            }
        }
        for &node in &nodes {
            if !step() {
                return None;
            }
            let destination = by_id[&node.id()];
            let (receiver, tuple_value, iteration_values) = if node.kind() == "subscript" {
                (node.child_by_field_name("value"), false, false)
            } else if node.kind() == "call" {
                let Some(function) = node.child_by_field_name("function") else {
                    continue;
                };
                let function =
                    brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(
                        function,
                    );
                if function.kind() != "attribute" {
                    continue;
                }
                let Some(name) = function.child_by_field_name("attribute") else {
                    continue;
                };
                let method = text(name);
                if !matches!(
                    method,
                    "get" | "__getitem__" | "pop" | "setdefault" | "values" | "items" | "popitem"
                ) {
                    continue;
                }
                if matches!(method, "get" | "pop" | "setdefault")
                    && let Some(arguments) = node.child_by_field_name("arguments")
                {
                    let mut cursor = arguments.walk();
                    let mut position = 0;
                    let mut default = None;
                    for argument in arguments.named_children(&mut cursor) {
                        if !step() {
                            return None;
                        }
                        if !argument.is_extra() {
                            if position == 1 {
                                default = Some(argument);
                                break;
                            }
                            position += 1;
                        }
                    }
                    if let Some(default) = default {
                        let receiver = by_id[&function.child_by_field_name("object")?.id()];
                        let slot = by_id[&default.id()];
                        let transfer = Transfer::NamespaceSlot { receiver, slot };
                        edges[slot].push((destination, transfer));
                        edges[receiver].push((destination, transfer));
                    }
                }
                (
                    function.child_by_field_name("object"),
                    matches!(method, "items" | "popitem"),
                    matches!(method, "values" | "items"),
                )
            } else {
                continue;
            };
            let Some(receiver) = receiver else {
                continue;
            };
            let receiver = by_id[&receiver.id()];
            let slot = all_slots;
            // Iteration binds the value part of items to the second target.
            // The same applies to unpacking popitem's pair.
            if let Some(parent) = node.parent() {
                let target = if parent.child_by_field_name("right") == Some(node)
                    && ((parent.kind() == "for_statement" && iteration_values)
                        || (parent.kind() == "assignment" && tuple_value))
                {
                    parent.child_by_field_name("left")
                } else {
                    None
                };
                if let Some(mut target) = target {
                    if tuple_value {
                        let Some(value) = pair_value_target(target) else {
                            continue;
                        };
                        target = value;
                    }
                    for binding in python_binding_targets_bounded(target, source, &mut step)? {
                        let scope = scope_at[&binding.declaration.id()];
                        let owner = binding_scope(
                            scope,
                            binding.declaration,
                            text(binding.declaration),
                            &scopes,
                            &mut step,
                        )?
                        .unwrap_or(scope);
                        if let Some(&target_slot) =
                            slots.get(&(owner, text(binding.declaration).to_owned()))
                        {
                            let transfer = Transfer::NamespaceSlot { receiver, slot };
                            edges[slot].push((target_slot, transfer));
                            edges[receiver].push((target_slot, transfer));
                        }
                    }
                    if tuple_value {
                        continue;
                    }
                }
            }
            // A pair itself is not its value; its unpacking was handled above.
            if tuple_value {
                continue;
            }
            let transfer = Transfer::NamespaceSlot { receiver, slot };
            edges[slot].push((destination, transfer));
            edges[receiver].push((destination, transfer));
        }
        let mut pending: VecDeque<_> = (0..values.len()).filter(|&i| values[i] != 0).collect();
        while let Some(input) = pending.pop_front() {
            if !step() {
                return None;
            }
            for &(output, transfer) in &edges[input] {
                if !step() {
                    return None;
                }
                let joined = values[output] | transfer.apply(values[input], source, &values);
                if joined != values[output] {
                    values[output] = joined;
                    pending.push_back(output);
                }
            }
        }
        let mut identity_comparisons = HashSet::new();
        // `key in mapping` hands user hooks only the key, never the mapping.
        // Only the final comparand qualifies; an earlier one is also the left
        // operand of the next rich comparison.
        let mut membership_containers = HashSet::new();
        for &node in &nodes {
            if !step() {
                return None;
            }
            if node.kind() != "comparison_operator" || node.has_error() {
                continue;
            }
            let mut only_identity = true;
            let mut operators = 0_usize;
            let mut last_operator = None;
            let mut last_operand = None;
            let complete =
                crate::structural::visit_python_comparison_children(node, |child, operator| {
                    if !step() {
                        return false;
                    }
                    if operator {
                        operators += 1;
                        only_identity &= matches!(child.kind(), "is" | "is not");
                        last_operator = Some(child.kind());
                    } else if child.is_named() {
                        last_operand = Some((child.id(), last_operator));
                    }
                    true
                });
            if !complete {
                return None;
            }
            if only_identity && operators > 0 {
                identity_comparisons.insert(node.id());
            }
            if let Some((operand, Some("in" | "not in"))) = last_operand {
                membership_containers.insert(operand);
            }
        }
        let mut binding_nodes = HashSet::new();
        for scope in &scopes {
            for binding in scope.inventory.binding_nodes() {
                if !step() {
                    return None;
                }
                binding_nodes.insert(binding.id());
            }
        }
        let mut sites = HashSet::new();
        let mut modules = HashSet::new();
        // The aggregate's implicit __builtins__ seed is not an expression; it
        // reaches code only through a namespace receiver, which counts itself.
        let namespace_reached = values
            .iter()
            .enumerate()
            .any(|(index, value)| index != all_slots && value & MAPPING != 0);
        for (id, &node) in nodes.iter().enumerate() {
            if !step() {
                return None;
            }
            if values[id] & MODULE != 0 {
                modules.insert(node.id());
            }
            let origin = |n: Node<'_>| values[by_id[&n.id()]];
            if node.kind() == "call"
                && let Some(function) = node.child_by_field_name("function")
            {
                let callee = origin(function);
                // A view that escapes direct iteration can expose namespace
                // values later, outside the modeled unpacking operation.
                let view_function =
                    brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(
                        function,
                    );
                let mut exhausted = false;
                if view_function.kind() == "attribute"
                    && view_function
                        .child_by_field_name("attribute")
                        .is_some_and(|name| matches!(text(name), "values" | "items"))
                    && view_function
                        .child_by_field_name("object")
                        .is_some_and(|object| origin(object) & CURRENT_NAMESPACE != 0)
                    && !node.parent().is_some_and(|parent| {
                        if parent.kind() != "for_statement"
                            || parent.child_by_field_name("right") != Some(node)
                        {
                            return false;
                        }
                        let Some(mut target) = parent.child_by_field_name("left") else {
                            return false;
                        };
                        if view_function
                            .child_by_field_name("attribute")
                            .is_some_and(|name| text(name) == "items")
                        {
                            let Some(value) = pair_value_target(target) else {
                                return false;
                            };
                            target = value;
                        }
                        if target.kind() != "identifier" {
                            return false;
                        }
                        let scope = scope_at[&target.id()];
                        let owner = binding_scope(scope, target, text(target), &scopes, &mut step);
                        exhausted = owner.is_none();
                        owner.flatten().is_some_and(|owner| {
                            slots.contains_key(&(owner, text(target).to_owned()))
                        })
                    })
                {
                    sites.insert(node.id());
                }
                if exhausted {
                    return None;
                }
                let receiver = node
                    .child_by_field_name("arguments")
                    .and_then(|arguments| call_arguments.get(&arguments.id()))
                    .and_then(|arguments| arguments.first);
                // Construction gives opaque code an execution namespace. Even
                // a fresh dictionary can expose builtin mutation to that code.
                let function_factory = callee & FUNCTION_FACTORY != 0;
                if function_factory
                    || callee & (EXEC | MUTATOR) != 0
                    || (callee & SETATTR != 0
                        && receiver.is_some_and(|r| origin(r) & (BUILTINS | MODULE) != 0))
                {
                    sites.insert(node.id());
                }
            }
            if node.kind() == "attribute"
                && node
                    .child_by_field_name("object")
                    .is_some_and(|object| origin(object) & MAPPING != 0)
            {
                let mut callee = node;
                while let Some(parent) = callee.parent()
                    && parent.kind() == "parenthesized_expression"
                {
                    if !step() {
                        return None;
                    }
                    callee = parent;
                }
                if !callee.parent().is_some_and(|parent| {
                    parent.kind() == "call"
                        && parent.child_by_field_name("function") == Some(callee)
                }) {
                    sites.insert(node.id());
                }
            }
            if node.kind() == "augmented_assignment"
                && node
                    .child_by_field_name("left")
                    .is_some_and(|left| origin(left) & MAPPING != 0)
            {
                sites.insert(node.id());
            }
            // Find structured write targets without treating reads of a module
            // or its dictionary as a mutation.
            if matches!(node.kind(), "attribute" | "subscript")
                && let Some(parent) =
                    crate::bindings::python_binding_operation_bounded(node, &mut step)?
            {
                // Any namespace receiver in a structured write chain can be
                // mutated, including through an unrecognized intermediate load.
                let mut receiver = Some(node);
                while let Some(current) = receiver {
                    if !step() {
                        return None;
                    }
                    if current != node && origin(current) & (BUILTINS | MODULE | MAPPING) != 0 {
                        sites.insert(parent.id());
                        break;
                    }
                    receiver = match current.kind() {
                        "attribute" => current.child_by_field_name("object"),
                        "subscript" => current.child_by_field_name("value"),
                        "parenthesized_expression" => current.named_child(0),
                        _ => None,
                    };
                }
            }
            if values[id] & (ESCAPES | MODULE) != 0
                && let Some(parent) = node.parent()
            {
                // Declarations and structural names are not evaluations of their spelling.
                if node.kind() == "identifier" {
                    let mut structural = binding_nodes.contains(&node.id());
                    let mut ancestor = node;
                    while let Some(p) = ancestor.parent() {
                        if !step() {
                            return None;
                        }
                        if matches!(p.kind(), "default_parameter" | "typed_default_parameter")
                            && p.child_by_field_name("value") == Some(ancestor)
                        {
                            break;
                        }
                        if matches!(
                            p.kind(),
                            "import_statement"
                                | "import_from_statement"
                                | "global_statement"
                                | "nonlocal_statement"
                                | "parameters"
                                | "type_parameter"
                        ) {
                            structural = true;
                            break;
                        }
                        if matches!(
                            p.kind(),
                            "attribute"
                                | "keyword_argument"
                                | "function_definition"
                                | "class_definition"
                        ) {
                            structural |= p.child_by_field_name("attribute") == Some(ancestor)
                                || p.child_by_field_name("name") == Some(ancestor);
                            break;
                        }
                        if !matches!(
                            p.kind(),
                            "dotted_name"
                                | "relative_import"
                                | "aliased_import"
                                | "typed_parameter"
                                | "default_parameter"
                                | "typed_default_parameter"
                        ) {
                            break;
                        }
                        ancestor = p;
                    }
                    if structural {
                        continue;
                    }
                }
                let mut token = node;
                let mut in_tuple = false;
                while let Some(wrapper) = token.parent() {
                    if !step() {
                        return None;
                    }
                    match wrapper.kind() {
                        "tuple" => in_tuple = true,
                        "parenthesized_expression" => {}
                        _ => break,
                    }
                    token = wrapper;
                }
                let type_token = !in_tuple
                    && token
                        .parent()
                        .is_some_and(|comparison| identity_comparisons.contains(&comparison.id()));
                // A direct plain-assignment subscript target is a store, not a use of the
                // computed value. Keep the recognised `sys.modules[__name__] = <replacement>`
                // compatibility idiom a registry write: writes through a module or mapping
                // object are still charged by the receiver-chain walk above. Augmented
                // assignment still loads its target, and a module object on the right-hand
                // side is still an escape.
                let store_target = node.kind() == "subscript"
                    && parent.kind() == "assignment"
                    && parent.child_by_field_name("left") == Some(node);
                let safe = store_target
                    || match parent.kind() {
                        "call" => parent.child_by_field_name("function") == Some(node),
                        "attribute" => parent.child_by_field_name("object") == Some(node),
                        "subscript" => parent.child_by_field_name("value") == Some(node),
                        "parenthesized_expression"
                        | "conditional_expression"
                        | "boolean_operator"
                        | "not_operator"
                        | "expression_statement" => true,
                        "assignment" | "named_expression" => {
                            let rhs = parent
                                .child_by_field_name("right")
                                .or_else(|| parent.child_by_field_name("value"));
                            let target = parent
                                .child_by_field_name("left")
                                .or_else(|| parent.child_by_field_name("name"));
                            rhs == Some(node) && target.is_some_and(|n| n.kind() == "identifier")
                        }
                        "for_statement" | "for_in_clause" => {
                            parent.child_by_field_name("right") == Some(node)
                        }
                        "comparison_operator" => membership_containers.contains(&node.id()),
                        // A statement condition only tests the mapping's truth value.
                        "if_statement" | "elif_clause" | "while_statement" => {
                            parent.child_by_field_name("condition") == Some(node)
                        }
                        _ => false,
                    };
                if !safe && !type_token {
                    sites.insert(node.id());
                }
            }
        }
        step().then_some(Self {
            sites,
            modules,
            namespace_reached,
        })
    }
}
