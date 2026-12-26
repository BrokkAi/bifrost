//! File-local may-origins refuse proofs; they never certify builtin identity.
//! A zero bitset means unrecognized, not harmless. Unknown call effects belong
//! to #12522; unresolved frame libraries and self-import identities stay open.
use super::*;
use crate::bindings::{PythonLexicalNameResolution, python_binding_targets_bounded};
use brokk_bifrost_core::text_utils::nfkc_normalize;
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

struct CallArguments<'tree> {
    first: Option<Node<'tree>>,
    import_name: Option<Node<'tree>>,
    /// The first argument when it is a plain expression, not a keyword or an
    /// unpacking that may be empty, in a list without a parse error. `vars`
    /// and `dir` receive it as their object.
    object: Option<Node<'tree>>,
}

/// One name bound by an import statement, with the slot that receives it.
struct ImportedName<'tree> {
    /// The module of a `from` import.
    module: Option<Node<'tree>>,
    name: Node<'tree>,
    slot: usize,
}

impl<'tree> ImportedName<'tree> {
    /// `builtins` in `import six.moves.builtins as b`. Without an alias the
    /// statement binds the first component, so the whole path is the name.
    fn last_name(&self) -> Node<'tree> {
        let aliased = self
            .name
            .parent()
            .is_some_and(|parent| parent.kind() == "aliased_import");
        let last = self.name.named_child_count().checked_sub(1);
        last.filter(|_| aliased)
            .and_then(|last| self.name.named_child(last as _))
            .unwrap_or(self.name)
    }
}

/// The completed file-local origin graph. Every projection reads the same
/// scopes, slots and value edges. Vertices are syntax nodes, then name slots,
/// then the aggregate of all module slots.
pub(crate) struct OriginGraph<'tree, 'source> {
    source: &'source str,
    scopes: Vec<Scope<'tree>>,
    nodes: Vec<Node<'tree>>,
    scope_at: HashMap<usize, usize>,
    by_id: HashMap<usize, usize>,
    slots: HashMap<(usize, String), usize>,
    imports: Vec<ImportedName<'tree>>,
    call_arguments: HashMap<usize, CallArguments<'tree>>,
    values: Vec<u32>,
    edges: Vec<Vec<(usize, Transfer<'tree>)>>,
    all_slots: usize,
}

impl<'tree, 'source> OriginGraph<'tree, 'source> {
    /// Build the graph and run its module-origin bits to their fixed point.
    pub(crate) fn build(
        root: Node<'tree>,
        source: &'source str,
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
        let mut imports = Vec::new();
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
            let object = first.filter(|argument| {
                !node.has_error()
                    && !argument.is_error()
                    && !argument.is_missing()
                    && !matches!(
                        argument.kind(),
                        "keyword_argument" | "list_splat" | "dictionary_splat"
                    )
            });
            call_arguments.insert(
                node.id(),
                CallArguments {
                    first,
                    import_name: keyword_name.or(positional),
                    object,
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
                        imports.push(ImportedName {
                            module: node.child_by_field_name("module_name"),
                            name,
                            slot,
                        });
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
        Some(Self {
            source,
            scopes,
            nodes,
            scope_at,
            by_id,
            slots,
            imports,
            call_arguments,
            values,
            edges,
            all_slots,
        })
    }
}

/// One completed source-local collection, shared by all hazard consumers.
/// Retain only module-origin node IDs; scope inventories are discarded.
pub(crate) struct PythonDynamicHazards {
    sites: HashSet<usize>,
    modules: HashSet<usize>,
    executors: HashSet<usize>,
    namespaces: HashSet<usize>,
    namespace_reached: bool,
}

impl PythonDynamicHazards {
    pub(crate) fn contains(&self, node: Node<'_>) -> bool {
        self.sites.contains(&node.id())
    }

    /// Whether a call may run `exec` or `eval`, which can bind names in the
    /// calling scope. Other sites write only a module.
    pub(crate) fn may_execute_code(&self, node: Node<'_>) -> bool {
        self.executors.contains(&node.id())
    }

    /// Whether a call may invoke `locals` or `vars`. Arguments are not checked.
    pub(crate) fn may_read_namespace(&self, node: Node<'_>) -> bool {
        self.namespaces.contains(&node.id())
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
        let graph = OriginGraph::build(root, source, &mut step)?;
        Self::project(&graph, step)
    }

    /// Module-namespace mutations and escapes found on a completed graph.
    pub(crate) fn project(
        graph: &OriginGraph<'_, '_>,
        mut step: impl FnMut() -> bool,
    ) -> Option<Self> {
        let OriginGraph {
            source,
            scopes,
            nodes,
            scope_at,
            by_id,
            slots,
            call_arguments,
            values,
            all_slots,
            ..
        } = graph;
        let all_slots = *all_slots;
        let text = |node: Node<'_>| node.utf8_text(source.as_bytes()).expect("UTF-8 source");
        let mut identity_comparisons = HashSet::new();
        // `key in mapping` hands user hooks only the key, never the mapping.
        // Only the final comparand qualifies; an earlier one is also the left
        // operand of the next rich comparison.
        let mut membership_containers = HashSet::new();
        for &node in nodes {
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
        for scope in scopes {
            for binding in scope.inventory.binding_nodes() {
                if !step() {
                    return None;
                }
                binding_nodes.insert(binding.id());
            }
        }
        let mut sites = HashSet::new();
        let mut modules = HashSet::new();
        let mut executors = HashSet::new();
        let mut namespaces = HashSet::new();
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
                if callee & EXEC != 0 {
                    executors.insert(node.id());
                }
                if callee & (LOCALS | VARS) != 0 {
                    namespaces.insert(node.id());
                }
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
                        let owner = binding_scope(scope, target, text(target), scopes, &mut step);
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
            executors,
            namespaces,
            namespace_reached,
        })
    }
}

/// `locals`, `vars`, `eval` and `exec`: a call reads the caller's locals.
const READER: u16 = 1;
/// `breakpoint`, or a function that returns a frame reaching its caller.
const LIVE: u16 = 2;
const GETATTR: u16 = 4;
const BUILTINS_MODULE: u16 = 8;
const INSPECT_MODULE: u16 = 16;
const SYS_MODULE: u16 = 32;
/// The namespace mapping of the modules named by the module bits beside it.
const NAMESPACE: u16 = 64;
/// `sys.modules`.
const REGISTRY: u16 = 128;
/// A bound lookup method of the mapping named by the bits beside it.
const NAME_LOOKUP: u16 = 256;
/// `dir`. A call reads the caller's names but no value, so unlike an
/// [`OBSERVERS`] value it is harmless where the graph cannot follow it.
const NAME_READER: u16 = 512;
const IMPORTER: u16 = 1024;
/// `vars`. Like `dir`, a call reads the caller only when it receives no
/// positional argument; `vars(obj)` reads `obj.__dict__` and `dir(obj)` the
/// names of `obj`. In a module body any object may be the current module,
/// whose namespace is the caller's locals.
const VARS_READER: u16 = 2048;
const OBSERVERS: u16 = READER | LIVE | VARS_READER;
const FUNCTIONS: u16 = OBSERVERS | GETATTR | NAME_READER | IMPORTER;
const FRAME_MODULES: u16 = BUILTINS_MODULE | INSPECT_MODULE | SYS_MODULE;
const MAPPINGS: u16 = NAMESPACE | REGISTRY;

fn frame_builtin(name: &str) -> u16 {
    match name {
        "locals" | "eval" | "exec" => READER,
        "vars" => VARS_READER,
        "dir" => NAME_READER,
        "breakpoint" => LIVE,
        "getattr" => GETATTR,
        "__import__" => IMPORTER,
        "__builtins__" => BUILTINS_MODULE | NAMESPACE,
        _ => 0,
    }
}

fn frame_module(name: &str) -> u16 {
    match name {
        "builtins" | "__builtin__" => BUILTINS_MODULE,
        "inspect" => INSPECT_MODULE,
        "sys" => SYS_MODULE,
        _ => 0,
    }
}

/// The member `name` of a receiver; an unreadable name may be any member.
fn frame_attribute(receiver: u16, name: Option<&str>) -> u16 {
    let modules = receiver & FRAME_MODULES;
    let may_be = |known: &[&str]| name.is_none_or(|name| known.contains(&name));
    let mut result = 0;
    // `locals.__call__` is `locals` again. No other member of a function is.
    if may_be(&["__call__"]) {
        result |= receiver & FUNCTIONS;
        if receiver & NAME_LOOKUP != 0 {
            result |= receiver & (NAME_LOOKUP | MAPPINGS | FRAME_MODULES);
        }
    }
    if modules & BUILTINS_MODULE != 0 {
        result |= name.map_or(FUNCTIONS, frame_builtin);
    }
    if modules & INSPECT_MODULE != 0 && may_be(&["stack", "trace"])
        || modules & SYS_MODULE != 0 && name.is_none()
    {
        result |= LIVE;
    }
    // These spellings are specific to frame access, so the receiver may be any
    // module that re-exports them, or its namespace.
    if matches!(name, Some("_getframe" | "currentframe")) {
        result |= LIVE;
    }
    if modules & SYS_MODULE != 0 && may_be(&["modules"]) {
        result |= REGISTRY;
    }
    if modules != 0 && may_be(&["__dict__"]) {
        result |= NAMESPACE | modules;
    }
    if receiver & MAPPINGS != 0 {
        let mapping = receiver & (MAPPINGS | FRAME_MODULES);
        if may_be(&["get", "__getitem__", "pop", "setdefault"]) {
            result |= NAME_LOOKUP | mapping;
        }
        if may_be(&["copy"]) {
            result |= mapping;
        }
    }
    result
}

/// The entry `key` of a module namespace or of `sys.modules`. An unreadable
/// name may be any member of an identified module, but a module chosen by a
/// computed name is not identified.
fn mapping_member(mapping: u16, key: Option<&str>) -> u16 {
    let mut result = 0;
    if mapping & NAMESPACE != 0 {
        result |= frame_attribute(mapping & FRAME_MODULES, key);
    }
    if mapping & REGISTRY != 0 {
        result |= key.map_or(0, frame_module);
    }
    result
}

/// The interpreter adds `__builtins__` to every module namespace.
fn current_namespace_member(key: Option<&str>) -> u16 {
    if key == Some("__builtins__") {
        frame_builtin("__builtins__")
    } else {
        0
    }
}

/// Whether `name` spells a function or attribute that exposes a frame's locals.
pub fn is_python_frame_spelling(name: &str) -> bool {
    frame_builtin(name) & (OBSERVERS | NAME_READER) != 0
        || matches!(name, "_getframe" | "currentframe")
        || is_frame_locals_attribute(name)
}

/// The wider spelling test that withholds local proofs. It adds the builtins
/// module and the members that lead from one frame to another.
fn withholds_local_proofs(name: &str) -> bool {
    is_python_frame_spelling(name)
        || matches!(
            name,
            "builtins" | "__builtins__" | "stack" | "f_back" | "f_globals"
        )
}

impl OriginGraph<'_, '_> {
    /// The literal key of a subscript or of a lookup call such as `x.get(key)`.
    fn lookup_key(&self, node: Node<'_>) -> Option<String> {
        let key = match node.kind() {
            "subscript" => node.child_by_field_name("subscript"),
            "call" => node
                .child_by_field_name("arguments")
                .and_then(|arguments| self.call_arguments.get(&arguments.id()))
                .and_then(|arguments| arguments.first),
            _ => None,
        }?;
        literal_name(key, self.source)
    }
}

/// Whether `name` spells a frame-reading builtin or the builtins module.
fn carries_builtin(name: &str) -> bool {
    frame_builtin(name) & (OBSERVERS | BUILTINS_MODULE) != 0 || name == "builtins"
}

fn is_callee(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "call" && parent.child_by_field_name("function") == Some(node)
    })
}

/// Whether an identifier may hand a frame-reading builtin, or the builtins
/// module, to code that does not spell its name. A direct call does not, nor
/// does reading an unrelated member of the module.
fn may_carry_builtin(node: Node<'_>, source: &str) -> bool {
    let text = |node: Node<'_>| node.utf8_text(source.as_bytes()).expect("UTF-8 source");
    if !carries_builtin(text(node)) || is_callee(node) || crate::syntax::is_import_identifier(node)
    {
        return false;
    }
    let Some(parent) = node.parent().filter(|parent| parent.kind() == "attribute") else {
        return true;
    };
    let Some(member) = parent.child_by_field_name("attribute") else {
        return true;
    };
    if member == node {
        !is_callee(parent)
    } else {
        frame_builtin(text(node)) & OBSERVERS != 0 || carries_builtin(text(member))
    }
}

fn is_frame_name(name: &str) -> bool {
    frame_builtin(name) | frame_module(name) | frame_attribute(INSPECT_MODULE, Some(name)) != 0
        || is_frame_locals_attribute(name)
}

fn is_frame_locals_attribute(name: &str) -> bool {
    matches!(name, "f_locals" | "tb_frame")
}

/// Where Python code may observe the locals of its own frame without naming
/// them. Node IDs belong to the prepared tree the facts were collected from.
///
/// The facts answer two questions that err in opposite directions.
///
/// Which procedures owe a local-flow gap ([`Self::reads_in`],
/// [`Self::may_expose_frame`])? Only a frame API that this file identifies
/// counts, so that `model.eval()` owes none. Identified objects are the
/// builtins by name, imports of `builtins`, `sys` or `inspect` or of a frame
/// API by its own name, and what plain names, attributes, literal `getattr`,
/// and literal lookups in `sys.modules` or a module namespace reach from
/// them. An unreadable member of an identified module may be any member. A
/// frame-reading function that reaches any other use sets `escaped`, because
/// any procedure of the file may then call it. The exception is `dir`, which
/// returns names and no values. Outside functions, a name that the file binds
/// keeps its builtin meaning too, because the binding can be missing when the
/// name is read. A module-level `def eval` used as a value therefore escapes.
///
/// An object selected at run time is not identified and owes no gap:
/// - a parameter, the result or default of an ordinary call or lookup, or a
///   module kept in a container or attribute or passed to a call, such as
///   `patch.object(builtins, "open")`;
/// - a module chosen by a computed name, as in `sys.modules[name]` or
///   `importlib.import_module(name)`;
/// - an entry read back out of a `locals()` or `vars()` snapshot, or through
///   a saved method of `globals()` or a `globals` that `getattr` found;
/// - a member of a function object other than `__call__`, such as
///   `f.__self__`;
/// - whatever code built at run time obtains, or another file exports under a
///   name that hides it.
///
/// Reads through another procedure's frame are not covered either, including
/// a debugger entered other than by `breakpoint()`. A frame obtained by any
/// other API counts where the procedure reads `f_locals` or `tb_frame`.
///
/// Which procedures may prove that every use of a local is visible
/// ([`Self::refuses_local_proofs`])? A missing origin is not evidence, so a
/// frame spelling anywhere in the procedure refuses the proof whatever its
/// receiver is, and so does every gap above. A spelling is an identifier or
/// the literal name given to `getattr`.
#[derive(Debug, Default)]
pub struct PythonFrameAccess {
    /// Calls that may read the caller's locals, by the scope they run in.
    reads: HashMap<usize, HashSet<usize>>,
    /// Scopes that may obtain their own live frame.
    live_scopes: HashSet<usize>,
    escaped: bool,
    /// Sorted start bytes of the reads, live-frame accesses and frame
    /// spellings. Each one refuses the proofs of the code around it.
    sites: Vec<usize>,
    file_proofs_open: bool,
}

impl PythonFrameAccess {
    /// The calls that may read the locals of `scope` itself.
    pub fn reads_in(&self, scope: Node<'_>) -> Option<&HashSet<usize>> {
        self.reads.get(&scope.id())
    }

    /// Whether `scope` may hold its own frame, or call a frame-reading
    /// function at a place the graph cannot name.
    pub fn may_expose_frame(&self, scope: Node<'_>) -> bool {
        self.escaped || self.live_scopes.contains(&scope.id())
    }

    /// Whether any code of the file may hold a frame-reading function under
    /// a name that does not show it.
    pub fn refuses_file_proofs(&self) -> bool {
        self.file_proofs_open
    }

    /// Whether a proof that every use of a local inside `callable` is visible
    /// must be withheld. Nested code counts, because it can share its cells.
    pub fn refuses_local_proofs(&self, callable: Node<'_>) -> bool {
        let first = self
            .sites
            .partition_point(|&start| start < callable.start_byte());
        self.file_proofs_open
            || self
                .sites
                .get(first)
                .is_some_and(|&start| start < callable.end_byte())
    }

    pub(crate) fn project(
        graph: &OriginGraph<'_, '_>,
        mut step: impl FnMut() -> bool,
    ) -> Option<Self> {
        let text = |node: Node<'_>| {
            node.utf8_text(graph.source.as_bytes())
                .expect("UTF-8 source")
        };
        let values = FrameOrigins::solve(graph, &mut step)?;
        let mut binding_nodes = HashSet::new();
        for scope in &graph.scopes {
            for binding in scope.inventory.binding_nodes() {
                if !step() {
                    return None;
                }
                binding_nodes.insert(binding.id());
            }
        }
        let mut facts = Self::default();
        let mut imported_frame_slots = HashSet::new();
        for import in &graph.imports {
            if !step() {
                return None;
            }
            if withholds_local_proofs(text(import.last_name())) {
                imported_frame_slots.insert(import.slot);
            }
        }
        // Imports that rename a frame API, whatever module they name.
        let mut imported_names = HashSet::new();
        let mut tracked_names = HashSet::new();
        for ((scope, name), slot) in &graph.slots {
            if !step() {
                return None;
            }
            if imported_frame_slots.contains(slot) {
                imported_names.insert(name.as_str());
            }
            let value = values.0[*slot];
            if value != 0 {
                tracked_names.insert(nfkc_normalize(name));
            }
            if value & OBSERVERS != 0 {
                // A class attribute is also read through its instances.
                facts.escaped |= graph.scopes[*scope].owner.kind() == "class_definition";
                // A class body stores a private name under another spelling.
                facts.escaped |= name.starts_with("__") && !name.ends_with("__");
            }
        }
        // Comparisons that only use `is`, which runs no operand's code. A node
        // comes before its operands.
        let mut identity_tests = HashSet::new();
        for (id, &node) in graph.nodes.iter().enumerate() {
            if !step() {
                return None;
            }
            let scope = graph.scopes[graph.scope_at[&node.id()]].owner;
            let mut read = false;
            let mut live = false;
            match node.kind() {
                "identifier" if !text(node).is_ascii() => {
                    facts.file_proofs_open = true;
                    let name = nfkc_normalize(text(node));
                    // Python compares the normalized spelling, but slots hold
                    // the written one. Such a name can be a frame API, or
                    // share its normalized spelling with a slot that holds one.
                    facts.escaped |= name != text(node)
                        && (tracked_names.contains(&name) || is_frame_name(&name));
                }
                "identifier" => {
                    let name = text(node);
                    if withholds_local_proofs(name) || imported_names.contains(name) {
                        facts.sites.push(node.start_byte());
                    }
                    facts.file_proofs_open |= may_carry_builtin(node, graph.source);
                }
                "call" => {
                    if let Some(function) = node.child_by_field_name("function") {
                        let mut callee = values.of(function);
                        // A local rebinding of a builtin name does not prove
                        // that the call is harmless.
                        if function.kind() == "identifier" {
                            callee |= frame_builtin(text(function));
                        }
                        // `vars(*args)` and `vars(**kwargs)` may pass nothing.
                        // `vars(y for y in q)` passes the generator.
                        let arguments = node.child_by_field_name("arguments");
                        let generator = arguments.is_some_and(|arguments| {
                            arguments.kind() == "generator_expression" && !arguments.has_error()
                        });
                        let object = arguments
                            .and_then(|arguments| graph.call_arguments.get(&arguments.id()))
                            .and_then(|arguments| arguments.object);
                        // A module body's locals are its module's namespace,
                        // and any object there may be that module.
                        let object_given =
                            scope.kind() != "module" && (generator || object.is_some());
                        read = callee & READER != 0
                            || (callee & (VARS_READER | NAME_READER) != 0 && !object_given);
                        live = callee & LIVE != 0;
                        if callee & GETATTR != 0
                            && let (_, Some(name)) = getattr_operands(node, graph.source)
                        {
                            live |= is_frame_locals_attribute(&name);
                            // The spelling refuses proofs as `x.name` does.
                            if withholds_local_proofs(&name) {
                                facts.sites.push(node.start_byte());
                            }
                            facts.file_proofs_open |= carries_builtin(&name) && !is_callee(node);
                        }
                    }
                }
                "attribute" => {
                    live = node
                        .child_by_field_name("attribute")
                        .is_some_and(|name| is_frame_locals_attribute(text(name)));
                }
                "comparison_operator" => {
                    let mut cursor = node.walk();
                    let mut only_identity = true;
                    for child in node.children(&mut cursor) {
                        if !step() {
                            return None;
                        }
                        only_identity &=
                            child.is_named() || matches!(child.kind(), "is" | "is not");
                    }
                    if only_identity {
                        identity_tests.insert(node.id());
                    }
                }
                // The Python 2 statement can rebind a local.
                "exec_statement" => live = true,
                _ => {}
            }
            if read {
                facts.reads.entry(scope.id()).or_default().insert(node.id());
            }
            if live {
                facts.live_scopes.insert(scope.id());
            }
            if read || live {
                facts.sites.push(node.start_byte());
            }
            facts.escaped |= values.0[id] & OBSERVERS != 0
                && !binding_nodes.contains(&node.id())
                && observer_escapes(node, &identity_tests);
        }
        facts.file_proofs_open |= facts.escaped;
        facts.sites.sort_unstable();
        Some(facts)
    }
}

/// The receiver and the literal name of a `getattr` call.
fn getattr_operands<'tree>(
    call: Node<'tree>,
    source: &str,
) -> (Option<Node<'tree>>, Option<String>) {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return (None, None);
    };
    let mut cursor = arguments.walk();
    let mut operands = arguments
        .named_children(&mut cursor)
        .filter(|argument| !argument.is_extra());
    let receiver = operands.next();
    let name = operands.next().and_then(|name| literal_name(name, source));
    (receiver, name)
}

fn literal_name(node: Node<'_>, source: &str) -> Option<String> {
    let node = brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(node);
    crate::decode_python_string_value(node, source).ok()
}

/// Whether an evaluated frame-reading function leaves the graph. It does not
/// when it is called, tested or discarded here, when it is stored in a name
/// whose reads the graph follows, or when its value moves to an enclosing
/// expression that is checked itself.
fn observer_escapes(node: Node<'_>, identity_tests: &HashSet<usize>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let is_field = |field| parent.child_by_field_name(field) == Some(node);
    let name_role = node.kind() == "identifier"
        && (crate::syntax::diagnostic_declaration_identifier(node)
            || crate::syntax::is_import_identifier(node)
            || crate::syntax::is_attribute_identifier(node)
            || matches!(
                parent.kind(),
                "global_statement" | "nonlocal_statement" | "keyword_pattern" | "typed_parameter"
            )
            || (parent.kind() == "keyword_argument" && is_field("name")));
    if name_role {
        return false;
    }
    match parent.kind() {
        "call" => !is_field("function"),
        "attribute"
        | "parenthesized_expression"
        | "conditional_expression"
        | "boolean_operator"
        | "not_operator"
        | "expression_statement" => false,
        "if_statement" | "elif_clause" | "while_statement" => !is_field("condition"),
        "comparison_operator" => !identity_tests.contains(&parent.id()),
        // A store target such as `vars(builtins)[name] = value` is not a read.
        "assignment" if is_field("left") => false,
        "assignment" | "named_expression" => parent
            .child_by_field_name("left")
            .or_else(|| parent.child_by_field_name("name"))
            .is_none_or(|target| target.kind() != "identifier"),
        _ => true,
    }
}

/// Frame-access origins of every vertex of an [`OriginGraph`]. They have their
/// own bits and their own propagation so that a caller of
/// [`PythonDynamicHazards`] never pays steps for them.
struct FrameOrigins<'graph>(Vec<u16>, &'graph HashMap<usize, usize>);

impl<'graph> FrameOrigins<'graph> {
    fn of(&self, node: Node<'_>) -> u16 {
        self.0[self.1[&node.id()]]
    }

    fn solve(graph: &'graph OriginGraph<'_, '_>, mut step: impl FnMut() -> bool) -> Option<Self> {
        let mut origins = Self(vec![0; graph.values.len()], &graph.by_id);
        let text = |node: Node<'_>| {
            node.utf8_text(graph.source.as_bytes())
                .expect("UTF-8 source")
        };
        let mut inspect_names_open = false;
        // A `global` statement can bind a module name that no module-level code
        // binds. The graph has the slot, but no edge from it to the reads.
        let mut global_names = HashSet::new();
        // Extra edges from a module slot to the nodes that read it by name.
        let mut named_edges: HashMap<usize, Vec<usize>> = HashMap::new();
        for import in &graph.imports {
            let module = import.module.map_or(0, |module| frame_module(text(module)));
            let name = text(import.last_name());
            // Any module may re-export a builtin under its own name.
            origins.0[import.slot] |= frame_module(name)
                | if import.module.is_some() {
                    frame_builtin(name) | frame_attribute(module, Some(name))
                } else {
                    0
                };
        }
        for &node in &graph.nodes {
            if !step() {
                return None;
            }
            if node.kind() == "global_statement" {
                let mut cursor = node.walk();
                for name in node.named_children(&mut cursor) {
                    if !step() {
                        return None;
                    }
                    global_names.insert(text(name));
                }
            }
            inspect_names_open |= node.kind() == "wildcard_import"
                && node
                    .parent()
                    .and_then(|import| import.child_by_field_name("module_name"))
                    .is_some_and(|module| frame_module(text(module)) & INSPECT_MODULE != 0);
        }
        for (id, &node) in graph.nodes.iter().enumerate() {
            if !step() {
                return None;
            }
            if node.kind() != "identifier" {
                origins.0[id] |= origins.derive(graph, node);
                continue;
            }
            let name = text(node);
            let builtin = frame_builtin(name)
                | if inspect_names_open {
                    frame_attribute(INSPECT_MODULE, Some(name))
                } else {
                    0
                };
            // Nothing in this file binds the name, so a wildcard import may.
            let unbound = frame_module(name) | frame_attribute(0, Some(name));
            if builtin | unbound == 0 && !global_names.contains(name) {
                continue;
            }
            let scope = graph.scope_at[&node.id()];
            if graph.scopes[scope]
                .inventory
                .comprehension_binds_name_at_bounded(name, node, &mut step)?
            {
                continue;
            }
            origins.0[id] |= match binding_scope(scope, node, name, &graph.scopes, &mut step)? {
                None => {
                    if let Some(&slot) = graph.slots.get(&(0, name.to_owned())) {
                        named_edges.entry(slot).or_default().push(id);
                    }
                    builtin | unbound
                }
                // A function local never falls back to the builtin.
                Some(owner)
                    if matches!(
                        graph.scopes[owner].owner.kind(),
                        "function_definition" | "lambda"
                    ) =>
                {
                    0
                }
                // Elsewhere a name can lose its binding, or not have it yet.
                Some(_) => builtin,
            };
        }
        // The graph joins every module name into each namespace lookup. A
        // lookup with a literal key takes that name's slot instead.
        let mut literal_lookups = HashSet::new();
        for &(output, transfer) in &graph.edges[graph.all_slots] {
            if !step() {
                return None;
            }
            let Transfer::NamespaceSlot { receiver, .. } = transfer else {
                continue;
            };
            let Some(key) = graph
                .nodes
                .get(output)
                .and_then(|&node| graph.lookup_key(node))
            else {
                continue;
            };
            literal_lookups.insert(output);
            if graph.values[receiver] & CURRENT_NAMESPACE != 0
                && let Some(&slot) = graph.slots.get(&(0, key))
            {
                named_edges.entry(slot).or_default().push(output);
            }
        }
        let mut pending: VecDeque<_> = (0..origins.0.len())
            .filter(|&id| origins.0[id] != 0)
            .collect();
        while let Some(input) = pending.pop_front() {
            for &output in named_edges.get(&input).into_iter().flatten() {
                if !step() {
                    return None;
                }
                let value = origins.0[input];
                if origins.0[output] | value != origins.0[output] {
                    origins.0[output] |= value;
                    pending.push_back(output);
                }
            }
            for &(output, transfer) in &graph.edges[input] {
                if !step() {
                    return None;
                }
                let value = match transfer {
                    Transfer::Identity => origins.0[input],
                    Transfer::NamespaceSlot { slot, .. }
                        if slot == graph.all_slots && literal_lookups.contains(&output) =>
                    {
                        0
                    }
                    Transfer::NamespaceSlot { receiver, slot } => {
                        if graph.values[receiver] & CURRENT_NAMESPACE != 0 {
                            origins.0[slot]
                        } else {
                            0
                        }
                    }
                    Transfer::Attribute(_)
                    | Transfer::Call { .. }
                    | Transfer::Vars { .. }
                    | Transfer::Subscript { .. } => origins.derive(graph, graph.nodes[output]),
                };
                if origins.0[output] | value != origins.0[output] {
                    origins.0[output] |= value;
                    pending.push_back(output);
                }
            }
        }
        Some(origins)
    }

    /// The value an attribute, subscript or call takes from its operands.
    fn derive(&self, graph: &OriginGraph<'_, '_>, node: Node<'_>) -> u16 {
        let source = graph.source;
        let module_bits = |node: Node<'_>| graph.values[graph.by_id[&node.id()]];
        let literal = |node: Node<'_>| literal_name(node, source);
        match node.kind() {
            "attribute" => {
                let (Some(object), Some(name)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("attribute"),
                ) else {
                    return 0;
                };
                frame_attribute(
                    self.of(object),
                    Some(name.utf8_text(source.as_bytes()).expect("UTF-8 attribute")),
                )
            }
            "subscript" => {
                let (Some(value), Some(key)) = (
                    node.child_by_field_name("value"),
                    node.child_by_field_name("subscript"),
                ) else {
                    return 0;
                };
                let key = literal(key);
                let mut result = mapping_member(self.of(value), key.as_deref());
                if module_bits(value) & CURRENT_NAMESPACE != 0 {
                    result |= current_namespace_member(key.as_deref());
                }
                result
            }
            "call" => {
                let Some(function) = node.child_by_field_name("function") else {
                    return 0;
                };
                let arguments = node
                    .child_by_field_name("arguments")
                    .and_then(|arguments| graph.call_arguments.get(&arguments.id()));
                let first = arguments.and_then(|arguments| arguments.first);
                let callee = self.of(function);
                // `vars(builtins).copy()` is still that namespace.
                let mut result = 0;
                if callee & MAPPINGS != 0 {
                    result |= callee & (MAPPINGS | FRAME_MODULES);
                }
                if callee & GETATTR != 0 {
                    let (receiver, name) = getattr_operands(node, source);
                    result |= frame_attribute(
                        receiver.map_or(0, |receiver| self.of(receiver)),
                        name.as_deref(),
                    );
                }
                let key = first.and_then(literal);
                if callee & NAME_LOOKUP != 0 {
                    result |= mapping_member(callee, key.as_deref());
                }
                // A bound method of `globals()` keeps its receiver's bits.
                if module_bits(function) & CURRENT_NAMESPACE != 0 {
                    result |= current_namespace_member(key.as_deref());
                }
                let modules = first.map_or(0, |first| self.of(first) & FRAME_MODULES);
                if callee & (READER | VARS_READER) != 0 && modules != 0 {
                    result |= NAMESPACE | modules;
                }
                if module_bits(function) & IMPORT != 0 || callee & IMPORTER != 0 {
                    result |= arguments
                        .and_then(|arguments| arguments.import_name)
                        .and_then(literal)
                        .map_or(0, |name| frame_module(&name));
                }
                result
            }
            _ => 0,
        }
    }
}
