use crate::structural::python_unwrap_type;
use brokk_bifrost_core::analyzer::common::node_source_text_trimmed as node_text;
use brokk_bifrost_core::analyzer::structural::admission::{
    NoopStructuralAdmission, StructuralAdmission, try_box_str, try_insert, try_insert_set, try_push,
};
use brokk_bifrost_core::analyzer::tree_walk::{named_children_iter, push_bounded_nodes};
use brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded;
use tree_sitter::Node;

use brokk_bifrost_core::hash::{HashMap, HashSet};

/// Python compiler spelling for an identifier, retaining its authored node.
/// A class body introduces the class context; its header uses the enclosing one.
pub fn python_semantic_name<'a>(node: Node<'_>, source: &'a str) -> std::borrow::Cow<'a, str> {
    python_semantic_name_for(&source[node.byte_range()], node, source)
}

/// Compiler spelling of `name` in the lexical class context of `node`.
pub fn python_semantic_name_for<'a>(
    name: &'a str,
    node: Node<'_>,
    source: &str,
) -> std::borrow::Cow<'a, str> {
    if !name.starts_with("__") || name.ends_with("__") || name.contains('.') {
        return name.into();
    }
    let class = brokk_bifrost_core::analyzer::tree_walk::find_ancestor(node, |class| {
        class.kind() == "class_definition"
            && class.child_by_field_name("body").is_some_and(|body| {
                body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
            })
    })
    .and_then(|class| class.child_by_field_name("name"))
    .map(|class| source[class.byte_range()].trim_start_matches('_'))
    .filter(|class| !class.is_empty());
    match class {
        Some(class) => format!("_{class}{name}").into(),
        None => name.into(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PythonLexicalNameResolution {
    Unbound,
    Local,
    Nonlocal,
    Global,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PythonDirectScopeBindingKind {
    ClassDeclaration,
    FunctionDeclaration,
    Import,
    Other,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for PythonDirectScopeBindingKind {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// Whether `reference` reads a target introduced by an enclosing comprehension.
///
/// Comprehensions create an implicit scope even at module level. The element
/// expression is textually before its `for` clauses but evaluates after their
/// binders. Only the first iterable evaluates in the enclosing scope; later
/// iterables use comprehension-local names, including not-yet-bound targets.
/// This structured walk models those scopes without source-text parsing.
pub fn python_comprehension_binds_name_at(name: &str, reference: Node<'_>, source: &str) -> bool {
    python_comprehension_binds_name_at_bounded(name, reference, source, || true)
        .expect("unbounded comprehension binding lookup completes")
}

/// The same scope proof under the caller's work/cancellation ledger.
/// An interrupted walk must not be interpreted as an unbound name.
pub fn python_comprehension_binds_name_at_bounded(
    name: &str,
    reference: Node<'_>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    if !scope_step() {
        return None;
    }
    let mut current = reference;
    while let Some(parent) = current.parent() {
        if !scope_step() {
            return None;
        }
        if is_comprehension(parent.kind()) {
            let mut cursor = parent.walk();
            let mut first_clause = None;
            for child in parent.named_children(&mut cursor) {
                if !scope_step() {
                    return None;
                }
                if child.kind() == "for_in_clause" && first_clause.is_none() {
                    first_clause = Some(child);
                }
            }
            let mut in_outer_iterable = false;
            if let Some(clause) = first_clause {
                let mut cursor = clause.walk();
                for right in clause.children_by_field_name("right", &mut cursor) {
                    if !scope_step() {
                        return None;
                    }
                    if right.start_byte() <= reference.start_byte()
                        && reference.end_byte() <= right.end_byte()
                    {
                        in_outer_iterable = true;
                        break;
                    }
                }
            }
            if in_outer_iterable {
                current = parent;
                continue;
            }
            let mut cursor = parent.walk();
            for clause in parent
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "for_in_clause")
            {
                if !scope_step() {
                    return None;
                }
                let Some(target) = clause.child_by_field_name("left") else {
                    continue;
                };
                let mut bound = false;
                collect_binding_targets(target, source, &mut scope_step, |candidate, _| {
                    bound |= candidate == name;
                })?;
                if bound {
                    return Some(true);
                }
            }
        }
        if matches!(
            parent.kind(),
            "function_definition" | "lambda" | "class_definition" | "module"
        ) {
            break;
        }
        current = parent;
    }
    Some(false)
}

/// Whether `reference` reads a PEP 695 type parameter declared by its enclosing
/// class, function, or type-alias definition.
///
/// Type parameters are lexical bindings rather than indexed workspace
/// declarations. The binder is the first identifier in each structured
/// parameter node; identifiers in bounds and constraints remain references.
pub fn python_type_parameter_binds_name_at(name: &str, reference: Node<'_>, source: &str) -> bool {
    python_type_parameter_binds_name_at_bounded(name, reference, source, || true)
        .expect("unbounded type parameter lookup completes")
}

/// The shared type-parameter proof under the caller's live work budget.
/// An interrupted ancestor, binder, or directive walk supplies no answer.
pub fn python_type_parameter_binds_name_at_bounded(
    name: &str,
    reference: Node<'_>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    let mut current = reference;
    let mut enclosing_functions = Vec::new();
    while let Some(parent) = current.parent() {
        if !scope_step() {
            return None;
        }
        if parent.kind() == "function_definition" {
            enclosing_functions.push(parent);
        }
        if matches!(
            parent.kind(),
            "class_definition" | "function_definition" | "type_alias_statement"
        ) && let Some(parameters) = python_type_parameters(parent)
            && !(parameters.start_byte() <= reference.start_byte()
                && reference.end_byte() <= parameters.end_byte())
            && python_type_parameters_bind_name_bounded(parameters, name, source, &mut scope_step)?
        {
            // Preserve the existing function-wide directive precedence.
            return Some(
                python_name_resolution_at_in_functions_bounded(
                    name,
                    reference,
                    source,
                    enclosing_functions,
                    &mut scope_step,
                )? != PythonLexicalNameResolution::Global,
            );
        }
        current = parent;
    }
    Some(false)
}

/// Check one type-parameter list using the caller's work budget.
pub fn python_type_parameters_bind_name_bounded(
    parameters: Node<'_>,
    name: &str,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        if !scope_step() {
            return None;
        }
        let binder = first_identifier_bounded(parameter, &mut scope_step)?;
        if binder.is_some_and(|binder| node_text(binder, source) == name) {
            return Some(true);
        }
    }
    Some(false)
}

/// Resolve `name` through the nearest enclosing function scope. This is the
/// structured fallback for references inside nested functions that do not
/// have their own indexed `CodeUnit` scope snapshot.
pub fn python_name_resolution_at(
    name: &str,
    reference: Node<'_>,
    source: &str,
) -> PythonLexicalNameResolution {
    python_name_resolution_at_admitted(name, reference, source, &mut NoopStructuralAdmission)
        .expect("unbounded lexical admission succeeds")
}

/// Resolve a name while charging all temporary lexical inventory allocations.
pub fn python_name_resolution_at_admitted(
    name: &str,
    reference: Node<'_>,
    source: &str,
    admission: &mut dyn StructuralAdmission,
) -> Result<PythonLexicalNameResolution, MemoryBudgetExceeded> {
    for function in std::iter::successors(reference.parent(), |node| node.parent())
        .filter(|node| node.kind() == "function_definition")
    {
        let resolution =
            with_python_function_inventory(function, source, admission, |inventory| {
                inventory.name_resolution_at(name, reference)
            })?;
        if resolution != PythonLexicalNameResolution::Unbound {
            return Ok(resolution);
        }
    }
    Ok(PythonLexicalNameResolution::Unbound)
}

/// The lexical owner of a Python name at a reference.
pub enum PythonNameBindingOwner<'tree> {
    Module,
    Comprehension,
    Function {
        function: Node<'tree>,
        unique_import: bool,
    },
}

pub fn python_name_binding_owner_at<'tree>(
    name: &str,
    reference: Node<'tree>,
    source: &str,
) -> PythonNameBindingOwner<'tree> {
    for function in std::iter::successors(reference.parent(), |node| node.parent())
        .filter(|node| node.kind() == "function_definition")
    {
        let owner = with_python_function_inventory(
            function,
            source,
            &mut NoopStructuralAdmission,
            |inventory| {
                if inventory
                    .comprehension_binds_name_at_bounded(name, reference, || true)
                    .expect("unbounded comprehension lookup completes")
                {
                    return Some(PythonNameBindingOwner::Comprehension);
                }
                match inventory.name_resolution_at(name, reference) {
                    PythonLexicalNameResolution::Local => Some(PythonNameBindingOwner::Function {
                        function,
                        unique_import: !inventory.bindings.parameters.contains(name)
                            && inventory.bindings.local_names.get(name)
                                == Some(&PythonLocalBindingKind::ImportOnly),
                    }),
                    PythonLexicalNameResolution::Global => Some(PythonNameBindingOwner::Module),
                    PythonLexicalNameResolution::Nonlocal
                    | PythonLexicalNameResolution::Unbound => None,
                }
            },
        )
        .expect("unbounded lexical admission succeeds");
        if let Some(owner) = owner {
            return owner;
        }
    }
    PythonNameBindingOwner::Module
}

fn with_python_function_inventory<'tree, T>(
    function: Node<'tree>,
    source: &str,
    admission: &mut dyn StructuralAdmission,
    inspect: impl FnOnce(&PythonLexicalScopeInventory<'tree>) -> T,
) -> Result<T, MemoryBudgetExceeded> {
    use brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame;
    let mut frame = AdmissionFrame::new(admission);
    let mut names = Vec::new();
    if let Some(parameters) = function.child_by_field_name("parameters") {
        let mut cursor = parameters.walk();
        for parameter in parameters.named_children(&mut cursor) {
            if let Some(node) = crate::syntax::python_parameter_node(parameter) {
                let name = node_text(node, source).trim();
                if !name.is_empty() {
                    let owned = try_box_str(name, &mut frame)?.into_string();
                    try_push(&mut names, owned, &mut frame)?;
                }
            }
        }
    }
    let (inventory, _) = PythonLexicalScopeInventory::collect_bounded_admitted(
        function,
        source,
        names,
        || true,
        &mut frame,
    )?
    .expect("unbounded lexical walk completes");
    Ok(inspect(&inventory))
}

fn python_name_resolution_at_in_functions_bounded<'tree>(
    name: &str,
    reference: Node<'_>,
    source: &str,
    functions: impl IntoIterator<Item = Node<'tree>>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<PythonLexicalNameResolution> {
    for function in functions {
        if !scope_step() {
            return None;
        }
        let mut parameter_names = Vec::new();
        if let Some(parameters) = function.child_by_field_name("parameters") {
            let mut cursor = parameters.walk();
            for parameter in parameters.named_children(&mut cursor) {
                if !scope_step() {
                    return None;
                }
                if let Some(name) = crate::syntax::python_parameter_name_bounded(
                    parameter,
                    source,
                    &mut scope_step,
                )? {
                    parameter_names.push(name);
                }
            }
        }
        let inventory = PythonLexicalScopeInventory::collect_bounded(
            function,
            source,
            parameter_names,
            &mut scope_step,
        )?;
        let resolution = inventory.name_resolution_at_bounded(name, reference, &mut scope_step)?;
        match resolution {
            PythonLexicalNameResolution::Global
            | PythonLexicalNameResolution::Local
            | PythonLexicalNameResolution::Nonlocal => return Some(resolution),
            PythonLexicalNameResolution::Unbound => {}
        }
    }
    Some(PythonLexicalNameResolution::Unbound)
}

/// The grammar places alias formals inside the alias's left-hand generic type.
/// All binder consumers use this same structured interpretation.
pub fn python_type_parameters(owner: Node<'_>) -> Option<Node<'_>> {
    owner.child_by_field_name("type_parameters").or_else(|| {
        if owner.kind() != "type_alias_statement" {
            return None;
        }
        let left = owner.child_by_field_name("left")?;
        let generic = left.named_child(0)?;
        (generic.kind() == "generic_type")
            .then(|| named_children_iter(generic).find(|node| node.kind() == "type_parameter"))
            .flatten()
    })
}

/// Whether this identifier is the binder (rather than a bound/constraint use)
/// of one structured PEP 695 type parameter.
pub fn python_is_type_parameter_binder(node: Node<'_>) -> bool {
    if node.kind() != "identifier" {
        return false;
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(
            parent.kind(),
            "class_definition" | "function_definition" | "type_alias_statement"
        ) && let Some(parameters) = python_type_parameters(parent)
            && parameters.start_byte() <= node.start_byte()
            && node.end_byte() <= parameters.end_byte()
        {
            let mut cursor = parameters.walk();
            return parameters.named_children(&mut cursor).any(|parameter| {
                let binder = python_type_parameter_binder_node(parameter);
                binder.is_some_and(|binder| binder.id() == node.id())
            });
        }
        if matches!(
            parent.kind(),
            "module" | "class_definition" | "function_definition" | "type_alias_statement"
        ) {
            return false;
        }
        current = parent;
    }
    false
}

pub(crate) fn python_type_parameter_binder_node(parameter: Node<'_>) -> Option<Node<'_>> {
    let binder = if parameter.kind() == "identifier" {
        Some(parameter)
    } else {
        first_identifier_bounded(parameter, &mut || true).flatten()
    };
    // Error recovery fills an empty list with a MISSING name, which binds nothing.
    binder.filter(|binder| !binder.is_missing())
}

/// Names whose lexical identity needs normalization or class-private mangling.
pub fn python_capture_unstable_name(name: &str) -> bool {
    !name.is_ascii() || (name.starts_with("__") && !name.ends_with("__"))
}

#[derive(Clone, Copy, Debug)]
pub struct PythonDirectScopeBinding<'tree> {
    pub declaration: Node<'tree>,
    pub kind: PythonDirectScopeBindingKind,
}

#[derive(Clone, Debug)]
struct PythonLocalBinding<'tree> {
    name: Box<str>,
    declaration: Node<'tree>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PythonLocalBindingKind {
    FunctionOnly,
    ClassOnly,
    ImportOnly,
    Other,
}

/// Canonical receiver spelling, including NFKC and class private mangling.
pub fn python_receiver_canonical_name<'a>(
    node: Node<'_>,
    source: &'a str,
) -> std::borrow::Cow<'a, str> {
    python_receiver_canonical_name_for(&source[node.byte_range()], node, source)
}

/// Canonicalize a receiver name in the lexical class context of `node`.
pub fn python_receiver_canonical_name_for<'a>(
    name: &'a str,
    node: Node<'_>,
    source: &str,
) -> std::borrow::Cow<'a, str> {
    use brokk_bifrost_core::text_utils::nfkc_normalize;
    let normalized = nfkc_normalize(name);
    if !normalized.starts_with("__") || normalized.ends_with("__") || normalized.contains('.') {
        return normalized;
    }
    let class = brokk_bifrost_core::analyzer::tree_walk::find_ancestor(node, |class| {
        class.kind() == "class_definition"
            && class.child_by_field_name("body").is_some_and(|body| {
                body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
            })
    })
    .and_then(|class| class.child_by_field_name("name"));
    if let Some(class) = class {
        let name = nfkc_normalize(node_text(class, source));
        let stripped = name.trim_start_matches('_');
        if !stripped.is_empty() {
            return format!("_{stripped}{normalized}").into();
        }
    }
    normalized
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PythonReceiverStability {
    WholeCallable,
    PrefixBeforeByte(usize),
    Unstable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiverBindingKind {
    SimpleBareAnnotation,
    ParenthesizedBareAnnotation,
    BindingWrite,
}

fn receiver_binding_kind_bounded(
    node: Node<'_>,
    step: &mut impl FnMut() -> bool,
) -> Option<ReceiverBindingKind> {
    let operation = python_binding_operation_bounded(node, &mut *step)?;
    Some(match operation {
        Some(op)
            if op.kind() == "assignment"
                && op.child_by_field_name("type").is_some()
                && op.child_by_field_name("right").is_none() =>
        {
            if node.parent() == Some(op) {
                ReceiverBindingKind::SimpleBareAnnotation
            } else {
                ReceiverBindingKind::ParenthesizedBareAnnotation
            }
        }
        _ => ReceiverBindingKind::BindingWrite,
    })
}

/// Prove the receiver's identity throughout the callable or its entry prefix.
pub fn python_callable_receiver_stability_bounded(
    callable: Node<'_>,
    source: &str,
    receiver: &str,
    mut step: impl FnMut() -> bool,
) -> PythonReceiverStability {
    use PythonReceiverStability::{PrefixBeforeByte, Unstable, WholeCallable};
    if callable.has_error() {
        return Unstable;
    }
    let Some(body) = callable.child_by_field_name("body") else {
        return Unstable;
    };
    let canonical = python_receiver_canonical_name_for(receiver, callable, source);
    let Some(inventory) = PythonLexicalScopeInventory::collect_bounded(
        callable,
        source,
        std::iter::empty(),
        &mut step,
    ) else {
        return Unstable;
    };
    for name in inventory.global_names().chain(inventory.nonlocal_names()) {
        if !step() || python_receiver_canonical_name_for(name, callable, source) == canonical {
            return Unstable;
        }
    }
    let mut hazard: Option<usize> = None;
    for node in inventory.binding_nodes() {
        if !step() {
            return Unstable;
        }
        if python_receiver_canonical_name(node, source) != canonical {
            continue;
        }
        let Some(kind) = receiver_binding_kind_bounded(node, &mut step) else {
            return Unstable;
        };
        if kind == ReceiverBindingKind::BindingWrite {
            hazard = Some(hazard.map_or(node.start_byte(), |old| old.min(node.start_byte())));
        }
    }
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        if !step() {
            return Unstable;
        }
        if node.kind() == "function_definition" {
            let Some(nested) = PythonLexicalScopeInventory::collect_bounded(
                node,
                source,
                std::iter::empty(),
                &mut step,
            ) else {
                return Unstable;
            };
            let mut nonlocal = false;
            for name in nested.nonlocal_names() {
                if !step() {
                    return Unstable;
                }
                nonlocal |= python_receiver_canonical_name_for(name, node, source) == canonical;
            }
            if nonlocal {
                hazard = Some(hazard.map_or(node.start_byte(), |old| old.min(node.start_byte())));
                continue;
            }
            let mut global = false;
            for name in nested.global_names() {
                if !step() {
                    return Unstable;
                }
                global |= python_receiver_canonical_name_for(name, node, source) == canonical;
            }
            let mut shadow = false;
            if !global {
                if let Some(parameters) = node.child_by_field_name("parameters") {
                    let mut cursor = parameters.walk();
                    for parameter in parameters.named_children(&mut cursor) {
                        if !step() {
                            return Unstable;
                        }
                        let Some(name) = crate::syntax::python_parameter_name_bounded(
                            parameter, source, &mut step,
                        ) else {
                            return Unstable;
                        };
                        if let Some(name) = name {
                            shadow |= python_receiver_canonical_name_for(&name, parameter, source)
                                == canonical;
                        }
                    }
                }
                for binding in nested.binding_nodes() {
                    if !step() {
                        return Unstable;
                    }
                    if python_receiver_canonical_name(binding, source) == canonical {
                        let Some(kind) = receiver_binding_kind_bounded(binding, &mut step) else {
                            return Unstable;
                        };
                        shadow |= kind != ReceiverBindingKind::ParenthesizedBareAnnotation;
                    }
                }
            }
            if !shadow && let Some(body) = node.child_by_field_name("body") {
                pending.push(body);
            }
            continue;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !step() {
                return Unstable;
            }
            if node.kind() == "nonlocal_statement"
                && child.kind() == "identifier"
                && python_receiver_canonical_name(child, source) == canonical
            {
                hazard = Some(hazard.map_or(node.start_byte(), |old| old.min(node.start_byte())));
            }
            pending.push(child);
        }
    }
    let Some(hazard) = hazard else {
        return WholeCallable;
    };
    let mut cursor = body.walk();
    for stmt in body.named_children(&mut cursor) {
        if !step() {
            return Unstable;
        }
        if stmt.kind() == "comment" {
            continue;
        }
        if stmt.end_byte() > hazard {
            return if stmt.start_byte() <= hazard && stmt.start_byte() > body.start_byte() {
                PrefixBeforeByte(stmt.start_byte())
            } else {
                Unstable
            };
        }
    }
    Unstable
}

pub fn python_callable_receiver_stability(
    callable: Node<'_>,
    source: &str,
    receiver: &str,
) -> PythonReceiverStability {
    python_callable_receiver_stability_bounded(callable, source, receiver, || true)
}

pub fn python_callable_receiver_binding_is_stable_bounded(
    callable: Node<'_>,
    source: &str,
    receiver: &str,
    step: impl FnMut() -> bool,
) -> bool {
    matches!(
        python_callable_receiver_stability_bounded(callable, source, receiver, step),
        PythonReceiverStability::WholeCallable
    )
}

pub fn python_callable_receiver_binding_is_stable(
    callable: Node<'_>,
    source: &str,
    receiver: &str,
) -> bool {
    python_callable_receiver_binding_is_stable_bounded(callable, source, receiver, || true)
}

#[derive(Clone, Debug)]
struct PythonComprehensionBinding {
    parent: Option<usize>,
    start_byte: usize,
    end_byte: usize,
    enclosing_iterable_ranges: Vec<(usize, usize)>,
}

/// Function-scope Python bindings discovered from tree-sitter structure.
///
/// The inventory models Python's whole-function symbol-table behavior while
/// retaining the implicit scope of comprehension targets. Construction is
/// iterative and every inspected node is gated by `scope_step`; `None` means
/// the caller stopped discovery and must conservatively avoid module fallback.
pub struct PythonLexicalScopeInventory<'tree> {
    binding_nodes: Vec<Node<'tree>>,
    binding_write_nodes: Vec<Node<'tree>>,
    locals: Vec<PythonLocalBinding<'tree>>,
    bindings: PythonLexicalScopeBindings,
}

/// Completed function binding facts without borrowed tree-sitter nodes.
/// Retain these only under the identity of the exact source that produced them.
pub struct PythonLexicalScopeBindings {
    parameters: HashSet<Box<str>>,
    capture_name_guard: bool,
    local_names: HashMap<Box<str>, PythonLocalBindingKind>,
    binding_writes: HashSet<Box<str>>,
    // Real binding events retained before global declarations leave locals.
    global_binding_events: HashSet<Box<str>>,
    globals: HashSet<Box<str>>,
    nonlocals: HashSet<Box<str>>,
    comprehensions: HashMap<Box<str>, Vec<PythonComprehensionBinding>>,
}

impl PythonLexicalScopeBindings {
    pub fn name_resolution_at(
        &self,
        name: &str,
        reference: Node<'_>,
    ) -> PythonLexicalNameResolution {
        self.name_resolution_at_bounded(name, reference, || true)
            .expect("unbounded lexical name lookup completes")
    }

    /// Resolve a read while charging every comprehension binding and iterable
    /// range inspected. Exhaustion is distinct from an unbound name.
    pub fn name_resolution_at_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<PythonLexicalNameResolution> {
        if !scope_step() {
            return None;
        }
        if self.comprehension_binds_name_at_bounded(name, reference, &mut scope_step)? {
            return Some(PythonLexicalNameResolution::Local);
        }
        Some(if self.nonlocals.contains(name) {
            PythonLexicalNameResolution::Nonlocal
        } else if self.globals.contains(name) {
            PythonLexicalNameResolution::Global
        } else if self.parameters.contains(name) || self.local_names.contains_key(name) {
            PythonLexicalNameResolution::Local
        } else {
            PythonLexicalNameResolution::Unbound
        })
    }

    fn comprehension_binds_name_at_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<bool> {
        if !scope_step() {
            return None;
        }
        let Some(bindings) = self.comprehensions.get(name) else {
            return Some(false);
        };
        let reference_byte = reference.start_byte();
        let mut completed = true;
        let end = bindings.partition_point(|binding| {
            completed &= scope_step();
            binding.start_byte <= reference_byte
        });
        if !completed {
            return None;
        }
        let mut index = end.checked_sub(1);
        while let Some(current) = index {
            if !scope_step() {
                return None;
            }
            let binding = &bindings[current];
            if reference_byte < binding.end_byte {
                let mut in_outer_iterable = false;
                for (start, end) in &binding.enclosing_iterable_ranges {
                    if !scope_step() {
                        return None;
                    }
                    in_outer_iterable |= *start <= reference_byte && reference_byte < *end;
                }
                if !in_outer_iterable {
                    return Some(true);
                }
            }
            // Ranges are laminar. Skip completed siblings directly to the
            // enclosing same-name comprehension, rather than scanning them.
            index = binding.parent;
        }
        Some(false)
    }

    /// A directive alone is not an event. Declarations, imports, assignments,
    /// and every other collected binder/delete count, without value inference.
    pub fn has_global_binding_event(&self, name: &str) -> bool {
        self.global_binding_events.contains(name)
    }

    /// All actual global binding events, before any read-time filtering.
    /// Callers that copy this set must charge their own bounded iteration.
    pub fn global_binding_events(&self) -> impl Iterator<Item = &str> {
        self.global_binding_events.iter().map(|name| name.as_ref())
    }

    pub fn resolves_to_local_function_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<bool> {
        if !scope_step() {
            return None;
        }
        Some(
            !self.parameters.contains(name)
                && !self.comprehension_binds_name_at_bounded(name, reference, &mut scope_step)?
                && self.local_names.get(name) == Some(&PythonLocalBindingKind::FunctionOnly),
        )
    }

    /// Whether the active callable obtains `name` from a runtime binding
    /// rather than an untouched function or import declaration.
    pub fn has_runtime_callable_binding_at(&self, name: &str, reference: Node<'_>) -> bool {
        self.has_runtime_callable_binding_at_bounded(name, reference, || true)
            .expect("unbounded runtime binding lookup completes")
    }

    pub fn has_runtime_callable_binding_at_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<bool> {
        if !scope_step() {
            return None;
        }
        Some(
            self.parameters.contains(name)
                || self.binding_writes.contains(name)
                || self.comprehension_binds_name_at_bounded(name, reference, &mut scope_step)?,
        )
    }
}

/// Binding events in an executing class namespace at one reference. Only a
/// proved static superclass path precedes that class statement's name binding.
/// Lazy type-parameter expressions and other header contexts keep that event.
/// Other events retain the existing whole-scope conservative interpretation.
pub struct PythonClassReferenceScope<'tree> {
    scope: Node<'tree>,
    pending_name: Option<Node<'tree>>,
}

impl<'tree> PythonClassReferenceScope<'tree> {
    pub fn new_bounded(
        scope: Node<'tree>,
        reference: Node<'tree>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<Self> {
        assert_eq!(scope.kind(), "class_definition");
        let mut current = reference;
        let mut pending_name = None;
        while current != scope {
            if !scope_step() {
                return None;
            }
            if current.kind() == "class_definition"
                && let Some(superclasses) = current.child_by_field_name("superclasses")
            {
                for expression in named_children_iter(superclasses) {
                    if !scope_step() {
                        return None;
                    }
                    if expression.start_byte() <= reference.start_byte()
                        && reference.end_byte() <= expression.end_byte()
                        && let Some(path) = crate::syntax::python_static_value_path_bounded(
                            expression,
                            &mut scope_step,
                        )?
                        && (path.first().copied() == Some(reference) || expression == reference)
                    {
                        pending_name = Some(current.child_by_field_name("name")?);
                    }
                }
            }
            current = current.parent()?;
        }
        Some(Self {
            scope,
            pending_name,
        })
    }

    fn includes_binding(&self, declaration: Node<'tree>) -> bool {
        Some(declaration) != self.pending_name
    }

    pub fn collect_bounded(
        &self,
        source: &str,
        scope_step: impl FnMut() -> bool,
    ) -> Option<PythonLexicalScopeInventory<'tree>> {
        PythonLexicalScopeInventory::collect_with_declaration_filter_bounded(
            self.scope,
            source,
            std::iter::empty::<String>(),
            |declaration| self.includes_binding(declaration),
            scope_step,
        )
    }

    /// Collect the class scope under a structural budget. Release the returned
    /// charge after dropping the inventory.
    pub fn collect_bounded_admitted(
        &self,
        source: &str,
        scope_step: impl FnMut() -> bool,
        admission: &mut dyn StructuralAdmission,
    ) -> Result<Option<(PythonLexicalScopeInventory<'tree>, usize)>, MemoryBudgetExceeded> {
        PythonLexicalScopeInventory::collect_with_declaration_filter_admitted(
            self.scope,
            source,
            std::iter::empty::<String>(),
            |declaration| self.includes_binding(declaration),
            scope_step,
            admission,
        )
    }

    pub fn binds_name_bounded(
        &self,
        name: &str,
        source: &str,
        scope_step: impl FnMut() -> bool,
    ) -> Option<bool> {
        python_scope_binds_name_with_filter_bounded(
            self.scope,
            name,
            source,
            |declaration| self.includes_binding(declaration),
            scope_step,
            &mut NoopStructuralAdmission,
        )
        .expect("unbounded scope walk")
    }
}

impl<'tree> PythonLexicalScopeInventory<'tree> {
    /// `parameter_names` is the callable's formal-parameter name stream. The
    /// layout it comes from is resolved by `analyzer/lexical_definitions.rs`,
    /// which dispatches through the analysis-side language registry and so
    /// cannot be named here; `analyzer/python/lexical_scope.rs` in
    /// `brokk-bifrost-analysis` is the one caller that computes it, under the
    /// same `scope_step` meter this walk uses.
    pub fn collect_bounded(
        callable: Node<'tree>,
        source: &str,
        parameter_names: impl IntoIterator<Item = String>,
        scope_step: impl FnMut() -> bool,
    ) -> Option<Self> {
        Self::collect_with_declaration_filter_bounded(
            callable,
            source,
            parameter_names,
            |_| true,
            scope_step,
        )
    }

    /// Collect under a structural budget. The returned byte charge belongs to
    /// the inventory and must be released after the inventory is dropped.
    pub fn collect_bounded_admitted(
        callable: Node<'tree>,
        source: &str,
        parameter_names: impl IntoIterator<Item = String>,
        scope_step: impl FnMut() -> bool,
        admission: &mut dyn StructuralAdmission,
    ) -> Result<Option<(Self, usize)>, MemoryBudgetExceeded> {
        Self::collect_with_declaration_filter_admitted(
            callable,
            source,
            parameter_names,
            |_| true,
            scope_step,
            admission,
        )
    }

    fn collect_with_declaration_filter_bounded(
        callable: Node<'tree>,
        source: &str,
        parameter_names: impl IntoIterator<Item = String>,
        include_declaration: impl Fn(Node<'tree>) -> bool,
        scope_step: impl FnMut() -> bool,
    ) -> Option<Self> {
        Self::collect_with_declaration_filter_admitted(
            callable,
            source,
            parameter_names,
            include_declaration,
            scope_step,
            &mut NoopStructuralAdmission,
        )
        .expect("unbounded lexical admission succeeds")
        .map(|(inventory, _)| inventory)
    }

    fn collect_with_declaration_filter_admitted(
        callable: Node<'tree>,
        source: &str,
        parameter_names: impl IntoIterator<Item = String>,
        include_declaration: impl Fn(Node<'tree>) -> bool,
        mut scope_step: impl FnMut() -> bool,
        admission: &mut dyn StructuralAdmission,
    ) -> Result<Option<(Self, usize)>, MemoryBudgetExceeded> {
        use brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame;
        let mut frame = AdmissionFrame::new(admission);
        macro_rules! bounded {
            ($expr:expr) => {
                match $expr {
                    Some(value) => value,
                    None => return Ok(None),
                }
            };
        }
        let mut capture_name_guard = false;
        let mut parameters = HashSet::default();
        for name in parameter_names {
            capture_name_guard |= python_capture_unstable_name(&name);
            if !parameters.contains(name.as_str()) {
                let name = try_box_str(&name, &mut frame)?;
                try_insert_set(&mut parameters, name, &mut frame)?;
            }
        }
        let mut inventory = Self {
            binding_nodes: Vec::new(),
            binding_write_nodes: Vec::new(),
            locals: Vec::new(),
            bindings: PythonLexicalScopeBindings {
                parameters,
                capture_name_guard,
                local_names: HashMap::default(),
                binding_writes: HashSet::default(),
                global_binding_events: HashSet::default(),
                globals: HashSet::default(),
                nonlocals: HashSet::default(),
                comprehensions: HashMap::default(),
            },
        };
        // Recovery can replace the module grammar node with an ERROR root.
        // Its declarations still belong to the source file's module scope.
        let module_scope = callable.parent().is_none();
        let body = if module_scope {
            callable
        } else if let Some(body) = callable.child_by_field_name("body") {
            body
        } else {
            let charge = inventory.admitted_retained_bytes()?;
            frame.transfer(charge);
            return Ok(Some((inventory, charge)));
        };
        let mut stack = Vec::new();
        try_push(&mut stack, body, &mut frame)?;

        while let Some(node) = stack.pop() {
            if !scope_step() {
                return Ok(None);
            }
            let nested_scope = node.id() != callable.id()
                && matches!(
                    node.kind(),
                    "function_definition" | "lambda" | "class_definition"
                );
            if nested_scope {
                if matches!(node.kind(), "function_definition" | "class_definition")
                    && let Some(name) = node.child_by_field_name("name")
                    && include_declaration(name)
                {
                    inventory.record_local_admitted(node_text(name, source), name, &mut frame)?;
                }
                // Defaults, annotations, bases, and type-parameter expressions
                // execute in an enclosing scope. Keep scanning those headers
                // for walrus/comprehension bindings while pruning the nested
                // callable or class body itself.
                let body = node.child_by_field_name("body").map(|child| child.id());
                let name = node.child_by_field_name("name").map(|child| child.id());
                bounded!(push_selected_children_admitted(
                    &mut stack,
                    node,
                    &mut scope_step,
                    &mut frame,
                    |child| Some(child.id()) != body,
                    |child| Some(child.id()) != body && Some(child.id()) != name
                )?);
                continue;
            }

            match node.kind() {
                "global_statement" => {
                    if module_scope {
                        continue;
                    }
                    bounded!(collect_direct_identifier_names_fallible(
                        node,
                        source,
                        &mut scope_step,
                        |name| {
                            inventory.bindings.capture_name_guard |=
                                python_capture_unstable_name(name);
                            if !inventory.bindings.globals.contains(name) {
                                let owned = try_box_str(name, &mut frame)?;
                                try_insert_set(&mut inventory.bindings.globals, owned, &mut frame)?;
                            }
                            Ok::<(), MemoryBudgetExceeded>(())
                        }
                    )?);
                    continue;
                }
                "nonlocal_statement" => {
                    bounded!(collect_direct_identifier_names_fallible(
                        node,
                        source,
                        &mut scope_step,
                        |name| {
                            inventory.bindings.capture_name_guard |=
                                python_capture_unstable_name(name);
                            if !inventory.bindings.nonlocals.contains(name) {
                                let owned = try_box_str(name, &mut frame)?;
                                try_insert_set(
                                    &mut inventory.bindings.nonlocals,
                                    owned,
                                    &mut frame,
                                )?;
                            }
                            Ok::<(), MemoryBudgetExceeded>(())
                        }
                    )?);
                    continue;
                }
                "import_statement" | "import_from_statement" => {
                    bounded!(collect_import_bindings_fallible(
                        node,
                        &mut scope_step,
                        |binding| {
                            inventory.record_local_kind_admitted(
                                node_text(binding, source),
                                binding,
                                PythonLocalBindingKind::ImportOnly,
                                &mut frame,
                            )
                        }
                    )?);
                    continue;
                }
                "assignment" | "augmented_assignment" => {
                    if let Some(target) = node.child_by_field_name("left") {
                        bounded!(collect_binding_targets_fallible(
                            target,
                            source,
                            &mut scope_step,
                            |name, declaration| {
                                inventory.record_binding_write_admitted(
                                    name,
                                    declaration,
                                    &mut frame,
                                )
                            },
                        )?);
                    }
                }
                "type_alias_statement" => {
                    if let Some(binding) = node
                        .child_by_field_name("left")
                        .and_then(python_type_alias_binder)
                    {
                        inventory.record_local_admitted(
                            node_text(binding, source),
                            binding,
                            &mut frame,
                        )?;
                    }
                }
                "named_expression" => {
                    // PEP 572 binds a comprehension walrus in the containing
                    // non-comprehension scope, so this remains a function local.
                    if let Some(target) = node.child_by_field_name("name") {
                        bounded!(collect_binding_targets_fallible(
                            target,
                            source,
                            &mut scope_step,
                            |name, declaration| {
                                inventory.record_binding_write_admitted(
                                    name,
                                    declaration,
                                    &mut frame,
                                )
                            },
                        )?);
                    }
                }
                "for_statement" => {
                    if let Some(target) = node.child_by_field_name("left") {
                        bounded!(collect_binding_targets_fallible(
                            target,
                            source,
                            &mut scope_step,
                            |name, declaration| {
                                inventory.record_binding_write_admitted(
                                    name,
                                    declaration,
                                    &mut frame,
                                )
                            },
                        )?);
                    }
                }
                "for_in_clause" => {
                    // These occur inside comprehensions and belong to their
                    // implicit scope. The enclosing comprehension records them.
                }
                "delete_statement" => {
                    let children =
                        bounded!(named_children_admitted(node, &mut scope_step, &mut frame)?);
                    let children_bytes =
                        brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<
                            Node<'tree>,
                        >(children.capacity())?;
                    for target in children {
                        bounded!(collect_binding_targets_fallible(
                            target,
                            source,
                            &mut scope_step,
                            |name, declaration| {
                                inventory.record_binding_write_admitted(
                                    name,
                                    declaration,
                                    &mut frame,
                                )
                            },
                        )?);
                    }
                    frame.release(children_bytes);
                    continue;
                }
                "as_pattern" => {
                    if let Some(alias) = node.child_by_field_name("alias") {
                        bounded!(collect_binding_targets_fallible(
                            alias,
                            source,
                            &mut scope_step,
                            |name, declaration| {
                                inventory.record_binding_write_admitted(
                                    name,
                                    declaration,
                                    &mut frame,
                                )
                            },
                        )?);
                        bounded!(push_selected_children_admitted(
                            &mut stack,
                            node,
                            &mut scope_step,
                            &mut frame,
                            |_| true,
                            |child| child.id() != alias.id()
                        )?);
                        continue;
                    }
                }
                "except_clause" => {
                    // Older grammar shapes expose the alias directly. Current
                    // tree-sitter-python nests it in an `as_pattern`, handled
                    // above when the clause's children are scanned.
                    if let Some(alias) = node.child_by_field_name("alias") {
                        bounded!(collect_binding_targets_fallible(
                            alias,
                            source,
                            &mut scope_step,
                            |name, declaration| {
                                inventory.record_binding_write_admitted(
                                    name,
                                    declaration,
                                    &mut frame,
                                )
                            },
                        )?);
                    }
                }
                "case_clause" => {
                    let children =
                        bounded!(named_children_admitted(node, &mut scope_step, &mut frame)?);
                    for child in children.iter().copied() {
                        if child.kind() == "case_pattern" {
                            bounded!(collect_match_pattern_bindings_fallible(
                                child,
                                source,
                                &mut scope_step,
                                &mut frame,
                                |name, declaration, admission| {
                                    inventory.record_binding_write_admitted(
                                        name,
                                        declaration,
                                        admission,
                                    )
                                },
                            )?);
                        }
                    }
                    let children_bytes =
                        brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<
                            Node<'tree>,
                        >(children.capacity())?;
                    for child in children.into_iter().rev() {
                        if child.kind() != "case_pattern" {
                            try_push(&mut stack, child, &mut frame)?;
                        }
                    }
                    frame.release(children_bytes);
                    continue;
                }
                kind if is_comprehension(kind) => {
                    let range = (node.start_byte(), node.end_byte());
                    let children =
                        bounded!(named_children_admitted(node, &mut scope_step, &mut frame)?);
                    let mut enclosing_iterable_ranges = Vec::new();
                    if let Some(first_clause) = children
                        .iter()
                        .copied()
                        .find(|child| child.kind() == "for_in_clause")
                    {
                        let mut cursor = first_clause.walk();
                        for iterable in first_clause.children_by_field_name("right", &mut cursor) {
                            if !scope_step() {
                                return Ok(None);
                            }
                            try_push(
                                &mut enclosing_iterable_ranges,
                                (iterable.start_byte(), iterable.end_byte()),
                                &mut frame,
                            )?;
                        }
                    }
                    for clause in children
                        .iter()
                        .copied()
                        .filter(|child| child.kind() == "for_in_clause")
                    {
                        if let Some(target) = clause.child_by_field_name("left") {
                            let mut names = Vec::new();
                            bounded!(collect_binding_targets_fallible(
                                target,
                                source,
                                &mut scope_step,
                                |_, node| try_push(&mut names, node, &mut frame)
                            )?);
                            let names_bytes =
                                brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<
                                    Node<'tree>,
                                >(names.capacity())?;
                            for declaration in names {
                                let name = node_text(declaration, source);
                                if !scope_step() {
                                    return Ok(None);
                                }
                                inventory.bindings.capture_name_guard |=
                                    python_capture_unstable_name(name);
                                if !inventory.bindings.comprehensions.contains_key(name) {
                                    let owned = try_box_str(name, &mut frame)?;
                                    try_insert(
                                        &mut inventory.bindings.comprehensions,
                                        owned,
                                        Vec::new(),
                                        &mut frame,
                                    )?;
                                }
                                let bindings = inventory
                                    .bindings
                                    .comprehensions
                                    .get_mut(name)
                                    .expect("inserted comprehension name");
                                if bindings.last().is_some_and(|previous| {
                                    (previous.start_byte, previous.end_byte) == range
                                }) {
                                    continue;
                                }
                                // Inventory traversal is source-order preorder.
                                debug_assert!(
                                    bindings
                                        .last()
                                        .is_none_or(|previous| previous.start_byte <= range.0)
                                );
                                let mut parent = bindings.len().checked_sub(1);
                                while let Some(index) = parent {
                                    if !scope_step() {
                                        return Ok(None);
                                    }
                                    if bindings[index].end_byte > range.0 {
                                        debug_assert!(bindings[index].end_byte >= range.1);
                                        break;
                                    }
                                    parent = bindings[index].parent;
                                }
                                let mut ranges = Vec::new();
                                brokk_bifrost_core::analyzer::structural::admission::reserve_vec(
                                    &mut ranges,
                                    enclosing_iterable_ranges.len(),
                                    &mut frame,
                                )?;
                                ranges.extend_from_slice(&enclosing_iterable_ranges);
                                try_push(
                                    bindings,
                                    PythonComprehensionBinding {
                                        parent,
                                        start_byte: range.0,
                                        end_byte: range.1,
                                        enclosing_iterable_ranges: ranges,
                                    },
                                    &mut frame,
                                )?;
                            }
                            frame.release(names_bytes);
                        }
                    }
                    let ranges_bytes =
                        brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<(
                            usize,
                            usize,
                        )>(enclosing_iterable_ranges.capacity())?;
                    drop(enclosing_iterable_ranges);
                    frame.release(ranges_bytes);
                    let children_bytes =
                        brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<
                            Node<'tree>,
                        >(children.capacity())?;
                    for child in children.into_iter().rev() {
                        try_push(&mut stack, child, &mut frame)?;
                    }
                    frame.release(children_bytes);
                    continue;
                }
                _ => {}
            }

            bounded!(push_selected_children_admitted(
                &mut stack,
                node,
                &mut scope_step,
                &mut frame,
                |_| true,
                |_| true
            )?);
        }

        // Preserve all real global binding events before pruning semantic
        // locals, including def/class/import declarations that intentionally
        // do not belong to the runtime-callable-value predicate.
        for name in inventory.bindings.local_names.keys() {
            if !scope_step() {
                return Ok(None);
            }
            if inventory.bindings.globals.contains(name.as_ref()) {
                let owned = try_box_str(name, &mut frame)?;
                try_insert_set(
                    &mut inventory.bindings.global_binding_events,
                    owned,
                    &mut frame,
                )?;
            }
        }

        // `global` and `nonlocal` are whole-function directives regardless of
        // source order. Neither declaration may become a semantic local.
        // Capture table backings before retain creates tombstones; reported
        // capacity can decrease even though the allocation remains live.
        let charge = inventory.admitted_retained_bytes()?;
        inventory.locals.retain(|binding| {
            !inventory.bindings.globals.contains(binding.name.as_ref())
                && !inventory.bindings.nonlocals.contains(binding.name.as_ref())
        });
        inventory.bindings.local_names.retain(|name, _| {
            !inventory.bindings.globals.contains(name.as_ref())
                && !inventory.bindings.nonlocals.contains(name.as_ref())
        });
        drop(stack);
        frame.transfer(charge);
        Ok(Some((inventory, charge)))
    }

    fn admitted_retained_bytes(&self) -> Result<usize, MemoryBudgetExceeded> {
        use brokk_bifrost_core::allocation_size::{conservative_heap_bytes, hash_table_heap_bytes};
        use brokk_bifrost_core::analyzer::structural::admission::vec_bytes;
        fn set_bytes(set: &HashSet<Box<str>>) -> usize {
            hash_table_heap_bytes(set.capacity(), std::mem::size_of::<Box<str>>())
                + set
                    .iter()
                    .map(|name| conservative_heap_bytes(name.len()))
                    .sum::<usize>()
        }
        let bindings = &self.bindings;
        let mut bytes = vec_bytes::<Node<'tree>>(self.binding_nodes.capacity())?
            + vec_bytes::<Node<'tree>>(self.binding_write_nodes.capacity())?
            + vec_bytes::<PythonLocalBinding<'tree>>(self.locals.capacity())?
            + self
                .locals
                .iter()
                .map(|binding| conservative_heap_bytes(binding.name.len()))
                .sum::<usize>()
            + set_bytes(&bindings.parameters)
            + set_bytes(&bindings.binding_writes)
            + set_bytes(&bindings.global_binding_events)
            + set_bytes(&bindings.globals)
            + set_bytes(&bindings.nonlocals)
            + hash_table_heap_bytes(
                bindings.local_names.capacity(),
                std::mem::size_of::<(Box<str>, PythonLocalBindingKind)>(),
            )
            + bindings
                .local_names
                .keys()
                .map(|name| conservative_heap_bytes(name.len()))
                .sum::<usize>()
            + hash_table_heap_bytes(
                bindings.comprehensions.capacity(),
                std::mem::size_of::<(Box<str>, Vec<PythonComprehensionBinding>)>(),
            );
        for (name, values) in &bindings.comprehensions {
            bytes += conservative_heap_bytes(name.len())
                + vec_bytes::<PythonComprehensionBinding>(values.capacity())?;
            for value in values {
                bytes += vec_bytes::<(usize, usize)>(value.enclosing_iterable_ranges.capacity())?;
            }
        }
        Ok(bytes)
    }

    /// Whether name normalization or private mangling prevents lexical proof.
    pub fn capture_name_guard(&self) -> bool {
        self.bindings.capture_name_guard
    }

    pub fn into_bindings(self) -> PythonLexicalScopeBindings {
        self.bindings
    }

    pub fn name_resolution_at(
        &self,
        name: &str,
        reference: Node<'_>,
    ) -> PythonLexicalNameResolution {
        self.bindings.name_resolution_at(name, reference)
    }

    pub fn name_resolution_at_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        scope_step: impl FnMut() -> bool,
    ) -> Option<PythonLexicalNameResolution> {
        self.bindings
            .name_resolution_at_bounded(name, reference, scope_step)
    }

    pub(crate) fn comprehension_binds_name_at_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        scope_step: impl FnMut() -> bool,
    ) -> Option<bool> {
        self.bindings
            .comprehension_binds_name_at_bounded(name, reference, scope_step)
    }

    pub fn has_runtime_callable_binding_at(&self, name: &str, reference: Node<'_>) -> bool {
        self.bindings
            .has_runtime_callable_binding_at(name, reference)
    }

    pub fn has_runtime_callable_binding_at_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        scope_step: impl FnMut() -> bool,
    ) -> Option<bool> {
        self.bindings
            .has_runtime_callable_binding_at_bounded(name, reference, scope_step)
    }

    pub fn local_function_declaration(
        &self,
        name: &str,
        reference: Node<'_>,
    ) -> Option<Node<'tree>> {
        self.local_function_declaration_bounded(name, reference, || true)
    }

    pub fn local_function_declaration_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<Node<'tree>> {
        if !self
            .bindings
            .resolves_to_local_function_bounded(name, reference, &mut scope_step)?
        {
            return None;
        }
        for binding in &self.locals {
            if !scope_step() {
                return None;
            }
            if binding.name.as_ref() == name {
                return binding
                    .declaration
                    .parent()
                    .filter(|declaration| declaration.kind() == "function_definition");
            }
        }
        None
    }

    /// A single untouched local class declaration, not an inferred instance
    /// type. Statement ordering/containment is checked at the selected use.
    pub fn local_class_declaration_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<Node<'tree>> {
        if self.name_resolution_at_bounded(name, reference, &mut scope_step)?
            != PythonLexicalNameResolution::Local
            || self.bindings.has_runtime_callable_binding_at_bounded(
                name,
                reference,
                &mut scope_step,
            )?
            || self.bindings.local_names.get(name) != Some(&PythonLocalBindingKind::ClassOnly)
        {
            return None;
        }
        for binding in &self.locals {
            if !scope_step() {
                return None;
            }
            if binding.name.as_ref() == name {
                return binding
                    .declaration
                    .parent()
                    .filter(|node| node.kind() == "class_definition");
            }
        }
        None
    }

    /// The import must be the only binding event, not merely the first
    /// retained token. Competing imports, def/class names and writes collapse
    /// ImportOnly to Other during collection, even when import metadata is absent.
    pub fn unique_import_declaration_bounded(
        &self,
        name: &str,
        reference: Node<'_>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<Option<Node<'tree>>> {
        if self.name_resolution_at_bounded(name, reference, &mut scope_step)?
            != PythonLexicalNameResolution::Local
            || self.bindings.has_runtime_callable_binding_at_bounded(
                name,
                reference,
                &mut scope_step,
            )?
            || self.bindings.local_names.get(name) != Some(&PythonLocalBindingKind::ImportOnly)
        {
            return Some(None);
        }
        for binding in &self.locals {
            if !scope_step() {
                return None;
            }
            if binding.name.as_ref() == name {
                return Some(Some(binding.declaration));
            }
        }
        unreachable!("ImportOnly is constructed with its declaration token")
    }

    /// All binding tokens, including repeated and globally redirected writes.
    /// The native producer attributes these after the whole scope inventory exists.
    pub fn binding_nodes(&self) -> impl Iterator<Item = Node<'tree>> + '_ {
        self.binding_nodes.iter().copied()
    }

    /// Assignment-like binding tokens, including globally redirected writes.
    pub fn binding_write_nodes(&self) -> impl Iterator<Item = Node<'tree>> + '_ {
        self.binding_write_nodes.iter().copied()
    }

    pub fn global_names(&self) -> impl Iterator<Item = &str> {
        self.bindings.globals.iter().map(AsRef::as_ref)
    }

    pub fn nonlocal_names(&self) -> impl Iterator<Item = &str> {
        self.bindings.nonlocals.iter().map(AsRef::as_ref)
    }

    pub fn local_bindings(&self) -> impl Iterator<Item = (&str, Node<'tree>)> + '_ {
        self.locals
            .iter()
            .map(|binding| (binding.name.as_ref(), binding.declaration))
    }

    fn record_local_admitted(
        &mut self,
        name: &str,
        declaration: Node<'tree>,
        admission: &mut dyn StructuralAdmission,
    ) -> Result<(), MemoryBudgetExceeded> {
        if name.is_empty() {
            return Ok(());
        }
        let binding_kind = if is_function_declaration_name(declaration) {
            PythonLocalBindingKind::FunctionOnly
        } else if declaration.parent().is_some_and(|parent| {
            parent.kind() == "class_definition"
                && brokk_bifrost_core::analyzer::tree_walk::is_field_child(
                    parent,
                    declaration,
                    "name",
                )
        }) {
            PythonLocalBindingKind::ClassOnly
        } else {
            PythonLocalBindingKind::Other
        };
        self.record_local_kind_admitted(name, declaration, binding_kind, admission)
    }

    fn record_local_kind_admitted(
        &mut self,
        name: &str,
        declaration: Node<'tree>,
        binding_kind: PythonLocalBindingKind,
        admission: &mut dyn StructuralAdmission,
    ) -> Result<(), MemoryBudgetExceeded> {
        if name.is_empty() {
            return Ok(());
        }
        try_push(&mut self.binding_nodes, declaration, admission)?;
        self.bindings.capture_name_guard |= python_capture_unstable_name(name);
        if let Some(kind) = self.bindings.local_names.get_mut(name) {
            *kind = PythonLocalBindingKind::Other;
        } else {
            let key = try_box_str(name, admission)?;
            try_insert(&mut self.bindings.local_names, key, binding_kind, admission)?;
            let local_name = try_box_str(name, admission)?;
            try_push(
                &mut self.locals,
                PythonLocalBinding {
                    name: local_name,
                    declaration,
                },
                admission,
            )?;
        }
        Ok(())
    }

    fn record_binding_write_admitted(
        &mut self,
        name: &str,
        declaration: Node<'tree>,
        admission: &mut dyn StructuralAdmission,
    ) -> Result<(), MemoryBudgetExceeded> {
        if !name.is_empty() {
            try_push(&mut self.binding_write_nodes, declaration, admission)?;
        }
        if !name.is_empty() && !self.bindings.binding_writes.contains(name) {
            let owned = try_box_str(name, admission)?;
            try_insert_set(&mut self.bindings.binding_writes, owned, admission)?;
        }
        self.record_local_admitted(name, declaration, admission)
    }
}

/// Prove that a selected `global` route has no known binding event in its
/// executing enclosing scopes. Outer locals are unrelated to this namespace;
/// an outer scope declaring the same global can still replace its identity.
/// Class namespaces are not captured: only explicit global events are read.
/// The caller has already selected `global_scope` by lexical precedence.
pub fn python_global_binding_is_untouched_bounded(
    name: &str,
    reference: Node<'_>,
    global_scope: Node<'_>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    assert!(matches!(
        global_scope.kind(),
        "function_definition" | "lambda" | "class_definition"
    ));
    let mut current = Some(global_scope);
    while let Some(scope) = current {
        if !scope_step() {
            return None;
        }
        if matches!(
            scope.kind(),
            "function_definition" | "lambda" | "class_definition"
        ) && scope.child_by_field_name("body").is_some_and(|body| {
            body.start_byte() <= reference.start_byte() && reference.end_byte() <= body.end_byte()
        }) {
            let inventory = if scope.kind() == "class_definition" {
                PythonClassReferenceScope::new_bounded(scope, reference, &mut scope_step)?
                    .collect_bounded(source, &mut scope_step)?
            } else {
                PythonLexicalScopeInventory::collect_bounded(
                    scope,
                    source,
                    std::iter::empty::<String>(),
                    &mut scope_step,
                )?
            };
            if inventory.bindings.has_global_binding_event(name) {
                return Some(false);
            }
        }
        current = scope.parent();
    }
    Some(true)
}

fn is_function_declaration_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "function_definition"
            && brokk_bifrost_core::analyzer::tree_walk::is_field_child(parent, node, "name")
    })
}

/// Collect the binders in one already-selected assignment or loop target.
/// Attribute/subscript operands remain reads, and exhaustion stays explicit.
/// Callers supply the grammar field rather than reconstructing target syntax.
pub fn python_binding_targets_bounded<'tree>(
    target: Node<'tree>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Vec<PythonDirectScopeBinding<'tree>>> {
    let mut bindings = Vec::new();
    collect_binding_targets(target, source, &mut scope_step, |_, declaration| {
        bindings.push(PythonDirectScopeBinding {
            declaration,
            kind: PythonDirectScopeBindingKind::Other,
        });
    })?;
    Some(bindings)
}

/// Find the enclosing binding operation for an already-selected target expression.
pub(crate) fn python_binding_operation_bounded<'tree>(
    mut current: Node<'tree>,
    mut step: impl FnMut() -> bool,
) -> Option<Option<Node<'tree>>> {
    while let Some(parent) = current.parent() {
        if !step() {
            return None;
        }
        match parent.kind() {
            "assignment"
            | "annotated_assignment"
            | "augmented_assignment"
            | "for_statement"
            | "for_in_clause" => {
                return Some(
                    (parent.child_by_field_name("left") == Some(current)).then_some(parent),
                );
            }
            "delete_statement" => return Some(Some(parent)),
            "as_pattern" | "with_item" if parent.child_by_field_name("alias") == Some(current) => {
                return Some(Some(parent));
            }
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "expression_list"
            | "tuple"
            | "list"
            | "parenthesized_expression"
            | "list_splat_pattern"
            | "as_pattern_target" => current = parent,
            _ => return Some(None),
        }
    }
    Some(None)
}

/// Return the bindings introduced directly by `node`.
///
/// Descendant traversal remains the caller's responsibility. This lets the
/// semantic file walk build a module binding inventory without adding a
/// second whole-file scan, while reusing the same structured target handling
/// as function symbol-table discovery.
pub fn python_direct_scope_bindings_bounded<'tree>(
    node: Node<'tree>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Vec<PythonDirectScopeBinding<'tree>>> {
    let mut bindings = Vec::new();
    visit_direct_scope_bindings_bounded(node, source, &mut scope_step, |binding| {
        bindings.push(binding);
    })?;
    Some(bindings)
}

fn visit_direct_scope_bindings_bounded<'tree>(
    node: Node<'tree>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
    mut record: impl FnMut(PythonDirectScopeBinding<'tree>),
) -> Option<()> {
    match node.kind() {
        "function_definition" => {
            if let Some(name) = node.child_by_field_name("name") {
                record(PythonDirectScopeBinding {
                    declaration: name,
                    kind: if is_direct_module_definition_bounded(node, &mut scope_step)? {
                        PythonDirectScopeBindingKind::FunctionDeclaration
                    } else {
                        PythonDirectScopeBindingKind::Other
                    },
                });
            }
        }
        "class_definition" => {
            if let Some(name) = node.child_by_field_name("name") {
                record(PythonDirectScopeBinding {
                    declaration: name,
                    kind: if is_direct_module_definition_bounded(node, &mut scope_step)? {
                        PythonDirectScopeBindingKind::ClassDeclaration
                    } else {
                        PythonDirectScopeBindingKind::Other
                    },
                });
            }
        }
        "import_statement" | "import_from_statement" => {
            let module_level = is_direct_module_definition_bounded(node, &mut scope_step)?;
            collect_import_bindings(node, &mut scope_step, |declaration| {
                record(PythonDirectScopeBinding {
                    declaration,
                    kind: if module_level {
                        PythonDirectScopeBindingKind::Import
                    } else {
                        PythonDirectScopeBindingKind::Other
                    },
                });
            })?;
        }
        "assignment" | "annotated_assignment" | "augmented_assignment" => {
            if let Some(target) = node.child_by_field_name("left") {
                collect_binding_targets(target, source, &mut scope_step, |_, declaration| {
                    record(PythonDirectScopeBinding {
                        declaration,
                        kind: PythonDirectScopeBindingKind::Other,
                    });
                })?;
            }
        }
        "type_alias_statement" => {
            if let Some(declaration) = node
                .child_by_field_name("left")
                .and_then(python_type_alias_binder)
            {
                record(PythonDirectScopeBinding {
                    declaration,
                    kind: PythonDirectScopeBindingKind::Other,
                });
            }
        }
        "named_expression" => {
            if let Some(target) = node.child_by_field_name("name") {
                collect_binding_targets(target, source, &mut scope_step, |_, declaration| {
                    record(PythonDirectScopeBinding {
                        declaration,
                        kind: PythonDirectScopeBindingKind::Other,
                    });
                })?;
            }
        }
        "for_statement" | "async_for_statement" => {
            if let Some(target) = node.child_by_field_name("left") {
                collect_binding_targets(target, source, &mut scope_step, |_, declaration| {
                    record(PythonDirectScopeBinding {
                        declaration,
                        kind: PythonDirectScopeBindingKind::Other,
                    });
                })?;
            }
        }
        "with_statement" => {
            let mut cursor = node.walk();
            for item in node
                .named_children(&mut cursor)
                .filter(|item| item.kind() == "with_item")
            {
                if let Some(alias) = item.child_by_field_name("alias") {
                    collect_binding_targets(alias, source, &mut scope_step, |_, declaration| {
                        record(PythonDirectScopeBinding {
                            declaration,
                            kind: PythonDirectScopeBindingKind::Other,
                        });
                    })?;
                }
            }
        }
        "delete_statement" => {
            let mut cursor = node.walk();
            for _ in node.named_children(&mut cursor) {
                if !scope_step() {
                    return None;
                }
            }
            let mut cursor = node.walk();
            for target in node.named_children(&mut cursor) {
                collect_binding_targets(target, source, &mut scope_step, |_, declaration| {
                    record(PythonDirectScopeBinding {
                        declaration,
                        kind: PythonDirectScopeBindingKind::Other,
                    });
                })?;
            }
        }
        "as_pattern" => {
            if let Some(alias) = node.child_by_field_name("alias") {
                collect_binding_targets(alias, source, &mut scope_step, |_, declaration| {
                    record(PythonDirectScopeBinding {
                        declaration,
                        kind: PythonDirectScopeBindingKind::Other,
                    });
                })?;
            }
        }
        "except_clause" => {
            if let Some(alias) = node.child_by_field_name("alias") {
                collect_binding_targets(alias, source, &mut scope_step, |_, declaration| {
                    record(PythonDirectScopeBinding {
                        declaration,
                        kind: PythonDirectScopeBindingKind::Other,
                    });
                })?;
            }
        }
        "case_clause" => {
            let mut cursor = node.walk();
            for _ in node.named_children(&mut cursor) {
                if !scope_step() {
                    return None;
                }
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "case_pattern" {
                    collect_match_pattern_bindings(
                        child,
                        source,
                        &mut scope_step,
                        |_, declaration| {
                            record(PythonDirectScopeBinding {
                                declaration,
                                kind: PythonDirectScopeBindingKind::Other,
                            });
                        },
                    )?;
                }
            }
        }
        _ => {}
    }
    Some(())
}

/// Whether a module or class execution scope binds `target_name` anywhere in
/// its direct scope. Nested callable and class bodies are separate scopes, but
/// their headers still execute in this scope. A wildcard import keeps the
/// name's runtime identity open even when it does not expose a static binder.
pub fn python_module_or_class_scope_binds_name_bounded(
    scope: Node<'_>,
    target_name: &str,
    source: &str,
    scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    python_scope_binds_name_with_filter_bounded(
        scope,
        target_name,
        source,
        |_| true,
        scope_step,
        &mut NoopStructuralAdmission,
    )
    .expect("unbounded scope walk")
}

pub(crate) fn python_module_or_class_scope_binds_name_admitted(
    scope: Node<'_>,
    target_name: &str,
    source: &str,
    admission: &mut dyn StructuralAdmission,
) -> Result<Option<bool>, MemoryBudgetExceeded> {
    python_scope_binds_name_with_filter_bounded(
        scope,
        target_name,
        source,
        |_| true,
        || true,
        admission,
    )
}

fn python_scope_binds_name_with_filter_bounded<'tree>(
    scope: Node<'tree>,
    target_name: &str,
    source: &str,
    include_binding: impl Fn(Node<'tree>) -> bool,
    mut scope_step: impl FnMut() -> bool,
    admission: &mut dyn StructuralAdmission,
) -> Result<Option<bool>, MemoryBudgetExceeded> {
    use brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame;
    assert!(matches!(scope.kind(), "module" | "class_definition"));
    let body = scope.child_by_field_name("body").unwrap_or(scope);
    let mut frame = AdmissionFrame::new(admission);
    let mut parents = Vec::new();
    let mut walk = body.walk();
    loop {
        let node = walk.node();
        let excluded = parents
            .last()
            .and_then(|parent| executable_scope_excluded_body(*parent))
            == Some(node.id());
        if node.is_named() && !excluded {
            if !scope_step() {
                return Ok(None);
            }
            if node.kind() == "wildcard_import" {
                return Ok(Some(true));
            }
            let mut matched = false;
            if visit_direct_scope_bindings_bounded(node, source, &mut scope_step, |binding| {
                if !matched {
                    matched = include_binding(binding.declaration)
                        && node_text(binding.declaration, source) == target_name;
                }
            })
            .is_none()
            {
                return Ok(None);
            }
            if matched {
                return Ok(Some(true));
            }
            if node.child_count() > 0 {
                try_push(&mut parents, node, &mut frame)?;
                assert!(walk.goto_first_child());
                continue;
            }
        }
        loop {
            if walk.goto_next_sibling() {
                break;
            }
            if !walk.goto_parent() {
                return Ok(Some(false));
            }
            parents.pop();
        }
    }
}

/// Iterate executable-scope children, skipping nested callable and class bodies.
pub fn python_executable_scope_children<'tree>(
    node: Node<'tree>,
) -> impl Iterator<Item = Node<'tree>> {
    let excluded_body = executable_scope_excluded_body(node);
    named_children_iter(node).filter(move |child| Some(child.id()) != excluded_body)
}

fn executable_scope_excluded_body(node: Node<'_>) -> Option<usize> {
    matches!(
        node.kind(),
        "class_definition" | "function_definition" | "lambda"
    )
    .then(|| node.child_by_field_name("body").map(|body| body.id()))
    .flatten()
}

pub fn python_unambiguous_module_class_binding_bounded(
    root: Node<'_>,
    source: &str,
    target_name: &str,
    scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    Some(
        python_unambiguous_module_binding_bounded(root, source, target_name, scope_step)?
            == Some(PythonDirectScopeBindingKind::ClassDeclaration),
    )
}

/// The kind of the module scope's one binding of `target_name`.
///
/// `Some(None)` says the module does not bind the name, binds it more than
/// once, or leaves its identity open through a wildcard import; the name is
/// then not a proven reference to one module-level declaration. `None` says the
/// bounded walk ran out of work.
pub fn python_unambiguous_module_binding_bounded(
    root: Node<'_>,
    source: &str,
    target_name: &str,
    scope_step: impl FnMut() -> bool,
) -> Option<Option<PythonDirectScopeBindingKind>> {
    Some(
        python_unambiguous_module_binding_node_bounded(root, source, target_name, scope_step)?
            .map(|binding| binding.kind),
    )
}

/// The module scope's unique binding event, after the bounded proof completes.
///
/// A returned node identifies the actual binder, not a proven runtime value.
/// `Other` still needs the caller's syntax and visibility checks. Competing
/// events or a later wildcard return `Some(None)`; an interrupted proof returns
/// `None` and must never expose a binder found before the interruption.
pub fn python_unambiguous_module_binding_node_bounded<'tree>(
    root: Node<'tree>,
    source: &str,
    target_name: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Option<PythonDirectScopeBinding<'tree>>> {
    let mut matched = None;
    let mut ambiguous = false;
    python_walk_module_bindings_bounded(
        root,
        source,
        |_| None,
        &mut scope_step,
        |event| match event {
            PythonModuleBindingEvent::Node(node, _)
                if node.kind() == "wildcard_import" && matched.is_some() =>
            {
                ambiguous = true;
                false
            }
            PythonModuleBindingEvent::Binding(binding)
                if node_text(binding.declaration, source) == target_name =>
            {
                if matched.is_some() {
                    ambiguous = true;
                    false
                } else {
                    matched = Some(binding);
                    true
                }
            }
            _ => true,
        },
    )?;
    Some(if ambiguous { None } else { matched })
}

/// Module binding events and whole-file hazards, published only after the
/// bounded walk completes. `None` map entries are ambiguous bindings.
pub struct PythonModuleBindingInventory<'tree> {
    pub bindings: HashMap<String, Option<PythonDirectScopeBinding<'tree>>>,
    pub wildcard: bool,
    pub globals: HashSet<String>,
}

pub fn python_module_binding_inventory_bounded<'tree>(
    root: Node<'tree>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<PythonModuleBindingInventory<'tree>> {
    let mut inventory = PythonModuleBindingInventory {
        bindings: HashMap::default(),
        wildcard: false,
        globals: HashSet::default(),
    };
    // Record each binding's wildcard generation; finalizing once avoids
    // rescanning all previously seen names for every wildcard.
    let mut wildcard_generation = 0usize;
    let mut bindings = HashMap::default();
    python_walk_module_bindings_bounded(root, source, Some, &mut scope_step, |event| {
        match event {
            PythonModuleBindingEvent::Node(node, in_module) => {
                if node.kind() == "wildcard_import" {
                    inventory.wildcard = true;
                    if in_module {
                        wildcard_generation += 1;
                    }
                }
                if node.kind() == "global_statement" {
                    let mut cursor = node.walk();
                    for child in node
                        .named_children(&mut cursor)
                        .filter(|child| child.kind() == "identifier")
                    {
                        inventory
                            .globals
                            .insert(node_text(child, source).to_owned());
                    }
                }
            }
            PythonModuleBindingEvent::Binding(binding) => {
                let name = node_text(binding.declaration, source).to_owned();
                bindings
                    .entry(name)
                    .and_modify(
                        |entry: &mut (Option<PythonDirectScopeBinding<'tree>>, usize)| {
                            entry.0 = None
                        },
                    )
                    .or_insert((Some(binding), wildcard_generation));
            }
        }
        true
    })?;
    inventory.bindings = bindings
        .into_iter()
        .map(|(name, (binding, generation))| {
            (
                name,
                if generation == wildcard_generation {
                    binding
                } else {
                    None
                },
            )
        })
        .collect();
    Some(inventory)
}

enum PythonModuleBindingEvent<'tree> {
    Node(Node<'tree>, bool),
    Binding(PythonDirectScopeBinding<'tree>),
}

// Shared source-order traversal. The original single-name proof excludes nested
// bodies; inventory additionally visits them only for whole-file hazards.
fn python_walk_module_bindings_bounded<'tree>(
    root: Node<'tree>,
    source: &str,
    mut nested_body: impl FnMut(Node<'tree>) -> Option<Node<'tree>>,
    scope_step: &mut impl FnMut() -> bool,
    mut visit: impl FnMut(PythonModuleBindingEvent<'tree>) -> bool,
) -> Option<()> {
    let mut stack = vec![(root, true)];
    while let Some((node, in_module)) = stack.pop() {
        if !scope_step() {
            return None;
        }
        if !visit(PythonModuleBindingEvent::Node(node, in_module)) {
            return Some(());
        }
        if in_module {
            for binding in python_direct_scope_bindings_bounded(node, source, &mut *scope_step)? {
                if !visit(PythonModuleBindingEvent::Binding(binding)) {
                    return Some(());
                }
            }
        }
        let body = (in_module
            && matches!(
                node.kind(),
                "function_definition" | "class_definition" | "lambda"
            ))
        .then(|| node.child_by_field_name("body").map(|child| child.id()))
        .flatten();
        let name = (in_module && matches!(node.kind(), "function_definition" | "class_definition"))
            .then(|| node.child_by_field_name("name").map(|child| child.id()))
            .flatten();
        for child in named_children_bounded(node, &mut *scope_step)?
            .into_iter()
            .rev()
        {
            if Some(child.id()) == name {
                continue;
            }
            if Some(child.id()) == body {
                if let Some(child) = nested_body(child) {
                    stack.push((child, false));
                }
            } else {
                stack.push((child, in_module));
            }
        }
    }
    Some(())
}

fn is_direct_module_definition_bounded(
    node: Node<'_>,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<bool> {
    if !scope_step() {
        return None;
    }
    let Some(mut parent) = node.parent() else {
        return Some(false);
    };
    if parent.kind() == "decorated_definition" {
        if !scope_step() {
            return None;
        }
        let Some(grandparent) = parent.parent() else {
            return Some(false);
        };
        parent = grandparent;
    }
    Some(parent.kind() == "module")
}

fn collect_direct_identifier_names_fallible<E>(
    node: Node<'_>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
    mut record: impl FnMut(&str) -> Result<(), E>,
) -> Result<Option<()>, E> {
    let mut cursor = node.walk();
    for _ in node.named_children(&mut cursor) {
        if !scope_step() {
            return Ok(None);
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "identifier" {
            let name = node_text(child, source);
            if !name.is_empty() {
                record(name)?;
            }
        }
    }
    Ok(Some(()))
}

fn collect_import_bindings<'tree>(
    statement: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
    mut record: impl FnMut(Node<'tree>),
) -> Option<()> {
    collect_import_bindings_fallible(statement, scope_step, |node| {
        record(node);
        Ok::<(), std::convert::Infallible>(())
    })
    .expect("infallible import callback")
}

fn collect_import_bindings_fallible<'tree, E>(
    statement: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
    mut record: impl FnMut(Node<'tree>) -> Result<(), E>,
) -> Result<Option<()>, E> {
    let mut cursor = statement.walk();
    for _ in statement.children_by_field_name("name", &mut cursor) {
        if !scope_step() {
            return Ok(None);
        }
    }
    let mut cursor = statement.walk();
    for imported in statement.children_by_field_name("name", &mut cursor) {
        if let Some(alias) = imported.child_by_field_name("alias") {
            record(alias)?;
            continue;
        }
        let name = imported.child_by_field_name("name").unwrap_or(imported);
        let binding = if statement.kind() == "import_statement" {
            match first_identifier_bounded(name, scope_step) {
                Some(value) => value,
                None => return Ok(None),
            }
        } else {
            match last_identifier_bounded(name, scope_step) {
                Some(value) => value,
                None => return Ok(None),
            }
        };
        if let Some(binding) = binding {
            record(binding)?;
        }
    }
    Ok(Some(()))
}

fn python_type_alias_binder(target: Node<'_>) -> Option<Node<'_>> {
    let target = python_unwrap_type(target);
    let name = if target.kind() == "generic_type" {
        let mut cursor = target.walk();
        target
            .named_children(&mut cursor)
            .find(|child| !child.is_extra())?
    } else {
        target
    };
    matches!(name.kind(), "identifier" | "keyword_identifier").then_some(name)
}

fn first_identifier_bounded<'tree>(
    root: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Option<Node<'tree>>> {
    let mut result = None;
    visit_identifiers_bounded(root, scope_step, |node| {
        result = Some(node);
        false
    })?;
    Some(result)
}

fn last_identifier_bounded<'tree>(
    root: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Option<Node<'tree>>> {
    let mut result = None;
    visit_identifiers_bounded(root, scope_step, |node| {
        result = Some(node);
        true
    })?;
    Some(result)
}

fn visit_identifiers_bounded<'tree>(
    root: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
    mut visit: impl FnMut(Node<'tree>) -> bool,
) -> Option<()> {
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, try_walk_tree_preorder};
    let mut exhausted = false;
    let result: Result<(), std::convert::Infallible> = try_walk_tree_preorder(root, true, |node| {
        if !node.is_named() && node != root {
            return Ok(WalkControl::SkipChildren);
        }
        if !scope_step() {
            exhausted = true;
            return Ok(WalkControl::Break);
        }
        if node.kind() == "identifier" {
            return Ok(if visit(node) {
                WalkControl::SkipChildren
            } else {
                WalkControl::Break
            });
        }
        let mut cursor = node.walk();
        for _ in node.named_children(&mut cursor) {
            if !scope_step() {
                exhausted = true;
                return Ok(WalkControl::Break);
            }
        }
        Ok(WalkControl::Continue)
    });
    result.expect("infallible identifier visitor");
    (!exhausted).then_some(())
}

pub(crate) fn collect_binding_targets<'tree>(
    target: Node<'tree>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
    mut record: impl FnMut(&str, Node<'tree>),
) -> Option<()> {
    collect_binding_targets_fallible(target, source, scope_step, |name, node| {
        record(name, node);
        Ok::<(), std::convert::Infallible>(())
    })
    .expect("infallible binding callback")
}

fn collect_binding_targets_fallible<'tree, E>(
    target: Node<'tree>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
    mut record: impl FnMut(&str, Node<'tree>) -> Result<(), E>,
) -> Result<Option<()>, E> {
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, try_walk_tree_preorder};
    let mut exhausted = false;
    try_walk_tree_preorder(target, true, |node| {
        if !node.is_named() && node != target {
            return Ok(WalkControl::SkipChildren);
        }
        if !scope_step() {
            exhausted = true;
            return Ok(WalkControl::Break);
        }
        match node.kind() {
            "attribute" | "subscript" | "call" => return Ok(WalkControl::SkipChildren),
            "identifier" | "keyword_identifier" => {
                let name = node_text(node, source);
                if !name.is_empty() {
                    record(name, node)?;
                }
                return Ok(WalkControl::SkipChildren);
            }
            _ => {}
        }
        let mut cursor = node.walk();
        let mut children = 0;
        for _ in node.named_children(&mut cursor) {
            if !scope_step() {
                exhausted = true;
                return Ok(WalkControl::Break);
            }
            children += 1;
        }
        if children == 0 && node.kind() == "as_pattern_target" {
            let name = node_text(node, source);
            if !name.is_empty() {
                record(name, node)?;
            }
        }
        Ok(WalkControl::Continue)
    })?;
    Ok((!exhausted).then_some(()))
}

fn collect_match_pattern_bindings<'tree>(
    pattern: Node<'tree>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
    mut record: impl FnMut(&str, Node<'tree>),
) -> Option<()> {
    collect_match_pattern_bindings_fallible(
        pattern,
        source,
        scope_step,
        &mut NoopStructuralAdmission,
        |name, node, _| {
            record(name, node);
            Ok::<(), MemoryBudgetExceeded>(())
        },
    )
    .expect("infallible pattern callback")
}

fn collect_match_pattern_bindings_fallible<'tree, E: From<MemoryBudgetExceeded>>(
    pattern: Node<'tree>,
    source: &str,
    scope_step: &mut impl FnMut() -> bool,
    admission: &mut dyn StructuralAdmission,
    mut record: impl FnMut(&str, Node<'tree>, &mut dyn StructuralAdmission) -> Result<(), E>,
) -> Result<Option<()>, E> {
    use brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame;
    let mut frame = AdmissionFrame::new(admission);
    let mut parents = Vec::new();
    let mut walk = pattern.walk();
    'walk: loop {
        let node = walk.node();
        if !scope_step() {
            return Ok(None);
        }
        let descend = match node.kind() {
            "dotted_name" => {
                let mut cursor = node.walk();
                for _ in node.named_children(&mut cursor) {
                    if !scope_step() {
                        return Ok(None);
                    }
                }
                let mut cursor = node.walk();
                let mut identifiers = node
                    .named_children(&mut cursor)
                    .filter(|child| child.kind() == "identifier");
                if let (Some(binding), None) = (identifiers.next(), identifiers.next()) {
                    let name = node_text(binding, source);
                    if !name.is_empty() {
                        record(name, binding, &mut frame)?;
                    }
                }
                false
            }
            "splat_pattern" => {
                let mut cursor = node.walk();
                for _ in node.named_children(&mut cursor) {
                    if !scope_step() {
                        return Ok(None);
                    }
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "identifier" {
                        let name = node_text(child, source);
                        if !name.is_empty() {
                            record(name, child, &mut frame)?;
                        }
                    }
                }
                false
            }
            "dict_pattern" => {
                let mut cursor = node.walk();
                for _ in node.children_by_field_name("key", &mut cursor) {
                    if !scope_step() {
                        return Ok(None);
                    }
                }
                true
            }
            "as_pattern" => {
                if let Some(alias) = node.child_by_field_name("alias")
                    && collect_binding_targets_fallible(alias, source, scope_step, |name, node| {
                        record(name, node, &mut frame)
                    })?
                    .is_none()
                {
                    return Ok(None);
                }
                true
            }
            "identifier" => {
                // Direct identifiers are match `as` aliases handled by their
                // parent. Keyword names and class heads are likewise skipped.
                false
            }
            kind if is_pattern_literal(kind) => false,
            _ => true,
        };
        if descend {
            let mut cursor = node.walk();
            for _ in node.named_children(&mut cursor) {
                if !scope_step() {
                    return Ok(None);
                }
            }
            if node.kind() == "as_pattern"
                && node.child_by_field_name("alias").is_none()
                && let Some(alias) = node
                    .named_child_count()
                    .checked_sub(1)
                    .and_then(|index| node.named_child(index))
                    .filter(|child| child.kind() == "identifier")
            {
                let name = node_text(alias, source);
                if !name.is_empty() {
                    record(name, alias, &mut frame)?;
                }
            }
            if walk.goto_first_child() {
                loop {
                    let child = walk.node();
                    if child.is_named()
                        && match_pattern_includes_child(node, child, walk.field_name())
                    {
                        try_push(&mut parents, node, &mut frame)?;
                        continue 'walk;
                    }
                    if !walk.goto_next_sibling() {
                        assert!(walk.goto_parent());
                        break;
                    }
                }
            }
        }
        loop {
            let current = walk.node();
            if current.id() == pattern.id() {
                let bytes = brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<
                    Node<'_>,
                >(parents.capacity())?;
                drop(parents);
                frame.release(bytes);
                frame.finish();
                return Ok(Some(()));
            }
            let parent = *parents
                .last()
                .expect("pattern descendant has a tracked parent");
            while walk.goto_next_sibling() {
                let child = walk.node();
                if child.is_named()
                    && match_pattern_includes_child(parent, child, walk.field_name())
                {
                    continue 'walk;
                }
            }
            assert!(walk.goto_parent());
            parents.pop();
        }
    }
}

fn match_pattern_includes_child(parent: Node<'_>, child: Node<'_>, field: Option<&str>) -> bool {
    let excluded = match parent.kind() {
        "class_pattern" => parent
            .named_child(0)
            .filter(|node| node.kind() == "dotted_name"),
        "keyword_pattern" => parent
            .named_child(0)
            .filter(|node| node.kind() == "identifier"),
        "dict_pattern" => return field != Some("key"),
        "as_pattern" => parent.child_by_field_name("alias").or_else(|| {
            parent
                .named_child_count()
                .checked_sub(1)
                .and_then(|index| parent.named_child(index))
                .filter(|node| node.kind() == "identifier")
        }),
        _ => None,
    };
    excluded.is_none_or(|excluded| excluded.id() != child.id())
}

fn push_selected_children_admitted<'tree>(
    stack: &mut Vec<Node<'tree>>,
    node: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    charge: impl Fn(Node<'tree>) -> bool,
    include: impl Fn(Node<'tree>) -> bool,
) -> Result<Option<()>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
    let mut count = 0;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if charge(child) && !scope_step() {
            return Ok(None);
        }
        count += usize::from(include(child));
    }
    brokk_bifrost_core::analyzer::structural::admission::reserve_vec(stack, count, admission)?;
    for index in (0..node.named_child_count()).rev() {
        let child = node.named_child(index).expect("named child exists");
        if include(child) {
            stack.push(child);
        }
    }
    Ok(Some(()))
}

fn named_children_admitted<'tree>(
    node: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
    admission: &mut dyn StructuralAdmission,
) -> Result<Option<Vec<Node<'tree>>>, MemoryBudgetExceeded> {
    let mut children = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !scope_step() {
            return Ok(None);
        }
        try_push(&mut children, child, admission)?;
    }
    Ok(Some(children))
}

fn named_children_bounded<'tree>(
    node: Node<'tree>,
    scope_step: &mut impl FnMut() -> bool,
) -> Option<Vec<Node<'tree>>> {
    let mut cursor = node.walk();
    let mut children = Vec::new();
    push_bounded_nodes(node.named_children(&mut cursor), &mut children, scope_step)
        .then_some(children)
}

/// Whether this syntax node creates a Python comprehension scope.
pub fn is_comprehension(kind: &str) -> bool {
    matches!(
        kind,
        "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression"
    )
}

fn is_pattern_literal(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "concatenated_string"
            | "integer"
            | "float"
            | "complex_pattern"
            | "true"
            | "false"
            | "none"
    )
}

#[cfg(test)]
mod tests {

    #[test]
    fn module_inventory_matches_single_name_proofs_across_wildcards() {
        let source = "before = 1\nfrom p import *\nafter = 2\nfrom q import *\nlast = 3\nlast = 4\nfinal = 5\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let root = tree.root_node();
        let inventory =
            super::python_module_binding_inventory_bounded(root, source, || true).unwrap();
        assert!(inventory.wildcard);
        for name in ["before", "after", "last", "final", "missing"] {
            let expected =
                super::python_unambiguous_module_binding_node_bounded(root, source, name, || true)
                    .unwrap();
            let actual = inventory.bindings.get(name).copied().flatten();
            assert_eq!(
                actual.map(|binding| binding.declaration),
                expected.map(|binding| binding.declaration),
                "{name}"
            );
        }
        assert!(super::python_module_binding_inventory_bounded(root, source, || false).is_none());
    }
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn match_patterns_bind_values_but_not_keys_or_class_heads() {
        let source = "match subject:\n    case {\"key\": [x, *rest], **tail}: pass\n    case Point(a, key=b) as whole: pass\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let mut stack = vec![tree.root_node()];
        let mut names = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "case_clause" {
                let bindings =
                    super::python_direct_scope_bindings_bounded(node, source, || true).unwrap();
                names.extend(bindings.into_iter().map(|binding| {
                    binding
                        .declaration
                        .utf8_text(source.as_bytes())
                        .unwrap()
                        .to_owned()
                }));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        names.sort();
        assert_eq!(names, ["a", "b", "rest", "tail", "whole", "x"]);
    }

    #[test]
    fn admitted_inventory_matches_and_releases_on_refusal() {
        use super::*;
        use brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope;
        struct Owner {
            live: usize,
            peak: usize,
            limit: usize,
        }
        impl StructuralAdmission for Owner {
            fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
                if bytes > self.limit - self.live {
                    return Err(MemoryBudgetExceeded {
                        scope: MemoryBudgetScope::Request,
                        attempted_bytes: bytes,
                        live_bytes: self.live,
                        capacity_bytes: self.limit,
                    });
                }
                self.live += bytes;
                self.peak = self.peak.max(self.live);
                Ok(())
            }
            fn release(&mut self, bytes: usize) {
                self.live -= bytes;
            }
        }
        let source = "def outer(arg):\n    global g\n    import os as alias\n    class Inner: pass\n    def nested():\n        nonlocal arg\n        return arg\n    match arg:\n        case [x, *rest]: pass\n    return [x for x in arg], alias, Inner, g\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let function = tree.root_node().named_child(0).unwrap();
        let normal = PythonLexicalScopeInventory::collect_bounded(
            function,
            source,
            ["arg".to_owned()],
            || true,
        )
        .unwrap();
        let mut owner = Owner {
            live: 0,
            peak: 0,
            limit: usize::MAX,
        };
        let (admitted, charge) = PythonLexicalScopeInventory::collect_bounded_admitted(
            function,
            source,
            ["arg".to_owned()],
            || true,
            &mut owner,
        )
        .unwrap()
        .unwrap();
        for name in [
            "arg", "g", "alias", "Inner", "nested", "x", "rest", "missing",
        ] {
            assert_eq!(
                normal.name_resolution_at(name, function),
                admitted.name_resolution_at(name, function)
            );
        }
        assert_eq!(
            normal
                .binding_nodes()
                .map(|node| node.byte_range())
                .collect::<Vec<_>>(),
            admitted
                .binding_nodes()
                .map(|node| node.byte_range())
                .collect::<Vec<_>>()
        );
        let mut nodes = vec![function];
        let mut nested = None;
        let mut comprehension = None;
        while let Some(node) = nodes.pop() {
            if node.kind() == "function_definition" && node != function {
                nested = Some(node);
            }
            if node.kind() == "list_comprehension" {
                comprehension = Some(node);
            }
            nodes.extend(brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node));
        }
        let comprehension = comprehension.unwrap();
        let reference = comprehension.named_child(0).unwrap();
        assert_eq!(
            admitted.name_resolution_at("x", reference),
            PythonLexicalNameResolution::Local
        );
        assert_eq!(
            normal.name_resolution_at("x", reference),
            admitted.name_resolution_at("x", reference)
        );
        let nested = nested.unwrap();
        let mut nested_owner = Owner {
            live: 0,
            peak: 0,
            limit: usize::MAX,
        };
        let (nested_inventory, nested_charge) =
            PythonLexicalScopeInventory::collect_bounded_admitted(
                nested,
                source,
                std::iter::empty::<String>(),
                || true,
                &mut nested_owner,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            nested_inventory.name_resolution_at("arg", nested),
            PythonLexicalNameResolution::Nonlocal
        );
        drop(nested_inventory);
        nested_owner.release(nested_charge);
        assert_eq!(nested_owner.live, 0);
        let peak = owner.peak;
        drop(admitted);
        owner.release(charge);
        assert_eq!(owner.live, 0);
        for limit in 0..peak {
            let mut owner = Owner {
                live: 0,
                peak: 0,
                limit,
            };
            let result = PythonLexicalScopeInventory::collect_bounded_admitted(
                function,
                source,
                ["arg".to_owned()],
                || true,
                &mut owner,
            );
            assert!(result.is_err(), "limit {limit} peak {peak}");
            assert_eq!(owner.live, 0, "limit {limit}");
        }
        let mut owner = Owner {
            live: 0,
            peak: 0,
            limit: usize::MAX,
        };
        assert_eq!(
            python_name_resolution_at_admitted(
                "arg",
                function.child_by_field_name("body").unwrap(),
                source,
                &mut owner
            )
            .unwrap(),
            python_name_resolution_at("arg", function.child_by_field_name("body").unwrap(), source)
        );
        let visibility_peak = owner.peak;
        assert_eq!(owner.live, 0);
        for limit in 0..visibility_peak {
            let mut owner = Owner {
                live: 0,
                peak: 0,
                limit,
            };
            assert!(
                python_name_resolution_at_admitted(
                    "arg",
                    function.child_by_field_name("body").unwrap(),
                    source,
                    &mut owner
                )
                .is_err()
            );
            assert_eq!(owner.live, 0, "visibility limit {limit}");
        }
        for (name, expected) in [
            ("arg", PythonLexicalNameResolution::Local),
            ("g", PythonLexicalNameResolution::Global),
            ("alias", PythonLexicalNameResolution::Local),
            ("missing", PythonLexicalNameResolution::Unbound),
        ] {
            assert_eq!(normal.name_resolution_at(name, function), expected);
        }
        let mut owner = Owner {
            live: 0,
            peak: 0,
            limit: usize::MAX,
        };
        let mut steps = 0;
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(PythonLexicalScopeInventory::collect_bounded_admitted(
                function,
                source,
                ["arg".to_owned()],
                || {
                    steps += 1;
                    assert!(steps < 12, "test unwind");
                    true
                },
                &mut owner,
            ));
        }));
        assert!(unwind.is_err());
        assert_eq!(owner.live, 0);
    }

    #[test]
    fn lexical_child_stack_admission_refuses_without_leaking() {
        use brokk_bifrost_core::analyzer::structural::admission::{
            AdmissionFrame, StructuralAdmission,
        };
        use brokk_bifrost_core::execution_memory_budget::{
            MemoryBudgetExceeded, MemoryBudgetScope,
        };
        struct Owner {
            live: usize,
            limit: usize,
        }
        impl StructuralAdmission for Owner {
            fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
                if bytes > self.limit - self.live {
                    return Err(MemoryBudgetExceeded {
                        scope: MemoryBudgetScope::Request,
                        attempted_bytes: bytes,
                        live_bytes: self.live,
                        capacity_bytes: self.limit,
                    });
                }
                self.live += bytes;
                Ok(())
            }
            fn release(&mut self, bytes: usize) {
                self.live -= bytes;
            }
        }
        let source = "a = 1\nb = 2\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        for limit in [0, 4096] {
            let mut owner = Owner { live: 0, limit };
            {
                let mut frame = AdmissionFrame::new(&mut owner);
                let mut stack = Vec::new();
                let result = super::push_selected_children_admitted(
                    &mut stack,
                    tree.root_node(),
                    &mut || true,
                    &mut frame,
                    |_| true,
                    |_| true,
                );
                if limit == 0 {
                    assert!(result.is_err());
                } else {
                    assert_eq!(result.unwrap(), Some(()));
                    assert_eq!(stack.len(), 2);
                    assert!(stack[0].start_byte() > stack[1].start_byte());
                }
            }
            assert_eq!(owner.live, 0);
            let result = super::python_module_or_class_scope_binds_name_admitted(
                tree.root_node(),
                "a",
                source,
                &mut owner,
            );
            if limit == 0 {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), Some(true));
            }
            assert_eq!(owner.live, 0);
        }
    }

    #[test]
    fn only_the_first_comprehension_iterable_uses_the_enclosing_scope() {
        let source = "def run(first, second):\n    return [second for first in first for second in second]\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut stack = vec![tree.root_node()];
        let comprehension = loop {
            let node = stack.pop().expect("fixture contains a comprehension");
            if node.kind() == "list_comprehension" {
                break node;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        };
        let mut cursor = comprehension.walk();
        let clauses = comprehension
            .named_children(&mut cursor)
            .filter(|node| node.kind() == "for_in_clause")
            .collect::<Vec<_>>();
        let outer = clauses[0].child_by_field_name("right").unwrap();
        let inner = clauses[1].child_by_field_name("right").unwrap();
        assert!(!super::python_comprehension_binds_name_at(
            "first", outer, source
        ));
        assert!(super::python_comprehension_binds_name_at(
            "second", inner, source
        ));
    }

    #[test]
    #[hardwon(
        "#5044+#5511+#5751: bounded lexical proofs bypassed stops, lazy bindings or competing events"
    )]
    fn bounded_comprehension_lookup_preserves_exhaustion() {
        let source = "def run(xs):\n    class Base:\n        pass\n    def helper():\n        pass\n    class Derived(Base):\n        pass\n    helper()\n    return [target for target in xs]\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let function = tree.root_node().named_child(0).unwrap();
        let inventory = super::PythonLexicalScopeInventory::collect_bounded(
            function,
            source,
            ["xs".to_owned()],
            || true,
        )
        .unwrap();
        let mut stack = vec![function];
        let comprehension = loop {
            let node = stack.pop().expect("fixture contains a comprehension");
            if node.kind() == "list_comprehension" {
                break node;
            }
            stack.extend(brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node));
        };
        let reference = comprehension.named_child(0).unwrap();
        for mut remaining in [0_usize, 1] {
            assert_eq!(
                inventory.name_resolution_at_bounded("target", reference, || {
                    let available = remaining > 0;
                    remaining = remaining.saturating_sub(1);
                    available
                }),
                None
            );
        }
        assert_eq!(
            inventory.name_resolution_at_bounded("target", reference, || true),
            Some(super::PythonLexicalNameResolution::Local)
        );
        let body = function.child_by_field_name("body").unwrap();
        let derived = brokk_bifrost_core::analyzer::tree_walk::named_children_iter(body)
            .find(|node| node.child_by_field_name("superclasses").is_some())
            .unwrap();
        let base_reference = derived
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        let call = brokk_bifrost_core::analyzer::tree_walk::named_children_iter(body)
            .filter(|node| node.kind() == "expression_statement")
            .find_map(|node| node.named_child(0).filter(|node| node.kind() == "call"))
            .unwrap();
        let helper_reference = call.child_by_field_name("function").unwrap();
        // Collection has completed, but every later lookup must still charge
        // retained comprehension facts. One step cannot finish that scan.
        let one_step = || {
            let mut available = true;
            move || std::mem::take(&mut available)
        };
        assert!(
            inventory
                .has_runtime_callable_binding_at_bounded("helper", helper_reference, one_step())
                .is_none()
        );
        assert!(
            inventory
                .local_function_declaration_bounded("helper", helper_reference, one_step())
                .is_none()
        );
        assert!(
            inventory
                .local_class_declaration_bounded("Base", base_reference, one_step())
                .is_none()
        );
        assert_eq!(
            inventory
                .local_function_declaration_bounded("helper", helper_reference, || true)
                .unwrap()
                .kind(),
            "function_definition"
        );
        assert_eq!(
            inventory
                .local_class_declaration_bounded("Base", base_reference, || true)
                .unwrap()
                .kind(),
            "class_definition"
        );
        let bindings = inventory.into_bindings();
        assert_eq!(
            bindings.name_resolution_at_bounded("missing", reference, one_step()),
            None,
            "stopped lookup must not manufacture Unbound"
        );
        assert_eq!(
            bindings.name_resolution_at_bounded("missing", reference, || true),
            Some(super::PythonLexicalNameResolution::Unbound)
        );
        assert_eq!(
            bindings.resolves_to_local_function_bounded("helper", helper_reference, one_step()),
            None
        );
        assert_eq!(
            bindings.resolves_to_local_function_bounded("helper", helper_reference, || true),
            Some(true)
        );
        assert_eq!(
            super::python_comprehension_binds_name_at_bounded(
                "target",
                reference,
                source,
                one_step()
            ),
            None
        );
        assert_eq!(
            super::python_comprehension_binds_name_at_bounded("target", reference, source, || true),
            Some(true)
        );
        let clause = brokk_bifrost_core::analyzer::tree_walk::named_children_iter(comprehension)
            .find(|node| node.kind() == "for_in_clause")
            .unwrap();
        let targets = super::python_binding_targets_bounded(
            clause.child_by_field_name("left").unwrap(),
            source,
            || true,
        )
        .unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(
            Some(targets[0].declaration),
            clause.child_by_field_name("left")
        );

        // An assignment binder is positive evidence only after later events
        // and executable headers have been checked. Body-local writes do not
        // compete, but header walrus writes and later wildcards do.
        use super::PythonDirectScopeBindingKind::{ClassDeclaration, Other};
        for (source, expected_kind) in [
            ("Alias = Base\ntrailing = None\n", Some(Other)),
            ("Alias = Base\nAlias = Other\n", None),
            ("Alias = Base\ndel Alias\n", None),
            ("Alias = Base\nfrom pkg import Target as Alias\n", None),
            ("Alias = Base\nfrom pkg import *\n", None),
            ("from pkg import *\nAlias = Base\n", Some(Other)),
            (
                "Alias = Base\ndef inner():\n    Alias = Other\nclass Container:\n    Alias = Other\n",
                Some(Other),
            ),
            (
                "Alias = Base\ndef inner(value=(Alias := Other)):\n    pass\n",
                None,
            ),
            ("class Alias:\n    pass\n", Some(ClassDeclaration)),
            (
                "from pkg import *\nclass Alias:\n    pass\n",
                Some(ClassDeclaration),
            ),
            ("class Alias:\n    pass\nfrom pkg import *\n", None),
            ("Other = Base\n", None),
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            let root = tree.root_node();
            assert!(!root.has_error(), "{source}");
            let mut steps = 0_usize;
            let binding = super::python_unambiguous_module_binding_node_bounded(
                root,
                source,
                "Alias",
                || {
                    steps += 1;
                    true
                },
            )
            .expect("uninterrupted binding proof completes");
            assert_eq!(
                binding.map(|binding| binding.kind),
                expected_kind,
                "{source}"
            );
            if let Some(binding) = binding {
                assert_eq!(binding.declaration.kind(), "identifier");
                assert_eq!(super::node_text(binding.declaration, source), "Alias");
                let parent = binding.declaration.parent().unwrap();
                let field = if binding.kind == ClassDeclaration {
                    "name"
                } else {
                    "left"
                };
                assert_eq!(parent.child_by_field_name(field), Some(binding.declaration));
                let statement = if binding.kind == ClassDeclaration {
                    parent
                } else {
                    parent.parent().unwrap()
                };
                assert_eq!(statement.parent(), Some(root), "exact module-owned binder");
            }
            assert_eq!(
                super::python_unambiguous_module_binding_bounded(root, source, "Alias", || true),
                Some(expected_kind),
                "kind-only consumers retain the same positive requirement: {source}"
            );
            assert_eq!(
                super::python_unambiguous_module_class_binding_bounded(
                    root,
                    source,
                    "Alias",
                    || true
                ),
                Some(expected_kind == Some(ClassDeclaration))
            );
            for mut remaining in 0..steps {
                assert!(
                    super::python_unambiguous_module_binding_node_bounded(
                        root,
                        source,
                        "Alias",
                        || {
                            let available = remaining > 0;
                            remaining = remaining.saturating_sub(1);
                            available
                        },
                    )
                    .is_none(),
                    "a stopped proof cannot publish its early binder: {source}"
                );
            }
        }

        // The same spelling is an immediate base root and a lazy bound root.
        // Generic hierarchy refusal cannot test this shared binding distinction.
        let source = "import ns_source as ns\nclass Outer:\n    class ns[T: ns.Target]((ns.Target)):\n        pass\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        assert!(!tree.root_node().has_error());
        let outer = brokk_bifrost_core::analyzer::tree_walk::first_named_child_of_kind(
            tree.root_node(),
            "class_definition",
        )
        .unwrap();
        let inner = brokk_bifrost_core::analyzer::tree_walk::first_named_child_of_kind(
            outer.child_by_field_name("body").unwrap(),
            "class_definition",
        )
        .unwrap();
        let base = inner
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        let immediate = crate::syntax::python_static_value_path_bounded(base, || true)
            .unwrap()
            .unwrap()[0];
        let bound =
            brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(
                inner.child_by_field_name("type_parameters").unwrap(),
                "attribute",
            )
            .unwrap()
            .child_by_field_name("object")
            .unwrap();
        for (reference, resolution, binds) in [
            (
                immediate,
                super::PythonLexicalNameResolution::Unbound,
                false,
            ),
            (bound, super::PythonLexicalNameResolution::Local, true),
        ] {
            assert!(
                super::PythonClassReferenceScope::new_bounded(outer, reference, || false).is_none()
            );
            let scope =
                super::PythonClassReferenceScope::new_bounded(outer, reference, || true).unwrap();
            let inventory = scope.collect_bounded(source, || true).unwrap();
            assert_eq!(
                inventory.name_resolution_at_bounded("ns", reference, || true),
                Some(resolution)
            );
            assert_eq!(scope.binds_name_bounded("ns", source, || true), Some(binds));
        }
    }
}
