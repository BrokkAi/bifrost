//! Bounded syntax evidence for Python process-input keyed reads.
//!
//! CPython publishes the process environment as `os.environ` and the launch
//! argument vector as `sys.argv`. Both are module attributes, so the read's
//! identity is the import binder plus the lexical scope, never the spelling of
//! the root name. This module reports what the syntax proves; the reviewed
//! runtime model in `brokk-bifrost-analysis` owns what the read *means*, and
//! the executable semantics own the load it joins.
//!
//! Every pass is iterative and bounded. An exhausted budget reports an
//! incomplete result rather than a clean one.

use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::semantic_diagnostics::contains_node as covers;
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_core::analyzer::work_budget::NodeBudget;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

use crate::bindings::{
    PythonDirectScopeBindingKind, PythonLexicalNameResolution, PythonLexicalScopeInventory,
    PythonNameBindingOwner, python_direct_scope_bindings_bounded, python_executable_scope_children,
    python_name_binding_owner_at, python_name_resolution_at,
};
use crate::imports::python_import_bindings_from_tree;
use crate::structural::python_unwrap_parenthesized;
use crate::syntax::{
    python_binding_operation, python_enclosing_attribute, python_parameter_name,
    python_plain_string_literal,
};

/// The reviewed process-input containers this syntax pass looks for.
///
/// The pair bounds the traversal so an ordinary subscript never becomes a
/// fact. It is not an identity claim: a read is reported only after the import
/// binder proves its root names the standard-library module, and only the
/// activated runtime model decides whether the container is attacker
/// controlled.
const PROCESS_INPUT_CONTAINERS: [(&str, &str); 2] = [("os", "environ"), ("sys", "argv")];

/// A statically nameable Python access key.
///
/// Dynamic and unsupported forms are retained as facts so a caller preserves
/// an incomplete answer instead of silently dropping the access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PythonRuntimeAccessKey {
    /// A plain string-literal subscript, such as `os.environ["HOME"]`.
    Property(String),
    /// A non-negative integer-literal subscript, such as `sys.argv[1]`.
    Index(u128),
    /// The subscript is computed, so the read names no static key.
    Dynamic,
    /// The subscript is a slice, a tuple, or another shape whose value is not
    /// one modeled element.
    Unsupported,
}

/// How the root identifier of one access path resolves at its use site.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PythonRuntimeRootResolution {
    /// The module scope binds the root exactly once, through an import of the
    /// named standard-library module, and no enclosing function rebinds it.
    ImportedModule,
    /// A parameter, local, or other binding covers the root at the use site,
    /// so this occurrence is not the module attribute.
    LexicallyBound,
    /// The binder evidence is insufficient to decide the root.
    Unknown,
}

/// What this module proves about writes to the reviewed container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PythonRuntimeMutationEvidence {
    NoKnownWrite,
    KnownWrite,
    KnownWriteAndUnknownEffects,
    UnknownEffects,
}

/// Whether anything that can run before one read could replace the container
/// or intercept the access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PythonRuntimeAccessorCoverage {
    NoKnownAccessorEffects,
    UnknownAccessorEffects,
}

/// The execution context one read belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PythonRuntimeExecutionContext {
    Module,
    DeferredFunction(Range),
}

/// Why one occurrence of the reviewed path is not a plain keyed read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PythonRuntimeWriteTarget {
    /// The container itself is assigned or deleted (`sys.argv = [...]`).
    Container,
    /// One key of the container is assigned or deleted.
    Key,
    /// The container value reaches a position this pass cannot follow: a
    /// method receiver, a call argument, an alias, or a return.
    ContainerEscape,
    /// The module object itself reaches such a position, so an unseen writer
    /// can replace any of its attributes.
    ModuleEscape,
}

/// One occurrence of a reviewed path that is not a plain keyed read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PythonRuntimeWrite {
    /// The absolute module the import binder proved for the root.
    pub root_name: String,
    /// The reviewed container this write can reach, when the occurrence names
    /// one. A module escape reaches every container of its module.
    pub container: Option<String>,
    pub range: Range,
    pub target: PythonRuntimeWriteTarget,
}

/// One keyed read of a reviewed process-input container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PythonRuntimeRead {
    /// The root identifier as written. Evidence, never an identity claim.
    pub binding_name: String,
    /// The absolute module the import binder proved for the root.
    pub root_name: String,
    pub container: String,
    pub access: PythonRuntimeAccessKey,
    /// The whole subscript expression, where the executable load sits.
    pub range: Range,
    pub root_range: Range,
    /// The `os.environ` attribute node. This is both the container load and
    /// the structural seed an RQL field-access query addresses, because a
    /// Python subscript read is anchored on the base of its access chain.
    pub container_range: Range,
    pub candidate_anchor: Range,
    pub key_range: Range,
    pub lexical_resolution: PythonRuntimeRootResolution,
    pub mutation: PythonRuntimeMutationEvidence,
    pub execution: PythonRuntimeExecutionContext,
    /// Accessor and effect coverage scoped to this read's own execution
    /// context and ordered against it. A call that cannot run before the read
    /// does not poison it.
    pub accessor: PythonRuntimeAccessorCoverage,
}

/// Everything one bounded pass over one Python module proves.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PythonRuntimeReadFacts {
    pub reads: Vec<PythonRuntimeRead>,
    pub writes: Vec<PythonRuntimeWrite>,
    /// Number of AST nodes inspected across the bounded passes.
    pub visited_nodes: usize,
    /// False only when a bounded traversal could not visit the full tree.
    /// Dynamic keys, writes, and unknown effects stay represented in rows.
    pub complete: bool,
}

/// One import binding that covers a byte offset.
struct ModuleBinding {
    local_name: String,
    /// The top-level package the local name binds.
    root_module: String,
    scope_start_byte: usize,
    scope_end_byte: usize,
    function_scoped: bool,
}

/// Report the reviewed process-input keyed reads and the writes that bound
/// their pristine-input claim.
///
/// `max_facts` bounds emitted rows; the derived node bound stops the pass on a
/// tree large enough to make either traversal unbounded.
pub fn extract_python_runtime_reads(
    root: Node<'_>,
    source: &str,
    max_facts: usize,
) -> PythonRuntimeReadFacts {
    // The node bound keeps a large tree with few matching facts from making
    // extraction unbounded.
    let mut budget = NodeBudget::new(max_facts.saturating_mul(64).max(4096));
    let bindings = module_bindings(root, source);
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            break;
        }
        if node.kind() == "attribute"
            && reads.len() + writes.len() < max_facts
            && let Some(path) = reviewed_attribute_path(node, source)
        {
            let resolution = root_resolution(
                path.root,
                &path.root_module,
                &bindings,
                root,
                source,
                &mut budget,
            );
            if resolution == PythonRuntimeRootResolution::ImportedModule {
                classify_container_occurrence(
                    node,
                    &path,
                    source,
                    root,
                    &mut budget,
                    &mut reads,
                    &mut writes,
                );
            }
        }
        if node.kind() == "identifier"
            && writes.len() + reads.len() < max_facts
            && let Some(module) =
                escaping_module_identifier(node, &bindings, root, source, &mut budget)
        {
            writes.push(PythonRuntimeWrite {
                root_name: module,
                container: None,
                range: node_source_range(node),
                target: PythonRuntimeWriteTarget::ModuleEscape,
            });
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    // A write anywhere in this module refutes the pristine-input claim of
    // every read of the same container, wherever the read is written.
    for read in &mut reads {
        let known_write = writes.iter().any(|write| {
            write.root_name == read.root_name
                && write
                    .container
                    .as_ref()
                    .is_none_or(|container| *container == read.container)
        });
        read.mutation = match (known_write, read.accessor) {
            (false, PythonRuntimeAccessorCoverage::NoKnownAccessorEffects) => {
                PythonRuntimeMutationEvidence::NoKnownWrite
            }
            (false, PythonRuntimeAccessorCoverage::UnknownAccessorEffects) => {
                PythonRuntimeMutationEvidence::UnknownEffects
            }
            (true, PythonRuntimeAccessorCoverage::NoKnownAccessorEffects) => {
                PythonRuntimeMutationEvidence::KnownWrite
            }
            (true, PythonRuntimeAccessorCoverage::UnknownAccessorEffects) => {
                PythonRuntimeMutationEvidence::KnownWriteAndUnknownEffects
            }
        };
    }
    reads.sort_by_key(|read| read.range.start_byte);
    writes.sort_by_key(|write| write.range.start_byte);
    PythonRuntimeReadFacts {
        complete: !budget.exhausted() && reads.len() + writes.len() < max_facts,
        visited_nodes: budget.visited(),
        reads,
        writes,
    }
}

/// The structural node that represents one reviewed keyed read.
///
/// A Python subscript expression has no structural fact of its own, so the
/// read is addressed by the base of its access chain: the
/// `<module>.<container>` attribute. This is the same seed the extractor
/// publishes as `candidate_anchor`, so a query and the executable load agree
/// on one identity. A node that is not a reviewed keyed read has no seed.
pub fn python_runtime_keyed_access_seed<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    if node.kind() != "subscript" {
        return None;
    }
    let base = node.child_by_field_name("value")?;
    if base.kind() != "attribute" {
        return None;
    }
    let attribute = base.child_by_field_name("attribute")?;
    let object = base.child_by_field_name("object")?;
    if object.kind() != "identifier" || attribute.kind() != "identifier" {
        return None;
    }
    Some(base)
}

/// One reviewed `<module>.<container>` attribute occurrence.
struct ReviewedPath<'tree> {
    root: Node<'tree>,
    root_module: String,
    container: String,
}

/// Recognize `<identifier>.<container>` for one reviewed pair. Deeper paths
/// (`pkg.os.environ`) have a non-identifier object and are not this module.
fn reviewed_attribute_path<'tree>(node: Node<'tree>, source: &str) -> Option<ReviewedPath<'tree>> {
    let object = node.child_by_field_name("object")?;
    let attribute = node.child_by_field_name("attribute")?;
    if object.kind() != "identifier" || attribute.kind() != "identifier" {
        return None;
    }
    let container = node_text(attribute, source);
    let (root_module, _) = PROCESS_INPUT_CONTAINERS
        .iter()
        .find(|(_, reviewed)| *reviewed == container)?;
    Some(ReviewedPath {
        root: object,
        root_module: (*root_module).to_owned(),
        container: container.to_owned(),
    })
}

/// Decide whether one reviewed container occurrence is a keyed read, a write,
/// or an escape, and record the matching row.
fn classify_container_occurrence<'tree>(
    attribute: Node<'tree>,
    path: &ReviewedPath<'tree>,
    source: &str,
    module_root: Node<'tree>,
    budget: &mut NodeBudget,
    reads: &mut Vec<PythonRuntimeRead>,
    writes: &mut Vec<PythonRuntimeWrite>,
) {
    let write = |target| PythonRuntimeWrite {
        root_name: path.root_module.clone(),
        container: Some(path.container.clone()),
        range: node_source_range(attribute),
        target,
    };
    let Some(parent) = attribute.parent() else {
        writes.push(write(PythonRuntimeWriteTarget::ContainerEscape));
        return;
    };
    if parent.kind() != "subscript"
        || parent
            .child_by_field_name("value")
            .is_none_or(|value| value.id() != attribute.id())
    {
        // Every other position -- a method receiver such as
        // `os.environ.update(...)`, an argument, an alias, an assignment
        // target, a `del` -- can replace or observe the container, so the
        // pristine-input claim of every read of it is refuted.
        writes.push(write(if is_binding_target(attribute) {
            PythonRuntimeWriteTarget::Container
        } else {
            PythonRuntimeWriteTarget::ContainerEscape
        }));
        return;
    }
    if is_binding_target(parent) {
        writes.push(write(PythonRuntimeWriteTarget::Key));
        return;
    }
    let Some(subscript) = parent.child_by_field_name("subscript") else {
        writes.push(write(PythonRuntimeWriteTarget::ContainerEscape));
        return;
    };
    // The grammar repeats the `subscript` field for comma-separated keys;
    // even a trailing comma makes a tuple key rather than a scalar index.
    let mut cursor = parent.walk();
    let access = if parent
        .children(&mut cursor)
        .any(|child| child.kind() == ",")
    {
        PythonRuntimeAccessKey::Unsupported
    } else {
        access_key(subscript, source)
    };
    let read_range = node_source_range(parent);
    let execution = match enclosing_execution_context(attribute) {
        Some(function) => {
            PythonRuntimeExecutionContext::DeferredFunction(node_source_range(function))
        }
        None => PythonRuntimeExecutionContext::Module,
    };
    let accessor = execution_context_accessor_coverage(attribute, module_root, read_range, budget);
    reads.push(PythonRuntimeRead {
        binding_name: node_text(path.root, source).to_owned(),
        root_name: path.root_module.clone(),
        container: path.container.clone(),
        access,
        range: read_range,
        root_range: node_source_range(path.root),
        container_range: node_source_range(attribute),
        candidate_anchor: node_source_range(attribute),
        key_range: node_source_range(subscript),
        lexical_resolution: PythonRuntimeRootResolution::ImportedModule,
        // Replaced by the module-wide join once every write is known.
        mutation: PythonRuntimeMutationEvidence::UnknownEffects,
        execution,
        accessor,
    });
}

/// The static key one subscript names.
fn access_key(subscript: Node<'_>, source: &str) -> PythonRuntimeAccessKey {
    if let Some(literal) = python_plain_string_literal(subscript, source) {
        return PythonRuntimeAccessKey::Property(literal.to_owned());
    }
    match subscript.kind() {
        "integer" => crate::structural::PYTHON_STRUCTURAL_SPEC
            .integer_literal_value(subscript, source)
            .and_then(|value| value.decimal)
            .and_then(|decimal| decimal.parse::<u128>().ok())
            .map_or(PythonRuntimeAccessKey::Unsupported, |index| {
                PythonRuntimeAccessKey::Index(index)
            }),
        "slice" | "tuple" | "list_splat" => PythonRuntimeAccessKey::Unsupported,
        "string" | "concatenated_string" => PythonRuntimeAccessKey::Unsupported,
        _ => PythonRuntimeAccessKey::Dynamic,
    }
}

/// Whether this node is written rather than read: an assignment target, an
/// augmented-assignment target, a `del` operand, or a `for` or `with` target.
///
/// `name += value` first hands the object `name` holds to `value.__radd__`, so
/// it reads the name. An attribute or subscript target is still a write.
fn is_binding_target(node: Node<'_>) -> bool {
    python_binding_operation(node).is_some_and(|operation| {
        node.kind() != "identifier" || operation.kind() != "augmented_assignment"
    })
}

/// Whether this occurrence of a name binds or declares it instead of reading
/// the value it had before. Rebinding an imported module or member name does
/// not replace the module or its member, so it is not a module mutation.
///
/// An augmented assignment still reads its target: `os += repl` evaluates
/// `repl.__radd__(os)`, handing the module object to workspace code.
fn is_name_binding_or_declaration(node: Node<'_>) -> bool {
    if is_augmented_assignment_target(node) {
        return false;
    }
    if is_binding_target(node) {
        return true;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "global_statement" | "nonlocal_statement" => true,
        "function_definition" | "class_definition" => parent
            .child_by_field_name("name")
            .is_some_and(|name| name.id() == node.id()),
        _ => false,
    }
}

/// Whether this node is the direct target of `target += value`.
fn is_augmented_assignment_target(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "augmented_assignment"
            && parent
                .child_by_field_name("left")
                .is_some_and(|left| left.id() == node.id())
    })
}

/// The innermost function or lambda whose body executes this node, or `None`
/// when the node is outside a function or lambda body.
pub(crate) fn enclosing_execution_context<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "function_definition" | "lambda")
            && parent
                .child_by_field_name("body")
                .is_some_and(|body| covers(body, current))
        {
            return Some(parent);
        }
        current = parent;
    }
    None
}

/// Whether anything that can run before `read_range` inside this read's own
/// execution context could replace the container or intercept the access.
///
/// Every call is treated as such a hazard. Python has no syntax that proves a
/// callee cannot reach `os.environ`, so a call the read cannot be ordered
/// after leaves the read typed incomplete rather than clean.
fn execution_context_accessor_coverage(
    attribute: Node<'_>,
    module_root: Node<'_>,
    read_range: Range,
    budget: &mut NodeBudget,
) -> PythonRuntimeAccessorCoverage {
    let scope = enclosing_execution_context(attribute)
        .and_then(|function| function.child_by_field_name("body"))
        .unwrap_or(module_root);
    let mut stack = vec![scope];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            return PythonRuntimeAccessorCoverage::UnknownAccessorEffects;
        }
        if matches!(node.kind(), "function_definition" | "lambda") {
            // A nested body is a separate execution context. Its header still
            // runs here, so only the body is skipped.
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor).filter(|child| {
                Some(child.id()) != node.child_by_field_name("body").map(|body| body.id())
            }));
            continue;
        }
        if node.kind() == "call"
            && python_hazard_can_precede_bounded(node_source_range(node), read_range, node, || {
                budget.visit()
            }) != Some(false)
        {
            return PythonRuntimeAccessorCoverage::UnknownAccessorEffects;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    PythonRuntimeAccessorCoverage::NoKnownAccessorEffects
}

/// Whether `hazard` can execute before a read at `read_range`.
///
/// Source order decides within one straight-line context. A call that ends
/// before the read starts has run before it. A call that encloses the read,
/// such as `os.system(os.environ["K"])`, has not: its callee and arguments are
/// evaluated first, and the call itself runs after the read's value exists.
/// A hazard inside a loop that also contains the read can run before it on a
/// later iteration, so the loop is checked structurally rather than by
/// position alone.
pub(crate) fn python_hazard_can_precede_bounded(
    hazard: Range,
    read_range: Range,
    hazard_node: Node<'_>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    if !scope_step() {
        return None;
    }
    if hazard.end_byte <= read_range.start_byte {
        return Some(true);
    }
    let mut current = hazard_node;
    while let Some(parent) = current.parent() {
        if !scope_step() {
            return None;
        }
        if matches!(parent.kind(), "for_statement" | "while_statement")
            && parent.start_byte() <= read_range.start_byte
            && read_range.end_byte <= parent.end_byte()
        {
            return Some(true);
        }
        current = parent;
    }
    Some(false)
}

/// The module whose object escapes at this identifier, when one does.
///
/// A module object is shared process-wide, so any position other than the
/// object of an attribute access can carry it to a writer this pass cannot
/// see. Its own import statement is the binder, not a use.
fn escaping_module_identifier(
    node: Node<'_>,
    bindings: &[ModuleBinding],
    module_root: Node<'_>,
    source: &str,
    budget: &mut NodeBudget,
) -> Option<String> {
    let name = node_text(node, source);
    let module = binding_root_module(node, name, bindings)?;
    // A parameter or local that happens to spell the module name is not the
    // module object, so it cannot carry it anywhere. The same three facts that
    // decide a read decide this.
    if root_resolution(node, &module, bindings, module_root, source, budget)
        != PythonRuntimeRootResolution::ImportedModule
    {
        return None;
    }
    let parent = node.parent()?;
    if parent.kind() == "attribute"
        && parent
            .child_by_field_name("object")
            .is_some_and(|object| object.id() == node.id())
    {
        return None;
    }
    if matches!(
        parent.kind(),
        "import_statement" | "import_from_statement" | "aliased_import" | "dotted_name"
    ) {
        return None;
    }
    Some(module)
}

/// The top-level module one in-scope import binding gives `name`, when every
/// in-scope binding of the name agrees on it.
fn binding_root_module(
    reference: Node<'_>,
    name: &str,
    bindings: &[ModuleBinding],
) -> Option<String> {
    let offset = reference.start_byte();
    let mut module = None;
    for binding in bindings {
        if binding.local_name != name
            || offset < binding.scope_start_byte
            || offset > binding.scope_end_byte
        {
            continue;
        }
        match &module {
            None => module = Some(binding.root_module.clone()),
            Some(existing) if *existing == binding.root_module => {}
            Some(_) => return None,
        }
    }
    module.filter(|module| {
        PROCESS_INPUT_CONTAINERS
            .iter()
            .any(|(reviewed, _)| reviewed == module)
    })
}

/// Resolve the root identifier of one reviewed path.
///
/// Three independent structured facts have to agree before an occurrence is
/// the module attribute: no enclosing function binds the name, the module
/// scope binds it through imports alone, and every in-scope import binding
/// names the same reviewed package.
fn root_resolution(
    root: Node<'_>,
    expected_module: &str,
    bindings: &[ModuleBinding],
    module_root: Node<'_>,
    source: &str,
    budget: &mut NodeBudget,
) -> PythonRuntimeRootResolution {
    let name = node_text(root, source);
    match python_name_resolution_at(name, root, source) {
        PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal => {
            // A function-scoped import binds the name locally and still names
            // the module. This pass does not carry that proof, so the root
            // stays undecided rather than conclusively excluded.
            return if bindings
                .iter()
                .any(|binding| binding.local_name == name && binding.function_scoped)
            {
                PythonRuntimeRootResolution::Unknown
            } else {
                PythonRuntimeRootResolution::LexicallyBound
            };
        }
        PythonLexicalNameResolution::Global | PythonLexicalNameResolution::Unbound => {}
    }
    match module_scope_binds_name_through_imports(module_root, name, source, budget) {
        Some(true) => {}
        Some(false) => return PythonRuntimeRootResolution::LexicallyBound,
        None => return PythonRuntimeRootResolution::Unknown,
    }
    match binding_root_module(root, name, bindings) {
        Some(module) if module == expected_module => PythonRuntimeRootResolution::ImportedModule,
        Some(_) => PythonRuntimeRootResolution::LexicallyBound,
        None => PythonRuntimeRootResolution::Unknown,
    }
}

/// Whether the module scope binds `name`, and binds it through imports alone.
///
/// `Some(false)` says something other than an import binds the name, so the
/// occurrence is not the module object. `None` says the bounded walk could not
/// decide, which is not an exclusion.
fn module_scope_binds_name_through_imports(
    module_root: Node<'_>,
    name: &str,
    source: &str,
    budget: &mut NodeBudget,
) -> Option<bool> {
    let mut imported = false;
    let mut stack = vec![module_root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            return None;
        }
        if node.kind() == "wildcard_import" {
            return None;
        }
        for binding in python_direct_scope_bindings_bounded(node, source, || budget.visit())? {
            if node_text(binding.declaration, source) != name {
                continue;
            }
            match binding.kind {
                PythonDirectScopeBindingKind::Import => imported = true,
                _ => return Some(false),
            }
        }
        // A nested callable or class body is a separate scope; its header
        // still executes here.
        stack.extend(python_executable_scope_children(node));
    }
    Some(imported)
}

/// The import bindings of this module that can name a reviewed module, with
/// every name the module scope binds more than once removed.
///
/// `import os` and `import os.path` both bind the package `os`, so they agree.
/// A later `os = ...`, a `def os`, or a `from x import os` does not, and the
/// name then names no proven module.
fn module_bindings(root: Node<'_>, source: &str) -> Vec<ModuleBinding> {
    let mut bindings = Vec::new();
    for binding in python_import_bindings_from_tree(root, source) {
        let Some(root_module) = binding.qualified_name.split('.').next() else {
            continue;
        };
        if !PROCESS_INPUT_CONTAINERS
            .iter()
            .any(|(reviewed, _)| *reviewed == root_module)
        {
            continue;
        }
        // A `from os import environ` binds the member, not the module object.
        if binding.qualified_name != root_module && binding.consumed_attributes == 0 {
            continue;
        }
        bindings.push(ModuleBinding {
            local_name: binding.local_name.clone(),
            root_module: root_module.to_owned(),
            scope_start_byte: binding.scope_start_byte,
            scope_end_byte: binding.scope_end_byte,
            function_scoped: binding.is_function_scoped(),
        });
    }
    bindings
}

use brokk_bifrost_core::analyzer::usages::reference_site::node_range as node_source_range;

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    brokk_bifrost_core::analyzer::common::try_node_source_text(node, source)
        .expect("a tree-sitter node range is valid UTF-8 source")
}

/// Why one Python module's member value may not be the module's own at a call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PythonModuleMemberMutation {
    /// A write-shaped target names the member, or names it dynamically.
    Write(Range),
    /// The module object reaches a position this file-local walk cannot
    /// follow, so an unseen writer can replace any of its members.
    Escape(Range),
    /// The bounded walk did not finish, so this file proves nothing.
    Budget,
}

/// What in this file can replace `module.member`, or `None` when nothing can.
///
/// An imported module object is shared process-wide, and Python permits
/// replacing one of its attributes (`os.system = fake`). A reviewed summary
/// describes the standard-library implementation, not a value written over it,
/// so a consumer that closes a call on that summary must first prove no
/// workspace source can perform the replacement. Two evidence families refuse
/// it, and both fail closed:
///
///  1. A write-shaped target -- an assignment, an augmented assignment, or a
///     `del` -- whose attribute access resolves to the module. A statically
///     named attribute, NFKC-normalized as Python normalizes identifiers,
///     refuses that member; `setattr` and every other dynamic form arrives
///     through the escape rule below.
///  2. Any use of a name bound to the module outside its own import statement
///     and its attribute-object position. An alias, a call argument, a return,
///     or a subscript can carry the shared module object to a writer this walk
///     cannot see, so the proof refuses every member instead of following the
///     value. An occurrence in a binding or declaration position is not a read
///     of the module object, so it is not an escape witness. A first member
///     that `types.ModuleType` itself defines (`__dict__`, `__class__`,
///     `__setattr__`, ...) hands out or replaces the namespace, so it is an
///     escape in any position. The builtin `getattr(module, "name")` reads
///     that member like `module.name`; any other `getattr` name is an
///     escape. The builtin `hasattr` only answers a question. A file that
///     spells either name other than as a direct callee, or has a wildcard
///     import, may rebind the builtin, so it gets no exemption. A
///     `sys.modules` read is classified by its structured key, and the module
///     it yields takes these same rules, except that a parenthesized result is
///     never a harmless call receiver; dynamic-key results are possible
///     aliases and use the same alias handling. A name that may be such an alias is read as the module even
///     when an import also binds it. A table write matters only when its
///     stored value is or may be this module. `sys.modules` passed as the
///     mapping of pytest's `MonkeyPatch.setitem`/`delitem` or of
///     `mock.patch.dict` is that table write, delete, or update, as is
///     `mock.patch.dict("sys.modules", ...)`; any other callee receiving it
///     is an escape. A `mock.patch` target naming a `types.ModuleType` member
///     of the module, or of a package that holds it, is an escape too. The
///     exemptions trust that `builtins.getattr` and `builtins.hasattr`
///     themselves are not replaced anywhere in the workspace (#23092).
///
/// The walk classifies the module object itself, never a value read from one
/// of its members: `os.getenv.__globals__` reaches the namespace again, and
/// so does a file that imports only `getenv` (#23090). A file that never binds
/// the module proves the absence vacuously.
///
/// An importer call -- any callee spelled `import_module` or `__import__`, or
/// an import or identifier alias of one -- is a possible binding of the module
/// it can return: a literal name, the top-level package of a literal
/// `__import__` name with an empty fromlist, or any module for a dynamic name.
/// Its result and identifier aliases of it take the rules above. Any other use
/// of an importer function, any string naming one outside a docstring, and
/// any use of a name that may hold `importlib`, `builtins` or `__builtins__`
/// other than an ordinary member read, an identifier alias, a builtin
/// `hasattr`/`getattr` with a literal name, or a pytest
/// `MonkeyPatch.setattr`/`delattr`, is an escape. The walk does not see
/// replaced importers or import hooks, an importer renamed and re-exported by
/// another file, a module object re-exported by another file
/// (`from loader import os`, #23090), helpers like `pkgutil.resolve_name`, a
/// module reached through another object's attribute (#23090), or `exec` and
/// `eval` (#22765). The walk is iterative and bounded; exhausting the bound
/// refuses every member.
pub fn python_module_member_mutation(
    root: Node<'_>,
    source: &str,
    source_module: &str,
    module: &str,
    member: &str,
    max_nodes: usize,
) -> Option<PythonModuleMemberMutation> {
    walk_module_mutations(
        root,
        source,
        source_module,
        module,
        max_nodes,
        &mut |finding| match finding {
            ModuleMutationFinding::Write(written, range) if written == member => {
                Some(PythonModuleMemberMutation::Write(range))
            }
            ModuleMutationFinding::Write(..) => None,
            ModuleMutationFinding::Escape(range) => Some(PythonModuleMemberMutation::Escape(range)),
        },
    )
    .err()
}

/// Everything in one file that can replace a member of `module`, for every
/// member at once. `named` holds the members a write-shaped target names, in
/// the part of the file the walk covered; `end` is the walk's stop: an escape
/// (every member), the node budget (no member is proved), or `None` when the
/// file was walked to its end.
///
/// For any member this answers exactly as [`python_module_member_mutation`]:
/// the walk, its budget and its escapes do not depend on the member, which
/// decides only whether a named write matches. So the member is a write when
/// `named` holds it, and otherwise the file's `end` is its answer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PythonModuleMutationFacts {
    pub named: HashSet<String>,
    pub end: Option<PythonModuleMemberMutation>,
}

/// What one complete walk of a file proves about every other module.
///
/// An import can bind a module or a dotted prefix of it, or expose its
/// namespace through a ModuleType member. Include the namespace owner in
/// `bound`. Relative namespace imports escape every walk, so yield no reach.
/// Other findings start at a `mock.patch` target naming a member or at a
/// use of the `sys.modules` table. A file with a table use gets no
/// reach, because the walk has to judge the table's keys for each module. In
/// any other file the walk visits the same nodes whatever the module is, so
/// `visited` is what its budget must admit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PythonModuleMutationReach {
    bound: HashSet<String>,
    patched: HashSet<String>,
    visited: usize,
}

impl PythonModuleMutationReach {
    /// Whether a walk for `module` under `max_nodes` would reach the file's end
    /// and find nothing.
    pub fn excludes(&self, module: &str, max_nodes: usize) -> bool {
        self.visited <= max_nodes
            && !self
                .bound
                .iter()
                .any(|bound| import_reaches_module(bound, module))
            && !self
                .patched
                .iter()
                .any(|target| patched_effect(target, module).is_some())
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for PythonModuleMutationReach {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::domain_memo::hash_table_allocation_bytes;
        std::mem::size_of::<Self>()
            + [&self.bound, &self.patched]
                .into_iter()
                .map(|names| {
                    hash_table_allocation_bytes(names.capacity(), std::mem::size_of::<String>())
                        + names
                            .iter()
                            .map(|name| allocation_size(name.capacity()))
                            .sum::<usize>()
                })
                .sum::<usize>()
    }
}

pub fn python_module_mutation_facts(
    root: Node<'_>,
    source: &str,
    source_module: &str,
    module: &str,
    max_nodes: usize,
) -> PythonModuleMutationFacts {
    module_mutation_facts(root, source, source_module, module, max_nodes).0
}

/// [`python_module_mutation_facts`], with the file's reach when the walk
/// reached the file's end and the file does not use the `sys.modules` table.
pub fn python_module_mutation_facts_with_reach(
    root: Node<'_>,
    source: &str,
    source_module: &str,
    module: &str,
    max_nodes: usize,
) -> (PythonModuleMutationFacts, Option<PythonModuleMutationReach>) {
    let (facts, walk) = module_mutation_facts(root, source, source_module, module, max_nodes);
    let reach = walk.filter(|walk| !walk.unrestricted_reach).map(|walk| {
        let mut bound = walk.imports.bound;
        for binding in &walk.bindings {
            bound.insert(module_import_binding_name(binding).to_owned());
            if let Some(NamespaceOwner::Absolute(owner)) = namespace_import_owner(binding) {
                bound.insert(owner.into_owned());
            }
        }
        PythonModuleMutationReach {
            bound,
            patched: walk.patched.into_iter().map(str::to_owned).collect(),
            visited: walk.visited,
        }
    });
    (facts, reach)
}

/// The facts, and the walk behind them if it reached the file's end.
fn module_mutation_facts<'source>(
    root: Node<'_>,
    source: &'source str,
    source_module: &str,
    module: &str,
    max_nodes: usize,
) -> (
    PythonModuleMutationFacts,
    Option<CompletedModuleWalk<'source>>,
) {
    let mut named = HashSet::default();
    let walked = walk_module_mutations(
        root,
        source,
        source_module,
        module,
        max_nodes,
        &mut |finding| match finding {
            ModuleMutationFinding::Write(member, _) => {
                named.insert(member);
                None
            }
            ModuleMutationFinding::Escape(range) => Some(PythonModuleMemberMutation::Escape(range)),
        },
    );
    let (end, walk) = match walked {
        Ok(walk) => (None, Some(walk)),
        Err(end) => (Some(end), None),
    };
    (PythonModuleMutationFacts { named, end }, walk)
}

/// What a walk that reached the file's end saw of every module.
struct CompletedModuleWalk<'source> {
    imports: ImportResults,
    bindings: Vec<crate::imports::PythonImportBinding>,
    /// Every `mock.patch` string target.
    patched: Vec<&'source str>,
    unrestricted_reach: bool,
    visited: usize,
}

/// One replacement the walk found: a write-shaped target naming a member of the
/// module, or the module object reaching a position the walk cannot follow.
enum ModuleMutationFinding {
    Write(String, Range),
    Escape(Range),
}

/// The walk behind both questions. `on_finding` returns the stop to end the
/// walk with, or `None` to keep walking; the walk itself never looks at a
/// member. A stopped walk is an error.
fn walk_module_mutations<'source>(
    root: Node<'_>,
    source: &'source str,
    source_module: &str,
    module: &str,
    max_nodes: usize,
    on_finding: &mut dyn FnMut(ModuleMutationFinding) -> Option<PythonModuleMemberMutation>,
) -> Result<CompletedModuleWalk<'source>, PythonModuleMemberMutation> {
    let mut budget = NodeBudget::new(max_nodes);
    let bindings = python_import_bindings_from_tree(root, source);
    let Some((facts, imports)) =
        python_sys_modules_aliases(root, source, source_module, module, &bindings, &mut budget)
    else {
        return Err(PythonModuleMemberMutation::Budget);
    };
    let table_aliases = &facts.aliases;
    let shadowed = |name: &str| facts.rebound_reflection_builtins.contains(name);
    let mut locals: HashMap<&str, Vec<_>> = HashMap::default();
    let mut namespace_escapes = HashSet::new();
    for binding in &bindings {
        if let Some(owner) = namespace_import_owner(binding)
            && match owner {
                NamespaceOwner::Relative => true,
                NamespaceOwner::Absolute(name) => import_reaches_module(&name, module),
            }
        {
            namespace_escapes.insert(binding.start_byte);
        }
        if import_reaches_module(module_import_binding_name(binding), module) {
            locals
                .entry(binding.local_name.as_str())
                .or_default()
                .push(binding);
        }
    }
    let mut patched = Vec::new();
    let mut unrestricted_reach = false;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            return Err(PythonModuleMemberMutation::Budget);
        }
        if imports.escapes.contains(&node.id())
            && let Some(stop) = on_finding(ModuleMutationFinding::Escape(node_source_range(node)))
        {
            return Err(stop);
        }
        let candidates = match node.kind() {
            "call" => imports.calls.get(&node.id()),
            "identifier" if !imports.aliases.is_empty() && importer_reference(node) => {
                imports.aliases.get(normalized_name(node, source).as_ref())
            }
            _ => None,
        };
        if let Some(candidates) = candidates
            && !tracked_module_read(node, &|target| {
                imports
                    .aliases
                    .contains_key(normalized_name(target, source).as_ref())
            })
        {
            // A dynamic result may be the module or any package above it.
            for end in module
                .match_indices('.')
                .map(|(end, _)| end)
                .chain([module.len()])
            {
                let prefix = &module[..end];
                if candidates
                    .iter()
                    .any(|candidate| candidate.as_deref().is_none_or(|name| name == prefix))
                    && let Some(finding) = module_binding_use(
                        node,
                        source,
                        &bindings,
                        table_aliases,
                        module,
                        Some(prefix),
                        &shadowed,
                    )
                    && let Some(stop) = on_finding(finding)
                {
                    return Err(stop);
                }
            }
        }
        if matches!(node.kind(), "import_from_statement" | "import_statement")
            && (namespace_escapes.contains(&node.start_byte())
                || imports.namespace_imports.contains(&node.start_byte()))
            && let Some(stop) = on_finding(ModuleMutationFinding::Escape(node_source_range(node)))
        {
            return Err(stop);
        }
        if node.kind() == "call"
            && let Some(target) = python_mock_patch_target(node, source, &bindings)
        {
            patched.push(target);
            if let Some(effect) = patched_effect(target, module)
                && let Some(stop) = on_finding(match effect {
                    PatchedEffect::Namespace => {
                        ModuleMutationFinding::Escape(node_source_range(node))
                    }
                    PatchedEffect::Member(member) => {
                        ModuleMutationFinding::Write(member.to_owned(), node_source_range(node))
                    }
                })
            {
                return Err(stop);
            }
        }
        // `mock.patch.dict` resolves a dotted string target by import, so
        // `"sys.modules"` names the table without an attribute node to find.
        if node.kind() == "call"
            && python_test_helper_call(node, source, &bindings)
                == Some(PythonTestHelperCall::MockPatchDict)
            && let Some(target) = python_mock_patch_dict_target(node, source)
            && python_plain_string_literal(target, source) == Some("sys.modules")
        {
            unrestricted_reach = true;
            let proof = PythonSysModulesProofContext {
                source,
                source_module,
                module,
                bindings: &bindings,
                facts: &facts,
            };
            if python_mock_patch_dict_values(node, &proof, &mut budget)
                != PythonSysModulesStoredValue::Unrelated
            {
                return Err(PythonModuleMemberMutation::Escape(node_source_range(
                    target,
                )));
            }
        }
        if node.kind() == "identifier" {
            let name = node_text(node, source);
            if let Some(table) = python_sys_modules_table(node, source) {
                if python_is_sys_modules_table(table, source, &bindings) {
                    match python_sys_modules_lookup(
                        table,
                        source,
                        source_module,
                        module,
                        &bindings,
                        &facts,
                        &mut budget,
                    ) {
                        PythonSysModulesLookup::Unrelated => {}
                        PythonSysModulesLookup::Escape(range) => {
                            return Err(PythonModuleMemberMutation::Escape(range));
                        }
                        PythonSysModulesLookup::Target(read) => {
                            if let Some(finding) =
                                python_sys_modules_read_use(read, source, table_aliases, &shadowed)
                                && let Some(stop) = on_finding(finding)
                            {
                                return Err(stop);
                            }
                        }
                    }
                } else {
                    return Err(PythonModuleMemberMutation::Escape(node_source_range(node)));
                }
            }
            // Attribute-name identifiers are members, not references to a
            // lexical import binding with the same spelling.
            if node.parent().is_some_and(|parent| {
                parent.kind() == "attribute"
                    && parent
                        .child_by_field_name("attribute")
                        .is_some_and(|attribute| attribute.id() == node.id())
            }) {
                unrestricted_reach |= name == "modules";
                continue;
            }
            let table_alias = table_aliases.contains(name);
            let owner = locals
                .get(name)
                .map(|_| python_name_binding_owner_at(name, node, source));
            let matching_bindings =
                locals
                    .get(name)
                    .into_iter()
                    .flatten()
                    .filter(|binding| match &owner {
                        Some(PythonNameBindingOwner::Module) => true,
                        Some(PythonNameBindingOwner::Function { function, .. }) => {
                            import_binding_owned_by(binding, *function)
                        }
                        Some(PythonNameBindingOwner::Comprehension) | None => false,
                    });
            let import_use = matching_bindings.clone().next().is_some();
            let ordinary_use = if table_alias {
                !python_module_table_alias_binding_use(node, source, table_aliases)
            } else {
                !module.contains('.') && import_use
            };
            if ordinary_use
                && let Some(finding) = module_binding_use(
                    node,
                    source,
                    &bindings,
                    table_aliases,
                    module,
                    None,
                    &shadowed,
                )
                && let Some(stop) = on_finding(finding)
            {
                return Err(stop);
            }
            if module.contains('.') && import_use {
                for binding in matching_bindings {
                    if let Some(finding) = module_binding_use(
                        node,
                        source,
                        &bindings,
                        table_aliases,
                        module,
                        Some(module_import_binding_name(binding)),
                        &shadowed,
                    ) && let Some(stop) = on_finding(finding)
                    {
                        return Err(stop);
                    }
                }
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    let unrestricted_imports =
        imports.dynamic || !imports.escapes.is_empty() || !imports.namespace_imports.is_empty();
    Ok(CompletedModuleWalk {
        imports,
        bindings,
        patched,
        unrestricted_reach: unrestricted_reach || unrestricted_imports,
        visited: budget.visited(),
    })
}

enum NamespaceOwner<'a> {
    Relative,
    Absolute(std::borrow::Cow<'a, str>),
}

/// A structured FromImport leaf joins its module and single member with
/// a dot. Splitting the last dot also conservatively treats an aliased
/// dotted import like `import a.__dict__ as d` as a namespace import. An
/// unaliased `import a.b.__dir__` binds only the root module `a`, which the
/// walk tracks as an ordinary import.
fn namespace_import_owner(
    binding: &crate::imports::PythonImportBinding,
) -> Option<NamespaceOwner<'_>> {
    use brokk_bifrost_core::text_utils::nfkc_normalize;

    if binding.consumed_attributes > 0 {
        return None;
    }
    let (owner, member) = binding.qualified_name.rsplit_once('.')?;
    if !module_type_member(&nfkc_normalize(member)) {
        return None;
    }
    Some(if owner.starts_with('.') {
        NamespaceOwner::Relative
    } else {
        NamespaceOwner::Absolute(nfkc_normalize(owner))
    })
}

/// Whether a name an import binds is `module` or a dotted prefix of it.
fn import_reaches_module(bound: &str, module: &str) -> bool {
    module
        .strip_prefix(bound)
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('.'))
}

/// What a dotted `mock.patch` target replaces for `module`.
enum PatchedEffect<'target> {
    /// A [`module_type_member`] of the module or of a package that holds it,
    /// such as `os.__class__` for `os.path`, which replaces how every member
    /// is found.
    Namespace,
    /// The named member of `module`.
    Member(&'target str),
}

fn patched_effect<'target>(target: &'target str, module: &str) -> Option<PatchedEffect<'target>> {
    let packages = module
        .match_indices('.')
        .map(|(end, _)| &module[..end])
        .chain(std::iter::once(module));
    for package in packages {
        if target
            .strip_prefix(package)
            .and_then(|rest| rest.strip_prefix('.'))
            .and_then(|rest| rest.split('.').next())
            .is_some_and(module_type_member)
        {
            return Some(PatchedEffect::Namespace);
        }
    }
    target
        .strip_prefix(module)?
        .strip_prefix('.')
        .map(PatchedEffect::Member)
}

enum PythonSysModulesLookup<'tree> {
    Unrelated,
    Target(Node<'tree>),
    Escape(Range),
}

/// Return the `sys.modules` attribute when an identifier is its object.
fn python_sys_modules_table<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    python_enclosing_attribute(node).filter(|table| {
        table
            .child_by_field_name("attribute")
            .is_some_and(|attribute| node_text(attribute, source) == "modules")
    })
}

/// Whether the object of a `modules` attribute is the imported `sys` module,
/// parenthesized or not.
fn python_is_sys_modules_table(
    table: Node<'_>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
) -> bool {
    table
        .child_by_field_name("object")
        .and_then(|object| {
            python_imported_path(python_unwrap_parenthesized(object), source, bindings)
        })
        .is_some_and(|path| path == ["sys"])
}

fn python_sys_modules_read_table<'tree>(read: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if read.kind() == "subscript" {
        let table = read.child_by_field_name("value")?;
        return (table.kind() == "attribute"
            && table
                .child_by_field_name("attribute")
                .is_some_and(|attribute| node_text(attribute, source) == "modules"))
        .then_some(table);
    }
    if read.kind() == "call" {
        let function = read.child_by_field_name("function")?;
        if function.kind() != "attribute"
            || function
                .child_by_field_name("attribute")
                .is_none_or(|attribute| {
                    !matches!(node_text(attribute, source), "get" | "pop" | "setdefault")
                })
        {
            return None;
        }
        let table = function.child_by_field_name("object")?;
        return (table.kind() == "attribute"
            && table
                .child_by_field_name("attribute")
                .is_some_and(|attribute| node_text(attribute, source) == "modules"))
        .then_some(table);
    }
    None
}

fn python_sys_modules_lookup<'tree>(
    table: Node<'tree>,
    source: &str,
    source_module: &str,
    module: &str,
    bindings: &[crate::imports::PythonImportBinding],
    facts: &PythonSysModulesFacts<'tree>,
    budget: &mut NodeBudget,
) -> PythonSysModulesLookup<'tree> {
    // The registry maps names to module objects; changing one entry does not
    // mutate the referenced module's globals. Only storing or producing this
    // queried module as a value can create another write-through alias.
    let escaped = || PythonSysModulesLookup::Escape(node_source_range(table));
    if !python_is_sys_modules_table(table, source, bindings) {
        return escaped();
    }
    let Some(parent) = table.parent() else {
        return escaped();
    };
    let proof = PythonSysModulesProofContext {
        source,
        source_module,
        module,
        bindings,
        facts,
    };
    if parent.kind() == "subscript"
        && parent
            .child_by_field_name("value")
            .is_some_and(|value| value.id() == table.id())
    {
        if is_binding_target(parent) {
            if python_binding_operation(parent)
                .is_some_and(|operation| operation.kind() == "delete_statement")
            {
                return PythonSysModulesLookup::Unrelated;
            }
            let Some(value) = parent
                .parent()
                .filter(|assignment| assignment.kind() == "assignment")
                .and_then(|assignment| assignment.child_by_field_name("right"))
            else {
                return escaped();
            };
            return match python_sys_modules_stored_value(
                value,
                &proof,
                budget,
                &mut HashSet::default(),
            ) {
                PythonSysModulesStoredValue::Unrelated => PythonSysModulesLookup::Unrelated,
                PythonSysModulesStoredValue::Target | PythonSysModulesStoredValue::Unknown => {
                    escaped()
                }
            };
        }
        return python_sys_modules_read_identity(
            parent.child_by_field_name("subscript"),
            parent,
            &proof,
            budget,
        );
    }
    if parent.kind() == "attribute"
        && parent
            .child_by_field_name("object")
            .is_some_and(|object| object.id() == table.id())
    {
        let Some(call) = parent.parent().filter(|call| {
            call.kind() == "call"
                && call
                    .child_by_field_name("function")
                    .is_some_and(|function| function.id() == parent.id())
        }) else {
            return escaped();
        };
        let method = parent
            .child_by_field_name("attribute")
            .map(|attribute| node_text(attribute, source));
        match method {
            Some("get" | "pop") => {
                let args = python_sys_modules_arguments(call);
                return python_sys_modules_read_identity(
                    args.first().copied(),
                    call,
                    &proof,
                    budget,
                );
            }
            Some("setdefault") => {
                let args = python_sys_modules_arguments(call);
                let default = args
                    .get(1)
                    .copied()
                    .or_else(|| python_sys_modules_keyword_argument(call, source, "default"));
                if let Some(default) = default
                    && python_sys_modules_stored_value(
                        default,
                        &proof,
                        budget,
                        &mut HashSet::default(),
                    ) != PythonSysModulesStoredValue::Unrelated
                {
                    return escaped();
                }
                return python_sys_modules_read_identity(
                    args.first().copied(),
                    call,
                    &proof,
                    budget,
                );
            }
            Some("update") => {
                let Some(arguments) = call.child_by_field_name("arguments") else {
                    return escaped();
                };
                let mut cursor = arguments.walk();
                for argument in arguments.named_children(&mut cursor) {
                    if python_sys_modules_update_argument(argument, &proof, budget)
                        != PythonSysModulesStoredValue::Unrelated
                    {
                        return escaped();
                    }
                }
                return PythonSysModulesLookup::Unrelated;
            }
            Some("clear" | "keys") => return PythonSysModulesLookup::Unrelated,
            _ => return escaped(),
        }
    }
    // A test helper that edits the mapping it receives is the matching table
    // operation; every other callee may keep or mutate the table.
    let argument_list = if parent.kind() == "keyword_argument" {
        parent.parent()
    } else {
        Some(parent)
    };
    if let Some(call) = argument_list
        .filter(|arguments| arguments.kind() == "argument_list")
        .and_then(|arguments| arguments.parent())
        .filter(|call| {
            python_test_helper_call(*call, source, bindings)
                == Some(PythonTestHelperCall::MockPatchDict)
        })
        && python_mock_patch_dict_target(call, source)
            .is_some_and(|target| target.id() == table.id())
    {
        return match python_mock_patch_dict_values(call, &proof, budget) {
            PythonSysModulesStoredValue::Unrelated => PythonSysModulesLookup::Unrelated,
            PythonSysModulesStoredValue::Target | PythonSysModulesStoredValue::Unknown => escaped(),
        };
    }
    if parent.kind() == "argument_list"
        && let Some(call) = parent.parent().filter(|call| call.kind() == "call")
        && python_sys_modules_arguments(call)
            .first()
            .is_some_and(|first| first.id() == table.id())
    {
        match python_test_helper_call(call, source, bindings) {
            Some(PythonTestHelperCall::MonkeyPatchSetItem(receiver))
                if python_monkeypatch_receiver(receiver, &proof) =>
            {
                let value = python_sys_modules_arguments(call)
                    .get(2)
                    .copied()
                    .or_else(|| python_sys_modules_keyword_argument(call, source, "value"));
                return match value.map(|value| {
                    python_sys_modules_stored_value(value, &proof, budget, &mut HashSet::default())
                }) {
                    Some(PythonSysModulesStoredValue::Unrelated) => {
                        PythonSysModulesLookup::Unrelated
                    }
                    _ => escaped(),
                };
            }
            Some(PythonTestHelperCall::MonkeyPatchDelItem(receiver))
                if python_monkeypatch_receiver(receiver, &proof) =>
            {
                return PythonSysModulesLookup::Unrelated;
            }
            _ => {}
        }
    }
    escaped()
}

/// The mapping `mock.patch.dict` edits: its first positional argument, or its
/// `in_dict=` keyword.
fn python_mock_patch_dict_target<'tree>(call: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    match python_sys_modules_arguments(call).first() {
        Some(first) if first.kind() == "list_splat" => None,
        Some(first) => Some(*first),
        None => python_sys_modules_keyword_argument(call, source, "in_dict"),
    }
}

/// What `mock.patch.dict` stores into the mapping it edits, judged as a
/// `dict.update`: `clear=` stores nothing, `values=` and the second positional
/// argument are mappings, and other keywords are entries.
fn python_mock_patch_dict_values<'tree>(
    call: Node<'tree>,
    proof: &PythonSysModulesProofContext<'_, 'tree>,
    budget: &mut NodeBudget,
) -> PythonSysModulesStoredValue {
    let source = proof.source;
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return PythonSysModulesStoredValue::Unknown;
    };
    let target = python_sys_modules_arguments(call).first().map(Node::id);
    let mut cursor = arguments.walk();
    for argument in arguments.named_children(&mut cursor) {
        let keyword = (argument.kind() == "keyword_argument")
            .then(|| argument.child_by_field_name("name"))
            .flatten()
            .map(|name| node_text(name, source));
        let identity = if Some(argument.id()) == target
            || matches!(keyword, Some("in_dict" | "clear"))
        {
            PythonSysModulesStoredValue::Unrelated
        } else if keyword == Some("values") {
            argument
                .child_by_field_name("value")
                .map(|value| {
                    python_sys_modules_update_values(value, proof, budget, &mut HashSet::default())
                })
                .unwrap_or(PythonSysModulesStoredValue::Unknown)
        } else {
            python_sys_modules_update_argument(argument, proof, budget)
        };
        if identity != PythonSysModulesStoredValue::Unrelated {
            return identity;
        }
    }
    PythonSysModulesStoredValue::Unrelated
}

/// One argument of a `dict.update`-shaped call: a keyword stores its value
/// under its name, and a positional argument supplies a mapping of entries.
fn python_sys_modules_update_argument<'tree>(
    argument: Node<'tree>,
    proof: &PythonSysModulesProofContext<'_, 'tree>,
    budget: &mut NodeBudget,
) -> PythonSysModulesStoredValue {
    if argument.kind() == "keyword_argument" {
        argument
            .child_by_field_name("value")
            .map(|value| {
                python_sys_modules_stored_value(value, proof, budget, &mut HashSet::default())
            })
            .unwrap_or(PythonSysModulesStoredValue::Unknown)
    } else if matches!(argument.kind(), "dictionary_splat" | "list_splat") {
        PythonSysModulesStoredValue::Unknown
    } else {
        python_sys_modules_update_values(argument, proof, budget, &mut HashSet::default())
    }
}

/// Whether a `setitem`/`delitem` receiver is a pytest `MonkeyPatch`: the
/// `monkeypatch` fixture parameter, a parameter annotated `MonkeyPatch`, a
/// name whose only binding constructs one, or the target of
/// `with MonkeyPatch.context() as name`. The receiver must be bound once in its
/// function so no other value can reach the call. Any object can define
/// `setitem`, and one handed `sys.modules` can read every module from it, so an
/// unproven receiver (an unannotated parameter, a parameter default, or a
/// closure variable) stays an escape.
fn python_monkeypatch_receiver(
    receiver: Node<'_>,
    proof: &PythonSysModulesProofContext<'_, '_>,
) -> bool {
    let source = proof.source;
    let is_monkeypatch_class = |expression: Option<Node<'_>>| {
        expression
            .and_then(|expression| python_imported_path(expression, source, proof.bindings))
            .is_some_and(|path| path.last().is_some_and(|name| name == "MonkeyPatch"))
    };
    if receiver.kind() != "identifier" {
        return false;
    }
    let name = node_text(receiver, source);
    let scope = python_alias_scope(receiver);
    if scope.kind() != "function_definition"
        || !python_sys_modules_has_one_binding(proof, scope, name)
    {
        return false;
    }
    if let Some(parameters) = scope.child_by_field_name("parameters") {
        let mut cursor = parameters.walk();
        if let Some(parameter) = parameters
            .named_children(&mut cursor)
            .find(|parameter| python_parameter_name(*parameter, source).as_deref() == Some(name))
        {
            return name == "monkeypatch"
                || is_monkeypatch_class(
                    parameter
                        .child_by_field_name("type")
                        .and_then(|annotation| annotation.named_child(0)),
                );
        }
    }
    let key = (scope.start_byte(), scope.end_byte(), name.to_owned());
    if let Some([manager]) = proof.facts.context_managers.get(&key).map(Vec::as_slice) {
        // `MonkeyPatch.context()` yields a fresh `MonkeyPatch`.
        return manager.kind() == "call"
            && manager
                .child_by_field_name("function")
                .filter(|function| function.kind() == "attribute")
                .is_some_and(|function| {
                    function
                        .child_by_field_name("attribute")
                        .is_some_and(|attribute| node_text(attribute, source) == "context")
                        && is_monkeypatch_class(function.child_by_field_name("object"))
                });
    }
    proof
        .facts
        .assignments
        .get(&key)
        .is_some_and(|values| match values.as_slice() {
            [value] => {
                value.kind() == "call"
                    && is_monkeypatch_class(value.child_by_field_name("function"))
            }
            _ => false,
        })
}

fn python_sys_modules_arguments(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .filter(|argument| argument.kind() != "keyword_argument")
        .collect()
}

fn python_sys_modules_keyword_argument<'tree>(
    call: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<Node<'tree>> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .find(|argument| {
            argument.kind() == "keyword_argument"
                && argument
                    .child_by_field_name("name")
                    .is_some_and(|key| node_text(key, source) == name)
        })
        .and_then(|argument| argument.child_by_field_name("value"))
}

fn python_sys_modules_read_identity<'tree>(
    key: Option<Node<'tree>>,
    read: Node<'tree>,
    proof: &PythonSysModulesProofContext<'_, 'tree>,
    budget: &mut NodeBudget,
) -> PythonSysModulesLookup<'tree> {
    let Some(key) = key else {
        return PythonSysModulesLookup::Escape(node_source_range(read));
    };
    if key.kind() == "identifier" && node_text(key, proof.source) == "__name__" {
        return if proof.source_module == proof.module {
            PythonSysModulesLookup::Target(read)
        } else {
            PythonSysModulesLookup::Unrelated
        };
    }
    let Some(key_value) = crate::decode_python_string_value(key, proof.source).ok() else {
        if python_sys_modules_guard_excludes_module(key, read, proof, budget) {
            return PythonSysModulesLookup::Unrelated;
        }
        return PythonSysModulesLookup::Target(read);
    };
    if key_value == proof.module {
        PythonSysModulesLookup::Target(read)
    } else {
        PythonSysModulesLookup::Unrelated
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PythonGuardTruth {
    True,
    False,
    Unknown,
}

/// Whether a structured dominating condition excludes this module name from
/// a dynamic `sys.modules` read. Unknown expressions retain the possible alias.
fn python_sys_modules_guard_excludes_module(
    key: Node<'_>,
    read: Node<'_>,
    proof: &PythonSysModulesProofContext<'_, '_>,
    budget: &mut NodeBudget,
) -> bool {
    if key.kind() != "identifier" {
        return false;
    }
    let key_name = node_text(key, proof.source);
    let mut child = read;
    let mut ancestor = read.parent();
    while let Some(node) = ancestor {
        if !budget.visit() {
            return false;
        }
        if matches!(node.kind(), "if_statement" | "elif_clause")
            && let (Some(condition), Some(consequence)) = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("consequence"),
            )
            && consequence.start_byte() <= read.start_byte()
            && read.end_byte() <= consequence.end_byte()
            && python_sys_modules_key_binding_unchanged(key, condition, read, proof, budget)
            && python_sys_modules_guard_truth(
                condition,
                key_name,
                proof.module,
                proof.source,
                budget,
            ) == PythonGuardTruth::False
        {
            return true;
        }
        if node.kind() == "block"
            && let Some(statement) = python_sys_modules_direct_child_containing(node, child)
            && python_sys_modules_prior_continue_guard_excludes(
                node, statement, key, read, key_name, proof, budget,
            )
        {
            return true;
        }
        child = node;
        ancestor = node.parent();
    }
    false
}

/// Prove that the key has the same local binding in the guard and at the read.
/// The existing per-scope binding inventory used by module-alias propagation
/// counts every write in the lexical scope; this stricter source proof also
/// rejects any write or call on the path from the guard to the read.
fn python_sys_modules_key_binding_unchanged(
    key: Node<'_>,
    guard: Node<'_>,
    read: Node<'_>,
    proof: &PythonSysModulesProofContext<'_, '_>,
    budget: &mut NodeBudget,
) -> bool {
    let name = node_text(key, proof.source);
    let guard_reference = python_sys_modules_guard_key_reference(guard, name, proof.source, budget);
    let Some(guard_reference) = guard_reference else {
        return false;
    };
    let scope = python_alias_scope(key);
    let key_resolution = python_name_resolution_at(name, key, proof.source);
    let guard_resolution = python_name_resolution_at(name, guard_reference, proof.source);
    let same_lexical_binding = key_resolution == guard_resolution
        && (key_resolution == PythonLexicalNameResolution::Local
            || (scope.kind() == "module"
                && key_resolution == PythonLexicalNameResolution::Unbound));
    if python_alias_scope(guard_reference).id() != scope.id()
        || python_alias_scope(read).id() != scope.id()
        || !same_lexical_binding
    {
        return false;
    }
    if !python_sys_modules_has_one_binding(proof, scope, name) {
        return false;
    }
    let start = guard.start_byte();
    let guard_end = guard.end_byte();
    let end = read.start_byte();
    let mut stack = vec![scope.child_by_field_name("body").unwrap_or(scope)];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            return false;
        }
        if node.start_byte() >= end || node.end_byte() <= start {
            continue;
        }
        if python_direct_scope_bindings_bounded(node, proof.source, || budget.visit()).is_none_or(
            |bindings| {
                bindings.into_iter().any(|binding| {
                    node_text(binding.declaration, proof.source) == name
                        && start <= binding.declaration.start_byte()
                        && binding.declaration.start_byte() < end
                })
            },
        ) {
            return false;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if matches!(child.kind(), "call")
                && guard_end <= child.start_byte()
                && child.end_byte() < end
            {
                return false;
            }
        }
        stack.extend(python_executable_scope_children(node));
    }
    true
}

fn python_sys_modules_guard_key_reference<'tree>(
    condition: Node<'tree>,
    name: &str,
    source: &str,
    budget: &mut NodeBudget,
) -> Option<Node<'tree>> {
    let mut stack = vec![condition];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            return None;
        }
        if node.kind() == "identifier" && node_text(node, source) == name {
            return Some(node);
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    None
}

fn python_sys_modules_direct_child_containing<'tree>(
    block: Node<'tree>,
    child: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut direct = child;
    while direct
        .parent()
        .is_some_and(|parent| parent.id() != block.id())
    {
        direct = direct.parent()?;
    }
    direct
        .parent()
        .is_some_and(|parent| parent.id() == block.id())
        .then_some(direct)
}

fn python_sys_modules_prior_continue_guard_excludes(
    block: Node<'_>,
    read_statement: Node<'_>,
    key: Node<'_>,
    read: Node<'_>,
    key_name: &str,
    proof: &PythonSysModulesProofContext<'_, '_>,
    budget: &mut NodeBudget,
) -> bool {
    let mut cursor = block.walk();
    for statement in block.named_children(&mut cursor) {
        if statement.id() == read_statement.id() {
            break;
        }
        if statement.kind() != "if_statement" {
            continue;
        }
        let Some(condition) = statement.child_by_field_name("condition") else {
            continue;
        };
        if condition.kind() != "not_operator"
            || !python_sys_modules_guard_has_direct_abrupt_consequence(statement)
            || !python_sys_modules_key_binding_unchanged(key, condition, read, proof, budget)
        {
            continue;
        }
        let Some(guard_condition) = condition.named_child(0) else {
            continue;
        };
        if python_sys_modules_guard_truth(
            guard_condition,
            key_name,
            proof.module,
            proof.source,
            budget,
        ) == PythonGuardTruth::False
        {
            return true;
        }
    }
    false
}

fn python_sys_modules_guard_has_direct_abrupt_consequence(statement: Node<'_>) -> bool {
    let Some(consequence) = statement.child_by_field_name("consequence") else {
        return false;
    };
    let mut cursor = consequence.walk();
    let mut statements = consequence.named_children(&mut cursor);
    let Some(only) = statements.next() else {
        return false;
    };
    statements.next().is_none()
        && matches!(
            only.kind(),
            "break_statement" | "continue_statement" | "return_statement" | "raise_statement"
        )
}

fn python_sys_modules_guard_truth(
    condition: Node<'_>,
    key_name: &str,
    module: &str,
    source: &str,
    budget: &mut NodeBudget,
) -> PythonGuardTruth {
    let mut pending = vec![(condition, false)];
    let mut results = HashMap::<usize, PythonGuardTruth>::default();
    while let Some((node, visited)) = pending.pop() {
        if !budget.visit() {
            return PythonGuardTruth::Unknown;
        }
        if !visited
            && matches!(
                node.kind(),
                "boolean_operator" | "not_operator" | "parenthesized_expression"
            )
        {
            pending.push((node, true));
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                pending.push((child, false));
            }
            continue;
        }
        let value = match node.kind() {
            "boolean_operator" => {
                let Some(left) = node.child_by_field_name("left") else {
                    return PythonGuardTruth::Unknown;
                };
                let Some(right) = node.child_by_field_name("right") else {
                    return PythonGuardTruth::Unknown;
                };
                let Some(operator) = node.child_by_field_name("operator") else {
                    return PythonGuardTruth::Unknown;
                };
                let (Some(left), Some(right)) = (results.get(&left.id()), results.get(&right.id()))
                else {
                    return PythonGuardTruth::Unknown;
                };
                match node_text(operator, source) {
                    "and" => python_guard_and(*left, *right),
                    "or" => python_guard_or(*left, *right),
                    _ => PythonGuardTruth::Unknown,
                }
            }
            "not_operator" => node
                .named_child(0)
                .and_then(|child| results.get(&child.id()).copied())
                .map(python_guard_not)
                .unwrap_or(PythonGuardTruth::Unknown),
            "parenthesized_expression" => node
                .named_child(0)
                .and_then(|child| results.get(&child.id()).copied())
                .unwrap_or(PythonGuardTruth::Unknown),
            _ => python_sys_modules_guard_atom(node, key_name, module, source),
        };
        results.insert(node.id(), value);
    }
    results
        .get(&condition.id())
        .copied()
        .unwrap_or(PythonGuardTruth::Unknown)
}

fn python_guard_and(left: PythonGuardTruth, right: PythonGuardTruth) -> PythonGuardTruth {
    match (left, right) {
        (PythonGuardTruth::False, _) | (_, PythonGuardTruth::False) => PythonGuardTruth::False,
        (PythonGuardTruth::True, PythonGuardTruth::True) => PythonGuardTruth::True,
        _ => PythonGuardTruth::Unknown,
    }
}

fn python_guard_or(left: PythonGuardTruth, right: PythonGuardTruth) -> PythonGuardTruth {
    match (left, right) {
        (PythonGuardTruth::True, _) | (_, PythonGuardTruth::True) => PythonGuardTruth::True,
        (PythonGuardTruth::False, PythonGuardTruth::False) => PythonGuardTruth::False,
        _ => PythonGuardTruth::Unknown,
    }
}

fn python_guard_not(value: PythonGuardTruth) -> PythonGuardTruth {
    match value {
        PythonGuardTruth::True => PythonGuardTruth::False,
        PythonGuardTruth::False => PythonGuardTruth::True,
        PythonGuardTruth::Unknown => PythonGuardTruth::Unknown,
    }
}

fn python_sys_modules_guard_atom(
    node: Node<'_>,
    key_name: &str,
    module: &str,
    source: &str,
) -> PythonGuardTruth {
    if node.kind() == "comparison_operator" {
        return python_sys_modules_guard_comparison(node, key_name, module, source);
    }
    if node.kind() == "call" {
        return python_sys_modules_guard_string_method(node, key_name, module, source);
    }
    PythonGuardTruth::Unknown
}

fn python_sys_modules_guard_comparison(
    node: Node<'_>,
    key_name: &str,
    module: &str,
    source: &str,
) -> PythonGuardTruth {
    let mut cursor = node.walk();
    let operands = node.named_children(&mut cursor).collect::<Vec<_>>();
    let mut cursor = node.walk();
    let operators = node
        .children_by_field_name("operators", &mut cursor)
        .collect::<Vec<_>>();
    let ([left, right], [operator]) = (operands.as_slice(), operators.as_slice()) else {
        return PythonGuardTruth::Unknown;
    };
    let operator = node_text(*operator, source);
    let key_left = left.kind() == "identifier" && node_text(*left, source) == key_name;
    let key_right = right.kind() == "identifier" && node_text(*right, source) == key_name;
    if key_left || key_right {
        let literal = if key_left {
            crate::decode_python_string_value(*right, source)
        } else {
            crate::decode_python_string_value(*left, source)
        };
        if matches!(operator, "==" | "!=")
            && let Ok(literal) = literal
        {
            let matches = literal == module;
            return python_guard_bool(if operator == "==" { matches } else { !matches });
        }
        if operator == "in" && key_left {
            return python_sys_modules_literal_membership(*right, module, source);
        }
        if operator == "in"
            && key_right
            && let Ok(literal) = literal
        {
            return python_guard_bool(module.contains(&literal));
        }
    }
    PythonGuardTruth::Unknown
}

fn python_sys_modules_literal_membership(
    collection: Node<'_>,
    module: &str,
    source: &str,
) -> PythonGuardTruth {
    if !matches!(collection.kind(), "tuple" | "list" | "set") {
        return PythonGuardTruth::Unknown;
    }
    let mut cursor = collection.walk();
    let mut contains = false;
    for value in collection.named_children(&mut cursor) {
        let Ok(literal) = crate::decode_python_string_value(value, source) else {
            return PythonGuardTruth::Unknown;
        };
        contains |= literal == module;
    }
    python_guard_bool(contains)
}

fn python_sys_modules_guard_string_method(
    call: Node<'_>,
    key_name: &str,
    module: &str,
    source: &str,
) -> PythonGuardTruth {
    let Some(function) = call.child_by_field_name("function") else {
        return PythonGuardTruth::Unknown;
    };
    if function.kind() != "attribute"
        || !function
            .child_by_field_name("object")
            .is_some_and(|object| {
                object.kind() == "identifier" && node_text(object, source) == key_name
            })
    {
        return PythonGuardTruth::Unknown;
    }
    let Some(method) = function
        .child_by_field_name("attribute")
        .map(|name| node_text(name, source))
    else {
        return PythonGuardTruth::Unknown;
    };
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return PythonGuardTruth::Unknown;
    };
    let mut cursor = arguments.walk();
    let mut values = arguments.named_children(&mut cursor);
    let Some(first) = values.next() else {
        return PythonGuardTruth::Unknown;
    };
    if values.next().is_some() || first.kind() == "keyword_argument" {
        return PythonGuardTruth::Unknown;
    }
    let matches = if let Ok(literal) = crate::decode_python_string_value(first, source) {
        match method {
            "startswith" => module.starts_with(&literal),
            "endswith" => module.ends_with(&literal),
            _ => return PythonGuardTruth::Unknown,
        }
    } else if matches!(first.kind(), "tuple" | "list" | "set") {
        let mut cursor = first.walk();
        let mut matched = false;
        for value in first.named_children(&mut cursor) {
            let Ok(literal) = crate::decode_python_string_value(value, source) else {
                return PythonGuardTruth::Unknown;
            };
            matched |= match method {
                "startswith" => module.starts_with(&literal),
                "endswith" => module.ends_with(&literal),
                _ => return PythonGuardTruth::Unknown,
            };
        }
        matched
    } else {
        return PythonGuardTruth::Unknown;
    };
    python_guard_bool(matches)
}

fn python_guard_bool(value: bool) -> PythonGuardTruth {
    if value {
        PythonGuardTruth::True
    } else {
        PythonGuardTruth::False
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PythonSysModulesStoredValue {
    Target,
    Unrelated,
    Unknown,
}

struct PythonSysModulesFacts<'tree> {
    aliases: HashSet<String>,
    assignments: HashMap<(usize, usize, String), Vec<Node<'tree>>>,
    binding_counts: HashMap<(usize, usize, String), usize>,
    /// The context-manager expression of each `with <expression> as name`.
    context_managers: HashMap<(usize, usize, String), Vec<Node<'tree>>>,
    classes: Vec<PythonExternalClassAlias>,
    /// `getattr` and `hasattr` when this file spells the name anywhere other
    /// than as a direct call callee, or has a wildcard import.
    rebound_reflection_builtins: HashSet<&'static str>,
}

struct PythonSysModulesProofContext<'a, 'tree> {
    source: &'a str,
    source_module: &'a str,
    module: &'a str,
    bindings: &'a [crate::imports::PythonImportBinding],
    facts: &'a PythonSysModulesFacts<'tree>,
}

fn python_sys_modules_has_one_binding(
    proof: &PythonSysModulesProofContext<'_, '_>,
    scope: Node<'_>,
    name: &str,
) -> bool {
    let count = proof
        .facts
        .binding_counts
        .get(&(scope.start_byte(), scope.end_byte(), name.to_owned()))
        .copied()
        .unwrap_or_default()
        + proof
            .bindings
            .iter()
            .filter(|binding| {
                binding.local_name == name
                    && binding.scope_start_byte == scope.start_byte()
                    && binding.scope_end_byte == scope.end_byte()
            })
            .count();
    count == 1
}

fn python_sys_modules_value_scope<'tree>(node: Node<'tree>, source: &str) -> Node<'tree> {
    let nearest = python_alias_scope(node);
    let name = python_static_path(node, source)
        .and_then(|(root, _)| (root.kind() == "identifier").then_some(node_text(root, source)))
        .unwrap_or_default();
    match python_name_resolution_at(name, node, source) {
        PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal => nearest,
        PythonLexicalNameResolution::Global => {
            let mut scope = nearest;
            while scope.kind() != "module" {
                scope = python_alias_scope(scope.parent().expect("lexical scope has a parent"));
            }
            scope
        }
        PythonLexicalNameResolution::Unbound if nearest.kind() == "class_definition" => nearest,
        PythonLexicalNameResolution::Unbound => {
            let mut scope = nearest;
            while scope.kind() != "module" {
                scope = python_alias_scope(scope.parent().expect("lexical scope has a parent"));
            }
            scope
        }
    }
}

fn python_sys_modules_stored_value<'tree>(
    value: Node<'tree>,
    context: &PythonSysModulesProofContext<'_, 'tree>,
    budget: &mut NodeBudget,
    seen: &mut HashSet<(usize, usize, String)>,
) -> PythonSysModulesStoredValue {
    let source = context.source;
    let module = context.module;
    let bindings = context.bindings;
    let facts = context.facts;
    if !budget.visit() {
        return PythonSysModulesStoredValue::Unknown;
    }
    if python_sys_modules_table(value, source).is_some() {
        return PythonSysModulesStoredValue::Unknown;
    }
    if let Some(table) = python_sys_modules_read_table(value, source) {
        if !python_is_sys_modules_table(table, source, bindings) {
            return PythonSysModulesStoredValue::Unknown;
        }
        return match python_sys_modules_read_identity(
            if value.kind() == "subscript" {
                value.child_by_field_name("subscript")
            } else {
                python_sys_modules_arguments(value).first().copied()
            },
            value,
            context,
            budget,
        ) {
            PythonSysModulesLookup::Target(_) => PythonSysModulesStoredValue::Target,
            PythonSysModulesLookup::Unrelated => PythonSysModulesStoredValue::Unrelated,
            PythonSysModulesLookup::Escape(_) => PythonSysModulesStoredValue::Unknown,
        };
    }
    if matches!(
        value.kind(),
        "string"
            | "concatenated_string"
            | "integer"
            | "float"
            | "true"
            | "false"
            | "none"
            | "list"
            | "tuple"
            | "set"
            | "dictionary"
            | "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression"
    ) {
        return PythonSysModulesStoredValue::Unrelated;
    }
    if let Some(path) = python_imported_path(value, source, bindings) {
        let root_name = python_static_path(value, source)
            .map(|(root, _)| node_text(root, source))
            .unwrap_or_default();
        let scope = python_sys_modules_value_scope(value, source);
        if facts.binding_counts.contains_key(&(
            scope.start_byte(),
            scope.end_byte(),
            root_name.to_owned(),
        )) {
            return PythonSysModulesStoredValue::Unknown;
        }
        return if path.join(".") == module {
            PythonSysModulesStoredValue::Target
        } else {
            PythonSysModulesStoredValue::Unrelated
        };
    }
    if value.kind() == "call" {
        let Some(function) = value.child_by_field_name("function") else {
            return PythonSysModulesStoredValue::Unknown;
        };
        if python_imported_path(function, source, bindings)
            .is_some_and(|path| path == ["types", "ModuleType"])
        {
            return PythonSysModulesStoredValue::Unrelated;
        }
        if let Some((root, path)) = python_static_path(function, source)
            && path.len() == 1
            && python_class_alias_visible_at(node_text(root, source), root, source, &facts.classes)
        {
            return PythonSysModulesStoredValue::Unrelated;
        }
        return PythonSysModulesStoredValue::Unknown;
    }
    let Some((root, path)) = python_static_path(value, source) else {
        return PythonSysModulesStoredValue::Unknown;
    };
    if path.len() == 1 && facts.aliases.contains(node_text(root, source)) {
        return PythonSysModulesStoredValue::Target;
    }
    if path.len() == 1
        && python_class_alias_visible_at(node_text(root, source), root, source, &facts.classes)
    {
        return PythonSysModulesStoredValue::Unrelated;
    }
    let scope = python_sys_modules_value_scope(value, source);
    if scope.kind() == "function_definition"
        && scope
            .child_by_field_name("parameters")
            .is_some_and(|parameters| {
                let mut cursor = parameters.walk();
                parameters
                    .named_children(&mut cursor)
                    .filter_map(|parameter| python_parameter_name(parameter, source))
                    .any(|parameter| parameter == node_text(root, source))
            })
    {
        return PythonSysModulesStoredValue::Unknown;
    }
    if !python_sys_modules_has_one_binding(context, scope, node_text(root, source)) {
        return PythonSysModulesStoredValue::Unknown;
    }
    let key = (scope.start_byte(), scope.end_byte(), path.join("."));
    if !seen.insert(key.clone()) {
        return PythonSysModulesStoredValue::Unknown;
    }
    let Some([assignment]) = facts.assignments.get(&key).map(Vec::as_slice) else {
        return PythonSysModulesStoredValue::Unknown;
    };
    python_sys_modules_stored_value(*assignment, context, budget, seen)
}

fn python_sys_modules_update_values<'tree>(
    mapping: Node<'tree>,
    context: &PythonSysModulesProofContext<'_, 'tree>,
    budget: &mut NodeBudget,
    seen: &mut HashSet<(usize, usize, String)>,
) -> PythonSysModulesStoredValue {
    let source = context.source;
    let facts = context.facts;
    if mapping.kind() == "dictionary" {
        let mut cursor = mapping.walk();
        for pair in mapping.named_children(&mut cursor) {
            let Some(value) = pair.child_by_field_name("value") else {
                return PythonSysModulesStoredValue::Unknown;
            };
            let identity = python_sys_modules_stored_value(value, context, budget, seen);
            if identity != PythonSysModulesStoredValue::Unrelated {
                return identity;
            }
        }
        return PythonSysModulesStoredValue::Unrelated;
    }
    let Some((root, path)) = python_static_path(mapping, source) else {
        return PythonSysModulesStoredValue::Unknown;
    };
    let scope = python_sys_modules_value_scope(mapping, source);
    let key = (scope.start_byte(), scope.end_byte(), path.join("."));
    if !seen.insert(key.clone()) {
        return PythonSysModulesStoredValue::Unknown;
    }
    if !python_sys_modules_has_one_binding(context, scope, node_text(root, source)) {
        return PythonSysModulesStoredValue::Unknown;
    }
    let Some([assigned_value]) = facts.assignments.get(&key).map(Vec::as_slice) else {
        return PythonSysModulesStoredValue::Unknown;
    };
    python_sys_modules_update_values(*assigned_value, context, budget, seen)
}

/// Collect aliases of the queried module reached through proven
/// `sys.modules` reads in this file. Only names and alias edges survive the
/// bounded, per-file walk.
fn python_sys_modules_aliases<'tree>(
    root: Node<'tree>,
    source: &str,
    source_module: &str,
    module: &str,
    bindings: &[crate::imports::PythonImportBinding],
    budget: &mut NodeBudget,
) -> Option<(PythonSysModulesFacts<'tree>, ImportResults)> {
    // Importer recognition is a complement. Every static spelling of an
    // importer name, and every use of a name that may hold an importer
    // module, is classified after the walk; a form it does not follow escapes
    // every module. Like the module aliases below, these are may-bindings,
    // including across deferred execution.
    let mut imports = ImportResults::default();
    let mut function_seeds = PYTHON_IMPORTER_NAMES
        .into_iter()
        .map(|name| (name.to_owned(), name))
        .collect::<Vec<_>>();
    let mut module_seeds = vec!["__builtins__".to_owned()];
    for binding in bindings {
        let path =
            brokk_bifrost_core::text_utils::nfkc_normalize(module_import_binding_name(binding));
        let local = brokk_bifrost_core::text_utils::nfkc_normalize(&binding.local_name);
        if let Some(name) = path
            .rsplit('.')
            .next()
            .and_then(|last| PYTHON_IMPORTER_NAMES.into_iter().find(|name| last == *name))
        {
            function_seeds.push((local.into_owned(), name));
        } else if matches!(path.as_ref(), "importlib" | "builtins") {
            module_seeds.push(local.into_owned());
        }
        // `from importlib import __dict__` hands out the importer namespace.
        if let Some(NamespaceOwner::Absolute(owner)) = namespace_import_owner(binding)
            && matches!(owner.as_ref(), "importlib" | "builtins")
        {
            imports.namespace_imports.insert(binding.start_byte);
        }
    }
    let mut references = HashMap::<String, Vec<Node<'_>>>::default();
    let mut importer_attributes = Vec::new();
    let mut builtins_attributes = Vec::new();
    let mut import_edges = HashMap::<String, Vec<String>>::default();
    let mut aliases_from = HashMap::<String, Vec<String>>::default();
    let mut assignments = HashMap::<(usize, usize, String), Vec<Node<'_>>>::default();
    let mut binding_counts = HashMap::<(usize, usize, String), usize>::default();
    let mut context_managers = HashMap::<(usize, usize, String), Vec<Node<'_>>>::default();
    let mut classes = Vec::new();
    let mut pending_table_aliases = Vec::<(Vec<String>, Option<Node<'_>>, Node<'_>)>::new();
    let mut rebound_reflection_builtins = HashSet::default();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            return None;
        }
        if node.kind() == "identifier"
            && importer_reference(node)
            && !is_name_binding_or_declaration(node)
            && !is_parameter_binder(node)
        {
            references
                .entry(normalized_name(node, source).into_owned())
                .or_default()
                .push(node);
        }
        if node.kind() == "attribute"
            && let Some(member) = node.child_by_field_name("attribute")
        {
            let member = normalized_name(member, source);
            if let Some(name) = PYTHON_IMPORTER_NAMES
                .into_iter()
                .find(|name| member == *name)
            {
                importer_attributes.push((node, name));
            } else if member == "__builtins__" {
                builtins_attributes.push(node);
            }
        }
        // A string naming an importer can look it up by reflection on an
        // object this walk does not follow. A docstring names nothing.
        if matches!(node.kind(), "string" | "concatenated_string")
            && node.parent().is_none_or(|parent| {
                !matches!(
                    parent.kind(),
                    "expression_statement" | "concatenated_string"
                )
            })
            && crate::decode_python_string_value(node, source)
                .is_ok_and(|value| PYTHON_IMPORTER_NAMES.contains(&value.as_str()))
        {
            imports.escapes.insert(node.id());
        }
        // The builtin is proved only by the complement: every occurrence of
        // its name in the file is a direct call callee. Any other occurrence
        // -- a binding of any kind, `builtins.getattr = ...`, or a value use --
        // and any wildcard import may hand the call something else.
        if node.kind() == "wildcard_import" {
            rebound_reflection_builtins.extend(PYTHON_REFLECTION_BUILTINS);
        } else if node.kind() == "identifier"
            && let name = brokk_bifrost_core::text_utils::nfkc_normalize(node_text(node, source))
            && let Some(builtin) = PYTHON_REFLECTION_BUILTINS
                .into_iter()
                .find(|builtin| name == *builtin)
            && node.parent().is_none_or(|parent| {
                parent.kind() != "call" || parent.child_by_field_name("function") != Some(node)
            })
        {
            rebound_reflection_builtins.insert(builtin);
        }
        if node.kind() == "class_definition"
            && let Some(name) = node.child_by_field_name("name")
        {
            let scope = python_alias_scope(node);
            classes.push(PythonExternalClassAlias {
                name: node_text(name, source).to_owned(),
                scope_start_byte: scope.start_byte(),
                scope_end_byte: scope.end_byte(),
            });
        }
        for binding in python_direct_scope_bindings_bounded(node, source, || budget.visit())? {
            if binding.kind != PythonDirectScopeBindingKind::Import {
                let scope = python_alias_scope(binding.declaration);
                let key = (
                    scope.start_byte(),
                    scope.end_byte(),
                    node_text(binding.declaration, source).to_owned(),
                );
                *binding_counts.entry(key).or_default() += 1;
            }
        }
        if matches!(node.kind(), "function_definition" | "lambda")
            && let Some(parameters) = node.child_by_field_name("parameters")
        {
            let scope = node;
            let mut cursor = parameters.walk();
            for parameter in parameters.named_children(&mut cursor) {
                if let Some(name) = python_parameter_name(parameter, source) {
                    *binding_counts
                        .entry((scope.start_byte(), scope.end_byte(), name))
                        .or_default() += 1;
                }
            }
        }
        if node.kind() == "with_item"
            && let Some(pattern) = node
                .child_by_field_name("value")
                .filter(|value| value.kind() == "as_pattern")
            && let Some(manager) = pattern.named_child(0)
            && let Some(target) = pattern
                .child_by_field_name("alias")
                .and_then(|alias| alias.named_child(0))
                .filter(|target| target.kind() == "identifier")
        {
            let scope = python_alias_scope(node);
            context_managers
                .entry((
                    scope.start_byte(),
                    scope.end_byte(),
                    node_text(target, source).to_owned(),
                ))
                .or_default()
                .push(manager);
        }
        if matches!(node.kind(), "assignment" | "annotated_assignment") {
            let (targets, value) = if node.kind() == "assignment" {
                crate::imports::python_assignment_chain(node)
            } else {
                (
                    node.child_by_field_name("left").into_iter().collect(),
                    node.child_by_field_name("right"),
                )
            };
            if let Some(value) = value {
                for target in targets {
                    if let Some((_, path)) = python_static_path(target, source) {
                        let scope = python_alias_scope(target);
                        let key = (scope.start_byte(), scope.end_byte(), path.join("."));
                        assignments.entry(key).or_default().push(value);
                    }
                }
            }
        }
        if node.kind() == "assignment" {
            let (targets, value) = crate::imports::python_assignment_chain(node);
            if let Some(value) = value
                && !targets.is_empty()
                && targets.iter().all(|target| target.kind() == "identifier")
            {
                let target_names = targets
                    .iter()
                    .map(|target| node_text(*target, source).to_owned())
                    .collect::<Vec<_>>();
                if python_sys_modules_read_table(value, source)
                    .is_some_and(|table| python_is_sys_modules_table(table, source, bindings))
                {
                    pending_table_aliases.push((
                        target_names,
                        if value.kind() == "subscript" {
                            value.child_by_field_name("subscript")
                        } else {
                            python_sys_modules_arguments(value).first().copied()
                        },
                        value,
                    ));
                } else if value.kind() == "identifier" {
                    aliases_from
                        .entry(node_text(value, source).to_owned())
                        .or_default()
                        .extend(target_names);
                }
                // Importer aliases look through parentheses and take the
                // whole chain once, at its root.
                let value = python_unwrap_parenthesized(value);
                let names = targets
                    .iter()
                    .map(|target| normalized_name(*target, source).into_owned());
                let root = assignment_root(node) == node;
                if root && value.kind() == "identifier" {
                    import_edges
                        .entry(normalized_name(value, source).into_owned())
                        .or_default()
                        .extend(names);
                } else if root
                    && value.kind() == "attribute"
                    && let Some(member) = value.child_by_field_name("attribute")
                    && let member = normalized_name(member, source)
                    && let Some(name) = PYTHON_IMPORTER_NAMES
                        .into_iter()
                        .find(|name| member == *name)
                {
                    function_seeds.extend(names.map(|target| (target, name)));
                }
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }

    let mut facts = PythonSysModulesFacts {
        aliases: HashSet::default(),
        assignments,
        binding_counts,
        context_managers,
        classes,
        rebound_reflection_builtins,
    };
    let mut target_aliases = Vec::new();
    {
        let proof = PythonSysModulesProofContext {
            source,
            source_module,
            module,
            bindings,
            facts: &facts,
        };
        for (targets, key, read) in pending_table_aliases {
            if matches!(
                python_sys_modules_read_identity(key, read, &proof, budget),
                PythonSysModulesLookup::Target(_)
            ) {
                target_aliases.extend(targets);
            }
        }
    }
    facts.aliases.extend(target_aliases);

    let mut pending = facts.aliases.iter().cloned().collect::<Vec<_>>();
    while let Some(source_name) = pending.pop() {
        if let Some(targets) = aliases_from.get(&source_name) {
            for target in targets {
                if facts.aliases.insert(target.clone()) {
                    pending.push(target.clone());
                }
            }
        }
    }
    // Importer functions: a direct callee imports, an identifier alias is
    // followed, and any other value use escapes. A name that also spells the
    // builtin keeps `__import__` semantics.
    let functions = propagate_importers(function_seeds, &import_edges);
    let function_alias =
        |target: Node<'_>| functions.contains_key(normalized_name(target, source).as_ref());
    let mut importer_calls = Vec::new();
    for (name, kinds) in &functions {
        for &node in references.get(name).into_iter().flatten() {
            for &kind in kinds {
                importer_calls.extend(imports.record(
                    node,
                    source,
                    kind == "__import__",
                    &function_alias,
                ));
            }
        }
    }
    for (attribute, kind) in importer_attributes {
        importer_calls.extend(imports.record(
            attribute,
            source,
            kind == "__import__",
            &function_alias,
        ));
    }
    // Follow all possible assignments. A second binding never clears the
    // first, even when the two imports name different packages.
    let mut pending = Vec::new();
    for (id, targets) in imports.targets.drain() {
        for candidate in &imports.calls[&id] {
            for target in &targets {
                pending.push((target.clone(), candidate.clone()));
            }
        }
    }
    imports.aliases = propagate_import_results(pending, &import_edges);
    imports.dynamic |= imports
        .aliases
        .values()
        .any(|candidates| candidates.contains(&None));
    // Importer modules: `importlib`, `builtins`, `__builtins__`, an import
    // result that may be one of them, and identifier aliases of those.
    let may_hold_importer = |candidates: &HashSet<Option<String>>| {
        candidates.iter().any(|candidate| {
            candidate
                .as_deref()
                .is_none_or(|name| matches!(name, "importlib" | "builtins"))
        })
    };
    let module_names = alias_closure(
        module_seeds.into_iter().chain(
            imports
                .aliases
                .iter()
                .filter(|(_, candidates)| may_hold_importer(candidates))
                .map(|(name, _)| name.clone()),
        ),
        &import_edges,
    );
    let module_alias =
        |target: Node<'_>| module_names.contains(normalized_name(target, source).as_ref());
    let shadowed = |name: &str| facts.rebound_reflection_builtins.contains(name);
    let mut monkeypatched = Vec::new();
    let module_uses = module_names
        .iter()
        .flat_map(|name| references.get(name).into_iter().flatten().copied())
        .chain(builtins_attributes)
        .chain(
            importer_calls
                .into_iter()
                .filter(|call| imports.calls.get(&call.id()).is_some_and(may_hold_importer)),
        );
    for expression in module_uses {
        match importer_module_use(expression, source, &shadowed, &module_alias) {
            ImporterModuleUse::Followed => {}
            ImporterModuleUse::Escape => {
                imports.escapes.insert(expression.id());
            }
            ImporterModuleUse::MonkeyPatch(receiver) => monkeypatched.push((expression, receiver)),
        }
    }
    {
        let proof = PythonSysModulesProofContext {
            source,
            source_module,
            module,
            bindings,
            facts: &facts,
        };
        for (expression, receiver) in monkeypatched {
            if !python_monkeypatch_receiver(receiver, &proof) {
                imports.escapes.insert(expression.id());
            }
        }
    }
    Some((facts, imports))
}

/// The importer functions recognized by name: `importlib.import_module` and
/// the builtin `__import__`.
const PYTHON_IMPORTER_NAMES: [&str; 2] = ["import_module", "__import__"];

/// How one use of an expression that may hold an importer module is read.
enum ImporterModuleUse<'tree> {
    Followed,
    Escape,
    /// `<receiver>.setattr(module, "name", ...)`: followed only when the
    /// receiver is a pytest `MonkeyPatch`.
    MonkeyPatch(Node<'tree>),
}

/// An ordinary member read, an identifier alias or a discard is followed. So
/// are the builtin `hasattr`, the builtin `getattr` with a plain literal
/// ordinary name, and a pytest `MonkeyPatch.setattr`/`delattr` of a plain
/// literal ordinary name. Every other use, including a `types.ModuleType`
/// member such as `__dict__`, may hand out the importer, so it escapes.
fn importer_module_use<'tree>(
    expression: Node<'tree>,
    source: &str,
    shadowed: &dyn Fn(&str) -> bool,
    alias: &dyn Fn(Node<'_>) -> bool,
) -> ImporterModuleUse<'tree> {
    let group = enclosing_group(expression);
    let Some(parent) = group.parent() else {
        return ImporterModuleUse::Escape;
    };
    if parent.kind() == "attribute" && parent.child_by_field_name("object") == Some(group) {
        return match parent.child_by_field_name("attribute") {
            Some(member) if !module_type_member(&normalized_name(member, source)) => {
                ImporterModuleUse::Followed
            }
            _ => ImporterModuleUse::Escape,
        };
    }
    if parent.kind() == "argument_list" {
        let mut cursor = parent.walk();
        let arguments = parent
            .named_children(&mut cursor)
            .filter(|argument| argument.kind() != "comment")
            .collect::<Vec<_>>();
        let member = arguments
            .get(1)
            .and_then(|key| python_plain_string_literal(*key, source))
            .filter(|member| !module_type_member(member));
        if arguments.first() == Some(&group)
            && let Some(function) = parent
                .parent()
                .filter(|call| call.kind() == "call")
                .and_then(|call| call.child_by_field_name("function"))
        {
            if function.kind() == "identifier" {
                let name = normalized_name(function, source);
                if !shadowed(&name)
                    && (name == "hasattr" || (name == "getattr" && member.is_some()))
                {
                    return ImporterModuleUse::Followed;
                }
            } else if function.kind() == "attribute"
                && member.is_some()
                && let Some(method) = function.child_by_field_name("attribute")
                && matches!(
                    normalized_name(method, source).as_ref(),
                    "setattr" | "delattr"
                )
                && let Some(receiver) = function.child_by_field_name("object")
            {
                return ImporterModuleUse::MonkeyPatch(receiver);
            }
        }
        return ImporterModuleUse::Escape;
    }
    if tracked_module_read(group, alias) {
        ImporterModuleUse::Followed
    } else {
        ImporterModuleUse::Escape
    }
}

/// Whether `node` is the name a parameter binds, not a read.
fn is_parameter_binder(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| match parent.kind() {
        "parameters" | "lambda_parameters" | "list_splat_pattern" | "dictionary_splat_pattern" => {
            true
        }
        "default_parameter" | "typed_default_parameter" => {
            parent.child_by_field_name("name") == Some(node)
        }
        "typed_parameter" => parent.named_child(0) == Some(node),
        _ => false,
    })
}

/// `seeds` and every name an identifier alias chain reaches from them.
fn alias_closure(
    seeds: impl IntoIterator<Item = String>,
    import_edges: &HashMap<String, Vec<String>>,
) -> HashSet<String> {
    let mut names = HashSet::default();
    let mut pending = seeds.into_iter().collect::<Vec<_>>();
    while let Some(name) = pending.pop() {
        if let Some(targets) = import_edges.get(&name)
            && !names.contains(&name)
        {
            pending.extend(targets.iter().cloned());
        }
        names.insert(name);
    }
    names
}

fn importer_reference(node: Node<'_>) -> bool {
    node.parent().is_some_and(|p| {
        !matches!(
            p.kind(),
            "import_statement" | "import_from_statement" | "aliased_import" | "dotted_name"
        ) && p.child_by_field_name("attribute") != Some(node)
            && !(p.kind() == "keyword_argument" && p.child_by_field_name("name") == Some(node))
    })
}

/// The importer functions each name may hold. There are two, so every name's
/// set stays small.
fn propagate_importers<'a>(
    mut pending: Vec<(String, &'a str)>,
    import_edges: &HashMap<String, Vec<String>>,
) -> HashMap<String, HashSet<&'a str>> {
    let mut importers = HashMap::<String, HashSet<&str>>::default();
    while let Some((name, path)) = pending.pop() {
        if importers.entry(name.clone()).or_default().insert(path)
            && let Some(targets) = import_edges.get(&name)
        {
            pending.extend(targets.iter().map(|target| (target.clone(), path)));
        }
    }
    importers
}

/// More literal import results than this on one name widen it to any module.
const MAX_IMPORT_RESULT_CANDIDATES: usize = 8;

/// The import results each name may hold. A literal that is already present
/// changes nothing, and a ninth distinct literal or an unknown result widens
/// the name to any module, which absorbs everything after it. This join does
/// not depend on the order of `pending`, and it bounds every name's set, so
/// the propagation stays linear in the assignments.
fn propagate_import_results(
    mut pending: Vec<(String, Option<String>)>,
    import_edges: &HashMap<String, Vec<String>>,
) -> HashMap<String, HashSet<Option<String>>> {
    let mut aliases = HashMap::<String, HashSet<Option<String>>>::default();
    while let Some((name, candidate)) = pending.pop() {
        let candidates = aliases.entry(name.clone()).or_default();
        if candidates.contains(&None) || candidates.contains(&candidate) {
            continue;
        }
        let candidate = if candidates.len() >= MAX_IMPORT_RESULT_CANDIDATES {
            None
        } else {
            candidate
        };
        if candidate.is_none() {
            candidates.clear();
        }
        candidates.insert(candidate.clone());
        if let Some(targets) = import_edges.get(&name) {
            pending.extend(
                targets
                    .iter()
                    .map(|target| (target.clone(), candidate.clone())),
            );
        }
    }
    aliases
}

#[derive(Default)]
struct ImportResults {
    targets: HashMap<usize, Vec<String>>,
    // None represents an unknown result, including relative imports.
    calls: HashMap<usize, HashSet<Option<String>>>,
    aliases: HashMap<String, HashSet<Option<String>>>,
    escapes: HashSet<usize>,
    /// Start bytes of import statements that bind an importer namespace.
    namespace_imports: HashSet<usize>,
    bound: HashSet<String>,
    dynamic: bool,
}

fn normalized_name<'a>(node: Node<'_>, source: &'a str) -> Cow<'a, str> {
    brokk_bifrost_core::text_utils::nfkc_normalize(node_text(node, source))
}

fn enclosing_group(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node
        .parent()
        .filter(|p| p.kind() == "parenthesized_expression")
    {
        node = parent;
    }
    node
}

/// The absolute literal module name an importer call imports, and whether a
/// `__import__` call may return that module rather than its top-level package:
/// it does when its `fromlist` is not statically empty.
fn importer_literal(call: Node<'_>, source: &str, builtin: bool) -> Option<(String, bool)> {
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut name = None;
    let mut returns_named = false;
    let mut position = 0;
    for argument in arguments.named_children(&mut cursor) {
        let (key, value) = match argument.kind() {
            "comment" => continue,
            "list_splat" | "dictionary_splat" => return None,
            "keyword_argument" => {
                let key = normalized_name(argument.child_by_field_name("name")?, source);
                (key, argument.child_by_field_name("value")?)
            }
            _ => {
                position += 1;
                let key = match position {
                    1 => "name",
                    4 => "fromlist",
                    5 => "level",
                    _ => "",
                };
                (Cow::Borrowed(key), argument)
            }
        };
        let value = python_unwrap_parenthesized(value);
        match key.as_ref() {
            "name" => {
                if name.is_some() {
                    return None;
                }
                name = Some(crate::decode_python_string_value(value, source).ok()?);
            }
            "fromlist" => {
                returns_named |= !matches!(value.kind(), "none" | "false")
                    && !(matches!(value.kind(), "list" | "tuple" | "dictionary")
                        && value.named_child_count() == 0);
            }
            "level"
                if builtin && (value.kind() != "integer" || node_text(value, source) != "0") =>
            {
                return None;
            }
            _ => {}
        }
    }
    let name = name.filter(|name| !name.is_empty() && !name.starts_with('.'))?;
    Some((name, !builtin || returns_named))
}

impl ImportResults {
    /// Record one importer reference: the call it makes, when it is a direct
    /// callee. A write target replaces the importer, which this proof does not
    /// model; an identifier alias or a discard is followed; any other use
    /// escapes.
    fn record<'tree>(
        &mut self,
        reference: Node<'tree>,
        source: &str,
        builtin: bool,
        alias: &dyn Fn(Node<'_>) -> bool,
    ) -> Option<Node<'tree>> {
        let expression = enclosing_group(reference);
        let Some(call) = expression.parent().filter(|p| {
            p.kind() == "call" && p.child_by_field_name("function") == Some(expression)
        }) else {
            if !is_binding_target(expression) && !tracked_module_read(expression, alias) {
                self.escapes.insert(reference.id());
            }
            return None;
        };
        if let Some(parent) = call
            .parent()
            .filter(|p| p.kind() == "assignment" && p.child_by_field_name("right") == Some(call))
        {
            let (targets, _) = crate::imports::python_assignment_chain(assignment_root(parent));
            if targets.iter().all(|n| n.kind() == "identifier") {
                self.targets.insert(
                    call.id(),
                    targets
                        .iter()
                        .map(|n| normalized_name(*n, source).into_owned())
                        .collect(),
                );
            }
        }
        let candidates = self.calls.entry(call.id()).or_default();
        let Some((module, returns_named)) = importer_literal(call, source, builtin) else {
            self.dynamic = true;
            candidates.insert(None);
            return Some(call);
        };
        // `__import__("a.b")` returns `a` unless its fromlist is non-empty.
        let root = builtin
            .then(|| module.split_once('.').map(|(root, _)| root.to_owned()))
            .flatten();
        let named = root.is_none() || returns_named;
        if let Some(root) = root {
            self.bound.insert(root.clone());
            candidates.insert(Some(root));
        }
        if named {
            self.bound.insert(module.clone());
            candidates.insert(Some(module));
        }
        Some(call)
    }
}

fn python_sys_modules_read_use(
    read: Node<'_>,
    source: &str,
    aliases: &HashSet<String>,
    shadowed: &dyn Fn(&str) -> bool,
) -> Option<ModuleMutationFinding> {
    if tracked_module_read(read, &|target| aliases.contains(node_text(target, source))) {
        return None;
    }
    module_expression_use(read, source, shadowed)
}

fn assignment_root(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node
        .parent()
        .filter(|p| p.kind() == "assignment" && p.child_by_field_name("right") == Some(node))
    {
        node = parent;
    }
    node
}

fn tracked_module_read(read: Node<'_>, tracked: &dyn Fn(Node<'_>) -> bool) -> bool {
    read.parent().is_some_and(|parent| {
        parent.kind() == "assignment"
            && parent
                .child_by_field_name("right")
                .is_some_and(|right| right.id() == read.id())
            && crate::imports::python_assignment_chain(assignment_root(parent))
                .0
                .iter()
                .all(|target| target.kind() == "identifier" && tracked(*target))
    }) || read.parent().is_some_and(|parent| {
        parent.kind() == "expression_statement"
            && parent
                .named_child(0)
                .is_some_and(|expression| expression.id() == read.id())
    })
}

/// The builtins whose module argument the scan reads as a member access.
const PYTHON_REFLECTION_BUILTINS: [&str; 2] = ["getattr", "hasattr"];

/// Whether `name`, read from a module object, is defined by `types.ModuleType`
/// rather than by the module's own dict.
///
/// Except for the data attributes `__annotations__` and `__doc__`, such a name
/// hands out or replaces the namespace (`m.__getstate__() is m.__dict__`,
/// `m.__class__ = C`, `m.__setattr__(...)`). Every other name resolves in the
/// module's dict, so it is an ordinary member.
fn module_type_member(name: &str) -> bool {
    matches!(
        name,
        "__class__"
            | "__delattr__"
            | "__dict__"
            | "__dir__"
            | "__eq__"
            | "__format__"
            | "__ge__"
            | "__getattribute__"
            | "__getstate__"
            | "__gt__"
            | "__hash__"
            | "__init__"
            | "__init_subclass__"
            | "__le__"
            | "__lt__"
            | "__ne__"
            | "__new__"
            | "__reduce__"
            | "__reduce_ex__"
            | "__repr__"
            | "__setattr__"
            | "__sizeof__"
            | "__str__"
            | "__subclasshook__"
    )
}

/// Classify one use of an expression that evaluates to the module object: a
/// name bound to it, the module node after a dotted import prefix, or a
/// `sys.modules` read of it. Every route shares these rules.
///
/// Only the module object is classified, never a value read from one of its
/// members. An attribute chain is a `Write` of its dotted member path when it
/// is a write-shaped target, and is otherwise harmless, unless its first
/// member is a [`module_type_member`]. The builtin `getattr(module, "name")`
/// reads `name` the same way; a computed name may be `__dict__`. The builtin
/// `hasattr` only answers a question. Every other use of the module object,
/// including through a possibly rebound `getattr` or `hasattr`, escapes.
fn module_expression_use(
    expression: Node<'_>,
    source: &str,
    shadowed: &dyn Fn(&str) -> bool,
) -> Option<ModuleMutationFinding> {
    let mut target = expression;
    let mut members = Vec::new();
    while let Some(parent) = target.parent() {
        if parent.kind() != "attribute"
            || parent
                .child_by_field_name("object")
                .is_none_or(|object| object.id() != target.id())
        {
            break;
        }
        members.push(brokk_bifrost_core::text_utils::nfkc_normalize(node_text(
            parent.child_by_field_name("attribute")?,
            source,
        )));
        target = parent;
    }
    if let Some(first) = members.first() {
        if module_type_member(first) {
            return Some(ModuleMutationFinding::Escape(node_source_range(target)));
        }
        return is_binding_target(target)
            .then(|| ModuleMutationFinding::Write(members.join("."), node_source_range(target)));
    }
    if let Some(args) = expression.parent().filter(|p| p.kind() == "argument_list")
        && let Some(call) = args.parent().filter(|p| p.kind() == "call")
        && let Some(function) = call
            .child_by_field_name("function")
            .filter(|f| f.kind() == "identifier")
        && let name = brokk_bifrost_core::text_utils::nfkc_normalize(node_text(function, source))
        && let Some(name) = PYTHON_REFLECTION_BUILTINS
            .into_iter()
            .find(|builtin| name == *builtin)
        && !shadowed(name)
    {
        let mut cursor = args.walk();
        let mut arguments = args
            .named_children(&mut cursor)
            .filter(|n| n.kind() != "comment");
        if arguments.next() == Some(expression) {
            if name == "hasattr" {
                return None;
            }
            if let Some(member) = arguments
                .next()
                .and_then(|n| python_plain_string_literal(n, source))
                && !module_type_member(member)
            {
                return None;
            }
        }
    }
    Some(ModuleMutationFinding::Escape(node_source_range(expression)))
}

fn python_module_table_alias_binding_use(
    node: Node<'_>,
    source: &str,
    aliases: &HashSet<String>,
) -> bool {
    if node.kind() != "identifier" {
        return false;
    }
    let name = node_text(node, source);
    if !aliases.contains(name) {
        return false;
    }
    if is_binding_target(node) {
        return true;
    }
    node.parent().is_some_and(|assignment| {
        assignment.kind() == "assignment"
            && assignment
                .child_by_field_name("right")
                .is_some_and(|right| right.id() == node.id())
            && crate::imports::python_assignment_chain(assignment)
                .0
                .iter()
                .all(|target| {
                    target.kind() == "identifier" && aliases.contains(node_text(*target, source))
                })
    })
}

/// Find writes to one imported external class member in this file.
///
/// The class identities are qualified names taken from one exact active model
/// record (including its exact aliases). Import binders turn those identities
/// into local AST paths; source spelling alone never establishes the class.
/// Dynamic `setattr` names are treated as possible replacement writes.
pub fn python_external_class_member_mutation(
    root: Node<'_>,
    source: &str,
    class_identities: &[&str],
    member: &str,
    max_nodes: usize,
) -> Option<PythonModuleMemberMutation> {
    let bindings = python_import_bindings_from_tree(root, source);
    let Some(aliases) =
        python_external_class_aliases(root, source, &bindings, class_identities, max_nodes)
    else {
        return Some(PythonModuleMemberMutation::Budget);
    };
    let mut budget = NodeBudget::new(max_nodes);
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            return Some(PythonModuleMemberMutation::Budget);
        }
        if node.kind() == "attribute"
            && node
                .child_by_field_name("attribute")
                .is_some_and(|attribute| node_text(attribute, source) == member)
            && is_binding_target(node)
            && let Some(object) = node.child_by_field_name("object")
            && python_external_class_expression(
                object,
                source,
                &bindings,
                class_identities,
                &aliases,
            )
        {
            return Some(PythonModuleMemberMutation::Write(node_source_range(node)));
        }
        if node.kind() == "call"
            && python_setattr_may_replace_class_member(
                node,
                source,
                &bindings,
                class_identities,
                member,
                &aliases,
            )
        {
            return Some(PythonModuleMemberMutation::Write(node_source_range(node)));
        }
        if node.kind() == "call"
            && python_mock_patch_may_replace_class_member(
                node,
                source,
                &bindings,
                class_identities,
                member,
                &aliases,
            )
        {
            return Some(PythonModuleMemberMutation::Write(node_source_range(node)));
        }
        if node.kind() == "identifier"
            && python_class_alias_visible_at(node_text(node, source), node, source, &aliases)
            && python_class_alias_escapes_at(node, source, &aliases)
        {
            return Some(PythonModuleMemberMutation::Escape(node_source_range(node)));
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    None
}

#[derive(Clone)]
struct PythonExternalClassAlias {
    name: String,
    scope_start_byte: usize,
    scope_end_byte: usize,
}

fn python_external_class_aliases(
    root: Node<'_>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
    class_identities: &[&str],
    max_nodes: usize,
) -> Option<Vec<PythonExternalClassAlias>> {
    let mut budget = NodeBudget::new(max_nodes);
    let mut assignments = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !budget.visit() {
            return None;
        }
        if matches!(node.kind(), "assignment" | "annotated_assignment")
            && let Some(target) = node.child_by_field_name("left")
            && target.kind() == "identifier"
            && let Some(value) = node.child_by_field_name("right")
        {
            let scope = python_alias_scope(node);
            assignments.push((
                node_text(target, source).to_owned(),
                value,
                scope.start_byte(),
                scope.end_byte(),
            ));
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }

    let mut aliases = Vec::<PythonExternalClassAlias>::new();
    loop {
        let before = aliases.len();
        for (name, value, scope_start_byte, scope_end_byte) in &assignments {
            if python_external_class_expression(
                *value,
                source,
                bindings,
                class_identities,
                &aliases,
            ) && !aliases.iter().any(|alias| {
                alias.name == *name
                    && alias.scope_start_byte == *scope_start_byte
                    && alias.scope_end_byte == *scope_end_byte
            }) {
                aliases.push(PythonExternalClassAlias {
                    name: name.clone(),
                    scope_start_byte: *scope_start_byte,
                    scope_end_byte: *scope_end_byte,
                });
            }
        }
        if aliases.len() == before {
            return Some(aliases);
        }
    }
}

fn python_alias_scope(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "module" | "class_definition" | "function_definition" | "lambda"
        ) {
            return parent;
        }
        node = parent;
    }
    node
}

fn python_external_class_expression(
    expression: Node<'_>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
    class_identities: &[&str],
    aliases: &[PythonExternalClassAlias],
) -> bool {
    if python_imported_class_expression(expression, source, bindings, class_identities) {
        return true;
    }
    let Some((root, path)) = python_static_path(expression, source) else {
        return false;
    };
    path.len() == 1 && python_class_alias_visible_at(node_text(root, source), root, source, aliases)
}

fn python_class_alias_visible_at(
    name: &str,
    reference: Node<'_>,
    source: &str,
    aliases: &[PythonExternalClassAlias],
) -> bool {
    if !aliases.iter().any(|alias| alias.name == name) {
        return false;
    }
    let mut current = reference;
    while let Some(scope) = nearest_scope(current) {
        if aliases.iter().any(|alias| {
            alias.name == name
                && alias.scope_start_byte == scope.start_byte()
                && alias.scope_end_byte == scope.end_byte()
        }) {
            return true;
        }
        match scope.kind() {
            "function_definition" | "lambda" => {
                let parameters = scope
                    .child_by_field_name("parameters")
                    .into_iter()
                    .flat_map(|parameters| {
                        let mut cursor = parameters.walk();
                        parameters
                            .named_children(&mut cursor)
                            .filter_map(|parameter| python_parameter_name(parameter, source))
                            .collect::<Vec<_>>()
                    });
                let Some(inventory) =
                    PythonLexicalScopeInventory::collect_bounded(scope, source, parameters, || {
                        true
                    })
                else {
                    return true;
                };
                match inventory.name_resolution_at(name, reference) {
                    PythonLexicalNameResolution::Local => return false,
                    PythonLexicalNameResolution::Global => break,
                    PythonLexicalNameResolution::Nonlocal
                    | PythonLexicalNameResolution::Unbound => {}
                }
            }
            "module" => return false,
            // Class names are not enclosing bindings for method bodies. A
            // class-body alias itself was handled above.
            "class_definition" => {}
            _ => unreachable!("nearest_scope returns only Python lexical scopes"),
        }
        current = scope;
    }
    aliases.iter().any(|alias| {
        alias.name == name
            && alias.scope_start_byte == 0
            && reference.start_byte() < alias.scope_end_byte
    })
}

fn nearest_scope(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "module" | "class_definition" | "function_definition" | "lambda"
        ) {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn python_class_alias_escapes_at(
    node: Node<'_>,
    source: &str,
    aliases: &[PythonExternalClassAlias],
) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(
            parent.kind(),
            "function_definition" | "lambda" | "class_definition" | "module"
        ) {
            return false;
        }
        if parent.kind() == "argument_list"
            && parent.parent().is_some_and(|call| call.kind() == "call")
        {
            return true;
        }
        if matches!(parent.kind(), "return_statement" | "yield") {
            return true;
        }
        if matches!(parent.kind(), "list" | "tuple" | "set" | "dictionary") {
            return true;
        }
        if matches!(parent.kind(), "assignment" | "annotated_assignment")
            && parent.child_by_field_name("right").is_some_and(|right| {
                right.start_byte() <= node.start_byte() && node.end_byte() <= right.end_byte()
            })
        {
            let Some(target) = parent.child_by_field_name("left") else {
                return true;
            };
            if target.kind() == "identifier"
                && python_class_alias_visible_at(node_text(target, source), target, source, aliases)
            {
                return false;
            }
            return true;
        }
        current = parent;
    }
    false
}

fn python_setattr_may_replace_class_member(
    call: Node<'_>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
    class_identities: &[&str],
    member: &str,
    aliases: &[PythonExternalClassAlias],
) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let imported_setattr = python_imported_path(function, source, bindings)
        .is_some_and(|path| path == ["builtins", "setattr"]);
    let builtin_setattr = python_static_path(function, source).is_some_and(|(root, path)| {
        path == ["setattr"]
            && !matches!(
                python_name_resolution_at(node_text(root, source), root, source),
                PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal
            )
    });
    if !imported_setattr && !builtin_setattr {
        return false;
    }
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = arguments.walk();
    let positional = arguments
        .named_children(&mut cursor)
        .filter(|argument| argument.kind() != "keyword_argument")
        .collect::<Vec<_>>();
    let [object, name, ..] = positional.as_slice() else {
        return false;
    };
    if !python_external_class_expression(*object, source, bindings, class_identities, aliases) {
        return false;
    }
    python_plain_string_literal(*name, source).is_none_or(|name| name == member)
}

fn python_mock_patch_may_replace_class_member(
    call: Node<'_>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
    class_identities: &[&str],
    member: &str,
    aliases: &[PythonExternalClassAlias],
) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(function_path) = python_imported_path(function, source, bindings) else {
        return false;
    };
    let patch_object = function_path == ["unittest", "mock", "patch", "object"];
    let patch_class_path = function_path == ["unittest", "mock", "patch"];
    if !patch_object && !patch_class_path {
        return false;
    }
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = arguments.walk();
    let positional = arguments
        .named_children(&mut cursor)
        .filter(|argument| argument.kind() != "keyword_argument")
        .collect::<Vec<_>>();
    let Some(target) = positional.first().copied() else {
        return false;
    };
    if patch_object {
        let Some(name) = positional.get(1).copied() else {
            return false;
        };
        return python_external_class_expression(
            target,
            source,
            bindings,
            class_identities,
            aliases,
        ) && python_plain_string_literal(name, source).is_none_or(|name| name == member);
    }
    let Some(target_path) = python_plain_string_literal(target, source) else {
        return false;
    };
    class_identities
        .iter()
        .any(|class| target_path == *class || target_path == format!("{class}.{member}"))
}

fn import_binding_owned_by(
    binding: &crate::imports::PythonImportBinding,
    function: Node<'_>,
) -> bool {
    binding.is_function_scoped()
        && binding.scope_start_byte == function.start_byte()
        && binding.scope_end_byte == function.end_byte()
}

fn python_imported_path(
    expression: Node<'_>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
) -> Option<Vec<String>> {
    let (root, expression_path) = python_static_path(expression, source)?;
    let root_name = node_text(root, source);
    if !bindings
        .iter()
        .any(|binding| binding.local_name == root_name)
    {
        return None;
    }
    let owner = match python_name_binding_owner_at(root_name, root, source) {
        PythonNameBindingOwner::Module => None,
        PythonNameBindingOwner::Comprehension => return None,
        PythonNameBindingOwner::Function {
            function,
            unique_import: true,
        } => Some(function),
        PythonNameBindingOwner::Function {
            unique_import: false,
            ..
        } => return None,
    };
    let latest_import = bindings
        .iter()
        .filter(|binding| {
            binding.local_name == root_name
                && owner.is_none_or(|function| import_binding_owned_by(binding, function))
                && binding.start_byte <= root.start_byte()
                && binding.scope_start_byte <= root.start_byte()
                && root.end_byte() <= binding.scope_end_byte
        })
        .map(|binding| binding.start_byte)
        .max()?;
    let binding = bindings.iter().find(|binding| {
        binding.local_name == root_name
            && owner.is_none_or(|function| import_binding_owned_by(binding, function))
            && binding.start_byte == latest_import
            && binding.scope_start_byte <= root.start_byte()
            && root.end_byte() <= binding.scope_end_byte
    })?;
    let qualified_prefix = if binding.consumed_attributes > 0 {
        binding.qualified_name.split('.').next()?
    } else {
        binding.qualified_name.as_str()
    };
    let mut qualified_path = qualified_prefix
        .split('.')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    qualified_path.extend(expression_path.into_iter().skip(1));
    Some(qualified_path)
}

fn python_imported_class_expression(
    expression: Node<'_>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
    class_identities: &[&str],
) -> bool {
    let Some(path) = python_imported_path(expression, source, bindings) else {
        return false;
    };
    class_identities.iter().any(|identity| {
        identity
            .split('.')
            .map(str::to_owned)
            .eq(path.iter().cloned())
    })
}

fn python_static_path<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Vec<String>)> {
    let mut current = node;
    let mut attributes = Vec::new();
    loop {
        if current.kind() == "identifier" {
            attributes.reverse();
            let mut path = Vec::with_capacity(attributes.len() + 1);
            path.push(node_text(current, source).to_owned());
            path.extend(attributes);
            return Some((current, path));
        }
        if current.kind() != "attribute" {
            return None;
        }
        let attribute = current.child_by_field_name("attribute")?;
        attributes.push(node_text(attribute, source).to_owned());
        current = current.child_by_field_name("object")?;
    }
}

fn module_import_binding_name(binding: &crate::imports::PythonImportBinding) -> &str {
    if binding.consumed_attributes > 0 {
        binding
            .qualified_name
            .split('.')
            .next()
            .expect("import name has a root")
    } else {
        &binding.qualified_name
    }
}

/// The member that `(module).member()` calls, when `expression` is the module
/// in parentheses.
///
/// Every other parenthesized use of a module stays an escape. A dunder member
/// such as `__setattr__` can replace the others.
fn called_member<'source>(expression: Node<'_>, source: &'source str) -> Option<Cow<'source, str>> {
    let attribute = python_enclosing_attribute(expression)?;
    let call = attribute.parent().filter(|call| call.kind() == "call")?;
    let member = node_text(attribute.child_by_field_name("attribute")?, source);
    let member = brokk_bifrost_core::text_utils::nfkc_normalize(member);
    (call.child_by_field_name("function") == Some(attribute) && !member.starts_with("__"))
        .then_some(member)
}

/// Classify one occurrence of a name bound to the module object.
fn module_binding_use(
    node: Node<'_>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
    table_aliases: &HashSet<String>,
    module: &str,
    bound_module: Option<&str>,
    shadowed: &dyn Fn(&str) -> bool,
) -> Option<ModuleMutationFinding> {
    let Some(parent) = node.parent() else {
        return Some(ModuleMutationFinding::Escape(node_source_range(node)));
    };
    if matches!(
        parent.kind(),
        "import_statement" | "import_from_statement" | "aliased_import" | "dotted_name"
    ) {
        return None;
    }
    if is_name_binding_or_declaration(node) {
        return None;
    }
    let mut expression = node;
    if let Some(bound) = bound_module {
        let suffix = module
            .strip_prefix(bound)
            .expect("selected import is a module prefix");
        if let Some(suffix) = suffix.strip_prefix('.') {
            for segment in suffix.split('.') {
                let Some(parent) = expression.parent().filter(|parent| {
                    parent.kind() == "attribute"
                        && parent
                            .child_by_field_name("object")
                            .is_some_and(|object| object.id() == expression.id())
                }) else {
                    // Calling `segment` calls the queried module or its package.
                    let harmless =
                        called_member(expression, source).is_some_and(|member| member != segment);
                    return (!harmless)
                        .then(|| ModuleMutationFinding::Escape(node_source_range(expression)));
                };
                let name = parent.child_by_field_name("attribute")?;
                let name = brokk_bifrost_core::text_utils::nfkc_normalize(node_text(name, source));
                if name != segment {
                    // A package's own namespace holds the submodule binding.
                    return module_type_member(&name)
                        .then(|| ModuleMutationFinding::Escape(node_source_range(parent)));
                }
                expression = parent;
            }
        }
    }
    if bound_module.is_none() && !table_aliases.contains(node_text(node, source)) {
        let imported = python_imported_path(node, source, bindings);
        if imported
            .as_ref()
            .is_none_or(|path| path.join(".") != module)
        {
            return Some(ModuleMutationFinding::Escape(node_source_range(node)));
        }
    }
    // `(os).getcwd()` calls an ordinary member of the bound module. A
    // `sys.modules` result keeps no such exemption.
    if called_member(expression, source).is_some() {
        return None;
    }
    module_expression_use(expression, source, shadowed)
}

/// A test-helper call whose effect on its arguments is known.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PythonTestHelperCall<'tree> {
    /// `unittest.mock.patch(target, ...)`.
    MockPatch,
    /// `unittest.mock.patch.dict(in_dict, values, clear=...)`.
    MockPatchDict,
    /// `<receiver>.setitem(dic, name, value)`, a pytest `MonkeyPatch` method
    /// when the receiver is one.
    MonkeyPatchSetItem(Node<'tree>),
    /// `<receiver>.delitem(dic, name, raising=...)`.
    MonkeyPatchDelItem(Node<'tree>),
}

fn python_test_helper_call<'tree>(
    call: Node<'tree>,
    source: &str,
    bindings: &[crate::imports::PythonImportBinding],
) -> Option<PythonTestHelperCall<'tree>> {
    let function = call.child_by_field_name("function")?;
    if let Some(path) = python_imported_path(function, source, bindings)
        && let Some(patch) = path.windows(2).rposition(|pair| pair == ["mock", "patch"])
    {
        return match &path[patch + 2..] {
            [] => Some(PythonTestHelperCall::MockPatch),
            [method] if method == "dict" => Some(PythonTestHelperCall::MockPatchDict),
            _ => None,
        };
    }
    if function.kind() != "attribute" {
        return None;
    }
    let receiver = function.child_by_field_name("object")?;
    match node_text(function.child_by_field_name("attribute")?, source) {
        "setitem" => Some(PythonTestHelperCall::MonkeyPatchSetItem(receiver)),
        "delitem" => Some(PythonTestHelperCall::MonkeyPatchDelItem(receiver)),
        _ => None,
    }
}

/// The dotted target a `mock.patch("module.member")` call replaces.
fn python_mock_patch_target<'source>(
    call: Node<'_>,
    source: &'source str,
    bindings: &[crate::imports::PythonImportBinding],
) -> Option<&'source str> {
    if python_test_helper_call(call, source, bindings) != Some(PythonTestHelperCall::MockPatch) {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let target = arguments.named_children(&mut cursor).next()?;
    python_plain_string_literal(target, source)
}

impl From<PythonRuntimeReadFacts>
    for brokk_bifrost_core::analyzer::language_knowledge::RuntimeReadFacts
{
    fn from(facts: PythonRuntimeReadFacts) -> Self {
        use brokk_bifrost_core::analyzer::language_knowledge::*;
        Self {
            reads: facts
                .reads
                .into_iter()
                .map(|read| RuntimeRead {
                    root_name: read.root_name,
                    container: read.container,
                    access: match read.access {
                        PythonRuntimeAccessKey::Property(value) => {
                            RuntimeAccessKey::Property(value)
                        }
                        PythonRuntimeAccessKey::Index(value) => RuntimeAccessKey::Index(value),
                        PythonRuntimeAccessKey::Dynamic => RuntimeAccessKey::Dynamic,
                        PythonRuntimeAccessKey::Unsupported => RuntimeAccessKey::Unsupported,
                    },
                    range: read.range,
                    container_range: read.container_range,
                    candidate_anchor: read.candidate_anchor,
                    lexical_resolution: match read.lexical_resolution {
                        PythonRuntimeRootResolution::ImportedModule => {
                            RuntimeRootResolution::ImportedModule
                        }
                        PythonRuntimeRootResolution::LexicallyBound => {
                            RuntimeRootResolution::LexicallyBound
                        }
                        PythonRuntimeRootResolution::Unknown => RuntimeRootResolution::Unknown,
                    },
                    mutation: match read.mutation {
                        PythonRuntimeMutationEvidence::NoKnownWrite => {
                            RuntimeMutationEvidence::NoKnownWrite
                        }
                        PythonRuntimeMutationEvidence::KnownWrite => {
                            RuntimeMutationEvidence::KnownWrite
                        }
                        PythonRuntimeMutationEvidence::KnownWriteAndUnknownEffects => {
                            RuntimeMutationEvidence::KnownWriteAndUnknownEffects
                        }
                        PythonRuntimeMutationEvidence::UnknownEffects => {
                            RuntimeMutationEvidence::UnknownEffects
                        }
                    },
                    accessor: match read.accessor {
                        PythonRuntimeAccessorCoverage::NoKnownAccessorEffects => {
                            RuntimeAccessorCoverage::NoKnownAccessorEffects
                        }
                        PythonRuntimeAccessorCoverage::UnknownAccessorEffects => {
                            RuntimeAccessorCoverage::UnknownAccessorEffects
                        }
                    },
                })
                .collect(),
            writes: facts
                .writes
                .into_iter()
                .map(|write| write.root_name)
                .collect(),
            visited_nodes: facts.visited_nodes,
            complete: facts.complete,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn runtime_knowledge_hook_matches_extractor() {
        use brokk_bifrost_core::analyzer::language_knowledge::{
            LanguageKnowledge, RuntimeReadFacts,
        };
        let source =
            "import os\nimport sys\nx = os.environ['HOME']\nsys.argv[1] = 'x'\ny = sys.argv[n]\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        for cap in [0, 1, 64] {
            let expected: RuntimeReadFacts =
                extract_python_runtime_reads(tree.root_node(), source, cap).into();
            assert_eq!(
                crate::PythonKnowledge.runtime_reads(tree.root_node(), source, cap),
                Some(expected)
            );
        }
    }

    use super::*;

    fn facts(source: &str) -> PythonRuntimeReadFacts {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("python grammar loads");
        let tree = parser.parse(source, None).expect("fixture parses");
        extract_python_runtime_reads(tree.root_node(), source, 64)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "6b123df7cc68: quicksilver round 6 on brokk-bifrost-python: module alias exhaustion certified mutation-free"
    )]
    fn qs6_module_mutation_budget_is_not_absence() {
        let source = "import os\nos.system = fake\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        for budget in [0, 1, 2] {
            assert_eq!(
                python_module_member_mutation(
                    tree.root_node(),
                    source,
                    "test",
                    "os",
                    "system",
                    budget
                ),
                Some(PythonModuleMemberMutation::Budget),
                "budget={budget}"
            );
        }
        assert!(
            python_module_member_mutation(tree.root_node(), source, "test", "os", "system", 4096)
                .is_some()
        );
    }

    /// Whatever module the recording walk asked about, a file's reach may
    /// exclude a module only where that module's own walk, under the same
    /// budget, ends at the file's end with no finding.
    #[test]
    fn a_reach_excludes_only_modules_whose_own_walk_finds_nothing() {
        const MODULES: [&str; 9] = [
            "a",
            "a.b",
            "a.b.c",
            "ab",
            "os",
            "sys",
            "alias",
            "unittest.mock",
            "missing",
        ];
        for (source, excluded) in [
            (
                "import importlib\nimportlib.import_module('a.b').x = f\n",
                7,
            ),
            ("__import__('a.b').x = f\n", 6),
            ("__import__(name).x = f\n", 0),
            ("import importlib\nimp = importlib.import_module\n", 9),
            ("import importlib\nimp = [importlib.import_module]\n", 0),
            ("from importlib import *\nimport_module('a.b').x = f\n", 7),
            ("obj.import_module(name).x = f\n", 0),
            ("vars(__builtins__)\n", 0),
            ("getattr(x, '__import__')\n", 0),
            ("import os\nvalue = os.getcwd()\n", 8),
            ("import a.b\na.b.c = fake\n", 6),
            ("import a.b as x\nx.c.d = fake\n", 7),
            ("from a import b\nb.c.d = fake\n", 7),
            ("def f():\n    import os\n    os.x = fake\n", 8),
            (
                "from unittest import mock as m\np = m.patch\nm.patch('a.b.c')\nm.patch('ab')\n",
                6,
            ),
            ("import unittest.mock\nunittest.mock.patch('os.x')\n", 7),
            // A package's namespace patch reaches its submodules too.
            ("from unittest import mock\nmock.patch('a.__class__')\n", 5),
            // Binding targets charge more than one visit for some nodes.
            (
                "with f() as (x, (y, [z, *w])), g() as q:\n    for i, (j, k) in x:\n        a, (b, c) = d = i\n",
                9,
            ),
            // A `sys.modules` use needs a walk for every module.
            ("import sys\nsys.modules['a'].x = fake\n", 0),
            ("def f(x):\n    return x.modules\n", 0),
            ("def f(x):\n    return x.y.modules['a']\n", 0),
            (
                "from unittest.mock import patch\npatch.dict('sys.modules', {'a': b})\n",
                0,
            ),
            (
                "from unittest.mock import patch\npatch.dict(in_dict='sys.modules', a=b)\n",
                0,
            ),
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            let walk = |module, max_nodes| {
                let root = tree.root_node();
                python_module_mutation_facts_with_reach(root, source, "test", module, max_nodes)
            };
            let empty =
                |facts: &PythonModuleMutationFacts| facts.named.is_empty() && facts.end.is_none();
            let reaches = MODULES
                .into_iter()
                .filter_map(|module| walk(module, usize::MAX).1)
                .collect::<Vec<_>>();
            let Some(reach) = reaches.first() else {
                assert_eq!(excluded, 0, "{source}: a completed walk records the reach");
                continue;
            };
            assert!(reaches.iter().all(|other| other == reach), "{source}");
            let cost = reach.visited;
            let mut found = 0;
            for module in MODULES {
                assert!(!reach.excludes(module, cost - 1), "{source}: {module}");
                for max_nodes in [cost, cost + 1, usize::MAX] {
                    if reach.excludes(module, max_nodes) {
                        assert!(empty(&walk(module, max_nodes).0), "{source}: {module}");
                    }
                }
                if reach.excludes(module, cost) {
                    found += 1;
                    assert_eq!(
                        walk(module, cost - 1).0.end,
                        Some(PythonModuleMemberMutation::Budget),
                        "{source}: {module}"
                    );
                }
            }
            assert_eq!(found, excluded, "{source}");
        }
    }

    // Python's integer grammar admits radix prefixes and digit separators.
    // The u128 representation deliberately refuses larger literal magnitudes.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "6b123df7cc68: quicksilver round 6 on brokk-bifrost-python: runtime indices lost radix and separator literals"
    )]
    fn qs6_runtime_key_shapes() {
        use PythonRuntimeAccessKey::{Dynamic, Index, Property, Unsupported};
        for (key, expected) in [
            ("0", Index(0)),
            ("0x1", Index(1)),
            ("0b1", Index(1)),
            ("0o7", Index(7)),
            ("1_0", Index(10)),
            ("340282366920938463463374607431768211455", Index(u128::MAX)),
            ("340282366920938463463374607431768211456", Unsupported),
            ("1:3", Unsupported),
            ("1, 2", Unsupported),
            ("1,", Unsupported),
            ("(1, 2)", Unsupported),
            ("name", Dynamic),
            ("\"HOME\"", Property("HOME".into())),
        ] {
            let source = format!("import sys\nvalue = sys.argv[{key}]\n");
            let facts = facts(&source);
            assert!(facts.complete, "{facts:?}");
            assert_eq!(facts.reads.len(), 1, "{facts:?}");
            assert_eq!(facts.reads[0].access, expected, "{key}");
        }
    }

    #[test]
    fn qs6_runtime_extraction_bounds() {
        let source = "pass\n".repeat(100);
        let tree = crate::declarations::parse_python_tree(&source).unwrap();
        let empty = extract_python_runtime_reads(tree.root_node(), &source, 1);
        assert!(empty.complete, "{empty:?}");
        assert!(empty.visited_nodes > 64, "{empty:?}");
        let source = "import sys\nx = sys.argv[1]\ny = sys.argv[2]\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        for cap in [0, 1, 2, 3] {
            let facts = extract_python_runtime_reads(tree.root_node(), source, cap);
            assert_eq!(facts.reads.len(), cap.min(2), "{facts:?}");
            assert_eq!(facts.complete, cap > 2, "{facts:?}");
        }
    }

    /// The DataFlowBench template-1 positive shape.
    #[test]
    fn imported_module_environment_subscript_is_a_pristine_keyed_read() {
        let source = "import os\n\n\ndef run():\n    command = os.environ[\"DFB\"]\n    os.system(command)\n";
        let facts = facts(source);
        assert!(facts.complete, "{facts:#?}");
        let [read] = facts.reads.as_slice() else {
            panic!("exactly one keyed read: {facts:#?}");
        };
        assert_eq!(read.root_name, "os");
        assert_eq!(read.container, "environ");
        assert_eq!(
            read.access,
            PythonRuntimeAccessKey::Property("DFB".to_owned())
        );
        assert_eq!(
            read.lexical_resolution,
            PythonRuntimeRootResolution::ImportedModule
        );
        assert_eq!(read.mutation, PythonRuntimeMutationEvidence::NoKnownWrite);
        assert_eq!(
            read.accessor,
            PythonRuntimeAccessorCoverage::NoKnownAccessorEffects,
            "the only call runs after the read"
        );
        assert!(facts.writes.is_empty(), "{facts:#?}");
        // The structural seed is the container attribute, which is what an
        // RQL field-access query addresses.
        assert_eq!(
            &source[read.candidate_anchor.start_byte..read.candidate_anchor.end_byte],
            "os.environ"
        );
        assert_eq!(
            &source[read.range.start_byte..read.range.end_byte],
            "os.environ[\"DFB\"]"
        );
    }

    #[test]
    fn imported_module_argv_index_is_a_keyed_read() {
        let facts = facts("import sys\n\n\ndef run():\n    return sys.argv[1]\n");
        let [read] = facts.reads.as_slice() else {
            panic!("exactly one keyed read: {facts:#?}");
        };
        assert_eq!(read.root_name, "sys");
        assert_eq!(read.container, "argv");
        assert_eq!(read.access, PythonRuntimeAccessKey::Index(1));
    }

    /// A parameter named `os` is not the module, and the syntax proves it
    /// without comparing spellings anywhere else.
    #[test]
    fn a_shadowed_module_name_is_not_a_read() {
        let facts = facts("import os\n\n\ndef run(os):\n    return os.environ[\"DFB\"]\n");
        assert!(facts.reads.is_empty(), "{facts:#?}");
    }

    #[test]
    fn a_local_container_name_is_not_a_read() {
        let facts =
            facts("def run():\n    environ = {\"DFB\": \"x\"}\n    return environ[\"DFB\"]\n");
        assert!(facts.reads.is_empty(), "{facts:#?}");
        assert!(facts.writes.is_empty(), "{facts:#?}");
    }

    #[test]
    fn an_unrelated_module_spelled_os_is_not_a_read() {
        let facts = facts("from mypkg import os\n\n\ndef run():\n    return os.environ[\"DFB\"]\n");
        assert!(facts.reads.is_empty(), "{facts:#?}");
    }

    #[test]
    fn a_dynamic_key_stays_a_read_with_no_static_key() {
        let facts = facts("import os\n\n\ndef run(name):\n    return os.environ[name]\n");
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(read.access, PythonRuntimeAccessKey::Dynamic);
    }

    #[test]
    fn a_container_write_refutes_every_read_of_that_container() {
        let facts = facts(
            "import os\n\n\ndef run():\n    os.environ[\"A\"] = \"1\"\n    return os.environ[\"B\"]\n",
        );
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(read.mutation, PythonRuntimeMutationEvidence::KnownWrite);
        let [write] = facts.writes.as_slice() else {
            panic!("one write: {facts:#?}");
        };
        assert_eq!(write.target, PythonRuntimeWriteTarget::Key);
        assert_eq!(write.container.as_deref(), Some("environ"));
    }

    #[test]
    fn a_container_method_receiver_refutes_the_pristine_claim() {
        let facts = facts(
            "import os\n\n\ndef run():\n    os.environ.update({})\n    return os.environ[\"B\"]\n",
        );
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(
            read.mutation,
            PythonRuntimeMutationEvidence::KnownWriteAndUnknownEffects
        );
    }

    #[test]
    fn a_module_object_escape_refutes_every_container() {
        let facts =
            facts("import os\n\n\ndef run(sink):\n    sink(os)\n    return os.environ[\"B\"]\n");
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(
            read.mutation,
            PythonRuntimeMutationEvidence::KnownWriteAndUnknownEffects
        );
        assert!(
            facts
                .writes
                .iter()
                .any(|write| write.target == PythonRuntimeWriteTarget::ModuleEscape),
            "{facts:#?}"
        );
    }

    #[test]
    fn a_call_before_the_read_leaves_accessor_coverage_open() {
        let facts = facts(
            "import os\n\n\ndef run(prepare):\n    prepare()\n    return os.environ[\"B\"]\n",
        );
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(
            read.accessor,
            PythonRuntimeAccessorCoverage::UnknownAccessorEffects
        );
    }

    /// A call in a sibling function cannot run before this read, so it must
    /// not poison it: a reviewed sink call shares a module with its source.
    #[test]
    fn a_call_in_another_function_does_not_poison_the_read() {
        let source = "import os\n\n\ndef other(prepare):\n    prepare()\n\n\ndef run():\n    return os.environ[\"B\"]\n";
        let facts = facts(source);
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(
            read.accessor,
            PythonRuntimeAccessorCoverage::NoKnownAccessorEffects
        );
    }

    #[test]
    fn a_call_later_in_the_same_loop_can_precede_the_read() {
        let source = "import os\n\n\ndef run(items, prepare):\n    for item in items:\n        value = os.environ[\"B\"]\n        prepare(value)\n";
        let facts = facts(source);
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(
            read.accessor,
            PythonRuntimeAccessorCoverage::UnknownAccessorEffects
        );
    }

    #[test]
    fn an_aliased_import_keeps_the_absolute_module_identity() {
        let facts =
            facts("import os as operating\n\n\ndef run():\n    return operating.environ[\"B\"]\n");
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(read.binding_name, "operating");
        assert_eq!(read.root_name, "os");
    }

    /// `import os` beside `import os.path` binds the same package, which the
    /// DataFlowBench propagator cell spells.
    #[test]
    fn a_submodule_import_agrees_with_its_package_binding() {
        let facts =
            facts("import os\nimport os.path\n\n\ndef run():\n    return os.environ[\"B\"]\n");
        let [read] = facts.reads.as_slice() else {
            panic!("one read: {facts:#?}");
        };
        assert_eq!(read.root_name, "os");
    }

    #[test]
    fn a_module_scope_rebinding_of_the_import_name_is_not_a_read() {
        let facts = facts("import os\n\nos = None\n\n\ndef run():\n    return os.environ[\"B\"]\n");
        assert!(facts.reads.is_empty(), "{facts:#?}");
    }
}

#[cfg(test)]
mod module_member_tests {
    use super::*;

    fn mutation(source: &str, member: &str) -> Option<PythonModuleMemberMutation> {
        mutation_in(source, "os", member)
    }

    fn mutation_in(source: &str, module: &str, member: &str) -> Option<PythonModuleMemberMutation> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("python grammar loads");
        let tree = parser.parse(source, None).expect("fixture parses");
        python_module_member_mutation(tree.root_node(), source, "test", module, member, 4096)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21010: a parenthesized read of a module withdrew every fact about it, and a parenthesized write or del of its member was missed"
    )]
    fn parenthesized_module_uses_escape_unless_a_member_is_called() {
        for body in [
            "(os).getcwd()",
            "((os)).getcwd()",
            "( # c\n    os).getcwd()",
            "here = (os).getcwd()",
            "mode = (os.chmod)",
        ] {
            assert_eq!(
                None,
                mutation(&format!("import os\n{body}\n"), "chmod"),
                "{body}"
            );
        }
        for (module, body) in [
            ("os", "(os).chmod = f"),
            ("os", "(os.chmod) = f"),
            ("os", "(os.chmod) += f"),
            ("os", "(os).chmod, other = f, g"),
            ("os", "for (os).chmod in fs:\n    pass"),
            ("os", "with cm as os.chmod:\n    pass"),
            ("os", "with cm as (os).chmod:\n    pass"),
            ("os", "del (os.chmod)"),
            ("os", "del (os).chmod"),
            ("os", "del other, (os.chmod)"),
            ("os", "del (other, os.chmod)"),
            ("os", "del [os.chmod]"),
            ("os", "setattr((os), 'chmod', f)"),
            ("os", "getattr((os), name)['chmod'] = f"),
            ("os", "leak((os))"),
            ("os", "(os) += repl"),
            ("os", "((os)) += repl"),
            ("os", "(os).__class__ = M"),
            ("os", "(os).__dict__.update(chmod=f)"),
            ("os", "(os).__setattr__('chmod', f)"),
            ("os", "(os)._\u{ff3f}setattr__('chmod', f)"),
            ("os", "(os).getenv.__globals__['chmod'] = f"),
            ("os", "(os).path.os.chmod = f"),
            ("sys", "(sys).modules['os'].chmod = f"),
            ("sys", "m = (sys).modules['os']\nm.chmod = f"),
            ("sys", "sys.modules['x'] = (sys).modules['os']"),
            ("sys", "m = (sys).modules[key]\nm.chmod = f"),
            ("sys", "(sys.modules)['os'].chmod = f"),
            ("sys", "(sys.modules['os']).chmod = f"),
            ("sys", "(sys).modules.get('os').chmod = f"),
            ("sys", "(sys.modules['os']) = f"),
            ("sys", "m = sys.modules['os']\nm += repl"),
            ("sys", "m = sys.modules['os']\n(m) += repl"),
            (
                "sys, shutil",
                "sys.modules['x'] = (shutil).os\nsys.modules['x'].chmod = f",
            ),
        ] {
            assert!(
                mutation(&format!("import {module}\n{body}\n"), "chmod").is_some(),
                "{body}"
            );
        }
        for body in ["(os).path.join = f", "del (os.path.join)", "(os).path()"] {
            assert!(
                mutation_in(&format!("import os\n{body}\n"), "os.path", "join").is_some(),
                "{body}"
            );
        }
        assert_eq!(
            None,
            mutation_in("import os\n(os).getcwd()\n", "os.path", "join")
        );
        for body in [
            "del (sys.modules['a']), sys.modules['b']",
            "del (sys).modules['unrelated']",
            "x = (sys).modules['unrelated']",
        ] {
            assert_eq!(
                None,
                mutation(&format!("import sys\n{body}\n"), "chmod"),
                "other registry entries do not change os: {body}"
            );
        }
        assert_eq!(
            None,
            mutation_in(
                "import pkg\nkeys = pkg.Widget.__dict__.keys()\n",
                "pkg",
                "other"
            ),
            "a member's own namespace is not the module's"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23090: from-import of a ModuleType member (from os import __dict__) replaced module members without refusing them"
    )]
    fn namespace_imports_escape() {
        for source in [
            "from os import __dict__ as d\nd['getenv'] = f",
            "from os import __setattr__ as s\ns('getenv', f)",
            "from os import (getenv, __dict__ as d, __setattr__ as s)",
            "def f():\n    from os import __dict__",
            "from \u{ff4f}s import __\u{ff44}ict__",
            "from . import __dict__",
            "from .pkg import __class__",
        ] {
            for module in ["os", "os.path"] {
                assert!(
                    matches!(
                        mutation_in(source, module, "getenv"),
                        Some(PythonModuleMemberMutation::Escape(_))
                    ),
                    "{source}: {module}"
                );
            }
            if source.starts_with("from .") {
                assert!(mutation_in(source, "other", "x").is_some());
            } else {
                let tree = crate::declarations::parse_python_tree(source).unwrap();
                let (_, reach) = python_module_mutation_facts_with_reach(
                    tree.root_node(),
                    source,
                    "test",
                    "other",
                    4096,
                );
                let reach = reach.unwrap();
                assert!(reach.excludes("other", 4096));
                assert!(!reach.excludes("os", 4096));
                assert!(!reach.excludes("os.path", 4096));
            }
        }
        for source in [
            "from os.path import __dict__",
            "from os import getenv",
            "from os import path",
        ] {
            assert_eq!(mutation_in(source, "os", "getenv"), None, "{source}");
        }
        // An unaliased dotted import binds its root package, not a namespace.
        assert!(matches!(
            mutation_in("import pkg.sub.__dir__\npkg.handler = f", "pkg", "handler"),
            Some(PythonModuleMemberMutation::Write(_))
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22765: writes through importlib.import_module/__import__ call results replaced module members while the proof stayed certified"
    )]
    fn importer_result_mutations() {
        for (module, member, body) in [
            (
                "importlib",
                "reload",
                "importlib.import_module('importlib').reload = f",
            ),
            (
                "importlib",
                "reload",
                "m = importlib.import_module('importlib'); m.reload = f",
            ),
            (
                "importlib",
                "reload",
                "(importlib).import_module('importlib').reload = f",
            ),
            ("os", "chmod", "importlib.import_module('os').chmod = f"),
            ("os", "chmod", "__import__('os').chmod = f"),
            ("os", "chmod", "importlib.import_module(name).chmod = f"),
            ("os.path", "join", "__import__('os.path').path.join = f"),
            (
                "os.path",
                "join",
                "m = importlib.import_module('os'); m.path.join = f",
            ),
            (
                "os.path",
                "join",
                "m = __import__('os.path'); m.path.join = f",
            ),
            (
                "os",
                "chmod",
                "from importlib import import_module as im; im('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "import builtins; builtins.__import__('os').chmod = f",
            ),
            ("os", "chmod", "importlib.__import__('os').chmod = f"),
            (
                "os",
                "chmod",
                "importlib.import_module(name='os', package='pkg').chmod = f",
            ),
            (
                "os",
                "chmod",
                "a = b = __import__('os'); c = a; c.chmod = f",
            ),
            (
                "os",
                "chmod",
                "m = __import__('os'); m = __import__('json'); m.chmod = f",
            ),
            ("os", "chmod", "__import__('json', level=level).chmod = f"),
            ("os", "chmod", "importlib.import_module('.json').chmod = f"),
            (
                "os",
                "chmod",
                "importlib.import_module('json', *args).chmod = f",
            ),
            (
                "os",
                "chmod",
                "importlib.import_module('os').__dict__.clear()",
            ),
            ("os", "chmod", "consume(importlib.import_module('os'))"),
            (
                "os",
                "chmod",
                "__import__ = other; __import__('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "def f(__import__):\n    pass\n__import__('os').chmod = g",
            ),
            ("os", "chmod", "getattr(importlib, name)"),
            ("os", "chmod", "import builtins; getattr(builtins, name)"),
            (
                "os",
                "chmod",
                "il = importlib; il.import_module('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "il = importlib; other = il; other.import_module('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "im = importlib.import_module; im('os').chmod = f",
            ),
            ("os", "chmod", "imp = [importlib.import_module]"),
            ("os", "chmod", "getattr(importlib, 'import_module')"),
            ("os", "chmod", "map(importlib.import_module, xs)"),
            (
                "os",
                "chmod",
                "il = (importlib); il.import_module('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "import importlib as il\nloader = (il); loader.import_module('os').chmod = f",
            ),
            ("os", "chmod", "loaders = [importlib]"),
            ("os", "chmod", "loader = importlib if ok else other"),
            ("xml", "x", "__import__('xml.etree').x = f"),
            (
                "os.path",
                "join",
                "__import__('os.path', fromlist=['join']).join = f",
            ),
            (
                "os.path",
                "join",
                "__import__('os.path', None, None, names).join = f",
            ),
            ("os", "chmod", "obj.import_module('os').chmod = f"),
            ("os", "chmod", "print(importlib)"),
            (
                "os",
                "chmod",
                "from importlib import *\nimport_module('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "importlib.__dict__['import_module']('os').chmod = f",
            ),
            ("os", "chmod", "importlib.__dict__[k]('os').chmod = f"),
            ("os", "chmod", "vars(importlib)[k]('os').chmod = f"),
            ("os", "chmod", "__builtins__.__import__('os').chmod = f"),
            (
                "os",
                "chmod",
                "import json\njson.__builtins__['__import__']('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "importlib.metadata.import_module('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "from importlib.metadata import import_module as load\nload('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "i = __import__('importlib'); getattr(i, k)('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "import builtins\nhelper.setattr(builtins, 'open', f)",
            ),
            (
                "os",
                "chmod",
                "from importlib import __dict__ as ns\nns[k]('os').chmod = f",
            ),
            (
                "os",
                "chmod",
                "from builtins import __dict__\n__dict__[k]('os')",
            ),
            (
                "os",
                "chmod",
                "from builtins import *\n__import__('os').chmod = f",
            ),
            // Nine literals on one name widen it to any module.
            (
                "os",
                "chmod",
                "m = __import__('a0'); m = __import__('a1'); m = __import__('a2')\n\
                 m = __import__('a3'); m = __import__('a4'); m = __import__('a5')\n\
                 m = __import__('a6'); m = __import__('a7'); m = __import__('a8')\n\
                 m.chmod = f",
            ),
        ] {
            assert!(
                mutation_in(&format!("import importlib\n{body}\n"), module, member).is_some(),
                "{body}"
            );
        }
        for body in [
            "importlib.import_module('plugins.x')",
            "importlib.import_module('os').getcwd()",
            "mod = importlib.import_module(name); mod.setup()",
            "logging.getLogger('a').propagate = False",
            "importlib.import_module('json').dumps = f",
            "m = importlib.import_module(name); m.setup(); foo(m=1)",
            "import builtins\ndef test(monkeypatch):\n    monkeypatch.setattr(builtins, 'open', f)",
            "hasattr(importlib, 'reload'); getattr(importlib, 'reload')",
            "def load(importlib):\n    pass",
            "im = importlib.import_module; im('json').dumps = f",
            // A literal already on the name does not count toward widening.
            "m = __import__('a0'); m = __import__('a1'); m = __import__('a2')\n\
             m = __import__('a3'); m = __import__('a4'); m = __import__('a5')\n\
             m = __import__('a6'); m = __import__('a7'); n = m; n = __import__('a0')\n\
             m = n; m.chmod = f",
        ] {
            assert_eq!(
                mutation_in(&format!("import importlib\n{body}\n"), "os", "chmod"),
                None,
                "{body}"
            );
        }
        // With an empty fromlist `__import__` returns only the top-level package.
        for body in [
            "__import__('xml.etree').x = f",
            "__import__('xml.etree', fromlist=()).x = f",
        ] {
            assert_eq!(
                mutation_in(&format!("{body}\n"), "xml.etree", "x"),
                None,
                "{body}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22765: __dict__ methods, __class__/__setattr__, getattr and a sys.modules alias over an import replaced module members without refusing them"
    )]
    fn module_namespace_reflection_escapes() {
        for (module, body) in [
            ("os", "os.__dict__.update(chmod=f)"),
            ("os", "os.__dict__.setdefault('chmod', f)"),
            ("os", "os.__dict__.pop('chmod')"),
            ("os", "os.__dict__.clear()"),
            ("os", "os.__class__ = M"),
            ("os", "os.__setattr__('chmod', f)"),
            ("os", "os.__delattr__('chmod')"),
            ("os", "os._\u{ff3f}setattr__('chmod', f)"),
            ("os", "s = os.__getattribute__"),
            ("os", "os.\u{ff43}hmod = f"),
            ("os", "getattr(os, '__dict__')['chmod'] = f"),
            ("os", "d = getattr(os, '__dict__')"),
            ("os", "getattr(os, name)['chmod'] = f"),
            ("os", "getattr(os, name)"),
            ("os", "getattr = getattr\ngetattr(os, 'x')"),
            ("os", "getattr = leak\ngetattr(os, 'x')"),
            ("os", "from helper import *\nhasattr(os, 'x')"),
            ("os", "from helper import getattr\ngetattr(os, 'x')"),
            ("os", "def f(getattr):\n    return getattr(os, 'x')"),
            ("os", "[getattr(os, 'x') for getattr in [leak]]"),
            ("os", "(getattr)(os, 'x')"),
            (
                "os",
                "import builtins\nbuiltins.getattr = leak\ngetattr(os, 'x')",
            ),
            (
                "os",
                "from unittest import mock\nmock.patch('os.__class__')",
            ),
            ("sys", "sys.modules['os'].__setattr__('chmod', f)"),
            ("sys", "sys.modules['os'].__dict__.update(chmod=f)"),
            ("sys", "getattr(sys.modules['os'], '__dict__')['chmod'] = f"),
        ] {
            assert!(
                mutation(&format!("import {module}\n{body}\n"), "chmod").is_some(),
                "{body}"
            );
        }
        for body in [
            "os.__dict__['path'] = fake",
            "os.__setattr__('path', fake)",
            "os.__class__ = C",
            "from unittest import mock\nmock.patch('os.__class__', C)",
        ] {
            assert!(
                mutation_in(&format!("import os\n{body}\n"), "os.path", "join").is_some(),
                "a package's namespace holds its submodule: {body}"
            );
        }
        for (module, member, body) in [
            (
                "builtins",
                "open",
                "(sys.modules['builtins']).exec('import builtins; builtins.open = None')",
            ),
            (
                "importlib",
                "reload",
                "(sys.modules['importlib']).import_module('importlib').reload = f",
            ),
        ] {
            assert!(
                mutation_in(&format!("import sys\n{body}\n"), module, member).is_some(),
                "a parenthesized registry result is not a bound module receiver: {body}"
            );
        }
        assert!(
            mutation_in("import os\nos.\u{ff50}ath.join = f\n", "os.path", "join").is_some(),
            "a dotted route segment is an identifier and normalizes"
        );
        // A name a `sys.modules` read may bind is the module even when an
        // import of another module also binds it, and the import reading
        // still counts when the table read names another module.
        for (import, key) in [("fixture.sub", "fixture"), ("fixture", "other")] {
            let source = format!(
                "import sys\nimport {import} as m\nm = sys.modules['{key}']\nm.load_object = f\n"
            );
            assert!(
                mutation_in(&source, "fixture", "load_object").is_some(),
                "{source}"
            );
        }
        for body in [
            "os.__name__",
            "os.__file__",
            "os.__version__",
            "os.__doc__",
            "getattr(os, 'getenv')",
            "getattr(os, 'getenv', None)",
            "\u{ff47}etattr(os, 'getenv')",
            "hasattr(os, 'x')",
            "hasattr(os, name)",
            "os.Logger.__init__(self)",
            "os.getenv('HOME')",
            "f = os.getenv",
            "sorted(xs, key=os.path.basename)",
        ] {
            assert_eq!(
                mutation(&format!("import os\n{body}\n"), "chmod"),
                None,
                "{body}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17762: dotted module member writes escaped the mutation scan"
    )]
    fn dotted_module_import_member_writes() {
        let findings = [
            "import os\nos.path.join = r\n",
            "import os.path\nos.path.join = r\n",
            "import os.path as p\np.join = r\n",
            "import os as operating\noperating.path.join = r\n",
            "from os import path\npath.join = r\n",
        ]
        .map(|source| mutation_in(source, "os.path", "join"));
        assert!(
            findings
                .iter()
                .all(|finding| matches!(finding, Some(PythonModuleMemberMutation::Write(_)))),
            "{findings:?}"
        );
        let nested_alias = mutation_in(
            "import xml.etree as etree\netree.ElementTree.parse = r\n",
            "xml.etree.ElementTree",
            "parse",
        );
        assert!(
            matches!(nested_alias, Some(PythonModuleMemberMutation::Write(_))),
            "{nested_alias:?}"
        );
        let other = mutation_in(
            "import urllib.request\nurllib.request.urlopen = r\n",
            "urllib.request",
            "urlopen",
        );
        assert!(
            matches!(other, Some(PythonModuleMemberMutation::Write(_))),
            "{other:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17762: dotted module object escapes escaped the mutation scan"
    )]
    fn dotted_module_object_escapes_and_unrelated_members() {
        for source in [
            "import os\nalias = os.path\n",
            "import os.path\nsink(os.path)\n",
            "import os\ndef f():\n    return os.path\n",
        ] {
            let found = mutation_in(source, "os.path", "join");
            assert!(
                matches!(found, Some(PythonModuleMemberMutation::Escape(_))),
                "{source}: {found:?}"
            );
        }
        for source in [
            "import urllib.request as req\nhasattr(req, 'urlopen')\n",
            "import urllib.request as req\ngetattr(req, 'urlopen')\n",
        ] {
            assert_eq!(
                mutation_in(source, "urllib.request", "urlopen"),
                None,
                "{source}"
            );
        }
        assert!(matches!(
            mutation_in(
                "import xml.etree as etree\nsink(etree)\n",
                "xml.etree.ElementTree",
                "parse"
            ),
            Some(PythonModuleMemberMutation::Escape(_))
        ));
        assert_eq!(
            mutation_in(
                "import xml as x\nx.dom.parse = r\n",
                "xml.etree.ElementTree",
                "parse"
            ),
            None
        );
        for source in [
            "import os\nos.path.exists = r\n",
            "import os\nos.environ = r\n",
            "import os\ndef f(os):\n    os.path.join = r\n",
        ] {
            assert_eq!(mutation_in(source, "os.path", "join"), None, "{source}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18136: function-local imports were invisible to the module-member mutation proof"
    )]
    fn local_import_module_mutations_and_shadows() {
        for (source, module, member) in [
            (
                "def f():\n    import sys\n    sys = registry\n    sys.modules['alias'].chmod = r\n",
                "os",
                "chmod",
            ),
            ("def f():\n    import os\n    os.chmod = r\n", "os", "chmod"),
            (
                "def f():\n    import os as m\n    m.chmod = r\n",
                "os",
                "chmod",
            ),
            (
                "def f():\n    import os\n    os.path.join = r\n",
                "os.path",
                "join",
            ),
            (
                "def f():\n    import os.path\n    os.path.join = r\n",
                "os.path",
                "join",
            ),
            (
                "def f():\n    from os import path\n    path.join = r\n",
                "os.path",
                "join",
            ),
            ("def f():\n    import os\n    g(os)\n", "os", "chmod"),
            (
                "def o():\n    import os\n    def i():\n        os.chmod = r\n",
                "os",
                "chmod",
            ),
            (
                "def o():\n    import os\n    def i():\n        nonlocal os\n        os.chmod = r\n",
                "os",
                "chmod",
            ),
            (
                "from unittest import mock\nmock.patch(\"os.chmod\", r)\n",
                "os",
                "chmod",
            ),
            (
                "def f():\n    from unittest import mock\n    mock.patch(\"os.chmod\", r)\n",
                "os",
                "chmod",
            ),
        ] {
            let found = mutation_in(source, module, member);
            assert!(
                matches!(
                    found,
                    Some(
                        PythonModuleMemberMutation::Write(_)
                            | PythonModuleMemberMutation::Escape(_)
                    )
                ),
                "{source}: {found:?}"
            );
        }
        for source in [
            "def f(items):\n    import os\n    return [os.chmod for os in items]\n",
            "def f(os):\n    os.chmod = 1\n",
            "def f():\n    os = {}\n    os.chmod = 1\n",
            "import os\ndef f(os):\n    os.chmod = 1\n",
            "import os\ndef f():\n    os = {}\n    os.chmod = 1\n",
            "import os\ndef f():\n    import json as os\n    os.chmod = 1\n",
            "def o():\n    import os\n    def i(os):\n        os.chmod = 1\n",
        ] {
            assert_eq!(mutation_in(source, "os", "chmod"), None, "{source}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17762: writes before a dotted module import were dropped"
    )]
    fn module_member_use_before_import_stays_open() {
        let direct = mutation_in(
            "def replace():\n    req.urlopen = r\nimport urllib.request as req\nreplace()\n",
            "urllib.request",
            "urlopen",
        );
        assert!(
            matches!(direct, Some(PythonModuleMemberMutation::Write(_))),
            "{direct:?}"
        );
        let prefix = mutation_in(
            "def replace():\n    etree.ElementTree.parse = r\nimport xml.etree as etree\nreplace()\n",
            "xml.etree.ElementTree",
            "parse",
        );
        assert!(
            matches!(prefix, Some(PythonModuleMemberMutation::Write(_))),
            "{prefix:?}"
        );
        let rebound = mutation_in(
            "import math as req\ndef replace():\n    req.urlopen = repl\nimport urllib.request as req\nreplace()\n",
            "urllib.request",
            "urlopen",
        );
        assert!(
            matches!(rebound, Some(PythonModuleMemberMutation::Write(_))),
            "{rebound:?}"
        );
        let union = mutation_in(
            "import os.path as o\nimport os as o\no.path.join = r\n",
            "os.path",
            "join",
        );
        assert!(
            matches!(union, Some(PythonModuleMemberMutation::Write(_))),
            "{union:?}"
        );
        let single = mutation("def f():\n    os.chmod = r\nimport os\n", "chmod");
        assert!(
            matches!(single, Some(PythonModuleMemberMutation::Escape(_))),
            "{single:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17762: global-directed dotted imports were omitted from mutation scans"
    )]
    fn global_directed_dotted_import_member_write() {
        let found = mutation_in(
            "def replace():\n    global req\n    import urllib.request as req\n    req.urlopen = replacement\nreplace()\n",
            "urllib.request",
            "urlopen",
        );
        assert!(
            matches!(found, Some(PythonModuleMemberMutation::Write(_))),
            "{found:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18344: rebinding a module alias was read as a module member replacement"
    )]
    fn module_alias_rebinding_is_not_a_member_replacement() {
        for source in [
            "import os\nos = None\n",
            "import os\ndef change():\n    global os\n    os = None\n",
            "import os as operating\noperating = None\n",
        ] {
            assert_eq!(mutation(source, "system"), None, "{source}");
        }
        assert_eq!(
            mutation_in("import os.path as path\npath = None\n", "os.path", "join"),
            None
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18344: augmented assignment on a module alias was treated as a plain rebinding"
    )]
    fn augmented_assignment_on_a_module_alias_still_escapes() {
        // `os += repl` evaluates `os + repl`, which calls `repl.__radd__(os)`
        // and hands the module object to workspace code.
        let found = mutation("import os\nos += repl\n", "system");
        assert!(
            matches!(found, Some(PythonModuleMemberMutation::Escape(_))),
            "{found:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17762: attribute names were misclassified as imported module uses"
    )]
    fn attribute_name_is_not_an_imported_module_use() {
        let clean = "import os\nfrom os import path\nos.path.join(p)\n";
        assert_eq!(mutation_in(clean, "os.path", "join"), None);
        let written = "import os\nfrom os import path\npath.join = r\n";
        let found = mutation_in(written, "os.path", "join");
        assert!(
            matches!(found, Some(PythonModuleMemberMutation::Write(_))),
            "{found:?}"
        );
        assert_eq!(
            mutation("import os\nimport math\nmath.os()\n", "chmod"),
            None
        );
    }

    #[test]
    fn a_member_assignment_refuses_that_member() {
        let found = mutation(
            "import os\n\n\ndef patch(fake):\n    os.system = fake\n",
            "system",
        );
        assert!(
            matches!(found, Some(PythonModuleMemberMutation::Write(_))),
            "{found:?}"
        );
        // A write to another member leaves this one alone.
        assert_eq!(
            mutation(
                "import os\n\n\ndef patch(fake):\n    os.getcwd = fake\n",
                "system"
            ),
            None
        );
    }

    #[test]
    fn a_module_object_escape_refuses_every_member() {
        for source in [
            "import os\n\n\ndef leak(sink):\n    sink(os)\n",
            "import os\n\n\nalias = os\n",
            "import os\nimport functools\n\n\ndef patch():\n    setattr(os, \"system\", None)\n",
        ] {
            let found = mutation(source, "system");
            assert!(
                matches!(found, Some(PythonModuleMemberMutation::Escape(_))),
                "{source}: {found:?}"
            );
        }
    }

    #[test]
    fn a_matching_module_table_read_counts_its_attribute_write() {
        let found = mutation(
            "import sys\n\n\ndef patch(fake):\n    sys.modules[\"os\"].system = fake\n",
            "system",
        );
        assert!(
            matches!(found, Some(PythonModuleMemberMutation::Write(_))),
            "{found:?}"
        );
    }

    #[test]
    fn a_file_that_never_binds_the_module_proves_the_absence() {
        assert_eq!(mutation("def run():\n    return 1\n", "system"), None);
    }
}

#[cfg(test)]
mod shadowing_tests {
    use super::*;

    fn facts(source: &str) -> PythonRuntimeReadFacts {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("python grammar loads");
        let tree = parser.parse(source, None).expect("fixture parses");
        extract_python_runtime_reads(tree.root_node(), source, 64)
    }

    /// A parameter that spells the module name is not the module object, so it
    /// is not an escape and must not refute another function's pristine read.
    #[test]
    fn a_parameter_spelling_the_module_name_is_not_an_escape() {
        let source = "import os\n\n\ndef read_shadowed(os):\n    return os.environ[\"A\"]\n\n\ndef read_real():\n    return os.environ[\"B\"]\n";
        let facts = facts(source);
        assert!(facts.writes.is_empty(), "{facts:#?}");
        let [read] = facts.reads.as_slice() else {
            panic!("only the unshadowed read is a candidate: {facts:#?}");
        };
        assert_eq!(read.mutation, PythonRuntimeMutationEvidence::NoKnownWrite);
        assert_eq!(
            &source[read.key_range.start_byte..read.key_range.end_byte],
            "\"B\""
        );
    }

    #[test]
    fn a_parameter_spelling_the_module_name_does_not_refuse_a_member() {
        let source =
            "import os\n\n\ndef helper(os):\n    return os\n\n\ndef run(c):\n    os.system(c)\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("python grammar loads");
        let tree = parser.parse(source, None).expect("fixture parses");
        assert_eq!(
            python_module_member_mutation(tree.root_node(), source, "test", "os", "system", 4096),
            None
        );
    }
}

#[cfg(test)]
mod external_class_mutation_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn mutation(source: &str) -> Option<PythonModuleMemberMutation> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("python grammar loads");
        let tree = parser.parse(source, None).expect("fixture parses");
        python_external_class_member_mutation(
            tree.root_node(),
            source,
            &["paramiko.client.SSHClient"],
            "set_missing_host_key_policy",
            4096,
        )
    }

    #[test]
    fn exact_imported_class_member_writes_are_found() {
        for source in [
            "from paramiko.client import SSHClient as Client\n\nClient.set_missing_host_key_policy = fake\n",
            "import paramiko.client as client\n\nclient.SSHClient.set_missing_host_key_policy = fake\n",
            "from paramiko.client import SSHClient as Client\n\nsetattr(Client, 'set_missing_host_key_policy', fake)\n",
            "from paramiko.client import SSHClient as Client\n\nsetattr(Client, name, fake)\n",
        ] {
            assert!(
                matches!(mutation(source), Some(PythonModuleMemberMutation::Write(_))),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#4411: class aliases and mock patch APIs left external method dispatch exact")]
    fn class_aliases_and_mock_patch_apis_refute_method_closure() {
        for source in [
            "from paramiko.client import SSHClient as C\nAlias = C\nAlias.set_missing_host_key_policy = fake\n",
            "from paramiko.client import SSHClient as C\nAlias = C\nsetattr(Alias, 'set_missing_host_key_policy', fake)\n",
            "from unittest import mock\nfrom paramiko.client import SSHClient as C\nmock.patch.object(C, 'set_missing_host_key_policy', fake)\n",
            "from unittest.mock import patch\nfrom paramiko.client import SSHClient as C\npatch.object(C, 'set_missing_host_key_policy', fake)\n",
            "from unittest import mock\nmock.patch('paramiko.client.SSHClient.set_missing_host_key_policy', fake)\n",
        ] {
            assert!(
                matches!(mutation(source), Some(PythonModuleMemberMutation::Write(_))),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#4411: an escaped class alias left external method dispatch exact")]
    fn an_escaped_class_alias_refutes_method_closure() {
        assert!(matches!(
            mutation("from paramiko.client import SSHClient as C\nAlias = C\nconsume(Alias)\n"),
            Some(PythonModuleMemberMutation::Escape(_))
        ));
    }

    #[test]
    fn constructor_uses_and_same_named_workspace_classes_are_not_writes() {
        assert_eq!(
            mutation(
                "from paramiko.client import SSHClient as Client\n\n\ndef connect():\n    client = Client()\n    client.set_missing_host_key_policy(policy)\n"
            ),
            None
        );
        assert_eq!(
            mutation(
                "class SSHClient:\n    pass\n\nSSHClient.set_missing_host_key_policy = fake\n"
            ),
            None
        );
    }
}

#[cfg(test)]
mod module_member_mutation_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn mutation(source: &str) -> Option<PythonModuleMemberMutation> {
        mutation_in(source, "pkg.M")
    }

    fn mutation_in(source: &str, source_module: &str) -> Option<PythonModuleMemberMutation> {
        mutation_for_module(source, source_module, "pkg.M")
    }

    fn mutation_for_module(
        source: &str,
        source_module: &str,
        module: &str,
    ) -> Option<PythonModuleMemberMutation> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("python grammar loads");
        let tree = parser.parse(source, None).expect("fixture parses");
        python_module_member_mutation(
            tree.root_node(),
            source,
            source_module,
            module,
            "NAME",
            4096,
        )
    }

    #[test]
    #[hardwon(
        "#4622: writes through imported module aliases and mock patch APIs must keep a global class unknown"
    )]
    fn imported_module_member_mutation_covers_dynamic_write_forms() {
        for source in [
            "import pkg.M as target\ntarget.NAME = fake\n",
            "import pkg.M as target\ndel target.NAME\n",
            "import pkg.M as target\nsetattr(target, 'NAME', fake)\n",
            "import pkg.M as target\nsetattr(target, name, fake)\n",
            "import pkg.M as target\ntarget.__dict__['NAME'] = fake\n",
            "from unittest import mock\nmock.patch('pkg.M.NAME', fake)\n",
            "from unittest.mock import patch\npatch('pkg.M.NAME', fake)\n",
            "import pkg.M as target\nfrom unittest import mock\nmock.patch.object(target, 'NAME', fake)\n",
        ] {
            assert!(mutation(source).is_some(), "{source}");
        }
        assert_eq!(
            None,
            mutation("from unittest import mock\nmock.patch('pkg.Other.NAME', fake)\n")
        );
    }

    #[test]
    #[hardwon("#4622: unrelated sys.modules reads blocked exact module-global class proofs")]
    fn sys_modules_reads_are_scoped_by_literal_module_identity() {
        assert_eq!(
            None,
            mutation("import sys\nother = sys.modules.get('torch')\n")
        );
        assert_eq!(None, mutation("import sys\nother = sys.modules['torch']\n"));
        assert!(matches!(
            mutation("import sys\nmodule = sys.modules.get('pkg.M')\nmodule.NAME = fake\n"),
            Some(PythonModuleMemberMutation::Write(_))
        ));
        assert!(matches!(
            mutation("import sys\nmodule = sys.modules['pkg.M']\nmodule.NAME = fake\n"),
            Some(PythonModuleMemberMutation::Write(_))
        ));
        assert_eq!(
            None,
            mutation("import sys\nmodule = sys.modules['pkg.M']\nconsume(module.NAME)\n")
        );
        assert!(matches!(
            mutation("import sys\nmodule = sys.modules[__name__]\nmodule.NAME = fake\n"),
            Some(PythonModuleMemberMutation::Write(_))
        ));
        assert_eq!(
            None,
            mutation_in("import sys\nmodule = sys.modules[__name__]\n", "pkg.Other")
        );
        for source in [
            "import sys\nsys.modules['pkg.M'] = fake\n",
            "import sys\nsys.modules.setdefault('pkg.M', fake)\n",
            "import sys\nsys.modules.update({'pkg.M': fake})\n",
            "import sys\nconsume(sys.modules)\n",
        ] {
            assert!(
                matches!(
                    mutation(source),
                    Some(PythonModuleMemberMutation::Escape(_))
                ),
                "{source}"
            );
        }
        for source in [
            "import sys\nmodule = sys.modules[module_name]\n",
            "import sys\ndel sys.modules['torch']\n",
            "import sys\nsys.modules.pop('torch')\n",
            "import sys\nsys.modules.clear()\n",
            "class Shim: pass\nimport sys\nsys.modules['shim'] = Shim()\n",
            "class Shim: pass\nimport sys\nsys.modules.update({'shim': Shim()})\n",
            "import sys\nimport types\nsys.modules['shim'] = types.ModuleType('shim')\n",
            "import sys\nsys.modules['literal'] = None\n",
            "import pkg.Other as shim\nimport sys\nsys.modules['shim'] = shim\n",
        ] {
            assert_eq!(mutation(source), None, "{source}");
        }
    }

    #[test]
    #[hardwon("#8107: monkeypatch.setitem(sys.modules, ...) escaped every module workspace-wide")]
    fn sys_modules_test_helper_edits_are_table_operations() {
        for source in [
            "import sys\ndef test(monkeypatch):\n    monkeypatch.setitem(sys.modules, 'dotenv', None)\n",
            "import sys\ndef test(monkeypatch):\n    monkeypatch.delitem(sys.modules, 'dotenv', raising=False)\n",
            "import sys\nimport pytest\ndef test(mp: pytest.MonkeyPatch):\n    mp.setitem(sys.modules, 'dotenv', None)\n",
            "import sys\nimport pytest\ndef test():\n    mp = pytest.MonkeyPatch()\n    mp.setitem(sys.modules, 'dotenv', None)\n",
            "import sys\nfrom unittest import mock\n@mock.patch.dict(sys.modules, {'dotenv': None})\ndef test():\n    pass\n",
            "import sys\nfrom unittest.mock import patch\ndef test():\n    with patch.dict(sys.modules, values={'dotenv': None}, clear=True, extra=None):\n        pass\n",
        ] {
            assert_eq!(mutation(source), None, "{source}");
        }
        for source in [
            // The stored value may be the queried module.
            "import sys\ndef test(monkeypatch, fake):\n    monkeypatch.setitem(sys.modules, 'pkg.M', fake)\n",
            "import pkg.M as target\nimport sys\ndef test(monkeypatch):\n    monkeypatch.setitem(sys.modules, 'shim', target)\n",
            "import pkg.M as target\nimport sys\nfrom unittest import mock\nmock.patch.dict(sys.modules, {'shim': target})\n",
            "import pkg.M as target\nimport sys\nfrom unittest import mock\nmock.patch.dict(sys.modules, values={'shim': target})\n",
            "import pkg.M as target\nimport sys\nfrom unittest import mock\nmock.patch.dict(sys.modules, shim=target)\n",
            // The receiver is not known to be a MonkeyPatch.
            "import sys\ndef test(mp):\n    mp.setitem(sys.modules, 'dotenv', None)\n",
            "import sys\ndef test(monkeypatch):\n    monkeypatch = other\n    monkeypatch.setitem(sys.modules, 'dotenv', None)\n",
            // sys.modules is not the edited mapping.
            "import sys\ndef test(monkeypatch):\n    monkeypatch.setitem(registry, sys.modules, None)\n",
            "import sys\ndef test(monkeypatch):\n    monkeypatch.setattr(sys.modules, 'dotenv', None)\n",
        ] {
            assert!(
                matches!(
                    mutation(source),
                    Some(PythonModuleMemberMutation::Escape(_))
                ),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#8114: a `with MonkeyPatch.context() as mp` receiver escaped every module")]
    fn sys_modules_monkeypatch_context_receiver_is_a_table_operation() {
        for source in [
            "import sys\nimport pytest\ndef test():\n    with pytest.MonkeyPatch.context() as mp:\n        mp.setitem(sys.modules, 'dotenv', None)\n",
            "import sys\nfrom pytest import MonkeyPatch\ndef test():\n    with MonkeyPatch.context() as mp:\n        mp.delitem(sys.modules, 'dotenv', raising=False)\n",
        ] {
            assert_eq!(mutation(source), None, "{source}");
        }
        for source in [
            "import pkg.M as target\nimport sys\nimport pytest\ndef test():\n    with pytest.MonkeyPatch.context() as mp:\n        mp.setitem(sys.modules, 'shim', target)\n",
            // Neither a parameter default nor a closure variable proves the
            // receiver: a caller can pass any object, and `nonlocal` can rebind.
            "import sys\ndef fixture(monkeypatch):\n    def apply(mp=monkeypatch):\n        mp.setitem(sys.modules, 'dotenv', None)\n",
            "import sys\ndef fixture(monkeypatch):\n    def apply():\n        monkeypatch.setitem(sys.modules, 'dotenv', None)\n",
            "import sys\nimport pytest\ndef test():\n    with pytest.MonkeyPatch.context() as mp:\n        mp = other\n        mp.setitem(sys.modules, 'dotenv', None)\n",
            "import sys\ndef test():\n    with other.context() as mp:\n        mp.setitem(sys.modules, 'dotenv', None)\n",
        ] {
            assert!(
                matches!(
                    mutation(source),
                    Some(PythonModuleMemberMutation::Escape(_))
                ),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#8115: mock.patch.dict(\"sys.modules\", ...) stored values were never checked")]
    fn sys_modules_patch_dict_string_target_is_a_table_update() {
        for source in [
            "from unittest import mock\nwith mock.patch.dict('sys.modules', {'dotenv': None}):\n    pass\n",
            "from unittest import mock\n@mock.patch.dict('sys.modules', values={'dotenv': None}, clear=True)\ndef test():\n    pass\n",
            "from unittest import mock\nmock.patch.dict(in_dict='sys.modules', dotenv=None)\n",
            "import sys\nfrom unittest import mock\nmock.patch.dict(in_dict=sys.modules, values={'dotenv': None})\n",
            "from unittest import mock\ndef test(fake):\n    mock.patch.dict('os.environ', {'HOME': fake})\n",
        ] {
            assert_eq!(mutation(source), None, "{source}");
        }
        for source in [
            "import pkg.M as target\nfrom unittest import mock\nmock.patch.dict('sys.modules', {'alias': target})\n",
            "from unittest import mock\ndef test(fake):\n    mock.patch.dict('sys.modules', {'alias': fake})\n",
            "from unittest import mock\ndef test(fake):\n    mock.patch.dict('sys.modules', values={'alias': fake})\n",
            "from unittest import mock\ndef test(fake):\n    mock.patch.dict(in_dict='sys.modules', alias=fake)\n",
            "from unittest import mock\ndef test(entries):\n    mock.patch.dict('sys.modules', **entries)\n",
            "import sys\nfrom unittest import mock\ndef test(fake):\n    mock.patch.dict(in_dict=sys.modules, alias=fake)\n",
        ] {
            assert!(
                matches!(
                    mutation(source),
                    Some(PythonModuleMemberMutation::Escape(_))
                ),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#4622: sys.modules values must be followed by module identity")]
    fn dynamic_module_table_reads_follow_only_writes_through_the_possible_alias() {
        assert!(matches!(
            mutation("import pkg.M as target\nimport sys\nsys.modules['shim'] = target\n"),
            Some(PythonModuleMemberMutation::Escape(_))
        ));
        assert_eq!(
            mutation("import sys\ntarget = sys.modules[module_name]\nconsume(target.NAME)\n"),
            None
        );
        assert_eq!(
            mutation(
                "import sys\ntarget = sys.modules[module_name]\nconsume(getattr(target, 'NAME'))\nconsume(hasattr(target, 'NAME'))\n"
            ),
            None
        );
        assert_eq!(
            mutation("import sys\nconsume(sys.modules[module_name].NAME)\n"),
            None
        );
        assert!(matches!(
            mutation("import sys\ntarget = sys.modules[module_name]\ntarget.NAME = fake\n"),
            Some(PythonModuleMemberMutation::Write(_))
        ));
    }

    #[test]
    #[hardwon("#4622: a dominating string filter excludes unrelated dynamic sys.modules aliases")]
    fn dynamic_sys_modules_keys_respect_dominating_string_filters() {
        assert_eq!(
            mutation_for_module(
                "import sys\ndef patch():\n    for module_name in module_names:\n        if 'huggingface' in module_name or module_name.startswith('tqdm'):\n            target = sys.modules[module_name]\n            target.NAME = fake\n",
                "pkg.M",
                "backend.backends",
            ),
            None
        );
        assert!(matches!(
            mutation_for_module(
                "import sys\ndef patch():\n    for module_name in module_names:\n        if module_name.startswith('backend'):\n            target = sys.modules[module_name]\n            target.NAME = fake\n",
                "pkg.M",
                "backend.backends",
            ),
            Some(PythonModuleMemberMutation::Write(_))
        ));
        assert!(matches!(
            mutation_for_module(
                "import sys\ndef patch(allowed):\n    for module_name in module_names:\n        if module_name in allowed:\n            target = sys.modules[module_name]\n            target.NAME = fake\n",
                "pkg.M",
                "backend.backends",
            ),
            Some(PythonModuleMemberMutation::Write(_))
        ));
        assert!(matches!(
            mutation_for_module(
                "import sys\ndef patch():\n    for module_name in module_names:\n        if 'huggingface' in module_name:\n            module_name = 'backend.backends'\n            target = sys.modules[module_name]\n            target.NAME = fake\n",
                "pkg.M",
                "backend.backends",
            ),
            Some(PythonModuleMemberMutation::Write(_))
        ));
        assert_eq!(
            mutation_for_module(
                "import sys\ndef patch():\n    for module_name in module_names:\n        if not ('huggingface' in module_name):\n            continue\n        target = sys.modules[module_name]\n        target.NAME = fake\n",
                "pkg.M",
                "backend.backends",
            ),
            None
        );
    }
}
