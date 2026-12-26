//! Python import syntax, binding, and FQN resolution.
//!
//! Everything here is a free function over [`PythonSource`]; the
//! `ImportAnalysisProvider` impl that memoizes the per-file results stays on
//! `PythonAnalyzer` in `analyzer/python/imports.rs`.

use crate::bindings::python_direct_scope_bindings_bounded;
use crate::declarations::{parse_python_tree, py_node_text};
#[cfg(test)]
use crate::runtime_values::enclosing_execution_context;
use crate::source_support::{
    ModuleLookupOutcome, PythonImportRoots, PythonSource, UncachedImportRoots,
    apply_imports_to_bindings, resolve_module_code_unit_outcome_with_roots,
    resolve_module_code_unit_outcomes_batch_with_roots, resolve_module_code_unit_with_roots,
};
use crate::syntax::python_static_attribute_path;
use brokk_bifrost_core::analyzer::common::node_source_text;
use brokk_bifrost_core::analyzer::model::{
    ImportInfo, StructuredImportPath, StructuredImportPathKind,
};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::usages::model::{ExportEntry, ImportBinding, ImportKind};
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::collections::VecDeque;
use tree_sitter::Node;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonModuleReplacement {
    pub target_module: String,
}

/// Return the absolute module named by the last direct assignment to `local`
/// that dominates `reference` when that assignment has the exact structured
/// shape `local = importlib_binding.import_module("module.name")`.
///
/// Assignments hidden in a branch do not dominate the reference. Any later
/// direct binding of `local` invalidates an earlier result. The caller proves
/// that the receiver of `import_module` is an in-scope namespace binding for
/// Python's `importlib` module; this helper only interprets the syntax and
/// statement order.
#[cfg(test)]
pub(crate) fn imported_module_assignment_at(
    reference: Node<'_>,
    local: &str,
    source: &str,
    mut is_importlib_binding: impl FnMut(&str) -> bool,
) -> Option<String> {
    let suite = enclosing_execution_suite(reference)?;
    let mut resolved = None;
    let mut cursor = suite.walk();
    for statement in suite.named_children(&mut cursor) {
        if statement.start_byte() >= reference.start_byte()
            || (statement.start_byte() <= reference.start_byte()
                && reference.end_byte() <= statement.end_byte())
        {
            break;
        }

        let expression = if statement.kind() == "expression_statement" {
            statement.named_child(0).unwrap_or(statement)
        } else {
            statement
        };
        if expression.kind() == "assignment"
            && expression.child_by_field_name("left").is_some_and(|left| {
                left.kind() == "identifier" && node_source_text(left, source) == local
            })
        {
            resolved = expression
                .child_by_field_name("right")
                .and_then(|right| importlib_call_module(right, source, &mut is_importlib_binding));
            continue;
        }

        let binds_local = python_direct_scope_bindings_bounded(statement, source, || true)
            .expect("unbounded binding collection cannot be cancelled")
            .into_iter()
            .any(|binding| node_source_text(binding.declaration, source) == local);
        if binds_local {
            resolved = None;
        }
    }
    resolved
}

/// Resolve a local name assigned a module object before `reference`.
///
/// The caller resolves imported module expressions from its structured import
/// binder. This helper follows only straight-line assignments in the current
/// function or module suite; branches and other direct rebinding statements
/// invalidate an earlier alias. Attribute paths are read from tree-sitter
/// nodes, never reconstructed from source text.
pub fn python_local_module_alias_path_before<E, C>(
    reference: Node<'_>,
    local_name: &str,
    source: &str,
    context: &mut C,
    imported_module_path: impl FnMut(Node<'_>, &mut C) -> Result<Option<Box<[Box<str>]>>, E>,
    charge_step: impl FnMut(&mut C) -> Result<(), E>,
) -> Result<Option<Box<[Box<str>]>>, E> {
    python_local_module_alias_path_before_impl(
        reference,
        local_name,
        source,
        context,
        imported_module_path,
        None::<fn(Node<'_>) -> bool>,
        charge_step,
    )
}

/// When supplied, the filter admits each source, target and reference name.
/// Rejected paths never enter the authored-name map. With no filter, the
/// authored-name tracker incurs no filtering work.
pub fn python_local_module_alias_path_before_filtered<'tree, E, C>(
    reference: Node<'tree>,
    local_name: &str,
    source: &str,
    context: &mut C,
    imported_module_path: impl FnMut(Node<'_>, &mut C) -> Result<Option<Box<[Box<str>]>>, E>,
    admit_name: Option<impl FnMut(Node<'tree>) -> bool>,
    charge_step: impl FnMut(&mut C) -> Result<(), E>,
) -> Result<Option<Box<[Box<str>]>>, E> {
    python_local_module_alias_path_before_impl(
        reference,
        local_name,
        source,
        context,
        imported_module_path,
        admit_name,
        charge_step,
    )
}

#[allow(clippy::too_many_arguments)]
fn python_local_module_alias_path_before_impl<'tree, E, C>(
    reference: Node<'tree>,
    local_name: &str,
    source: &str,
    context: &mut C,
    mut imported_module_path: impl FnMut(Node<'_>, &mut C) -> Result<Option<Box<[Box<str>]>>, E>,
    mut admit_name: Option<impl FnMut(Node<'tree>) -> bool>,
    mut charge_step: impl FnMut(&mut C) -> Result<(), E>,
) -> Result<Option<Box<[Box<str>]>>, E> {
    if let Some(admit_name) = admit_name.as_mut()
        && let Some(path) = python_static_attribute_path(reference)
    {
        for segment in path {
            charge_step(context)?;
            if !admit_name(segment) {
                return Ok(None);
            }
        }
    }
    let mut current = reference;
    let suite = loop {
        let Some(parent) = current.parent() else {
            return Ok(None);
        };
        match parent.kind() {
            "function_definition" | "lambda" => break parent.child_by_field_name("body"),
            "module" => break Some(parent),
            "class_definition" => return Ok(None),
            _ => current = parent,
        }
    };
    let Some(suite) = suite else {
        return Ok(None);
    };

    let mut aliases: HashMap<Box<str>, Box<[Box<str>]>> = HashMap::default();
    let mut cursor = suite.walk();
    for statement in suite.named_children(&mut cursor) {
        if statement.start_byte() >= reference.start_byte()
            || (statement.start_byte() <= reference.start_byte()
                && reference.end_byte() <= statement.end_byte())
        {
            break;
        }
        charge_step(context)?;
        let expression = if statement.kind() == "expression_statement" {
            statement.named_child(0).unwrap_or(statement)
        } else {
            statement
        };
        if expression.kind() == "assignment" {
            let (targets, value) = python_assignment_chain(expression);
            if !targets.is_empty() && targets.iter().all(|target| target.kind() == "identifier") {
                let module_path = value
                    .map(|value| {
                        python_module_alias_expression_path(
                            value,
                            source,
                            &aliases,
                            context,
                            &mut imported_module_path,
                            &mut admit_name,
                            &mut charge_step,
                        )
                    })
                    .transpose()?
                    .flatten();
                for target in targets {
                    let admitted = if let Some(admit_name) = admit_name.as_mut() {
                        charge_step(context)?;
                        admit_name(target)
                    } else {
                        true
                    };
                    let name = node_source_text(target, source);
                    if let Some(module_path) = module_path.as_ref()
                        && admitted
                    {
                        aliases.insert(name.into(), module_path.clone());
                    } else {
                        aliases.remove(name);
                    }
                }
                continue;
            }
        }

        if !matches!(
            expression.kind(),
            "assignment"
                | "augmented_assignment"
                | "delete_statement"
                | "for_statement"
                | "async_for_statement"
                | "while_statement"
                | "with_statement"
                | "try_statement"
                | "match_statement"
                | "import_statement"
                | "import_from_statement"
                | "function_definition"
                | "class_definition"
                | "global_statement"
                | "nonlocal_statement"
                | "named_expression"
                | "if_statement"
        ) {
            continue;
        }
        let mut binding_error = None;
        let bindings =
            python_direct_scope_bindings_bounded(statement, source, || {
                match charge_step(context) {
                    Ok(()) => true,
                    Err(error) => {
                        binding_error = Some(error);
                        false
                    }
                }
            });
        if let Some(error) = binding_error {
            return Err(error);
        }
        let bindings = bindings.expect("bounded Python alias scan stopped without a cause");
        for binding in bindings {
            aliases.remove(node_source_text(binding.declaration, source));
        }
    }
    Ok(aliases.get(local_name).cloned())
}

fn python_module_alias_expression_path<'tree, E, C>(
    expression: Node<'tree>,
    source: &str,
    aliases: &HashMap<Box<str>, Box<[Box<str>]>>,
    context: &mut C,
    imported_module_path: &mut impl FnMut(Node<'_>, &mut C) -> Result<Option<Box<[Box<str>]>>, E>,
    admit_name: &mut Option<impl FnMut(Node<'tree>) -> bool>,
    charge_step: &mut impl FnMut(&mut C) -> Result<(), E>,
) -> Result<Option<Box<[Box<str>]>>, E> {
    if let Some(path) = python_static_attribute_path(expression) {
        if let Some(admit_name) = admit_name.as_mut() {
            for segment in &path {
                charge_step(context)?;
                if !admit_name(*segment) {
                    return Ok(None);
                }
            }
        }
        if let Some(name) = path
            .first()
            .map(|segment| node_source_text(*segment, source))
            && let Some(module_path) = aliases.get(name)
        {
            let mut canonical = module_path.to_vec();
            canonical.extend(path.iter().skip(1).map(|segment| {
                node_source_text(*segment, source)
                    .to_owned()
                    .into_boxed_str()
            }));
            return Ok(Some(canonical.into_boxed_slice()));
        }
    }
    imported_module_path(expression, context)
}

/// Flatten a right-recursive assignment into its targets and terminal value.
/// Targets are returned in runtime order, followed by the single evaluated
/// right-hand expression.
pub fn python_assignment_chain<'tree>(
    node: Node<'tree>,
) -> (Vec<Node<'tree>>, Option<Node<'tree>>) {
    let mut targets = Vec::new();
    let mut assignment = node;
    loop {
        let Some(target) = assignment.child_by_field_name("left") else {
            return (targets, None);
        };
        targets.push(target);
        let Some(value) = assignment.child_by_field_name("right") else {
            return (targets, None);
        };
        if value.kind() != "assignment" {
            return (targets, Some(value));
        }
        assignment = value;
    }
}

#[cfg(test)]
fn enclosing_execution_suite(node: Node<'_>) -> Option<Node<'_>> {
    if let Some(function) = enclosing_execution_context(node) {
        return function.child_by_field_name("body");
    }

    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() == "class_definition" {
            return parent.child_by_field_name("body");
        }
        if parent.kind() == "module" {
            return Some(parent);
        }
        current = parent;
    }
    None
}

#[cfg(test)]
fn importlib_call_module(
    call: Node<'_>,
    source: &str,
    is_importlib_binding: &mut impl FnMut(&str) -> bool,
) -> Option<String> {
    if call.kind() != "call" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.kind() != "attribute" {
        return None;
    }
    let (object, attribute) = (
        function.child_by_field_name("object")?,
        function.child_by_field_name("attribute")?,
    );
    if object.kind() != "identifier"
        || attribute.kind() != "identifier"
        || node_source_text(attribute, source) != "import_module"
        || !is_importlib_binding(node_source_text(object, source))
    {
        return None;
    }

    let arguments = call.child_by_field_name("arguments")?;
    if arguments.named_child_count() != 1 {
        return None;
    }
    let literal = arguments.named_child(0)?;
    if literal.kind() != "string"
        || literal
            .parent()
            .is_some_and(|parent| parent.kind() == "concatenated_string")
    {
        return None;
    }
    let mut content = None;
    for index in 0..literal.named_child_count() {
        let child = literal.named_child(index)?;
        match child.kind() {
            "string_start" | "string_end" => {}
            "string_content" if content.is_none() && child.named_child_count() == 0 => {
                content = Some(child);
            }
            _ => return None,
        }
    }
    let content = content?;
    let module = node_source_text(content, source);
    (!module.is_empty() && !module.starts_with('.')).then(|| module.to_string())
}

/// Recognize the compatibility-shim idiom that replaces the current module
/// object with an imported workspace module:
///
/// `sys.modules[__name__] = imported_module`
///
/// Every component is resolved from tree-sitter fields and the import binder;
/// similarly spelled attributes or locals do not create an alias edge.
fn module_replacement_from_assignment(
    assignment: Node<'_>,
    source: &str,
    bindings: &HashMap<String, ImportBinding>,
) -> Option<PythonModuleReplacement> {
    let (left, right) = (
        assignment.child_by_field_name("left")?,
        assignment.child_by_field_name("right")?,
    );
    if left.kind() != "subscript" || right.kind() != "identifier" {
        return None;
    }
    let value = left.child_by_field_name("value")?;
    let has_comma = {
        let mut cursor = left.walk();
        left.children(&mut cursor).any(|child| child.kind() == ",")
    };
    if has_comma {
        // A trailing comma still makes this a one-element tuple key.
        return None;
    }
    let mut cursor = left.walk();
    let mut subscripts = left.children_by_field_name("subscript", &mut cursor);
    let subscript = subscripts.next()?;
    if subscripts.next().is_some() {
        // `sys.modules[__name__, 'x']` is a tuple key, not the module itself.
        return None;
    }
    if value.kind() != "attribute"
        || subscript.kind() != "identifier"
        || node_source_text(subscript, source) != "__name__"
    {
        return None;
    }
    let (sys_local, modules) = (
        value.child_by_field_name("object")?,
        value.child_by_field_name("attribute")?,
    );
    if sys_local.kind() != "identifier"
        || modules.kind() != "identifier"
        || node_source_text(modules, source) != "modules"
    {
        return None;
    }
    let sys_binding = bindings.get(node_source_text(sys_local, source))?;
    let sys_module = sys_binding
        .namespace_imported_module
        .as_deref()
        .unwrap_or(&sys_binding.module_specifier);
    if sys_binding.kind != ImportKind::Namespace || sys_module != "sys" {
        return None;
    }

    let target_binding = bindings.get(node_source_text(right, source))?;
    if target_binding.kind != ImportKind::Namespace {
        return None;
    }
    Some(PythonModuleReplacement {
        target_module: target_binding
            .namespace_imported_module
            .clone()
            .unwrap_or_else(|| target_binding.module_specifier.clone()),
    })
}

fn remove_direct_scope_bindings(
    statement: Node<'_>,
    source: &str,
    bindings: &mut HashMap<String, ImportBinding>,
) {
    let mut stack = vec![statement];
    while let Some(node) = stack.pop() {
        for binding in python_direct_scope_bindings_bounded(node, source, || true)
            .expect("unbounded binding collection cannot be cancelled")
        {
            bindings.remove(node_source_text(binding.declaration, source));
        }
        if matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        ) {
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
}

fn python_import_statement_nodes<'tree>(root: Node<'tree>) -> Vec<Node<'tree>> {
    let mut pending = vec![root];
    let mut nodes = Vec::new();
    while let Some(node) = pending.pop() {
        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            nodes.push(node);
            continue;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    nodes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonImportBinding {
    pub start_byte: usize,
    pub scope_start_byte: usize,
    pub scope_end_byte: usize,
    function_scoped: bool,
    pub local_name: String,
    pub qualified_name: String,
    pub consumed_attributes: usize,
}

impl PythonImportBinding {
    pub fn is_function_scoped(&self) -> bool {
        self.function_scoped
    }
}

/// Select the latest visible function-scoped import binding for `name`.
pub fn python_function_scoped_import_binding<'a>(
    bindings: &'a [PythonImportBinding],
    name: &str,
    reference: Node<'_>,
) -> Option<&'a PythonImportBinding> {
    bindings.iter().rev().find(|binding| {
        binding.is_function_scoped()
            && binding.start_byte <= reference.start_byte()
            && binding.scope_start_byte <= reference.start_byte()
            && reference.end_byte() <= binding.scope_end_byte
            && binding.local_name == name
    })
}

/// Return structured import bindings from a tree the caller already owns.
/// Query paths use this form so one request never reparses a document merely
/// to recover function-local import scope.
pub fn python_import_bindings_from_tree(root: Node<'_>, source: &str) -> Vec<PythonImportBinding> {
    let mut nodes = python_import_statement_nodes(root);
    nodes.sort_by_key(Node::start_byte);
    nodes
        .into_iter()
        .flat_map(|node| {
            let (scope_start_byte, scope_end_byte, function_scoped) =
                python_import_binding_scope(node, source.len());
            python_import_infos_from_node(node, source)
                .into_iter()
                .filter_map(move |import| {
                    let path = import.path.as_ref()?;
                    let details = python_import_details(&import)?;
                    match details {
                        PythonImportDetails::Import { module, alias } => {
                            let consumed_attributes = if alias.is_some() {
                                0
                            } else {
                                path.segments.len().saturating_sub(1)
                            };
                            Some(PythonImportBinding {
                                start_byte: node.start_byte(),
                                scope_start_byte,
                                scope_end_byte,
                                function_scoped,
                                local_name: import.identifier.clone()?,
                                qualified_name: module,
                                consumed_attributes,
                            })
                        }
                        PythonImportDetails::FromImport {
                            module,
                            name,
                            alias: _,
                            wildcard: false,
                        } => Some(PythonImportBinding {
                            start_byte: node.start_byte(),
                            scope_start_byte,
                            scope_end_byte,
                            function_scoped,
                            local_name: import.identifier.clone()?,
                            qualified_name: format!("{module}.{name}"),
                            consumed_attributes: 0,
                        }),
                        PythonImportDetails::FromImport { wildcard: true, .. } => None,
                    }
                })
        })
        .collect()
}

/// Build import bindings from the canonical generic import projection.
///
/// The producer has already interpreted each path and retained lexical scope
/// byte ranges in the import facts. This adapter only maps those ranges back
/// to the caller's prepared tree to recover the nearest function or lambda
/// scope; it never reparses source or reconstructs import syntax.
pub fn python_import_bindings_from_imports(
    imports: &[ImportInfo],
    root: Node<'_>,
    source_len: usize,
) -> Vec<PythonImportBinding> {
    python_import_bindings_from_imports_bounded(imports, root, source_len, || true)
        .expect("unbounded import projection completes")
}

/// Project canonical import facts under the caller's own sticky traversal
/// budget. A stopped projection is distinct from a complete empty inventory.
pub fn python_import_bindings_from_imports_bounded(
    imports: &[ImportInfo],
    root: Node<'_>,
    source_len: usize,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Vec<PythonImportBinding>> {
    let mut bindings = Vec::new();
    for import in imports {
        if !scope_step() {
            return None;
        }
        let Some(path) = import.path.as_ref() else {
            continue;
        };
        for _segment in &path.segments {
            if !scope_step() {
                return None;
            }
        }
        let Some(details) = python_import_details(import) else {
            continue;
        };
        let mut binding_scope = None;
        let mut valid = true;
        for scope in path.lexical_scopes.iter().rev() {
            if !scope_step() {
                return None;
            }
            let Some(node) = root.descendant_for_byte_range(scope.start_byte, scope.end_byte)
            else {
                valid = false;
                break;
            };
            if node.start_byte() != scope.start_byte || node.end_byte() != scope.end_byte {
                valid = false;
                break;
            }
            if matches!(node.kind(), "function_definition" | "lambda") {
                binding_scope = Some((scope.start_byte, scope.end_byte, true));
                break;
            }
        }
        if !valid {
            continue;
        }
        let (scope_start_byte, scope_end_byte, function_scoped) =
            binding_scope.unwrap_or((0, source_len, false));
        let Some(local_name) = import.identifier.clone() else {
            continue;
        };
        let (qualified_name, consumed_attributes) = match details {
            PythonImportDetails::Import { module, alias } => (
                module,
                if alias.is_some() {
                    0
                } else {
                    path.segments.len().saturating_sub(1)
                },
            ),
            PythonImportDetails::FromImport {
                module,
                name,
                wildcard: false,
                ..
            } => (format!("{module}.{name}"), 0),
            PythonImportDetails::FromImport { wildcard: true, .. } => continue,
        };
        bindings.push(PythonImportBinding {
            start_byte: path.declaration_start_byte,
            scope_start_byte,
            scope_end_byte,
            function_scoped,
            local_name,
            qualified_name,
            consumed_attributes,
        });
    }
    bindings.sort_by_key(|binding| binding.start_byte);
    Some(bindings)
}

fn python_import_binding_scope(node: Node<'_>, source_len: usize) -> (usize, usize, bool) {
    let mut parent = node.parent();
    while let Some(scope) = parent {
        if matches!(scope.kind(), "function_definition" | "lambda") {
            return (scope.start_byte(), scope.end_byte(), true);
        }
        parent = scope.parent();
    }
    (0, source_len, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::usages::model::ImportBinder;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#17023: absent private-name filter adds no alias traversal work")]
    fn optional_alias_filter_preserves_unfiltered_work() {
        let source = "def run():\n    first = pkg\n    alias = first\n    return alias.f()\n";
        let tree = parse_python_tree(source).expect("valid Python fixture");
        let start = source.rfind("alias.f").unwrap();
        let reference = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + 5)
            .unwrap();
        let imported = |node: Node<'_>, _: &mut usize| -> Result<Option<Box<[Box<str>]>>, ()> {
            Ok(
                (node.kind() == "identifier" && node_source_text(node, source) == "pkg")
                    .then(|| vec![Box::<str>::from("pkg")].into_boxed_slice()),
            )
        };
        let charge = |work: &mut usize| -> Result<(), ()> {
            *work += 1;
            Ok(())
        };
        let mut ordinary_work = 0;
        let ordinary = python_local_module_alias_path_before(
            reference,
            "alias",
            source,
            &mut ordinary_work,
            imported,
            charge,
        )
        .unwrap();
        let mut absent_work = 0;
        let absent = python_local_module_alias_path_before_filtered(
            reference,
            "alias",
            source,
            &mut absent_work,
            imported,
            None::<fn(Node<'_>) -> bool>,
            charge,
        )
        .unwrap();
        let mut active_work = 0;
        let active = python_local_module_alias_path_before_filtered(
            reference,
            "alias",
            source,
            &mut active_work,
            imported,
            Some(|_: Node<'_>| true),
            charge,
        )
        .unwrap();
        assert!(ordinary.is_some());
        assert_eq!(ordinary, absent);
        assert_eq!(ordinary, active);
        assert_eq!(ordinary_work, absent_work);
        assert!(active_work > absent_work);
    }

    fn importlib_assignment_for(source: &str, importlib_local: &str) -> Option<String> {
        let tree = parse_python_tree(source).expect("valid Python fixture");
        let reference_start = source.rfind("canonical.setup").expect("reference site");
        let mut stack = vec![tree.root_node()];
        let mut reference = None;
        while let Some(node) = stack.pop() {
            if node.kind() == "identifier"
                && node.start_byte() == reference_start
                && node_source_text(node, source) == "canonical"
            {
                reference = Some(node);
                break;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        imported_module_assignment_at(
            reference.expect("canonical reference node"),
            "canonical",
            source,
            |local| local == importlib_local,
        )
    }

    #[test]
    fn importlib_assignment_requires_a_direct_literal_dominating_write() {
        let valid = r#"import importlib as loader

def test():
    canonical = loader.import_module("routes.contacts.contacts_routes")
    assert canonical.setup_contacts_routes
"#;
        assert_eq!(
            importlib_assignment_for(valid, "loader"),
            Some("routes.contacts.contacts_routes".to_string())
        );

        for near_miss in [
            r#"import importlib as loader
def test(module_name):
    canonical = loader.import_module(module_name)
    assert canonical.setup_contacts_routes
"#,
            r#"import importlib as loader
def test():
    if enabled:
        canonical = loader.import_module("routes.contacts.contacts_routes")
    assert canonical.setup_contacts_routes
"#,
            r#"import importlib as loader
def test():
    canonical = loader.import_module("routes.contacts.contacts_routes")
    canonical = object()
    assert canonical.setup_contacts_routes
"#,
        ] {
            assert_eq!(
                importlib_assignment_for(near_miss, "loader"),
                None,
                "near miss must not infer a module receiver: {near_miss:?}"
            );
        }
        assert_eq!(
            importlib_assignment_for(valid, "shadowed_loader"),
            None,
            "a similarly shaped non-importlib receiver must not resolve"
        );
    }

    fn replacement_for(source: &str, binder: &ImportBinder) -> Option<PythonModuleReplacement> {
        let tree = parse_python_tree(source).expect("valid Python fixture");
        let root = tree.root_node();
        let mut replacement = None;
        let mut cursor = root.walk();
        for statement in root.named_children(&mut cursor) {
            let statement = if statement.kind() == "expression_statement" {
                statement.named_child(0).expect("fixture expression")
            } else {
                statement
            };
            if statement.kind() == "assignment"
                && let Some(next) =
                    module_replacement_from_assignment(statement, source, &binder.bindings)
                && replacement.replace(next).is_some()
            {
                return None;
            }
        }
        replacement
    }

    #[test]
    #[hardwon("59dfb80c3bb8: module replacement accepted malformed or shadowed import shapes")]
    fn module_replacement_requires_exact_structured_import_bindings() {
        let source = r#"import sys as _sys
from routes.contacts import contacts_routes as _canonical

_sys.modules[__name__] = _canonical
"#;
        let mut binder = ImportBinder::empty();
        binder.bindings.insert(
            "_sys".to_string(),
            ImportBinding {
                module_specifier: "sys".to_string(),
                namespace_imported_module: Some("sys".to_string()),
                kind: ImportKind::Namespace,
                imported_name: None,
            },
        );
        binder.bindings.insert(
            "_canonical".to_string(),
            ImportBinding {
                module_specifier: "routes.contacts.contacts_routes".to_string(),
                namespace_imported_module: None,
                kind: ImportKind::Namespace,
                imported_name: None,
            },
        );

        assert_eq!(
            replacement_for(source, &binder),
            Some(PythonModuleReplacement {
                target_module: "routes.contacts.contacts_routes".to_string(),
            })
        );

        for near_miss in [
            "cache.modules[__name__] = _canonical\n",
            "_sys.modules[module_name] = _canonical\n",
            "_sys.modules[__name__, 'x'] = _canonical\n",
            "_sys.modules[__name__,] = _canonical\n",
            "_sys.modules[__name__] = build()\n",
            "def replace():\n    _sys.modules[__name__] = _canonical\n",
        ] {
            assert_eq!(
                replacement_for(near_miss, &binder),
                None,
                "near miss must not replace module identity: {near_miss:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "b58235b247fd: Python import bindings lost function scope or relative module identity"
    )]
    fn existing_tree_import_bindings_preserve_function_scope_and_relative_identity() {
        let source = r#"def register():
    from .workers.special import Worker
    return Worker()
"#;
        let tree = parse_python_tree(source).expect("Python tree");
        let bindings = python_import_bindings_from_tree(tree.root_node(), source);

        assert_eq!(bindings.len(), 1, "{bindings:#?}");
        assert!(bindings[0].is_function_scoped(), "{bindings:#?}");
        assert_eq!(bindings[0].local_name, "Worker");
        assert_eq!(bindings[0].qualified_name, ".workers.special.Worker");
        assert!(bindings[0].scope_start_byte <= bindings[0].start_byte);
        assert!(bindings[0].scope_end_byte >= source.rfind("Worker()").unwrap());
    }
}

/// Borrow each statement's contiguous canonical leaves without reinterpreting
/// target or alias syntax in executable binding timelines.
pub(crate) fn python_imports_by_statement(imports: &[ImportInfo]) -> HashMap<usize, &[ImportInfo]> {
    let mut statement_imports = HashMap::default();
    for group in imports.chunk_by(|left, right| {
        left.path.as_ref().map(|path| path.declaration_start_byte)
            == right.path.as_ref().map(|path| path.declaration_start_byte)
    }) {
        if let Some(path) = &group[0].path {
            assert!(
                statement_imports
                    .insert(path.declaration_start_byte, group)
                    .is_none(),
                "canonical Python import leaves must remain in statement order"
            );
        }
    }
    statement_imports
}

pub fn module_replacement_of(
    python: &dyn PythonSource,
    file: &ProjectFile,
    source: &str,
    imports: &[ImportInfo],
) -> Option<PythonModuleReplacement> {
    module_replacement_with_roots(python, file, source, imports, &UncachedImportRoots)
}

pub(crate) fn module_replacement_with_roots(
    python: &dyn PythonSource,
    file: &ProjectFile,
    source: &str,
    imports: &[ImportInfo],
    roots: &dyn PythonImportRoots,
) -> Option<PythonModuleReplacement> {
    let tree = parse_python_tree(source)?;
    let root = tree.root_node();
    let mut bindings: HashMap<String, ImportBinding> = HashMap::default();
    let statement_imports = python_imports_by_statement(imports);
    let mut replacement = None;
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        let statement = if statement.kind() == "expression_statement" {
            let Some(expression) = statement.named_child(0) else {
                continue;
            };
            expression
        } else {
            statement
        };
        match statement.kind() {
            "import_statement" | "import_from_statement" => {
                if let Some(imports) = statement_imports.get(&statement.start_byte()) {
                    apply_imports_to_bindings(python, file, imports, roots, &mut bindings);
                }
            }
            "assignment" => {
                if let Some(next) = module_replacement_from_assignment(statement, source, &bindings)
                    && replacement.replace(next).is_some()
                {
                    return None;
                }
                remove_direct_scope_bindings(statement, source, &mut bindings);
            }
            _ => remove_direct_scope_bindings(statement, source, &mut bindings),
        }
    }
    if let Some(ref target) = replacement
        && matches!(
            resolve_module_code_unit_outcome_with_roots(
                python,
                Some(file),
                &target.target_module,
                roots,
            ),
            ModuleLookupOutcome::Withheld
        )
    {
        return None;
    }
    replacement
}

enum ResolvedImport {
    Bind(Vec<(String, CodeUnit)>),
    WithheldNamed(String),
    WithheldWildcard,
}

pub fn resolve_import_bindings(
    python: &dyn PythonSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> HashMap<String, CodeUnit> {
    resolve_import_bindings_with_roots(python, token, file, &UncachedImportRoots)
}

pub fn resolve_import_bindings_with_roots(
    python: &dyn PythonSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    roots: &dyn PythonImportRoots,
) -> HashMap<String, CodeUnit> {
    let imports = python.import_info_of(token, file);
    let mut bindings = HashMap::default();
    for effect in resolve_imports_batched_effects_with_roots(python, file, &imports, roots) {
        match effect {
            ResolvedImport::Bind(resolved) => {
                for (binding, code_unit) in resolved {
                    bindings.insert(binding, code_unit);
                }
            }
            ResolvedImport::WithheldNamed(binding) => {
                bindings.remove(&binding);
            }
            ResolvedImport::WithheldWildcard => bindings.clear(),
        }
    }
    bindings
}

/// Resolves every import in `imports` (`file`'s own imports), batching each import's primary
/// module FQN lookup (see `primary_module_fqn`) into one store transaction instead of one per
/// import. Shared by `resolve_import_bindings` and `resolve_import_target_files`, the two per-file
/// "resolve everything" entry points -- both are called once per candidate file by the usages
/// candidate walker, so unbatched resolution here means one store transaction per import times
/// every file in the workspace.
pub fn resolve_imports_batched(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> Vec<Vec<(String, CodeUnit)>> {
    resolve_imports_batched_with_roots(python, file, imports, &UncachedImportRoots)
}

fn resolve_imports_batched_with_roots(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
    roots: &dyn PythonImportRoots,
) -> Vec<Vec<(String, CodeUnit)>> {
    resolve_imports_batched_effects_with_roots(python, file, imports, roots)
        .into_iter()
        .map(|effect| match effect {
            ResolvedImport::Bind(units) => units,
            ResolvedImport::WithheldNamed(_) | ResolvedImport::WithheldWildcard => Vec::new(),
        })
        .collect()
}

fn resolve_imports_batched_effects_with_roots(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
    roots: &dyn PythonImportRoots,
) -> Vec<ResolvedImport> {
    let primary_fqns: Vec<Option<String>> = imports
        .iter()
        .map(|import| primary_module_fqn(python, file, import, roots))
        .collect();
    let to_resolve: Vec<String> = primary_fqns.iter().flatten().cloned().collect();
    let mut batch_results =
        resolve_module_code_unit_outcomes_batch_with_roots(python, Some(file), &to_resolve, roots)
            .into_iter();

    imports
        .iter()
        .zip(primary_fqns.iter())
        .map(|(import, primary_fqn)| {
            let hint = primary_fqn.as_ref().map(|_| batch_results.next().unwrap());
            resolve_import_with_hint(python, file, import, hint.as_ref(), roots)
        })
        .collect()
}

/// Result of batched file-level Python import resolution, separating resolved
/// targets from whether any import was withheld by an unknown packaging root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PythonImportedFiles {
    pub files: HashSet<ProjectFile>,
    pub withheld: bool,
}

/// Resolve Python imports to the workspace files whose modules they execute.
///
/// A file dependency graph does not need declaration binding: for
/// `from pkg import member`, the dependency on `pkg` exists whether `member`
/// is a local declaration, a re-export, or an optional external name. When
/// `member` is itself the workspace submodule `pkg.member`, that file is a
/// dependency too. Resolve both module spellings through the importer-scoped
/// root-aware batch lookup and report when any import was withheld by an
/// unknown packaging root.
pub fn resolve_import_files_batched_with_roots(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
    roots: &dyn PythonImportRoots,
) -> PythonImportedFiles {
    let mut module_fqns = Vec::new();
    let mut resolved_submodules = HashSet::default();
    let mut withheld = false;
    for import in imports {
        match python_import_details(import) {
            Some(PythonImportDetails::Import { module, .. }) => module_fqns.push(module),
            Some(PythonImportDetails::FromImport {
                module,
                name,
                wildcard,
                ..
            }) => {
                let resolved_module = if module.starts_with('.') {
                    if matches!(
                        roots.selection(python.project(), file),
                        crate::declarations::PythonImportRootOutcome::Unknown(_)
                    ) {
                        withheld = true;
                        continue;
                    }
                    resolve_python_module_specifier_with_roots(
                        python.project(),
                        file,
                        &module,
                        roots,
                    )
                } else {
                    Some(module)
                };
                let Some(resolved_module) = resolved_module else {
                    continue;
                };
                if resolved_module.is_empty() {
                    continue;
                }
                if !wildcard {
                    match resolve_exported_name_from_module(
                        python,
                        Some(file),
                        &resolved_module,
                        &name,
                        roots,
                    ) {
                        ExportNameLookup::Found(units) => {
                            let submodule_fqn = format!("{resolved_module}.{name}");
                            for unit in units {
                                if unit.is_module() && unit.fq_name() == submodule_fqn {
                                    resolved_submodules.insert(unit.source().clone());
                                }
                            }
                        }
                        ExportNameLookup::Withheld => {
                            withheld = true;
                        }
                        ExportNameLookup::Missing => {
                            module_fqns.push(format!("{resolved_module}.{name}"));
                        }
                    }
                }
                module_fqns.push(resolved_module);
            }
            None => {}
        }
    }
    module_fqns.sort();
    module_fqns.dedup();
    if module_fqns.is_empty() {
        return PythonImportedFiles {
            files: resolved_submodules,
            withheld,
        };
    }

    let (mut files, batch_withheld) =
        crate::source_support::resolve_module_file_outcomes_batch_with_roots(
            python,
            Some(file),
            &module_fqns,
            roots,
        );
    files.extend(resolved_submodules);
    PythonImportedFiles {
        files,
        withheld: withheld || batch_withheld,
    }
}

pub fn resolve_import_files_batched(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> HashSet<ProjectFile> {
    resolve_import_files_batched_with_roots(python, file, imports, &UncachedImportRoots).files
}

/// The module FQN fast path checks first, if any -- must stay in sync with the
/// two `resolve_module_code_unit` call sites in `resolve_import_with_hint` below, since it's what
/// lets `resolve_import_target_files` batch-resolve them ahead of the serial fallback logic.
#[doc(hidden)]
pub fn primary_module_fqn(
    python: &dyn PythonSource,
    file: &ProjectFile,
    import: &ImportInfo,
    roots: &dyn PythonImportRoots,
) -> Option<String> {
    match python_import_details(import)? {
        PythonImportDetails::Import { module, alias } => Some(python_namespace_binding_module(
            import,
            alias.as_deref(),
            &module,
        )),
        PythonImportDetails::FromImport {
            module,
            name,
            wildcard,
            ..
        } => {
            if wildcard {
                return None;
            }
            let resolved_module =
                resolve_python_module_specifier_with_roots(python.project(), file, &module, roots);
            resolved_module
                .filter(|resolved_module| !resolved_module.is_empty())
                .map(|resolved_module| format!("{resolved_module}.{name}"))
        }
    }
}

/// A bounded superset of questions implied by structured imports and possible
/// import roots. Collection performs path math only; the resolver chooses the
/// actual root later within the consuming file's capture.
#[doc(hidden)]
pub fn prefetch_module_questions(
    file: &ProjectFile,
    imports: &[ImportInfo],
    byte_budget: usize,
    keep_going: &dyn Fn() -> bool,
) -> (Vec<String>, bool) {
    const MAX_QUESTIONS: usize = 4096;
    const MAX_BYTES: usize = 1024 * 1024;
    let budget = byte_budget.min(MAX_BYTES);
    let mut questions = Vec::new();
    let mut bytes = 0usize;
    let mut full = false;
    let mut push = |question: String| {
        let weight = question.len() + std::mem::size_of::<String>();
        if questions.len() == MAX_QUESTIONS || bytes.saturating_add(weight) > budget {
            full = true;
            return false;
        }
        bytes += weight;
        questions.push(question);
        if questions.len() == MAX_QUESTIONS || bytes == budget {
            full = true;
            return false;
        }
        true
    };
    'imports: for import in imports {
        if !keep_going() {
            break;
        }
        match python_import_details(import) {
            Some(PythonImportDetails::Import { module, alias }) => {
                if !push(python_namespace_binding_module(
                    import,
                    alias.as_deref(),
                    &module,
                )) {
                    break;
                }
            }
            Some(PythonImportDetails::FromImport {
                module,
                name,
                wildcard,
                ..
            }) => {
                let mut add = |resolved: String| {
                    if resolved.is_empty() {
                        return true;
                    }
                    (wildcard || push(format!("{resolved}.{name}"))) && push(resolved)
                };
                if !module.starts_with('.') {
                    if !add(module) {
                        break;
                    }
                    continue;
                }
                let Some(parent) = file.rel_path().parent() else {
                    continue;
                };
                let level = module.chars().take_while(|ch| *ch == '.').count();
                let depth = parent.components().count();
                let initializer = file.rel_path().file_name().and_then(|name| name.to_str())
                    == Some("__init__.py");
                let required = level.saturating_sub(1);
                if required > depth + usize::from(initializer) {
                    continue;
                }
                // A root initializer has a synthetic __init__ component.
                let skip = if initializer && level == 2 {
                    0
                } else {
                    required
                };
                for root in parent.ancestors().skip(skip).take(depth + 1) {
                    if !keep_going() {
                        break 'imports;
                    }
                    let mut components =
                        crate::declarations::python_module_components_from_root(file, root);
                    if file.rel_path().file_name().and_then(|name| name.to_str())
                        != Some("__init__.py")
                    {
                        components.pop();
                    }
                    if components.len() < level.saturating_sub(1) {
                        continue;
                    }
                    if let Some(resolved) =
                        resolve_python_relative_module_from_package(&components.join("."), &module)
                        && !add(resolved)
                    {
                        break 'imports;
                    }
                }
            }
            None => {}
        }
    }
    (questions, full && byte_budget <= MAX_BYTES)
}

/// `primary_hint`, when `Some`, is the already-resolved result of this import's primary module FQN
/// (see `primary_module_fqn`) so the batched caller doesn't pay for a second lookup of the same FQN.
fn resolve_import_with_hint(
    python: &dyn PythonSource,
    file: &ProjectFile,
    import: &ImportInfo,
    primary_hint: Option<&ModuleLookupOutcome>,
    roots: &dyn PythonImportRoots,
) -> ResolvedImport {
    if let Some(details) = python_import_details(import) {
        match details {
            PythonImportDetails::Import { module, alias } => {
                let binding = python_namespace_binding_name(import, alias.as_deref(), &module);
                let bound_module =
                    python_namespace_binding_module(import, alias.as_deref(), &module);
                let resolved = match primary_hint {
                    Some(hint) => hint.clone(),
                    None => resolve_module_code_unit_outcome_with_roots(
                        python,
                        Some(file),
                        &bound_module,
                        roots,
                    ),
                };
                if matches!(resolved, ModuleLookupOutcome::Withheld) {
                    return ResolvedImport::WithheldNamed(binding);
                }
                if bound_module != module
                    && matches!(
                        resolve_module_code_unit_outcome_with_roots(
                            python,
                            Some(file),
                            &module,
                            roots,
                        ),
                        ModuleLookupOutcome::Withheld
                    )
                {
                    return ResolvedImport::WithheldNamed(binding);
                }
                if let ModuleLookupOutcome::Resolved(module_code_unit) = resolved {
                    return ResolvedImport::Bind(vec![(binding, module_code_unit)]);
                }
            }
            PythonImportDetails::FromImport {
                module,
                name,
                alias,
                wildcard,
            } => {
                let binding = alias.clone().unwrap_or_else(|| name.clone());
                let withheld = || {
                    if wildcard {
                        ResolvedImport::WithheldWildcard
                    } else {
                        ResolvedImport::WithheldNamed(binding.clone())
                    }
                };
                let resolved_module = resolve_python_module_specifier_with_roots(
                    python.project(),
                    file,
                    &module,
                    roots,
                );
                let Some(resolved_module) = resolved_module else {
                    return withheld();
                };
                if matches!(
                    resolve_module_code_unit_outcome_with_roots(
                        python,
                        Some(file),
                        &resolved_module,
                        roots,
                    ),
                    ModuleLookupOutcome::Withheld
                ) {
                    return withheld();
                }
                if wildcard {
                    return ResolvedImport::Bind(
                        resolve_module_code_unit_with_roots(
                            python,
                            Some(file),
                            &resolved_module,
                            roots,
                        )
                        .into_iter()
                        .flat_map(|unit| python.direct_children(&unit))
                        .filter(|unit| !unit.identifier().starts_with('_'))
                        .map(|code_unit| (code_unit.identifier().to_string(), code_unit))
                        .collect(),
                    );
                }

                let module_candidate = format!("{resolved_module}.{name}");
                match decide_named_from_import(
                    python,
                    file,
                    &resolved_module,
                    &name,
                    primary_hint,
                    roots,
                ) {
                    NamedFromImportDecision::ParentWithheld
                    | NamedFromImportDecision::ExportWithheld
                    | NamedFromImportDecision::SubmoduleWithheld => {
                        return ResolvedImport::WithheldNamed(binding);
                    }
                    NamedFromImportDecision::Exported(exported) => {
                        return ResolvedImport::Bind(
                            exported
                                .into_iter()
                                .map(|unit| (binding.clone(), unit))
                                .collect(),
                        );
                    }
                    NamedFromImportDecision::Submodule(unit) => {
                        return ResolvedImport::Bind(vec![(binding, unit)]);
                    }
                    NamedFromImportDecision::Ambiguous => return ResolvedImport::Bind(Vec::new()),
                    NamedFromImportDecision::Missing => {}
                }
                let definitions: Vec<_> = python.definitions(&module_candidate).collect();
                if !definitions.is_empty() {
                    return ResolvedImport::Bind(
                        definitions
                            .into_iter()
                            .map(|code_unit| (binding.clone(), code_unit))
                            .collect(),
                    );
                }
            }
        }
    }
    ResolvedImport::Bind(Vec::new())
}

/// `importer`, when known, is the file whose import statement asked for `fqn`;
/// its own import root is what decides between two same-named modules. `None`
/// is for an FQN-level question no import statement asked.
pub fn resolve_exported_fqn(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    fqn: &str,
) -> Vec<CodeUnit> {
    resolve_exported_fqn_with_roots(python, importer, fqn, &UncachedImportRoots)
}

pub(crate) fn resolve_exported_fqn_with_roots(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    fqn: &str,
    roots: &dyn PythonImportRoots,
) -> Vec<CodeUnit> {
    let Some((module, name)) = fqn.rsplit_once('.') else {
        return Vec::new();
    };
    match resolve_exported_name_from_module(python, importer, module, name, roots) {
        ExportNameLookup::Found(units) => units,
        ExportNameLookup::Withheld | ExportNameLookup::Missing => Vec::new(),
    }
}

/// Resolve exported names before falling back to exact workspace lookup.
pub fn resolve_fqn_candidates(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    fqn: &str,
    exact: impl FnOnce(&str) -> Vec<CodeUnit>,
) -> Vec<CodeUnit> {
    if let Some((module, name)) = fqn.rsplit_once('.') {
        match resolve_exported_name_from_module(
            python,
            importer,
            module,
            name,
            &UncachedImportRoots,
        ) {
            ExportNameLookup::Found(units) => return units,
            ExportNameLookup::Withheld => return Vec::new(),
            ExportNameLookup::Missing => {}
        }
    }
    exact(fqn)
}

enum ExportNameLookup {
    Found(Vec<CodeUnit>),
    Withheld,
    Missing,
}

pub(crate) enum NamedFromImportDecision {
    ParentWithheld,
    Exported(Vec<CodeUnit>),
    ExportWithheld,
    Submodule(CodeUnit),
    SubmoduleWithheld,
    Ambiguous,
    Missing,
}

pub(crate) fn decide_named_from_import(
    python: &dyn PythonSource,
    importer: &ProjectFile,
    resolved_module: &str,
    name: &str,
    primary_hint: Option<&ModuleLookupOutcome>,
    roots: &dyn PythonImportRoots,
) -> NamedFromImportDecision {
    if resolved_module.is_empty() {
        return NamedFromImportDecision::Missing;
    }
    if matches!(
        resolve_module_code_unit_outcome_with_roots(python, Some(importer), resolved_module, roots),
        ModuleLookupOutcome::Withheld
    ) {
        return NamedFromImportDecision::ParentWithheld;
    }
    match resolve_exported_name_from_module(python, Some(importer), resolved_module, name, roots) {
        ExportNameLookup::Found(units) => return NamedFromImportDecision::Exported(units),
        ExportNameLookup::Withheld => return NamedFromImportDecision::ExportWithheld,
        ExportNameLookup::Missing => {}
    }
    let outcome = primary_hint.cloned().unwrap_or_else(|| {
        resolve_module_code_unit_outcome_with_roots(
            python,
            Some(importer),
            &format!("{resolved_module}.{name}"),
            roots,
        )
    });
    match outcome {
        ModuleLookupOutcome::Resolved(unit) => NamedFromImportDecision::Submodule(unit),
        ModuleLookupOutcome::Withheld => NamedFromImportDecision::SubmoduleWithheld,
        ModuleLookupOutcome::Ambiguous => NamedFromImportDecision::Ambiguous,
        ModuleLookupOutcome::Missing => NamedFromImportDecision::Missing,
    }
}

fn resolve_exported_name_from_module(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module: &str,
    name: &str,
    roots: &dyn PythonImportRoots,
) -> ExportNameLookup {
    match resolve_module_code_unit_outcome_with_roots(python, importer, module, roots) {
        ModuleLookupOutcome::Resolved(unit) => {
            resolve_exported_name(python, unit.source(), name, roots)
        }
        ModuleLookupOutcome::Withheld => ExportNameLookup::Withheld,
        ModuleLookupOutcome::Ambiguous | ModuleLookupOutcome::Missing => ExportNameLookup::Missing,
    }
}

fn resolve_exported_name(
    python: &dyn PythonSource,
    module_file: &ProjectFile,
    name: &str,
    roots: &dyn PythonImportRoots,
) -> ExportNameLookup {
    let mut results = Vec::new();
    enum ExportWork {
        Name(ProjectFile, String),
        FinishName(ProjectFile, String, usize),
        Submodule(ProjectFile, String, usize),
    }
    let mut queue = VecDeque::from([ExportWork::Name(module_file.clone(), name.to_string())]);
    let mut visited = HashSet::default();
    let mut found_explicit = HashSet::default();
    let mut explicit_hits = 0usize;

    while let Some(work) = queue.pop_front() {
        let (file, export_name) = match work {
            ExportWork::Name(file, name) => (file, name),
            ExportWork::FinishName(file, name, prior_hits) => {
                if explicit_hits > prior_hits {
                    found_explicit.insert((file, name));
                }
                continue;
            }
            ExportWork::Submodule(file, module, prior_hits) => {
                if explicit_hits == prior_hits {
                    match resolve_module_code_unit_outcome_with_roots(
                        python,
                        Some(&file),
                        &module,
                        roots,
                    ) {
                        ModuleLookupOutcome::Resolved(unit) => {
                            results.push(unit);
                            explicit_hits += 1;
                        }
                        ModuleLookupOutcome::Withheld => return ExportNameLookup::Withheld,
                        ModuleLookupOutcome::Missing | ModuleLookupOutcome::Ambiguous => {}
                    }
                }
                continue;
            }
        };
        let key = (file.clone(), export_name.clone());
        if !visited.insert(key.clone()) {
            if found_explicit.contains(&key) {
                explicit_hits += 1;
            }
            continue;
        }
        queue.push_front(ExportWork::FinishName(
            file.clone(),
            export_name.clone(),
            explicit_hits,
        ));

        let index = python.export_index_with_roots(&file, roots);
        if let Some(entry) = index.exports_by_name.get(&export_name) {
            match entry {
                ExportEntry::Local { local_name } => {
                    let local = local_export_declarations(python, &file, local_name);
                    if !local.is_empty() {
                        results.extend(local);
                        explicit_hits += 1;
                    }
                }
                ExportEntry::ReexportedNamed {
                    module_specifier,
                    imported_name,
                } => {
                    if module_specifier.is_empty() {
                        continue;
                    }
                    if matches!(
                        resolve_module_code_unit_outcome_with_roots(
                            python,
                            Some(&file),
                            module_specifier,
                            roots,
                        ),
                        ModuleLookupOutcome::Withheld
                    ) {
                        return ExportNameLookup::Withheld;
                    }
                    let target_files =
                        resolve_module_files_for_export(python, &file, module_specifier, roots);
                    queue.push_front(ExportWork::Submodule(
                        file.clone(),
                        format!("{module_specifier}.{imported_name}"),
                        explicit_hits,
                    ));
                    for target_file in target_files.into_iter().rev() {
                        queue.push_front(ExportWork::Name(target_file, imported_name.clone()));
                    }
                }
                ExportEntry::ReexportedModule { module_specifier } => {
                    // Terminal: the export *is* the module, so the walk stops
                    // here instead of looking the name up inside it.
                    match resolve_module_code_unit_outcome_with_roots(
                        python,
                        Some(&file),
                        module_specifier,
                        roots,
                    ) {
                        ModuleLookupOutcome::Resolved(unit) => {
                            results.push(unit);
                            explicit_hits += 1;
                        }
                        ModuleLookupOutcome::Withheld => return ExportNameLookup::Withheld,
                        ModuleLookupOutcome::Missing | ModuleLookupOutcome::Ambiguous => {}
                    }
                }
                ExportEntry::Default { local_name } => {
                    if let Some(local_name) = local_name {
                        let local = local_export_declarations(python, &file, local_name);
                        if !local.is_empty() {
                            results.extend(local);
                            explicit_hits += 1;
                        }
                    }
                }
            }
            continue;
        }

        for star in &index.reexport_stars {
            if matches!(
                resolve_module_code_unit_outcome_with_roots(
                    python,
                    Some(&file),
                    &star.module_specifier,
                    roots,
                ),
                ModuleLookupOutcome::Withheld
            ) {
                return ExportNameLookup::Withheld;
            }
        }
        if !export_name.starts_with('_') {
            for star in index.reexport_stars.iter().rev() {
                for target_file in
                    resolve_module_files_for_export(python, &file, &star.module_specifier, roots)
                        .into_iter()
                        .rev()
                {
                    queue.push_front(ExportWork::Name(target_file, export_name.clone()));
                }
            }
        }
    }

    results.sort_by(|left, right| {
        left.source()
            .cmp(right.source())
            .then_with(|| left.fq_name().cmp(&right.fq_name()))
    });
    results.dedup();
    if results.is_empty() {
        ExportNameLookup::Missing
    } else {
        ExportNameLookup::Found(results)
    }
}

fn local_export_declarations(
    index: &dyn CodeUnitIndex,
    file: &ProjectFile,
    local_name: &str,
) -> Vec<CodeUnit> {
    index
        .top_level_declarations(file)
        .into_iter()
        .filter(|unit| {
            unit.identifier() == local_name
                && index
                    .parent_of(unit)
                    .is_some_and(|parent| parent.is_module() && parent.source() == file)
        })
        .collect()
}

fn resolve_module_files_for_export(
    python: &dyn PythonSource,
    importing_file: &ProjectFile,
    module_specifier: &str,
    roots: &dyn PythonImportRoots,
) -> Vec<ProjectFile> {
    let resolved_module = resolve_python_module_specifier_with_roots(
        python.project(),
        importing_file,
        module_specifier,
        roots,
    );
    let Some(resolved_module) = resolved_module else {
        return Vec::new();
    };
    // Tree-sitter tells us the import syntax, but module-to-file resolution
    // is analyzer state. Use the prebuilt module code-unit map here instead
    // of the usage index so interactive definition lookup stays lightweight.
    resolve_module_code_unit_with_roots(python, Some(importing_file), &resolved_module, roots)
        .map(|unit| vec![unit.source().clone()])
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub enum PythonImportDetails {
    Import {
        module: String,
        alias: Option<String>,
    },
    FromImport {
        module: String,
        name: String,
        alias: Option<String>,
        wildcard: bool,
    },
}

/// One import leaf interpreted directly from the Python AST.
///
/// The generic [`ImportInfo`] remains the display/query projection. The
/// source nodes are retained beside it so the coordinated primary producer can
/// intern declaration, binder, and alias occurrences without matching names or
/// byte ranges after the tree has been walked.
#[derive(Debug, Clone)]
pub struct PythonImportSyntax<'tree> {
    pub info: ImportInfo,
    pub module: Node<'tree>,
    pub member: Option<Node<'tree>>,
    pub leaf: Node<'tree>,
    pub declaration: Node<'tree>,
    pub target: Option<Node<'tree>>,
    pub alias: Option<Node<'tree>>,
}

pub fn python_import_infos_from_node(node: Node<'_>, source: &str) -> Vec<ImportInfo> {
    python_import_syntaxes_from_node(node, source)
        .into_iter()
        .map(|syntax| syntax.info)
        .collect()
}

/// Interpret every import leaf in one statement and retain its exact AST
/// binder nodes. Malformed leaves are omitted with the same admission rules as
/// the historical generic import projection.
pub fn python_import_syntaxes_from_node<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Vec<PythonImportSyntax<'tree>> {
    match node.kind() {
        "import_statement" => python_namespace_import_syntaxes(node, source),
        "import_from_statement" => python_from_import_syntaxes(node, source),
        _ => Vec::new(),
    }
}

pub fn python_import_details(import: &ImportInfo) -> Option<PythonImportDetails> {
    let path = import.path.as_ref()?;
    match path.kind? {
        StructuredImportPathKind::Namespace => Some(PythonImportDetails::Import {
            module: join_python_import_segments(&path.segments),
            alias: import.alias.clone(),
        }),
        // These declaration forms belong to Java and Rust, not Python.
        StructuredImportPathKind::StaticMember | StructuredImportPathKind::ExternCrate => None,
        // PHP include kinds are not Python import statements.
        StructuredImportPathKind::FileInclude | StructuredImportPathKind::DynamicInclude => None,
        StructuredImportPathKind::ImportFrom => {
            let (name, module_segments) = if import.is_wildcard {
                ("*".to_string(), path.segments.as_slice())
            } else {
                let (name, module_segments) = path.segments.split_last()?;
                (name.clone(), module_segments)
            };
            Some(PythonImportDetails::FromImport {
                module: join_python_import_segments(module_segments),
                name,
                alias: import.alias.clone(),
                wildcard: import.is_wildcard,
            })
        }
    }
}

fn python_namespace_import_syntaxes<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Vec<PythonImportSyntax<'tree>> {
    let mut infos = Vec::new();
    let mut cursor = node.walk();
    for imported in node.children_by_field_name("name", &mut cursor) {
        let (module_node, alias_node) = if imported.kind() == "aliased_import" {
            let Some(name) = imported.child_by_field_name("name") else {
                continue;
            };
            (name, imported.child_by_field_name("alias"))
        } else {
            (imported, None)
        };
        let alias = alias_node
            .map(|alias| py_node_text(alias, source).trim().to_string())
            .filter(|alias| !alias.is_empty());
        let segments = python_path_segments(module_node, source);
        if segments.is_empty() {
            continue;
        }
        // `import a.b` binds `a`: the first segment's own token. A renamed
        // import binds its alias token instead.
        let target = alias
            .is_none()
            .then(|| python_first_segment_node(module_node))
            .flatten();
        let binder_span = alias_node
            .or(target)
            .map(brokk_bifrost_core::analyzer::common::node_span);
        let module = join_python_import_segments(&segments);
        let identifier = alias.clone().or_else(|| segments.first().cloned());
        let info = ImportInfo {
            raw_snippet: if let Some(alias) = &alias {
                format!("import {module} as {alias}")
            } else {
                format!("import {module}")
            },
            is_wildcard: false,
            is_global: false,
            identifier,
            alias,
            path: Some(StructuredImportPath {
                segments,
                kind: Some(StructuredImportPathKind::Namespace),
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
                declaration_start_byte: node.start_byte(),
            }),
            binder_span,
        };
        infos.push(PythonImportSyntax {
            info,
            module: module_node,
            member: None,
            leaf: imported,
            declaration: node,
            target,
            alias: alias_node,
        });
    }
    infos
}

fn python_from_import_syntaxes<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Vec<PythonImportSyntax<'tree>> {
    let Some(module_node) = node.child_by_field_name("module_name") else {
        return Vec::new();
    };
    let module_segments = python_module_segments(module_node, source);
    if module_segments.is_empty() {
        return Vec::new();
    }

    let mut infos = Vec::new();
    let has_wildcard_import = {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .any(|child| child.kind() == "wildcard_import")
    };
    let mut cursor = node.walk();
    let imported_names: Vec<_> = node.children_by_field_name("name", &mut cursor).collect();
    if has_wildcard_import {
        let module = join_python_import_segments(&module_segments);
        let info = ImportInfo {
            raw_snippet: format!("from {module} import *"),
            is_wildcard: true,
            is_global: false,
            identifier: None,
            alias: None,
            path: Some(StructuredImportPath {
                segments: module_segments,
                kind: Some(StructuredImportPathKind::ImportFrom),
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
                declaration_start_byte: node.start_byte(),
            }),
            binder_span: None,
        };
        infos.push(PythonImportSyntax {
            info,
            module: module_node,
            member: None,
            leaf: node,
            declaration: node,
            target: None,
            alias: None,
        });
        return infos;
    }
    if imported_names.is_empty() {
        return infos;
    }

    for imported in imported_names {
        let (name_node, alias_node) = if imported.kind() == "aliased_import" {
            let Some(name) = imported.child_by_field_name("name") else {
                continue;
            };
            (name, imported.child_by_field_name("alias"))
        } else {
            (imported, None)
        };
        let alias = alias_node
            .map(|alias| py_node_text(alias, source).trim().to_string())
            .filter(|alias| !alias.is_empty());
        let name_segments = python_path_segments(name_node, source);
        if name_segments.is_empty() {
            continue;
        }
        // `from m import x` binds `x`'s own token; a rename binds the alias
        // token. A multi-segment imported name binds no single token.
        let target = alias
            .is_none()
            .then(|| {
                (name_segments.len() == 1)
                    .then(|| python_first_segment_node(name_node))
                    .flatten()
            })
            .flatten();
        let binder_span = alias_node
            .or(target)
            .map(brokk_bifrost_core::analyzer::common::node_span);
        let imported_name = join_python_import_segments(&name_segments);
        let mut segments = module_segments.clone();
        segments.extend(name_segments);
        let module = join_python_import_segments(&module_segments);
        let info = ImportInfo {
            raw_snippet: if let Some(alias) = &alias {
                format!("from {module} import {imported_name} as {alias}")
            } else {
                format!("from {module} import {imported_name}")
            },
            is_wildcard: false,
            is_global: false,
            identifier: Some(alias.clone().unwrap_or_else(|| imported_name.clone())),
            alias,
            path: Some(StructuredImportPath {
                segments,
                kind: Some(StructuredImportPathKind::ImportFrom),
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
                declaration_start_byte: node.start_byte(),
            }),
            binder_span,
        };
        infos.push(PythonImportSyntax {
            info,
            module: module_node,
            member: Some(name_node),
            leaf: imported,
            declaration: node,
            target,
            alias: alias_node,
        });
    }
    infos
}

fn python_module_segments(module: Node<'_>, source: &str) -> Vec<String> {
    if module.kind() == "relative_import" {
        let mut cursor = module.walk();
        let mut prefix = String::new();
        let mut path_node = None;
        for child in module.named_children(&mut cursor) {
            match child.kind() {
                "import_prefix" if prefix.is_empty() => {
                    prefix = py_node_text(child, source).trim().to_string();
                }
                "dotted_name" if path_node.is_none() => {
                    path_node = Some(child);
                }
                _ => {}
            }
        }
        let mut segments = path_node
            .map(|path| python_path_segments(path, source))
            .unwrap_or_default();
        if !prefix.is_empty() {
            if let Some(first) = segments.first_mut() {
                first.insert_str(0, &prefix);
            } else {
                segments.push(prefix);
            }
        }
        return segments;
    }
    python_path_segments(module, source)
}

/// The token that spells a path's first segment: the identifier itself, or a
/// dotted name's first identifier. `None` when the shape has no leading
/// identifier token of its own (e.g. a relative-import prefix).
fn python_first_segment_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "identifier" => Some(node),
        "dotted_name" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .find(|child| child.kind() == "identifier")
        }
        _ => None,
    }
}

/// Identifier components selected from an import path AST, in source order.
/// Relative punctuation is deliberately not a name component.
pub(crate) fn python_import_identifier_nodes(node: Node<'_>) -> Vec<Node<'_>> {
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, walk_named_tree_preorder};
    let mut segments = Vec::new();
    walk_named_tree_preorder(node, true, |node| {
        if node.kind() == "identifier" {
            segments.push(node);
        }
        WalkControl::Continue
    });
    segments
}

fn python_path_segments(node: Node<'_>, source: &str) -> Vec<String> {
    python_import_identifier_nodes(node)
        .into_iter()
        .map(|node| py_node_text(node, source).trim().to_string())
        .collect()
}

fn join_python_import_segments(segments: &[String]) -> String {
    let Some((first, rest)) = segments.split_first() else {
        return String::new();
    };
    if first.starts_with('.') && !rest.is_empty() {
        format!("{first}.{}", rest.join("."))
    } else {
        segments.join(".")
    }
}

pub fn python_namespace_binding_name(
    import: &ImportInfo,
    alias: Option<&str>,
    module: &str,
) -> String {
    import
        .identifier
        .clone()
        .or_else(|| alias.map(str::to_string))
        .unwrap_or_else(|| module.to_string())
}

pub fn python_namespace_binding_module(
    import: &ImportInfo,
    alias: Option<&str>,
    module: &str,
) -> String {
    if alias.is_some() {
        return module.to_string();
    }
    import
        .path
        .as_ref()
        .and_then(|path| path.segments.first().cloned())
        .unwrap_or_else(|| module.to_string())
}

/// Resolve a Python module specifier, consulting the importing package only
/// when the specifier is relative.
pub fn resolve_python_module_specifier(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    importing_file: &ProjectFile,
    module_specifier: &str,
) -> Option<String> {
    resolve_python_module_specifier_with_roots(
        project,
        importing_file,
        module_specifier,
        &UncachedImportRoots,
    )
}

pub fn resolve_python_module_specifier_with_roots(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    importing_file: &ProjectFile,
    module_specifier: &str,
    roots: &dyn PythonImportRoots,
) -> Option<String> {
    if module_specifier.starts_with('.') {
        resolve_python_relative_module_from_package(
            &python_current_package(project, importing_file, roots)?,
            module_specifier,
        )
    } else {
        Some(module_specifier.to_string())
    }
}

/// Resolve a structured Python module expression against an already-known
/// package identity. Dependency-pack producers know module identities without
/// owning a workspace [`ProjectFile`], so they use this entry point.
pub fn resolve_python_relative_module_from_package(
    current_package: &str,
    module_expr: &str,
) -> Option<String> {
    let level = module_expr.chars().take_while(|ch| *ch == '.').count();
    let suffix = module_expr[level..].trim_matches('.');
    let mut parts: Vec<_> = current_package
        .split('.')
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    if level == 0 {
        return Some(module_expr.to_string());
    }
    if level > 0 {
        if level - 1 > parts.len() {
            return None;
        }
        parts.truncate(parts.len() - (level - 1));
    }
    if !suffix.is_empty() {
        parts.extend(suffix.split('.').map(str::to_string));
    }
    Some(parts.join("."))
}

fn python_current_package(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    source_file: &ProjectFile,
    roots: &dyn PythonImportRoots,
) -> Option<String> {
    let fallback = || match roots.selection(project, source_file) {
        crate::declarations::PythonImportRootOutcome::Selected(root) => Some(
            crate::declarations::python_module_components_from_root(source_file, &root.canonical)
                .join("."),
        ),
        crate::declarations::PythonImportRootOutcome::Unknown(_) => None,
    };
    let selected = match roots.prefetched_module_name(source_file) {
        Some(name) => Ok(name),
        None => project.selected_module_name(source_file),
    };
    let module = match selected {
        Ok(Some(name))
            if crate::declarations::python_module_components_from_name(source_file, &name)
                .is_some() =>
        {
            Some(name)
        }
        Ok(Some(name)) => {
            tracing::warn!(
                file = %source_file.abs_path().display(),
                published_name = %name,
                mounted_path = ?source_file.rel_path(),
                "published Python module is not a suffix of its mounted path"
            );
            fallback()
        }
        Ok(None) => fallback(),
        Err(error) => {
            tracing::warn!(
                file = %source_file.abs_path().display(),
                mounted_path = ?source_file.rel_path(),
                %error,
                "cannot read published Python module"
            );
            fallback()
        }
    }?;
    Some(
        if source_file
            .rel_path()
            .file_name()
            .and_then(|name| name.to_str())
            == Some("__init__.py")
        {
            module
        } else {
            module
                .rsplit_once('.')
                .map(|(package, _)| package.to_string())
                .unwrap_or_default()
        },
    )
}
