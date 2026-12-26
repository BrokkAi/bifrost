//! Mounted read-side input for Python declaration consumers.

use crate::bindings::PythonLexicalScopeInventory;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::python_facts::PythonSourceFacts;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::source_facts::SourceFactRows;
use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::sync::Arc;
use tree_sitter::Node;

mod hazards;
use hazards::OriginGraph;
pub(crate) use hazards::PythonDynamicHazards;
pub use hazards::{PythonFrameAccess, is_python_frame_spelling};

/// Syntax names that can expose or modify a Python module namespace.
pub const PYTHON_MODULE_NAMESPACE_NAMES: &[&str] = &[
    "globals",   // Returns the current module namespace.
    "vars",      // Can expose an object's namespace.
    "locals",    // At module scope this is the module namespace.
    "exec",      // Can execute namespace-mutating code.
    "eval",      // Can execute code with namespace access.
    "__dict__",  // Can expose a module's namespace.
    "f_globals", // Can expose a frame's module namespace.
];

/// Syntax-only proof candidates for module-level initializer values.
///
/// This is deliberately separate from [`PythonFileSourceFacts`]: that type is
/// a read projection over persisted rows, while this value is derived from the
/// current parse tree and belongs in the analyzer's generation/blob/file
/// cache. A returned range identifies only the RHS of a single, plain module
/// assignment; callers still classify that expression before using it.
#[derive(Debug, Clone, Default)]
pub struct PythonModuleGlobalSourceFacts {
    bindings: HashMap<Box<str>, PythonModuleGlobalBindingFact>,
    global_declarations: HashSet<Box<str>>,
    wildcard_import_offsets: Vec<usize>,
    has_dynamic_write: bool,
    has_exec: bool,
}

#[derive(Debug, Clone, Default)]
struct PythonModuleGlobalBindingFact {
    statements: u32,
    initializer: Option<Range>,
    initializer_statement_end: usize,
}

impl PythonModuleGlobalSourceFacts {
    /// Whether any module-scope syntax binds this name.
    pub fn module_binds_name(&self, name: &str) -> bool {
        self.bindings.contains_key(name)
    }

    /// The initializer's RHS range only when every local syntactic proof holds.
    pub fn initializer_range(&self, name: &str) -> Option<Range> {
        self.sole_binding(name)?.initializer
    }

    /// Whether one module-scope statement is the only syntax in this file that
    /// can bind `name`, whatever kind of statement it is.
    pub fn module_binds_name_once(&self, name: &str) -> bool {
        self.sole_binding(name).is_some()
    }

    fn sole_binding(&self, name: &str) -> Option<&PythonModuleGlobalBindingFact> {
        if self.has_dynamic_write || self.has_exec || self.global_declarations.contains(name) {
            return None;
        }
        let binding = self.bindings.get(name)?;
        if binding.statements != 1 {
            return None;
        }
        if self
            .wildcard_import_offsets
            .iter()
            .any(|offset| *offset > binding.initializer_statement_end)
        {
            return None;
        }
        Some(binding)
    }

    /// Approximate retained bytes for the analyzer's weighted per-file cache.
    pub fn estimated_retained_bytes(&self) -> usize {
        size_of::<Self>()
            + self
                .bindings
                .keys()
                .map(|name| name.len() + size_of::<PythonModuleGlobalBindingFact>())
                .sum::<usize>()
            + self
                .global_declarations
                .iter()
                .map(|name| name.len() + size_of::<Box<str>>())
                .sum::<usize>()
            + self.wildcard_import_offsets.len() * size_of::<usize>()
    }
}

#[derive(Debug)]
enum PythonModuleMutationHazard {
    Global(Vec<Box<str>>),
    Exec,
    ReflectiveWrite,
}

/// The same grammar classification feeds both file-wide initializer facts and
/// reference-time class binding. None is a stopped classifier, not no hazard.
fn python_module_mutation_hazard_bounded(
    node: Node<'_>,
    source: &str,
    hazards: &PythonDynamicHazards,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Option<PythonModuleMutationHazard>> {
    if !scope_step() {
        return None;
    }
    if node.kind() == "global_statement" {
        let mut names = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !scope_step() {
                return None;
            }
            if child.kind() == "identifier" {
                names.push(child.utf8_text(source.as_bytes()).ok()?.into());
            }
        }
        return Some(Some(PythonModuleMutationHazard::Global(names)));
    }
    if hazards.contains(node) {
        return Some(Some(PythonModuleMutationHazard::Exec));
    }
    if node.kind() != "call" {
        return Some(None);
    }
    // #12522 retires this conservative legacy marker once unresolved calls
    // carry effects authority. python_shadowed_exec_unresolved_runner_golden
    // pins a local exec delegating to an opaque runner: dropping this marker
    // certified an obsolete Base binding. This is not proof of builtin identity.
    if node
        .child_by_field_name("function")
        .is_some_and(|function| {
            function.kind() == "identifier"
                && function.utf8_text(source.as_bytes()).ok() == Some("exec")
        })
    {
        return Some(Some(PythonModuleMutationHazard::Exec));
    }
    Some(
        module_globals_write_call_bounded(node, source, &mut scope_step)?
            .then_some(PythonModuleMutationHazard::ReflectiveWrite),
    )
}

/// Native producers reuse the same selected-node hazard classification. This
/// retains unknown lexical binders during parsing rather than reparsing a file
/// to certify a later builtin lookup. Global directives have binding events.
pub(crate) fn python_module_dynamic_write_candidate(
    node: Node<'_>,
    source: &str,
    hazards: &PythonDynamicHazards,
) -> bool {
    python_module_dynamic_write_candidate_bounded(node, source, hazards, || true)
        .expect("unbounded hazard classification")
}

pub(crate) fn python_module_dynamic_write_candidate_bounded(
    node: Node<'_>,
    source: &str,
    hazards: &PythonDynamicHazards,
    step: impl FnMut() -> bool,
) -> Option<bool> {
    Some(matches!(
        python_module_mutation_hazard_bounded(node, source, hazards, step)?,
        Some(PythonModuleMutationHazard::Exec | PythonModuleMutationHazard::ReflectiveWrite)
    ))
}

/// Complete syntax-only module mutation facts for one request or operation.
///
/// These facts retain no tree nodes, selected reads, source owners or resolved
/// answers. Callers must pair them with the exact prepared-source bytes used
/// for collection, and validate each actual owner's source independently.
#[derive(Debug)]
pub struct PythonModuleMutationFacts {
    global_binding_events: HashSet<Box<str>>,
    dynamic_hazards: Vec<Range>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for PythonModuleMutationFacts {
    /// Physical heap: the set's table, each boxed name, and the hazard vector.
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::domain_memo::hash_table_allocation_bytes;
        std::mem::size_of::<Self>()
            + hash_table_allocation_bytes(
                self.global_binding_events.capacity(),
                std::mem::size_of::<Box<str>>(),
            )
            + self
                .global_binding_events
                .iter()
                .map(|name| allocation_size(name.len()))
                .sum::<usize>()
            + allocation_size(self.dynamic_hazards.capacity() * std::mem::size_of::<Range>())
    }
}

/// Whether collection can produce facts for this parser root.
pub fn python_module_mutation_facts_root_supported(root: Node<'_>) -> bool {
    root.kind() == "module" && !root.has_error()
}

/// Per-file collection allowance. These constants affect answer meaning; changing
/// any of them requires a cache identity token.
pub fn python_module_mutation_facts_step_limit(root: Node<'_>) -> usize {
    const K: usize = 36;
    const FLOOR: usize = 1_000;
    const CEILING: usize = 4_000_000;
    root.descendant_count()
        .saturating_mul(K)
        .clamp(FLOOR, CEILING)
}

impl PythonModuleMutationFacts {
    /// Exact syntax ranges of reflective module-namespace mutations.
    pub fn dynamic_hazard_ranges(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.dynamic_hazards
            .iter()
            .map(|range| (range.start_byte, range.end_byte))
    }

    /// Collect all hazards before publishing facts. A stopped collection has
    /// no usable partial result, even if an earlier hazard already refused.
    pub fn collect_bounded(
        root: Node<'_>,
        source: &str,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<Self> {
        if !scope_step() || !python_module_mutation_facts_root_supported(root) {
            return None;
        }
        let hazards = PythonDynamicHazards::collect_bounded(root, source, &mut scope_step)?;
        Self::from_hazards(root, source, &hazards, scope_step)
    }

    /// The same facts at the same step count, and the frame-access facts, from
    /// one origin graph. A root that
    /// [`python_module_mutation_facts_root_supported`] refuses has only the
    /// second part. Work that serves only that part calls `frame_step`.
    pub fn collect_with_frame_access(
        root: Node<'_>,
        source: &str,
        mut scope_step: impl FnMut() -> bool,
        mut frame_step: impl FnMut() -> bool,
    ) -> Option<(Option<Self>, PythonFrameAccess)> {
        if !scope_step() {
            return None;
        }
        if !python_module_mutation_facts_root_supported(root) {
            let graph = OriginGraph::build(root, source, &mut frame_step)?;
            return Some((None, PythonFrameAccess::project(&graph, frame_step)?));
        }
        let graph = OriginGraph::build(root, source, &mut scope_step)?;
        let hazards = PythonDynamicHazards::project(&graph, &mut scope_step)?;
        let facts = Self::from_hazards(root, source, &hazards, scope_step)?;
        let frame_access = PythonFrameAccess::project(&graph, frame_step)?;
        Some((Some(facts), frame_access))
    }

    fn from_hazards(
        root: Node<'_>,
        source: &str,
        hazards: &PythonDynamicHazards,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<Self> {
        use brokk_bifrost_core::analyzer::tree_walk::{
            WalkControl, node_range, try_walk_named_tree_preorder,
        };
        let mut facts = Self {
            global_binding_events: HashSet::new(),
            dynamic_hazards: Vec::new(),
        };
        let mut checked_global_scopes = HashSet::new();
        try_walk_named_tree_preorder(root, true, |node| {
            if !scope_step() {
                return Err(());
            }
            match python_module_mutation_hazard_bounded(node, source, hazards, &mut scope_step)
                .ok_or(())?
            {
                Some(PythonModuleMutationHazard::Global(_)) => {
                    // Directives belong to their nearest lexical body. Keep
                    // this outer scan file-wide to include sibling writers.
                    let mut current = node.parent();
                    while let Some(scope) = current {
                        if !scope_step() {
                            return Err(());
                        }
                        if scope.kind() == "module" {
                            // Module directives are inert; ordinary module
                            // writes remain the module binder's obligation.
                            break;
                        }
                        if matches!(
                            scope.kind(),
                            "function_definition" | "lambda" | "class_definition"
                        ) {
                            if !checked_global_scopes.contains(&scope.id()) {
                                // Unfiltered inventory preserves pending
                                // class/declaration/import/delete events.
                                let bindings = PythonLexicalScopeInventory::collect_bounded(
                                    scope,
                                    source,
                                    std::iter::empty::<String>(),
                                    &mut scope_step,
                                )
                                .ok_or(())?
                                .into_bindings();
                                // Merge ALL names before deduplicating this
                                // owner, not just the first directive's name.
                                for name in bindings.global_binding_events() {
                                    if !scope_step() {
                                        return Err(());
                                    }
                                    facts.global_binding_events.insert(name.into());
                                }
                                checked_global_scopes.insert(scope.id());
                            }
                            break;
                        }
                        current = scope.parent();
                    }
                }
                Some(
                    PythonModuleMutationHazard::Exec | PythonModuleMutationHazard::ReflectiveWrite,
                ) => {
                    facts.dynamic_hazards.push(node_range(node));
                }
                None => {}
            }
            Ok(WalkControl::Continue)
        })
        .ok()?;
        scope_step().then_some(facts)
    }

    /// Admit an actual read against the current prepared root and reference.
    /// The reference must belong to this root from the same prepared source.
    /// Earlier callable bodies can write; a later body cannot affect an
    /// immediate read except on a loop back-edge. Actual named global events
    /// remain file-wide barriers; read-only directives are not mutations.
    pub fn binding_unmutated_at_bounded(
        &self,
        root: Node<'_>,
        name: &str,
        reference: Node<'_>,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<bool> {
        use brokk_bifrost_core::analyzer::tree_walk::node_range;
        use brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope;
        if !scope_step() {
            return None;
        }
        if root.kind() != "module" || root.has_error() {
            return scope_step().then_some(false);
        }
        let deferred = crate::syntax::python_reference_is_deferred_function_body_bounded(
            reference,
            &mut scope_step,
        )?;
        let read_range = node_range(reference);
        let mut unmutated = !self.global_binding_events.contains(name);
        if unmutated {
            for hazard in &self.dynamic_hazards {
                if !scope_step() {
                    return None;
                }
                let node = smallest_named_node_covering_with_scope(
                    root,
                    hazard.start_byte,
                    hazard.end_byte,
                    &mut scope_step,
                )?;
                if node.start_byte() != hazard.start_byte || node.end_byte() != hazard.end_byte {
                    return None;
                }
                // A deeper named node with the identical span is sufficient:
                // order depends on this range and enclosing loops, not kind.
                if deferred
                    || crate::runtime_values::python_hazard_can_precede_bounded(
                        *hazard,
                        read_range,
                        node,
                        &mut scope_step,
                    )?
                {
                    unmutated = false;
                    break;
                }
            }
        }
        // A completed inventory does not erase a current caller's late stop,
        // including empty-hazard and known-global-membership return paths.
        scope_step().then_some(unmutated)
    }

    /// Imports consume the actual owner's completed export. Declaration-time
    /// or importer timing cannot dismiss any recorded dynamic hazard.
    pub fn export_unmutated_bounded(
        &self,
        name: &str,
        mut scope_step: impl FnMut() -> bool,
    ) -> Option<bool> {
        if !scope_step() {
            return None;
        }
        let unmutated =
            !self.global_binding_events.contains(name) && self.dynamic_hazards.is_empty();
        scope_step().then_some(unmutated)
    }
}

/// Stateless callers share the same complete collector and read evaluator.
pub fn python_module_binding_unmutated_at_bounded(
    root: Node<'_>,
    source: &str,
    name: &str,
    reference: Node<'_>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    PythonModuleMutationFacts::collect_bounded(root, source, &mut scope_step)?
        .binding_unmutated_at_bounded(root, name, reference, scope_step)
}

/// Each source module/facade supplies its own completed export inventory.
pub fn python_module_export_unmutated_bounded(
    root: Node<'_>,
    source: &str,
    name: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    PythonModuleMutationFacts::collect_bounded(root, source, &mut scope_step)?
        .export_unmutated_bounded(name, scope_step)
}

/// Collect bounded, per-file module-binding syntax facts.
///
/// The module binding walk skips function, lambda and class bodies, but still
/// visits their headers because decorators and defaults execute in the
/// enclosing scope. A second iterative walk records `global` declarations and
/// reflective writes wherever they occur in the module.
pub fn python_module_global_source_facts(
    root: Node<'_>,
    source: &str,
    max_nodes: usize,
    mut keep_going: impl FnMut() -> bool,
) -> Option<PythonModuleGlobalSourceFacts> {
    if root.kind() != "module" || root.has_error() {
        return None;
    }
    let mut remaining = max_nodes;
    let mut facts = PythonModuleGlobalSourceFacts::default();
    let mut stack = vec![(root, true)];
    while let Some((node, initializer_path)) = stack.pop() {
        if remaining == 0 || !keep_going() {
            return None;
        }
        remaining -= 1;

        if node.kind() == "wildcard_import" {
            facts.wildcard_import_offsets.push(node.start_byte());
        }

        let mut bound_names = HashSet::<String>::new();
        if matches!(
            node.kind(),
            "function_definition"
                | "class_definition"
                | "import_statement"
                | "import_from_statement"
                | "assignment"
                | "augmented_assignment"
                | "annotated_assignment"
                | "named_expression"
                | "for_statement"
                | "delete_statement"
                | "as_pattern"
                | "except_clause"
                | "case_clause"
        ) {
            let mut steps = || {
                if remaining == 0 || !keep_going() {
                    false
                } else {
                    remaining -= 1;
                    true
                }
            };
            for binding in
                crate::bindings::python_direct_scope_bindings_bounded(node, source, &mut steps)?
            {
                if binding.declaration.kind() == "identifier" {
                    bound_names.insert(
                        binding
                            .declaration
                            .utf8_text(source.as_bytes())
                            .ok()?
                            .to_owned(),
                    );
                }
            }
        }
        if node.kind() == "annotated_assignment"
            && let Some(target) = node.child_by_field_name("left")
        {
            module_target_names(
                target,
                source,
                &mut bound_names,
                &mut remaining,
                &mut keep_going,
            )?;
        }
        if node.kind() == "with_statement" {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "with_clause" {
                    let mut with_stack = vec![child];
                    while let Some(item) = with_stack.pop() {
                        if remaining == 0 || !keep_going() {
                            return None;
                        }
                        remaining -= 1;
                        if item.kind() == "as_pattern"
                            && let Some(alias) = item.child_by_field_name("alias")
                        {
                            module_target_names(
                                alias,
                                source,
                                &mut bound_names,
                                &mut remaining,
                                &mut keep_going,
                            )?;
                        }
                        with_stack.extend(item.named_children(&mut item.walk()));
                    }
                }
            }
        }

        if !bound_names.is_empty() {
            let assignment_initializer = (node.kind() == "assignment"
                && initializer_path
                && node.parent().is_some_and(|parent| {
                    matches!(parent.kind(), "module" | "block" | "expression_statement")
                })
                && node.child_by_field_name("type").is_none()
                && node.child_by_field_name("annotation").is_none()
                && node
                    .child_by_field_name("left")
                    .is_some_and(|left| left.kind() == "identifier")
                && bound_names.len() == 1)
                .then(|| node.child_by_field_name("right"))
                .flatten();
            for name in bound_names {
                let binding = facts.bindings.entry(name.into_boxed_str()).or_default();
                binding.statements = binding.statements.saturating_add(1);
                if let Some(value) = assignment_initializer {
                    binding.initializer = Some(node_range(value, source));
                    binding.initializer_statement_end = node.end_byte();
                } else {
                    binding.initializer = None;
                    binding.initializer_statement_end = node.end_byte();
                }
            }
        }

        let allowed_block = matches!(
            node.kind(),
            "if_statement"
                | "try_statement"
                | "with_statement"
                | "for_statement"
                | "block"
                | "except_clause"
                | "else_clause"
                | "finally_clause"
                | "expression_statement"
        );
        let scope_body = matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        )
        .then(|| node.child_by_field_name("body").map(|body| body.id()))
        .flatten();
        let name_node = matches!(node.kind(), "function_definition" | "class_definition")
            .then(|| node.child_by_field_name("name").map(|name| name.id()))
            .flatten();
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        for child in children.into_iter().rev() {
            if Some(child.id()) == scope_body || Some(child.id()) == name_node {
                continue;
            }
            let child_initializer_path =
                if matches!(node.kind(), "module" | "block" | "expression_statement") {
                    initializer_path
                } else if matches!(
                    node.kind(),
                    "except_clause" | "else_clause" | "finally_clause"
                ) {
                    initializer_path && child.kind() == "block"
                } else if allowed_block {
                    if node.kind() == "try_statement" {
                        initializer_path
                            && matches!(
                                child.kind(),
                                "block" | "except_clause" | "else_clause" | "finally_clause"
                            )
                    } else if matches!(node.kind(), "if_statement" | "for_statement")
                        && child.kind() == "else_clause"
                    {
                        initializer_path
                    } else {
                        initializer_path
                            && child.kind() == "block"
                            && (node
                                .child_by_field_name("body")
                                .is_some_and(|body| body.id() == child.id())
                                || node
                                    .child_by_field_name("consequence")
                                    .is_some_and(|body| body.id() == child.id())
                                || node
                                    .child_by_field_name("alternative")
                                    .is_some_and(|body| body.id() == child.id()))
                    }
                } else {
                    false
                };
            if matches!(
                node.kind(),
                "list_comprehension"
                    | "set_comprehension"
                    | "dictionary_comprehension"
                    | "generator_expression"
            ) && child.kind() == "for_in_clause"
            {
                let target = child.child_by_field_name("left");
                let mut clause_cursor = child.walk();
                for clause_child in child.named_children(&mut clause_cursor) {
                    if target.is_some_and(|target| target.id() == clause_child.id()) {
                        continue;
                    }
                    stack.push((clause_child, false));
                }
                continue;
            }
            stack.push((child, child_initializer_path));
        }
    }

    // max_nodes bounds source size, not the classifier's graph operations.
    // Check the full tree before collection so an oversized or cancelled walk
    // cannot publish partial clean facts. Internal work still polls cancellation.
    remaining = max_nodes;
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if remaining == 0 || !keep_going() {
            return None;
        }
        remaining -= 1;
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    let hazards = PythonDynamicHazards::collect_bounded(root, source, &mut keep_going)?;
    remaining = max_nodes;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if remaining == 0 || !keep_going() {
            return None;
        }
        remaining -= 1;
        // Preserve the file-wide/deferred contract, including its historical
        // node budget. The reference-time consumer meters classifier internals.
        match python_module_mutation_hazard_bounded(node, source, &hazards, || true)? {
            Some(PythonModuleMutationHazard::Global(names)) => {
                facts.global_declarations.extend(names);
            }
            Some(PythonModuleMutationHazard::Exec) => facts.has_exec = true,
            Some(PythonModuleMutationHazard::ReflectiveWrite) => facts.has_dynamic_write = true,
            None => {}
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    facts.wildcard_import_offsets.sort_unstable();
    Some(facts)
}

fn node_range(node: Node<'_>, source: &str) -> Range {
    let start_byte = node.start_byte();
    let end_byte = node.end_byte();
    let start_line = source.as_bytes()[..start_byte]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1;
    let end_line = source.as_bytes()[..end_byte]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1;
    Range {
        start_byte,
        end_byte,
        start_line,
        end_line,
    }
}

fn module_target_names(
    root: Node<'_>,
    source: &str,
    names: &mut HashSet<String>,
    remaining: &mut usize,
    keep_going: &mut impl FnMut() -> bool,
) -> Option<()> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if *remaining == 0 || !keep_going() {
            return None;
        }
        *remaining -= 1;
        match node.kind() {
            "identifier" => {
                names.insert(node.utf8_text(source.as_bytes()).ok()?.to_owned());
            }
            "attribute" | "subscript" | "call" | "string" | "integer" => {}
            _ => {
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
        }
    }
    Some(())
}

fn module_globals_write_call_bounded(
    call: Node<'_>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    if !scope_step() {
        return None;
    }
    let function = call.child_by_field_name("function");
    let Some(function) = function else {
        return Some(false);
    };
    if function.kind() == "attribute" {
        let method = function.child_by_field_name("attribute");
        let object = function.child_by_field_name("object");
        if method.is_some_and(|method| {
            method
                .utf8_text(source.as_bytes())
                .ok()
                .is_some_and(|name| {
                    matches!(name, "update" | "setdefault" | "pop" | "popitem" | "clear")
                })
        }) && object.is_some_and(|object| is_module_mapping_call(object, source))
        {
            return Some(true);
        }
    }
    if !is_module_mapping_call(call, source) {
        return Some(false);
    }
    // Follow the entire receiver chain when checking a structured write target.
    let mut target = call;
    while let Some(parent) = target.parent() {
        if !scope_step() {
            return None;
        }
        let receiver = match parent.kind() {
            "subscript" => parent.child_by_field_name("value"),
            "attribute" => parent.child_by_field_name("object"),
            "parenthesized_expression" => Some(target),
            _ => None,
        };
        if receiver != Some(target) {
            break;
        }
        target = parent;
    }
    if target == call {
        return Some(false);
    }
    Some(crate::bindings::python_binding_operation_bounded(target, &mut scope_step)?.is_some())
}

fn is_module_mapping_call(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "call"
        || !node
            .child_by_field_name("arguments")
            .is_some_and(|arguments| {
                let mut cursor = arguments.walk();
                arguments.named_children(&mut cursor).next().is_none()
            })
    {
        return false;
    }
    node.child_by_field_name("function")
        .is_some_and(|function| {
            function.kind() == "identifier"
                && function
                    .utf8_text(source.as_bytes())
                    .ok()
                    .is_some_and(|name| matches!(name, "globals" | "vars"))
        })
}

#[derive(Debug, Clone)]
pub struct PythonFileSourceFacts {
    pub occurrences: SourceFactRows,
    pub facts: PythonSourceFacts,
}

impl PythonFileSourceFacts {
    /// Select the canonical callable for one exact current-syntax focus.
    pub fn callable_return_for_range(
        &self,
        start: usize,
        end: usize,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<&brokk_bifrost_core::analyzer::python_facts::PythonCallableReturnFact> {
        for fact in &self.facts.callable_returns {
            if !keep_going() {
                return None;
            }
            let declaration = self.occurrences.declaration(fact.declaration);
            let range = self.occurrences.occurrence(declaration.occurrence).range;
            if range.start_byte == start && range.end_byte == end {
                return Some(fact);
            }
        }
        None
    }

    pub fn estimated_retained_bytes(&self) -> usize {
        self.occurrences
            .estimated_bytes()
            .saturating_add(self.facts.estimated_retained_bytes())
    }
}

pub trait PythonSourceFactProvider: Send + Sync {
    /// Missing publication is unavailable; a published empty file returns Some.
    /// `keep_going` is the caller's admission and traversal continuation check.
    fn python_source_facts(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<PythonFileSourceFacts>>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn mutation_collection_step_count_depends_only_on_source() {
        fn count(source: &str) -> usize {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            let mut steps = 0;
            PythonModuleMutationFacts::collect_bounded(tree.root_node(), source, || {
                steps += 1;
                true
            })
            .unwrap();
            steps
        }
        let source = "import os\ndef f():\n    global x\n    x = os.name\n";
        let first = count(source);
        assert!(first > 0);
        count("a = globals()\na['x'] = 3\n");
        count("class C:\n    def f(self): return 1\n");
        assert_eq!(first, count(source));
    }

    fn module_facts(source: &str) -> PythonModuleGlobalSourceFacts {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar");
        let tree = parser.parse(source, None).expect("parse fixture");
        python_module_global_source_facts(tree.root_node(), source, 100_000, || true)
            .expect("complete Python module facts")
    }

    fn initializer<'a>(
        facts: &PythonModuleGlobalSourceFacts,
        source: &'a str,
        name: &str,
    ) -> Option<&'a str> {
        let range = facts.initializer_range(name)?;
        source.get(range.start_byte..range.end_byte)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12323: alias propagation must not publish partial clean facts when stopped"
    )]
    fn dynamic_alias_collection_exhaustion_refuses_partial_facts() {
        let source = "run = exec\nother = run\nrun = other\nother(payload)\nimport types\ncheck = another\nanother = check\ncheck(payload, (types.FunctionType,))\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let mut visits = 0_usize;
        let facts = PythonModuleMutationFacts::collect_bounded(tree.root_node(), source, || {
            visits += 1;
            true
        })
        .unwrap();
        assert!(!facts.dynamic_hazards.is_empty());
        for allowance in 0..visits {
            let mut remaining = allowance;
            assert!(
                PythonModuleMutationFacts::collect_bounded(tree.root_node(), source, || {
                    let allowed = remaining > 0;
                    remaining = remaining.saturating_sub(1);
                    allowed
                })
                .is_none(),
                "allowance={allowance}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#12323: comprehension lookups multiplied parsing work and consumed the node allowance"
    )]
    fn dynamic_hazard_comprehensions_preserve_scaling_and_node_budget() {
        for statement in [
            "values = [item for item in items]\n",
            "unrelated = 1\nvalue = eval\n",
            "v = vars\nvars = v\n",
        ] {
            let mut previous_work = None;
            for count in [128, 256] {
                let mut source = String::from("sentinel = 1\neval = object\n");
                for _ in 0..count {
                    source.push_str(statement);
                }
                let tree = crate::declarations::parse_python_tree(&source).unwrap();
                let root = tree.root_node();
                let mut work = 0_usize;
                let hazards = PythonDynamicHazards::collect_bounded(root, &source, || {
                    work += 1;
                    true
                })
                .unwrap();
                assert!(!hazards.contains(root));
                if let Some(previous) = previous_work {
                    assert!(
                        work < previous * 3,
                        "doubling {statement:?}: {previous} -> {work}"
                    );
                }
                previous_work = Some(work);
                let mut nodes = 0_usize;
                let mut stack = vec![root];
                while let Some(node) = stack.pop() {
                    nodes += 1;
                    let mut cursor = node.walk();
                    stack.extend(node.named_children(&mut cursor));
                }
                // Preserve the existing source-fact walk's allowance, including
                // its binder visits, without charging the origin graph against it.
                let facts = python_module_global_source_facts(root, &source, nodes * 4, || true)
                    .expect("ordinary source within its node allowance");
                assert_eq!(Some("1"), initializer(&facts, &source, "sentinel"));
                assert!(
                    python_module_global_source_facts(root, &source, nodes - 1, || true).is_none()
                );
                assert!(
                    python_module_global_source_facts(root, &source, nodes * 4, || false).is_none()
                );
            }
        }
    }

    #[test]
    fn qs6_initializer_range_grammar_boundary() {
        for source in [
            "value = 1\n",
            "value = (\n 1,\n 2\n)\n",
            "value = '''a\nb'''\n",
            "# \u{e9}\r\nvalue = (\r\n 1\r\n)\r\n",
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            let root = tree.root_node();
            let mut cursor = root.walk();
            let statement = root
                .named_children(&mut cursor)
                .find(|n| n.kind() == "expression_statement")
                .unwrap();
            let rhs = statement
                .named_child(0)
                .unwrap()
                .child_by_field_name("right")
                .unwrap();
            let range = module_facts(source).initializer_range("value").unwrap();
            assert_eq!(
                (
                    range.start_byte,
                    range.end_byte,
                    range.start_line,
                    range.end_line
                ),
                (
                    rhs.start_byte(),
                    rhs.end_byte(),
                    rhs.start_position().row + 1,
                    rhs.end_position().row + 1
                ),
                "{source}"
            );
        }
    }

    #[test]
    fn qs6_module_binding_and_mutation_shapes() {
        // Object stores do not rebind the receiver or index names.
        for target in [
            "item",
            "(item, other)",
            "container.attr",
            "container[index]",
        ] {
            let source =
                format!("container = factory()\nindex = 0\nwith manager() as {target}:\n pass\n");
            let facts = module_facts(&source);
            assert_eq!(
                initializer(&facts, &source, "container"),
                Some("factory()"),
                "{target}"
            );
            assert_eq!(initializer(&facts, &source, "index"), Some("0"), "{target}");
            assert_eq!(
                facts.module_binds_name("item"),
                target == "item" || target == "(item, other)"
            );
        }
        for mapping in ["globals", "vars"] {
            for (call, mutates) in [
                ("update(value=2)", true),
                ("setdefault('value', 2)", true),
                ("pop('value')", true),
                ("clear()", true),
                ("get('value')", false),
            ] {
                let source = format!("value = 1\n{mapping}().{call}\n");
                assert_eq!(
                    module_facts(&source).initializer_range("value").is_none(),
                    mutates,
                    "{source}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#18977: namespace value loads hid mutations through aliases")]
    fn namespace_key_load_18977() {
        for body in [
            "ns = globals()\nglobals()['ns'].update({})",
            "ns = globals()\nglobals().copy()['ns'].clear()",
            "ns = globals()\nglobals().get('ns').clear()",
            "ns = globals()\n(globals().get)('ns').clear()",
            "ns = globals()\n(globals().setdefault)('ns', {}).clear()",
            "ns = globals()\nglobals()[name].clear()",
            "ns = vars()\nvars()['ns'].clear()",
            "ns = locals()\nlocals()['ns'].clear()",
            "ns = globals()\nfor v in globals().values(): v.clear()",
            "ns = globals()\nfor k, v in globals().items(): v.clear()",
            "ns = globals()\nk, v = globals().popitem()\nv.clear()",
            "ns = globals()\nglobals().get(name).clear()",
            "ns = globals()\nns['ns']['ns'].clear()",
            "a = globals()\na['b'] = a\na['b'].clear()",
            "d = {}\ng = globals()\ng['d'] = g\ng['d'].clear()",
            "d = {}\ng = globals()\ng.update(d=g)\ng['d'].clear()",
            "d = {}\ng = globals()\n(g.update)(d=g)\ng['d'].clear()",
            "a = globals()\na.update(b=a)\na['b'].clear()",
            "ns = globals()\nglobals().setdefault('ns', {}).clear()",
            "ns = globals()\nglobals().pop('ns').clear()",
            "g = globals()\ng[key] = g\ng['d'].clear()",
            "globals().get('missing', globals()).clear()",
            "a = globals()\na['b'] = a\na['b']['b'].clear()",
        ] {
            let source = format!("__all__ = ['a']\n{body}\n");
            let tree = crate::declarations::parse_python_tree(&source).unwrap();
            let hazards =
                PythonDynamicHazards::collect_bounded(tree.root_node(), &source, || true).unwrap();
            let mut stack = vec![tree.root_node()];
            let mut found = false;
            while let Some(node) = stack.pop() {
                if node.kind() == "call"
                    && node.child_by_field_name("function").is_some_and(|f| {
                        f.utf8_text(source.as_bytes()).unwrap().ends_with(
                            if body.contains(".clear()") {
                                ".clear"
                            } else {
                                ".update"
                            },
                        )
                    })
                {
                    found |= hazards.contains(node);
                }
                stack.extend(node.named_children(&mut node.walk()));
            }
            assert!(found, "{body}");
        }
    }

    #[test]
    #[hardwon("#18977: implicit builtins in namespace value loads")]
    fn namespace_implicit_builtins_hazards() {
        for (source, needle, expected) in [
            (
                "key = '__builtins__'\nglobals()[key].clear()",
                "globals()[key].clear()",
                true,
            ),
            (
                "globals()['__builtins__'].clear()",
                "globals()['__builtins__'].clear()",
                true,
            ),
            (
                "key = '__builtins__'\nsetattr(globals()[key], 'open', f)",
                "setattr(globals()[key], 'open', f)",
                true,
            ),
            (
                "key = '__builtins__'\nglobals()[key].open = f",
                "globals()[key].open = f",
                true,
            ),
            (
                "key = '__builtins__'\nglobals()[key].exec(code)",
                "globals()[key].exec(code)",
                true,
            ),
            (
                "d = {}\nd['__builtins__'].clear()",
                "d['__builtins__'].clear()",
                false,
            ),
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            let hazards =
                PythonDynamicHazards::collect_bounded(tree.root_node(), source, || true).unwrap();
            let mut stack = vec![tree.root_node()];
            let mut selected = false;
            let mut found = false;
            while let Some(node) = stack.pop() {
                if node.utf8_text(source.as_bytes()).unwrap() == needle {
                    selected = true;
                    found |= hazards.contains(node);
                }
                stack.extend(node.named_children(&mut node.walk()));
            }
            assert!(selected, "{source}");
            assert_eq!(found, expected, "{source}");
        }

        let source = "import os\nvalue = 1\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let hazards =
            PythonDynamicHazards::collect_bounded(tree.root_node(), source, || true).unwrap();
        assert!(!hazards.namespace_reached());
    }

    #[test]
    #[hardwon("#18977: copied and spread namespace values must fail closed")]
    fn namespace_copy_and_spread_hazards() {
        for (body, expected) in [
            ("ns = globals()\ndict(globals())['ns'].clear()", true),
            ("ns = globals()\n{**globals()}['ns'].clear()", true),
            ("ns = globals()\n(globals() | {})['ns'].clear()", true),
            ("ns = globals()\n({} | globals())['ns'].clear()", true),
            ("d = {}\nd.copy()['x'].clear()", false),
            ("x = globals().copy()", false),
        ] {
            let source = format!("__all__ = ['f']\n{body}\n");
            let tree = crate::declarations::parse_python_tree(&source).unwrap();
            let hazards =
                PythonDynamicHazards::collect_bounded(tree.root_node(), &source, || true).unwrap();
            assert!(hazards.namespace_reached() || body.starts_with("d ="));
            let mut stack = vec![tree.root_node()];
            let mut found = false;
            while let Some(node) = stack.pop() {
                found |= hazards.contains(node);
                stack.extend(node.named_children(&mut node.walk()));
            }
            assert_eq!(found, expected, "{body}");
        }
    }

    #[test]
    #[hardwon("#18977: untracked view targets escape and ordinary dictionaries remain safe")]
    fn namespace_view_untracked_target_and_dict_control() {
        for (source, needle, expected) in [
            (
                "for k, box['value'] in globals().items(): box['value'].clear()\n",
                "globals().items()",
                true,
            ),
            ("d = {}\nd['k'].clear()\n", "d['k'].clear()", false),
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            let hazards =
                PythonDynamicHazards::collect_bounded(tree.root_node(), source, || true).unwrap();
            let mut stack = vec![tree.root_node()];
            let mut found = false;
            while let Some(node) = stack.pop() {
                if node.kind() == "call" && &source[node.byte_range()] == needle {
                    found = true;
                    assert_eq!(hazards.contains(node), expected, "{source}");
                }
                stack.extend(node.named_children(&mut node.walk()));
            }
            assert!(found);
        }
    }

    #[test]
    #[hardwon("#18977: two-child attribute and subscript loop targets were exempted as pairs")]
    fn namespace_items_pair_targets_require_destructuring_patterns() {
        // Each case lists the call text and whether it must be a hazard site.
        for (source, checks) in [
            (
                "class Box:\n    pass\nbox = Box()\nb = 0\nns = globals()\nfor box.b in globals().items():\n    pass\nbox.b[1]['x'] = 1\n",
                vec![("globals().items()", true)],
            ),
            (
                "holder = {}\nk = 0\nns = globals()\nfor holder[k] in globals().items():\n    pass\n",
                vec![("globals().items()", true)],
            ),
            (
                "ns = globals()\nv = 0\nfor k, v in globals().items():\n    v.clear()\n",
                vec![("globals().items()", false), ("v.clear()", true)],
            ),
            (
                "ns = globals()\nv = 0\nfor (k, v) in globals().items():\n    v.clear()\n",
                vec![("globals().items()", false), ("v.clear()", true)],
            ),
            (
                "ns = globals()\nv = 0\nfor [k, v] in globals().items():\n    v.clear()\n",
                vec![("globals().items()", false), ("v.clear()", true)],
            ),
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            let hazards =
                PythonDynamicHazards::collect_bounded(tree.root_node(), source, || true).unwrap();
            for (needle, expected) in checks {
                let mut stack = vec![tree.root_node()];
                let mut found = false;
                while let Some(node) = stack.pop() {
                    if node.kind() == "call" && &source[node.byte_range()] == needle {
                        found = true;
                        assert_eq!(hazards.contains(node), expected, "{needle} in {source}");
                    }
                    stack.extend(node.named_children(&mut node.walk()));
                }
                assert!(found, "{needle} in {source}");
            }
        }
    }

    #[test]
    #[hardwon("#18977: foreign namespace values must not acquire module slot origins")]
    fn foreign_namespace_load_does_not_join_module_slots() {
        let source = "import builtins\nview = builtins.__dict__.values()\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let hazards =
            PythonDynamicHazards::collect_bounded(tree.root_node(), source, || true).unwrap();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            assert!(!hazards.contains(node), "{}", &source[node.byte_range()]);
            stack.extend(node.named_children(&mut node.walk()));
        }
        for (receiver, expected) in [("builtins.__dict__", false), ("globals()", true)] {
            let source =
                format!("import builtins\n__all__ = ['f']\nlen = eval\n{receiver}['len']([])\n");
            let tree = crate::declarations::parse_python_tree(&source).unwrap();
            let hazards =
                PythonDynamicHazards::collect_bounded(tree.root_node(), &source, || true).unwrap();
            let mut stack = vec![tree.root_node()];
            let mut sites = Vec::new();
            let mut call_seen = false;
            while let Some(node) = stack.pop() {
                if hazards.contains(node) {
                    sites.push(node);
                }
                if node.kind() == "call"
                    && node
                        .child_by_field_name("function")
                        .is_some_and(|f| f.kind() == "subscript")
                {
                    call_seen = true;
                    assert_eq!(hazards.contains(node), expected, "{source}");
                }
                stack.extend(node.named_children(&mut node.walk()));
            }
            assert!(call_seen);
            if !expected {
                assert!(sites.is_empty(), "{sites:?}");
            }
        }
    }

    #[test]
    #[hardwon("#18977: iterating a loaded mapping yields keys, not namespace values")]
    fn namespace_loaded_mapping_iteration_yields_keys() {
        for lookup in ["globals()['ns']", "globals().get('ns')"] {
            let source =
                format!("__all__ = ['f']\nns = globals()\nfor key in {lookup}: print(key)\n");
            let tree = crate::declarations::parse_python_tree(&source).unwrap();
            let hazards =
                PythonDynamicHazards::collect_bounded(tree.root_node(), &source, || true).unwrap();
            let mut stack = vec![tree.root_node()];
            while let Some(node) = stack.pop() {
                assert!(
                    !hazards.contains(node),
                    "{lookup}: {}",
                    &source[node.byte_range()]
                );
                stack.extend(node.named_children(&mut node.walk()));
            }
        }
    }

    #[test]
    #[hardwon("#18977: namespace writes through unknown keys can affect any load")]
    fn namespace_loads_join_all_stored_values_fail_closed() {
        let source = "g = globals()\nd = {}\ng['alias'] = g\ng['d'].clear()\n";
        let tree = crate::declarations::parse_python_tree(source).unwrap();
        let hazards =
            PythonDynamicHazards::collect_bounded(tree.root_node(), source, || true).unwrap();
        let mut stack = vec![tree.root_node()];
        let mut found = false;
        while let Some(node) = stack.pop() {
            if node.kind() == "call"
                && node
                    .child_by_field_name("function")
                    .is_some_and(|f| f.utf8_text(source.as_bytes()).unwrap().ends_with(".clear"))
            {
                found = true;
                // Accepted Option B limitation: unrelated keys over-taint.
                assert!(hazards.contains(node));
            }
            stack.extend(node.named_children(&mut node.walk()));
        }
        assert!(found);
    }

    #[test]
    #[hardwon("#18463: escaped module mappings and binding targets invalidate source facts")]
    #[hardwon("#19022: a module-registry replacement target is not a module-object escape")]
    fn escaped_module_mapping_hazards() {
        for (body, hazard) in [
            ("def m():\n helper(globals() or {})", true),
            ("d = globals() or {}\nd['dynamic'] = None", true),
            ("def m():\n x + globals()", true),
            ("x, d = 1, globals()\nd['dynamic'] = None", true),
            ("match globals():\n case d: d['dynamic'] = None", true),
            ("globals().__init__(dynamic=None)", true),
            ("[0 for globals()['dynamic'] in range(1)]", true),
            ("for globals()['dynamic'] in range(3): pass", true),
            ("d = globals()\nfor d['dynamic'] in range(3): pass", true),
            ("with ctx() as globals()['dynamic']: pass", true),
            ("import sys\nhelper(sys.modules[__name__])", true),
            ("import sys\nsys.modules[__name__] = replacement", false),
            ("import sys\nsys.modules[__name__].dynamic = None", true),
            (
                "import sys\nsys.modules[__name__] = replacement(sys.modules[__name__])",
                true,
            ),
            (
                "import sys\na, sys.modules[__name__] = 1, replacement",
                true,
            ),
            ("helper(globals().keys)", true),
            ("f = globals().copy", true),
            ("def f(x=globals): pass", true),
            ("helper(1 if globals() else 2)", false),
            ("helper((d := globals()))", true),
            ("globals().get('Base')", false),
            ("'Base' in globals()", false),
            ("'Base' not in globals()", false),
            ("globals()['Base']", false),
            ("vars().keys()", false),
            ("for k in globals(): pass", false),
            ("d = globals()\nglobals()['d']['dynamic'] = None", true),
            ("d = globals()\nx = d['d']\nd['d']['dynamic'] = None", true),
            ("(globals().get)('Base')", false),
            (
                "if globals(): pass\nelif vars(): pass\nwhile globals(): break",
                false,
            ),
            ("'Base' in globals() in other", true),
            ("globals() in other", true),
            ("def eval(self): pass\nobj.vars\nf(globals=1)", false),
            (
                "from .globals import g\nfrom ..vars import v\nimport pkg.globals",
                false,
            ),
        ] {
            let source = format!("class Target: pass\ndynamic = Target()\n{body}\n");
            assert_eq!(
                initializer(&module_facts(&source), &source, "dynamic").is_none(),
                hazard,
                "{body}"
            );
        }
    }

    #[test]
    #[hardwon(
        "6b123df7cc68: quicksilver round 6 on brokk-bifrost-python: popitem can delete a module binding"
    )]
    fn qs6_popitem_invalidates_initializer() {
        let source = "value = 1\nglobals().popitem()\n";
        assert!(module_facts(source).initializer_range("value").is_none());
    }

    #[test]
    fn qs6_final_cancellation_boundary() {
        for source in [
            "value = 1\nvalue\n",
            "value = 1\ndef change():\n global value\n value = 2\nvalue\n",
        ] {
            let tree = crate::declarations::parse_python_tree(source).unwrap();
            let root = tree.root_node();
            let reference = root
                .named_child(root.named_child_count() - 1)
                .unwrap()
                .named_child(0)
                .unwrap();
            let facts = PythonModuleMutationFacts::collect_bounded(root, source, || true).unwrap();
            let mut parent_count = 0;
            let mut current = reference;
            while let Some(parent) = current.parent() {
                parent_count += 1;
                current = parent;
            }
            // Independent AST ancestry gives entry plus parent admissions.
            // The next callback must refuse publication even with no hazards.
            let mut remaining: usize = 1 + parent_count;
            assert_eq!(
                facts.binding_unmutated_at_bounded(root, "value", reference, || {
                    let admitted = remaining > 0;
                    remaining = remaining.saturating_sub(1);
                    admitted
                }),
                None
            );
        }
    }

    #[test]
    #[hardwon(
        "#4622+#5745: module mutation and stopped scans cannot prove unchanged initializer classes"
    )]
    fn module_global_source_fact_requires_a_single_safe_assignment() {
        let source = "class Target: pass\n\
safe = Target()\n\
items = [safe for safe in ()]\n\
if True:\n    nested_safe = Target()\n";
        let facts = module_facts(source);
        assert_eq!(
            Some("Target()"),
            initializer(&facts, source, "safe"),
            "{facts:#?}"
        );
        assert_eq!(Some("Target()"), initializer(&facts, source, "nested_safe"));

        let source = "class Target: pass\n\
global_write = Target()\n\
def change():\n    global global_write\n    global_write = None\n";
        assert_eq!(
            None,
            initializer(&module_facts(source), source, "global_write")
        );

        let source = "class Target: pass\n\
twice = Target()\n\
twice = Target()\n";
        assert_eq!(None, initializer(&module_facts(source), source, "twice"));

        let source = "class Target: pass\n\
dynamic = Target()\n\
globals()[\"dynamic\"] = None\n";
        assert_eq!(None, initializer(&module_facts(source), source, "dynamic"));

        let source = "class Target: pass\n\
dynamic = Target()\n\
vars().update(dynamic=None)\n";
        assert_eq!(None, initializer(&module_facts(source), source, "dynamic"));

        let source = "class Target: pass\n\
dynamic = Target()\n\
exec(\"dynamic = None\")\n";
        assert_eq!(None, initializer(&module_facts(source), source, "dynamic"));

        let deferred_exec =
            "class Target: pass\nvalue = Target()\ndef later():\n    exec('value = None')\n";
        assert_eq!(
            None,
            initializer(&module_facts(deferred_exec), deferred_exec, "value")
        );

        // A stopped reference-time scan is not an absence proof. The later
        // exec stays irrelevant to this immediate read, but not to exports.
        let bounded_source =
            "class Base: pass\nclass D(Base): pass\ndef later():\n    exec('Base = object')\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar");
        let tree = parser.parse(bounded_source, None).expect("parse fixture");
        let root = tree.root_node();
        let reference = root
            .named_child(1)
            .unwrap()
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        let mut visits = 0_usize;
        assert_eq!(
            Some(true),
            python_module_binding_unmutated_at_bounded(
                root,
                bounded_source,
                "Base",
                reference,
                || {
                    visits += 1;
                    true
                },
            )
        );
        for allowance in 0..visits {
            let mut remaining = allowance;
            assert_eq!(
                None,
                python_module_binding_unmutated_at_bounded(
                    root,
                    bounded_source,
                    "Base",
                    reference,
                    || {
                        let allowed = remaining > 0;
                        remaining = remaining.saturating_sub(1);
                        allowed
                    },
                ),
                "stopping after {allowance} of {visits} visits cannot admit Base"
            );
        }
        assert_eq!(
            Some(false),
            python_module_export_unmutated_bounded(root, bounded_source, "Base", || true)
        );

        // One complete inventory serves all selected names. In particular,
        // the first directive's owner must contribute its later names too.
        let multi_source = "class A: pass\nclass B: pass\nclass C: pass\nclass ReadOnly: pass\nclass Sibling: pass\nclass D(A, B, C, ReadOnly, Sibling): pass\ndef writer():\n    global A\n    global B, C\n    global ReadOnly\n    A = None\n    class B(B): pass\n    del C\n    return ReadOnly\ndef sibling():\n    global Sibling\n    from elsewhere import Sibling\n";
        let tree = parser
            .parse(multi_source, None)
            .expect("parse all-name events");
        let root = tree.root_node();
        assert!(!root.has_error());
        let arguments = root
            .named_child(5)
            .unwrap()
            .child_by_field_name("superclasses")
            .unwrap();
        let mut collection_visits = 0_usize;
        let mutation = PythonModuleMutationFacts::collect_bounded(root, multi_source, || {
            collection_visits += 1;
            true
        })
        .expect("complete mutation inventory");
        for allowance in 0..collection_visits {
            let mut remaining = allowance;
            assert!(
                PythonModuleMutationFacts::collect_bounded(root, multi_source, || {
                    let allowed = remaining > 0;
                    remaining = remaining.saturating_sub(1);
                    allowed
                })
                .is_none(),
                "partial collection at {allowance} must not publish facts"
            );
        }
        for (index, name, expected) in [
            (0, "A", false),
            (1, "B", false),
            (2, "C", false),
            (3, "ReadOnly", true),
            (4, "Sibling", false),
        ] {
            let reference = arguments.named_child(index).unwrap();
            let mut read_visits = 0_usize;
            assert_eq!(
                Some(expected),
                mutation.binding_unmutated_at_bounded(root, name, reference, || {
                    read_visits += 1;
                    true
                }),
                "all-name inventory: {name}"
            );
            assert!(
                read_visits < collection_visits,
                "a reused name read must not recollect the module"
            );
            assert_eq!(
                None,
                mutation.binding_unmutated_at_bounded(root, name, reference, || false),
                "completed facts cannot override a stopped reader"
            );
            for allowance in 0..read_visits {
                let mut remaining = allowance;
                assert_eq!(
                    None,
                    mutation.binding_unmutated_at_bounded(root, name, reference, || {
                        let allowed = remaining > 0;
                        remaining = remaining.saturating_sub(1);
                        allowed
                    }),
                    "{name}: stopped read including final check at {allowance}"
                );
            }
            let mut export_visits = 0_usize;
            assert_eq!(
                Some(expected),
                mutation.export_unmutated_bounded(name, || {
                    export_visits += 1;
                    true
                })
            );
            for allowance in 0..export_visits {
                let mut remaining = allowance;
                assert_eq!(
                    None,
                    mutation.export_unmutated_bounded(name, || {
                        let allowed = remaining > 0;
                        remaining = remaining.saturating_sub(1);
                        allowed
                    }),
                    "{name}: stopped export including final check at {allowance}"
                );
            }
        }

        for (label, source, container_index, expected, export_expected) in [
            (
                "empty inventory still checks the final stop",
                "class Base: pass\nclass D(Base): pass\n",
                1,
                true,
                true,
            ),
            (
                "later exec is irrelevant to immediate read",
                bounded_source,
                1,
                true,
                false,
            ),
            (
                "deferred read includes later exec",
                "class Base: pass\ndef load():\n    class D(Base): pass\ndef later():\n    exec('Base = object')\n",
                1,
                false,
                false,
            ),
            (
                "later loop hazard can precede next read",
                "class Base: pass\nfor item in (1, 2):\n    class D(Base): pass\n    exec('Base = object')\n",
                1,
                false,
                false,
            ),
            (
                "earlier callable remains a possible writer",
                "class Base: pass\ndef earlier():\n    exec('Base = object')\nclass D(Base): pass\n",
                2,
                false,
                false,
            ),
            (
                "later reflective call is irrelevant to immediate read",
                "class Base: pass\nclass D(Base): pass\nglobals().update(Base=object)\n",
                1,
                true,
                false,
            ),
        ] {
            let tree = parser.parse(source, None).expect("parse hazard ordering");
            let root = tree.root_node();
            assert!(!root.has_error(), "{label}");
            let container = root.named_child(container_index).unwrap();
            let class = if container.kind() == "class_definition" {
                container
            } else {
                container
                    .child_by_field_name("body")
                    .unwrap()
                    .named_child(0)
                    .unwrap()
            };
            assert_eq!(class.kind(), "class_definition");
            let reference = class
                .child_by_field_name("superclasses")
                .unwrap()
                .named_child(0)
                .unwrap();
            let mutation =
                PythonModuleMutationFacts::collect_bounded(root, source, || true).unwrap();
            let mut read_visits = 0_usize;
            assert_eq!(
                Some(expected),
                mutation.binding_unmutated_at_bounded(root, "Base", reference, || {
                    read_visits += 1;
                    true
                }),
                "{label}"
            );
            assert_eq!(
                Some(export_expected),
                mutation.export_unmutated_bounded("Base", || true),
                "{label}: completed exports include all hazards"
            );
            for allowance in 0..read_visits {
                let mut remaining = allowance;
                assert_eq!(
                    None,
                    mutation.binding_unmutated_at_bounded(root, "Base", reference, || {
                        let allowed = remaining > 0;
                        remaining = remaining.saturating_sub(1);
                        allowed
                    }),
                    "{label}: recovery/ancestry/final stop at {allowance}"
                );
            }
        }

        // A covering-only recovery cannot stand in for the exact hazard.
        // Callers must prevent changed-source reuse; the evaluator still
        // refuses rather than treating a missing old site as harmless.
        let original_tree = parser.parse(bounded_source, None).unwrap();
        let mutation = PythonModuleMutationFacts::collect_bounded(
            original_tree.root_node(),
            bounded_source,
            || true,
        )
        .unwrap();
        let changed_source = "class Base: pass\nclass D(Base): pass\ndef later():\n    longer_call('a longer structured expression at the previous hazard site')\n";
        let changed_tree = parser.parse(changed_source, None).unwrap();
        let changed_root = changed_tree.root_node();
        let changed_reference = changed_root
            .named_child(1)
            .unwrap()
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        assert_eq!(
            None,
            mutation
                .binding_unmutated_at_bounded(changed_root, "Base", changed_reference, || true,)
        );

        // Runtime namespace mutation requires an event in the directive's
        // own scope. Legacy initializer facts intentionally remain stricter.
        let read_only_initializer = "class Target: pass\nvalue = Target()\ndef read_only():\n    global value\n    return value\n";
        assert_eq!(
            None,
            initializer(
                &module_facts(read_only_initializer),
                read_only_initializer,
                "value"
            )
        );
        for (label, suffix, expected) in [
            (
                "read-only directives and unrelated local writer",
                "def read_only():\n    global Base\n    global Base\n    return Base\ndef local():\n    Base = 0\n",
                true,
            ),
            ("module directive is inert", "", true),
            (
                "sibling global assignment",
                "def read_only():\n    global Base\n    return Base\ndef change():\n    global Base\n    Base = 0\n",
                false,
            ),
            (
                "pending global class binding",
                "class Outer:\n    global Base\n    class Base(Base):\n        pass\n",
                false,
            ),
            (
                "global function declaration",
                "def change():\n    global Base\n    def Base():\n        pass\n",
                false,
            ),
            (
                "global import binding",
                "def change():\n    global Base\n    from elsewhere import Base\n",
                false,
            ),
            (
                "global delete binding",
                "def change():\n    global Base\n    del Base\n",
                false,
            ),
            (
                "nested directive uses nearest class owner",
                "def outer():\n    Base = 0\n    class ReadOnly:\n        global Base\n        value = Base\n",
                true,
            ),
        ] {
            // Place the inert module directive before any Base use, so these
            // controls also respect Python's directive ordering constraint.
            let source = format!("global Base\nclass Base: pass\nclass D(Base): pass\n{suffix}");
            let tree = parser
                .parse(&source, None)
                .expect("parse global event fixture");
            let root = tree.root_node();
            assert!(!root.has_error(), "{label}: {source}");
            let reference = root
                .named_child(2)
                .unwrap()
                .child_by_field_name("superclasses")
                .unwrap()
                .named_child(0)
                .unwrap();
            let mut visits = 0_usize;
            assert_eq!(
                Some(expected),
                python_module_binding_unmutated_at_bounded(
                    root,
                    &source,
                    "Base",
                    reference,
                    || {
                        visits += 1;
                        true
                    }
                ),
                "{label}"
            );
            assert_eq!(
                Some(expected),
                python_module_export_unmutated_bounded(root, &source, "Base", || true),
                "{label}: complete-module export uses the same event proof"
            );
            for allowance in 0..visits {
                let mut remaining = allowance;
                assert_eq!(
                    None,
                    python_module_binding_unmutated_at_bounded(
                        root,
                        &source,
                        "Base",
                        reference,
                        || {
                            let allowed = remaining > 0;
                            remaining = remaining.saturating_sub(1);
                            allowed
                        },
                    ),
                    "{label}: stop after {allowance} of {visits} visits cannot prove no writer"
                );
            }
        }

        let source = "class Target: pass\n\
wild = Target()\n\
from elsewhere import *\n";
        assert_eq!(None, initializer(&module_facts(source), source, "wild"));

        let source = "class Target: pass\n\
annotated: object = Target()\n\
augmented = Target()\n\
augmented += Target()\n\
deleted = Target()\n\
del deleted\n\
for loop_target in ():\n    pass\n\
with manager as with_target:\n    pass\n\
walrus = None\n\
(walrus := Target())\n\
import pathlib as imported\n\
from os import path as from_imported\n\
def declared():\n    pass\n\
class Declared: pass\n";
        let facts = module_facts(source);
        for name in [
            "annotated",
            "augmented",
            "deleted",
            "loop_target",
            "with_target",
            "walrus",
            "imported",
            "from_imported",
            "declared",
            "Declared",
        ] {
            assert_eq!(
                None,
                initializer(&facts, source, name),
                "{name}: {facts:#?}"
            );
        }
    }
}
