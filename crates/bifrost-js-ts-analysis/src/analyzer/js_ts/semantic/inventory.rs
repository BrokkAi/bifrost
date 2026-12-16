use std::collections::HashSet;

use brokk_bifrost_core::hash::HashSet as FastHashSet;

use crate::analyzer::js_ts::semantic::syntax::*;

use crate::analyzer::js_ts::semantic::*;

pub(in crate::analyzer::js_ts::semantic) struct ProcedureSpec<'tree> {
    pub(in crate::analyzer::js_ts::semantic) id: ProcedureId,
    pub(in crate::analyzer::js_ts::semantic) body: Node<'tree>,
    pub(in crate::analyzer::js_ts::semantic) locator: SemanticLocator,
    pub(in crate::analyzer::js_ts::semantic) lexical_parent: Option<ProcedureId>,
    pub(in crate::analyzer::js_ts::semantic) kind: ProcedureKind,
    pub(in crate::analyzer::js_ts::semantic) properties: ProcedureProperties,
    pub(in crate::analyzer::js_ts::semantic) callable: Node<'tree>,
    pub(in crate::analyzer::js_ts::semantic) captures_receiver: bool,
    /// Whether this procedure publishes a `this` receiver formal: the body
    /// reads `this` directly, or a nested callable captures the receiver from
    /// it (propagated in `lower` after capture demand is settled). A plain
    /// function whose `this` is dead has no receiver formal, so a receiverless
    /// call to it binds completely.
    pub(in crate::analyzer::js_ts::semantic) owns_receiver: bool,
    /// Direct immutable bindings read from the immediate lexical parent. The
    /// declaration-token range is the durable identity shared by parent and
    /// child lowering; the reference supplies child-local source evidence.
    pub(in crate::analyzer::js_ts::semantic) captures: Box<[LexicalCaptureSpec<'tree>]>,
    /// Enclosing bindings that are real captures but are not representable by
    /// this adapter's direct immutable value-capture subset.
    pub(in crate::analyzer::js_ts::semantic) omitted_captures: Box<[LexicalCaptureSpec<'tree>]>,
    /// Module-scope references not represented as lexical captures. Nested
    /// closures need one representative per binding for their procedure gap;
    /// parentless procedures retain every occurrence for value-scoped gaps.
    pub(in crate::analyzer::js_ts::semantic) module_references: Box<[LexicalCaptureSpec<'tree>]>,
    pub(in crate::analyzer::js_ts::semantic) module_const_reads: FastHashSet<usize>,
    pub(in crate::analyzer::js_ts::semantic) writes_module_binding: bool,
    pub(in crate::analyzer::js_ts::semantic) escaped_unresolved_reference: bool,
    /// This callable or a nested lexical callable may inspect/rebind locals
    /// through `with` or direct `eval` without a projected binding event.
    pub(in crate::analyzer::js_ts::semantic) dynamic_local_observation: bool,
    /// The callable node of the innermost procedure, this one or a lexical
    /// ancestor, whose own body (outside nested callables) contains a
    /// possible direct `eval`. In sloppy code that eval can declare a `var`
    /// in that procedure's scope, so a name read here that resolves to a
    /// binding outside that procedure may instead read the evaluated
    /// declaration.
    pub(in crate::analyzer::js_ts::semantic) direct_eval_scope: Option<Node<'tree>>,
}

impl ReceiverCaptureSpec for ProcedureSpec<'_> {
    fn lexical_parent(&self) -> Option<ProcedureId> {
        self.lexical_parent
    }

    fn relays_receiver_capture(&self) -> bool {
        brokk_bifrost_analysis::analyzer::semantic::procedure_relays_receiver_capture(self.kind)
    }

    fn captures_receiver(&self) -> bool {
        self.captures_receiver
    }

    fn captures_receiver_mut(&mut self) -> &mut bool {
        &mut self.captures_receiver
    }
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::js_ts::semantic) struct LexicalCaptureSpec<'tree> {
    pub(in crate::analyzer::js_ts::semantic) binding: Range,
    pub(in crate::analyzer::js_ts::semantic) reference: Node<'tree>,
}

#[derive(Clone)]
pub(in crate::analyzer::js_ts::semantic) struct NestedProcedureTarget {
    pub(in crate::analyzer::js_ts::semantic) id: ProcedureId,
    pub(in crate::analyzer::js_ts::semantic) direct_invocation_supported: bool,
    pub(in crate::analyzer::js_ts::semantic) receiver_capture_destination: Option<MemoryLocationId>,
    pub(in crate::analyzer::js_ts::semantic) captures: Box<[Range]>,
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::js_ts::semantic) struct LexicalCallableTarget {
    pub(in crate::analyzer::js_ts::semantic) id: ProcedureId,
    pub(in crate::analyzer::js_ts::semantic) available_after: usize,
}

pub(in crate::analyzer::js_ts::semantic) struct JsTsProcedureInventory<'tree> {
    pub(in crate::analyzer::js_ts::semantic) specs: Vec<ProcedureSpec<'tree>>,
    pub(in crate::analyzer::js_ts::semantic) lexical_bindings: JsTsLexicalBindingIndex,
    pub(in crate::analyzer::js_ts::semantic) callable_bindings:
        HashMap<Range, LexicalCallableTarget>,
    pub(in crate::analyzer::js_ts::semantic) require_unbound_write: bool,
    pub(in crate::analyzer::js_ts::semantic) module_binding_is_unstable: bool,
    pub(in crate::analyzer::js_ts::semantic) has_direct_eval: bool,
    pub(in crate::analyzer::js_ts::semantic) has_with_statement: bool,
    pub(in crate::analyzer::js_ts::semantic) name_inventory: constants::NameInventory,
    pub(in crate::analyzer::js_ts::semantic) has_escaped_identifier: bool,
    pub(in crate::analyzer::js_ts::semantic) unsafe_receiver_bindings: HashSet<Range>,
    pub(in crate::analyzer::js_ts::semantic) unsafe_receiver_names: HashSet<String>,
}

pub(in crate::analyzer::js_ts::semantic) fn has_unindexed_identifier_escape(
    source: &str,
    node: Node<'_>,
) -> bool {
    node.child_count() == 0
        && node.kind().contains("identifier")
        && node_text(source, node).is_some_and(|text| text.contains('\\'))
}

pub(in crate::analyzer::js_ts::semantic) type ProcedureEnumeration<'tree> =
    ProcedureInventoryOutcome<JsTsProcedureInventory<'tree>>;

use brokk_bifrost_analysis::analyzer::semantic::inventory::ProcedureInventoryPrepassStop as JsTsInventoryPrepassStop;

fn charge_js_ts_inventory_prepass(
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<(), JsTsInventoryPrepassStop> {
    brokk_bifrost_analysis::analyzer::semantic::inventory::charge_prepass(inventory, cancellation)
}

#[derive(Clone, Copy)]
struct DirectLocalBinding<'tree> {
    owner: ProcedureId,
    /// The initializing declarator, or `None` for a simple formal parameter,
    /// which holds its value before the body runs.
    declarator: Option<Node<'tree>>,
    /// The binding holds one value from its initialization on: nothing
    /// reassigns it, its declarator runs at most once per activation, and no
    /// `with` or direct `eval` can rebind it. A closure that snapshots it
    /// after initialization therefore reads the value it would read live.
    stable: bool,
}

struct ProcedureEnumerationFrame<'tree> {
    node: Node<'tree>,
    lexical_parent: Option<ProcedureId>,
    declaration_path: usize,
    in_type: bool,
}

pub(in crate::analyzer::js_ts::semantic) fn enumerate_procedures<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<ProcedureEnumeration<'tree>, SemanticProviderError> {
    let language = prepared.dialect();
    let fallback_file_name = match language.language() {
        Language::JavaScript => "javascript-source",
        Language::TypeScript => "typescript-source",
        _ => unreachable!("the shared lowerer validates a JavaScript or TypeScript dialect"),
    };
    let root = prepared.tree().root_node();
    let mut inventory =
        ProcedureInventoryBuilder::new(file, language, root, fallback_file_name, budget)?;
    let mut specs: Vec<ProcedureSpec<'tree>> = Vec::new();
    let mut name_inventory = constants::NameInventory::default();
    let mut has_unindexed_identifier = false;
    let mut has_escaped_identifier = false;
    let mut has_module_scope_dynamic_observation = false;
    let mut has_direct_eval = false;
    let mut has_with_statement = false;
    let mut receiver_uses = Vec::new();
    let mut stack = vec![ProcedureEnumerationFrame {
        node: root,
        lexical_parent: None,
        declaration_path: inventory.root_path(),
        in_type: false,
    }];
    while let Some(frame) = stack.pop() {
        if cancellation.is_cancelled() {
            return Ok(inventory.cancelled());
        }
        if let Err(stop) = inventory.charge_traversal_entry() {
            return Ok(stop.into_outcome());
        }
        let ProcedureEnumerationFrame {
            node,
            lexical_parent,
            declaration_path,
            in_type,
        } = frame;
        name_inventory.record(node, prepared.source());
        let in_type = in_type || is_js_ts_type_only_subtree(node);
        if !in_type
            && (is_js_ts_binding_name_kind(node.kind())
                || node.kind() == "shorthand_property_identifier")
        {
            receiver_uses.push(node);
        }
        let escaped = has_unindexed_identifier_escape(prepared.source(), node);
        has_escaped_identifier |= escaped;
        has_unindexed_identifier |= escaped;
        let mut outer_path = declaration_path;
        if let Some(segment_kind) = declaration_container_kind(node) {
            let name = declaration_container_name(prepared.source(), node);
            let anchor = source_anchor(node, 0).map_err(SemanticProviderError::invalid_identity)?;
            outer_path = inventory.push_container(
                declaration_path,
                segment_kind,
                name.as_deref(),
                anchor,
            )?;
        }

        let mut procedure_context = None;
        if let Some((mut kind, mut segment_kind, body, mut properties)) = callable_shape(node) {
            let name = callable_name(prepared.source(), node);
            if name.as_deref() == Some("constructor") {
                kind = ProcedureKind::Constructor;
                segment_kind = DeclarationSegmentKind::Constructor;
            }
            // A private constructor is TypeScript's closed-dispatch statement:
            // the class cannot be extended, so no override of its members
            // exists (#2717). JavaScript has no accessibility modifiers, so
            // the dialect gate is exact, not conservative.
            if language.language() == Language::TypeScript
                && node.kind() == "method_definition"
                && enclosing_class_has_private_constructor(prepared.source(), node)
            {
                properties.dispatch_extensibility = DispatchExtensibility::Closed;
            }
            let anchor = source_anchor(node, 0).map_err(SemanticProviderError::invalid_identity)?;
            let identity = match inventory.allocate_procedure(
                outer_path,
                segment_kind,
                name.as_deref(),
                anchor,
            )? {
                Ok(identity) => identity,
                Err(stop) => return Ok(stop.into_outcome()),
            };
            let receiver_eligible =
                kind == ProcedureKind::Lambda || procedure_owns_receiver(kind, properties);
            let direct_free_this = if receiver_eligible {
                match body_contains_free_this(body, node, cancellation) {
                    Ok(direct_free_this) => direct_free_this,
                    Err(LoweringCancelled) => return Ok(inventory.cancelled()),
                }
            } else {
                false
            };
            specs.push(ProcedureSpec {
                id: identity.id,
                body,
                locator: identity.locator,
                lexical_parent,
                kind,
                properties,
                callable: node,
                captures_receiver: kind == ProcedureKind::Lambda && direct_free_this,
                owns_receiver: kind != ProcedureKind::Lambda
                    && receiver_eligible
                    && direct_free_this,
                captures: Box::new([]),
                omitted_captures: Box::new([]),
                module_references: Box::new([]),
                module_const_reads: FastHashSet::default(),
                writes_module_binding: false,
                escaped_unresolved_reference: false,
                dynamic_local_observation: false,
                direct_eval_scope: None,
            });
            procedure_context = Some((identity.id, identity.declaration_path));
        }

        // Module evaluation may suspend without an `async` declaration token.
        // Use the inventory's executable owner so awaits in nested callables
        // do not change the enclosing module's contract. This shares the
        // existing traversal budget and cancellation checks.
        if node.kind() == "await_expression"
            && let Some(owner) = lexical_parent
            && specs[owner.index()].callable.kind() == "program"
        {
            specs[owner.index()].properties.is_async = true;
        }

        if matches!(node.kind(), "with_statement" | "call_expression") {
            // An escaped spelling such as `\u0065val` names `eval` too, so any
            // escaped callee identifier counts as a possible direct eval. An
            // optional call `eval?.(...)` is an indirect eval, but it still
            // runs in the global environment and can rebind global and `var`
            // bindings, so it stays in this fail-closed set.
            let possible_direct_eval = node.kind() == "call_expression"
                && node.child_by_field_name("function").is_some_and(|callee| {
                    let callee = ts_unwrap_expression(callee).unwrap_or(callee);
                    callee.kind() == "identifier"
                        && (node_text(prepared.source(), callee) == Some("eval")
                            || has_unindexed_identifier_escape(prepared.source(), callee))
                });
            has_direct_eval |= possible_direct_eval;
            has_with_statement |= node.kind() == "with_statement";
            if node.kind() == "with_statement" || possible_direct_eval {
                match lexical_parent {
                    Some(owner) => {
                        specs[owner.index()].dynamic_local_observation = true;
                        if possible_direct_eval {
                            specs[owner.index()].direct_eval_scope =
                                Some(specs[owner.index()].callable);
                        }
                    }
                    // The module body frame has no lexical parent. Its direct
                    // eval/with can still rebind a module binding, so the
                    // refusal below must cover it too.
                    None => has_module_scope_dynamic_observation = true,
                }
            }
        }

        if node.kind() == "decorator" {
            continue;
        }

        let mut cursor = node.walk();
        let children = node
            .children(&mut cursor)
            .enumerate()
            .filter(|(_, child)| child.is_named())
            .map(|(index, child)| (child, node.field_name_for_child(index as u32)))
            .collect::<Vec<_>>();
        for (child, field) in children.into_iter().rev() {
            let (child_parent, child_path) = match procedure_context {
                // A file-scope declaration is a sibling of the module body
                // frame, so it keeps the file scope as its lexical parent and
                // declaration path while the body frame executes only the
                // statements around it (#3374).
                Some(_) if is_file_scope_declaration(child) => (lexical_parent, outer_path),
                Some((procedure, procedure_path))
                    if callable_field_belongs_to_procedure(node.kind(), field) =>
                {
                    (Some(procedure), procedure_path)
                }
                _ => (lexical_parent, outer_path),
            };
            stack.push(ProcedureEnumerationFrame {
                node: child,
                lexical_parent: child_parent,
                declaration_path: child_path,
                in_type,
            });
        }
    }
    // Specs are in preorder, so a parent's innermost eval scope is settled
    // before its children read it.
    for index in 0..specs.len() {
        if specs[index].direct_eval_scope.is_none()
            && let Some(parent) = specs[index].lexical_parent
        {
            debug_assert!(
                parent.index() < index,
                "a lexical parent precedes its child"
            );
            specs[index].direct_eval_scope = specs[parent.index()].direct_eval_scope;
        }
    }
    for index in (0..specs.len()).rev() {
        if specs[index].dynamic_local_observation
            && let Some(parent) = specs[index].lexical_parent
        {
            specs[parent.index()].dynamic_local_observation = true;
        }
    }
    let has_dynamic_scope = has_module_scope_dynamic_observation
        || specs.iter().any(|spec| spec.dynamic_local_observation);
    if has_dynamic_scope
        && let Some(program) = specs
            .iter_mut()
            .find(|spec| spec.callable.kind() == "program")
    {
        program.dynamic_local_observation = true;
    }
    let module_binding_is_unstable = has_unindexed_identifier || has_dynamic_scope;
    let lexical_bindings =
        JsTsLexicalBindingIndex::build(prepared.tree().root_node(), prepared.source());
    let mut unsafe_receiver_bindings = HashSet::new();
    let mut unsafe_receiver_names = HashSet::new();
    for node in receiver_uses {
        if cancellation.is_cancelled() {
            return Ok(inventory.cancelled());
        }
        if is_indexed_binder(&lexical_bindings, node) || is_safe_module_receiver_use(node) {
            continue;
        }
        let Some(name) = node_text(prepared.source(), node) else {
            continue;
        };
        let bindings = lexical_bindings.binding_identifier_ranges_at(name, node.start_byte());
        if bindings.is_empty()
            || lexical_bindings
                .binding_scope_at(name, node.start_byte())
                .is_none_or(|scope| !scope.is_complete())
        {
            unsafe_receiver_names.insert(name.to_owned());
        } else {
            unsafe_receiver_bindings.extend(bindings);
        }
    }
    let require_unbound_write = lexical_bindings.implicit_require_may_rebind();
    let callable_bindings = match populate_lexical_capture_specs(
        &mut specs,
        prepared.source(),
        root,
        &lexical_bindings,
        has_escaped_identifier,
        &mut inventory,
        cancellation,
    ) {
        Ok(callable_bindings) => callable_bindings,
        Err(JsTsInventoryPrepassStop::Budget(stop)) => return Ok(stop.into_outcome()),
        Err(JsTsInventoryPrepassStop::Cancelled) => return Ok(inventory.cancelled()),
    };
    Ok(inventory.complete(JsTsProcedureInventory {
        specs,
        lexical_bindings,
        callable_bindings,
        require_unbound_write,
        module_binding_is_unstable,
        has_direct_eval,
        has_with_statement,
        name_inventory,
        has_escaped_identifier,
        unsafe_receiver_bindings,
        unsafe_receiver_names,
    }))
}

// Only uses that cannot hand the receiver to a writer are admissible.
fn is_safe_module_receiver_use(node: Node<'_>) -> bool {
    if is_call_callee(node) {
        return true;
    }
    let Some(member) = node.parent() else {
        return false;
    };
    member.kind() == "member_expression"
        && member
            .child_by_field_name("object")
            .is_some_and(|object| object.id() == node.id())
        && member
            .child_by_field_name("property")
            .is_some_and(|property| property.kind() == "property_identifier")
        && member.parent().is_some_and(|call| {
            call.kind() == "call_expression"
                && call
                    .child_by_field_name("function")
                    .is_some_and(|function| function.id() == member.id())
        })
}

/// Inventory the intentionally small exact subset of JavaScript closure
/// semantics: a nested callable may snapshot a direct parent's initialized
/// `const` binding, and a call may target a nested callable stored in one such
/// binding. Everything else remains an explicit capture or dispatch gap.
fn populate_lexical_capture_specs<'tree>(
    specs: &mut [ProcedureSpec<'tree>],
    source: &str,
    file_root: Node<'tree>,
    lexical_bindings: &JsTsLexicalBindingIndex,
    has_escaped_identifier: bool,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<HashMap<Range, LexicalCallableTarget>, JsTsInventoryPrepassStop> {
    let module_constants =
        module_primitive_constants(file_root, source, lexical_bindings, inventory, cancellation)?;
    let mut const_reads = vec![FastHashSet::default(); specs.len()];
    let mut direct_locals = HashMap::<Range, DirectLocalBinding<'tree>>::default();
    let mut binding_owners = HashMap::<Range, ProcedureId>::default();
    for spec in specs.iter() {
        // Writes the binding index cannot see: in sloppy mode `arguments[i] =
        // value` rebinds the i-th simple formal, and the index matches names
        // by their raw spelling, so an escaped name such as `\u0078`, in an
        // identifier or a shorthand destructuring binder, may assign any
        // binding. Either keeps this procedure's parameters and rebindable
        // locals from being proven stable.
        let mut unindexed_writes = false;
        try_walk_named_tree_preorder(spec.body, true, |node| {
            charge_js_ts_inventory_prepass(inventory, cancellation)?;
            let name_token = node.child_count() == 0 && node.kind().contains("identifier");
            if (name_token
                && node.kind() == "identifier"
                && node_text(source, node) == Some("arguments"))
                || has_unindexed_identifier_escape(source, node)
            {
                unindexed_writes = true;
                return Ok(WalkControl::Break);
            }
            Ok(WalkControl::Continue)
        })?;
        if let Some(parameters) = spec
            .callable
            .child_by_field_name("parameters")
            .or_else(|| spec.callable.child_by_field_name("parameter"))
        {
            try_walk_named_tree_preorder(parameters, true, |node| {
                charge_js_ts_inventory_prepass(inventory, cancellation)?;
                if is_indexed_binder(lexical_bindings, node)
                    && let Some(binding) = exact_binding_range(lexical_bindings, source, node)
                {
                    binding_owners.insert(binding, spec.id);
                    // A simple formal is bound to the whole argument before
                    // the body runs; a destructured or defaulted one is not
                    // the parameter value itself.
                    if is_simple_formal_identifier(node)
                        && let Some(text) = node_text(source, node)
                    {
                        direct_locals.insert(
                            binding,
                            DirectLocalBinding {
                                owner: spec.id,
                                declarator: None,
                                stable: !spec.dynamic_local_observation
                                    && !unindexed_writes
                                    && lexical_bindings
                                        .binding_identifier_ranges_for_binder(text, node)
                                        .len()
                                        == 1
                                    && !lexical_bindings
                                        .is_binding_reassigned_at(text, node.start_byte()),
                            },
                        );
                    }
                }
                Ok(WalkControl::Continue)
            })?;
        }
        if matches!(
            spec.callable.kind(),
            "function_expression" | "generator_function"
        ) && let Some(name) = spec.callable.child_by_field_name("name")
            && is_indexed_binder(lexical_bindings, name)
            && let Some(binding) = exact_binding_range(lexical_bindings, source, name)
        {
            binding_owners.insert(binding, spec.id);
        }
        try_walk_named_tree_preorder(spec.body, true, |node| {
            charge_js_ts_inventory_prepass(inventory, cancellation)?;
            // A file-scope declaration is a sibling of the module body frame,
            // so the frame owns no binding for it: a nested procedure that
            // names it reads the file scope, not a capture of the body
            // (#3374).
            if is_file_scope_declaration(node) {
                return Ok(WalkControl::SkipChildren);
            }
            if is_js_ts_procedure_execution_boundary(node, spec.body, spec.callable) {
                if matches!(
                    node.kind(),
                    "function_declaration" | "generator_function_declaration"
                ) && let Some(name) = node.child_by_field_name("name")
                    && let Some(binding) = exact_binding_range(lexical_bindings, source, name)
                {
                    binding_owners.insert(binding, spec.id);
                }
                return Ok(WalkControl::SkipChildren);
            }
            if is_indexed_binder(lexical_bindings, node)
                && let Some(binding) = exact_binding_range(lexical_bindings, source, node)
            {
                binding_owners.insert(binding, spec.id);
                return Ok(WalkControl::Continue);
            }
            if node.kind() != "variable_declarator" {
                return Ok(WalkControl::Continue);
            }
            let Some(name) = node
                .child_by_field_name("name")
                .filter(|name| is_js_ts_binding_name_kind(name.kind()))
            else {
                return Ok(WalkControl::Continue);
            };
            let Some(text) = node_text(source, name) else {
                return Ok(WalkControl::Continue);
            };
            if decoded_identifier(text).is_none() {
                return Ok(WalkControl::Continue);
            }
            let active_ranges = lexical_bindings.binding_identifier_ranges_for_binder(text, name);
            let Some(binding) = active_ranges.iter().copied().find(|range| {
                range.start_byte == name.start_byte() && range.end_byte == name.end_byte()
            }) else {
                return Ok(WalkControl::Continue);
            };
            let declaration = node.parent();
            let constant =
                declaration.is_some_and(|declaration| has_child_kind(declaration, "const"));
            let function_scoped =
                declaration.is_some_and(|declaration| declaration.kind() == "variable_declaration");
            // `const` cannot be rebound. `let` and `var` hold one value when
            // nothing assigns them, but a `var` declarator inside a loop runs
            // again on the same function-scoped binding each iteration.
            let stable = active_ranges.len() == 1
                && node.child_by_field_name("value").is_some()
                && !lexical_bindings.is_binding_reassigned_at(text, name.start_byte())
                && (constant
                    || (!spec.dynamic_local_observation
                        && !unindexed_writes
                        && !(function_scoped && declarator_repeats_in_loop(node, spec.body))));
            direct_locals.insert(
                binding,
                DirectLocalBinding {
                    owner: spec.id,
                    declarator: Some(node),
                    stable,
                },
            );
            binding_owners.insert(binding, spec.id);
            Ok(WalkControl::Continue)
        })?;
    }

    let mut captures = vec![Vec::<LexicalCaptureSpec<'tree>>::new(); specs.len()];
    let mut omitted = vec![Vec::<LexicalCaptureSpec<'tree>>::new(); specs.len()];
    let mut module_references_by_procedure =
        vec![Vec::<LexicalCaptureSpec<'tree>>::new(); specs.len()];
    let mut module_writes = vec![false; specs.len()];
    let mut escaped_unresolved = vec![false; specs.len()];
    for child in specs.iter() {
        charge_js_ts_inventory_prepass(inventory, cancellation)?;
        if child.body.kind() == "program" {
            continue;
        }
        let mut references = HashMap::<Range, Node<'tree>>::default();
        let mut module_references = Vec::<LexicalCaptureSpec<'tree>>::new();
        let mut module_reference_bindings = HashSet::<Range>::default();
        let mut pattern_targets = HashSet::<usize>::default();
        let mut all_write_targets = HashSet::<usize>::default();
        let mut read_modify_write_targets = HashSet::<usize>::default();
        // A binding's owner class is the same for every reference occurrence in
        // this procedure, so classify each binding once instead of walking the
        // lexical chain per occurrence. #17244
        let mut owner_classes = HashMap::<Range, CaptureOwnerClass>::default();
        // The same scan covers the body and the executable parameter parts:
        // default values and pattern defaults run on every call, so a module
        // read or an outer-local read there is a module reference or a capture
        // like one in the body. Declaration binders stay declarations because
        // the index registered them. #17244
        let mut scan_root = |root: Node<'tree>| -> Result<(), JsTsInventoryPrepassStop> {
            try_walk_named_tree_preorder(root, true, |node| {
                charge_js_ts_inventory_prepass(inventory, cancellation)?;
                if is_js_ts_type_only_subtree(node) {
                    return Ok(WalkControl::SkipChildren);
                }
                if is_js_ts_procedure_execution_boundary(node, root, child.callable) {
                    return Ok(WalkControl::SkipChildren);
                }
                match node.kind() {
                    "assignment_expression"
                    | "augmented_assignment_expression"
                    | "for_in_statement"
                    | "for_of_statement" => {
                        if let Some(left) = node.child_by_field_name("left") {
                            all_write_targets.extend(
                                write_target_binder_identifiers(left)
                                    .into_iter()
                                    .map(|n| n.id()),
                            );
                        }
                    }
                    "update_expression" => {
                        if let Some(argument) = node.child_by_field_name("argument") {
                            all_write_targets.extend(
                                write_target_binder_identifiers(argument)
                                    .into_iter()
                                    .map(|n| n.id()),
                            );
                        }
                    }
                    _ => {}
                }
                // Collect destructuring assignment targets with the shared pattern
                // binder walker, so the target set is the same binder set the
                // lexical index records. A plain assignment target keeps the
                // pre-#17244 capture path (#17244).
                match node.kind() {
                    "assignment_expression" | "augmented_assignment_expression" => {
                        if let Some(left) = node.child_by_field_name("left")
                            && (child.lexical_parent.is_none()
                                || matches!(left.kind(), "object_pattern" | "array_pattern"))
                        {
                            let targets = write_target_binder_identifiers(left);
                            if node.kind() == "augmented_assignment_expression" {
                                read_modify_write_targets
                                    .extend(targets.iter().map(|binder| binder.id()));
                            }
                            pattern_targets.extend(targets.into_iter().map(|binder| binder.id()));
                        }
                    }
                    "update_expression" => {
                        if child.lexical_parent.is_none()
                            && let Some(argument) = node.child_by_field_name("argument")
                        {
                            let targets = write_target_binder_identifiers(argument);
                            read_modify_write_targets
                                .extend(targets.iter().map(|binder| binder.id()));
                            pattern_targets.extend(targets.into_iter().map(|binder| binder.id()));
                        }
                    }
                    "for_in_statement" | "for_of_statement" => {
                        if let Some(left) = node.child_by_field_name("left")
                            && (child.lexical_parent.is_none()
                                || matches!(left.kind(), "object_pattern" | "array_pattern"))
                        {
                            pattern_targets.extend(
                                write_target_binder_identifiers(left)
                                    .into_iter()
                                    .map(|binder| binder.id()),
                            );
                        }
                    }
                    _ => {}
                }
                // The index and the owner prepass key on the same binder node set:
                // a registered binder is a declaration, not a reference, and must
                // have an owner (#17244).
                if is_indexed_binder(lexical_bindings, node) {
                    if let Some(binding) = exact_binding_range(lexical_bindings, source, node) {
                        debug_assert!(
                            binding_owners.contains_key(&binding),
                            "a declaration binder inside a procedure has no owner"
                        );
                    }
                    return Ok(WalkControl::Continue);
                }
                // `shorthand_property_identifier` is the object-literal
                // `({ current })` spelling; the pattern variant is a binder or
                // assignment target above. #17244
                if !(is_js_ts_binding_name_kind(node.kind())
                    || matches!(
                        node.kind(),
                        "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
                    ))
                {
                    return Ok(WalkControl::Continue);
                }
                let pattern_target = pattern_targets.contains(&node.id());
                if pattern_target
                    && child.lexical_parent.is_none()
                    && has_unindexed_identifier_escape(source, node)
                {
                    module_writes[child.id.index()] = true;
                }
                let Some(name) = node_text(source, node) else {
                    return Ok(WalkControl::Continue);
                };
                if !pattern_target && is_unbound_global_undefined(source, node, lexical_bindings) {
                    return Ok(WalkControl::Continue);
                }
                let bindings =
                    lexical_bindings.binding_identifier_ranges_at(name, node.start_byte());
                let unique_binding = bindings.len() == 1;
                if has_escaped_identifier
                    && child.lexical_parent.is_none()
                    && (bindings.len() != 1 || binding_owners.get(&bindings[0]) != Some(&child.id))
                {
                    escaped_unresolved[child.id.index()] = true;
                }
                for binding in bindings {
                    let owner_class = if let Some(owner) = binding_owners.get(&binding) {
                        *owner_classes
                            .entry(binding)
                            .or_insert_with(|| capture_owner_class(specs, child, *owner))
                    } else if child.lexical_parent.is_none()
                        && lexical_bindings.is_program_binding_at(
                            name,
                            node.start_byte(),
                            file_root,
                        )
                    {
                        CaptureOwnerClass::FileProcedure
                    } else {
                        continue;
                    };
                    if all_write_targets.contains(&node.id())
                        && owner_class == CaptureOwnerClass::FileProcedure
                    {
                        module_writes[child.id.index()] = true;
                    }
                    if pattern_target {
                        if owner_class == CaptureOwnerClass::FileProcedure {
                            module_writes[child.id.index()] = true;
                        }
                        // A destructuring write target. Only a write to a module
                        // binding needs the explicit StaticMemory gap; a write to
                        // any other binding is not a free-variable read, so it keeps
                        // the pre-#17244 behavior and contributes no capture.
                        if owner_class == CaptureOwnerClass::FileProcedure
                            && ((child.lexical_parent.is_none()
                                && read_modify_write_targets.contains(&node.id()))
                                || (child.lexical_parent.is_some()
                                    && module_reference_bindings.insert(binding)))
                        {
                            module_references.push(LexicalCaptureSpec {
                                binding,
                                reference: node,
                            });
                        }
                        continue;
                    }
                    match owner_class {
                        // The procedure's own local. It is not a free variable
                        // and never a capture.
                        CaptureOwnerClass::OwnLocal => {}
                        CaptureOwnerClass::Ancestor => {
                            record_earliest_reference(&mut references, binding, node);
                        }
                        // The owner is the file procedure: a file-scope
                        // declaration is a sibling of the module body, so this
                        // reference uses module scope instead of capturing a
                        // value. It is neither a value capture nor an omitted
                        // capture; lowering gives this procedure one StaticMemory
                        // gap if it has any such reference (#17244).
                        CaptureOwnerClass::FileProcedure => {
                            if unique_binding
                                && !pattern_target
                                && !all_write_targets.contains(&node.id())
                                && module_constants.contains(&binding)
                                && !has_unindexed_identifier_escape(source, node)
                            {
                                const_reads[child.id.index()].insert(node.id());
                            }
                            // One representative per binding is enough: the gap
                            // is procedure-scoped, and read exclusions are
                            // properties of the binding. Writes are tracked
                            // separately even if a read was seen first.
                            if child.lexical_parent.is_none()
                                || module_reference_bindings.insert(binding)
                            {
                                module_references.push(LexicalCaptureSpec {
                                    binding,
                                    reference: node,
                                });
                            }
                        }
                        // A binding owned by a descendant is not a free
                        // variable of this procedure; the descendant's own scan
                        // classifies it (#17244).
                        CaptureOwnerClass::Descendant => {}
                        // Any other non-ancestor owner keeps the pre-#17244
                        // conservative classification: a capture candidate whose
                        // relay walk decides (normally an omitted capture) rather
                        // than a module read.
                        CaptureOwnerClass::Other => {
                            record_earliest_reference(&mut references, binding, node);
                        }
                    }
                }
                Ok(WalkControl::Continue)
            })?;
            Ok(())
        };
        scan_root(child.body)?;
        if let Some(parameters) = child
            .callable
            .child_by_field_name("parameters")
            .or_else(|| child.callable.child_by_field_name("parameter"))
        {
            scan_root(parameters)?;
        }
        module_references_by_procedure[child.id.index()].extend(module_references);

        for (binding, reference) in references {
            let Some(parent) = child.lexical_parent else {
                continue;
            };
            let capture = LexicalCaptureSpec { binding, reference };
            match value_capture_relays(specs, child, parent, direct_locals.get(&binding)) {
                Some(relays) => {
                    captures[child.id.index()].push(capture);
                    // Each callable between the owner and this child snapshots
                    // the binding too, so its own creation of the next callable
                    // has the value to hand on.
                    for relay in relays {
                        captures[relay.index()].push(capture);
                    }
                }
                None => omitted[child.id.index()].push(capture),
            }
        }
    }
    for list in captures.iter_mut().chain(omitted.iter_mut()) {
        list.sort_by_key(|capture| capture.binding);
        list.dedup_by_key(|capture| capture.binding);
    }
    let mut callable_bindings = HashMap::default();
    for spec in specs.iter() {
        charge_js_ts_inventory_prepass(inventory, cancellation)?;
        if spec.properties.is_async
            || spec.properties.is_generator
            || !omitted[spec.id.index()].is_empty()
        {
            continue;
        }
        let Some(parent) = spec.lexical_parent else {
            continue;
        };
        let Some(declarator) = enclosing_variable_declarator(spec.callable) else {
            continue;
        };
        let Some(name) = declarator
            .child_by_field_name("name")
            .filter(|name| is_js_ts_binding_name_kind(name.kind()))
        else {
            continue;
        };
        let Some(text) = node_text(source, name) else {
            continue;
        };
        let active_ranges = lexical_bindings.binding_identifier_ranges_for_binder(text, name);
        let Some(binding) = active_ranges.iter().copied().find(|range| {
            range.start_byte == name.start_byte() && range.end_byte == name.end_byte()
        }) else {
            continue;
        };
        let Some(local) = direct_locals.get(&binding) else {
            continue;
        };
        if active_ranges.len() != 1
            || local.owner != parent
            || local
                .declarator
                .is_none_or(|local| local.id() != declarator.id())
            || !local.stable
        {
            continue;
        }
        let previous = callable_bindings.insert(
            binding,
            LexicalCallableTarget {
                id: spec.id,
                available_after: declarator.end_byte(),
            },
        );
        debug_assert!(
            previous.is_none(),
            "one lexical binding has one const initializer"
        );
    }

    for (((spec, captures), omitted), module_references) in specs
        .iter_mut()
        .zip(captures)
        .zip(omitted)
        .zip(module_references_by_procedure)
    {
        charge_js_ts_inventory_prepass(inventory, cancellation)?;
        spec.captures = captures.into_boxed_slice();
        spec.omitted_captures = omitted.into_boxed_slice();
        spec.module_references = module_references.into_boxed_slice();
        spec.module_const_reads = std::mem::take(&mut const_reads[spec.id.index()]);
        spec.writes_module_binding = module_writes[spec.id.index()];
        spec.escaped_unresolved_reference = escaped_unresolved[spec.id.index()];
    }
    Ok(callable_bindings)
}

/// Whether `owner` encloses `child` through lexical parents. A binding whose
/// owner is not on that chain is owned by the file procedure: a file-scope
/// declaration is a sibling of the module body, so neither it nor a callable
/// nested in it has a capture input for the module body's bindings. Such a
/// reference reads module scope and is neither a value capture nor an omitted
/// capture. #17244
fn is_lexical_ancestor(
    specs: &[ProcedureSpec<'_>],
    child: &ProcedureSpec<'_>,
    owner: ProcedureId,
) -> bool {
    let mut enclosing = child.lexical_parent;
    while let Some(procedure) = enclosing {
        if procedure == owner {
            return true;
        }
        enclosing = specs[procedure.index()].lexical_parent;
    }
    false
}

/// Record the earliest byte-offset reference for one binding. A capture is
/// resolved at the binding's value, so one reference per binding is enough.
fn record_earliest_reference<'tree>(
    references: &mut HashMap<Range, Node<'tree>>,
    binding: Range,
    node: Node<'tree>,
) {
    references
        .entry(binding)
        .and_modify(|first| {
            if node.start_byte() < first.start_byte() {
                *first = node;
            }
        })
        .or_insert(node);
}

/// Whether `owner` is reached through `child`'s lexical descendants.
///
/// A descendant's binding is not a free variable of `child`; the descendant's
/// own scan classifies it. #17244
fn is_lexical_descendant(
    specs: &[ProcedureSpec<'_>],
    child: &ProcedureSpec<'_>,
    owner: ProcedureId,
) -> bool {
    let mut enclosing = specs[owner.index()].lexical_parent;
    while let Some(procedure) = enclosing {
        if procedure == child.id {
            return true;
        }
        enclosing = specs[procedure.index()].lexical_parent;
    }
    false
}

/// How one binding owner relates to the procedure whose scan found a
/// reference. The classification depends only on the owner and the procedure,
/// so a scan caches it per binding instead of walking the lexical chain once
/// per reference occurrence. #17244
#[derive(Clone, Copy, PartialEq, Eq)]
enum CaptureOwnerClass {
    OwnLocal,
    Ancestor,
    FileProcedure,
    Descendant,
    Other,
}

fn capture_owner_class(
    specs: &[ProcedureSpec<'_>],
    child: &ProcedureSpec<'_>,
    owner: ProcedureId,
) -> CaptureOwnerClass {
    if owner == child.id {
        CaptureOwnerClass::OwnLocal
    } else if is_lexical_ancestor(specs, child, owner) {
        CaptureOwnerClass::Ancestor
    } else if specs[owner.index()].body.kind() == "program" {
        CaptureOwnerClass::FileProcedure
    } else if is_lexical_descendant(specs, child, owner) {
        CaptureOwnerClass::Descendant
    } else {
        CaptureOwnerClass::Other
    }
}

/// The callables strictly between `local`'s owner and `child` that relay a
/// value capture of it, or `None` when the binding is not a stable local of an
/// enclosing procedure that is initialized before the outermost of those
/// callables is created.
fn value_capture_relays(
    specs: &[ProcedureSpec<'_>],
    child: &ProcedureSpec<'_>,
    parent: ProcedureId,
    local: Option<&DirectLocalBinding<'_>>,
) -> Option<Vec<ProcedureId>> {
    let local = local.filter(|local| local.stable)?;
    // A function declaration is callable from the start of its scope, before
    // the creation point where lowering hands it its captured values.
    if is_hoisted_callable_declaration(child.callable) {
        return None;
    }
    let mut relays = Vec::new();
    let mut outermost = child;
    let mut enclosing = parent;
    while enclosing != local.owner {
        outermost = &specs[enclosing.index()];
        if is_hoisted_callable_declaration(outermost.callable) {
            return None;
        }
        relays.push(enclosing);
        // The ancestor gate only hands this walk bindings whose owner is on
        // the child's lexical chain, so this stop is defensive: reaching a
        // missing lexical parent means module scope, where there is no value
        // to relay. #17244
        enclosing = outermost.lexical_parent?;
    }
    if local
        .declarator
        .is_some_and(|declarator| declarator.end_byte() > outermost.callable.start_byte())
    {
        return None;
    }
    Some(relays)
}

fn is_hoisted_callable_declaration(callable: Node<'_>) -> bool {
    matches!(
        callable.kind(),
        "function_declaration" | "generator_function_declaration"
    )
}

/// Whether a `var` declarator sits in a loop of its own procedure body, where
/// each iteration reinitializes the one function-scoped binding.
fn declarator_repeats_in_loop(declarator: Node<'_>, body: Node<'_>) -> bool {
    let mut current = declarator.parent();
    while let Some(node) = current
        && node.id() != body.id()
    {
        if matches!(
            node.kind(),
            "for_statement" | "for_in_statement" | "while_statement" | "do_statement"
        ) {
            return true;
        }
        current = node.parent();
    }
    false
}

/// An identifier that is a whole formal parameter: `function (x)`, `x => ...`
/// or TypeScript's `(x: T)`. Destructured, defaulted, and rest formals bind a
/// part of the argument list, not one argument value.
fn is_simple_formal_identifier(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "formal_parameters" => true,
        "arrow_function" => field_matches(parent, "parameter", node),
        "required_parameter" | "optional_parameter" => {
            field_matches(parent, "pattern", node)
                && parent.child_by_field_name("value").is_none()
                && parent
                    .parent()
                    .is_some_and(|formals| formals.kind() == "formal_parameters")
        }
        _ => false,
    }
}

/// Whether the lexical index registered this exact node as a declaration
/// binder. `binding_scope_for_binder` is keyed by the binder node the index
/// inserted, so this is the same binder set the index resolves references
/// against; it distinguishes a declaration binder from the same node kind in
/// an assignment target or a default value expression.
/// Whether `node` roots a TypeScript type-only subtree. Type syntax is erased
/// at runtime, so a name mentioned in `typeof moduleValue` or a type argument
/// is not a value reference and must not produce a module-memory gap or a
/// capture. Skipping the whole subtree is structural and covers type
/// annotations, `typeof` queries, generic arguments/parameters and heritage
/// type clauses without enumerating the type grammar's leaves. #17244
fn is_js_ts_type_only_subtree(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "type_annotation"
            | "type_arguments"
            | "type_parameters"
            | "type_query"
            | "implements_clause"
            | "extends_type_clause"
            | "literal_type"
    )
}

fn is_indexed_binder(lexical_bindings: &JsTsLexicalBindingIndex, node: Node<'_>) -> bool {
    (is_js_ts_binding_name_kind(node.kind())
        || matches!(
            node.kind(),
            "type_identifier" | "shorthand_property_identifier_pattern"
        ))
        && lexical_bindings.binding_scope_for_binder(node).is_some()
}

fn module_primitive_constants(
    root: Node<'_>,
    source: &str,
    lexical: &JsTsLexicalBindingIndex,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<HashSet<Range>, JsTsInventoryPrepassStop> {
    let mut result = HashSet::default();
    for statement in named_children(root) {
        charge_js_ts_inventory_prepass(inventory, cancellation)?;
        let declaration = if statement.kind() == "export_statement" {
            if statement.has_error() {
                continue;
            }
            statement.child_by_field_name("declaration")
        } else {
            Some(statement)
        };
        let Some(declaration) = declaration else {
            continue;
        };
        if declaration.kind() != "lexical_declaration"
            || declaration.has_error()
            || !has_child_kind(declaration, "const")
        {
            continue;
        }
        for declarator in named_children(declaration) {
            charge_js_ts_inventory_prepass(inventory, cancellation)?;
            if declarator.kind() != "variable_declarator" || declarator.has_error() {
                continue;
            }
            let (Some(name), Some(mut value)) = (
                declarator.child_by_field_name("name"),
                declarator.child_by_field_name("value"),
            ) else {
                continue;
            };
            if name.kind() != "identifier" || has_unindexed_identifier_escape(source, name) {
                continue;
            }
            loop {
                charge_js_ts_inventory_prepass(inventory, cancellation)?;
                if value.has_error() {
                    break;
                }
                let next = match value.kind() {
                    "parenthesized_expression" => {
                        named_children(value).into_iter().find(|n| !n.is_extra())
                    }
                    "as_expression" | "satisfies_expression" | "type_assertion" => {
                        ts_type_wrapper_operand(value)
                    }
                    _ => None,
                };
                match next {
                    Some(next) => value = next,
                    None => break,
                }
            }
            let primitive = !value.has_error()
                && match value.kind() {
                    "string" | "number" | "true" | "false" | "null" => true,
                    "template_string" => !named_children(value)
                        .iter()
                        .any(|n| n.kind() == "template_substitution"),
                    "unary_expression" => {
                        value
                            .child_by_field_name("operator")
                            .is_some_and(|op| op.kind() == "-")
                            && value
                                .child_by_field_name("argument")
                                .is_some_and(|n| n.kind() == "number" && !n.has_error())
                    }
                    _ => false,
                };
            if primitive && let Some(binding) = exact_binding_range(lexical, source, name) {
                result.insert(binding);
            }
        }
    }
    Ok(result)
}

fn exact_binding_range(
    lexical_bindings: &JsTsLexicalBindingIndex,
    source: &str,
    node: Node<'_>,
) -> Option<Range> {
    let name = node_text(source, node)?;
    decoded_identifier(name)?;
    lexical_bindings
        .binding_identifier_ranges_for_binder(name, node)
        .into_iter()
        .find(|range| range.start_byte == node.start_byte() && range.end_byte == node.end_byte())
}

fn enclosing_variable_declarator(mut callable: Node<'_>) -> Option<Node<'_>> {
    loop {
        let parent = callable.parent()?;
        match parent.kind() {
            "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "type_assertion" => {
                let expression = match parent.kind() {
                    "parenthesized_expression" => first_named_child(parent),
                    _ => ts_type_wrapper_operand(parent),
                }?;
                if expression.id() != callable.id() {
                    return None;
                }
                callable = parent;
            }
            "variable_declarator" => {
                return parent
                    .child_by_field_name("value")
                    .is_some_and(|value| value.id() == callable.id())
                    .then_some(parent);
            }
            _ => return None,
        }
    }
}
