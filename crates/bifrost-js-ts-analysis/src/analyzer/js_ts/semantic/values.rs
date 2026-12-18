use crate::analyzer::js_ts::semantic::syntax::*;
use brokk_bifrost_core::analyzer::tree_walk::try_walk_named_tree_preorder_with_parent;

use crate::analyzer::js_ts::semantic::*;

const JAVASCRIPT_BOOLEAN_OPERATOR_RESULT: &str = "javascript.boolean_operator_result";
const TYPESCRIPT_BOOLEAN_OPERATOR_RESULT: &str = "typescript.boolean_operator_result";

/// The answer [`LoweringContext::lexical_value_at`] gives for one lexical
/// use. The two non-resolved outcomes separate a binding that exists but has
/// no lowered value (its gap is already recorded) from a name with no binding
/// at all (only the caller knows how to account for it).
pub(in crate::analyzer::js_ts::semantic) enum LexicalValue {
    /// The use resolves to a value and the flow kind that reaches it.
    Resolved(ValueId, ValueFlowKind),
    /// The name is a parameter shadowed by an unlowered lexical binding;
    /// `lexical_value_at` already recorded the gap for it.
    Unlowered,
    /// No local, parameter or captured binding holds a value for this use.
    Absent,
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    pub(in crate::analyzer::js_ts::semantic) fn emit_capture_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        spec: &ProcedureSpec<'tree>,
        capture_binding_expected: bool,
    ) -> Result<(), TsLoweringError> {
        if spec.lexical_parent.is_none()
            && (spec.writes_module_binding || spec.escaped_unresolved_reference)
        {
            let detail = if spec.writes_module_binding {
                "procedure writes module-scope bindings; module memory is not modeled"
            } else {
                "escaped identifier may hide a module-scope binding"
            };
            self.session.add_gap_with_impacts(
                builder,
                entry,
                SemanticGapSubject::Procedure,
                SemanticCapability::StaticMemory,
                SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                    .with(SemanticGapImpact::HeapWrite),
                SemanticGapKind::Unsupported,
                detail,
            )?;
        }
        let Some(lexical_parent) = spec.lexical_parent else {
            return Ok(());
        };
        if spec.captures_receiver {
            let metadata = self.value_mapping(builder, spec.callable)?;
            let (value, location) = self.session.add_receiver_capture_input(
                builder,
                entry,
                metadata,
                lexical_parent,
            )?;
            if !capture_binding_expected {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::MemoryLocation(location),
                    SemanticCapability::Captures,
                    SemanticGapKind::Unsupported,
                    "lexical receiver capture source is not represented by the parent procedure",
                )?;
            }
            self.captured_receiver = Some(value);
        }
        for (index, capture) in spec.captures.iter().enumerate() {
            let metadata = self.value_mapping(builder, capture.reference)?;
            let value = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Local,
            )?;
            let location = self.session.add_memory_location(
                builder,
                entry,
                MemoryLocationKind::Capture {
                    lexical_parent,
                    binding: Some(value),
                },
            )?;
            let expected = lexical_capture_destination(spec.captures_receiver, index)?;
            if location != expected {
                return Err(TsLoweringError::Invalid(format!(
                    "JS/TS capture destination must be {expected}, allocated {location}"
                )));
            }
            self.append_effect(
                builder,
                entry,
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Capture,
                    location,
                    result: value,
                },
            )?;
            if !capture_binding_expected {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::MemoryLocation(location),
                    SemanticCapability::Captures,
                    SemanticGapKind::Unsupported,
                    "lexical value capture source is not represented by the parent procedure",
                )?;
            }
            self.captured_bindings.insert(capture.binding, value);
        }
        for capture in &spec.omitted_captures {
            let metadata = self.value_mapping(builder, capture.reference)?;
            let value = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Local,
            )?;
            self.omitted_capture_inputs.insert(capture.binding, value);
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Value(value),
                SemanticCapability::Captures,
                SemanticGapKind::Unsupported,
                "closure capture is mutable, relayed, ambiguous, or not initialized before callable creation",
            )?;
        }
        // A namespace import is the one module binding with a real static load
        // today: its read is lowered by `emit_namespace_import_load` and needs
        // no gap. A qualified module const read also has a local constant
        // producer. Other module references and all module writes are
        // unmodeled, so the whole procedure gets one explicit
        // StaticMemory gap. The gap is procedure-scoped rather than attached to
        // one value: assignment lowering emits no store or flow for a module
        // target, so a value-scoped gap on that target cannot be reached from
        // the assigned value or from later reads. #17244
        if spec.writes_module_binding
            || spec.module_references.iter().any(|reference| {
                !self.reads_namespace_import(reference.reference)
                    && !self.is_module_const_read(reference.reference)
            })
        {
            self.session.add_gap_with_impacts(
                builder,
                entry,
                SemanticGapSubject::Procedure,
                SemanticCapability::StaticMemory,
                SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                    .with(SemanticGapImpact::HeapWrite),
                SemanticGapKind::Unsupported,
                "procedure reads or writes module-scope bindings; module memory is not modeled",
            )?;
        }
        Ok(())
    }

    pub(in crate::analyzer::js_ts::semantic) fn emit_local_bindings(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        body: Node<'tree>,
    ) -> Result<Vec<(ValueId, ValueId)>, TsLoweringError> {
        let mut hoisted = Vec::new();
        let body_functions: HashSet<_> = named_children(body)
            .into_iter()
            .filter(|node| {
                matches!(
                    node.kind(),
                    "function_declaration" | "generator_function_declaration"
                )
            })
            .filter_map(|node| node.child_by_field_name("name"))
            .filter_map(|name| node_text(self.prepared.source(), name))
            .filter_map(decoded_identifier)
            .collect();
        try_walk_named_tree_preorder_with_parent(body, true, |node, parent| {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if is_js_ts_nested_execution_boundary_with_parent(node, body, || parent.get()) {
                return Ok(WalkControl::SkipChildren);
            }
            let binding_pattern = if node.kind() == "variable_declarator" {
                node.child_by_field_name("name")
            } else if is_js_ts_binding_name_kind(node.kind())
                && parent.get().is_some_and(|parent| {
                    parent.kind() == "for_in_statement"
                        && parent.child_by_field_name("left") == Some(node)
                        && ["var", "let", "const"]
                            .into_iter()
                            .any(|kind| has_child_kind(parent, kind))
                })
                || node.kind() == "array_pattern"
                    && parent.get().is_some_and(|parent| {
                        simple_for_of_binding(parent).is_some_and(|left| left.id() == node.id())
                    })
            {
                Some(node)
            } else {
                None
            };
            if let Some(name) = binding_pattern
                && js_ts_local_scope(node).is_some()
            {
                let names = if is_js_ts_binding_name_kind(name.kind()) {
                    vec![name]
                } else if node.kind() == "variable_declarator"
                    && matches!(name.kind(), "array_pattern" | "object_pattern")
                {
                    // Every identifier a destructuring declarator binds,
                    // including nested, rest, default, and shorthand binders.
                    pattern_binder_identifiers(name)
                } else if name.kind() == "array_pattern"
                    && name.parent().is_some_and(|for_node| {
                        simple_for_of_binding(for_node).is_some_and(|left| left.id() == name.id())
                    })
                {
                    pattern_binder_identifiers(name)
                        .into_iter()
                        .filter(|binder| is_js_ts_binding_name_kind(binder.kind()))
                        .collect()
                } else {
                    Vec::new()
                };
                for name in names {
                    let Some(text) = node_text(self.prepared.source(), name) else {
                        continue;
                    };
                    let Some(key) = decoded_identifier(text) else {
                        self.add_gap(
                            builder,
                            entry,
                            SemanticGapSubject::Procedure,
                            SemanticCapability::LocalFlow,
                            SemanticGapKind::Unknown,
                            "undecodable local binding",
                        )?;
                        continue;
                    };
                    let scope = self
                        .lexical_bindings
                        .binding_scope_for_binder(name)
                        .ok_or_else(|| {
                            TsLoweringError::Invalid(format!(
                                "local binding `{text}` has no lexical environment"
                            ))
                        })?;
                    if self.locals.get(key.as_ref()).is_some_and(|bindings| {
                        bindings.iter().any(|binding| binding.scope == scope)
                    }) {
                        continue;
                    }
                    let metadata = self.value_mapping(builder, name)?;
                    let value = self.session.add_value_with_metadata(
                        builder,
                        metadata,
                        SemanticValueKind::Local,
                    )?;
                    let binding = self
                        .lexical_bindings
                        .binding_identifier_ranges_for_binder(text, name)
                        .into_iter()
                        .find(|range| {
                            range.start_byte == name.start_byte()
                                && range.end_byte == name.end_byte()
                        })
                        .ok_or_else(|| {
                            TsLoweringError::Invalid(format!(
                                "local binding `{text}` has no declaration identity"
                            ))
                        })?;
                    self.locals
                        .entry(key.clone().into_owned().into_boxed_str())
                        .or_default()
                        .push(LocalBinding {
                            binding,
                            scope,
                            value,
                        });
                    // A function-scoped var redeclaring a formal starts with
                    // the argument value; other vars start as undefined.
                    if (node.kind() == "variable_declarator"
                        && node
                            .parent()
                            .is_some_and(|parent| parent.kind() == "variable_declaration")
                        || (node.kind() == "array_pattern"
                            || is_js_ts_binding_name_kind(node.kind()))
                            && node
                                .parent()
                                .is_some_and(|parent| has_child_kind(parent, "var")))
                        && body.kind() != "program"
                    {
                        let parameter = (!body_functions.contains(key.as_ref()))
                            .then(|| self.parameters.get(key.as_ref()).copied())
                            .flatten();
                        hoisted.push((value, parameter));
                    }
                }
            }
            Ok(WalkControl::Continue)
        })?;
        let mut copies = Vec::new();
        if !hoisted.is_empty() {
            let undefined = if hoisted.iter().any(|(_, parameter)| parameter.is_none()) {
                Some(self.value(
                    builder,
                    entry,
                    SemanticValueKind::LanguageDefined("js.undefined".into()),
                )?)
            } else {
                None
            };
            for (target, parameter) in hoisted {
                if let Some(parameter) = parameter {
                    copies.push((target, parameter));
                    continue;
                }
                let source = undefined.expect("non-parameter var has an undefined value");
                self.append_effect(
                    builder,
                    entry,
                    SemanticEffect::Assignment {
                        target,
                        value: source,
                    },
                )?;
                self.append_effect(
                    builder,
                    entry,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source,
                        target,
                    },
                )?;
            }
        }
        Ok(copies)
    }

    /// Identify locals that hold a proven allocation for their whole extent,
    /// so field accesses on them can be lowered without capability gaps.
    /// Runs after [`Self::emit_local_bindings`] so `local_at` resolves.
    ///
    /// A candidate is a declarator whose initializer is a plain object
    /// literal or a proven unshadowed built-in `Error` allocation.
    /// Allocation-rooted aliases are retained when their only uses are
    /// further aliases, direct throws, or non-`__proto__` member accesses
    /// outside call-callee position. A rebind, subscript base, shorthand
    /// property, nested capture, or any other unrecognized use invalidates the
    /// whole allocation root.
    ///
    /// A plain whole-value call argument is the one use that neither proves
    /// nor invalidates: it names no member, so it cannot retract the identity
    /// of an access that already ran, and it hands the object to a callee, so
    /// it records an `escapes_after` bound for the accesses that follow it.
    /// A nested callable that assigns one of this procedure's locals or
    /// parameters rebinds it whenever the callable runs. This procedure's IR
    /// has no capture edge for that write, so publish it on the binding: a
    /// consumer that carries local facts across a call or suspension must
    /// treat the binding as rebindable there.
    pub(in crate::analyzer::js_ts::semantic) fn emit_nested_rebind_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        body: Node<'tree>,
    ) -> Result<(), TsLoweringError> {
        let mut bindings = self
            .locals
            .iter()
            .flat_map(|(name, locals)| {
                locals
                    .iter()
                    .map(|local| (name.clone(), local.binding.start_byte, local.value))
            })
            .chain(
                self.parameters
                    .iter()
                    .map(|(name, value)| (name.clone(), body.start_byte(), *value)),
            )
            .collect::<Vec<_>>();
        bindings.sort_unstable_by_key(|(_, _, value)| *value);
        bindings.dedup_by_key(|(_, _, value)| *value);
        let root = self.prepared.tree().root_node();
        for (name, byte, value) in bindings {
            let nested = !self
                .lexical_bindings
                .binding_write_sites_complete_at(&name, byte)
                || self
                    .lexical_bindings
                    .binding_write_sites_at(&name, byte)
                    .into_iter()
                    .any(|site| {
                        // Write spelling may have a different length from the queried name.
                        let Some(mut node) = root.descendant_for_byte_range(site, site) else {
                            return false;
                        };
                        while node.id() != body.id() {
                            let parent = std::cell::OnceCell::new();
                            if is_js_ts_nested_execution_boundary_with_parent(node, body, || {
                                *parent.get_or_init(|| node.parent())
                            }) {
                                return true;
                            }
                            let Some(parent) = *parent.get_or_init(|| node.parent()) else {
                                return false;
                            };
                            node = parent;
                        }
                        false
                    });
            if nested {
                self.session.add_gap_with_impacts_and_discharge(
                    builder,
                    entry,
                    SemanticGapSubject::Value(value),
                    SemanticCapability::Captures,
                    SemanticGapImpacts::NONE,
                    SemanticGapKind::Unsupported,
                    SemanticGapDischarge::RebindAtCallOrSuspension,
                    "a nested callable rebinds this binding when it runs",
                )?;
            }
        }
        Ok(())
    }

    pub(in crate::analyzer::js_ts::semantic) fn collect_plain_object_locals(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'tree>,
    ) -> Result<(), TsLoweringError> {
        #[derive(Clone, Copy)]
        struct Candidate {
            root: ValueId,
            declaration_parent: usize,
            available_after: usize,
        }
        let source = self.prepared.source();
        let mut candidates: HashMap<ValueId, Candidate> = HashMap::default();
        let mut field_locators: HashMap<ValueId, HashMap<Box<str>, SemanticLocator>> =
            HashMap::default();
        try_walk_named_tree_preorder_with_parent(body, true, |node, parent| {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if is_js_ts_nested_execution_boundary_with_parent(node, body, || parent.get()) {
                return Ok(WalkControl::SkipChildren);
            }
            if node.kind() == "variable_declarator"
                && let Some(name) = node.child_by_field_name("name")
                && name.kind() == "identifier"
                && let Some(initializer) = node.child_by_field_name("value")
                && (is_plain_object_literal(source, initializer)
                    || (self.is_proven_error_constructor(initializer)
                        && self.is_statically_nothrow_error_constructor(initializer)))
                && let Some(text) = node_text(source, name)
                && let Some(value) = self.local_at(text, name.start_byte())
                && let Some(declaration_parent) =
                    parent.get().and_then(|declaration| declaration.parent())
            {
                candidates.entry(value).or_insert(Candidate {
                    root: value,
                    declaration_parent: declaration_parent.id(),
                    available_after: node.end_byte(),
                });
                let fields = field_locators.entry(value).or_default();
                for member in named_children(initializer) {
                    let Some(key) = (if member.kind() == "shorthand_property_identifier" {
                        Some(member)
                    } else {
                        member.child_by_field_name("key")
                    }) else {
                        continue;
                    };
                    let Some(field) = stable_member_key(source, key) else {
                        continue;
                    };
                    fields
                        .entry(field)
                        .or_insert(self.memory_member_locator(key)?);
                }
            }
            Ok(WalkControl::Continue)
        })?;
        if candidates.is_empty() {
            return Ok(());
        }

        // A local alias is a structured assignment edge to another local. Add
        // aliases iteratively so a chain can retain the same allocation root,
        // while keeping the declaration point of each alias for dominance.
        let mut aliases = Vec::new();
        try_walk_named_tree_preorder_with_parent(body, true, |node, parent| {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if is_js_ts_nested_execution_boundary_with_parent(node, body, || parent.get()) {
                return Ok(WalkControl::SkipChildren);
            }
            let (target, value) = match node.kind() {
                "variable_declarator" => (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ),
                "assignment_expression" => (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ),
                _ => (None, None),
            };
            if let (Some(target), Some(value)) = (target, value)
                && target.kind() == "identifier"
                && value.kind() == "identifier"
                && let (Some(target_name), Some(value_name)) =
                    (node_text(source, target), node_text(source, value))
                && let (Some(target_value), Some(value_value)) = (
                    self.local_at(target_name, target.start_byte()),
                    self.local_at(value_name, value.start_byte()),
                )
            {
                aliases.push((
                    target_value,
                    value_value,
                    parent
                        .get()
                        .and_then(|parent| parent.parent())
                        .unwrap_or(node)
                        .id(),
                    node.end_byte(),
                ));
            }
            Ok(WalkControl::Continue)
        })?;
        for _ in 0..=aliases.len() {
            let mut changed = false;
            for &(target, value, declaration_parent, available_after) in &aliases {
                let Some(source_candidate) = candidates.get(&value).copied() else {
                    continue;
                };
                if candidates.contains_key(&target) {
                    continue;
                }
                candidates.insert(
                    target,
                    Candidate {
                        root: source_candidate.root,
                        declaration_parent,
                        available_after,
                    },
                );
                changed = true;
            }
            if !changed {
                break;
            }
        }

        // Occurrence scan over the full body, nested procedures included: a
        // capture invalidates the candidate exactly like a local escape does.
        let mut invalid_roots = HashSet::default();
        let mut escapes: HashMap<ValueId, usize> = HashMap::default();
        let mut boundary_ends: Vec<usize> = Vec::new();
        try_walk_named_tree_preorder_with_parent(body, true, |node, parent| {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            while boundary_ends
                .last()
                .is_some_and(|end| node.start_byte() >= *end)
            {
                boundary_ends.pop();
            }
            let inside_nested = !boundary_ends.is_empty();
            if is_js_ts_nested_execution_boundary_with_parent(node, body, || parent.get()) {
                boundary_ends.push(node.end_byte());
            }
            // A lexically bound `undefined` is a local read like any other
            // name (#17176); `local_at` ignores the unbound global. The
            // TypeScript type `undefined` is a `literal_type` child and names
            // no value binding.
            if !matches!(
                node.kind(),
                "identifier"
                    | "undefined"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) || is_type_only_undefined(node)
            {
                return Ok(WalkControl::Continue);
            }
            let Some(text) = node_text(source, node) else {
                return Ok(WalkControl::Continue);
            };
            let Some(value) = self.local_at(text, node.start_byte()) else {
                return Ok(WalkControl::Continue);
            };
            let Some(candidate) = candidates.get(&value) else {
                return Ok(WalkControl::Continue);
            };
            let alias_use = allocation_alias_use(node).is_some_and(|(target, value)| {
                let target_name = node_text(source, target);
                let value_name = node_text(source, value);
                let target_value =
                    target_name.and_then(|name| self.local_at(name, target.start_byte()));
                let value_value =
                    value_name.and_then(|name| self.local_at(name, value.start_byte()));
                target_value
                    .zip(value_value)
                    .and_then(|(target, value)| {
                        candidates
                            .get(&target)
                            .zip(candidates.get(&value))
                            .filter(|(target, value)| target.root == value.root)
                    })
                    .is_some()
            });
            // A whole-value argument names no member of the allocation, so it
            // leaves the object's member identity intact and must not open a
            // member-resolution gap on the stores that already ran. It is
            // still an escape: the callee holds the object and may install an
            // accessor or a proxy on it, so it bounds every later access
            // through `escapes_after` instead of invalidating the root.
            let intrinsic_entries_argument = is_object_entries_argument(
                self,
                node,
                value,
                field_locators
                    .get(&candidate.root)
                    .is_some_and(|fields| !fields.is_empty()),
            );
            let whole_value_argument = !intrinsic_entries_argument
                && !inside_nested
                && is_whole_value_call_argument(node)
                && executes_once_within(node, candidate.declaration_parent);
            if whole_value_argument {
                let escape = escapes.entry(candidate.root).or_insert(node.start_byte());
                *escape = (*escape).min(node.start_byte());
                return Ok(WalkControl::Continue);
            }
            let survives = !inside_nested
                && (is_variable_binding_name(node)
                    || plain_member_base_use(source, node)
                    || alias_use
                    || is_direct_throw_value(node)
                    || intrinsic_entries_argument);
            if !survives {
                invalid_roots.insert(candidate.root);
            }
            Ok(WalkControl::Continue)
        })?;
        candidates.retain(|_, candidate| !invalid_roots.contains(&candidate.root));
        field_locators.retain(|root, _| !invalid_roots.contains(root));
        self.plain_object_locals = candidates
            .into_iter()
            .map(|(value, candidate)| {
                (
                    value,
                    PlainObjectLocal {
                        root: candidate.root,
                        declaration_parent: candidate.declaration_parent,
                        available_after: candidate.available_after,
                        escapes_after: escapes.get(&candidate.root).copied(),
                    },
                )
            })
            .collect();
        self.plain_object_fields = field_locators;
        Ok(())
    }

    /// Identify local array-literal allocations whose indexed identity can be
    /// proved from this procedure alone. Only declaration aliases and
    /// nonnegative decimal constant subscripts are retained, plus the
    /// whole-value call argument the plain-object scan admits on the same
    /// terms. Every other occurrence invalidates the allocation root, so a
    /// later constant access cannot accidentally turn an incomplete heap path
    /// into a clean one.
    pub(in crate::analyzer::js_ts::semantic) fn collect_array_locals(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'tree>,
    ) -> Result<(), TsLoweringError> {
        #[derive(Clone, Copy)]
        struct Candidate {
            root: ValueId,
            declaration_parent: usize,
            available_after: usize,
        }

        let source = self.prepared.source();
        let mut candidates: HashMap<ValueId, Candidate> = HashMap::default();
        let mut element_fields: HashMap<ValueId, HashMap<u64, HashMap<Box<str>, SemanticLocator>>> =
            HashMap::default();
        try_walk_named_tree_preorder_with_parent(body, true, |node, parent| {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if is_js_ts_nested_execution_boundary_with_parent(node, body, || parent.get()) {
                return Ok(WalkControl::SkipChildren);
            }
            if node.kind() == "variable_declarator"
                && let Some(name) = node.child_by_field_name("name")
                && name.kind() == "identifier"
                && let Some(initializer) = node.child_by_field_name("value")
                && initializer.kind() == "array"
                && let Some(text) = node_text(source, name)
                && let Some(value) = self.local_at(text, name.start_byte())
                && let Some(declaration_parent) =
                    parent.get().and_then(|declaration| declaration.parent())
            {
                candidates.entry(value).or_insert(Candidate {
                    root: value,
                    declaration_parent: declaration_parent.id(),
                    available_after: node.end_byte(),
                });
                if let Some(fields) = self.array_literal_element_fields(initializer)? {
                    element_fields.insert(value, fields);
                }
            }
            Ok(WalkControl::Continue)
        })?;
        if candidates.is_empty() {
            return Ok(());
        }

        // Declaration aliases are the only aliasing channel that does not
        // rebind an already-live local. Assignment aliases are deliberately
        // excluded, because they can execute after an earlier access.
        let mut aliases = Vec::new();
        try_walk_named_tree_preorder_with_parent(body, true, |node, parent| {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if is_js_ts_nested_execution_boundary_with_parent(node, body, || parent.get()) {
                return Ok(WalkControl::SkipChildren);
            }
            if node.kind() == "variable_declarator"
                && let (Some(target), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                )
                && target.kind() == "identifier"
                && value.kind() == "identifier"
                && let (Some(target_name), Some(value_name)) =
                    (node_text(source, target), node_text(source, value))
                && let (Some(target_value), Some(value_value)) = (
                    self.local_at(target_name, target.start_byte()),
                    self.local_at(value_name, value.start_byte()),
                )
            {
                aliases.push((
                    target_value,
                    value_value,
                    parent
                        .get()
                        .and_then(|parent| parent.parent())
                        .unwrap_or(node)
                        .id(),
                    node.end_byte(),
                ));
            }
            Ok(WalkControl::Continue)
        })?;
        for _ in 0..=aliases.len() {
            let mut changed = false;
            for &(target, value, declaration_parent, available_after) in &aliases {
                let Some(source_candidate) = candidates.get(&value).copied() else {
                    continue;
                };
                if candidates.contains_key(&target) {
                    continue;
                }
                candidates.insert(
                    target,
                    Candidate {
                        root: source_candidate.root,
                        declaration_parent,
                        available_after,
                    },
                );
                changed = true;
            }
            if !changed {
                break;
            }
        }

        let mut invalid_roots = HashSet::default();
        let mut invalid_element_indices: HashMap<ValueId, HashSet<u64>> = HashMap::default();
        let mut escapes: HashMap<ValueId, usize> = HashMap::default();
        let mut boundary_ends = Vec::new();
        try_walk_named_tree_preorder_with_parent(body, true, |node, parent| {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            while boundary_ends
                .last()
                .is_some_and(|end| node.start_byte() >= *end)
            {
                boundary_ends.pop();
            }
            let inside_nested = !boundary_ends.is_empty();
            if is_js_ts_nested_execution_boundary_with_parent(node, body, || parent.get()) {
                boundary_ends.push(node.end_byte());
            }
            // A lexically bound `undefined` is a local read like any other
            // name (#17176); `local_at` ignores the unbound global. The
            // TypeScript type `undefined` is a `literal_type` child and names
            // no value binding.
            if !matches!(
                node.kind(),
                "identifier"
                    | "undefined"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) || is_type_only_undefined(node)
            {
                return Ok(WalkControl::Continue);
            }
            let Some(text) = node_text(source, node) else {
                return Ok(WalkControl::Continue);
            };
            let Some(value) = self.local_at(text, node.start_byte()) else {
                return Ok(WalkControl::Continue);
            };
            let Some(candidate) = candidates.get(&value) else {
                return Ok(WalkControl::Continue);
            };
            let element_index = array_subscript_base_use(node)
                .and_then(|index| constant_array_index(source, index));
            let supported_index = element_index.is_some();
            // A direct `items[0].field` access keeps the object at index 0
            // under this lowerer's control. Any other use of `items[0]`
            // (for example `const x = items[0]`, `f(items[0])`, or
            // `items[0] = other`) can mutate or replace that object, so it
            // invalidates only that element's literal field map. The array's
            // own constant-index proof remains valid for other elements.
            if let Some(index) = element_index
                && let Some(subscript) = parent.get()
                && !direct_array_element_member_use(subscript)
            {
                invalid_element_indices
                    .entry(candidate.root)
                    .or_default()
                    .insert(index);
            }
            let alias_use = array_alias_use(node).is_some_and(|(target, source_node)| {
                let target_value = node_text(source, target)
                    .and_then(|name| self.local_at(name, target.start_byte()));
                let source_value = node_text(source, source_node)
                    .and_then(|name| self.local_at(name, source_node.start_byte()));
                target_value
                    .zip(source_value)
                    .and_then(|(target, source)| {
                        candidates
                            .get(&target)
                            .zip(candidates.get(&source))
                            .filter(|(target, source)| target.root == source.root)
                    })
                    .is_some()
            });
            // The same whole-value rule the plain-object scan applies: an
            // argument that names no element bounds later accesses instead of
            // invalidating the allocation root.
            let whole_value_argument = !inside_nested
                && is_whole_value_call_argument(node)
                && executes_once_within(node, candidate.declaration_parent);
            if whole_value_argument {
                let escape = escapes.entry(candidate.root).or_insert(node.start_byte());
                *escape = (*escape).min(node.start_byte());
                return Ok(WalkControl::Continue);
            }
            let survives =
                !inside_nested && (is_variable_binding_name(node) || supported_index || alias_use);
            if !survives {
                invalid_roots.insert(candidate.root);
            }
            Ok(WalkControl::Continue)
        })?;
        candidates.retain(|_, candidate| !invalid_roots.contains(&candidate.root));
        element_fields.retain(|root, _| !invalid_roots.contains(root));
        for (root, indices) in invalid_element_indices {
            if let Some(elements) = element_fields.get_mut(&root) {
                for index in indices {
                    elements.remove(&index);
                }
            }
        }
        self.array_locals = candidates
            .into_iter()
            .map(|(value, candidate)| {
                (
                    value,
                    ArrayLocal {
                        root: candidate.root,
                        declaration_parent: candidate.declaration_parent,
                        available_after: candidate.available_after,
                        escapes_after: escapes.get(&candidate.root).copied(),
                    },
                )
            })
            .collect();
        self.array_element_fields = element_fields;
        Ok(())
    }

    /// Return field locators for an array literal only when every element is
    /// a directly written, plain object literal. The full child stream is
    /// checked so elisions and spreads cannot be mistaken for adjacent
    /// element positions; no source-text delimiter parsing is involved.
    fn array_literal_element_fields(
        &self,
        initializer: Node<'tree>,
    ) -> Result<Option<ArrayElementFields>, TsLoweringError> {
        let source = self.prepared.source();
        let mut elements = Vec::new();
        let mut saw_open = false;
        let mut expecting_element = false;
        let mut saw_element = false;
        let mut closed = false;
        let mut cursor = initializer.walk();
        for child in initializer.children(&mut cursor) {
            if closed {
                return Ok(None);
            }
            if !saw_open {
                if child.kind() != "[" {
                    return Ok(None);
                }
                saw_open = true;
                expecting_element = true;
                continue;
            }
            if child.kind() == "]" {
                // A final comma is valid and does not create an elision.
                if !expecting_element && !saw_element {
                    return Ok(None);
                }
                closed = true;
                continue;
            }
            if child.kind() == "," {
                if expecting_element {
                    return Ok(None);
                }
                expecting_element = true;
                continue;
            }
            if !child.is_named() || !expecting_element || child.kind() != "object" {
                return Ok(None);
            }
            if !is_plain_object_literal(source, child) {
                return Ok(None);
            }
            elements.push(child);
            saw_element = true;
            expecting_element = false;
        }
        if !saw_open || !closed {
            return Ok(None);
        }
        let mut result = HashMap::default();
        for (index, element) in elements.into_iter().enumerate() {
            let mut fields = HashMap::default();
            for member in named_children(element) {
                if member.kind() == "comment" {
                    continue;
                }
                if member.kind() != "pair" {
                    return Ok(None);
                }
                let Some(key) = member.child_by_field_name("key") else {
                    return Ok(None);
                };
                let Some(field) = stable_member_key(source, key) else {
                    return Ok(None);
                };
                fields
                    .entry(field)
                    .or_insert(self.memory_member_locator(key)?);
            }
            result.insert(index as u64, fields);
        }
        Ok(Some(result))
    }

    /// Whether `access` is a field access whose base identifier resolves to a
    /// plain object local and executes only after the declarator has run and
    /// before any whole-value consumption of the allocation: the declaration
    /// statement's parent must be an ancestor of the access, the access must
    /// start after the declarator ends, so no path reaches the access without
    /// establishing the binding first, and it must end before the first byte
    /// at which a callee could hold the object.
    pub(in crate::analyzer::js_ts::semantic) fn established_plain_object_base(
        &self,
        access: Node<'tree>,
        object: Node<'tree>,
    ) -> bool {
        if object.kind() != "identifier" {
            return false;
        }
        let Some(name) = node_text(self.prepared.source(), object) else {
            return false;
        };
        let Some(value) = self.local_at(name, object.start_byte()) else {
            return false;
        };
        let Some(plain) = self.plain_object_locals.get(&value) else {
            return false;
        };
        if access.start_byte() < plain.available_after {
            return false;
        }
        if plain
            .escapes_after
            .is_some_and(|escape| access.end_byte() > escape)
        {
            return false;
        }
        let mut current = access.parent();
        while let Some(node) = current {
            if node.id() == plain.declaration_parent {
                return true;
            }
            current = node.parent();
        }
        false
    }

    /// A direct throw preserves the identity of a proven local allocation.
    /// The throw carrier receives that identity before an ordinary catch
    /// binder is populated, so field accesses after the catch can reuse the
    /// allocation's established member locators.
    pub(in crate::analyzer::js_ts::semantic) fn transfer_plain_object_identity_from_node(
        &mut self,
        node: Node<'tree>,
        target: ValueId,
    ) {
        if node.kind() != "identifier" {
            return;
        }
        let Some(name) = node_text(self.prepared.source(), node) else {
            return;
        };
        let Some(source) = self.local_at(name, node.start_byte()) else {
            return;
        };
        self.transfer_plain_object_identity(source, target);
    }

    pub(in crate::analyzer::js_ts::semantic) fn transfer_plain_object_identity(
        &mut self,
        source: ValueId,
        target: ValueId,
    ) {
        if let Some(mut identity) = self.plain_object_locals.get(&source).copied() {
            if let Some((declaration_parent, available_after)) =
                self.catch_binder_scopes.get(&target).copied()
            {
                identity.declaration_parent = declaration_parent;
                identity.available_after = available_after;
            }
            self.plain_object_locals.insert(target, identity);
        }
    }

    pub(in crate::analyzer::js_ts::semantic) fn established_array_base(
        &self,
        access: Node<'tree>,
        object: Node<'tree>,
        index: Node<'tree>,
    ) -> bool {
        if object.kind() != "identifier"
            || constant_array_index(self.prepared.source(), index).is_none()
        {
            return false;
        }
        let Some(name) = node_text(self.prepared.source(), object) else {
            return false;
        };
        let Some(value) = self.local_at(name, object.start_byte()) else {
            return false;
        };
        let Some(array) = self.array_locals.get(&value) else {
            return false;
        };
        if access.start_byte() < array.available_after {
            return false;
        }
        if array
            .escapes_after
            .is_some_and(|escape| access.end_byte() > escape)
        {
            return false;
        }
        let mut current = access.parent();
        while let Some(node) = current {
            if node.id() == array.declaration_parent {
                return true;
            }
            current = node.parent();
        }
        false
    }

    /// Whether a field access is rooted at a non-escaping array literal
    /// element whose object-literal shape is known. This is separate from the
    /// array's constant-index proof: the latter establishes only the array
    /// slot, while this proof establishes the object and its data fields in
    /// that slot.
    pub(in crate::analyzer::js_ts::semantic) fn established_array_element_object(
        &self,
        access: Node<'tree>,
        object: Node<'tree>,
    ) -> bool {
        let Some(array) = object.child_by_field_name("object") else {
            return false;
        };
        let Some(index_node) = object.child_by_field_name("index") else {
            return false;
        };
        let Some(index) = constant_array_index(self.prepared.source(), index_node) else {
            return false;
        };
        if !self.established_array_base(access, array, index_node) {
            return false;
        }
        let Some(name) = node_text(self.prepared.source(), array) else {
            return false;
        };
        let Some(value) = self.local_at(name, array.start_byte()) else {
            return false;
        };
        let Some(array_local) = self.array_locals.get(&value) else {
            return false;
        };
        self.array_element_fields
            .get(&array_local.root)
            .is_some_and(|elements| elements.contains_key(&index))
    }

    /// Resolve a field on a proven array-literal element to the corresponding
    /// object-literal key. A missing key remains unresolved and therefore
    /// retains the ordinary identity gap.
    pub(in crate::analyzer::js_ts::semantic) fn array_element_member_locator(
        &self,
        access: Node<'tree>,
        object: Node<'tree>,
        property: Node<'tree>,
    ) -> Option<SemanticLocator> {
        if !self.established_array_element_object(access, object) {
            return None;
        }
        let array = object.child_by_field_name("object")?;
        let index_node = object.child_by_field_name("index")?;
        let index = constant_array_index(self.prepared.source(), index_node)?;
        let name = node_text(self.prepared.source(), array)?;
        let value = self.local_at(name, array.start_byte())?;
        let array_local = self.array_locals.get(&value)?;
        let field = stable_member_key(self.prepared.source(), property)?;
        self.array_element_fields
            .get(&array_local.root)?
            .get(&index)?
            .get(&field)
            .cloned()
    }

    pub(in crate::analyzer::js_ts::semantic) fn plain_object_member_locator(
        &mut self,
        object: Node<'tree>,
        property: Node<'tree>,
    ) -> Result<SemanticLocator, TsLoweringError> {
        let Some(name) = node_text(self.prepared.source(), object) else {
            return self.memory_member_locator(property);
        };
        let Some(value) = self.local_at(name, object.start_byte()) else {
            return self.memory_member_locator(property);
        };
        let Some(plain) = self.plain_object_locals.get(&value) else {
            return self.memory_member_locator(property);
        };
        let Some(field) = stable_member_key(self.prepared.source(), property) else {
            return self.memory_member_locator(property);
        };
        if let Some(locator) = self
            .plain_object_fields
            .get(&plain.root)
            .and_then(|fields| fields.get(&field))
        {
            return Ok(locator.clone());
        }
        let locator = self.memory_member_locator(property)?;
        self.plain_object_fields
            .entry(plain.root)
            .or_default()
            .insert(field, locator.clone());
        Ok(locator)
    }

    pub(in crate::analyzer::js_ts::semantic) fn object_entries_iteration(
        &self,
        call: Node<'tree>,
    ) -> Option<EntryIteration> {
        if call.kind() != "call_expression"
            || call.child_by_field_name("optional_chain").is_some()
            || has_child_kind(call, "optional_chain")
        {
            return None;
        }
        let statement = call.parent()?;
        if simple_for_of_binding(statement).is_none()
            || statement
                .child_by_field_name("right")
                .is_none_or(|right| right.id() != call.id())
        {
            return None;
        }
        let function = call.child_by_field_name("function")?;
        let receiver = static_member_receiver(function, self.prepared.source())?;
        if receiver.root.kind() != "identifier"
            || node_text(self.prepared.source(), receiver.root) != Some("Object")
            || receiver.members.len() != 1
            || node_text(self.prepared.source(), receiver.members[0]) != Some("entries")
            || self
                .lexical_bindings
                .is_bound_at("Object", receiver.root.start_byte())
        {
            return None;
        }
        let arguments = call.child_by_field_name("arguments")?;
        let arguments = named_children(arguments);
        let [argument] = arguments.as_slice() else {
            return None;
        };
        if argument.kind() != "identifier" {
            return None;
        }
        let name = node_text(self.prepared.source(), *argument)?;
        let value = self.local_at(name, argument.start_byte())?;
        let plain = self.plain_object_locals.get(&value)?;
        if !self.established_plain_object_base(call, *argument) {
            return None;
        }
        let mut fields = self
            .plain_object_fields
            .get(&plain.root)?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        fields.sort_unstable();
        (!fields.is_empty()).then_some(EntryIteration {
            receiver: plain.root,
            fields,
        })
    }

    pub(in crate::analyzer::js_ts::semantic) fn local_at(
        &self,
        name: &str,
        byte: usize,
    ) -> Option<ValueId> {
        self.local_binding_at(name, byte)
            .map(|binding| binding.value)
    }

    pub(in crate::analyzer::js_ts::semantic) fn local_binding_at(
        &self,
        name: &str,
        byte: usize,
    ) -> Option<&LocalBinding> {
        if decoded_identifier(name).is_none()
            || self
                .lexical_bindings
                .may_have_undecodable_binding_at(name, byte)
        {
            return None;
        }
        let scope = self.lexical_bindings.binding_scope_at(name, byte)?;
        let key = decoded_identifier(name)?;
        self.locals
            .get(key.as_ref())?
            .iter()
            .find(|binding| binding.scope == scope)
    }

    pub(in crate::analyzer::js_ts::semantic) fn stable_binding_value(
        &self,
        binding: &Range,
    ) -> Option<ValueId> {
        self.locals
            .values()
            .flatten()
            .find(|local| local.binding == *binding)
            .map(|local| local.value)
            .or_else(|| self.captured_bindings.get(binding).copied())
            .or_else(|| {
                // The inventory admits a parameter capture only for a simple
                // formal of this procedure, which owns its name here.
                let name = self
                    .prepared
                    .source()
                    .get(binding.start_byte..binding.end_byte)?;
                self.parameters
                    .get(decoded_identifier(name)?.as_ref())
                    .copied()
            })
    }

    fn captured_binding_at(&self, name: &str, byte: usize) -> Option<ValueId> {
        let bindings = self
            .lexical_bindings
            .binding_identifier_ranges_at(name, byte);
        (bindings.len() == 1)
            .then(|| self.captured_bindings.get(&bindings[0]).copied())
            .flatten()
    }

    /// Resolve a use through its active lexical binding, never by spelling alone.
    pub(in crate::analyzer::js_ts::semantic) fn lexical_value_at(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        name: &str,
        byte: usize,
    ) -> Result<LexicalValue, TsLoweringError> {
        if self
            .lexical_bindings
            .may_have_undecodable_binding_at(name, byte)
        {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::LocalFlow,
                SemanticGapKind::Unknown,
                "undecodable lexical binding or reference",
            )?;
            return Ok(LexicalValue::Unlowered);
        }
        let Some(key) = decoded_identifier(name) else {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::LocalFlow,
                SemanticGapKind::Unknown,
                "undecodable lexical identifier spelling",
            )?;
            return Ok(LexicalValue::Unlowered);
        };
        if let Some(value) = self.local_at(name, byte) {
            return Ok(LexicalValue::Resolved(value, ValueFlowKind::Local));
        }
        let ranges = self
            .lexical_bindings
            .binding_identifier_ranges_at(name, byte);
        if !ranges.is_empty()
            && self.formal_range.is_some_and(|(start, end)| {
                ranges
                    .iter()
                    .any(|range| start <= range.start_byte && range.end_byte <= end)
            })
            && let Some(value) = self.parameters.get(key.as_ref()).copied()
        {
            let kind = if self.formal_binders.contains(&value) {
                ValueFlowKind::Local
            } else {
                ValueFlowKind::Parameter
            };
            return Ok(LexicalValue::Resolved(value, kind));
        }
        if let Some(value) = self.captured_binding_at(name, byte) {
            return Ok(LexicalValue::Resolved(value, ValueFlowKind::Local));
        }
        if self.parameters.contains_key(key.as_ref())
            && self.lexical_bindings.binding_scope_at(name, byte).is_some()
            && !self.lexical_bindings.is_program_binding_at(
                name,
                byte,
                self.prepared.tree().root_node(),
            )
            && !matches!(
                self.imports.binding_at(name, byte),
                brokk_bifrost_js_ts::syntax::JsTsImportBindingResolution::Exact(_)
            )
        {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::LocalFlow,
                SemanticGapKind::Unknown,
                &format!("unlowered lexical binding `{name}` has no local value"),
            )?;
            return Ok(LexicalValue::Unlowered);
        }
        Ok(LexicalValue::Absent)
    }

    pub(in crate::analyzer::js_ts::semantic) fn emit_procedure_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        spec: &ProcedureSpec<'tree>,
    ) -> Result<(), TsLoweringError> {
        let callable = spec.callable;
        self.formal_range = callable
            .child_by_field_name("parameters")
            .or_else(|| callable.child_by_field_name("parameter"))
            .map(|node| (node.start_byte(), node.end_byte()));
        if self.session.cancellation().is_cancelled() {
            return Err(TsLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let slots = if spec.kind == ProcedureKind::Initializer {
            Some(Vec::new())
        } else {
            formal_parameter_slots_for_owner_with_nodes(
                self.prepared.dialect().language(),
                callable,
                self.prepared.source(),
            )
        };
        if self.session.cancellation().is_cancelled() {
            return Err(TsLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let parameter_slots = match slots {
            Some(slots) => slots,
            None => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Procedure,
                    SemanticCapability::ParameterFlow,
                    SemanticGapKind::Unknown,
                    "JavaScript/TypeScript callable formal parameter layout is unavailable",
                )?;
                Vec::new()
            }
        };
        let mut ordinal = 0_u32;
        for (slot, node) in parameter_slots {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            let metadata = if self.prepared.dialect().language() == Language::TypeScript {
                self.parameter_mapping(builder, node)?
            } else {
                self.value_mapping(builder, node)?
            };
            let parameter_name = slot.unique_name().map(Box::<str>::from);
            let passing_mode = slot.passing_mode;
            let receiver_slot = slot.receiver || slot.names.iter().any(|name| name == "this");
            if receiver_slot {
                let receiver = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Receiver {
                        dispatch: true,
                        mode: Default::default(),
                    },
                )?;
                self.receiver = Some(receiver);
            } else {
                let parameter = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Parameter {
                        ordinal,
                        multiplicity: formal_multiplicity(slot.variadic),
                        name: parameter_name,
                        passing_mode,
                    },
                )?;
                let pattern = match node.kind() {
                    "required_parameter" | "optional_parameter" => {
                        node.child_by_field_name("pattern")
                    }
                    "assignment_pattern" => node.child_by_field_name("left"),
                    _ => Some(node),
                }
                .filter(|pattern| matches!(pattern.kind(), "object_pattern" | "array_pattern"));
                if let Some(pattern) = pattern.filter(|_| slot.variadic.is_none()) {
                    self.formal_patterns
                        .insert(node.id(), (pattern, Some(parameter)));
                    for name in pattern_binder_identifiers(pattern) {
                        let Some(text) = node_text(self.prepared.source(), name) else {
                            continue;
                        };
                        let Some(key) = decoded_identifier(text) else {
                            self.add_gap(
                                builder,
                                entry,
                                SemanticGapSubject::Procedure,
                                SemanticCapability::ParameterFlow,
                                SemanticGapKind::Unknown,
                                "undecodable formal binding",
                            )?;
                            continue;
                        };
                        let scope = self
                            .lexical_bindings
                            .binding_scope_for_binder(name)
                            .ok_or_else(|| {
                                TsLoweringError::Invalid(format!(
                                    "formal binding `{text}` has no lexical environment"
                                ))
                            })?;
                        let binding = self
                            .lexical_bindings
                            .binding_identifier_ranges_for_binder(text, name)
                            .into_iter()
                            .find(|range| {
                                range.start_byte == name.start_byte()
                                    && range.end_byte == name.end_byte()
                            })
                            .ok_or_else(|| {
                                TsLoweringError::Invalid(format!(
                                    "formal binding `{text}` has no declaration identity"
                                ))
                            })?;
                        let metadata = self.value_mapping(builder, name)?;
                        let binder = self.session.add_value_with_metadata(
                            builder,
                            metadata,
                            SemanticValueKind::Local,
                        )?;
                        self.locals
                            .entry(key.clone().into_owned().into_boxed_str())
                            .or_default()
                            .push(LocalBinding {
                                binding,
                                scope,
                                value: binder,
                            });
                        self.formal_binders.insert(binder);
                        self.parameters
                            .insert(key.into_owned().into_boxed_str(), binder);
                    }
                } else {
                    for name in slot.names {
                        if let Some(key) = decoded_identifier(&name) {
                            self.parameters
                                .insert(key.into_owned().into_boxed_str(), parameter);
                        } else {
                            self.add_gap(
                                builder,
                                entry,
                                SemanticGapSubject::Procedure,
                                SemanticCapability::ParameterFlow,
                                SemanticGapKind::Unknown,
                                "undecodable formal binding",
                            )?;
                        }
                    }
                }
                ordinal = ordinal
                    .checked_add(1)
                    .ok_or_else(|| TsLoweringError::Invalid("too many formal parameters".into()))?;
            }
        }

        if self.receiver.is_none() && spec.owns_receiver {
            let metadata = self.value_mapping(builder, callable)?;
            self.receiver = Some(self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Receiver {
                    dispatch: true,
                    mode: Default::default(),
                },
            )?);
        }
        Ok(())
    }

    pub(in crate::analyzer::js_ts::semantic) fn expression_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        kind: SemanticValueKind,
    ) -> Result<ValueId, TsLoweringError> {
        if let Some(value) = self.expression_values.get(&node.id()) {
            return Ok(*value);
        }
        let kind = if super::control::js_ts_operator_result_is_data_free(node) {
            let name = match self.prepared.dialect().language() {
                Language::JavaScript => JAVASCRIPT_BOOLEAN_OPERATOR_RESULT,
                Language::TypeScript => TYPESCRIPT_BOOLEAN_OPERATOR_RESULT,
                _ => unreachable!("JS/TS lowering requires a JavaScript or TypeScript dialect"),
            };
            SemanticValueKind::LanguageDefined(name.into())
        } else {
            kind
        };
        let metadata = self.value_mapping(builder, node)?;
        let value = self.session.insert_cached_value_with_metadata(
            builder,
            &mut self.expression_values,
            node.id(),
            metadata,
            kind,
        )?;
        Ok(value)
    }

    /// Whether `node` is an `undefined` token that names a lexically bound
    /// `undefined` binding (a formal, local or catch parameter spelled
    /// `undefined`, #17176) rather than the unwritable global constant.
    pub(in crate::analyzer::js_ts::semantic) fn is_bound_undefined(
        &self,
        node: Node<'tree>,
    ) -> bool {
        is_js_ts_binding_name_kind(node.kind())
            && node_text(self.prepared.source(), node)
                .and_then(decoded_identifier)
                .is_some_and(|name| name == "undefined")
            && self
                .lexical_bindings
                .is_bound_at("undefined", node.start_byte())
    }

    /// The value of one expression node, minted with the kind its syntax
    /// fixes. Every lowering path that reaches the node agrees on that kind.
    pub(in crate::analyzer::js_ts::semantic) fn node_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<ValueId, TsLoweringError> {
        let kind = expression_value_kind(self.prepared.source(), node);
        // A lexically bound `undefined` denotes that binding's current value,
        // not the global constant.
        let kind = if self.is_bound_undefined(node) {
            SemanticValueKind::Temporary
        } else if is_unbound_global_undefined(self.prepared.source(), node, self.lexical_bindings) {
            SemanticValueKind::Constant
        } else {
            kind
        };
        self.expression_value(builder, node, kind)
    }

    /// Give each structurally constant numeric array index its own
    /// source-mapped unsigned integer value so distinct occurrences remain
    /// individually selectable while sharing canonical heap identity via
    /// `constant_index`. Dynamic, string, and noncanonical numeric expressions
    /// retain their ordinary expression values so their access paths stay
    /// incomplete.
    pub(in crate::analyzer::js_ts::semantic) fn index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<ValueId, TsLoweringError> {
        let Some(index) = constant_array_index(self.prepared.source(), node) else {
            return self.node_value(builder, node);
        };
        self.expression_value(
            builder,
            node,
            SemanticValueKind::UnsignedInteger(u128::from(index)),
        )
    }

    pub(in crate::analyzer::js_ts::semantic) fn is_module_const_read(
        &self,
        node: Node<'tree>,
    ) -> bool {
        !self.module_body
            && !self.module_binding_is_unstable
            && self.module_const_reads.contains(&node.id())
    }

    pub(in crate::analyzer::js_ts::semantic) fn emit_lexical_input_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        target: ValueId,
    ) -> Result<(), TsLoweringError> {
        let source = if self.is_module_const_read(node) {
            let metadata = self.value_mapping(builder, node)?;
            let value = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Constant,
            )?;
            Some((value, ValueFlowKind::Local))
        } else if node.kind() == "this" {
            self.captured_receiver
                .map(|source| (source, ValueFlowKind::Local))
                .or_else(|| {
                    self.receiver
                        .map(|source| (source, ValueFlowKind::Receiver))
                })
        } else if is_js_ts_binding_name_kind(node.kind())
            || node.kind() == "shorthand_property_identifier"
        {
            if let Some(name) = node_text(self.prepared.source(), node) {
                match self.lexical_value_at(builder, point, name, node.start_byte())? {
                    LexicalValue::Resolved(value, kind) => Some((value, kind)),
                    LexicalValue::Unlowered | LexicalValue::Absent => None,
                }
            } else {
                None
            }
        } else {
            None
        };
        let escaped_unknown = self.parentless
            && inventory::has_unindexed_identifier_escape(self.prepared.source(), node);
        if escaped_unknown
            || (self.module_body
                && source.is_none()
                && matches!(node.kind(), "identifier" | "shorthand_property_identifier")
                && !self.reads_namespace_import(node)
                && !self.is_exact_module_call_read(node))
            || (self.module_read_occurrences.contains(&node.id())
                && !self.is_module_const_read(node)
                && !self.reads_namespace_import(node)
                && !self.is_exact_module_call_read(node))
        {
            self.session.add_gap_with_impacts_and_discharge(
                builder,
                point,
                SemanticGapSubject::Value(target),
                SemanticCapability::LocalFlow,
                SemanticGapImpacts::NONE,
                SemanticGapKind::Unsupported,
                brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency,
                "module binding read has no modeled value",
            )?;
        }
        if source.is_none()
            && (matches!(node.kind(), "identifier" | "shorthand_property_identifier")
                || self.is_bound_undefined(node))
        {
            if self.exact_namespace_import_binding(node).is_some() {
                return self.emit_namespace_import_load(builder, node, point, target);
            }
            // Redeclarations of one `var` return several declaration ranges for
            // the same variable; one flow and one gap per read are enough.
            let omitted_input = node_text(self.prepared.source(), node).and_then(|name| {
                self.lexical_bindings
                    .binding_identifier_ranges_at(name, node.start_byte())
                    .into_iter()
                    .find_map(|binding| self.omitted_capture_inputs.get(&binding).copied())
            });
            if let Some(input) = omitted_input {
                let metadata = self.session.add_node_mapping(builder, node)?;
                self.session.append_effect_with_metadata(
                    builder,
                    point,
                    metadata,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source: input,
                        target,
                    },
                )?;
                self.add_gap(
                    builder,
                    point,
                    SemanticGapSubject::Value(target),
                    SemanticCapability::Captures,
                    SemanticGapKind::Unsupported,
                    "closure capture is mutable, relayed, ambiguous, or not initialized before callable creation",
                )?;
            }
        }
        if let Some((source, kind)) = source
            && source != target
        {
            // The read is spelled by the identifier occurrence itself. `point`
            // is whatever entry the enclosing evaluation scheduled this
            // expression at -- for a `return` argument that is the statement
            // point -- so the event carries its own identifier-anchored
            // mapping instead of inheriting the point's (#2014).
            let metadata = self.session.add_node_mapping(builder, node)?;
            self.session.append_effect_with_metadata(
                builder,
                point,
                metadata,
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                },
            )?;
        }
        Ok(())
    }

    /// Only the specific use for which the resolver has a callable/import
    /// proof is exempt. A first-class use remains a value read.
    pub(super) fn is_exact_module_call_read(&self, node: Node<'tree>) -> bool {
        // Escaped names, direct eval and with may write a module binding
        // without a reassignment the lexical index can recognize.
        if self.module_binding_is_unstable {
            return false;
        }
        let source = self.prepared.source();
        let root = self.prepared.tree().root_node();
        let Some(name) = node_text(source, node) else {
            return false;
        };
        if (is_call_callee(node)
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "new_expression"))
            || crate::analyzer::usages::get_definition::js_ts::wrapped_call_callee(node).is_some()
        {
            let ranges = self
                .lexical_bindings
                .binding_identifier_ranges_at(name, node.start_byte());
            let exact = ranges.len() == 1
                && self
                    .lexical_bindings
                    .is_program_binding_at(name, node.start_byte(), root)
                && !self
                    .lexical_bindings
                    .is_program_binding_reassigned(name, root);
            // These bindings have the declared or imported callable value. The
            // call resolver separately reports an unresolved target.
            if exact
                && let Some(binder) =
                    root.named_descendant_for_byte_range(ranges[0].start_byte, ranges[0].end_byte)
                && binder.parent().is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "function_declaration"
                            | "generator_function_declaration"
                            | "class_declaration"
                    ) && parent
                        .child_by_field_name("name")
                        .is_some_and(|name| name.id() == binder.id())
                })
            {
                return true;
            }
            if exact
                && matches!(self.imports.binding_at(name, node.start_byte()),
                brokk_bifrost_js_ts::syntax::JsTsImportBindingResolution::Exact(binding)
                    if binding.is_static && matches!(binding.binding.kind,
                        brokk_bifrost_core::analyzer::usages::model::ImportKind::Named | brokk_bifrost_core::analyzer::usages::model::ImportKind::Default))
            {
                return true;
            }
            let site =
                brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite {
                    path: String::new(),
                    text: name.to_owned(),
                    range: brokk_bifrost_core::analyzer::usages::reference_site::node_range(node),
                    focus_start_byte: node.start_byte(),
                    focus_end_byte: node.end_byte(),
                };
            return self.exact_import_origin_is_unshadowed(node)
                && crate::analyzer::usages::get_definition::js_ts::exact_direct_named_import_call_with_index(
                    source,
                    self.prepared.tree(),
                    &site,
                    self.imports,
                    self.lexical_bindings,
                )
                .is_some();
        }
        let Some(mut chain) = node
            .parent()
            .filter(|parent| matches!(parent.kind(), "member_expression" | "subscript_expression"))
        else {
            return false;
        };
        while let Some(parent) = chain.parent().filter(|parent| {
            matches!(parent.kind(), "member_expression" | "subscript_expression")
                && parent
                    .child_by_field_name("object")
                    .is_some_and(|object| object.id() == chain.id())
        }) {
            chain = parent;
        }
        if !chain.parent().is_some_and(|parent| {
            parent.kind() == "call_expression"
                && parent
                    .child_by_field_name("function")
                    .is_some_and(|function| function.id() == chain.id())
        }) {
            return false;
        }
        // The declared/imported receiver value is known at this use. The call
        // resolver separately accounts for whether its member target is known.
        if chain.kind() != "member_expression"
            || chain
                .child_by_field_name("object")
                .is_none_or(|object| object.id() != node.id())
            || chain
                .child_by_field_name("property")
                .is_none_or(|property| property.kind() != "property_identifier")
        {
            return false;
        }
        let ranges = self
            .lexical_bindings
            .binding_identifier_ranges_at(name, node.start_byte());
        if ranges.len() != 1
            || !self
                .lexical_bindings
                .is_program_binding_at(name, node.start_byte(), root)
            || self
                .lexical_bindings
                .is_program_binding_reassigned(name, root)
            || self.unsafe_receiver_bindings.contains(&ranges[0])
            || self.unsafe_receiver_names.contains(name)
        {
            return false;
        }
        if let Some(binder) =
            root.named_descendant_for_byte_range(ranges[0].start_byte, ranges[0].end_byte)
            && binder.parent().is_some_and(|parent| {
                matches!(
                    parent.kind(),
                    "function_declaration" | "generator_function_declaration" | "class_declaration"
                ) && parent
                    .child_by_field_name("name")
                    .is_some_and(|declared| declared.id() == binder.id())
            })
        {
            return true;
        }
        if matches!(self.imports.binding_at(name, node.start_byte()),
            brokk_bifrost_js_ts::syntax::JsTsImportBindingResolution::Exact(binding)
                if binding.is_static && binding.binding.kind == brokk_bifrost_core::analyzer::usages::model::ImportKind::Named)
        {
            return true;
        }
        let brokk_bifrost_js_ts::access_chain::JsTsImportedMemberChainResolution::Exact(chain) =
            brokk_bifrost_js_ts::access_chain::resolve_import_member_chain(chain, source)
        else {
            return false;
        };
        if chain.root.id() != node.id() {
            return false;
        }
        if !self.exact_import_origin_is_unshadowed(node) {
            return false;
        }
        let Some(binding) = brokk_bifrost_js_ts::syntax::exact_import_event_at(
            self.prepared.tree().root_node(),
            self.prepared.source(),
            self.imports,
            node,
        ) else {
            return false;
        };
        // The mutation scan covers namespace, default and CommonJS receivers,
        // but not named imports used as objects.
        if !matches!(
            binding.binding.kind,
            brokk_bifrost_core::analyzer::usages::model::ImportKind::Namespace
                | brokk_bifrost_core::analyzer::usages::model::ImportKind::Default
                | brokk_bifrost_core::analyzer::usages::model::ImportKind::CommonJsRequire
        ) {
            return false;
        }
        let Some(member) = chain.members.first() else {
            return false;
        };
        let Some(module) =
            brokk_bifrost_js_ts::imports::js_ts_module_identity(&binding.binding.module_specifier)
        else {
            return false;
        };
        self.module_member_writes
            .writes(
                root,
                source,
                module.specifier,
                self.lexical_bindings,
                self.imports,
            )
            .mutation_at(&member.name, root, node.start_byte())
            .is_none()
    }

    fn exact_import_origin_is_unshadowed(&self, node: Node<'tree>) -> bool {
        let Some(binding) = brokk_bifrost_js_ts::syntax::exact_import_event_at(
            self.prepared.tree().root_node(),
            self.prepared.source(),
            self.imports,
            node,
        ) else {
            return false;
        };
        if binding.is_static {
            return !self.require_unbound_write
                || !brokk_bifrost_js_ts::syntax::is_import_require_event(
                    self.prepared.tree().root_node(),
                    binding,
                );
        }
        let Some(range) = binding.provenance.initializer_range else {
            return false;
        };
        let Some(initializer) = self
            .prepared
            .tree()
            .root_node()
            .named_descendant_for_byte_range(range.start_byte, range.end_byte)
        else {
            return false;
        };
        if brokk_bifrost_js_ts::imports::require_call_module_specifier(
            initializer,
            self.prepared.source(),
        )
        .is_none()
        {
            return false;
        }
        let Some(callee) = initializer.child_by_field_name("function") else {
            return false;
        };
        !self.require_unbound_write
            && !self
                .lexical_bindings
                .is_bound_at("require", callee.start_byte())
            && brokk_bifrost_js_ts::syntax::exact_commonjs_import_event(
                self.prepared.tree().root_node(),
                self.prepared.source(),
                self.lexical_bindings,
                binding,
                node,
            )
    }

    /// Whether `node` reads an exact static namespace import binding.
    ///
    /// Such a read is the one module-scope binding with a real producer
    /// (`emit_namespace_import_load`), so a module read of it needs no
    /// StaticMemory gap. Any shadowed, reassigned, ambiguous or unresolved name
    /// answers false and keeps its ordinary lowering. #17244
    fn reads_namespace_import(&self, node: Node<'tree>) -> bool {
        !self.has_escaped_identifier && self.exact_namespace_import_binding(node).is_some()
    }

    fn exact_namespace_import_binding(
        &self,
        node: Node<'tree>,
    ) -> Option<&brokk_bifrost_js_ts::syntax::JsTsImportBinding> {
        let name = node_text(self.prepared.source(), node)?;
        let brokk_bifrost_js_ts::syntax::JsTsImportBindingResolution::Exact(binding) =
            self.imports.binding_at(name, node.start_byte())
        else {
            return None;
        };
        (binding.is_static
            && binding.binding.kind
                == brokk_bifrost_core::analyzer::usages::model::ImportKind::Namespace)
            .then_some(binding)
    }

    /// Load the module namespace object when the identifier `node` reads a
    /// namespace import binding (`import * as ns`).
    ///
    /// The binding is an immutable module-scope binding, so every read of it
    /// loads the same static storage, identified by the import binder. Field
    /// accesses on the namespace then share a structured root. Only an exact
    /// resolution through the import binder qualifies: a shadowed, reassigned,
    /// ambiguous or unresolved name keeps its producer-less value.
    fn emit_namespace_import_load(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        target: ValueId,
    ) -> Result<(), TsLoweringError> {
        let Some(binding) = self.exact_namespace_import_binding(node) else {
            return Ok(());
        };
        let declaration = binding.provenance.declaration_range;
        let location = if let Some(location) = self.namespace_import_locations.get(&declaration) {
            *location
        } else {
            let binder = self
                .prepared
                .tree()
                .root_node()
                .named_descendant_for_byte_range(declaration.start_byte, declaration.end_byte)
                .filter(|binder| {
                    binder.start_byte() == declaration.start_byte
                        && binder.end_byte() == declaration.end_byte
                })
                .expect("an exact import binding retains its binder node");
            let anchor = source_anchor(binder, 0).map_err(TsLoweringError::Invalid)?;
            let member = self.session.locator().memory_location_at(anchor);
            let location = self.session.add_memory_location(
                builder,
                point,
                MemoryLocationKind::Static { member },
            )?;
            self.namespace_import_locations
                .insert(declaration, location);
            location
        };
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Static,
                location,
                result: target,
            },
        )
    }

    pub(in crate::analyzer::js_ts::semantic) fn resolution_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callee: ValueId,
        call_site: CallSiteId,
        resolution: &CallableTargetResolution,
    ) -> Result<(), TsLoweringError> {
        self.session.add_callable_resolution_gaps(
            builder,
            point,
            callee,
            call_site,
            resolution,
            "callable target requires whole-program dispatch refinement",
            "call target requires whole-program dispatch refinement",
        )
    }

    pub(in crate::analyzer::js_ts::semantic) fn point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        effects: Vec<SemanticEffect>,
    ) -> Result<ProgramPointId, TsLoweringError> {
        let metadata = self.mapping(builder, node)?;
        self.session.add_point(builder, metadata, effects)
    }

    pub(in crate::analyzer::js_ts::semantic) fn mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<PointMetadata, TsLoweringError> {
        self.session.add_node_mapping(builder, node)
    }

    pub(in crate::analyzer::js_ts::semantic) fn value_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<PointMetadata, TsLoweringError> {
        let anchor = source_anchor(node, 0).map_err(TsLoweringError::Invalid)?;
        let ast_identity = self.value_structural_identity(node);
        self.session.add_mapping_with_ast_identity(
            builder,
            anchor,
            SourceMappingKind::Exact,
            ast_identity,
        )
    }

    /// The structural fact that represents this value's own source
    /// occurrence. Almost every admitted node is its own fact. A normalized
    /// runtime keyed access is the exception: a subscript expression has no
    /// subscript fact, so its load is represented by the base of its access
    /// chain. Publishing that seed identity here keeps the identity on the
    /// load itself, where local initialization preserves it, instead of
    /// requiring the consumer to re-derive it from the container occurrence.
    fn value_structural_identity(&self, node: Node<'tree>) -> Option<StructuralNodeIdentity> {
        let index = self.structural_node_index?;
        index.identity(node).or_else(|| {
            brokk_bifrost_js_ts::syntax::runtime_keyed_access_seed(
                node,
                self.lexical_bindings,
                self.prepared.source(),
            )
            .and_then(|seed| index.identity(seed))
        })
    }

    fn parameter_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<PointMetadata, TsLoweringError> {
        let anchor = source_anchor(node, 0).map_err(TsLoweringError::Invalid)?;
        let ast_identity = self
            .structural_node_index
            .and_then(|index| index.identity(node));
        self.session.add_mapping_with_ast_identity(
            builder,
            anchor,
            SourceMappingKind::Exact,
            ast_identity,
        )
    }

    pub(in crate::analyzer::js_ts::semantic) fn memory_member_locator(
        &self,
        node: Node<'tree>,
    ) -> Result<SemanticLocator, TsLoweringError> {
        let procedure = self.session.locator();
        let anchor = source_anchor(node, 0).map_err(TsLoweringError::Invalid)?;
        Ok(SemanticLocator::new(
            procedure.mount(),
            procedure.path().clone(),
            procedure.language(),
            procedure.declaration().clone(),
            SemanticRole::MemoryLocation,
            anchor,
        ))
    }

    pub(in crate::analyzer::js_ts::semantic) fn add_field_identity_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
    ) -> Result<(), TsLoweringError> {
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            point,
            SemanticGapSubject::MemoryLocation(location),
            SemanticCapability::FieldMemory,
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unknown,
            brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::RuntimeReadBehavior,
            "field occurrence is structured, but its declaration identity is not yet resolved",
        )?;
        Ok(())
    }

    pub(in crate::analyzer::js_ts::semantic) fn add_index_identity_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
    ) -> Result<(), TsLoweringError> {
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            point,
            SemanticGapSubject::MemoryLocation(location),
            SemanticCapability::IndexMemory,
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unknown,
            brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::RuntimeReadBehavior,
            "array index is structured, but its allocation or constant index identity is not proven",
        )?;
        Ok(())
    }

    pub(in crate::analyzer::js_ts::semantic) fn metadata(
        &self,
        point: ProgramPointId,
    ) -> Result<PointMetadata, TsLoweringError> {
        self.session.metadata(point)
    }

    pub(in crate::analyzer::js_ts::semantic) fn value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: SemanticValueKind,
    ) -> Result<ValueId, TsLoweringError> {
        self.session.add_value(builder, point, kind)
    }

    pub(in crate::analyzer::js_ts::semantic) fn append_effect(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        effect: SemanticEffect,
    ) -> Result<(), TsLoweringError> {
        self.session.append_effect(builder, point, effect)
    }

    pub(in crate::analyzer::js_ts::semantic) fn add_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        kind: SemanticGapKind,
        detail: &str,
    ) -> Result<(), TsLoweringError> {
        self.session
            .add_gap(builder, point, subject, capability, kind, detail)?;
        Ok(())
    }
}

/// Whether this identifier occurrence is a whole value handed to a call: a
/// direct element of a call's or a `new` expression's argument list.
///
/// Such an occurrence reads the allocation as a whole and names no member of
/// it, so it needs no member identity and must not open a member-resolution
/// gap on the accesses that already ran. A spread element (`f(...values)`), a
/// callee position, and every other shape are deliberately absent: they are
/// not plain whole-value reads, so they keep invalidating the root.
fn is_whole_value_call_argument(node: Node<'_>) -> bool {
    let Some(arguments) = node.parent() else {
        return false;
    };
    if arguments.kind() != "arguments" {
        return false;
    }
    if !named_children(arguments)
        .into_iter()
        .any(|argument| argument.id() == node.id())
    {
        return false;
    }
    arguments
        .parent()
        .is_some_and(|call| matches!(call.kind(), "call_expression" | "new_expression"))
}

/// Whether `node` executes at most once for each execution of the declarator
/// that established `declaration_parent`'s allocation, so byte order between
/// this node and an access under the same declaration is execution order.
///
/// A repetition construct between the two is what breaks that: a consumption
/// inside a loop the declarator sits outside of can run before a textually
/// earlier access on the loop's next iteration.
fn executes_once_within(node: Node<'_>, declaration_parent: usize) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.id() == declaration_parent {
            return true;
        }
        if matches!(
            parent.kind(),
            "for_statement" | "for_in_statement" | "while_statement" | "do_statement"
        ) {
            return false;
        }
        current = parent;
    }
    false
}

/// Whether this identifier occurrence is the object of a member access that
/// preserves the plain-object guarantee: not a `__proto__` access (a
/// non-computed `__proto__` store replaces the prototype), and not the callee
/// of a call (the receiver escapes into the called procedure).
pub(in crate::analyzer::js_ts::semantic) fn plain_member_base_use(
    source: &str,
    node: Node<'_>,
) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "member_expression" {
        return false;
    }
    if parent
        .child_by_field_name("object")
        .is_none_or(|object| object.id() != node.id())
    {
        return false;
    }
    let property_is_plain = parent
        .child_by_field_name("property")
        .and_then(|property| node_text(source, property))
        .is_some_and(|text| text != "__proto__");
    if !property_is_plain {
        return false;
    }
    if let Some(grandparent) = parent.parent()
        && matches!(grandparent.kind(), "call_expression" | "new_expression")
        && grandparent
            .child_by_field_name("function")
            .is_some_and(|function| function.id() == parent.id())
    {
        return false;
    }
    true
}

fn is_direct_throw_value(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "throw_statement" {
        return false;
    }
    parent
        .child_by_field_name("argument")
        .map(|argument| argument.id() == node.id())
        .unwrap_or_else(|| {
            first_named_child(parent).is_some_and(|argument| argument.id() == node.id())
        })
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    pub(in crate::analyzer::js_ts::semantic) fn is_proven_error_constructor(
        &self,
        initializer: Node<'tree>,
    ) -> bool {
        if initializer.kind() != "new_expression" {
            return false;
        }
        let Some(constructor) = initializer.child_by_field_name("constructor") else {
            return false;
        };
        constructor.kind() == "identifier"
            && node_text(self.prepared.source(), constructor) == Some("Error")
            && !self
                .lexical_bindings
                .is_bound_at("Error", constructor.start_byte())
    }

    pub(in crate::analyzer::js_ts::semantic) fn is_statically_nothrow_error_constructor(
        &self,
        initializer: Node<'tree>,
    ) -> bool {
        let Some(arguments) = initializer.child_by_field_name("arguments") else {
            return true;
        };
        named_children(arguments).into_iter().all(|argument| {
            matches!(
                argument.kind(),
                "string" | "number" | "true" | "false" | "null" | "regex"
            )
        })
    }
}

pub(in crate::analyzer::js_ts::semantic) fn stable_member_key(
    source: &str,
    node: Node<'_>,
) -> Option<Box<str>> {
    match node.kind() {
        "shorthand_property_identifier" => {
            let text = node_text(source, node)?;
            Some(format!("property_identifier:{text}").into_boxed_str())
        }
        "property_identifier" | "private_property_identifier" => {
            let text = node_text(source, node)?;
            Some(format!("{}:{text}", node.kind()).into_boxed_str())
        }
        "number" => constant_array_index(source, node)
            .map(|index| format!("number:{index}").into_boxed_str()),
        _ => None,
    }
}

/// The only array index syntax this lowering can prove to be a stable
/// property identity: a leaf ECMAScript integer index token decoded by
/// [`brokk_bifrost_js_ts::syntax::static_runtime_index`]. Legacy octal
/// spellings with nonzero digits (such as `010`) and values outside the
/// ECMAScript array-index range fail closed as `None`, while unambiguous
/// spellings such as `0`, `00`, `1`, `0o10`, and `0x10` normalize to their
/// exact ECMAScript index.
pub(in crate::analyzer::js_ts::semantic) fn constant_array_index(
    source: &str,
    node: Node<'_>,
) -> Option<u64> {
    brokk_bifrost_js_ts::syntax::static_runtime_index(node, source).map(u64::from)
}

fn array_subscript_base_use(node: Node<'_>) -> Option<Node<'_>> {
    let parent = node.parent()?;
    (parent.kind() == "subscript_expression")
        .then(|| {
            parent
                .child_by_field_name("object")
                .filter(|object| object.id() == node.id())
                .and_then(|_| parent.child_by_field_name("index"))
        })
        .flatten()
}

fn direct_array_element_member_use(subscript: Node<'_>) -> bool {
    subscript.parent().is_some_and(|parent| {
        parent.kind() == "member_expression"
            && parent
                .child_by_field_name("object")
                .is_some_and(|object| object.id() == subscript.id())
    })
}

fn array_alias_use(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    variable_declaration_alias_use(node)
}

fn variable_declaration_alias_use(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let parent = node.parent()?;
    if parent.kind() != "variable_declarator"
        || parent
            .child_by_field_name("value")
            .is_none_or(|value| value.id() != node.id())
    {
        return None;
    }
    let target = parent.child_by_field_name("name")?;
    (target.kind() == "identifier" && node.kind() == "identifier").then_some((target, node))
}

fn is_variable_binding_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "variable_declarator"
            && parent
                .child_by_field_name("name")
                .is_some_and(|name| name.id() == node.id())
    })
}

fn is_object_entries_argument(
    context: &LoweringContext<'_, '_>,
    node: Node<'_>,
    candidate_value: ValueId,
    fields_known: bool,
) -> bool {
    if !fields_known || node.kind() != "identifier" {
        return false;
    }
    let Some(arguments) = node.parent() else {
        return false;
    };
    let Some(call) = arguments.parent() else {
        return false;
    };
    if arguments.kind() != "arguments"
        || call.kind() != "call_expression"
        || call.child_by_field_name("optional_chain").is_some()
        || has_child_kind(call, "optional_chain")
        || named_children(arguments).as_slice() != [node]
    {
        return false;
    }
    let Some(statement) = call.parent() else {
        return false;
    };
    if simple_for_of_binding(statement).is_none()
        || statement
            .child_by_field_name("right")
            .is_none_or(|right| right.id() != call.id())
    {
        return false;
    }
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(receiver) = static_member_receiver(function, context.prepared.source()) else {
        return false;
    };
    receiver.root.kind() == "identifier"
        && node_text(context.prepared.source(), receiver.root) == Some("Object")
        && receiver.members.len() == 1
        && node_text(context.prepared.source(), receiver.members[0]) == Some("entries")
        && !context
            .lexical_bindings
            .is_bound_at("Object", receiver.root.start_byte())
        && context.local_at(
            node_text(context.prepared.source(), node).unwrap_or_default(),
            node.start_byte(),
        ) == Some(candidate_value)
}

pub(in crate::analyzer::js_ts::semantic) fn allocation_alias_use(
    node: Node<'_>,
) -> Option<(Node<'_>, Node<'_>)> {
    if let Some(alias) = variable_declaration_alias_use(node) {
        return Some(alias);
    }
    let parent = node.parent()?;
    let (target, value) = match parent.kind() {
        "assignment_expression"
            if parent
                .child_by_field_name("right")
                .is_some_and(|value| value.id() == node.id()) =>
        {
            (parent.child_by_field_name("left"), Some(node))
        }
        "assignment_expression"
            if parent
                .child_by_field_name("left")
                .is_some_and(|left| left.id() == node.id()) =>
        {
            (Some(node), parent.child_by_field_name("right"))
        }
        _ => (None, None),
    };
    let (Some(target), Some(value)) = (target, value) else {
        return None;
    };
    if target.kind() != "identifier" || value.kind() != "identifier" {
        return None;
    }
    Some((target, value))
}
