use brokk_bifrost_analysis::analyzer::semantic::lowering::schedule_sequential_work;

use crate::analyzer::js_ts::semantic::syntax::*;

use crate::analyzer::js_ts::semantic::values::LexicalValue;
use crate::analyzer::js_ts::semantic::values::{constant_array_index, stable_member_key};

use crate::analyzer::js_ts::semantic::*;

use crate::analyzer::semantic::SemanticGapImpact;

use brokk_bifrost_analysis::analyzer::semantic::SemanticGapImpacts;

#[allow(clippy::too_many_arguments)]
pub(in crate::analyzer::js_ts::semantic) fn lower_procedure<'tree, 'targets>(
    prepared: &'tree PreparedSyntaxTree,
    spec: &ProcedureSpec<'tree>,
    procedure_targets: &'targets HashMap<usize, NestedProcedureTarget>,
    callable_bindings: &'targets HashMap<Range, LexicalCallableTarget>,
    imports: &'targets JsTsImportBinder,
    lexical_bindings: &'targets JsTsLexicalBindingIndex,
    name_inventory: &'targets constants::NameInventory,
    require_unbound_write: bool,
    module_binding_is_unstable: bool,
    has_direct_eval: bool,
    has_with_statement: bool,
    has_escaped_identifier: bool,
    unsafe_receiver_bindings: &'targets std::collections::HashSet<Range>,
    unsafe_receiver_names: &'targets std::collections::HashSet<String>,
    module_member_writes: &'targets brokk_bifrost_js_ts::syntax::JsTsModuleMemberWriteMemo,
    structural_node_index: Option<&'targets StructuralNodeIndex>,
    capture_binding_expected: bool,
    budget: &SemanticBudget,
    cancellation: &'targets CancellationToken,
) -> Result<(ProcedureSemanticsParts, SemanticWork), TsLoweringError> {
    let mut parts = ProcedureSemanticsParts::new(
        spec.id,
        spec.locator.clone(),
        spec.kind,
        SourceMappingId::new(0),
        EvidenceId::new(0),
        spec.properties,
    );
    parts.lexical_parent = spec.lexical_parent;
    parts.properties = spec.properties;
    let ProcedureLoweringStart {
        mut builder,
        session,
        entry,
        normal_exit,
        exceptional_exit,
        function_scope,
    } = ProcedureLoweringSession::start(parts, budget, cancellation)?;
    let mut context = LoweringContext {
        prepared,
        imports,
        lexical_bindings,
        name_inventory,
        structural_node_index,
        session,
        expression_values: HashMap::default(),
        parameters: HashMap::default(),
        formal_patterns: HashMap::default(),
        formal_binders: HashSet::default(),
        formal_range: None,
        locals: HashMap::default(),
        receiver: None,
        captured_receiver: None,
        captured_bindings: HashMap::default(),
        omitted_capture_inputs: HashMap::default(),
        module_read_occurrences: if spec.lexical_parent.is_none() {
            spec.module_references
                .iter()
                .map(|reference| reference.reference.id())
                .collect()
        } else {
            HashSet::default()
        },
        module_const_reads: spec.module_const_reads.clone(),
        parentless: spec.lexical_parent.is_none() && spec.body.kind() != "program",
        module_body: spec.body.kind() == "program",
        module_member_writes,
        require_unbound_write,
        module_binding_is_unstable,
        has_direct_eval,
        has_with_statement,
        has_escaped_identifier,
        unsafe_receiver_bindings,
        unsafe_receiver_names,
        procedure_targets,
        callable_bindings,
        direct_eval_scope: spec.direct_eval_scope,
        abruptness: HashMap::default(),
        cleanups: Vec::new(),
        catch_binders: HashMap::default(),
        catch_binder_scopes: HashMap::default(),
        plain_object_locals: HashMap::default(),
        plain_object_fields: HashMap::default(),
        array_locals: HashMap::default(),
        array_element_fields: HashMap::default(),
        namespace_import_locations: HashMap::default(),
    };
    context.emit_procedure_inputs(&mut builder, entry, spec)?;
    context.emit_capture_inputs(&mut builder, entry, spec, capture_binding_expected)?;
    let var_copies = context.emit_local_bindings(&mut builder, entry, spec.body)?;
    context.emit_nested_rebind_gaps(&mut builder, entry, spec.body)?;
    if spec.dynamic_local_observation {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::LocalFlow,
            SemanticGapKind::Unsupported,
            "with or possible direct eval can observe or redirect a lexical local without a projected binding event",
        )?;
    }
    context.collect_plain_object_locals(&mut builder, spec.body)?;
    context.collect_array_locals(&mut builder, spec.body)?;
    if spec.properties.is_generator {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::GeneratorSuspension,
            SemanticGapKind::Unsupported,
            "generator suspension is not yet lowered",
        )?;
    }
    match spec.callable.kind() {
        "class_static_block" => {
            context.add_gap(
                &mut builder,
                entry,
                SemanticGapSubject::Procedure,
                SemanticCapability::DeferredExecution,
                SemanticGapKind::Unsupported,
                "class static block scheduling during class evaluation is not yet modeled",
            )?;
        }
        "field_definition" | "public_field_definition" => {
            context.add_gap(
                &mut builder,
                entry,
                SemanticGapSubject::Procedure,
                SemanticCapability::DeferredExecution,
                SemanticGapKind::Unsupported,
                "class field initializer scheduling during construction or class evaluation is not yet modeled",
            )?;
        }
        _ => {}
    }
    let body_entry = context.point(&mut builder, spec.body, Vec::new())?;
    let body_vars = if var_copies.is_empty() {
        body_entry
    } else {
        let body_vars = context.point(&mut builder, spec.body, Vec::new())?;
        for (target, parameter) in var_copies {
            context.append_effect(
                &mut builder,
                body_vars,
                SemanticEffect::Assignment {
                    target,
                    value: parameter,
                },
            )?;
            context.append_effect(
                &mut builder,
                body_vars,
                SemanticEffect::ValueFlow {
                    kind: if context.formal_binders.contains(&parameter) {
                        ValueFlowKind::Local
                    } else {
                        ValueFlowKind::Parameter
                    },
                    source: parameter,
                    target,
                },
            )?;
        }
        context.edge(&mut builder, body_vars, EdgeTarget::normal(body_entry))?;
        body_vars
    };
    // The module body is a statement sequence too; it is spelled `program`
    // because a file has no braces around its top-level statements (#3374).
    let initial = if matches!(spec.body.kind(), "statement_block" | "program") {
        Work::Statement {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(normal_exit),
            scope: function_scope,
        }
    } else if spec.kind == ProcedureKind::Initializer {
        Work::Expression {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(normal_exit),
            scope: function_scope,
        }
    } else {
        let implicit_return = context.point(&mut builder, spec.body, Vec::new())?;
        let source = context.node_value(&mut builder, spec.body)?;
        let value = context.value(&mut builder, implicit_return, SemanticValueKind::Return)?;
        context.append_effect(
            &mut builder,
            implicit_return,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Return,
                source,
                target: value,
            },
        )?;
        context.append_effect(
            &mut builder,
            implicit_return,
            SemanticEffect::ProcedureReturn { value: Some(value) },
        )?;
        context.edge(
            &mut builder,
            implicit_return,
            EdgeTarget::normal(normal_exit),
        )?;
        Work::Expression {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(implicit_return),
            scope: function_scope,
        }
    };

    let mut pending = vec![initial];
    context.schedule_default_parameters(
        &mut builder,
        spec.callable,
        entry,
        EdgeTarget::normal(body_vars),
        function_scope,
        &mut pending,
    )?;
    drive_and_finish_procedure(
        builder,
        pending.drain(..).rev(),
        entry,
        normal_exit,
        exceptional_exit,
        cancellation,
        |builder, work, stack| context.step(builder, work, stack),
    )
}

// Only results computed by the language, rather than supplied by user code, are data-free.
pub(super) fn js_ts_operator_result_is_data_free(node: Node<'_>) -> bool {
    let operator = node.child_by_field_name("operator").map(|op| op.kind());
    match node.kind() {
        "binary_expression" => matches!(
            operator,
            Some("==" | "===" | "!=" | "!==" | "<" | "<=" | ">" | ">=")
        ),
        "unary_expression" => operator == Some("!"),
        _ => false,
    }
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    fn synthetic_constant_index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        array: Node<'tree>,
        index: u64,
    ) -> Result<ValueId, TsLoweringError> {
        let start_byte = array.start_byte();
        let start_position = array.start_position();
        let occurrence = self.session.next_source_occurrence(start_byte, start_byte);
        let anchor = source_anchor_from_positions(
            start_byte,
            start_position,
            start_byte,
            start_position,
            occurrence,
        )
        .map_err(TsLoweringError::Invalid)?;
        let metadata = self
            .session
            .add_mapping(builder, anchor, SourceMappingKind::Synthetic)?;
        self.session.add_value_with_metadata(
            builder,
            metadata,
            SemanticValueKind::UnsignedInteger(u128::from(index)),
        )
    }

    fn local_declaration(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let is_let = node.kind() == "lexical_declaration" && has_child_kind(node, "let");
        // A bare `var` redeclaration does not write the binding. A bare `let`
        // writes undefined only when execution reaches its declaration.
        let declarations = named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "variable_declarator")
            .filter_map(|declarator| {
                let name = declarator.child_by_field_name("name")?;
                let initializer = declarator.child_by_field_name("value");
                let binding = is_js_ts_binding_name_kind(name.kind())
                    || matches!(name.kind(), "array_pattern" | "object_pattern");
                (binding && (initializer.is_some() || is_let)).then_some((
                    declarator,
                    name,
                    initializer,
                ))
            })
            .collect::<Vec<_>>();
        if declarations.is_empty() {
            return self.edge(builder, entry, next);
        }
        if declarations
            .iter()
            .any(|(_, name, _)| !is_js_ts_binding_name_kind(name.kind()))
        {
            return self.pattern_local_declaration(
                builder,
                declarations,
                entry,
                next,
                scope,
                stack,
            );
        }

        let terminals = declarations
            .iter()
            .map(|(declarator, _, _)| self.point(builder, *declarator, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let expression_entries = declarations
            .iter()
            .enumerate()
            .map(|(index, (_, _, initializer))| {
                initializer.map_or(Ok(terminals[index]), |initializer| {
                    self.point(builder, initializer, Vec::new())
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.edge(builder, entry, EdgeTarget::normal(expression_entries[0]))?;
        for (index, (_, name, initializer)) in declarations.iter().enumerate().rev() {
            let target_name = node_text(self.prepared.source(), *name).ok_or_else(|| {
                TsLoweringError::Invalid("local declaration has invalid name range".into())
            })?;
            let target = self.local_at(target_name, name.start_byte());
            let value = if let Some(initializer) = initializer {
                self.node_value(builder, *initializer)?
            } else {
                self.value(
                    builder,
                    terminals[index],
                    SemanticValueKind::LanguageDefined("js.undefined".into()),
                )?
            };
            if let Some(target) = target {
                self.append_effect(
                    builder,
                    terminals[index],
                    SemanticEffect::Assignment { target, value },
                )?;
                self.append_effect(
                    builder,
                    terminals[index],
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source: value,
                        target,
                    },
                )?;
            } else {
                self.add_gap(
                    builder,
                    terminals[index],
                    SemanticGapSubject::Value(value),
                    SemanticCapability::LocalFlow,
                    SemanticGapKind::Unknown,
                    "undecodable local binding",
                )?;
            }
            let following = expression_entries
                .get(index + 1)
                .copied()
                .map(EdgeTarget::normal)
                .unwrap_or(next);
            self.edge(builder, terminals[index], following)?;
            if let Some(initializer) = initializer {
                stack.push(Work::Expression {
                    node: *initializer,
                    entry: expression_entries[index],
                    next: EdgeTarget::normal(terminals[index]),
                    scope,
                });
            }
        }
        Ok(())
    }

    /// Lower a declaration statement that contains a destructuring declarator.
    ///
    /// The declarators form one chain in specification order. A destructuring
    /// declarator evaluates its initializer, then its pattern in source order:
    /// each computed key is evaluated unconditionally, each default through a
    /// decision and evaluation pair, and each binder is written at its own
    /// point from its parent value and any default. Every
    /// binder carries a value-scoped `DataDependency` gap, and each write
    /// kills any earlier definition of the binding.
    ///
    /// The pattern's implicit extractions are not a pure match: coercing the
    /// destructured value, reading a property, and getting or advancing an
    /// iterator can each throw. An extraction stage therefore lowers through
    /// [`Self::implicit_abort_route`], which adds the exceptional edge from
    /// that point to the enclosing handler or cleanup, or to the exceptional
    /// exit when this procedure has none, and binds the catch binder to a
    /// fresh exception value. Without that route a handler could not observe
    /// the state the aborted extraction left behind.
    fn pattern_local_declaration(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        declarations: Vec<(Node<'tree>, Node<'tree>, Option<Node<'tree>>)>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        enum Stage<'tree> {
            Expression {
                node: Node<'tree>,
            },
            Default {
                node: Node<'tree>,
                parent: usize,
                output: usize,
            },
            Extract {
                node: Node<'tree>,
                parent: usize,
                output: usize,
            },
            Root {
                node: Node<'tree>,
                initializer: Option<Node<'tree>>,
                slot: usize,
            },
            SimpleWrite {
                declarator: Node<'tree>,
                name: Node<'tree>,
                initializer: Option<Node<'tree>>,
            },
            BinderWrite {
                binder: Node<'tree>,
                slot: usize,
            },
            Unsupported {
                node: Node<'tree>,
            },
        }

        let mut stages = Vec::new();
        let mut slot_count = 0;
        for (declarator, name, initializer) in declarations {
            if let Some(initializer) = initializer {
                stages.push(Stage::Expression { node: initializer });
            }
            if is_js_ts_binding_name_kind(name.kind()) {
                stages.push(Stage::SimpleWrite {
                    declarator,
                    name,
                    initializer,
                });
                continue;
            }
            let base = slot_count;
            slot_count += 1;
            stages.push(Stage::Root {
                node: declarator,
                initializer,
                slot: base,
            });
            for step in pattern_write_steps(name) {
                stages.push(match step {
                    PatternWriteStep::ComputedKey(node) => Stage::Expression { node },
                    PatternWriteStep::Default {
                        node,
                        parent,
                        output,
                    } => {
                        slot_count = slot_count.max(base + output + 1);
                        Stage::Default {
                            node,
                            parent: base + parent,
                            output: base + output,
                        }
                    }
                    PatternWriteStep::Extract {
                        node,
                        parent,
                        output,
                    } => {
                        slot_count = slot_count.max(base + output + 1);
                        Stage::Extract {
                            node,
                            parent: base + parent,
                            output: base + output,
                        }
                    }
                    PatternWriteStep::Binder(binder, slot) => {
                        slot_count = slot_count.max(base + slot + 1);
                        Stage::BinderWrite {
                            binder,
                            slot: base + slot,
                        }
                    }
                    PatternWriteStep::Unsupported(node) => Stage::Unsupported { node },
                });
            }
        }
        // A destructuring declarator may legally bind nothing (`var [] = x`).
        if stages.is_empty() {
            return self.edge(builder, entry, next);
        }

        let points = stages
            .iter()
            .map(|stage| {
                let node = match stage {
                    Stage::Expression { node }
                    | Stage::Default { node, .. }
                    | Stage::Extract { node, .. }
                    | Stage::Root { node, .. }
                    | Stage::Unsupported { node } => *node,
                    Stage::SimpleWrite { declarator, .. } => *declarator,
                    Stage::BinderWrite { binder, .. } => *binder,
                };
                self.point(builder, node, Vec::new())
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.edge(builder, entry, EdgeTarget::normal(points[0]))?;
        let mut evaluations = Vec::new();
        let mut slots = vec![None; slot_count];
        for (index, stage) in stages.iter().enumerate() {
            let following = points
                .get(index + 1)
                .copied()
                .map(EdgeTarget::normal)
                .unwrap_or(next);
            match stage {
                Stage::Expression { node } => evaluations.push((*node, points[index], following)),
                Stage::Root {
                    node,
                    initializer,
                    slot,
                } => {
                    slots[*slot] = if let Some(initializer) = initializer {
                        Some(self.node_value(builder, *initializer)?)
                    } else {
                        self.formal_patterns
                            .get(&node.id())
                            .and_then(|(_, value)| *value)
                    };
                    if initializer.is_none()
                        && let Some(parameter) = slots[*slot]
                        && matches!(
                            node.kind(),
                            "assignment_pattern" | "required_parameter" | "optional_parameter"
                        )
                        && (node.child_by_field_name("right").is_some()
                            || node.child_by_field_name("value").is_some())
                    {
                        let default = node
                            .child_by_field_name("right")
                            .or_else(|| node.child_by_field_name("value"))
                            .expect("checked default");
                        let default_value = self.node_value(builder, default)?;
                        let joined =
                            self.value(builder, points[index], SemanticValueKind::Temporary)?;
                        self.session.append_language_defined_value_flows(
                            builder,
                            points[index],
                            vec![parameter, default_value],
                            joined,
                        )?;
                        slots[*slot] = Some(joined);
                        self.session.add_gap_with_impacts_and_discharge(
                            builder, points[index], SemanticGapSubject::Value(joined),
                            SemanticCapability::LocalFlow, SemanticGapImpacts::NONE,
                            SemanticGapKind::Unsupported,
                            brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency,
                            "defaulted destructuring parameter value is not fully lowered",
                        )?;
                    }
                    self.edge(builder, points[index], following)?;
                }
                Stage::Extract {
                    node,
                    parent,
                    output,
                } => {
                    if let Some(base) = slots[*parent] {
                        let result =
                            self.value(builder, points[index], SemanticValueKind::Temporary)?;
                        self.session.append_language_defined_value_flows(
                            builder,
                            points[index],
                            vec![base],
                            result,
                        )?;
                        slots[*output] = Some(result);
                    }

                    self.edge(builder, points[index], following)?;
                    self.implicit_abort_route(builder, *node, points[index], scope, stack)?;
                }
                Stage::Default {
                    node,
                    parent,
                    output,
                } => {
                    let join = self.point(builder, *node, Vec::new())?;
                    if let Some(base) = slots[*parent] {
                        let result = self.value(builder, join, SemanticValueKind::Temporary)?;
                        let default = self.node_value(builder, *node)?;
                        self.session.append_language_defined_value_flows(
                            builder,
                            join,
                            vec![base, default],
                            result,
                        )?;
                        slots[*output] = Some(result);
                    }
                    self.edge(builder, join, following)?;
                    let evaluation = self.point(builder, *node, Vec::new())?;
                    self.edge(
                        builder,
                        points[index],
                        EdgeTarget::conditional_true(evaluation),
                    )?;
                    self.edge(builder, points[index], EdgeTarget::conditional_false(join))?;
                    evaluations.push((*node, evaluation, EdgeTarget::normal(join)));
                }
                Stage::SimpleWrite {
                    name, initializer, ..
                } => {
                    let target_name =
                        node_text(self.prepared.source(), *name).ok_or_else(|| {
                            TsLoweringError::Invalid(
                                "local declaration has invalid name range".into(),
                            )
                        })?;
                    let target = self.local_at(target_name, name.start_byte());
                    let value = if let Some(initializer) = initializer {
                        self.node_value(builder, *initializer)?
                    } else {
                        self.value(
                            builder,
                            points[index],
                            SemanticValueKind::LanguageDefined("js.undefined".into()),
                        )?
                    };
                    if let Some(target) = target {
                        self.append_effect(
                            builder,
                            points[index],
                            SemanticEffect::Assignment { target, value },
                        )?;
                        self.append_effect(
                            builder,
                            points[index],
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::Local,
                                source: value,
                                target,
                            },
                        )?;
                    } else {
                        self.add_gap(
                            builder,
                            points[index],
                            SemanticGapSubject::Value(value),
                            SemanticCapability::LocalFlow,
                            SemanticGapKind::Unknown,
                            "undecodable local binding",
                        )?;
                    }
                    self.edge(builder, points[index], following)?;
                }
                Stage::BinderWrite { binder, slot } => {
                    self.append_destructuring_binder_write(
                        builder,
                        points[index],
                        *binder,
                        slots[*slot],
                    )?;
                    self.edge(builder, points[index], following)?;
                }
                Stage::Unsupported { .. } => {
                    self.add_gap(
                        builder,
                        points[index],
                        SemanticGapSubject::Point,
                        SemanticCapability::LocalFlow,
                        SemanticGapKind::Unsupported,
                        "unsupported destructuring pattern syntax is not yet lowered",
                    )?;
                    self.edge(builder, points[index], following)?;
                }
            }
        }
        for (node, point, following) in evaluations.into_iter().rev() {
            stack.push(Work::Expression {
                node,
                entry: point,
                next: following,
                scope,
            });
        }
        Ok(())
    }

    /// Write a destructuring binder from its source when modeled; otherwise
    /// use an opaque value. Keep the incomplete value scoped to this binder.
    fn append_destructuring_binder_write(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        binder: Node<'tree>,
        source: Option<ValueId>,
    ) -> Result<(), TsLoweringError> {
        let target = if let Some(name) = node_text(self.prepared.source(), binder) {
            self.lexical_value_at(builder, point, name, binder.start_byte())?
        } else {
            LexicalValue::Absent
        };
        let target = match target {
            LexicalValue::Resolved(value, _) => value,
            // The name is a parameter shadowed by an unlowered lexical
            // binding: `lexical_value_at` already recorded the gap at this
            // point, and a second gap here would duplicate that scoped fact
            // and fail the procedure's gap contract (#19207). Drop only the
            // write.
            LexicalValue::Unlowered => return Ok(()),
            LexicalValue::Absent => {
                // The binder was not preindexed (an unsupported pattern shape or a
                // malformed tree). Fail closed at this point instead of silently
                // dropping the write.
                return self.add_gap(
                    builder,
                    point,
                    SemanticGapSubject::Point,
                    SemanticCapability::LocalFlow,
                    SemanticGapKind::Unsupported,
                    "binder has no local value",
                );
            }
        };
        let fresh = match source {
            Some(source) => source,
            None => {
                let value = self.value(builder, point, SemanticValueKind::Temporary)?;
                self.session.add_gap_with_impacts_and_discharge(
                    builder, point, SemanticGapSubject::Value(value), SemanticCapability::LocalFlow,
                    SemanticGapImpacts::NONE, SemanticGapKind::Unsupported,
                    brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency,
                    "destructuring source value is not yet lowered",
                )?;
                value
            }
        };
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target,
                value: fresh,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source: fresh,
                target,
            },
        )?;
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            point,
            SemanticGapSubject::Value(target),
            SemanticCapability::LocalFlow,
            SemanticGapImpacts::NONE,
            SemanticGapKind::Unsupported,
            brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency,
            "binder value is not yet lowered",
        )?;
        Ok(())
    }

    // Parentheses end a continuous optional chain, allowing `(a?.b).c`.
    fn optional_chain_target_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        target: Node<'tree>,
    ) -> Result<Option<(ProgramPointId, ProgramPointId)>, TsLoweringError> {
        if !matches!(target.kind(), "member_expression" | "subscript_expression")
            || !continuous_optional_chain(target)
        {
            return Ok(None);
        }
        let point = self.point(builder, node, Vec::new())?;
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::Assignments,
            SemanticGapKind::Unsupported,
            "optional chain assignment targets are invalid and are not lowered",
        )?;
        // Keep the heap gap at a separate point: gap indexing permits only one
        // point-scoped subject per point, regardless of capability.
        let store = self.point(builder, node, Vec::new())?;
        self.session.add_gap_with_impacts(
            builder,
            store,
            SemanticGapSubject::Point,
            if target.kind() == "subscript_expression" {
                SemanticCapability::IndexMemory
            } else {
                SemanticCapability::FieldMemory
            },
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unsupported,
            "optional chain assignment target store is not lowered",
        )?;
        self.edge(builder, store, EdgeTarget::normal(point))?;
        Ok(Some((store, point)))
    }

    fn assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let original_left = required_field(node, "left")?;
        let unwrapped = Self::unwrap_reference_target(original_left);
        let left = if matches!(
            unwrapped.kind(),
            "member_expression" | "subscript_expression"
        ) {
            unwrapped
        } else {
            original_left
        };
        let right = required_field(node, "right")?;
        let member = matches!(left.kind(), "member_expression" | "subscript_expression");
        if member && Self::statically_throwing_reference(left, false)? {
            self.implicit_abort_route(builder, node, entry, scope, stack)?;
            return self.abort_property_reference(
                builder,
                node,
                left,
                entry,
                Some(right),
                scope,
                stack,
            );
        }
        let terminal = self.point(builder, node, Vec::new())?;
        let store_attempt = if member {
            self.implicit_abort_route(builder, node, entry, scope, stack)?;
            self.member_store_attempt(builder, node, terminal, scope, stack)?
        } else {
            terminal
        };
        let value = self.node_value(builder, right)?;
        let result = self.node_value(builder, node)?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target: result,
                value,
            },
        )?;

        let evaluations = if let Some((gap_entry, gap_exit)) =
            self.optional_chain_target_gap(builder, node, left)?
        {
            self.edge(builder, terminal, EdgeTarget::normal(gap_entry))?;
            self.edge(builder, gap_exit, next)?;
            let object = required_field(left, "object")?;
            if left.kind() == "subscript_expression" {
                vec![object, required_field(left, "index")?, right]
            } else {
                vec![object, right]
            }
        } else {
            let evaluations = self.append_assignment_target_store(
                builder,
                (terminal, store_attempt),
                node,
                left,
                right,
                value,
            )?;
            self.edge(builder, terminal, next)?;
            evaluations
        };
        let store_next = if left.kind() == "subscript_expression" {
            self.property_key_step(
                builder,
                left.child_by_field_name("index"),
                left,
                EdgeTarget::normal(store_attempt),
                scope,
                stack,
            )?
        } else {
            EdgeTarget::normal(store_attempt)
        };
        self.schedule_expressions(builder, entry, &evaluations, store_next, scope, stack)
    }

    /// A point-scoped Calls gap with no impacts marks a hidden call for type
    /// flow, scalar state, and flow state. Heap consumers track escapes,
    /// captures and operand uses rather than blocking the whole procedure with
    /// point-scoped HeapWrite or ValueFlow impacts.
    fn record_implicit_call_marker(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        detail: &str,
    ) -> Result<(), TsLoweringError> {
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            detail,
        )
    }

    fn statically_throws_on_property_access(object: Node<'tree>) -> bool {
        Self::syntactically_nullish(object)
    }

    fn statically_throwing_reference(
        target: Node<'tree>,
        deleting: bool,
    ) -> Result<bool, TsLoweringError> {
        if continuous_optional_chain(target) {
            return Ok(false);
        }
        let object = required_field(target, "object")?;
        Ok(Self::statically_throws_on_property_access(object)
            || (deleting && object.kind() == "super"))
    }

    // Dynamic receiver checks remain covered by the existing abort routes (#19506).
    // A statically failing reference has no normal continuation or key conversion.
    #[allow(clippy::too_many_arguments)]
    fn abort_property_reference(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        target: Node<'tree>,
        entry: ProgramPointId,
        right: Option<Node<'tree>>,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let abort = self.point(builder, node, Vec::new())?;
        self.implicit_abort_route(builder, node, abort, scope, stack)?;
        let mut evaluations = vec![required_field(target, "object")?];
        if target.kind() == "subscript_expression" {
            evaluations.push(required_field(target, "index")?);
        }
        evaluations.extend(right);
        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(abort),
            scope,
            stack,
        )
    }

    fn property_key_step(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        key: Option<Node<'tree>>,
        owner: Node<'tree>,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<EdgeTarget, TsLoweringError> {
        if !owner.has_error()
            && !owner.is_missing()
            && key.is_some_and(Self::expression_result_is_primitive)
        {
            return Ok(next);
        }
        let point = self.point(builder, owner, Vec::new())?;
        self.record_implicit_call_marker(
            builder,
            point,
            "computed property key conversion may invoke user code",
        )?;
        self.implicit_abort_route(builder, owner, point, scope, stack)?;
        self.edge(builder, point, next)?;
        Ok(EdgeTarget::normal(point))
    }

    fn member_store_attempt(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        terminal: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, TsLoweringError> {
        let point = self.point(builder, node, Vec::new())?;
        self.implicit_abort_route(builder, node, point, scope, stack)?;
        self.edge(builder, point, EdgeTarget::normal(terminal))?;
        Ok(point)
    }

    fn append_lexical_write_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        target: Node<'tree>,
        binding: Option<Range>,
    ) -> Result<(), TsLoweringError> {
        if binding.is_some_and(|binding| {
            lexical_write_may_fail(self.prepared.tree().root_node(), binding, target)
        }) {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::LocalFlow,
                SemanticGapKind::Unsupported,
                "lexical assignment may fail before establishing its binding",
            )?;
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unsupported,
                "the abrupt transfer from a failed lexical assignment is not lowered",
            )?;
        }
        Ok(())
    }

    /// Store an assignment's value into its target, returning the child
    /// expressions the caller must still schedule. Shared by `=` and the
    /// augmented operators, whose targets read the same three shapes.
    fn append_assignment_target_store(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        points: (ProgramPointId, ProgramPointId),
        node: Node<'tree>,
        left: Node<'tree>,
        right: Node<'tree>,
        value: ValueId,
    ) -> Result<Vec<Node<'tree>>, TsLoweringError> {
        let (terminal, exception_point) = points;
        let evaluations = if left.kind() == "identifier" || self.is_bound_undefined(left) {
            let name = node_text(self.prepared.source(), left).ok_or_else(|| {
                TsLoweringError::Invalid("assignment has invalid target range".into())
            })?;
            let local = self
                .local_binding_at(name, left.start_byte())
                .map(|binding| (binding.value, binding.binding));
            let target = match self.lexical_value_at(builder, terminal, name, left.start_byte())? {
                LexicalValue::Resolved(value, kind) => Some((value, kind)),
                LexicalValue::Unlowered | LexicalValue::Absent => None,
            };
            if let Some((target, kind)) = target {
                self.append_lexical_write_gaps(
                    builder,
                    terminal,
                    left,
                    local.map(|(_, binding)| binding),
                )?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::Assignment { target, value },
                )?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::ValueFlow {
                        kind,
                        source: value,
                        target,
                    },
                )?;
            }
            vec![right]
        } else if left.kind() == "member_expression" {
            let object = required_field(left, "object")?;
            let property = required_field(left, "property")?;
            let base = self.node_value(builder, object)?;
            let element_member = self.array_element_member_locator(left, object, property);
            let established_array_element_field = element_member.is_some();
            let member = if let Some(member) = element_member {
                member
            } else {
                self.plain_object_member_locator(object, property)?
            };
            let location = self.session.add_memory_location(
                builder,
                terminal,
                MemoryLocationKind::Field { base, member },
            )?;
            // A field store on an established plain object local creates or
            // rewrites a data property of the local literal; its identity
            // needs no further resolution.
            if !self.established_plain_object_base(left, object) && !established_array_element_field
            {
                self.session.add_gap_with_impacts(
                    builder,
                    terminal,
                    SemanticGapSubject::MemoryLocation(location),
                    SemanticCapability::FieldMemory,
                    SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                        .with(SemanticGapImpact::HeapWrite)
                        .with(SemanticGapImpact::Aliasing),
                    SemanticGapKind::Unknown,
                    "field store declaration identity is not yet resolved",
                )?;
            }
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Field,
                    location,
                    value,
                },
            )?;
            vec![object, right]
        } else if left.kind() == "subscript_expression" {
            let object = required_field(left, "object")?;
            let index = required_field(left, "index")?;
            let base = self.node_value(builder, object)?;
            let index_value = self.index_value(builder, index)?;
            let established_array_base = self.established_array_base(left, object, index);
            let location = self.session.add_memory_location(
                builder,
                terminal,
                MemoryLocationKind::Index {
                    base,
                    index: Some(index_value),
                    constant_index: constant_array_index(self.prepared.source(), index).map(u128::from),
                    identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                },
            )?;
            if !established_array_base {
                self.session.add_gap_with_impacts(
                    builder,
                    terminal,
                    SemanticGapSubject::MemoryLocation(location),
                    SemanticCapability::IndexMemory,
                    SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                        .with(SemanticGapImpact::HeapWrite)
                        .with(SemanticGapImpact::Aliasing),
                    SemanticGapKind::Unknown,
                    "indexed store allocation identity is not proven",
                )?;
                self.add_gap(
                    builder,
                    exception_point,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unsupported,
                    "implicit exceptions from indexed stores are not yet lowered",
                )?;
            }
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Index,
                    location,
                    value,
                },
            )?;
            vec![object, index, right]
        } else {
            named_children(node)
                .into_iter()
                .filter(|child| child.kind() != "comment")
                .collect()
        };
        Ok(evaluations)
    }

    fn augmented_assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let original_left = required_field(node, "left")?;
        let unwrapped = Self::unwrap_reference_target(original_left);
        let left = if matches!(
            unwrapped.kind(),
            "member_expression" | "subscript_expression"
        ) {
            unwrapped
        } else {
            original_left
        };
        let right = required_field(node, "right")?;
        if !matches!(
            left.kind(),
            "identifier" | "member_expression" | "subscript_expression"
        ) && !self.is_bound_undefined(left)
        {
            return self.unhandled_control_syntax(builder, node, entry, next);
        }
        // Reads inside the operands can throw on their own: a getter, an
        // unresolvable identifier, or a temporal dead zone read. Lowering adds
        // no exceptional edge for identifier or member reads in general
        // (#19506), so this route from the assignment's entry stays the
        // conservative edge for every such failure, before any operand side
        // effect. The entry gap stays with this route until read-level
        // exceptional edges exist (#19506). It is an over-approximation: it
        // leaves from a state where nothing ran. The operator's own coercion
        // failure leaves after both operands, from the coercion point below.
        if operation_can_throw_implicitly(node) {
            self.implicit_abort_route(builder, node, entry, scope, stack)?;
        }
        if matches!(left.kind(), "member_expression" | "subscript_expression")
            && Self::statically_throwing_reference(left, false)?
        {
            return self.abort_property_reference(builder, node, left, entry, None, scope, stack);
        }
        let operator = required_field(node, "operator")?.kind();
        let arithmetic = matches!(
            operator,
            "+=" | "-=" | "*=" | "/=" | "%=" | "**=" | "<<=" | ">>=" | ">>>=" | "&=" | "|=" | "^="
        );
        // Arithmetic on two primitives converts them without user code.
        let gap = (!(arithmetic
            && is_primitive_literal(self.prepared.source(), right)
            && left.kind() == "identifier"
            && self.binding_holds_only_primitives(left)))
        .then_some("augmented-assignment coercion may invoke user code and change state");
        if let Some(detail) = gap {
            self.session.add_gap_with_impacts(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapImpacts::CALL_EVALUATION,
                SemanticGapKind::Unknown,
                detail,
            )?;
        }
        let coercion = self.coercion_point(builder, node, scope, stack, gap)?;
        // `x += y` stores a value that derives from the current target and the
        // operand, whatever the refined operator semantics turn out to be:
        // compound assignment reads the target and combines it with the
        // operand. The result stays language-defined unknown, but both sides
        // flow into it the way they do for `x = x + y`. `x += c` and `x -= c`
        // with an integer literal are the exact offset on a Number target.
        let terminal = self.point(builder, node, Vec::new())?;
        let store_attempt = if matches!(left.kind(), "member_expression" | "subscript_expression") {
            self.member_store_attempt(builder, node, terminal, scope, stack)?
        } else {
            terminal
        };
        let left_value = self.node_value(builder, left)?;
        let right_value = self.node_value(builder, right)?;
        let result = self.node_value(builder, node)?;
        let offset =
            integer_literal_value(self.prepared.source(), right).and_then(
                |constant| match operator {
                    "+=" => Some(constant),
                    "-=" => Some(-constant),
                    _ => None,
                },
            );
        if let Some(offset) = offset {
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::IntegerOffset {
                        offset: SignedIntegerMagnitude::from_i128(offset),
                    },
                    source: left_value,
                    target: result,
                },
            )?;
        } else {
            self.session.append_language_defined_value_flows(
                builder,
                terminal,
                [left_value, right_value],
                result,
            )?;
        }
        if let Some((gap_entry, gap_exit)) = self.optional_chain_target_gap(builder, node, left)? {
            self.edge(builder, terminal, EdgeTarget::normal(gap_entry))?;
            self.edge(builder, gap_exit, next)?;
        } else {
            self.append_assignment_target_store(
                builder,
                (terminal, store_attempt),
                node,
                left,
                right,
                result,
            )?;
            self.edge(builder, terminal, next)?;
        }
        self.edge(builder, coercion, EdgeTarget::normal(store_attempt))?;
        self.schedule_expressions(
            builder,
            entry,
            &[left, right],
            EdgeTarget::normal(coercion),
            scope,
            stack,
        )
    }

    fn coercion_point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
        gap: Option<&str>,
    ) -> Result<ProgramPointId, TsLoweringError> {
        let point = self.point(builder, node, Vec::new())?;
        self.implicit_abort_route(builder, node, point, scope, stack)?;
        if let Some(detail) = gap {
            self.session.add_gap_with_impacts(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapImpacts::CALL_EVALUATION,
                SemanticGapKind::Unknown,
                detail,
            )?;
        }
        Ok(point)
    }

    fn update_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let argument = required_field(node, "argument")?;
        let operator = required_field(node, "operator")?;
        // Reads do not yet have their own exceptional edges (#19506).
        // Preserve both pre-evaluation and post-operand abort paths.
        self.implicit_abort_route(builder, node, entry, scope, stack)?;
        let target = Self::unwrap_reference_target(argument);
        if matches!(target.kind(), "member_expression" | "subscript_expression")
            && Self::statically_throwing_reference(target, false)?
        {
            return self.abort_property_reference(builder, node, target, entry, None, scope, stack);
        }
        let read_done = self.point(builder, node, Vec::new())?;
        self.implicit_abort_route(builder, node, read_done, scope, stack)?;
        // ToNumeric of a primitive runs no user code.
        let gap = (!(argument.kind() == "identifier"
            && self.binding_holds_only_primitives(argument)))
        .then_some("update coercion may invoke user code and change state");
        if let Some(detail) = gap {
            self.session.add_gap_with_impacts(
                builder,
                read_done,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapImpacts::CALL_EVALUATION,
                SemanticGapKind::Unknown,
                detail,
            )?;
        }
        let coercion = self.coercion_point(builder, node, scope, stack, gap)?;
        let mut target_node = argument;
        loop {
            let unwrapped =
                brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression_with(
                    target_node,
                    |node| {
                        named_children(node)
                            .into_iter()
                            .find(|child| !child.is_extra())
                    },
                );
            target_node = unwrapped;
            if let Some(inner) = ts_type_wrapper_operand(target_node) {
                target_node = inner;
            } else {
                break;
            }
        }
        let member = matches!(
            target_node.kind(),
            "member_expression" | "subscript_expression"
        );
        if member && required_field(target_node, "object")?.kind() == "super" {
            let result = self.node_value(builder, node)?;
            self.add_gap(
                builder,
                read_done,
                SemanticGapSubject::Value(result),
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                "super member updates are not yet lowered",
            )?;
            if let Some(index) = target_node.child_by_field_name("index") {
                stack.push(Work::Expression {
                    node: index,
                    entry,
                    next: EdgeTarget::normal(read_done),
                    scope,
                });
            } else {
                self.edge(builder, entry, EdgeTarget::normal(read_done))?;
            }
            let store = self.point(builder, node, Vec::new())?;
            self.session.add_gap_with_impacts(
                builder,
                store,
                SemanticGapSubject::Point,
                if target_node.kind() == "subscript_expression" {
                    SemanticCapability::IndexMemory
                } else {
                    SemanticCapability::FieldMemory
                },
                SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                    .with(SemanticGapImpact::HeapWrite)
                    .with(SemanticGapImpact::Aliasing),
                SemanticGapKind::Unsupported,
                "super member update store is not yet lowered",
            )?;
            self.edge(builder, read_done, EdgeTarget::normal(store))?;
            self.edge(builder, store, next)?;
            return Ok(());
        }
        if let Some((gap_entry, gap_exit)) =
            self.optional_chain_target_gap(builder, node, target_node)?
        {
            self.edge(builder, read_done, EdgeTarget::normal(gap_entry))?;
            self.edge(builder, gap_exit, next)?;
            // The operand still runs for its side effects.
            stack.push(Work::Expression {
                node: argument,
                entry,
                next: EdgeTarget::normal(read_done),
                scope,
            });
            return Ok(());
        }
        let identifier = target_node.kind() == "identifier" || self.is_bound_undefined(target_node);
        if !member && !identifier {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unknown,
                "update target store is not yet lowered",
            )?;
        }

        let terminal = self.point(builder, node, Vec::new())?;
        let store_attempt = if member {
            self.member_store_attempt(builder, node, terminal, scope, stack)?
        } else {
            terminal
        };
        let original = self.node_value(builder, argument)?;
        // Both forms write the original plus or minus one. A prefix update
        // evaluates to the written value and a postfix update to the original
        // converted to a numeric, which is the original itself on a Number.
        // A non-Number original converts, which a consumer that computes
        // offsets only on known integers never mistakes for arithmetic.
        let step = if operator.kind() == "++" { 1 } else { -1 };
        let prefix = operator.start_byte() < argument.start_byte();
        let updated = self.value(
            builder,
            terminal,
            SemanticValueKind::LanguageDefined("js.update.write".into()),
        )?;
        let result = self.node_value(builder, node)?;
        for (target, offset) in [(updated, step), (result, if prefix { step } else { 0 })] {
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::IntegerOffset {
                        offset: SignedIntegerMagnitude::from_i128(offset),
                    },
                    source: original,
                    target,
                },
            )?;
        }

        if member {
            self.append_assignment_target_store(
                builder,
                (terminal, store_attempt),
                node,
                target_node,
                argument,
                updated,
            )?;
            // An unproven indexed store already records this point-scoped
            // capability gap. Keep one gap per scoped fact for IR validation.
            let indexed_store_has_gap = if target_node.kind() == "subscript_expression" {
                let object = required_field(target_node, "object")?;
                let index = required_field(target_node, "index")?;
                !self.established_array_base(target_node, object, index)
            } else {
                false
            };
            if !indexed_store_has_gap {
                self.add_gap(
                    builder,
                    store_attempt,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unsupported,
                    "implicit exceptions from member update stores are not yet lowered",
                )?;
            }
            if brokk_bifrost_js_ts::syntax::static_runtime_keyed_access(
                target_node,
                self.lexical_bindings,
                self.prepared.source(),
            )
            .is_some()
            {
                self.add_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Point,
                    SemanticCapability::Assignments,
                    SemanticGapKind::Unknown,
                    "update store identity differs from the specialized runtime-key read",
                )?;
            }
        } else if identifier {
            let name = node_text(self.prepared.source(), target_node).ok_or_else(|| {
                TsLoweringError::Invalid("update target has invalid name range".into())
            })?;
            let target =
                match self.lexical_value_at(builder, terminal, name, target_node.start_byte())? {
                    LexicalValue::Resolved(value, kind) => Some((value, kind)),
                    LexicalValue::Unlowered | LexicalValue::Absent => None,
                };
            if let Some((target, kind)) = target {
                let binding = self
                    .local_binding_at(name, target_node.start_byte())
                    .map(|binding| binding.binding);
                self.append_lexical_write_gaps(builder, terminal, target_node, binding)?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::Assignment {
                        target,
                        value: updated,
                    },
                )?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::ValueFlow {
                        kind,
                        source: updated,
                        target,
                    },
                )?;
            } else {
                self.add_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Point,
                    SemanticCapability::Assignments,
                    SemanticGapKind::Unknown,
                    "update target has no local or parameter identity",
                )?;
            }
        }
        self.edge(builder, terminal, next)?;
        self.edge(builder, coercion, EdgeTarget::normal(store_attempt))?;
        self.edge(builder, read_done, EdgeTarget::normal(coercion))?;
        stack.push(Work::Expression {
            node: argument,
            entry,
            next: EdgeTarget::normal(read_done),
            scope,
        });
        Ok(())
    }

    fn schedule_default_parameters(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        callable: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        if has_nested_parameter_defaults(callable) {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Procedure,
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unsupported,
                "nested destructuring parameter defaults are not yet lowered",
            )?;
        }
        let parameters = callable
            .child_by_field_name("parameters")
            .map(named_children)
            .or_else(|| {
                callable
                    .child_by_field_name("parameter")
                    .map(|node| vec![node])
            })
            .unwrap_or_default();
        let mut following = next.point;
        for parameter in parameters.into_iter().rev() {
            if let Some((pattern, _)) = self.formal_patterns.get(&parameter.id()).copied() {
                let pattern_entry = self.point(builder, pattern, Vec::new())?;
                self.pattern_local_declaration(
                    builder,
                    vec![(parameter, pattern, None)],
                    pattern_entry,
                    EdgeTarget::normal(following),
                    scope,
                    stack,
                )?;
                following = pattern_entry;
            }
            let default = match parameter.kind() {
                "required_parameter" | "optional_parameter" => {
                    parameter.child_by_field_name("value")
                }
                "assignment_pattern" => parameter.child_by_field_name("right"),
                _ => None,
            };
            if let Some(default) = default {
                let decision = self.point(builder, default, Vec::new())?;
                let evaluation = self.point(builder, default, Vec::new())?;
                self.edge(builder, decision, EdgeTarget::conditional_true(evaluation))?;
                self.edge(builder, decision, EdgeTarget::conditional_false(following))?;
                stack.push(Work::Expression {
                    node: default,
                    entry: evaluation,
                    next: EdgeTarget::normal(following),
                    scope,
                });
                following = decision;
            }
        }
        self.edge(builder, entry, EdgeTarget::normal(following))
    }

    fn step(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        work: Work<'tree>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(TsLoweringError::Cancelled(Box::default()));
        }
        match work {
            Work::Statement {
                node,
                entry,
                next,
                scope,
            } => {
                self.session.record_statement_entry(builder, node, entry)?;
                self.statement(builder, node, entry, next, scope, None, stack)
            }
            Work::LabeledStatement {
                node,
                label,
                entry,
                next,
                scope,
            } => {
                self.session.record_statement_entry(builder, node, entry)?;
                self.statement(builder, node, entry, next, scope, Some(label), stack)
            }
            Work::Expression {
                node,
                entry,
                next,
                scope,
            } => self.expression(builder, node, entry, next, scope, None, stack),
            Work::ChainedExpression {
                node,
                entry,
                next,
                scope,
                skip,
            } => self.expression(builder, node, entry, next, scope, Some(skip), stack),
            Work::Condition {
                node,
                entry,
                when_true,
                when_false,
                scope,
                true_target,
                false_target,
            } => self.condition(
                builder,
                node,
                entry,
                when_true,
                when_false,
                scope,
                true_target,
                false_target,
                stack,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        true_target: Option<ValueId>,
        false_target: Option<ValueId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        if let Some(value) = boolean_literal_condition(node) {
            let taken = if value { when_true } else { when_false };
            let target = if value { true_target } else { false_target };
            let taken = self.condition_value_edge(builder, node, taken, target)?;
            // `taken` is already the selected arm, so it stands for both.
            self.session
                .fold_constant_condition(builder, entry, value, taken, taken)?;
            return Ok(());
        }
        if let Some(value) = super::constants::condition(
            self.prepared.source(),
            self.prepared.tree().root_node(),
            self.lexical_bindings,
            self.name_inventory,
            self.module_binding_is_unstable,
            node,
        ) {
            let decision = self.point(builder, node, Vec::new())?;
            let taken = self.condition_value_edge(
                builder,
                node,
                if value { when_true } else { when_false },
                if value { true_target } else { false_target },
            )?;
            self.session
                .fold_constant_condition(builder, decision, value, taken, taken)?;
            stack.push(Work::Expression {
                node,
                entry,
                next: EdgeTarget::normal(decision),
                scope,
            });
            return Ok(());
        }
        match (node.kind(), short_circuit_operator(node)) {
            ("binary_expression", Some(operator @ ("&&" | "||"))) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.point(builder, right, Vec::new())?;
                let kind = match operator {
                    "&&" => ShortCircuitKind::And,
                    "||" => ShortCircuitKind::Or,
                    _ => unreachable!(
                        "the match arm selects JavaScript/TypeScript boolean operators"
                    ),
                };
                schedule_short_circuit_condition(
                    stack,
                    kind,
                    (left, entry),
                    (right, right_entry),
                    when_true,
                    when_false,
                    scope,
                    |n, e, t, f, sc| {
                        let (tt, ft) = if n.id() == left.id() {
                            if operator == "&&" {
                                (None, false_target)
                            } else {
                                (true_target, None)
                            }
                        } else {
                            (true_target, false_target)
                        };
                        Work::condition(n, e, t, f, sc, tt, ft)
                    },
                );
                Ok(())
            }
            ("binary_expression", Some("??")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.point(builder, right, Vec::new())?;
                if self.is_proven_non_nullish_constant(left) {
                    stack.push(Work::Condition {
                        node: right,
                        entry: right_entry,
                        when_true,
                        when_false,
                        scope,
                        true_target,
                        false_target,
                    });
                    stack.push(Work::Condition {
                        node: left,
                        entry,
                        when_true,
                        when_false,
                        scope,
                        true_target,
                        false_target,
                    });
                    return Ok(());
                }
                let left_truthiness = self.point(builder, left, Vec::new())?;
                let left_true = self.condition_value_edge(builder, left, when_true, true_target)?;
                let left_false =
                    self.condition_value_edge(builder, left, when_false, false_target)?;
                self.edge(builder, left_truthiness, left_true)?;
                self.edge(builder, left_truthiness, left_false)?;
                stack.push(Work::Condition {
                    node: right,
                    entry: right_entry,
                    when_true,
                    when_false,
                    scope,
                    true_target,
                    false_target,
                });
                // The first decision represents nullishness: non-nullish values use the
                // already-evaluated left value's truthiness; nullish values evaluate right.
                let nullish = self.point(builder, left, Vec::new())?;
                let non_nullish = EdgeTarget::conditional_true(left_truthiness);
                self.edge(builder, nullish, non_nullish)?;
                self.edge(builder, nullish, EdgeTarget::conditional_false(right_entry))?;
                stack.push(Work::Expression {
                    node: left,
                    entry,
                    next: EdgeTarget::normal(nullish),
                    scope,
                });
                Ok(())
            }
            ("ternary_expression", _) => {
                let condition = required_field(node, "condition")?;
                let consequence = required_field(node, "consequence")?;
                let alternative = required_field(node, "alternative")?;
                let consequence_entry = self.point(builder, consequence, Vec::new())?;
                let alternative_entry = self.point(builder, alternative, Vec::new())?;
                schedule_conditional_choice(
                    stack,
                    (condition, entry),
                    (consequence, consequence_entry),
                    (alternative, alternative_entry),
                    when_true,
                    when_false,
                    scope,
                    |n, e, t, f, sc| {
                        let (tt, ft) = if n.id() == condition.id() {
                            (None, None)
                        } else {
                            (true_target, false_target)
                        };
                        Work::condition(n, e, t, f, sc, tt, ft)
                    },
                );
                Ok(())
            }
            (
                "parenthesized_expression"
                | "non_null_expression"
                | "as_expression"
                | "satisfies_expression"
                | "type_assertion",
                _,
            ) => {
                let value = match node.kind() {
                    "parenthesized_expression" => named_children(node)
                        .into_iter()
                        .find(|child| child.kind() != "comment"),
                    _ => ts_type_wrapper_operand(node),
                }
                .ok_or_else(|| missing_field(node, "expression"))?;
                stack.push(Work::Condition {
                    node: value,
                    entry,
                    when_true,
                    when_false,
                    scope,
                    true_target,
                    false_target,
                });
                Ok(())
            }
            _ => {
                let decision = self.point(builder, node, Vec::new())?;
                let when_true = self.condition_value_edge(builder, node, when_true, true_target)?;
                let when_false =
                    self.condition_value_edge(builder, node, when_false, false_target)?;
                self.edge(builder, decision, when_true)?;
                self.edge(builder, decision, when_false)?;
                let (predicate, subject) = self.normalize_guard(builder, node)?;
                self.session.add_guard_fact(
                    builder,
                    decision,
                    predicate,
                    subject,
                    Some(GuardArm {
                        target_point: when_true.point,
                        kind: when_true.kind,
                    }),
                    Some(GuardArm {
                        target_point: when_false.point,
                        kind: when_false.kind,
                    }),
                )?;
                stack.push(Work::Expression {
                    node,
                    entry,
                    next: EdgeTarget::normal(decision),
                    scope,
                });
                Ok(())
            }
        }
    }

    // The constant evaluator publishes only booleans and numbers, both non-nullish.
    fn is_proven_non_nullish_constant(&self, node: Node<'tree>) -> bool {
        let node = ts_unwrap_expression(node).unwrap_or(node);
        boolean_literal_condition(node).is_some()
            || super::constants::condition(
                self.prepared.source(),
                self.prepared.tree().root_node(),
                self.lexical_bindings,
                self.name_inventory,
                self.module_binding_is_unstable,
                node,
            )
            .is_some()
    }

    fn condition_value_edge(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        target: EdgeTarget,
        value_target: Option<ValueId>,
    ) -> Result<EdgeTarget, TsLoweringError> {
        let Some(value_target) = value_target else {
            return Ok(target);
        };
        let terminal = self.point(builder, node, Vec::new())?;
        let source = self.node_value(builder, node)?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source,
                target: value_target,
            },
        )?;
        self.edge(builder, terminal, target)?;
        Ok(EdgeTarget {
            point: terminal,
            kind: target.kind,
        })
    }

    fn normalize_guard(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<(GuardPredicate, Option<ValueId>), TsLoweringError> {
        if node.kind() == "binary_expression" {
            let left = required_field(node, "left")?;
            let right = required_field(node, "right")?;
            let operator = required_field(node, "operator")?.kind();
            match operator {
                "instanceof" => {
                    let value = self.node_value(builder, left)?;
                    let classes = self.node_value(builder, right)?;
                    let subject = self.node_value(builder, node)?;
                    return Ok((GuardPredicate::InstanceOf { value, classes }, Some(subject)));
                }
                "in" => {
                    let member = self.node_value(builder, left)?;
                    let value = self.node_value(builder, right)?;
                    let subject = self.node_value(builder, node)?;
                    return Ok((GuardPredicate::HasMember { value, member }, Some(subject)));
                }
                // The null guard states exactly `null`: an arm refines its
                // subject to null or to not-null, and `undefined` is neither
                // a published null nor excluded by a not-null fact.
                "===" | "!==" if left.kind() == "null" || right.kind() == "null" => {
                    let value = if left.kind() == "null" { right } else { left };
                    let subject = self.node_value(builder, value)?;
                    return Ok((
                        GuardPredicate::NullComparison {
                            null_on_true: operator == "===",
                        },
                        Some(subject),
                    ));
                }
                // Loose equality with `null` also holds for `undefined`, so it
                // cannot refine an arm to null or to not-null. As an equality
                // with the null constant it is decided only by a subject known
                // to be null or known to be a number or Boolean.
                "==" | "!=" if left.kind() == "null" || right.kind() == "null" => {
                    let (value, constant) = if left.kind() == "null" {
                        (right, left)
                    } else {
                        (left, right)
                    };
                    let subject = self.node_value(builder, value)?;
                    let constant = self.node_value(builder, constant)?;
                    return Ok((
                        GuardPredicate::ConstantEquality {
                            negated: operator == "!=",
                            constant,
                        },
                        Some(subject),
                    ));
                }
                _ => {}
            }
            if let Some(guard) = self.numeric_guard(builder, operator, left, right)? {
                return Ok(guard);
            }
            match operator {
                "===" | "!==" => {
                    let is_typeof = |candidate: Node<'_>| {
                        candidate.kind() == "unary_expression"
                            && candidate
                                .child_by_field_name("operator")
                                .is_some_and(|operator| operator.kind() == "typeof")
                    };
                    let (subject_node, constant_node) =
                        if is_typeof(left) && right.kind() == "string" {
                            (left, right)
                        } else if is_typeof(right) && left.kind() == "string" {
                            (right, left)
                        } else {
                            let subject = self.node_value(builder, node)?;
                            return Ok((
                                GuardPredicate::Opaque {
                                    digest: GuardConditionDigest::from_syntax_kind(node.kind()),
                                },
                                Some(subject),
                            ));
                        };
                    let subject = self.node_value(builder, subject_node)?;
                    let constant = self.node_value(builder, constant_node)?;
                    return Ok((
                        GuardPredicate::ConstantEquality {
                            negated: operator == "!==",
                            constant,
                        },
                        Some(subject),
                    ));
                }
                _ => {}
            }
        }
        let subject = self.node_value(builder, node)?;
        // ToBoolean runs no user code, so a bare identifier read is tested
        // for exactly the truthiness of the value it holds.
        if node.kind() == "identifier" {
            return Ok((GuardPredicate::Truthy { value: subject }, Some(subject)));
        }
        Ok((
            GuardPredicate::Opaque {
                digest: GuardConditionDigest::from_syntax_kind(node.kind()),
            },
            Some(subject),
        ))
    }

    // Child evaluation is lowered separately from the resulting value.
    fn conversion_value_operand(mut operand: Node<'tree>) -> Option<Node<'tree>> {
        loop {
            if operand.has_error() || operand.is_missing() {
                return None;
            }
            let next = match operand.kind() {
                "parenthesized_expression" => {
                    let children = named_children(operand)
                        .into_iter()
                        .filter(|child| !child.is_extra())
                        .collect::<Vec<_>>();
                    if children.len() != 1 {
                        return None;
                    }
                    Some(children[0])
                }
                "as_expression"
                | "satisfies_expression"
                | "type_assertion"
                | "non_null_expression" => ts_type_wrapper_operand(operand),
                "sequence_expression" => named_children(operand)
                    .into_iter()
                    .rev()
                    .find(|child| !child.is_extra()),
                "assignment_expression" => operand.child_by_field_name("right"),
                _ => return Some(operand),
            };
            operand = next?;
        }
    }

    fn expression_result_is_primitive(operand: Node<'tree>) -> bool {
        let Some(operand) = Self::conversion_value_operand(operand) else {
            return false;
        };
        match operand.kind() {
            "number" | "string" | "true" | "false" | "null" | "update_expression" => true,
            "template_string" => !operand.parent().is_some_and(|p| {
                p.kind() == "call_expression" && p.child_by_field_name("arguments") == Some(operand)
            }),
            "unary_expression" => operand.child_by_field_name("operator").is_some_and(|op| {
                matches!(
                    op.kind(),
                    "+" | "-" | "~" | "!" | "typeof" | "void" | "delete"
                )
            }),
            "binary_expression" => operand.child_by_field_name("operator").is_some_and(|op| {
                matches!(
                    op.kind(),
                    "+" | "-"
                        | "*"
                        | "/"
                        | "%"
                        | "**"
                        | "<<"
                        | ">>"
                        | ">>>"
                        | "&"
                        | "|"
                        | "^"
                        | "<"
                        | "<="
                        | ">"
                        | ">="
                        | "=="
                        | "!="
                        | "==="
                        | "!=="
                        | "in"
                        | "instanceof"
                )
            }),
            _ => false,
        }
    }

    fn syntactically_nullish(operand: Node<'tree>) -> bool {
        let Some(operand) = Self::conversion_value_operand(operand) else {
            return false;
        };
        operand.kind() == "null"
            || (operand.kind() == "unary_expression"
                && operand
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "void"))
    }

    /// Whether the binding the identifier `target` reads holds only
    /// primitive values, so converting it runs no `valueOf` or
    /// `Symbol.toPrimitive` code. The binding must be a procedure-local
    /// variable (a program-scope `var` is a global property other scripts
    /// can write) whose every declaration initializes it with a primitive
    /// literal or nothing, and whose every write, in this procedure or a
    /// nested closure, is an update, an arithmetic compound assignment (each
    /// yields a primitive), or a plain assignment of a primitive literal. A
    /// file with a possible direct `eval` or a `with` proves nothing.
    fn binding_holds_only_primitives(&self, target: Node<'tree>) -> bool {
        // A direct `eval` anywhere can assign any visible binding, and a `with`
        // object can intercept the name, so neither the indexed writes nor the
        // declarations bound what the binding holds.
        if self.has_direct_eval || self.has_with_statement {
            return false;
        }
        let source = self.prepared.source();
        let root = self.prepared.tree().root_node();
        let lexical = self.lexical_bindings;
        let byte = target.start_byte();
        let Some(name) = node_text(source, target) else {
            return false;
        };
        if lexical.binding_scope_at(name, byte).is_none()
            || !lexical.binding_write_sites_complete_at(name, byte)
            || lexical.is_program_binding_at(name, byte, root)
        {
            return false;
        }
        let identifier_at = |start: usize, end: usize| {
            root.named_descendant_for_byte_range(start, end)
                .filter(|node| {
                    node.kind() == "identifier"
                        && node.start_byte() == start
                        && node.end_byte() == end
                })
        };
        let is_field = |parent: Node<'_>, field: &str, child: Node<'_>| {
            parent
                .child_by_field_name(field)
                .is_some_and(|candidate| candidate.id() == child.id())
        };
        let declarations = lexical.binding_identifier_ranges_at(name, byte);
        let declarations_are_primitive = !declarations.is_empty()
            && declarations.iter().all(|range| {
                identifier_at(range.start_byte, range.end_byte).is_some_and(|binder| {
                    binder.parent().is_some_and(|declarator| {
                        declarator.kind() == "variable_declarator"
                            && is_field(declarator, "name", binder)
                            && declarator
                                .child_by_field_name("value")
                                .is_none_or(|value| is_primitive_literal(source, value))
                    })
                })
            });
        declarations_are_primitive
            && lexical
                .binding_write_sites_at(name, byte)
                .into_iter()
                .all(|start| {
                    root.named_descendant_for_byte_range(start, start)
                        .filter(|written| {
                            written.kind() == "identifier" && written.start_byte() == start
                        })
                        .is_some_and(|written| {
                            written.parent().is_some_and(|write| match write.kind() {
                                "update_expression" => is_field(write, "argument", written),
                                "augmented_assignment_expression" => {
                                    is_field(write, "left", written)
                                        && write.child_by_field_name("operator").is_some_and(
                                            |operator| {
                                                !matches!(operator.kind(), "&&=" | "||=" | "??=")
                                            },
                                        )
                                }
                                "assignment_expression" => {
                                    is_field(write, "left", written)
                                        && write.child_by_field_name("right").is_some_and(|value| {
                                            is_primitive_literal(source, value)
                                        })
                                }
                                _ => false,
                            })
                        })
                })
    }

    /// The numeric guard one comparison over a plain identifier states: a
    /// self-comparison only NaN decides, or an ordered or equality comparison
    /// with a numeric literal (optionally under one direct unary minus). The
    /// predicates hold only for a Number subject; a consumer refines only a
    /// subject it already knows to hold one, so coercion and `valueOf`
    /// dispatch on any other operand stay open.
    fn numeric_guard(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        operator: &str,
        left: Node<'tree>,
        right: Node<'tree>,
    ) -> Result<Option<(GuardPredicate, Option<ValueId>)>, TsLoweringError> {
        let source = self.prepared.source();
        let relation = match operator {
            "<" => Some(IntegerComparison::LessThan),
            "<=" => Some(IntegerComparison::LessThanOrEqual),
            ">" => Some(IntegerComparison::GreaterThan),
            ">=" => Some(IntegerComparison::GreaterThanOrEqual),
            "===" | "==" | "!==" | "!=" => None,
            _ => return Ok(None),
        };
        if left.kind() == "identifier"
            && right.kind() == "identifier"
            && node_text(source, left).is_some_and(|name| node_text(source, right) == Some(name))
        {
            // Two reads of one binding in one comparison observe one value.
            // Strict self-order is false for every Number, so only equality
            // and non-strict order separate NaN from the rest.
            let nan_on_true = match operator {
                "!==" | "!=" => true,
                "===" | "==" | "<=" | ">=" => false,
                _ => return Ok(None),
            };
            let subject = self.node_value(builder, left)?;
            return Ok(Some((
                GuardPredicate::NanComparison { nan_on_true },
                Some(subject),
            )));
        }
        let (subject_node, constant_node, literal_on_left) =
            match (left.kind() == "identifier", right.kind() == "identifier") {
                (true, false) => (left, right, false),
                (false, true) => (right, left, true),
                (true, true) | (false, false) => return Ok(None),
            };
        if let Some(value) = boolean_literal_condition(constant_node) {
            let constant = match operator {
                // IsLooselyEqual converts a Boolean operand with ToNumber, so
                // `x == true` is exactly `x == 1` for every `x`. The literal's
                // own value stays the Boolean it evaluates to.
                "==" | "!=" => {
                    let metadata = self.value_mapping(builder, constant_node)?;
                    self.session.add_value_with_metadata(
                        builder,
                        metadata,
                        SemanticValueKind::UnsignedInteger(u128::from(value)),
                    )?
                }
                "===" | "!==" => self.node_value(builder, constant_node)?,
                _ => return Ok(None),
            };
            let subject = self.node_value(builder, subject_node)?;
            return Ok(Some((
                GuardPredicate::ConstantEquality {
                    negated: matches!(operator, "!==" | "!="),
                    constant,
                },
                Some(subject),
            )));
        }
        let Some(constant_kind) = signed_numeric_literal_kind(source, constant_node) else {
            return Ok(None);
        };
        let floating = matches!(constant_kind, SemanticValueKind::FloatingPoint { .. });
        let constant = self.node_value(builder, constant_node)?;
        let subject = self.node_value(builder, subject_node)?;
        let predicate = match relation {
            Some(relation) => {
                let relation = if literal_on_left {
                    relation.reverse()
                } else {
                    relation
                };
                if floating {
                    GuardPredicate::OrderedFloatComparison { relation, constant }
                } else {
                    GuardPredicate::OrderedIntegerComparison { relation, constant }
                }
            }
            // Loose equality with a Number constant coerces the other operand;
            // on a known Number subject it agrees with strict equality.
            None => GuardPredicate::ConstantEquality {
                negated: matches!(operator, "!==" | "!="),
                constant,
            },
        };
        Ok(Some((predicate, Some(subject))))
    }

    #[allow(clippy::too_many_arguments)]
    fn statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        attached_label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let scope = if let Some(label) = attached_label
            && !matches!(
                node.kind(),
                "while_statement"
                    | "do_statement"
                    | "for_statement"
                    | "for_in_statement"
                    | "switch_statement"
            ) {
            builder.push_scope(
                Some(scope),
                ScopeBinding::Breakable {
                    label: Some(Box::<str>::from(label)),
                    accepts_unlabeled: false,
                    break_target: next.point,
                    break_edge_kind: next.kind,
                },
            )?
        } else {
            scope
        };
        match node.kind() {
            "statement_block" => {
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() != "comment")
                    .collect::<Vec<_>>();
                self.schedule_statements(builder, entry, &children, next, scope, stack)
            }
            // The module body executes the file-scope statements. A file-scope
            // declaration is enumerated as a sibling of this frame, so the
            // body schedules only the statements it actually runs (#3374).
            "program" => {
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() != "comment" && !is_file_scope_declaration(*child))
                    .collect::<Vec<_>>();
                self.schedule_statements(builder, entry, &children, next, scope, stack)
            }
            "expression_statement" => {
                if let Some(expression) = first_named_child(node) {
                    stack.push(Work::Expression {
                        node: expression,
                        entry,
                        next,
                        scope,
                    });
                    Ok(())
                } else {
                    self.edge(builder, entry, next)
                }
            }
            "return_statement" => {
                let terminal = if let Some(value_node) = node
                    .child_by_field_name("argument")
                    .or_else(|| first_named_child(node))
                {
                    let point = self.point(builder, node, Vec::new())?;
                    let source = self.node_value(builder, value_node)?;
                    let value = self.value(builder, point, SemanticValueKind::Return)?;
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Return,
                            source,
                            target: value,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::ProcedureReturn { value: Some(value) },
                    )?;
                    stack.push(Work::Expression {
                        node: value_node,
                        entry,
                        next: EdgeTarget::normal(point),
                        scope,
                    });
                    point
                } else {
                    self.append_effect(
                        builder,
                        entry,
                        SemanticEffect::ProcedureReturn { value: None },
                    )?;
                    entry
                };
                self.abrupt(
                    builder,
                    terminal,
                    scope,
                    CompletionKind::Return,
                    None,
                    stack,
                )
            }
            "throw_statement" => {
                if let Some(value_node) = node
                    .child_by_field_name("argument")
                    .or_else(|| first_named_child(node))
                {
                    let point = self.point(builder, node, Vec::new())?;
                    let expression = self.node_value(builder, value_node)?;
                    let value = self.value(builder, point, SemanticValueKind::Exception)?;
                    self.transfer_plain_object_identity_from_node(value_node, value);
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source: expression,
                            target: value,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::Throw { value: Some(value) },
                    )?;
                    stack.push(Work::Expression {
                        node: value_node,
                        entry,
                        next: EdgeTarget::normal(point),
                        scope,
                    });
                    self.abrupt_throw(builder, point, scope, value, stack)
                } else {
                    self.append_effect(builder, entry, SemanticEffect::Throw { value: None })?;
                    self.abrupt(builder, entry, scope, CompletionKind::Throw, None, stack)
                }
            }
            "break_statement" | "continue_statement" => {
                let label = node
                    .child_by_field_name("label")
                    .and_then(|label| node_text(self.prepared.source(), label));
                let kind = if node.kind() == "break_statement" {
                    CompletionKind::Break
                } else {
                    CompletionKind::Continue
                };
                self.abrupt(builder, entry, scope, kind, label, stack)
            }
            "if_statement" => {
                let condition = required_field(node, "condition")?;
                let consequence = required_field(node, "consequence")?;
                let alternative = node
                    .child_by_field_name("alternative")
                    .map(if_alternative_body);
                let consequence_entry = self.point(builder, consequence, Vec::new())?;
                stack.push(Work::Statement {
                    node: consequence,
                    entry: consequence_entry,
                    next,
                    scope,
                });
                let alternative_target = if let Some(alternative) = alternative {
                    let alternative_entry = self.point(builder, alternative, Vec::new())?;
                    stack.push(Work::Statement {
                        node: alternative,
                        entry: alternative_entry,
                        next,
                        scope,
                    });
                    EdgeTarget::conditional_false(alternative_entry)
                } else {
                    EdgeTarget::conditional_false(next.point)
                };
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(consequence_entry),
                    when_false: alternative_target,
                    scope,
                    true_target: None,
                    false_target: None,
                });
                Ok(())
            }
            "while_statement" => {
                let condition = required_field(node, "condition")?;
                let body = required_field(node, "body")?;
                let body_entry = self.point(builder, body, Vec::new())?;
                self.session
                    .record_loop_site(builder, node, entry, body_entry)?;
                let loop_scope = builder.push_scope(
                    Some(scope),
                    ScopeBinding::Loop {
                        label: attached_label.map(Box::<str>::from),
                        break_target: next.point,
                        break_edge_kind: next.kind,
                        continue_target: entry,
                        continue_edge_kind: ControlEdgeKind::LoopBack,
                    },
                )?;
                stack.push(Work::Statement {
                    node: body,
                    entry: body_entry,
                    next: EdgeTarget::loop_back(entry),
                    scope: loop_scope,
                });
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(body_entry),
                    when_false: EdgeTarget::conditional_false(next.point),
                    scope: loop_scope,
                    true_target: None,
                    false_target: None,
                });
                Ok(())
            }
            "do_statement" => {
                let body = required_field(node, "body")?;
                let condition = required_field(node, "condition")?;
                let condition_entry = self.point(builder, condition, Vec::new())?;
                // A do body starts every iteration, so it is its own header.
                self.session.record_loop_site(builder, node, entry, entry)?;
                let loop_scope = builder.push_scope(
                    Some(scope),
                    ScopeBinding::Loop {
                        label: attached_label.map(Box::<str>::from),
                        break_target: next.point,
                        break_edge_kind: next.kind,
                        continue_target: condition_entry,
                        continue_edge_kind: ControlEdgeKind::Normal,
                    },
                )?;
                stack.push(Work::Condition {
                    node: condition,
                    entry: condition_entry,
                    when_true: EdgeTarget::loop_back(entry),
                    when_false: EdgeTarget::conditional_false(next.point),
                    scope: loop_scope,
                    true_target: None,
                    false_target: None,
                });
                stack.push(Work::Statement {
                    node: body,
                    entry,
                    next: EdgeTarget::normal(condition_entry),
                    scope: loop_scope,
                });
                Ok(())
            }
            "for_statement" => {
                self.for_statement(builder, node, entry, next, scope, attached_label, stack)
            }
            "for_in_statement" => {
                self.for_in_statement(builder, node, entry, next, scope, attached_label, stack)
            }
            "switch_statement" => {
                self.switch_statement(builder, node, entry, next, scope, attached_label, stack)
            }
            "try_statement" => self.try_statement(builder, node, entry, next, scope, stack),
            "labeled_statement" => {
                let body = required_field(node, "body")?;
                let label_node = required_field(node, "label")?;
                let label = node_text(self.prepared.source(), label_node).ok_or_else(|| {
                    TsLoweringError::Invalid("labeled statement has invalid source range".into())
                })?;
                if attached_label.is_some() {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::NonLocalControl,
                        SemanticGapKind::Unsupported,
                        "multiple labels attached to one statement are not yet represented exactly",
                    )?;
                }
                stack.push(Work::LabeledStatement {
                    node: body,
                    label,
                    entry,
                    next,
                    scope,
                });
                Ok(())
            }
            "using_declaration" => self.resource_declaration(builder, node, entry, scope, stack),
            "lexical_declaration" | "variable_declaration" => {
                if has_child_kind(node, "using") {
                    self.add_resource_cleanup_gaps(
                        builder,
                        entry,
                        "explicit resource-management cleanup is not yet lowered",
                    )?;
                }
                self.local_declaration(builder, node, entry, next, scope, stack)
            }
            "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "arrow_function" => self.callable_expression(builder, node, entry, next),
            "class_declaration" | "abstract_class_declaration" => {
                self.class_definition(builder, node, entry, next, scope, stack)
            }
            "method_definition"
            | "empty_statement"
            | "debugger_statement"
            | "ambient_declaration"
            | "function_signature"
            | "interface_declaration"
            | "type_alias_declaration"
            | "import_alias" => self.edge(builder, entry, next),
            "with_statement" => {
                let object = required_field(node, "object")?;
                let body = required_field(node, "body")?;
                let body_entry = self.point(builder, body, Vec::new())?;
                stack.push(Work::Statement {
                    node: body,
                    entry: body_entry,
                    next,
                    scope,
                });
                stack.push(Work::Expression {
                    node: object,
                    entry,
                    next: EdgeTarget::normal(body_entry),
                    scope,
                });
                Ok(())
            }
            "export_statement" => {
                if let Some(declaration) = node.child_by_field_name("declaration") {
                    stack.push(Work::Statement {
                        node: declaration,
                        entry,
                        next,
                        scope,
                    });
                    Ok(())
                } else if let Some(value) = node.child_by_field_name("value") {
                    stack.push(Work::Expression {
                        node: value,
                        entry,
                        next,
                        scope,
                    });
                    Ok(())
                } else {
                    self.edge(builder, entry, next)
                }
            }
            "import_statement" => self.edge(builder, entry, next),
            _ => self.unhandled_control_syntax(builder, node, entry, next),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        chain_skip: Option<EdgeTarget>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let chain_skip = chain_skip.or_else(|| continuous_optional_chain(node).then_some(next));
        let result = self.node_value(builder, node)?;
        // A lexically bound `undefined` (#17176) reads its binding exactly
        // like an identifier; the unbound global stays a plain constant.
        // Object-literal shorthand `{ a }` reads `a` exactly like `{ a: a }`.
        if (matches!(
            node.kind(),
            "identifier" | "this" | "shorthand_property_identifier"
        ) && !is_unbound_global_undefined(self.prepared.source(), node, self.lexical_bindings))
            || self.is_bound_undefined(node)
        {
            self.emit_lexical_input_flow(builder, node, entry, result)?;
            if self.is_module_const_read(node) {
                self.implicit_abort_route(builder, node, entry, scope, stack)?;
            }
        }
        match node.kind() {
            "new_expression"
                if self.is_proven_error_constructor(node)
                    && self.is_statically_nothrow_error_constructor(node) =>
            {
                self.error_constructor_expression(builder, node, entry, next, scope, stack)
            }
            "call_expression" | "new_expression" => {
                self.call_expression(builder, node, entry, next, scope, chain_skip, stack)
            }
            "class" => self.class_definition(builder, node, entry, next, scope, stack),
            "ternary_expression" => {
                let condition = required_field(node, "condition")?;
                let consequence = required_field(node, "consequence")?;
                let alternative = required_field(node, "alternative")?;
                let consequence_entry = self.point(builder, consequence, Vec::new())?;
                let alternative_entry = self.point(builder, alternative, Vec::new())?;
                let consequence_terminal = self.point(builder, consequence, Vec::new())?;
                let alternative_terminal = self.point(builder, alternative, Vec::new())?;
                for (arm, terminal) in [
                    (consequence, consequence_terminal),
                    (alternative, alternative_terminal),
                ] {
                    let source = self.node_value(builder, arm)?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source,
                            target: result,
                        },
                    )?;
                    self.edge(builder, terminal, next)?;
                }
                stack.push(Work::Expression {
                    node: alternative,
                    entry: alternative_entry,
                    next: EdgeTarget::normal(alternative_terminal),
                    scope,
                });
                stack.push(Work::Expression {
                    node: consequence,
                    entry: consequence_entry,
                    next: EdgeTarget::normal(consequence_terminal),
                    scope,
                });
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(consequence_entry),
                    when_false: EdgeTarget::conditional_false(alternative_entry),
                    scope,
                    true_target: None,
                    false_target: None,
                });
                Ok(())
            }
            "binary_expression" if matches!(short_circuit_operator(node), Some("&&" | "||")) => {
                let operator = short_circuit_operator(node).unwrap();
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.point(builder, right, Vec::new())?;
                let terminal = self.point(builder, right, Vec::new())?;
                let source = self.node_value(builder, right)?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source,
                        target: result,
                    },
                )?;
                self.edge(builder, terminal, next)?;
                let (when_true, when_false, true_target, false_target) = if operator == "&&" {
                    (
                        EdgeTarget::conditional_true(right_entry),
                        EdgeTarget::conditional_false(next.point),
                        None,
                        Some(result),
                    )
                } else {
                    (
                        EdgeTarget::conditional_true(next.point),
                        EdgeTarget::conditional_false(right_entry),
                        Some(result),
                        None,
                    )
                };
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                stack.push(Work::Condition {
                    node: left,
                    entry,
                    when_true,
                    when_false,
                    scope,
                    true_target,
                    false_target,
                });
                Ok(())
            }
            "binary_expression" if short_circuit_operator(node).is_some() => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.point(builder, right, Vec::new())?;
                let decision = self.point(builder, left, Vec::new())?;
                let left_terminal = self.point(builder, left, Vec::new())?;
                let right_terminal = self.point(builder, right, Vec::new())?;
                for (operand, terminal) in [(left, left_terminal), (right, right_terminal)] {
                    let source = self.node_value(builder, operand)?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source,
                            target: result,
                        },
                    )?;
                    self.edge(builder, terminal, next)?;
                }
                let when_true = EdgeTarget {
                    point: left_terminal,
                    kind: ControlEdgeKind::ConditionalTrue,
                };
                let when_false = EdgeTarget {
                    point: right_entry,
                    kind: ControlEdgeKind::ConditionalFalse,
                };
                let constant = self.is_proven_non_nullish_constant(left);
                if constant {
                    self.edge(builder, decision, when_true)?;
                    self.session.add_guard_fact(
                        builder,
                        decision,
                        GuardPredicate::ConstantBoolean { value: true },
                        None,
                        Some(GuardArm {
                            target_point: when_true.point,
                            kind: when_true.kind,
                        }),
                        None,
                    )?;
                } else {
                    self.edge(builder, decision, when_true)?;
                    self.edge(builder, decision, when_false)?;
                }
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next: EdgeTarget::normal(right_terminal),
                    scope,
                });
                stack.push(Work::Expression {
                    node: left,
                    entry,
                    next: EdgeTarget::normal(decision),
                    scope,
                });
                Ok(())
            }
            "await_expression" => self.await_expression(builder, node, entry, next, scope, stack),
            "yield_expression" => {
                let terminal = if node
                    .child_by_field_name("argument")
                    .or_else(|| first_named_child(node))
                    .is_some()
                {
                    self.point(builder, node, Vec::new())?
                } else {
                    entry
                };
                // Normal resumption retains the original continuation kind;
                // abrupt and absent resumption remain open through gaps.
                self.session.add_partial_generator_normal_continuation(
                    builder,
                    terminal,
                    next,
                    "yield suspension and resumption are not yet lowered",
                )?;
                // An abrupt resumption throws or returns at the yield. With
                // no handler or cleanup to enter, it leaves the procedure
                // without running more of its code.
                let discharge = if builder.throw_exits_procedure(scope)? {
                    brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::NonRejoiningExceptionalExit
                } else {
                    brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::None
                };
                self.session.add_gap_with_impacts_and_discharge(
                    builder,
                    terminal,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    brokk_bifrost_analysis::analyzer::semantic::SemanticGapImpacts::NONE,
                    SemanticGapKind::Unsupported,
                    discharge,
                    "abrupt generator resumption (throw or return) at a yield is not lowered",
                )?;
                let argument = node
                    .child_by_field_name("argument")
                    .or_else(|| first_named_child(node));
                if let Some(argument) = argument {
                    let argument_entry = self.point(builder, argument, Vec::new())?;
                    self.edge(builder, entry, EdgeTarget::normal(argument_entry))?;
                    stack.push(Work::Expression {
                        node: argument,
                        entry: argument_entry,
                        next: EdgeTarget::normal(terminal),
                        scope,
                    });
                    Ok(())
                } else {
                    Ok(())
                }
            }
            "method_definition"
                if node.parent().is_some_and(|p| p.kind() == "object")
                    && node
                        .child_by_field_name("name")
                        .is_some_and(|n| n.kind() == "computed_property_name") =>
            {
                let name = required_field(node, "name")?;
                let creation = self.point(builder, node, Vec::new())?;
                self.callable_expression(builder, node, creation, next)?;
                stack.push(Work::Expression {
                    node: name,
                    entry,
                    next: EdgeTarget::normal(creation),
                    scope,
                });
                Ok(())
            }
            kind if is_callable_kind(kind) => self.callable_expression(builder, node, entry, next),
            "parenthesized_expression" => {
                let value = node
                    .child_by_field_name("expression")
                    .or_else(|| brokk_bifrost_js_ts::ts_owners::ts_wrapper_operand(node));
                if let Some(value) = value {
                    // Parentheses end a continuous optional chain. The nested
                    // expression may start a new chain whose skip target is
                    // this wrapper's normal continuation.
                    let terminal = self.point(builder, node, Vec::new())?;
                    let inner = self.node_value(builder, value)?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source: inner,
                            target: result,
                        },
                    )?;
                    self.edge(builder, terminal, next)?;
                    stack.push(Work::Expression {
                        node: value,
                        entry,
                        next: EdgeTarget::normal(terminal),
                        scope,
                    });
                    Ok(())
                } else {
                    self.edge(builder, entry, next)
                }
            }
            "non_null_expression"
            | "as_expression"
            | "satisfies_expression"
            | "type_assertion"
            | "instantiation_expression" => {
                // The runtime instantiation operand is unfielded, as for the
                // other wrappers.
                if let Some(value) = ts_type_wrapper_operand(node) {
                    // These wrappers have no runtime effect: the operand's
                    // value is this node's value, exactly as parentheses do.
                    // Unlike parentheses, they do not end a continuous
                    // optional chain, so the incoming skip still propagates.
                    let terminal = self.point(builder, node, Vec::new())?;
                    let inner = self.node_value(builder, value)?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source: inner,
                            target: result,
                        },
                    )?;
                    self.edge(builder, terminal, next)?;
                    self.push_chain_expression(
                        stack,
                        value,
                        entry,
                        EdgeTarget::normal(terminal),
                        scope,
                        chain_skip,
                    );
                    Ok(())
                } else {
                    self.edge(builder, entry, next)
                }
            }
            "augmented_assignment_expression" if logical_assignment_operator(node).is_some() => {
                let operator = logical_assignment_operator(node).expect("guarded logical operator");
                let detail = format!(
                    "logical assignment operator {operator} is not yet lowered with conditional evaluation"
                );
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow,
                    SemanticGapKind::Unsupported,
                    &detail,
                )
            }
            "assignment_expression" if has_child_kind(node, "using") => {
                self.resource_assignment(builder, node, entry, scope, stack)
            }
            "assignment_expression" => {
                self.assignment_expression(builder, node, entry, next, scope, stack)
            }
            "member_expression" | "subscript_expression" => {
                self.member_expression(builder, node, entry, next, scope, chain_skip, stack)
            }
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "delete")
                    && node.child_by_field_name("argument").is_some_and(|arg| {
                        let target = Self::unwrap_reference_target(arg);
                        matches!(target.kind(), "member_expression" | "subscript_expression")
                    }) =>
            {
                self.delete_member_expression(builder, node, entry, next, scope, stack)
            }
            "unary_expression" | "binary_expression" => {
                if operation_can_throw_implicitly(node) {
                    self.implicit_abort_route(builder, node, entry, scope, stack)?;
                }
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() != "comment")
                    .collect::<Vec<_>>();
                let terminal = self.point(builder, node, Vec::new())?;
                let operands = children
                    .iter()
                    .map(|child| self.node_value(builder, *child))
                    .collect::<Result<Vec<_>, _>>()?;
                if let Some((operand, offset)) =
                    integer_offset_operand(self.prepared.source(), node)
                {
                    let source = self.node_value(builder, operand)?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::IntegerOffset { offset },
                            source,
                            target: result,
                        },
                    )?;
                } else if !js_ts_operator_result_is_data_free(node) {
                    self.session
                        .append_language_defined_value_flows(builder, terminal, operands, result)?;
                }
                self.edge(builder, terminal, next)?;
                let operation = if operation_can_throw_implicitly(node) {
                    let point = self.point(builder, node, Vec::new())?;
                    self.implicit_abort_route(builder, node, point, scope, stack)?;
                    let op = node.child_by_field_name("operator").map(|op| op.kind());
                    let may_call = node.has_error()
                        || node.is_missing()
                        || match op {
                            Some("in") => !children
                                .first()
                                .is_some_and(|left| left.kind() == "private_property_identifier"),
                            Some("instanceof") => !children
                                .get(1)
                                .is_some_and(|right| Self::expression_result_is_primitive(*right)),
                            Some("==" | "!=") => {
                                !children
                                    .iter()
                                    .any(|child| Self::syntactically_nullish(*child))
                                    && children
                                        .iter()
                                        .any(|child| !Self::expression_result_is_primitive(*child))
                            }
                            Some(
                                "+" | "-" | "~" | "*" | "/" | "%" | "**" | "<<" | ">>" | ">>>"
                                | "&" | "|" | "^" | "<" | "<=" | ">" | ">=",
                            ) => children
                                .iter()
                                .any(|child| !Self::expression_result_is_primitive(*child)),
                            _ => false,
                        };
                    if may_call {
                        self.add_gap(
                            builder,
                            point,
                            SemanticGapSubject::Point,
                            SemanticCapability::Calls,
                            SemanticGapKind::Unknown,
                            "operator coercion may invoke user code and change state",
                        )?;
                    }
                    self.edge(builder, point, EdgeTarget::normal(terminal))?;
                    point
                } else {
                    terminal
                };
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(operation),
                    scope,
                    stack,
                )
            }
            "object" | "array" => {
                // The literal's creation completes after its members
                // evaluate, so the allocation sits on a terminal point the
                // member expressions flow into.
                let terminal = self.point(builder, node, Vec::new())?;
                let allocation_kind = if node.kind() == "array" {
                    AllocationKind::Array
                } else {
                    AllocationKind::Object
                };
                self.session
                    .add_allocation(builder, terminal, result, allocation_kind)?;
                if node.kind() == "array" {
                    let mut cursor = node.walk();
                    let mut index = 0_u64;
                    let mut unknown = false;
                    for child in node.children(&mut cursor) {
                        if child.is_extra() || child.kind() == "comment" {
                            continue;
                        }
                        if child.kind() == "," {
                            index += 1;
                            continue;
                        }
                        if matches!(child.kind(), "[" | "]") {
                            continue;
                        }
                        if !child.is_named()
                            || child.kind() == "spread_element"
                            || child.is_error()
                            || child.is_missing()
                        {
                            unknown = true;
                            continue;
                        }
                        if unknown {
                            continue;
                        }
                        let value = self.node_value(builder, child)?;
                        let index_value =
                            self.synthetic_constant_index_value(builder, node, index)?;
                        let location = self.session.add_memory_location(builder, terminal, MemoryLocationKind::Index {
                            base: result, index: Some(index_value), constant_index: Some(u128::from(index)),
                            identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                        })?;
                        self.append_effect(
                            builder,
                            terminal,
                            SemanticEffect::MemoryStore {
                                kind: MemoryAccessKind::Index,
                                location,
                                value,
                            },
                        )?;
                    }
                    if unknown {
                        self.session.add_partitioned_gap(
                            builder,
                            terminal,
                            SemanticGapSubject::Value(result),
                            SemanticCapability::IndexMemory,
                            SemanticGapImpacts::single(SemanticGapImpact::HeapWrite),
                            SemanticGapKind::Unsupported,
                            "array literal element stores are not fully modeled",
                        )?;
                    }

                // A plain literal names each member by a distinct stable key,
                // so every data property is one store into the fresh object.
                } else if is_plain_object_literal(self.prepared.source(), node) {
                    let local = node
                        .parent()
                        .filter(|parent| {
                            parent.kind() == "variable_declarator"
                                && parent.child_by_field_name("value") == Some(node)
                        })
                        .and_then(|parent| parent.child_by_field_name("name"))
                        .filter(|name| name.kind() == "identifier");
                    for member in named_children(node) {
                        let (key, value) = match member.kind() {
                            "shorthand_property_identifier" => (member, member),
                            "pair" => (
                                required_field(member, "key")?,
                                required_field(member, "value")?,
                            ),
                            _ => continue,
                        };
                        let member = if let Some(local) = local {
                            self.plain_object_member_locator(local, key)?
                        } else {
                            self.memory_member_locator(key)?
                        };
                        let value = self.node_value(builder, value)?;
                        let location = self.session.add_memory_location(
                            builder,
                            terminal,
                            MemoryLocationKind::Field {
                                base: result,
                                member,
                            },
                        )?;
                        self.append_effect(
                            builder,
                            terminal,
                            SemanticEffect::MemoryStore {
                                kind: MemoryAccessKind::Field,
                                location,
                                value,
                            },
                        )?;
                    }
                } else {
                    self.session.add_gap_with_impacts_and_discharge(
                        builder,
                        terminal,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Values,
                        SemanticGapImpacts::NONE,
                        SemanticGapKind::Unsupported,
                        brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency,
                        "non-plain object literal property stores are not modeled",
                    )?;
                }
                self.edge(builder, terminal, next)?;
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() != "comment")
                    .collect::<Vec<_>>();
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "augmented_assignment_expression" => {
                self.augmented_assignment_expression(builder, node, entry, next, scope, stack)
            }
            "template_string" | "template_substitution" => {
                let substitutions = named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() == "template_substitution")
                    .collect::<Vec<_>>();
                // A template with no substitution is a plain string literal:
                // it takes the shared expression-children path so its value
                // keeps the string intrinsic's own shape.
                if node.kind() == "template_string" && substitutions.is_empty() {
                    self.expression_children(builder, node, entry, next, scope, stack)
                } else {
                    // A template string derives its value from every substituted
                    // expression, and a substitution from the expression it
                    // renders. String conversion stays unrefined behind the gap,
                    // but the operands flow into the result the way they do for
                    // `a + b`.
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unknown,
                        "template-string conversion requires value refinement",
                    )?;
                    let terminal = self.point(builder, node, Vec::new())?;
                    let result = self.node_value(builder, node)?;
                    // A template string reads its substitutions; a substitution
                    // reads the expression it renders.
                    let operands = if node.kind() == "template_string" {
                        substitutions.clone()
                    } else {
                        named_children(node)
                            .into_iter()
                            .filter(|child| child.kind() != "comment")
                            .collect()
                    };
                    let operand_values = operands
                        .iter()
                        .map(|child| self.node_value(builder, *child))
                        .collect::<Result<Vec<_>, _>>()?;
                    self.session.append_language_defined_value_flows(
                        builder,
                        terminal,
                        operand_values,
                        result,
                    )?;
                    self.edge(builder, terminal, next)?;
                    let tagged = node.parent().is_some_and(|parent| {
                        parent.kind() == "call_expression"
                            && parent
                                .child_by_field_name("arguments")
                                .is_some_and(|arg| arg.id() == node.id())
                    });
                    if node.kind() == "template_string" && !tagged {
                        // Reads in substitutions lack their own exceptional edges.
                        self.implicit_abort_route(builder, node, entry, scope, stack)?;
                        // Each substitution is converted before evaluating the next one.
                        let mut next_operand = terminal;
                        for operand in operands.iter().rev() {
                            let conversion = self.point(builder, *operand, Vec::new())?;
                            self.implicit_abort_route(builder, node, conversion, scope, stack)?;
                            let values = named_children(*operand)
                                .into_iter()
                                .filter(|child| !child.is_extra())
                                .collect::<Vec<_>>();
                            if operand.has_error()
                                || operand.is_missing()
                                || node.has_error()
                                || node.is_missing()
                                || values.len() != 1
                                || !Self::expression_result_is_primitive(values[0])
                            {
                                self.add_gap(
                                    builder,
                                    conversion,
                                    SemanticGapSubject::Point,
                                    SemanticCapability::Calls,
                                    SemanticGapKind::Unknown,
                                    "template substitution conversion may invoke user code",
                                )?;
                            }
                            self.edge(builder, conversion, EdgeTarget::normal(next_operand))?;
                            let operand_entry = self.point(builder, *operand, Vec::new())?;
                            stack.push(Work::Expression {
                                node: *operand,
                                entry: operand_entry,
                                next: EdgeTarget::normal(conversion),
                                scope,
                            });
                            next_operand = operand_entry;
                        }
                        self.edge(builder, entry, EdgeTarget::normal(next_operand))
                    } else {
                        self.schedule_expressions(
                            builder,
                            entry,
                            &operands,
                            EdgeTarget::normal(terminal),
                            scope,
                            stack,
                        )
                    }
                }
            }
            "update_expression" => self.update_expression(builder, node, entry, next, scope, stack),
            "sequence_expression" => {
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() != "comment")
                    .collect::<Vec<_>>();
                if let Some(last) = children.last().copied() {
                    let terminal = self.point(builder, node, Vec::new())?;
                    let source = self.node_value(builder, last)?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source,
                            target: result,
                        },
                    )?;
                    self.edge(builder, terminal, next)?;
                    self.schedule_expressions(
                        builder,
                        entry,
                        &children,
                        EdgeTarget::normal(terminal),
                        scope,
                        stack,
                    )
                } else {
                    self.expression_children(builder, node, entry, next, scope, stack)
                }
            }
            "computed_property_name" => {
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| !child.is_extra())
                    .collect::<Vec<_>>();
                let key = if children.len() == 1 {
                    Some(children[0])
                } else {
                    None
                };
                let conversion = self.property_key_step(builder, key, node, next, scope, stack)?;
                self.schedule_expressions(builder, entry, &children, conversion, scope, stack)
            }
            "spread_element"
                if node
                    .parent()
                    .is_some_and(|parent| matches!(parent.kind(), "array" | "object")) =>
            {
                let operation = self.point(builder, node, Vec::new())?;
                self.session.add_gap_with_impacts(
                    builder,
                    operation,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                        .with(SemanticGapImpact::HeapWrite)
                        .with(SemanticGapImpact::Aliasing),
                    SemanticGapKind::Unknown,
                    "literal spread may invoke user code and mutate state",
                )?;
                self.implicit_abort_route(builder, node, operation, scope, stack)?;
                self.edge(builder, operation, next)?;
                self.expression_children(
                    builder,
                    node,
                    entry,
                    EdgeTarget::normal(operation),
                    scope,
                    stack,
                )
            }
            "pair"
            | "spread_element"
            | "jsx_expression"
            | "jsx_attribute"
            | "jsx_opening_element"
            | "jsx_closing_element" => {
                if operation_can_throw_implicitly(node) {
                    self.implicit_abort_route(builder, node, entry, scope, stack)?;
                }
                self.expression_children(builder, node, entry, next, scope, stack)
            }
            "jsx_element" | "jsx_self_closing_element" | "jsx_fragment" => {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "JSX runtime construction depends on the configured JSX transform",
                )?;
                let construction = self.point(builder, node, Vec::new())?;
                self.add_gap(
                    builder,
                    construction,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "JSX runtime construction depends on the configured JSX transform",
                )?;
                self.implicit_abort_route(builder, node, construction, scope, stack)?;
                self.edge(builder, construction, next)?;
                self.expression_children(
                    builder,
                    node,
                    entry,
                    EdgeTarget::normal(construction),
                    scope,
                    stack,
                )
            }
            kind if is_runtime_leaf(kind) => self.edge(builder, entry, next),
            _ => self.unhandled_control_syntax(builder, node, entry, next),
        }
    }

    fn push_chain_expression(
        &self,
        stack: &mut Vec<Work<'tree>>,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        chain_skip: Option<EdgeTarget>,
    ) {
        if let Some(skip) = chain_skip
            && continuous_optional_chain(node)
        {
            stack.push(Work::ChainedExpression {
                node,
                entry,
                next,
                scope,
                skip,
            });
        } else {
            stack.push(Work::Expression {
                node,
                entry,
                next,
                scope,
            });
        }
    }

    fn class_definition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let evaluation = class_definition_expressions(node, self.session.cancellation()).map_err(
            |LoweringCancelled| TsLoweringError::Cancelled(Box::new(builder.prospective_work())),
        )?;
        if evaluation.has_decorators {
            return self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unsupported,
                "class and member decorator evaluation order is not yet lowered",
            );
        }
        self.schedule_expressions(builder, entry, &evaluation.expressions, next, scope, stack)
    }

    #[allow(clippy::too_many_arguments)]
    fn member_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        chain_skip: Option<EdgeTarget>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let object = required_field(node, "object")?;
        if Self::statically_throwing_reference(node, false)? {
            return self.abort_property_reference(builder, node, node, entry, None, scope, stack);
        }
        let access = self.point(builder, node, Vec::new())?;
        // A field read on an established plain object local resolves to a
        // data property of the local literal: no accessor, proxy trap, or
        // unresolved field identity remains, so neither gap applies.
        let index = (node.kind() == "subscript_expression")
            .then(|| required_field(node, "index"))
            .transpose()?;
        let established_plain_base =
            node.kind() == "member_expression" && self.established_plain_object_base(node, object);
        let established_array_element = node.kind() == "member_expression"
            && self.established_array_element_object(node, object)
            && node
                .child_by_field_name("property")
                .and_then(|property| stable_member_key(self.prepared.source(), property))
                .is_some_and(|field| field.as_ref() != "property_identifier:__proto__");
        let established_array_base =
            index.is_some_and(|index| self.established_array_base(node, object, index));
        let established_switch_string_index = index.is_some()
            && super::constant_string_selector::switch_selector_string_value(
                node,
                self.prepared.source(),
            )
            .is_some();
        if !established_plain_base
            && !established_array_base
            && !established_array_element
            && !established_switch_string_index
        {
            self.implicit_exception_gap(builder, access, scope, node)?;
        }
        if node.kind() == "subscript_expression" {
            let index = index.expect("subscript expressions have an index field");
            if !established_switch_string_index {
                let base = self.node_value(builder, object)?;
                let index_value = self.index_value(builder, index)?;
                let result = self.node_value(builder, node)?;
                let runtime_key = brokk_bifrost_js_ts::syntax::static_runtime_keyed_access(
                    node,
                    self.lexical_bindings,
                    self.prepared.source(),
                );
                let location_kind = match runtime_key.as_ref() {
                    Some(brokk_bifrost_js_ts::syntax::JsTsRuntimeAccessKey::Property(key)) => {
                        MemoryLocationKind::Property {
                            base,
                            key: key.clone(),
                        }
                    }
                    Some(brokk_bifrost_js_ts::syntax::JsTsRuntimeAccessKey::Index(index)) => {
                        MemoryLocationKind::Index {
                            base,
                            index: Some(index_value),
                            constant_index: Some(u128::from(*index)),
                            identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                        }
                    }
                    None => MemoryLocationKind::Index {
                        base,
                        index: Some(index_value),
                        constant_index: constant_array_index(self.prepared.source(), index).map(u128::from),
                        identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                    },
                    Some(brokk_bifrost_js_ts::syntax::JsTsRuntimeAccessKey::Dynamic)
                    | Some(brokk_bifrost_js_ts::syntax::JsTsRuntimeAccessKey::Unsupported) => {
                        unreachable!("runtime keyed access helper only returns static keys")
                    }
                };
                let property_access = matches!(&location_kind, MemoryLocationKind::Property { .. });
                let location = self
                    .session
                    .add_memory_location(builder, access, location_kind)?;
                self.append_effect(
                    builder,
                    access,
                    SemanticEffect::MemoryLoad {
                        kind: if property_access {
                            MemoryAccessKind::Property
                        } else {
                            MemoryAccessKind::Index
                        },
                        location,
                        result,
                    },
                )?;
                if property_access {
                    self.add_field_identity_gap(builder, access, location)?;
                } else if !established_array_base {
                    self.add_index_identity_gap(builder, access, location)?;
                }
            } else {
                self.node_value(builder, node)?;
            }
        } else {
            let property = required_field(node, "property")?;
            let base = self.node_value(builder, object)?;
            let result = self.node_value(builder, node)?;
            let element_member = self.array_element_member_locator(node, object, property);
            let established_array_element_field = element_member.is_some();
            let member = if let Some(member) = element_member {
                member
            } else {
                self.plain_object_member_locator(object, property)?
            };
            let location_kind =
                if let Some(brokk_bifrost_js_ts::syntax::JsTsRuntimeAccessKey::Property(key)) =
                    brokk_bifrost_js_ts::syntax::static_runtime_keyed_access(
                        node,
                        self.lexical_bindings,
                        self.prepared.source(),
                    )
                {
                    MemoryLocationKind::Property { base, key }
                } else {
                    MemoryLocationKind::Field { base, member }
                };
            let access_kind = if matches!(location_kind, MemoryLocationKind::Property { .. }) {
                MemoryAccessKind::Property
            } else {
                MemoryAccessKind::Field
            };
            let location = self
                .session
                .add_memory_location(builder, access, location_kind)?;
            // A member read in callee position asks the call's own question:
            // which procedure does this property name here. The call site
            // publishes that question itself (its Calls, CallableReferences,
            // and DynamicDispatch gaps name prototype, accessor, proxy, and
            // runtime mutation explicitly), and the workspace dispatch
            // resolver answers it, so a second field-identity gap on the same
            // read would keep the answered question open forever (#2717).
            let callee_position = node.parent().is_some_and(|parent| {
                parent.kind() == "call_expression"
                    && parent.child_by_field_name("function") == Some(node)
            });
            if !established_plain_base && !established_array_element_field && !callee_position {
                self.add_field_identity_gap(builder, access, location)?;
            }
            self.append_effect(
                builder,
                access,
                SemanticEffect::MemoryLoad {
                    kind: access_kind,
                    location,
                    result,
                },
            )?;
        }
        self.edge(builder, access, next)?;
        let access_next = if let Some(index) = index {
            self.property_key_step(
                builder,
                Some(index),
                node,
                EdgeTarget::normal(access),
                scope,
                stack,
            )?
        } else {
            EdgeTarget::normal(access)
        };

        let after_object = if node.child_by_field_name("optional_chain").is_some()
            || has_child_kind(node, "optional_chain")
        {
            let decision = self.point(builder, node, Vec::new())?;
            let skip = chain_skip.unwrap_or(next);
            self.edge(builder, decision, EdgeTarget::conditional_false(skip.point))?;
            if let Some(index) = index {
                let index_entry = self.point(builder, index, Vec::new())?;
                self.edge(builder, decision, EdgeTarget::conditional_true(index_entry))?;
                stack.push(Work::Expression {
                    node: index,
                    entry: index_entry,
                    next: access_next,
                    scope,
                });
            } else {
                self.edge(builder, decision, EdgeTarget::conditional_true(access))?;
            }
            decision
        } else if let Some(index) = index {
            let index_entry = self.point(builder, index, Vec::new())?;
            stack.push(Work::Expression {
                node: index,
                entry: index_entry,
                next: access_next,
                scope,
            });
            index_entry
        } else {
            access
        };

        let object_entry = self.point(builder, object, Vec::new())?;
        self.edge(builder, entry, EdgeTarget::normal(object_entry))?;
        self.push_chain_expression(
            stack,
            object,
            object_entry,
            EdgeTarget::normal(after_object),
            scope,
            chain_skip,
        );
        Ok(())
    }

    fn unwrap_reference_target(mut target: Node<'tree>) -> Node<'tree> {
        loop {
            let unwrapped = ts_unwrap_expression(target).unwrap_or(target);
            if let Some(inner) = ts_type_wrapper_operand(unwrapped) {
                target = inner;
            } else {
                return unwrapped;
            }
        }
    }

    fn delete_member_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        self.implicit_abort_route(builder, node, entry, scope, stack)?;
        let argument = required_field(node, "argument")?;
        let target = Self::unwrap_reference_target(argument);
        let object = required_field(target, "object")?;
        if Self::statically_throwing_reference(target, true)? {
            return self.abort_property_reference(builder, node, target, entry, None, scope, stack);
        }
        let delete = self.point(builder, node, Vec::new())?;
        self.record_implicit_call_marker(
            builder,
            delete,
            "property deletion may invoke user code",
        )?;
        self.implicit_abort_route(builder, node, delete, scope, stack)?;
        let delete_write = self.point(builder, node, Vec::new())?;
        self.session.add_gap_with_impacts(
            builder,
            delete_write,
            SemanticGapSubject::Point,
            if target.kind() == "subscript_expression" {
                SemanticCapability::IndexMemory
            } else {
                SemanticCapability::FieldMemory
            },
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unsupported,
            "property deletion memory mutation is not yet lowered",
        )?;
        self.implicit_abort_route(builder, node, delete_write, scope, stack)?;
        self.edge(builder, delete, EdgeTarget::normal(delete_write))?;
        self.edge(builder, delete_write, next)?;
        let operation = if target.kind() == "subscript_expression" {
            let index = required_field(target, "index")?;
            let conversion = self.property_key_step(
                builder,
                Some(index),
                target,
                EdgeTarget::normal(delete),
                scope,
                stack,
            )?;
            let index_entry = self.point(builder, index, Vec::new())?;
            stack.push(Work::Expression {
                node: index,
                entry: index_entry,
                next: conversion,
                scope,
            });
            index_entry
        } else {
            delete
        };
        let after_object = if target.child_by_field_name("optional_chain").is_some()
            || has_child_kind(target, "optional_chain")
        {
            let decision = self.point(builder, target, Vec::new())?;
            self.edge(builder, decision, EdgeTarget::conditional_false(next.point))?;
            self.edge(builder, decision, EdgeTarget::conditional_true(operation))?;
            decision
        } else {
            operation
        };
        self.push_chain_expression(
            stack,
            object,
            entry,
            EdgeTarget::normal(after_object),
            scope,
            Some(next),
        );
        Ok(())
    }

    /// Publish the claim a property or index read makes about the runtime
    /// behavior its access can have, and the claim an operation that does not
    /// model its implicit abort route makes instead.
    ///
    /// A property or index read carries no downstream impact and a reviewed
    /// runtime model retires it, so it never opens a caller's return evidence.
    /// An operator that lowers its abort through
    /// [`Self::implicit_abort_route`] publishes no claim at all: the route
    /// answers whether the abort can carry a store.
    fn implicit_exception_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        scope: ScopeFrameId,
        node: Node<'tree>,
    ) -> Result<(), TsLoweringError> {
        let detail = match node.kind() {
            "member_expression" | "subscript_expression" => {
                "implicit exceptions from property access, accessors, or proxies are not yet lowered"
            }
            _ => {
                "implicit exceptions from runtime coercion or operator dispatch are not yet lowered"
            }
        };
        if matches!(node.kind(), "member_expression" | "subscript_expression") {
            self.session.add_gap_with_impacts_and_discharge(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                brokk_bifrost_analysis::analyzer::semantic::SemanticGapImpacts::NONE,
                SemanticGapKind::Unsupported,
                brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::RuntimeReadBehavior,
                detail,
            )?;
            return Ok(());
        }
        // The omitted implicit-exception edge can only unwind out of this
        // procedure when the throw route has no handler or cleanup to enter,
        // so it can neither resume normal evaluation nor run cleanup user
        // code. An active handler or cleanup keeps the discharge closed.
        let discharge = if builder.throw_exits_procedure(scope)? {
            brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::NonRejoiningExceptionalExit
        } else {
            brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::None
        };
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            brokk_bifrost_analysis::analyzer::semantic::SemanticGapImpacts::NONE,
            SemanticGapKind::Unsupported,
            discharge,
            detail,
        )?;
        Ok(())
    }

    /// Lower the route an operation's implicit exception takes, to the
    /// enclosing handler or cleanup, or to the exceptional exit when this
    /// procedure has none.
    ///
    /// The modeled edge is why the operations that call this publish no
    /// implicit-exception gap: the route, not a discharge, answers whether the
    /// abort can carry a store. A `Point`-scoped "not lowered" claim instead
    /// left every caller's matched exceptional return unproven and partial, so
    /// no procedure containing a coercing operator could ever be a complete
    /// callee (#3528).
    ///
    /// The edge leaves `operation`, the point that carries the operation's own
    /// effect, so every value its operands established is already live on the
    /// abort path. The failing operation's exception object is a fresh value
    /// this adapter does not type.
    fn implicit_abort_route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let Some(route) = builder
            .resolve_completion(scope, &CompletionRequest::new(CompletionKind::Throw, None))?
        else {
            return Err(TsLoweringError::Invalid(
                "implicit abort has no matching structured continuation".into(),
            ));
        };
        let abort = self.point(builder, node, Vec::new())?;
        if let Some(binder) = self
            .catch_binders
            .get(&route.destination().target())
            .copied()
        {
            let thrown = self.value(builder, abort, SemanticValueKind::Exception)?;
            self.append_effect(
                builder,
                abort,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: thrown,
                    target: binder,
                },
            )?;
        }
        self.edge(builder, operation, EdgeTarget::exceptional(abort))?;
        self.route(builder, abort, &route, stack)
    }

    fn resource_assignment(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let initializer = required_field(node, "right")?;
        let terminal = self.point(builder, node, Vec::new())?;
        self.add_resource_cleanup_gaps(
            builder,
            terminal,
            "using declaration disposal and cleanup are not yet lowered",
        )?;
        if node
            .parent()
            .is_some_and(|parent| parent.kind() == "await_expression")
        {
            self.add_gap(
                builder,
                terminal,
                SemanticGapSubject::Point,
                SemanticCapability::AsyncSuspendResume,
                SemanticGapKind::Unsupported,
                "await-using asynchronous disposal suspension and resumption are not yet lowered",
            )?;
        }
        let initializer_entry = self.point(builder, initializer, Vec::new())?;
        self.edge(builder, entry, EdgeTarget::normal(initializer_entry))?;
        stack.push(Work::Expression {
            node: initializer,
            entry: initializer_entry,
            next: EdgeTarget::normal(terminal),
            scope,
        });
        Ok(())
    }

    fn resource_declaration(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let terminal = self.point(builder, node, Vec::new())?;
        self.add_resource_cleanup_gaps(
            builder,
            terminal,
            "using declaration disposal and cleanup are not yet lowered",
        )?;
        if has_child_kind(node, "await") {
            self.add_gap(
                builder,
                terminal,
                SemanticGapSubject::Point,
                SemanticCapability::AsyncSuspendResume,
                SemanticGapKind::Unsupported,
                "await-using asynchronous disposal suspension and resumption are not yet lowered",
            )?;
        }
        let initializers = declaration_initializers(node);
        self.schedule_expressions(
            builder,
            entry,
            &initializers,
            EdgeTarget::normal(terminal),
            scope,
            stack,
        )
    }

    fn unhandled_control_syntax(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        _next: EdgeTarget,
    ) -> Result<(), TsLoweringError> {
        let detail = format!(
            "{} runtime/control syntax is not yet lowered structurally",
            node.kind()
        );
        self.add_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unsupported,
            &detail,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn for_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let body = required_field(node, "body")?;
        let initializer = node
            .child_by_field_name("initializer")
            .filter(|initializer| initializer.kind() != "empty_statement");
        let condition = node
            .child_by_field_name("condition")
            .filter(|condition| condition.kind() != "empty_statement");
        let increment = node.child_by_field_name("increment");
        let condition_entry = match condition {
            Some(condition) => self.point(builder, condition, Vec::new())?,
            None => self.point(builder, node, Vec::new())?,
        };
        let body_entry = self.point(builder, body, Vec::new())?;
        // Updates run before the condition, which starts every iteration.
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let initial_condition_target = condition
            .zip(increment)
            .filter(|(condition, increment)| {
                counted_for_starts_true(self.prepared.source(), initializer, *condition, *increment)
            })
            .map_or(EdgeTarget::normal(condition_entry), |_| {
                EdgeTarget::normal(body_entry)
            });
        let increment_entry = increment
            .map(|increment| self.point(builder, increment, Vec::new()))
            .transpose()?;
        let initializers = initializer.map(|initializer| (initializer, entry));
        let updates = increment.zip(increment_entry);
        schedule_loop_flow(
            builder,
            &self.session,
            entry,
            next,
            scope,
            label.map(Box::<str>::from),
            initializers.as_slice(),
            condition.map(|condition| (condition, condition_entry)),
            condition_entry,
            initial_condition_target,
            (body, body_entry),
            updates.as_slice(),
            stack,
            |node, entry, next, scope| {
                if matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
                    Work::Statement {
                        node,
                        entry,
                        next,
                        scope,
                    }
                } else {
                    Work::Expression {
                        node,
                        entry,
                        next,
                        scope,
                    }
                }
            },
            |node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
            },
            |node, entry, next, scope| Work::Statement {
                node,
                entry,
                next,
                scope,
            },
            |node, entry, when_true, when_false, scope| {
                Work::condition(node, entry, when_true, when_false, scope, None, None)
            },
        )
        .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    fn for_in_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        if node.child_by_field_name("value").is_some() {
            return self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unsupported,
                "legacy for-in binding initializers are not yet lowered in specification order",
            );
        }
        let body = required_field(node, "body")?;
        let left = required_field(node, "left")?;
        let right = required_field(node, "right")?;
        let test = self.point(builder, node, Vec::new())?;
        let left_entry = self.point(builder, left, Vec::new())?;
        let body_entry = self.point(builder, body, Vec::new())?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: label.map(Box::<str>::from),
                break_target: next.point,
                break_edge_kind: next.kind,
                continue_target: test,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::loop_back(test),
            scope: loop_scope,
        });
        let exact_iteration = node
            .child_by_field_name("operator")
            .is_some_and(|operator| operator.kind() == "of")
            .then(|| self.object_entries_iteration(right))
            .flatten();
        let exact_entries = if let Some(iteration) = exact_iteration {
            self.emit_entry_iteration_binding(builder, left, left_entry, iteration)?
        } else {
            false
        };
        if !exact_entries {
            let target = ts_unwrap_expression(left).unwrap_or(left);
            if target.kind() == "identifier" || self.is_bound_undefined(target) {
                if !["var", "let", "const"]
                    .into_iter()
                    .any(|kind| has_child_kind(node, kind))
                {
                    let binding = node_text(self.prepared.source(), target)
                        .and_then(|name| self.local_binding_at(name, target.start_byte()))
                        .map(|binding| binding.binding);
                    self.append_lexical_write_gaps(builder, left_entry, target, binding)?;
                }
                self.append_destructuring_binder_write(builder, left_entry, target, None)?;
                self.edge(builder, left_entry, EdgeTarget::normal(body_entry))?;
            } else if matches!(target.kind(), "array_pattern" | "object_pattern") {
                stack.push(Work::Expression {
                    node: left,
                    entry: left_entry,
                    next: EdgeTarget::normal(body_entry),
                    scope: loop_scope,
                });
            } else {
                self.add_gap(
                    builder,
                    left_entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::LocalFlow,
                    SemanticGapKind::Unsupported,
                    "for-in/of assignment target is not yet lowered",
                )?;
                stack.push(Work::Expression {
                    node: left,
                    entry: left_entry,
                    next: EdgeTarget::normal(body_entry),
                    scope: loop_scope,
                });
            }
        } else {
            self.edge(builder, left_entry, EdgeTarget::normal(body_entry))?;
        }
        let is_await = has_child_kind(node, "await");
        let is_using = has_child_kind(node, "using");
        if is_using {
            self.add_resource_cleanup_gaps(
                builder,
                test,
                "for-using per-iteration disposal and cleanup are not yet lowered",
            )?;
            if is_await {
                self.add_gap(
                    builder,
                    test,
                    SemanticGapSubject::Point,
                    SemanticCapability::AsyncSuspendResume,
                    SemanticGapKind::Unsupported,
                    "for-await-using asynchronous disposal suspension and resumption are not yet lowered",
                )?;
            }
        } else if is_await {
            self.add_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::AsyncSuspendResume,
                SemanticGapKind::Unsupported,
                "for-await async-iterator suspension and resumption are not yet lowered",
            )?;
        }
        {
            self.edge(builder, test, EdgeTarget::conditional_true(left_entry))?;
            self.edge(builder, test, EdgeTarget::conditional_false(next.point))?;
        }
        stack.push(Work::Expression {
            node: right,
            entry,
            next: EdgeTarget::normal(test),
            scope: loop_scope,
        });
        Ok(())
    }

    fn emit_entry_iteration_binding(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        left: Node<'tree>,
        point: ProgramPointId,
        iteration: EntryIteration,
    ) -> Result<bool, TsLoweringError> {
        let Some([key, value]) = two_entry_binders(left) else {
            return Ok(false);
        };
        let key_name = node_text(self.prepared.source(), key).ok_or_else(|| {
            TsLoweringError::Invalid("Object.entries key binder has invalid source range".into())
        })?;
        let value_name = node_text(self.prepared.source(), value).ok_or_else(|| {
            TsLoweringError::Invalid("Object.entries value binder has invalid source range".into())
        })?;
        let key_target = self.local_at(key_name, key.start_byte());
        let value_target = self.local_at(value_name, value.start_byte());
        let (Some(key_target), Some(value_target)) = (key_target, value_target) else {
            return Ok(false);
        };
        let key_value = self.value(
            builder,
            point,
            SemanticValueKind::LanguageDefined("object.entries.key".into()),
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target: key_target,
                value: key_value,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::LanguageDefined,
                source: key_value,
                target: key_target,
            },
        )?;
        for member in iteration.fields {
            let temporary = self.value(builder, point, SemanticValueKind::Temporary)?;
            let location = self.session.add_memory_location(
                builder,
                point,
                MemoryLocationKind::Field {
                    base: iteration.receiver,
                    member,
                },
            )?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Field,
                    location,
                    result: temporary,
                },
            )?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::Assignment {
                    target: value_target,
                    value: temporary,
                },
            )?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: temporary,
                    target: value_target,
                },
            )?;
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn switch_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let value = required_field(node, "value")?;
        let body = required_field(node, "body")?;
        let dispatch = self.point(builder, node, Vec::new())?;
        let switch_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Breakable {
                label: label.map(Box::<str>::from),
                accepts_unlabeled: true,
                break_target: next.point,
                break_edge_kind: next.kind,
            },
        )?;
        let cases = named_children(body)
            .into_iter()
            .filter(|child| matches!(child.kind(), "switch_case" | "switch_default"))
            .collect::<Vec<_>>();
        if cases.is_empty() {
            self.edge(builder, dispatch, next)?;
        } else {
            let mut entries = Vec::with_capacity(cases.len());
            for case in &cases {
                entries.push(self.point(builder, *case, Vec::new())?);
            }

            // Bodies retain source-order fallthrough, independently of predicate dispatch.
            for (index, case) in cases.iter().enumerate().rev() {
                let statements = children_by_field_name(*case, "body")
                    .into_iter()
                    .filter(|child| child.kind() != "comment")
                    .collect::<Vec<_>>();
                let fallthrough = entries
                    .get(index + 1)
                    .copied()
                    .map(EdgeTarget::normal)
                    .unwrap_or(next);
                self.schedule_statements(
                    builder,
                    entries[index],
                    &statements,
                    fallthrough,
                    switch_scope,
                    stack,
                )?;
            }

            // JavaScript evaluates case predicates in source order until one matches.  A
            // default clause is selected only after every predicate failed, even when the
            // default appears before a later case in source order.
            let mut no_match = cases
                .iter()
                .position(|case| case.kind() == "switch_default")
                .map(|index| EdgeTarget::normal(entries[index]))
                .unwrap_or(next);
            for (index, case) in cases.iter().enumerate().rev() {
                if case.kind() != "switch_case" {
                    continue;
                }
                let predicate = required_field(*case, "value")?;
                let predicate_entry = self.point(builder, predicate, Vec::new())?;
                let comparison = self.point(builder, *case, Vec::new())?;
                self.edge(
                    builder,
                    comparison,
                    EdgeTarget {
                        point: entries[index],
                        kind: ControlEdgeKind::SwitchCase,
                    },
                )?;
                self.edge(
                    builder,
                    comparison,
                    EdgeTarget::conditional_false(no_match.point),
                )?;
                stack.push(Work::Expression {
                    node: predicate,
                    entry: predicate_entry,
                    next: EdgeTarget::normal(comparison),
                    scope: switch_scope,
                });
                no_match = EdgeTarget::normal(predicate_entry);
            }
            self.edge(builder, dispatch, no_match)?;
        }
        stack.push(Work::Expression {
            node: value,
            entry,
            next: EdgeTarget::normal(dispatch),
            scope: switch_scope,
        });
        Ok(())
    }

    fn try_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let body = required_field(node, "body")?;
        let handler = node.child_by_field_name("handler").or_else(|| {
            named_children(node)
                .into_iter()
                .find(|child| child.kind() == "catch_clause")
        });
        let finalizer = node
            .child_by_field_name("finalizer")
            .or_else(|| {
                named_children(node)
                    .into_iter()
                    .find(|child| child.kind() == "finally_clause")
            })
            .and_then(|clause| {
                if clause.kind() == "finally_clause" {
                    clause.child_by_field_name("body")
                } else {
                    Some(clause)
                }
            });

        let (cleanup_scope, cleanup_region) = if let Some(finalizer) = finalizer {
            let region = CleanupRegionId::new(
                u32::try_from(self.cleanups.len())
                    .map_err(|_| TsLoweringError::Invalid("too many cleanup regions".into()))?,
            );
            self.cleanups.push(CleanupRegion {
                id: region,
                body: finalizer,
                outer_scope: scope,
            });
            (
                builder.push_scope(Some(scope), ScopeBinding::Cleanup { region })?,
                Some(region),
            )
        } else {
            (scope, None)
        };

        let normal_destination = if cleanup_region.is_some() && next.kind != ControlEdgeKind::Normal
        {
            let relay = self.point(builder, node, Vec::new())?;
            self.edge(builder, relay, next)?;
            relay
        } else {
            next.point
        };
        let normal_route = cleanup_region
            .map(|region| builder.normal_cleanup_completion(region, normal_destination))
            .transpose()?;
        let catch_body = handler.and_then(|handler| handler.child_by_field_name("body"));
        let catch_entry = catch_body
            .map(|body| self.point(builder, body, Vec::new()))
            .transpose()?;
        let catch_binder = handler
            .map(|handler| self.catch_binder_value(builder, handler))
            .transpose()?
            .flatten();
        let try_scope = if let Some(catch_entry) = catch_entry {
            if handler
                .and_then(|handler| handler.child_by_field_name("parameter"))
                .is_some()
                && catch_binder.is_none()
            {
                self.add_gap(
                    builder,
                    catch_entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unsupported,
                    "destructured or unresolved catch binders are not yet lowered with payload identity",
                )?;
            }
            if let Some(binder) = catch_binder {
                self.catch_binders.insert(catch_entry, binder);
                if let Some(catch_body) = catch_body {
                    self.catch_binder_scopes
                        .insert(binder, (catch_body.id(), catch_body.start_byte()));
                }
            }
            builder.push_scope(
                Some(cleanup_scope),
                ScopeBinding::Handler { entry: catch_entry },
            )?
        } else {
            cleanup_scope
        };

        if let Some(catch_body) = catch_body {
            let catch_entry = catch_entry.expect("catch entry exists");
            if let Some(route) = &normal_route {
                let catch_exit = self.point(builder, catch_body, Vec::new())?;
                self.route(builder, catch_exit, route, stack)?;
                stack.push(Work::Statement {
                    node: catch_body,
                    entry: catch_entry,
                    next: EdgeTarget::normal(catch_exit),
                    scope: cleanup_scope,
                });
            } else {
                stack.push(Work::Statement {
                    node: catch_body,
                    entry: catch_entry,
                    next,
                    scope: cleanup_scope,
                });
            }
        }

        if let Some(route) = normal_route {
            let body_exit = self.point(builder, body, Vec::new())?;
            self.route(builder, body_exit, &route, stack)?;
            stack.push(Work::Statement {
                node: body,
                entry,
                next: EdgeTarget::normal(body_exit),
                scope: try_scope,
            });
        } else {
            stack.push(Work::Statement {
                node: body,
                entry,
                next,
                scope: try_scope,
            });
        }
        Ok(())
    }

    fn catch_binder_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        handler: Node<'tree>,
    ) -> Result<Option<ValueId>, TsLoweringError> {
        let Some(parameter) = handler.child_by_field_name("parameter") else {
            return Ok(None);
        };
        if !is_js_ts_binding_name_kind(parameter.kind()) {
            return Ok(None);
        }
        let Some(name) = node_text(self.prepared.source(), parameter) else {
            return Ok(None);
        };
        let Some(key) = decoded_identifier(name) else {
            return Ok(None);
        };
        let binding_ranges = self
            .lexical_bindings
            .binding_identifier_ranges_for_binder(name, parameter);
        let Some(binding) = binding_ranges.into_iter().find(|range| {
            range.start_byte == parameter.start_byte() && range.end_byte == parameter.end_byte()
        }) else {
            return Ok(None);
        };
        let metadata = self.mapping(builder, parameter)?;
        let value =
            self.session
                .add_value_with_metadata(builder, metadata, SemanticValueKind::Local)?;
        self.locals
            .entry(key.into_owned().into_boxed_str())
            .or_default()
            .push(LocalBinding {
                binding,
                scope: self
                    .lexical_bindings
                    .binding_scope_for_binder(parameter)
                    .expect("exact catch binder has a lexical environment"),
                value,
            });
        Ok(Some(value))
    }

    /// A with object can intercept reads in its body, including reads in a
    /// closure created there, but not reads in the object operand. A lexical
    /// binding inside the body shadows that object environment. Without a
    /// known binding, remain open (a var in the body binds outside it).
    fn with_intercepts(&self, name: Node<'tree>, binding: Option<Range>) -> bool {
        if !self.has_with_statement {
            return false;
        }
        let mut ancestor = name.parent();
        while let Some(node) = ancestor {
            if node.kind() == "with_statement"
                && let Some(body) = node.child_by_field_name("body")
                && body.start_byte() <= name.start_byte()
                && name.end_byte() <= body.end_byte()
                && binding.is_none_or(|b| {
                    b.start_byte < body.start_byte() || b.end_byte > body.end_byte()
                })
            {
                return true;
            }
            ancestor = node.parent();
        }
        false
    }

    /// Eval in the binding's procedure cannot shadow or rebind a const.
    /// A let or var target is stable only when its owner contains no eval,
    /// so an intercepting eval lies outside its scope. Other identifier
    /// calls in a file with direct eval stay open: eval can rebind a mutable
    /// name or declare a global.
    fn eval_intercepts(&self, binding: Range) -> bool {
        self.direct_eval_scope.is_some_and(|scope| {
            binding.start_byte < scope.start_byte() || binding.end_byte > scope.end_byte()
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn call_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        chain_skip: Option<EdgeTarget>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        if self.object_entries_iteration(node).is_some() {
            return self.object_entries_intrinsic(builder, node, entry, next, scope, stack);
        }
        let function = node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("constructor"))
            .ok_or_else(|| missing_field(node, "function/constructor"))?;
        let unwrapped_callee = ts_unwrap_expression(function).unwrap_or(function);
        // Exact module identifier reads have the same runtime behavior through
        // these wrappers as a bare call. Keep the call, its reference and its
        // resolution gaps on the same identifier value.
        let function = if unwrapped_callee.id() != function.id()
            && unwrapped_callee.kind() == "identifier"
            && self.is_exact_module_call_read(unwrapped_callee)
        {
            unwrapped_callee
        } else {
            function
        };
        let invoke = self.point(builder, node, Vec::new())?;
        let normal = self.point(builder, node, Vec::new())?;
        let exceptional = self.point(builder, node, Vec::new())?;
        let callee = self.expression_value(builder, function, SemanticValueKind::Callable)?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let thrown = self.value(builder, invoke, SemanticValueKind::Exception)?;
        let constructor_call = node.kind() == "new_expression";
        let direct_function = ts_unwrap_expression(function).unwrap_or(function);
        let receiver_function = if direct_function.id() != function.id() && function.has_error() {
            function
        } else {
            direct_function
        };
        let (callable_kind, receiver) = if constructor_call {
            (CallableReferenceKind::Constructor, None)
        } else if receiver_function.kind() == "member_expression"
            || receiver_function.kind() == "subscript_expression"
        {
            let object = required_field(receiver_function, "object")?;
            (
                CallableReferenceKind::BoundMethod,
                Some(self.node_value(builder, object)?),
            )
        } else {
            (CallableReferenceKind::Function, None)
        };
        let dynamic_scope = direct_function.kind() == "identifier"
            && (self.has_direct_eval || self.with_intercepts(direct_function, None));
        // A `new` expression publishes no proven local target. This producer's
        // local targets are function expressions or arrows reached in place or
        // through a lexical binding, never a real class constructor: a class
        // expression is not a lowered procedure, and the inventory's
        // name-based `constructor` kind also covers callables that are not
        // methods. Constructing one either throws a TypeError before the body
        // runs or runs it with a fresh receiver whose `this` writes and
        // primitive return this lowering does not model at the instance, so
        // keep the syntax-only Unknown answer and ordinary resolution.
        let local_target = if constructor_call {
            None
        } else {
            self.procedure_targets
                .get(&direct_function.id())
                .filter(|target| target.direct_invocation_supported)
                .map(|target| target.id)
                .or_else(|| {
                    (direct_function.kind() == "identifier")
                        .then(|| node_text(self.prepared.source(), direct_function))
                        .flatten()
                        .and_then(|name| {
                            if decoded_identifier(name).is_none()
                                || self.lexical_bindings.may_have_undecodable_binding_at(
                                    name,
                                    direct_function.start_byte(),
                                )
                            {
                                return None;
                            }
                            let bindings = self
                                .lexical_bindings
                                .binding_identifier_ranges_at(name, direct_function.start_byte());
                            (bindings.len() == 1)
                                .then(|| self.callable_bindings.get(&bindings[0]))
                                .flatten()
                                .filter(|target| {
                                    target.available_after <= direct_function.start_byte()
                                        && !self.with_intercepts(direct_function, Some(bindings[0]))
                                        && !self.eval_intercepts(bindings[0])
                                })
                                .map(|target| target.id)
                        })
                })
        };
        let resolution = local_target
            .map(|target| CallableTargetResolution::Proven(CallableTarget::Local(target)))
            .unwrap_or(CallableTargetResolution::Unknown);
        let metadata = self.metadata(invoke)?;
        self.append_effect(
            builder,
            invoke,
            SemanticEffect::CallableReference {
                result: callee,
                callable: CallableValue {
                    kind: callable_kind,
                    targets: resolution.clone(),
                    target_evidence: metadata.evidence,
                    bound_receiver: receiver,
                    environment: None,
                },
            },
        )?;
        let argument_nodes = node
            .child_by_field_name("arguments")
            .map(|arguments| {
                named_children(arguments)
                    .into_iter()
                    .filter(|node| !node.is_extra())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let arguments = argument_nodes
            .iter()
            .map(|argument| {
                let operand = if argument.kind() == "spread_element" {
                    named_children(*argument)
                        .into_iter()
                        .find(|child| child.kind() != "comment")
                        .unwrap_or(*argument)
                } else {
                    *argument
                };
                let value = self.node_value(builder, operand)?;
                Ok(if argument.kind() == "spread_element" {
                    SemanticCallArgument {
                        value,
                        expansion: CallArgumentExpansion::Spread(ArgumentDomain::Positional),
                        keyword: None,
                    }
                } else {
                    SemanticCallArgument::direct(value, ArgumentDomain::Positional)
                })
            })
            .collect::<Result<Vec<_>, TsLoweringError>>()?;
        let call_site = self.session.add_call_site(
            builder,
            CallSiteScaffold {
                point: invoke,
                callee,
                receiver,
                member_selection: None,
                arguments: arguments.into_boxed_slice(),
                normal_results: Box::new([]),
                result: Some(result),
                thrown: Some(thrown),
                declared_targets: resolution.clone(),
                normal_continuation: normal,
                exceptional_continuation: exceptional,
            },
        )?;
        if node.kind() == "new_expression" {
            self.session
                .add_allocation(builder, normal, result, AllocationKind::Object)?;
        }
        self.edge(builder, invoke, EdgeTarget::normal(normal))?;
        self.edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;
        self.edge(builder, normal, next)?;
        // The call's thrown value binds a catch parameter that handles it,
        // like a local `throw`, so a value the callee throws reaches the
        // catch body (#7960).
        self.abrupt_throw(builder, exceptional, scope, thrown, stack)?;
        // A program-level callee name with competing direct imports or a
        // program-scope reassignment has more than one plausible target, so
        // the dispatch gap is ambiguous and stays undischargeable.
        let ambiguous_target = direct_function.kind() == "identifier"
            && node_text(self.prepared.source(), direct_function).is_some_and(|name| {
                let root = self.prepared.tree().root_node();
                self.lexical_bindings.is_program_binding_at(
                    name,
                    direct_function.start_byte(),
                    root,
                ) && (self.imports.has_competing_direct_imports(name)
                    || self
                        .lexical_bindings
                        .is_program_binding_reassigned(name, root))
            });
        self.resolution_gaps(builder, invoke, callee, call_site, &resolution)?;

        if resolution == CallableTargetResolution::Unknown {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::DynamicDispatch,
                if dynamic_scope {
                    SemanticGapKind::Unsupported
                } else if ambiguous_target {
                    SemanticGapKind::Ambiguous
                } else {
                    SemanticGapKind::Unknown
                },
                if dynamic_scope {
                    "an enclosing with body or a direct eval in the file can supply the callee name instead of its lexical binding"
                } else if receiver.is_some() {
                    "property dispatch may resolve through a prototype, accessor, proxy, or runtime mutation; complete target coverage requires value and type refinement"
                } else {
                    "callable bindings and imports may be rebound or replaced at runtime; complete target coverage requires lexical and value-flow refinement"
                },
            )?;
        }

        if has_child_kind(node, "?.") {
            let decision = self.point(builder, node, Vec::new())?;
            let skip = chain_skip.unwrap_or(next);
            self.edge(builder, decision, EdgeTarget::conditional_false(skip.point))?;
            if argument_nodes.is_empty() {
                self.edge(builder, decision, EdgeTarget::conditional_true(invoke))?;
            } else {
                let argument_entries = argument_nodes
                    .iter()
                    .map(|expression| self.point(builder, *expression, Vec::new()))
                    .collect::<Result<Vec<_>, _>>()?;
                self.edge(
                    builder,
                    decision,
                    EdgeTarget::conditional_true(argument_entries[0]),
                )?;
                for index in (0..argument_nodes.len()).rev() {
                    stack.push(Work::Expression {
                        node: argument_nodes[index],
                        entry: argument_entries[index],
                        next: argument_entries
                            .get(index + 1)
                            .copied()
                            .map(EdgeTarget::normal)
                            .unwrap_or_else(|| EdgeTarget::normal(invoke)),
                        scope,
                    });
                }
            }
            self.push_chain_expression(
                stack,
                function,
                entry,
                EdgeTarget::normal(decision),
                scope,
                chain_skip,
            );
            Ok(())
        } else {
            let argument_entries = argument_nodes
                .iter()
                .map(|argument| self.point(builder, *argument, Vec::new()))
                .collect::<Result<Vec<_>, _>>()?;
            for index in (0..argument_nodes.len()).rev() {
                stack.push(Work::Expression {
                    node: argument_nodes[index],
                    entry: argument_entries[index],
                    next: argument_entries
                        .get(index + 1)
                        .copied()
                        .map(EdgeTarget::normal)
                        .unwrap_or_else(|| EdgeTarget::normal(invoke)),
                    scope,
                });
            }
            let function_next = argument_entries
                .first()
                .copied()
                .map(EdgeTarget::normal)
                .unwrap_or_else(|| EdgeTarget::normal(invoke));
            self.push_chain_expression(stack, function, entry, function_next, scope, chain_skip);
            Ok(())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn object_entries_intrinsic(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let arguments = required_field(node, "arguments")?;
        let argument = named_children(arguments)
            .into_iter()
            .next()
            .ok_or_else(|| missing_field(node, "arguments"))?;
        let invoke = self.point(builder, node, Vec::new())?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let argument_value = self.node_value(builder, argument)?;
        self.append_effect(
            builder,
            invoke,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::LanguageDefined,
                source: argument_value,
                target: result,
            },
        )?;
        self.edge(builder, invoke, next)?;
        let argument_entry = self.point(builder, argument, Vec::new())?;
        self.edge(builder, entry, EdgeTarget::normal(argument_entry))?;
        stack.push(Work::Expression {
            node: argument,
            entry: argument_entry,
            next: EdgeTarget::normal(invoke),
            scope,
        });
        Ok(())
    }

    fn error_constructor_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let terminal = self.point(builder, node, Vec::new())?;
        self.session
            .add_allocation(builder, terminal, result, AllocationKind::Object)?;
        self.edge(builder, terminal, next)?;

        let arguments = node
            .child_by_field_name("arguments")
            .map(|arguments| {
                named_children(arguments)
                    .into_iter()
                    .filter(|node| !node.is_extra())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let entries = arguments
            .iter()
            .map(|argument| self.point(builder, *argument, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        for index in (0..arguments.len()).rev() {
            stack.push(Work::Expression {
                node: arguments[index],
                entry: entries[index],
                next: entries
                    .get(index + 1)
                    .copied()
                    .map(EdgeTarget::normal)
                    .unwrap_or_else(|| EdgeTarget::normal(terminal)),
                scope,
            });
        }
        self.edge(
            builder,
            entry,
            entries
                .first()
                .copied()
                .map(EdgeTarget::normal)
                .unwrap_or_else(|| EdgeTarget::normal(terminal)),
        )
    }

    fn await_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let awaited_node = node
            .child_by_field_name("argument")
            .or_else(|| first_named_child(node));
        let awaited = awaited_node
            .map(|awaited_node| self.node_value(builder, awaited_node))
            .transpose()?;
        let result = self.expression_value(builder, node, SemanticValueKind::AwaitResult)?;
        let AwaitScaffold {
            suspend,
            normal_resume: normal,
            exceptional_resume: exceptional,
        } = self
            .session
            .add_await_scaffold(builder, awaited, result, |session, builder| {
                session.add_node_mapping(builder, node)
            })?;
        self.edge(builder, normal, next)?;
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )?;
        if let Some(awaited_node) = awaited_node {
            stack.push(Work::Expression {
                node: awaited_node,
                entry,
                next: EdgeTarget::normal(suspend),
                scope,
            });
        } else {
            self.edge(builder, entry, EdgeTarget::normal(suspend))?;
        }
        Ok(())
    }

    fn callable_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), TsLoweringError> {
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        let target = self.procedure_targets.get(&node.id()).cloned();
        let resolution = target
            .as_ref()
            .map(|target| CallableTargetResolution::Proven(CallableTarget::Local(target.id)))
            .unwrap_or(CallableTargetResolution::Unknown);
        let metadata = self.metadata(entry)?;
        let kind = if node.kind() == "arrow_function" {
            CallableReferenceKind::Lambda
        } else {
            CallableReferenceKind::Function
        };
        let environment = if target.as_ref().is_some_and(|target| {
            target.receiver_capture_destination.is_some() || !target.captures.is_empty()
        }) {
            Some(self.session.add_allocation(
                builder,
                entry,
                result,
                AllocationKind::ClosureEnvironment,
            )?)
        } else {
            None
        };
        let effect = SemanticEffect::CallableCreation {
            result,
            callable: CallableValue {
                kind,
                targets: resolution.clone(),
                target_evidence: metadata.evidence,
                bound_receiver: None,
                environment,
            },
        };
        self.append_effect(builder, entry, effect)?;
        if let (Some(target), Some(environment), Some(captured), Some(destination)) = (
            target.as_ref(),
            environment,
            self.receiver.or(self.captured_receiver),
            target
                .as_ref()
                .and_then(|target| target.receiver_capture_destination),
        ) {
            self.session.add_capture(
                builder,
                entry,
                result,
                target.id,
                environment,
                CaptureSource::Value(captured),
                destination,
                CaptureMode::Value,
            )?;
        }
        if let (Some(target), Some(environment)) = (target.as_ref(), environment) {
            for (index, binding) in target.captures.iter().enumerate() {
                let source = self.stable_binding_value(binding).ok_or_else(|| {
                    TsLoweringError::Invalid(format!(
                        "precomputed JS/TS capture {binding:?} has no parent binding"
                    ))
                })?;
                let destination = lexical_capture_destination(
                    target.receiver_capture_destination.is_some(),
                    index,
                )?;
                self.session.add_capture(
                    builder,
                    entry,
                    result,
                    target.id,
                    environment,
                    CaptureSource::Value(source),
                    destination,
                    CaptureMode::Value,
                )?;
            }
        }
        if resolution == CallableTargetResolution::Unknown {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Value(result),
                SemanticCapability::CallableReferences,
                SemanticGapKind::Unknown,
                "nested callable target mapping is not yet published",
            )?;
        }
        self.edge(builder, entry, next)
    }

    fn expression_children(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let children = named_children(node)
            .into_iter()
            .filter(|child| child.kind() != "comment")
            .collect::<Vec<_>>();
        self.schedule_expressions(builder, entry, &children, next, scope, stack)
    }

    fn schedule_statements(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        if children.is_empty() {
            return self.edge(builder, entry, next);
        }
        let entries = children
            .iter()
            .map(|child| self.point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        let mut dead_start = None;
        for (index, child) in children.iter().enumerate() {
            if self.statement_is_guaranteed_abrupt(*child)? && index + 1 < children.len() {
                dead_start = Some(index + 1);
                break;
            }
        }
        let dead_region = if let Some(dead_start) = dead_start {
            let dead_normal = self.point(builder, children[dead_start], Vec::new())?;
            let dead_exceptional = self.point(builder, children[dead_start], Vec::new())?;
            let dead_scope = builder.push_scope(
                Some(scope),
                ScopeBinding::Disconnected {
                    normal_target: dead_normal,
                    exceptional_target: dead_exceptional,
                    control_target: dead_normal,
                },
            )?;
            Some((dead_start, dead_normal, dead_scope))
        } else {
            None
        };
        for index in (0..children.len()).rev() {
            let (child_next, child_scope) = match dead_region {
                Some((dead_start, dead_normal, dead_scope)) if index >= dead_start => (
                    entries
                        .get(index + 1)
                        .copied()
                        .map(EdgeTarget::normal)
                        .unwrap_or_else(|| EdgeTarget::normal(dead_normal)),
                    dead_scope,
                ),
                _ => (
                    entries
                        .get(index + 1)
                        .copied()
                        .map(EdgeTarget::normal)
                        .unwrap_or(next),
                    scope,
                ),
            };
            stack.push(Work::Statement {
                node: children[index],
                entry: entries[index],
                next: child_next,
                scope: child_scope,
            });
        }
        Ok(())
    }

    fn statement_is_guaranteed_abrupt(
        &mut self,
        node: Node<'tree>,
    ) -> Result<bool, TsLoweringError> {
        if let Some(result) = self.abruptness.get(&node.id()).copied() {
            return Ok(result);
        }
        let mut stack = vec![(node, false)];
        while let Some((current, expanded)) = stack.pop() {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::default()));
            }
            if self.abruptness.contains_key(&current.id()) {
                continue;
            }
            if !expanded {
                stack.push((current, true));
                for child in abrupt_dependencies(current).into_iter().rev() {
                    if !self.abruptness.contains_key(&child.id()) {
                        stack.push((child, false));
                    }
                }
                continue;
            }
            let abrupt = match current.kind() {
                "return_statement" | "throw_statement" | "break_statement"
                | "continue_statement" => true,
                "statement_block" | "program" => abrupt_dependencies(current)
                    .into_iter()
                    .any(|child| self.abruptness.get(&child.id()).copied().unwrap_or(false)),
                "if_statement" => {
                    let consequence = current.child_by_field_name("consequence");
                    let alternative = current
                        .child_by_field_name("alternative")
                        .map(if_alternative_body);
                    consequence.is_some_and(|child| {
                        self.abruptness.get(&child.id()).copied().unwrap_or(false)
                    }) && alternative.is_some_and(|child| {
                        self.abruptness.get(&child.id()).copied().unwrap_or(false)
                    })
                }
                "try_statement" => {
                    let body = current.child_by_field_name("body");
                    let handler = current
                        .child_by_field_name("handler")
                        .and_then(|handler| handler.child_by_field_name("body"));
                    let finalizer = current
                        .child_by_field_name("finalizer")
                        .and_then(|finalizer| finalizer.child_by_field_name("body"));
                    let body_abrupt = body.is_some_and(|body| {
                        self.abruptness.get(&body.id()).copied().unwrap_or(false)
                    });
                    let handler_abrupt = handler.is_none_or(|handler| {
                        self.abruptness.get(&handler.id()).copied().unwrap_or(false)
                    });
                    let finalizer_abrupt = finalizer.is_some_and(|finalizer| {
                        self.abruptness
                            .get(&finalizer.id())
                            .copied()
                            .unwrap_or(false)
                    });
                    finalizer_abrupt || (body_abrupt && handler_abrupt)
                }
                "for_statement" => {
                    let has_condition = current
                        .child_by_field_name("condition")
                        .is_some_and(|condition| condition.kind() != "empty_statement");
                    match (has_condition, current.child_by_field_name("body")) {
                        (true, _) | (false, None) => false,
                        (false, Some(body)) => !self.has_potential_break(body)?,
                    }
                }
                "labeled_statement" => {
                    let body_abrupt = abrupt_dependencies(current).first().is_some_and(|child| {
                        self.abruptness.get(&child.id()).copied().unwrap_or(false)
                    });
                    body_abrupt && !self.has_matching_labeled_break(current)?
                }
                "else_clause" | "export_statement" => {
                    abrupt_dependencies(current).first().is_some_and(|child| {
                        self.abruptness.get(&child.id()).copied().unwrap_or(false)
                    })
                }
                _ => false,
            };
            self.abruptness.insert(current.id(), abrupt);
        }
        Ok(self.abruptness.get(&node.id()).copied().unwrap_or(false))
    }

    fn has_matching_labeled_break(&self, labeled: Node<'tree>) -> Result<bool, TsLoweringError> {
        let Some(label) = labeled
            .child_by_field_name("label")
            .and_then(|label| node_text(self.prepared.source(), label))
        else {
            return Ok(false);
        };
        let Some(body) = labeled.child_by_field_name("body") else {
            return Ok(false);
        };
        let mut stack = vec![body];
        while let Some(current) = stack.pop() {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::default()));
            }
            if current.kind() == "break_statement"
                && current
                    .child_by_field_name("label")
                    .and_then(|candidate| node_text(self.prepared.source(), candidate))
                    == Some(label)
            {
                return Ok(true);
            }
            if current.id() != body.id() && is_callable_kind(current.kind()) {
                continue;
            }
            stack.extend(named_children(current));
        }
        Ok(false)
    }

    fn has_potential_break(&self, body: Node<'tree>) -> Result<bool, TsLoweringError> {
        let mut stack = vec![body];
        while let Some(current) = stack.pop() {
            if self.session.cancellation().is_cancelled() {
                return Err(TsLoweringError::Cancelled(Box::default()));
            }
            if current.kind() == "break_statement" {
                return Ok(true);
            }
            if current.id() != body.id() && is_callable_kind(current.kind()) {
                continue;
            }
            stack.extend(named_children(current));
        }
        Ok(false)
    }

    fn schedule_expressions(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        if children.is_empty() {
            return self.edge(builder, entry, next);
        }
        let entries = children
            .iter()
            .map(|child| self.point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            children,
            &entries,
            next,
            scope,
            |_, node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
            },
        );
        Ok(())
    }

    fn abrupt(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        scope: ScopeFrameId,
        kind: CompletionKind,
        label: Option<&str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let Some(route) =
            builder.resolve_completion(scope, &CompletionRequest::new(kind, label))?
        else {
            if matches!(kind, CompletionKind::Break | CompletionKind::Continue) {
                let detail = format!(
                    "{} completion has no matching represented label target",
                    kind.label()
                );
                self.add_gap(
                    builder,
                    from,
                    SemanticGapSubject::Point,
                    SemanticCapability::NonLocalControl,
                    SemanticGapKind::Unsupported,
                    &detail,
                )?;
                return Ok(());
            }
            return Err(TsLoweringError::Invalid(format!(
                "{} completion has no matching structured continuation",
                kind.label()
            )));
        };
        self.route(builder, from, &route, stack)
    }

    fn abrupt_throw(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        scope: ScopeFrameId,
        value: ValueId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let Some(route) = builder
            .resolve_completion(scope, &CompletionRequest::new(CompletionKind::Throw, None))?
        else {
            return Err(TsLoweringError::Invalid(
                "throw completion has no matching structured continuation".into(),
            ));
        };
        if let Some(target) = self
            .catch_binders
            .get(&route.destination().target())
            .copied()
        {
            self.transfer_plain_object_identity(value, target);
            self.append_effect(
                builder,
                from,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: value,
                    target,
                },
            )?;
        }
        self.route(builder, from, &route, stack)
    }

    fn route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        route: &CompletionRoute,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), TsLoweringError> {
        let mut plan = CleanupRoutePlanner::new(route);
        while let Some(step) = plan.next(
            builder,
            &mut self.session,
            &self.cleanups,
            |region| region.id,
            |region| region.body,
        )? {
            let body_next =
                self.session
                    .cleanup_next_target(builder, step.region.body, step.next)?;
            stack.push(Work::Statement {
                node: step.region.body,
                entry: step.entry,
                next: body_next,
                scope: step.region.outer_scope,
            });
        }
        self.edge(builder, from, plan.target())
    }

    fn add_resource_cleanup_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        context: &str,
    ) -> Result<(), TsLoweringError> {
        for (capability, omission) in [
            (
                SemanticCapability::ResourceManagement,
                "resource acquisition, lifetime, and disposal are incomplete",
            ),
            (
                SemanticCapability::CleanupControlFlow,
                "disposal is not stitched onto every scope-completion path",
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                "disposal failure and suppressed-error behavior are not lowered",
            ),
        ] {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                capability,
                SemanticGapKind::Unsupported,
                &format!("{context}; {omission}"),
            )?;
        }
        Ok(())
    }

    fn edge(
        &self,
        builder: &mut ProcedureCfgBuilder,
        source_point: ProgramPointId,
        target: EdgeTarget,
    ) -> Result<(), TsLoweringError> {
        self.session
            .add_edge(builder, source_point, target.point, target.kind)
    }
}

/// Find the declaration containing a simple or destructured binder.
fn enclosing_binding_declaration(mut node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    while matches!(
        node.parent()?.kind(),
        "array_pattern"
            | "object_pattern"
            | "pair_pattern"
            | "assignment_pattern"
            | "object_assignment_pattern"
            | "rest_pattern"
    ) {
        node = node.parent()?;
    }
    Some((node.parent()?, node))
}

/// A `var` assignment can always write its hoisted binding. A `let` write is
/// safe only when its direct block declaration has run on every way to reach
/// this syntax site. Switch cases, loop headers, and writes before the
/// declaration keep an explicit gap instead of projecting a successful write.
/// Assigning to `const` can fail even after initialization.
pub(in crate::analyzer::js_ts::semantic) fn lexical_write_may_fail(
    root: Node<'_>,
    binding: Range,
    write: Node<'_>,
) -> bool {
    let Some(name) = root.named_descendant_for_byte_range(binding.start_byte, binding.end_byte)
    else {
        return true;
    };
    if name.start_byte() != binding.start_byte || name.end_byte() != binding.end_byte {
        return true;
    }
    let Some((declarator, pattern)) = enclosing_binding_declaration(name) else {
        return true;
    };
    // Resolve the binder through the parameter list to its owning function,
    // not to a nested closure that happens to occur in a default expression.
    let formals = match declarator.kind() {
        "formal_parameters" => Some(declarator),
        "required_parameter" | "optional_parameter"
            if declarator.child_by_field_name("pattern") == Some(pattern) =>
        {
            declarator
                .parent()
                .filter(|node| node.kind() == "formal_parameters")
        }
        _ => None,
    };
    let owner = formals
        .and_then(|node| node.parent())
        .filter(|owner| owner.child_by_field_name("parameters") == formals)
        .or_else(|| {
            (declarator.kind() == "arrow_function"
                && declarator.child_by_field_name("parameter") == Some(pattern))
            .then_some(declarator)
        });
    if let Some(owner) = owner {
        return owner.child_by_field_name("body").is_none_or(|body| {
            write.start_byte() < body.start_byte() || write.end_byte() > body.end_byte()
        });
    }
    if declarator.kind() == "catch_clause"
        && declarator.child_by_field_name("parameter") == Some(pattern)
    {
        return declarator.child_by_field_name("body").is_none_or(|body| {
            write.start_byte() < body.start_byte() || write.end_byte() > body.end_byte()
        });
    }
    if declarator.kind() == "for_in_statement"
        && declarator.child_by_field_name("left") == Some(pattern)
    {
        if has_child_kind(declarator, "var") {
            return false;
        }
        if has_child_kind(declarator, "let") {
            return declarator.child_by_field_name("right").is_none_or(|right| {
                right.start_byte() <= write.start_byte() && write.end_byte() <= right.end_byte()
            });
        }
        return true;
    }
    if declarator.kind() != "variable_declarator" {
        return true;
    }
    let Some(declaration) = declarator.parent() else {
        return true;
    };
    match declaration.kind() {
        "variable_declaration" => false,
        "lexical_declaration" => {
            if has_child_kind(declaration, "const") {
                return true;
            }
            declaration.parent().is_none_or(|parent| {
                if declaration.end_byte() > write.start_byte() {
                    return true;
                }
                match parent.kind() {
                    "statement_block" => write.end_byte() > parent.end_byte(),
                    "for_statement"
                        if parent.child_by_field_name("initializer") == Some(declaration) =>
                    {
                        !["condition", "increment", "body"].into_iter().any(|field| {
                            parent.child_by_field_name(field).is_some_and(|part| {
                                part.start_byte() <= write.start_byte()
                                    && write.end_byte() <= part.end_byte()
                            })
                        })
                    }
                    _ => true,
                }
            })
        }
        _ => true,
    }
}

pub(in crate::analyzer::js_ts::semantic) fn counted_for_starts_true(
    source: &str,
    initializer: Option<Node<'_>>,
    condition: Node<'_>,
    increment: Node<'_>,
) -> bool {
    let Some(initializer) = initializer else {
        return false;
    };
    if !matches!(
        initializer.kind(),
        "lexical_declaration" | "variable_declaration"
    ) {
        return false;
    }
    let declarators = named_children(initializer)
        .into_iter()
        .filter(|child| child.kind() == "variable_declarator")
        .collect::<Vec<_>>();
    let [declarator] = declarators.as_slice() else {
        return false;
    };
    let declarator = *declarator;
    let Some(name) = declarator.child_by_field_name("name") else {
        return false;
    };
    let Some(value) = declarator.child_by_field_name("value") else {
        return false;
    };
    if name.kind() != "identifier" {
        return false;
    }
    let Some(start) = numeric_literal_value(source, value) else {
        return false;
    };

    if condition.kind() != "binary_expression"
        || condition
            .child_by_field_name("operator")
            .is_none_or(|operator| operator.kind() != "<")
    {
        return false;
    }
    let Some(left) = condition.child_by_field_name("left") else {
        return false;
    };
    let Some(right) = condition.child_by_field_name("right") else {
        return false;
    };
    if left.kind() != "identifier" || node_text(source, left) != node_text(source, name) {
        return false;
    }
    let Some(limit) = numeric_literal_value(source, right) else {
        return false;
    };

    if increment.kind() != "update_expression"
        || increment
            .child_by_field_name("operator")
            .is_none_or(|operator| operator.kind() != "++")
    {
        return false;
    }
    let Some(argument) = increment.child_by_field_name("argument") else {
        return false;
    };
    if argument.kind() != "identifier" || node_text(source, argument) != node_text(source, name) {
        return false;
    }

    start.is_finite() && limit.is_finite() && start < limit
}

pub(in crate::analyzer::js_ts::semantic) fn boolean_literal_condition(
    node: Node<'_>,
) -> Option<bool> {
    brokk_bifrost_core::analyzer::structural::adapter_helpers::boolean_literal_value(node.kind())
}
