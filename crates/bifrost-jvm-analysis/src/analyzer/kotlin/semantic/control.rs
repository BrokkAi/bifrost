use brokk_bifrost_jvm::kotlin::declarations::kotlin_identifier_text;
use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_sequential_work;

use crate::analyzer::kotlin::semantic::syntax::*;

use crate::analyzer::kotlin::semantic::values::{
    KotlinConstructionProof, is_escaped_kotlin_identifier,
};

use crate::analyzer::kotlin::semantic::*;

#[allow(clippy::too_many_arguments)]
pub(in crate::analyzer::kotlin::semantic) fn lower_procedure<'tree, 'targets>(
    prepared: &'tree PreparedSyntaxTree,
    spec: &ProcedureSpec<'tree>,
    procedure_targets: &'targets HashMap<usize, NestedProcedureTarget>,
    structural_node_index: &'targets StructuralNodeIndex,
    constructible_types: &'targets HashSet<Box<str>>,
    value_classes: &'targets KotlinValueClassIndex<'tree>,
    properties: &'targets properties::PropertyIndex<'tree>,
    capture_binding_expected: bool,
    budget: &SemanticBudget,
    cancellation: &'targets CancellationToken,
) -> Result<(ProcedureSemanticsParts, SemanticWork), KotlinLoweringError> {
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
    let (
        ProcedureLoweringStart {
            mut builder,
            session,
            entry,
            normal_exit,
            exceptional_exit,
            function_scope,
        },
        _,
    ) = ProcedureLoweringSession::start_with_function_throw_boundary(
        parts,
        budget,
        cancellation,
        false,
    )?;
    let mut context = LoweringContext {
        prepared,
        structural_node_index,
        properties,
        session,
        expression_values: HashMap::default(),
        parameters: HashMap::default(),
        formal_values: HashMap::default(),
        locals: HashMap::default(),
        scalar_types: HashMap::default(),
        mutable_locals: HashSet::default(),
        shared_binding_locations: HashMap::default(),
        delegated_locals: HashSet::default(),
        local_callables: HashMap::default(),
        constructible_types,
        value_classes,
        carriers: HashMap::default(),
        declared_types: HashMap::default(),
        declared_return_type: (spec.callable.kind() == "function_declaration")
            .then(|| kotlin_declared_return_type_node(spec.callable))
            .flatten(),
        receiver: None,
        has_dispatch_receiver: false,
        captured_receiver: None,
        captured_bindings: HashMap::default(),
        boundary_label: lambda_boundary_label(prepared.source(), spec.callable),
        is_lambda: spec.callable.kind() == "lambda_literal",
        allow_top_level_constant_fallback: spec.properties.is_static,
        procedure_targets,
        cleanups: Vec::new(),
    };
    context.emit_procedure_inputs(
        &mut builder,
        entry,
        spec.callable,
        spec.kind,
        spec.properties,
    )?;
    context.bind_receiver_carrier(spec.callable);
    context.emit_capture_inputs(&mut builder, entry, spec, capture_binding_expected)?;
    context.emit_local_bindings(&mut builder, spec.body.scan_root())?;
    context.emit_shared_binding_cells(&mut builder, entry, spec)?;
    if !spec.ancestor_capture_gaps.is_empty() {
        let detail = spec
            .ancestor_capture_gaps
            .iter()
            .map(|reason| reason.detail())
            .collect::<Vec<_>>()
            .join("; ");
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::Captures,
            SemanticGapKind::Unsupported,
            &detail,
        )?;
    }
    // The IR keeps one Captures gap at the entry; the ancestor gap above
    // already leaves the procedure's captures open.
    if spec.capture_scope_gap && spec.ancestor_capture_gaps.is_empty() {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::Captures,
            SemanticGapKind::Unknown,
            "a Kotlin closure reads a name whose binding scope is undecided, so whether it is a capture is unknown",
        )?;
    }

    if spec.kind == ProcedureKind::Initializer {
        // One scoped fact per procedure: a delegated property is an initializer
        // too, so its generated accessor dispatch is reported alongside the
        // scheduling the adapter does not model rather than as a second row.
        let detail = if spec.callable.kind() == "class_parameter" {
            "a primary-constructor parameter default runs only at a construction that omits the argument, and its order against property initializers and init blocks is not yet modeled"
        } else if spec.delegated {
            "delegated property getValue/setValue dispatch is compiler-generated, and initializer scheduling across property initializers and init blocks is not yet modeled"
        } else {
            "initializer scheduling and source-order composition across property initializers and init blocks are not yet modeled"
        };
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unsupported,
            detail,
        )?;
    }
    if spec.is_suspend {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::AsyncSuspendResume,
            SemanticGapKind::Unsupported,
            "suspend bodies are rewritten into continuation-passing form by the compiler, so suspension and resumption points are not source-backed",
        )?;
    }
    let delegation_call = (spec.kind == ProcedureKind::Constructor)
        .then(|| child_of_kind(spec.callable, "constructor_delegation_call"))
        .flatten();
    if spec.kind == ProcedureKind::Constructor && delegation_call.is_none() {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            "implicit primary-constructor delegation is not yet represented as a call site",
        )?;
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            "implicit primary-constructor delegation can complete exceptionally",
        )?;
    }

    let body_entry = context.point(&mut builder, spec.body.scan_root(), Vec::new())?;
    let mut initial = Vec::new();
    match spec.body {
        ProcedureBody::Statements(statements) => {
            let tail = context.result_tail(&mut builder, spec, statements, normal_exit)?;
            initial.push(Work::Statement {
                node: statements,
                entry: body_entry,
                next: tail,
                scope: function_scope,
            });
        }
        ProcedureBody::Expression(expression) => {
            let next = if spec.kind == ProcedureKind::Initializer {
                EdgeTarget::normal(normal_exit)
            } else {
                context.implicit_return(&mut builder, expression, normal_exit)?
            };
            initial.push(Work::Expression {
                node: expression,
                entry: body_entry,
                next,
                scope: function_scope,
            });
        }
        ProcedureBody::Statement(node) => {
            initial.push(Work::Statement {
                node,
                entry: body_entry,
                next: EdgeTarget::normal(normal_exit),
                scope: function_scope,
            });
        }
        ProcedureBody::Empty(_) => {
            context.edge(&mut builder, body_entry, EdgeTarget::normal(normal_exit))?;
        }
    }

    if let Some(delegation) = delegation_call {
        let delegation_entry = context.point(&mut builder, delegation, Vec::new())?;
        context.edge(&mut builder, entry, EdgeTarget::normal(delegation_entry))?;
        initial.push(Work::Expression {
            node: delegation,
            entry: delegation_entry,
            next: EdgeTarget::normal(body_entry),
            scope: function_scope,
        });
    } else {
        context.edge(&mut builder, entry, EdgeTarget::normal(body_entry))?;
    }

    drive_and_finish_procedure(
        builder,
        initial,
        entry,
        normal_exit,
        exceptional_exit,
        cancellation,
        |builder, work, stack| context.step(builder, work, stack),
    )
}

impl<'tree, 'targets> DerivedValueHooks<'tree, 'targets, Vec<Work<'tree>>>
    for LoweringContext<'tree, 'targets>
{
    type Error = KotlinLoweringError;

    fn session(&mut self) -> &mut ProcedureLoweringSession<'targets> {
        &mut self.session
    }

    fn derived_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<ValueId>, KotlinLoweringError> {
        self.expression_value(builder, node, expression_value_kind(node))
            .map(Some)
    }

    fn schedule_operands(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        operands: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        self.schedule_expressions(builder, entry, operands, next, scope, stack)
    }
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    /// Where a `statements` body flows when it completes normally.
    ///
    /// A lambda's trailing expression is its result, so the block flows through
    /// an implicit return that carries that expression's value. Every other
    /// block falls through to the normal exit, matching Kotlin's implicit
    /// `Unit` result.
    fn result_tail(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        spec: &ProcedureSpec<'tree>,
        statements: Node<'tree>,
        normal_exit: ProgramPointId,
    ) -> Result<EdgeTarget, KotlinLoweringError> {
        if spec.kind != ProcedureKind::Lambda {
            return Ok(EdgeTarget::normal(normal_exit));
        }
        let Some(tail) = named_children(statements)
            .last()
            .copied()
            .filter(|node| !is_inert_statement(node.kind()) && node.kind() != "assignment")
        else {
            return Ok(EdgeTarget::normal(normal_exit));
        };
        self.implicit_return(builder, tail, normal_exit)
    }

    /// An implicit return that publishes `expression`'s value as the result.
    fn implicit_return(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        expression: Node<'tree>,
        normal_exit: ProgramPointId,
    ) -> Result<EdgeTarget, KotlinLoweringError> {
        let point = self.point(builder, expression, Vec::new())?;
        let source =
            self.expression_value(builder, expression, expression_value_kind(expression))?;
        let outcome = self.written_adaptation(expression, self.declared_return_type);
        let source = self.adapted_value(builder, point, source, &outcome)?;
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
        self.edge(builder, point, EdgeTarget::normal(normal_exit))?;
        Ok(EdgeTarget::normal(point))
    }

    fn step(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        work: Work<'tree>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(KotlinLoweringError::Cancelled(Box::default()));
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
            } => self.expression(builder, node, entry, next, scope, stack),
            Work::Condition {
                node,
                entry,
                when_true,
                when_false,
                scope,
            } => self.condition(builder, node, entry, when_true, when_false, scope, stack),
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
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        // Keep composed conditions in the ordinary short-circuit lowering so
        // each Boolean leaf retains its own source-mapped guard. RQL uses the
        // leaf facts to qualify a composed condition, including leaves that
        // become unreachable after an earlier constant decision.
        if !matches!(
            node.kind(),
            "conjunction_expression"
                | "disjunction_expression"
                | "prefix_expression"
                | "parenthesized_expression"
        ) && let Some(value) = constants::folded_boolean(self, node)
        {
            let decision = self.point(builder, node, Vec::new())?;
            self.edge(builder, entry, EdgeTarget::normal(decision))?;
            return if value {
                self.edge(builder, decision, when_true)?;
                self.record_constant_guard(builder, decision, value, Some(when_true), None)
            } else {
                self.edge(builder, decision, when_false)?;
                self.record_constant_guard(builder, decision, value, None, Some(when_false))
            };
        }
        match node.kind() {
            // A folded literal keeps exactly one arm, so an `if (false)` body
            // is never reachable. The guard row is what still says the branch
            // was constant after the fold removed the other edge (#2443).
            "boolean_literal" => match boolean_literal_value(self.prepared.source(), node) {
                Some(true) => {
                    self.edge(builder, entry, when_true)?;
                    self.record_guard(builder, entry, node, Some(when_true), None)
                }
                Some(false) => {
                    self.edge(builder, entry, when_false)?;
                    self.record_guard(builder, entry, node, None, Some(when_false))
                }
                None => {
                    self.opaque_condition(builder, node, entry, when_true, when_false, scope, stack)
                }
            },
            "conjunction_expression" | "disjunction_expression" => {
                let operands = binary_operands(node);
                let (Some(left), Some(right)) =
                    (operands.first().copied(), operands.get(1).copied())
                else {
                    return self.opaque_condition(
                        builder, node, entry, when_true, when_false, scope, stack,
                    );
                };
                let right_entry = self.point(builder, right, Vec::new())?;
                let kind = if node.kind() == "conjunction_expression" {
                    ShortCircuitKind::And
                } else {
                    ShortCircuitKind::Or
                };
                schedule_short_circuit_condition(
                    stack,
                    kind,
                    (left, entry),
                    (right, right_entry),
                    when_true,
                    when_false,
                    scope,
                    Work::condition,
                );
                Ok(())
            }
            "prefix_expression" if has_token(node, "!") => {
                let Some(operand) = unary_operand(node) else {
                    return self.opaque_condition(
                        builder, node, entry, when_true, when_false, scope, stack,
                    );
                };
                // `!x` calls `x.not()`, which only `kotlin.Boolean` provides
                // intrinsically. Any other operand is an opaque decision on
                // the whole `!x`, so expression lowering reports the missing
                // call at its own point instead of swapping the operand's
                // outcomes as if the negation were intrinsic.
                if !self.is_kotlin_boolean_result(operand) {
                    return self.opaque_condition(
                        builder, node, entry, when_true, when_false, scope, stack,
                    );
                }
                stack.push(Work::Condition {
                    node: operand,
                    entry,
                    when_true: when_false,
                    when_false: when_true,
                    scope,
                });
                Ok(())
            }
            "parenthesized_expression" => {
                let Some(inner) = first_named_child(node) else {
                    return self.opaque_condition(
                        builder, node, entry, when_true, when_false, scope, stack,
                    );
                };
                stack.push(Work::Condition {
                    node: inner,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            "if_expression" => {
                let condition = required_child(node, "condition")?;
                let (Some(consequence), Some(alternative)) = (
                    node.child_by_field_name("consequence"),
                    node.child_by_field_name("alternative"),
                ) else {
                    return self.opaque_condition(
                        builder, node, entry, when_true, when_false, scope, stack,
                    );
                };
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
                    Work::condition,
                );
                Ok(())
            }
            _ => self.opaque_condition(builder, node, entry, when_true, when_false, scope, stack),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn opaque_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let decision = self.point(builder, node, Vec::new())?;
        self.edge(builder, decision, when_true)?;
        self.edge(builder, decision, when_false)?;
        self.record_guard(builder, decision, node, Some(when_true), Some(when_false))?;
        stack.push(Work::Expression {
            node,
            entry,
            next: EdgeTarget::normal(decision),
            scope,
        });
        Ok(())
    }

    /// Publish one normalized guard fact for a decision the condition lowering
    /// just made.
    ///
    /// Literal booleans, typed primitive truth tests, and typed primitive
    /// comparisons are normalized. Everything else this lowerer decides is
    /// recorded `Opaque` rather than guessed, so an absent guard row means the
    /// condition lowering made no decision at that point at all -- which is
    /// what makes the [`SemanticCapability::GuardFacts`] entry readable.
    fn record_guard(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        condition: Node<'tree>,
        when_true: Option<EdgeTarget>,
        when_false: Option<EdgeTarget>,
    ) -> Result<(), KotlinLoweringError> {
        let arm = |target: Option<EdgeTarget>| {
            target.map(|target| GuardArm {
                target_point: target.point,
                kind: target.kind,
            })
        };
        let (predicate, subject) = match self.normalize_condition(builder, condition)? {
            Some(normalized) => normalized,
            None => (
                GuardPredicate::Opaque {
                    digest: GuardConditionDigest::from_syntax_kind(condition.kind()),
                },
                // The condition's own value is the one thing an opaque guard
                // can honestly name: the decision tested it, whatever it means.
                Some(self.expression_value(
                    builder,
                    condition,
                    expression_value_kind(condition),
                )?),
            ),
        };
        self.session.add_guard_fact(
            builder,
            point,
            predicate,
            subject,
            arm(when_true),
            arm(when_false),
        )?;
        Ok(())
    }

    /// Publish a proven Boolean with the exact same polarity used to select
    /// the only CFG edge. The fold is evaluated once at condition dispatch.
    fn record_constant_guard(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        value: bool,
        when_true: Option<EdgeTarget>,
        when_false: Option<EdgeTarget>,
    ) -> Result<(), KotlinLoweringError> {
        let arm = |target: Option<EdgeTarget>| {
            target.map(|target| GuardArm {
                target_point: target.point,
                kind: target.kind,
            })
        };
        self.session.add_guard_fact(
            builder,
            point,
            GuardPredicate::ConstantBoolean { value },
            None,
            arm(when_true),
            arm(when_false),
        )?;
        Ok(())
    }

    /// Normalize one Kotlin condition into a guard predicate, or answer `None`
    /// when the syntax is represented but not normalizable.
    ///
    /// `!` and parentheses are peeled iteratively before the match, because a
    /// negated guard is the same guard with its outcome swapped rather than a
    /// decision of its own. [`Self::condition`] already peels both by
    /// recursion, so this loop only matters on the fallback paths that reach
    /// [`Self::opaque_condition`] with a wrapper still attached. A `!` whose
    /// operand is not proven `kotlin.Boolean` may call a user `not()`, so it
    /// is not normalizable.
    fn normalize_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        condition: Node<'tree>,
    ) -> Result<Option<(GuardPredicate, Option<ValueId>)>, KotlinLoweringError> {
        let mut cursor = condition;
        let mut negated = false;
        loop {
            match cursor.kind() {
                "parenthesized_expression" => {
                    let Some(inner) = first_named_child(cursor) else {
                        return Ok(None);
                    };
                    cursor = inner;
                }
                "prefix_expression" if has_token(cursor, "!") => {
                    negated = !negated;
                    let Some(inner) = unary_operand(cursor) else {
                        return Ok(None);
                    };
                    if !self.is_kotlin_boolean_result(inner) {
                        return Ok(None);
                    }
                    cursor = inner;
                }
                _ => break,
            }
        }
        let source = self.prepared.source();
        if let Some(value) = boolean_literal_value(source, cursor) {
            return Ok(Some((
                GuardPredicate::ConstantBoolean {
                    value: value != negated,
                },
                None,
            )));
        }
        if self.scalar_type(cursor) == Some(KotlinScalarType::Boolean) {
            let value = self.expression_value(builder, cursor, expression_value_kind(cursor))?;
            return Ok(Some((GuardPredicate::Truthy { value }, Some(value))));
        }
        if !matches!(
            cursor.kind(),
            "comparison_expression" | "equality_expression"
        ) {
            return Ok(None);
        }
        let operands = binary_operands(cursor);
        let (Some(left), Some(right)) = (operands.first().copied(), operands.get(1).copied())
        else {
            return Ok(None);
        };
        let Some(operator) = first_token(cursor) else {
            return Ok(None);
        };

        // A scalar compared with itself has no user-defined dispatch. Double
        // and other floating-point values have no scalar binding fact here.
        if self.is_same_scalar_binding(left, right) {
            let value = match operator {
                "<" | ">" => false,
                "<=" | ">=" | "==" => true,
                "!=" => false,
                _ => return Ok(None),
            };
            let subject = self.expression_value(builder, left, expression_value_kind(left))?;
            return Ok(Some((
                GuardPredicate::ConstantBoolean {
                    value: value != negated,
                },
                Some(subject),
            )));
        }

        let left_integer = kotlin_integer_literal_value(left, source)
            .is_some_and(|(_, suffix)| !suffix.is_unsigned());
        let right_integer = kotlin_integer_literal_value(right, source)
            .is_some_and(|(_, suffix)| !suffix.is_unsigned());
        let left_boolean = boolean_literal_value(source, left).is_some();
        let right_boolean = boolean_literal_value(source, right).is_some();
        let (subject, constant, reversed) = match (left_integer, right_integer) {
            (false, true) => (left, right, false),
            (true, false) => (right, left, true),
            _ if !left_integer && right_boolean => (left, right, false),
            _ if left_boolean && !right_boolean => (right, left, true),
            _ => return Ok(None),
        };
        let Some(subject_type) = self.scalar_type(subject) else {
            return Ok(None);
        };
        let value = self.expression_value(builder, constant, expression_value_kind(constant))?;
        let predicate = if boolean_literal_value(source, constant).is_some() {
            if subject_type != KotlinScalarType::Boolean || !matches!(operator, "==" | "!=") {
                return Ok(None);
            }
            GuardPredicate::ConstantEquality {
                negated: (operator == "!=") != negated,
                constant: value,
            }
        } else if kotlin_integer_literal_value(constant, source).is_some() {
            if !is_supported_integer_literal_comparison(constant, source, subject_type, operator) {
                return Ok(None);
            }
            if matches!(operator, "==" | "!=") {
                GuardPredicate::ConstantEquality {
                    negated: (operator == "!=") != negated,
                    constant: value,
                }
            } else {
                let Some(relation) = IntegerComparison::from_operator(operator) else {
                    return Ok(None);
                };
                let relation = if reversed {
                    relation.reverse()
                } else {
                    relation
                };
                GuardPredicate::OrderedIntegerComparison {
                    relation: if negated { relation.negate() } else { relation },
                    constant: value,
                }
            }
        } else {
            return Ok(None);
        };
        let subject = self.expression_value(builder, subject, expression_value_kind(subject))?;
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
    ) -> Result<(), KotlinLoweringError> {
        let scope = if let Some(label) = attached_label
            && !matches!(
                node.kind(),
                "while_statement" | "do_while_statement" | "for_statement"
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
            "statements" | "source_file" => {
                let children = named_children(node);
                self.schedule_statements(builder, entry, &children, next, scope, stack)
            }
            "control_structure_body" => {
                let Some(content) = control_structure_body_content(node) else {
                    return self.edge(builder, entry, next);
                };
                stack.push(Work::Statement {
                    node: content,
                    entry,
                    next,
                    scope,
                });
                Ok(())
            }
            "property_declaration" | "destructuring_declaration" => {
                self.local_declaration(builder, node, entry, next, scope, stack)
            }
            "assignment" => self.assignment(builder, node, entry, next, scope, stack),
            "while_statement" => {
                self.while_statement(builder, node, entry, next, scope, attached_label, stack)
            }
            "do_while_statement" => {
                self.do_while_statement(builder, node, entry, next, scope, attached_label, stack)
            }
            "for_statement" => {
                self.for_statement(builder, node, entry, next, scope, attached_label, stack)
            }
            kind if is_inert_statement(kind) => self.edge(builder, entry, next),
            _ => self.expression(builder, node, entry, next, scope, stack),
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
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        if is_identifier_read(node.kind())
            || matches!(node.kind(), "this_expression" | "super_expression")
        {
            self.emit_lexical_input_flow(builder, node, entry, result)?;
        }
        match node.kind() {
            "call_expression" => {
                match kotlin_callee(node).filter(|callee| is_safe_navigation(*callee)) {
                    Some(navigation) => {
                        self.safe_call(builder, node, navigation, entry, next, scope, stack)
                    }
                    None => self.call(builder, node, entry, next, scope, false, stack),
                }
            }
            "constructor_invocation" | "constructor_delegation_call" => {
                self.call(builder, node, entry, next, scope, false, stack)
            }
            "navigation_expression" => self.navigation(builder, node, entry, next, scope, stack),
            "indexing_expression" => self.indexing(builder, node, entry, next, scope, stack),
            "if_expression" => self.if_expression(builder, node, entry, next, scope, stack),
            "when_expression" => self.when_expression(builder, node, entry, next, scope, stack),
            "try_expression" => self.try_expression(builder, node, entry, next, scope, stack),
            "elvis_expression" => self.elvis(builder, node, entry, next, scope, stack),
            "prefix_expression" if is_integer_update_node(node) => {
                self.integer_update(builder, node, entry, next, scope, stack)
            }
            "prefix_expression"
                if kotlin_integer_literal_value(node, self.prepared.source()).is_some() =>
            {
                let Some(operand) = unary_operand(node) else {
                    return self.edge(builder, entry, next);
                };
                self.schedule_expressions(builder, entry, &[operand], next, scope, stack)
            }
            "postfix_expression" => self.postfix(builder, node, entry, next, scope, stack),
            "jump_expression" => self.jump(builder, node, entry, next, scope, stack),
            "lambda_literal" | "anonymous_function" => {
                self.callable_expression(builder, node, entry, next)
            }
            "callable_reference" => self.callable_reference(builder, node, entry, next),
            "object_literal" => self.object_literal(builder, node, entry, next, scope, stack),
            "conjunction_expression" | "disjunction_expression" => {
                let operands = binary_operands(node);
                let (Some(left), Some(right)) =
                    (operands.first().copied(), operands.get(1).copied())
                else {
                    return self.opaque_operation(builder, node, entry, next, scope, stack);
                };
                let right_entry = self.point(builder, right, Vec::new())?;
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next,
                    scope,
                });
                let (when_true, when_false) = if node.kind() == "conjunction_expression" {
                    (
                        EdgeTarget::conditional_true(right_entry),
                        EdgeTarget::conditional_false(next.point),
                    )
                } else {
                    (
                        EdgeTarget::conditional_true(next.point),
                        EdgeTarget::conditional_false(right_entry),
                    )
                };
                stack.push(Work::Condition {
                    node: left,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            "parenthesized_expression" | "spread_expression" | "interpolated_expression" => {
                // A wrapper mints a result temporary like any other expression,
                // and the parent reads that temporary rather than the inner
                // one. Forwarding the inner value into it is what keeps
                // `(value * 3)` and `"a${value}"` carrying the value they
                // wrap instead of a slot nothing ever wrote.
                match first_named_child(node) {
                    Some(inner) => {
                        let terminal = self.point(builder, node, Vec::new())?;
                        let source =
                            self.expression_value(builder, inner, expression_value_kind(inner))?;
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
                        stack.push(Work::Expression {
                            node: inner,
                            entry,
                            next: EdgeTarget::normal(terminal),
                            scope,
                        });
                        Ok(())
                    }
                    None => self.edge(builder, entry, next),
                }
            }
            "string_literal" => {
                let interpolations = named_children(node)
                    .into_iter()
                    .filter(|child| {
                        matches!(
                            child.kind(),
                            "interpolated_expression" | "interpolated_identifier"
                        )
                    })
                    .collect::<Vec<_>>();
                if interpolations.is_empty() {
                    return self.edge(builder, entry, next);
                }
                let terminal = self.point(builder, node, Vec::new())?;
                self.derive_from_operands(
                    builder,
                    result,
                    &interpolations,
                    entry,
                    terminal,
                    next,
                    scope,
                    stack,
                )
            }
            "assignment" => self.assignment(builder, node, entry, next, scope, stack),
            "value_arguments" => {
                if node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "enum_entry")
                {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unsupported,
                        "enum entry construction is not yet represented as a call site",
                    )?;
                }
                let arguments = named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() == "value_argument")
                    .filter_map(value_argument_value)
                    .collect::<Vec<_>>();
                self.schedule_expressions(builder, entry, &arguments, next, scope, stack)
            }
            kind if is_runtime_leaf(kind) => self.edge(builder, entry, next),
            _ => self.opaque_operation(builder, node, entry, next, scope, stack),
        }
    }

    /// Evaluate an operation whose result the adapter does not model exactly.
    ///
    /// Kotlin resolves `a + b`, `a to b`, `a[i]`, and `a++` through operator
    /// conventions, which are ordinary member calls the source does not spell.
    /// The operands stay real and the missing call is reported at the point
    /// rather than published as a call row no dispatch could ever resolve.
    fn opaque_operation(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        if is_operator_convention(node, self.prepared.source()) {
            if !self.is_supported_scalar_operation(node) {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    OPERATOR_CONVENTION_GAP,
                )?;
            }
        } else if !is_structured_operation(node.kind()) {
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
            )?;
        }
        let children = runtime_expression_children(node);
        if children.is_empty() {
            return self.edge(builder, entry, next);
        }
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let terminal = self.point(builder, node, Vec::new())?;
        let operands = children
            .iter()
            .map(|child| self.expression_value(builder, *child, expression_value_kind(*child)))
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .append_language_defined_value_flows(builder, terminal, operands, result)?;
        self.edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &children,
            EdgeTarget::normal(terminal),
            scope,
            stack,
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
    ) -> Result<(), KotlinLoweringError> {
        let delegate = property_delegate_expression(node);
        let Some(initializer) = delegate.or_else(|| property_initializer(node)) else {
            return self.edge(builder, entry, next);
        };
        let Some(binding) = binding_node(node) else {
            return self.edge(builder, entry, next);
        };
        let terminal = self.point(builder, node, Vec::new())?;
        if delegate.is_some() {
            self.add_gap(
                builder,
                terminal,
                SemanticGapSubject::Point,
                SemanticCapability::DeferredExecution,
                SemanticGapKind::Unsupported,
                "delegated property getValue/setValue dispatch is compiler-generated",
            )?;
        }
        let names = binding_names(binding);
        if binding.kind() == "multi_variable_declaration" {
            self.add_gap(
                builder,
                terminal,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "destructuring componentN operator calls are compiler-generated",
            )?;
        }
        let value =
            self.expression_value(builder, initializer, expression_value_kind(initializer))?;
        // A delegated property's initializer is the delegate object, not the
        // value the binding receives, so its carrier says nothing about the
        // binding. A destructuring binding writes no per-name type either.
        let (written, carried, outcome) = if delegate.is_some() {
            (
                None,
                KotlinCarrier::Unrelated,
                KotlinAdaptationOutcome::Unrelated,
            )
        } else {
            let written = (binding.kind() == "variable_declaration")
                .then(|| kotlin_binding_type_node(binding))
                .flatten();
            (
                written,
                self.expression_carrier(initializer),
                self.written_adaptation(initializer, written),
            )
        };
        for name in names {
            let Some(text) = node_text(self.prepared.source(), name) else {
                continue;
            };
            let Some(target) = self.local_declaration_value(text, name.start_byte()) else {
                continue;
            };
            self.bind_carrier(target, written, carried);
            self.append_carried_assignment(
                builder,
                terminal,
                target,
                value,
                &outcome,
                ValueFlowKind::Local,
            )?;
            if delegate.is_none() && binding.kind() == "variable_declaration" {
                self.record_source_point(builder, node, terminal)?;
            }
        }
        self.edge(builder, terminal, next)?;
        stack.push(Work::Expression {
            node: initializer,
            entry,
            next: EdgeTarget::normal(terminal),
            scope,
        });
        Ok(())
    }

    fn is_same_scalar_binding(&self, left: Node<'tree>, right: Node<'tree>) -> bool {
        self.bound_value(left)
            .zip(self.bound_value(right))
            .is_some_and(|(left_value, right_value)| {
                left_value == right_value
                    && self.scalar_type(left).is_some()
                    && self.scalar_type(right).is_some()
            })
    }

    fn is_supported_scalar_operation(&self, node: Node<'tree>) -> bool {
        if node.kind() == "prefix_expression" && has_token(node, "!") {
            return unary_operand(node)
                .is_some_and(|operand| self.is_kotlin_boolean_result(operand));
        }
        if !matches!(node.kind(), "comparison_expression" | "equality_expression") {
            return false;
        }
        let operands = binary_operands(node);
        let (Some(left), Some(right)) = (operands.first().copied(), operands.get(1).copied())
        else {
            return false;
        };
        let Some(operator) = first_token(node) else {
            return false;
        };
        if !matches!(operator, "<" | "<=" | ">" | ">=" | "==" | "!=") {
            return false;
        }
        if self.is_same_scalar_binding(left, right) {
            return true;
        }
        let source = self.prepared.source();
        let left_literal = kotlin_integer_literal_value(left, source)
            .is_some_and(|(_, suffix)| !suffix.is_unsigned())
            || boolean_literal_value(source, left).is_some();
        let right_literal = kotlin_integer_literal_value(right, source)
            .is_some_and(|(_, suffix)| !suffix.is_unsigned())
            || boolean_literal_value(source, right).is_some();
        let subject = match (left_literal, right_literal) {
            (false, true) => left,
            (true, false) => right,
            _ => return false,
        };
        let Some(scalar) = self.scalar_type(subject) else {
            return false;
        };
        (boolean_literal_value(source, if left_literal { left } else { right }).is_some()
            && scalar == KotlinScalarType::Boolean
            && matches!(operator, "==" | "!="))
            || is_supported_integer_literal_comparison(
                if left_literal { left } else { right },
                source,
                scalar,
                operator,
            )
    }

    /// Whether `node` is proven to evaluate to `kotlin.Boolean`, so `!node`
    /// is the intrinsic `Boolean.not()` rather than a user operator.
    ///
    /// Comparison, equality, type and membership checks, and the logical
    /// operators produce `kotlin.Boolean` whatever their operands are, and a
    /// literal is always `kotlin.Boolean`. A name needs the lexical scalar
    /// proof. Everything else, including calls and member reads, is unproven.
    ///
    /// A nested `!` is unproven too, even over a proven operand: every level
    /// of a negation chain asks this question, so looking through the chain
    /// would make lowering quadratic. `!!b` therefore keeps one conservative
    /// gap at its outer negation.
    fn is_kotlin_boolean_result(&self, node: Node<'tree>) -> bool {
        let source = self.prepared.source();
        let mut cursor = node;
        loop {
            match cursor.kind() {
                "parenthesized_expression" => match first_named_child(cursor) {
                    Some(inner) => cursor = inner,
                    None => return false,
                },
                "comparison_expression"
                | "equality_expression"
                | "conjunction_expression"
                | "disjunction_expression"
                | "check_expression" => return true,
                _ => {
                    return boolean_literal_value(source, cursor).is_some()
                        || self.scalar_type(cursor) == Some(KotlinScalarType::Boolean);
                }
            }
        }
    }

    fn compound_integer_offset(
        &self,
        target: &AssignmentTarget<'tree>,
        value_node: Node<'tree>,
        assignment: Node<'tree>,
    ) -> Option<SignedIntegerMagnitude> {
        let AssignmentTarget::Name(name) = target else {
            return None;
        };
        let target = self.bound_value(*name)?;
        if self.delegated_locals.contains(&target)
            || !self.scalar_type(*name).is_some_and(is_kotlin_integral_type)
        {
            return None;
        }
        let (value, suffix) = kotlin_integer_literal_value(value_node, self.prepared.source())?;
        // UInt/ULong operations do not share the signed scalar offset contract.
        if suffix.is_unsigned()
            || (suffix == KotlinIntegerSuffix::Long
                && self.scalar_type(*name) != Some(KotlinScalarType::Long))
        {
            return None;
        }
        let magnitude = value.unsigned_abs();
        let negative = match first_token(assignment) {
            Some("+=") => value < 0,
            Some("-=") => value >= 0,
            _ => return None,
        };
        Some(SignedIntegerMagnitude::new(negative, magnitude))
    }

    fn store_property_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        terminal: ProgramPointId,
        base: ValueId,
        member: Node<'tree>,
        value: ValueId,
        declaration: Option<SourceAnchor>,
    ) -> Result<(), KotlinLoweringError> {
        let (locator, resolved) = self.memory_member_locator(member, declaration)?;
        let location = self.session.add_memory_location(
            builder,
            terminal,
            MemoryLocationKind::Field {
                base,
                member: locator,
            },
        )?;
        if !resolved {
            self.add_field_identity_gap(builder, terminal, location)?;
        }
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Field,
                location,
                value,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn setter_entry(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        terminal: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
        detail: &str,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        let fault = self.store_fault_entry(builder, node, terminal, scope, stack)?;
        self.add_gap(
            builder,
            fault,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            detail,
        )?;
        self.session.add_gap_with_impacts(
            builder,
            fault,
            SemanticGapSubject::Point,
            SemanticCapability::Assignments,
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unknown,
            "property setter side effects are unproven",
        )?;
        Ok(fault)
    }

    /// The store's own fault exit. A proven default setter is a known callee,
    /// so it needs no Calls gap, but the JVM store it compiles to can still
    /// throw (a null receiver or the setter's parameter null check), so the
    /// exit stays.
    fn store_fault_entry(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        terminal: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        let entry = self.point(builder, node, Vec::new())?;
        self.implicit_abort_edge(builder, node, entry, scope, stack)?;
        self.edge(builder, entry, EdgeTarget::normal(terminal))?;
        Ok(entry)
    }

    /// The throwing attempt point for an unmodeled indexed `get` operator.
    /// Heap side-effect uncertainty sits on this fault point so both normal and
    /// exceptional continuations see writes performed before a throw, while the
    /// normal successor holds only the successful return value.
    fn index_get_fault_entry(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        normal: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        let fault = self.store_fault_entry(builder, node, normal, scope, stack)?;
        self.add_gap(
            builder,
            fault,
            SemanticGapSubject::Point,
            SemanticCapability::IndexMemory,
            SemanticGapKind::Unknown,
            "indexed getter semantics are unproven",
        )?;
        Ok(fault)
    }

    /// The throwing attempt point for an unmodeled operator write or update.
    /// Side-effect uncertainty sits on this fault point so catch/finally blocks
    /// see writes that happen before the operator throws.
    #[allow(clippy::too_many_arguments)]
    fn operator_write_fault_entry(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        normal: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
        calls_detail: Option<&str>,
        write_detail: &str,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        let fault = self.store_fault_entry(builder, node, normal, scope, stack)?;
        if let Some(detail) = calls_detail {
            self.add_gap(
                builder,
                fault,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                detail,
            )?;
        }
        self.session.add_gap_with_impacts(
            builder,
            fault,
            SemanticGapSubject::Point,
            SemanticCapability::Assignments,
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unknown,
            write_detail,
        )?;
        Ok(fault)
    }

    /// Branch on the actual receiver value, preserving the outer continuation.
    fn assignment_safe_gate(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        receiver: ValueId,
        non_null: ProgramPointId,
        skip: ProgramPointId,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        let test = self.point(builder, node, Vec::new())?;
        let yes = EdgeTarget::conditional_true(non_null);
        let no = EdgeTarget::conditional_false(skip);
        self.edge(builder, test, yes)?;
        self.edge(builder, test, no)?;
        self.session.add_guard_fact(
            builder,
            test,
            GuardPredicate::NullComparison {
                null_on_true: false,
            },
            Some(receiver),
            Some(GuardArm {
                target_point: yes.point,
                kind: yes.kind,
            }),
            Some(GuardArm {
                target_point: no.point,
                kind: no.kind,
            }),
        )?;
        Ok(test)
    }

    #[allow(clippy::too_many_arguments)]
    fn step_property_load(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        suffix: Node<'tree>,
        anchor: Option<Node<'tree>>,
        receiver: ValueId,
        member: Node<'tree>,
        result: ValueId,
        access: ProgramPointId,
        property: Option<properties::PropertyFact<'tree>>,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        if let Some(outcome) = anchor
            .and_then(kotlin_navigation_receiver)
            .and_then(|receiver_node| self.underlying_projection(receiver_node, member))
        {
            self.append_carried_assignment(
                builder,
                access,
                result,
                receiver,
                &outcome,
                ValueFlowKind::Local,
            )?;
            self.edge(builder, access, next)?;
            return Ok(access);
        }
        let proven = property.filter(|fact| fact.default_getter_eligible);
        if proven.is_none()
            && let Some(anchor) = anchor.filter(|anchor| {
                brokk_bifrost_jvm::kotlin::syntax::kotlin_property_read_member(*anchor).is_some()
            })
        {
            self.call_with_evaluated(
                builder,
                anchor,
                access,
                next,
                scope,
                true,
                stack,
                Some((receiver, result)),
            )?;
            return Ok(access);
        }
        let (fault, access) = self.property_load_from_value(
            builder,
            suffix,
            receiver,
            member,
            result,
            proven.map(|fact| fact.anchor),
            Some(access),
            next,
            scope,
            stack,
        )?;
        if proven.is_none() {
            self.add_gap(
                builder,
                fault,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "property access may invoke a getter, which is not yet a call site",
            )?;
            self.session.add_gap_with_impacts(
                builder,
                fault,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                    .with(SemanticGapImpact::HeapWrite)
                    .with(SemanticGapImpact::Aliasing),
                SemanticGapKind::Unknown,
                "property getter side effects are unproven",
            )?;
            self.add_gap(
                builder,
                access,
                SemanticGapSubject::Value(result),
                SemanticCapability::Values,
                SemanticGapKind::Unknown,
                "property getter result is unproven",
            )?;
        }
        Ok(fault)
    }

    #[allow(clippy::too_many_arguments)]
    fn stepped_assignment(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        value_node: Node<'tree>,
        target: SteppedAssignmentTarget<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        struct StepPlan<'tree> {
            step: AssignmentAccessStep<'tree>,
            anchor: Option<Node<'tree>>,
            receiver: ValueId,
            result: ValueId,
            access: Option<ProgramPointId>,
            property: Option<properties::PropertyFact<'tree>>,
            direct: bool,
            is_first: bool,
        }
        let compound = is_compound_assignment(node);
        let terminal = self.point(builder, node, Vec::new())?;
        let operand =
            self.expression_value(builder, value_node, expression_value_kind(value_node))?;
        let mut current =
            self.expression_value(builder, target.base, expression_value_kind(target.base))?;
        let mut owner = self.receiver_owner(target.base);
        let mut direct = true;
        let mut plans = Vec::new();
        for (index, &step) in target.steps.iter().enumerate() {
            let (source, property) = match step {
                AssignmentAccessStep::Navigation { suffix, member, .. } => (
                    suffix,
                    owner.and_then(|owner| self.property_on_owner(owner, member).copied()),
                ),
                AssignmentAccessStep::Index { suffix } => (suffix, None),
                AssignmentAccessStep::Assert { token }
                | AssignmentAccessStep::PostfixUpdate { token } => (token, None),
            };
            let is_last = index + 1 == target.steps.len();
            let needs_value = !matches!(
                step,
                AssignmentAccessStep::Assert { .. } | AssignmentAccessStep::PostfixUpdate { .. }
            ) && (!is_last
                || (compound && matches!(step, AssignmentAccessStep::Navigation { .. })));
            let access = if needs_value {
                Some(self.point(builder, source, Vec::new())?)
            } else {
                None
            };
            let result = match access {
                Some(access) => self.value(builder, access, SemanticValueKind::Temporary)?,
                None => current,
            };
            plans.push(StepPlan {
                step,
                anchor: target.anchors[index],
                receiver: current,
                result,
                access,
                property,
                direct,
                is_first: index == 0,
            });
            if !matches!(
                step,
                AssignmentAccessStep::Assert { .. } | AssignmentAccessStep::PostfixUpdate { .. }
            ) {
                owner = property.and_then(|fact| self.advance_property_owner(&fact));
                direct = false;
                current = result;
            } else if matches!(step, AssignmentAccessStep::PostfixUpdate { .. }) {
                direct = false;
            }
        }
        let last = plans.pop().expect("stepped assignment has a final access");
        let skip = if target
            .steps
            .iter()
            .any(|step| matches!(step, AssignmentAccessStep::Navigation { safe: true, .. }))
        {
            let skip = self.point(builder, node, Vec::new())?;
            self.edge(builder, skip, next)?;
            Some(skip)
        } else {
            None
        };
        self.edge(builder, terminal, next)?;
        let rhs = self.point(builder, value_node, Vec::new())?;
        let mut continuation = match last.step {
            AssignmentAccessStep::Navigation {
                suffix,
                member,
                safe,
            } => {
                let default_setter = last
                    .property
                    .is_some_and(|fact| fact.default_setter_eligible(node));
                let direct_field = last.direct
                    && target.base.kind() == "this_expression"
                    && !has_token(target.base, "@")
                    && direct_backing_field_write(self.prepared.source(), member);
                let after_rhs = if compound {
                    let detail = if !direct_field && !default_setter {
                        "property assignment may invoke a setter, which is not yet a call site; compound assignment also resolves through an operator convention (op or opAssign)"
                    } else {
                        "compound assignment resolves through an operator convention (op or opAssign), which is not yet a call site"
                    };
                    self.operator_write_fault_entry(
                        builder,
                        node,
                        terminal,
                        scope,
                        stack,
                        Some(detail),
                        "compound property assignment operator or setter side effects are unproven",
                    )?
                } else {
                    let write = if !direct_field && !default_setter {
                        self.setter_entry(
                            builder,
                            node,
                            terminal,
                            scope,
                            stack,
                            "property assignment may invoke a setter, which is not yet a call site",
                        )?
                    } else if !direct_field {
                        self.store_fault_entry(builder, node, terminal, scope, stack)?
                    } else {
                        terminal
                    };
                    let direct_type = last
                        .direct
                        .then(|| {
                            self.member_written_type(
                                self.bound_value(kotlin_unwrap_receiver(target.base)),
                                member,
                            )
                        })
                        .flatten();
                    let outcome = if direct_type.is_some() {
                        self.member_adaptation(target.base, member, value_node)
                    } else {
                        self.written_member_adaptation(
                            last.property.and_then(|fact| fact.declared_type),
                            value_node,
                        )
                    };
                    let stored = self.adapted_value(builder, terminal, operand, &outcome)?;
                    self.store_property_value(
                        builder,
                        terminal,
                        last.receiver,
                        member,
                        stored,
                        last.property
                            .filter(|_| default_setter)
                            .map(|fact| fact.anchor),
                    )?;
                    write
                };
                stack.push(Work::Expression {
                    node: value_node,
                    entry: rhs,
                    next: EdgeTarget::normal(after_rhs),
                    scope,
                });
                let before_rhs = if compound {
                    let access = last.access.expect("compound property access");
                    if let Some(outcome) = last
                        .direct
                        .then(|| self.underlying_projection(target.base, member))
                        .flatten()
                    {
                        self.append_carried_assignment(
                            builder,
                            access,
                            last.result,
                            last.receiver,
                            &outcome,
                            ValueFlowKind::Local,
                        )?;
                        self.edge(builder, access, EdgeTarget::normal(rhs))?;
                        access
                    } else {
                        self.step_property_load(
                            builder,
                            suffix,
                            last.anchor,
                            last.receiver,
                            member,
                            last.result,
                            access,
                            last.property,
                            EdgeTarget::normal(rhs),
                            scope,
                            stack,
                        )?
                    }
                } else {
                    rhs
                };
                if safe {
                    self.assignment_safe_gate(
                        builder,
                        suffix,
                        last.receiver,
                        before_rhs,
                        skip.expect("safe assignment skip"),
                    )?
                } else {
                    before_rhs
                }
            }
            AssignmentAccessStep::Index { suffix } => {
                let write = self.operator_write_fault_entry(builder, node, terminal, scope, stack,
                    Some(if compound { "compound indexed assignment resolves through operator (op or opAssign) and possible `set` conventions, which are not yet call sites" } else { "indexed assignment resolves through the `set` operator convention, which is not yet a call site" }),
                    if compound { "compound indexed assignment side effects are unproven" } else { "indexed setter side effects are unproven" })?;
                stack.push(Work::Expression {
                    node: value_node,
                    entry: rhs,
                    next: EdgeTarget::normal(write),
                    scope,
                });
                let after_indices = if compound {
                    let get =
                        self.index_load(builder, suffix, EdgeTarget::normal(rhs), scope, stack)?;
                    self.add_gap(builder, get, SemanticGapSubject::Point, SemanticCapability::Calls, SemanticGapKind::Unsupported,
                        "compound indexed assignment resolves through the `get`, operator (op or opAssign), and possible `set` conventions, which are not yet call sites")?;
                    get
                } else {
                    rhs
                };
                let indices = indexing_suffix_expressions(suffix);
                let index_entry = self.point(builder, suffix, Vec::new())?;
                self.schedule_expressions(
                    builder,
                    index_entry,
                    &indices,
                    EdgeTarget::normal(after_indices),
                    scope,
                    stack,
                )?;
                index_entry
            }
            AssignmentAccessStep::Assert { .. } | AssignmentAccessStep::PostfixUpdate { .. } => {
                unreachable!()
            }
        };
        for plan in plans.into_iter().rev() {
            continuation = match plan.step {
                AssignmentAccessStep::PostfixUpdate { token } => {
                    let identifier = plan
                        .is_first
                        .then(|| grouped_simple_identifier(target.base))
                        .flatten();
                    let binding = if plan.is_first {
                        identifier.and_then(|base| {
                            self.bound_value(base).map(|binding| {
                                let name = kotlin_identifier_text(base, self.prepared.source());
                                let flow = if self.local_at(name, base.start_byte()).is_some()
                                    || self.captured_bindings.contains_key(name)
                                {
                                    ValueFlowKind::Local
                                } else {
                                    ValueFlowKind::Parameter
                                };
                                (binding, flow)
                            })
                        })
                    } else {
                        None
                    };
                    let integral = plan.is_first
                        && self.literal_integral_update_binding(target.base).is_some();
                    self.evaluated_update(builder, plan.anchor.unwrap_or(token), plan.receiver,
                        binding, None, false, token.kind() == "--", integral,
                        ("postfix update result is unproven", "postfix update resolves through `inc`/`dec` (and possible setter) conventions, which are not yet call sites", "postfix update side effects are unproven"),
                        EdgeTarget::normal(continuation), scope, stack)?
                }
                AssignmentAccessStep::Assert { token } => {
                    let check = self.point(builder, token, Vec::new())?;
                    let Some((route, abort)) = self.session.implicit_abort_edge(
                        builder,
                        token,
                        check,
                        scope,
                        None,
                        |_| None,
                    )?
                    else {
                        return Err(KotlinLoweringError::Invalid(
                            "implicit abort has no matching structured continuation".into(),
                        ));
                    };
                    self.route(builder, abort, &route, stack)?;
                    let normal = EdgeTarget::normal(continuation);
                    self.edge(builder, check, normal)?;
                    self.session.add_guard_fact(
                        builder,
                        check,
                        GuardPredicate::NullComparison {
                            null_on_true: false,
                        },
                        Some(plan.receiver),
                        Some(GuardArm {
                            target_point: normal.point,
                            kind: normal.kind,
                        }),
                        Some(GuardArm {
                            target_point: abort,
                            kind: ControlEdgeKind::Exceptional,
                        }),
                    )?;
                    check
                }
                AssignmentAccessStep::Navigation {
                    suffix,
                    member,
                    safe,
                } => {
                    let access = plan.access.expect("intermediate property access");
                    let projection = plan
                        .direct
                        .then(|| self.underlying_projection(target.base, member))
                        .flatten();
                    let load = if let Some(outcome) = projection {
                        self.append_carried_assignment(
                            builder,
                            access,
                            plan.result,
                            plan.receiver,
                            &outcome,
                            ValueFlowKind::Local,
                        )?;
                        self.edge(builder, access, EdgeTarget::normal(continuation))?;
                        access
                    } else {
                        self.step_property_load(
                            builder,
                            suffix,
                            plan.anchor,
                            plan.receiver,
                            member,
                            plan.result,
                            access,
                            plan.property,
                            EdgeTarget::normal(continuation),
                            scope,
                            stack,
                        )?
                    };
                    if safe {
                        self.assignment_safe_gate(
                            builder,
                            suffix,
                            plan.receiver,
                            load,
                            skip.expect("safe assignment skip"),
                        )?
                    } else {
                        load
                    }
                }
                AssignmentAccessStep::Index { suffix } => {
                    let access = plan.access.expect("intermediate indexed access");
                    self.add_gap(
                        builder,
                        access,
                        SemanticGapSubject::Value(plan.result),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        "indexed getter result is unproven",
                    )?;
                    self.edge(builder, access, EdgeTarget::normal(continuation))?;
                    let fault =
                        self.index_get_fault_entry(builder, suffix, access, scope, stack)?;
                    self.add_gap(builder, fault, SemanticGapSubject::Point, SemanticCapability::Calls, SemanticGapKind::Unsupported,
                        "indexed access resolves through the `get` operator convention, which is not yet a call site")?;
                    let index_entry = self.point(builder, suffix, Vec::new())?;
                    self.schedule_expressions(
                        builder,
                        index_entry,
                        &indexing_suffix_expressions(suffix),
                        EdgeTarget::normal(fault),
                        scope,
                        stack,
                    )?;
                    index_entry
                }
            };
        }
        self.schedule_expressions(
            builder,
            entry,
            &[target.base],
            EdgeTarget::normal(continuation),
            scope,
            stack,
        )
    }

    fn assignment(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let Some((target_node, value_node)) = assignment_parts(node) else {
            return self.edge(builder, entry, next);
        };
        let Some(value_node) = value_node else {
            return self.edge(builder, entry, next);
        };
        let target = match assignment_target(target_node) {
            AssignmentTarget::Stepped(stepped) => {
                return self.stepped_assignment(
                    builder, node, value_node, stepped, entry, next, scope, stack,
                );
            }
            target => target,
        };
        let terminal = self.point(builder, node, Vec::new())?;
        let operand =
            self.expression_value(builder, value_node, expression_value_kind(value_node))?;
        let mut evaluations = Vec::new();
        let mut access_entry = terminal;
        // `x op= v` reads the target, resolves through the `op` or `opAssign`
        // operator convention, and (for `op`) writes the result back. The
        // read happens before the write whichever convention resolves.
        let compound = is_compound_assignment(node);
        let compound_offset = compound
            .then(|| self.compound_integer_offset(&target, value_node, node))
            .flatten();
        let compound_gap = compound && compound_offset.is_none();
        let setter_detail = if compound_gap {
            "property assignment may invoke a setter, which is not yet a call site; compound assignment also resolves through an operator convention (op or opAssign)"
        } else {
            "property assignment may invoke a setter, which is not yet a call site"
        };
        let value = if compound {
            // A simple name is read as itself. Field reads are scheduled
            // after the receiver check below; indexed targets are unmodeled
            // operator conventions with no concrete store.
            let read = match &target {
                AssignmentTarget::Name(name) => *name,
                AssignmentTarget::Opaque(target) => *target,
                AssignmentTarget::Stepped(_) => unreachable!(),
            };
            let current = self.expression_value(builder, read, expression_value_kind(read))?;
            let result = self.value(builder, terminal, SemanticValueKind::Temporary)?;
            if let Some(offset) = compound_offset {
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::IntegerOffset { offset },
                        source: current,
                        target: result,
                    },
                )?;
            } else {
                self.session.append_language_defined_value_flows(
                    builder,
                    terminal,
                    [current, operand],
                    result,
                )?;
            }
            evaluations.push(read);
            result
        } else {
            operand
        };
        match &target {
            AssignmentTarget::Name(name) => {
                let mut calls_gap_recorded = false;
                let name = *name;
                if let Some(text) = node_text(self.prepared.source(), name) {
                    let text =
                        brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes(text);
                    let local = self.local_at(text, name.start_byte());
                    let target = local
                        .or_else(|| self.parameters.get(text).copied())
                        .or_else(|| self.captured_bindings.get(text).copied());
                    if let Some(target) = target {
                        if self.delegated_locals.contains(&target) {
                            let detail = if compound_gap {
                                "compound assignment and delegated local assignment resolve through operator (op or opAssign) and delegate setValue conventions, which are not yet call sites"
                            } else {
                                "assigning a delegated local calls the delegate's setValue, which is not yet a call site"
                            };
                            self.add_gap(
                                builder,
                                terminal,
                                SemanticGapSubject::Point,
                                SemanticCapability::Calls,
                                SemanticGapKind::Unsupported,
                                detail,
                            )?;
                            calls_gap_recorded = true;
                        }
                        let kind = if local.is_some() || self.captured_bindings.contains_key(text) {
                            ValueFlowKind::Local
                        } else {
                            ValueFlowKind::Parameter
                        };
                        let outcome = self.binding_adaptation(value_node, target);
                        self.append_carried_assignment(
                            builder, terminal, target, value, &outcome, kind,
                        )?;
                        if !compound_gap && !self.delegated_locals.contains(&target) {
                            self.record_source_point(builder, node, terminal)?;
                        }
                    } else {
                        let default_setter = text != "field"
                            && properties::implicit_receiver_class(name)
                                .and_then(|owner| self.properties.get(owner, text))
                                .is_some_and(|fact| fact.default_setter_eligible(node));
                        let direct = direct_backing_field_write(self.prepared.source(), name)
                            && (text == "field" || default_setter);
                        if (direct || enclosing_property(self.prepared.source(), name).is_some())
                            && let Some(base) = self.captured_receiver.or(self.receiver)
                        {
                            if !direct && default_setter {
                                access_entry =
                                    self.store_fault_entry(builder, node, terminal, scope, stack)?;
                            } else if !direct {
                                access_entry = self.setter_entry(
                                    builder,
                                    node,
                                    terminal,
                                    scope,
                                    stack,
                                    setter_detail,
                                )?;
                                calls_gap_recorded = true;
                            }
                            let outcome =
                                self.receiver_member_adaptation(Some(base), name, value_node);
                            let stored = self.adapted_value(builder, terminal, value, &outcome)?;
                            // Implicit-receiver accesses keep the occurrence
                            // identity and its gap: the implicit receiver is not
                            // yet the same base value as an explicit `this`.
                            self.store_property_value(builder, terminal, base, name, stored, None)?;
                        } else {
                            self.add_gap(
                                builder,
                                terminal,
                                SemanticGapSubject::Point,
                                SemanticCapability::Assignments,
                                SemanticGapKind::Unknown,
                                "assignment target is not resolved",
                            )?;
                        }
                    }
                }
                if compound_gap && !calls_gap_recorded {
                    self.add_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unsupported,
                        "compound assignment resolves through an operator convention (op or opAssign), which is not yet a call site",
                    )?;
                }
            }
            AssignmentTarget::Stepped(_) => unreachable!(),
            AssignmentTarget::Opaque(target) => {
                self.add_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Point,
                    SemanticCapability::Assignments,
                    SemanticGapKind::Unknown,
                    "assignment target is not resolved",
                )?;
                if !compound {
                    evaluations.push(*target);
                }
            }
        }
        if compound_gap && matches!(target, AssignmentTarget::Opaque(_)) {
            access_entry = self.operator_write_fault_entry(builder, node, access_entry, scope, stack,
                Some("compound assignment resolves through an operator convention (op or opAssign), which is not yet a call site"),
                "compound assignment side effects are unproven")?;
        } else if compound_gap {
            // The unresolved op/opAssign call can throw independently of the
            // final store, including when that store bypasses a setter.
            let operation = self.point(builder, node, Vec::new())?;
            self.implicit_abort_edge(builder, node, operation, scope, stack)?;
            self.edge(builder, operation, EdgeTarget::normal(access_entry))?;
            access_entry = operation;
        }
        evaluations.push(value_node);
        self.edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(access_entry),
            scope,
            stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn if_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let condition = required_child(node, "condition")?;
        let consequence = node.child_by_field_name("consequence");
        let alternative = node.child_by_field_name("alternative");
        let joins_value = value_is_used(node) && consequence.is_some() && alternative.is_some();
        let arm_next = if joins_value || (value_is_used(node) && alternative.is_none()) {
            let merge = self.point(builder, node, Vec::new())?;
            if !joins_value {
                self.define_unit(builder, node, merge)?;
            }
            self.edge(builder, merge, next)?;
            EdgeTarget::normal(merge)
        } else {
            next
        };

        let when_true = match consequence {
            Some(consequence) => {
                let consequence_entry = self.point(builder, consequence, Vec::new())?;
                let exit = if joins_value {
                    let exit = self.point(builder, consequence, Vec::new())?;
                    self.join_arm_value(builder, node, consequence, exit)?;
                    self.edge(builder, exit, arm_next)?;
                    EdgeTarget::normal(exit)
                } else {
                    arm_next
                };
                stack.push(Work::Statement {
                    node: consequence,
                    entry: consequence_entry,
                    next: exit,
                    scope,
                });
                EdgeTarget::conditional_true(consequence_entry)
            }
            None => EdgeTarget::conditional_true(arm_next.point),
        };
        let when_false = match alternative {
            Some(alternative) => {
                let alternative_entry = self.point(builder, alternative, Vec::new())?;
                let exit = if joins_value {
                    let exit = self.point(builder, alternative, Vec::new())?;
                    self.join_arm_value(builder, node, alternative, exit)?;
                    self.edge(builder, exit, arm_next)?;
                    EdgeTarget::normal(exit)
                } else {
                    arm_next
                };
                stack.push(Work::Statement {
                    node: alternative,
                    entry: alternative_entry,
                    next: exit,
                    scope,
                });
                EdgeTarget::conditional_false(alternative_entry)
            }
            None => EdgeTarget::conditional_false(arm_next.point),
        };
        stack.push(Work::Condition {
            node: condition,
            entry,
            when_true,
            when_false,
            scope,
        });
        Ok(())
    }

    fn define_unit(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
    ) -> Result<(), KotlinLoweringError> {
        let source = self.value(
            builder,
            point,
            SemanticValueKind::LanguageDefined("kotlin.unit".into()),
        )?;
        let target = self.expression_value(builder, node, expression_value_kind(node))?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::LanguageDefined,
                source,
                target,
            },
        )
    }

    /// Flow the value one arm of a value-producing `if`/`when`/`try` produces
    /// into the shared result at the join point.
    fn join_arm_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        owner: Node<'tree>,
        arm: Node<'tree>,
        join: ProgramPointId,
    ) -> Result<(), KotlinLoweringError> {
        let Some(expression) = result_expression(arm) else {
            return Ok(());
        };
        let result = self.expression_value(builder, owner, expression_value_kind(owner))?;
        let source =
            self.expression_value(builder, expression, expression_value_kind(expression))?;
        if source == result {
            return Ok(());
        }
        self.append_effect(
            builder,
            join,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::LanguageDefined,
                source,
                target: result,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn when_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let subject = when_subject_expression(node);
        let entries = when_entries(node);
        let dispatch = self.point(builder, node, Vec::new())?;
        let merge = self.point(builder, node, Vec::new())?;
        self.edge(builder, merge, next)?;
        let arm_next = EdgeTarget::normal(merge);
        let joins_value = value_is_used(node);

        // Bodies first, so every arm has an entry point before the condition
        // chain is stitched backwards through them.
        let mut arm_entries = Vec::with_capacity(entries.len());
        for arm in &entries {
            let body = when_entry_body(*arm);
            let arm_entry = self.point(builder, body.unwrap_or(*arm), Vec::new())?;
            arm_entries.push(arm_entry);
        }
        for (index, arm) in entries.iter().enumerate().rev() {
            match when_entry_body(*arm) {
                Some(body) => {
                    let exit = if joins_value {
                        let exit = self.point(builder, body, Vec::new())?;
                        if result_expression(body).is_some() {
                            self.join_arm_value(builder, node, body, exit)?;
                        } else {
                            self.define_unit(builder, node, exit)?;
                        }
                        self.edge(builder, exit, arm_next)?;
                        EdgeTarget::normal(exit)
                    } else {
                        arm_next
                    };
                    stack.push(Work::Statement {
                        node: body,
                        entry: arm_entries[index],
                        next: exit,
                        scope,
                    });
                }
                None => {
                    if joins_value {
                        self.define_unit(builder, node, arm_entries[index])?;
                    }
                    self.edge(builder, arm_entries[index], arm_next)?;
                }
            }
        }

        let else_index = entries
            .iter()
            .position(|arm| when_entry_conditions(*arm).is_empty());
        let mut no_match = match else_index {
            Some(index) => EdgeTarget::normal(arm_entries[index]),
            None => {
                let unmatched = self.point(builder, node, Vec::new())?;
                if joins_value && entries.is_empty() {
                    self.define_unit(builder, node, unmatched)?;
                }
                if joins_value {
                    self.add_gap(
                        builder,
                        unmatched,
                        SemanticGapSubject::Point,
                        SemanticCapability::ExceptionalControlFlow,
                        SemanticGapKind::Unknown,
                        "an unmatched when subject in value position throws; exhaustiveness requires type refinement",
                    )?;
                }
                self.edge(builder, unmatched, arm_next)?;
                EdgeTarget::normal(unmatched)
            }
        };

        for (index, arm) in entries.iter().enumerate().rev() {
            if else_index == Some(index) {
                continue;
            }
            let conditions = when_entry_conditions(*arm);
            let success = match when_entry_guard(*arm) {
                Some(guard) => {
                    let guard_entry = self.point(builder, guard, Vec::new())?;
                    stack.push(Work::Condition {
                        node: guard,
                        entry: guard_entry,
                        when_true: EdgeTarget::conditional_true(arm_entries[index]),
                        when_false: EdgeTarget::conditional_false(no_match.point),
                        scope,
                    });
                    EdgeTarget {
                        point: guard_entry,
                        kind: ControlEdgeKind::SwitchCase,
                    }
                }
                None => EdgeTarget {
                    point: arm_entries[index],
                    kind: ControlEdgeKind::SwitchCase,
                },
            };
            // Comma-separated conditions are an OR chain: the first match wins,
            // and the last failure falls through to the next entry.
            for condition in conditions.iter().rev() {
                let condition_entry = self.point(builder, *condition, Vec::new())?;
                let decision = self.point(builder, *condition, Vec::new())?;
                self.edge(builder, decision, success)?;
                self.edge(
                    builder,
                    decision,
                    EdgeTarget::conditional_false(no_match.point),
                )?;
                match when_condition_operand(*condition) {
                    Some(operand) => stack.push(Work::Expression {
                        node: operand,
                        entry: condition_entry,
                        next: EdgeTarget::normal(decision),
                        scope,
                    }),
                    None => self.edge(builder, condition_entry, EdgeTarget::normal(decision))?,
                }
                no_match = EdgeTarget::normal(condition_entry);
            }
        }
        self.edge(builder, dispatch, no_match)?;
        match subject {
            Some(subject) => stack.push(Work::Expression {
                node: subject,
                entry,
                next: EdgeTarget::normal(dispatch),
                scope,
            }),
            None => self.edge(builder, entry, EdgeTarget::normal(dispatch))?,
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn while_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let next = if value_is_used(node) {
            let exit = self.point(builder, node, Vec::new())?;
            self.define_unit(builder, node, exit)?;
            self.edge(builder, exit, next)?;
            EdgeTarget::normal(exit)
        } else {
            next
        };
        let (condition, body) =
            while_statement_parts(node).ok_or_else(|| missing_slot(node, "loop condition"))?;
        let body_entry = self.point(builder, body.unwrap_or(node), Vec::new())?;
        self.session
            .record_loop_site(builder, node, entry, body_entry)?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: label.map(Box::<str>::from),
                break_target: next.point,
                break_edge_kind: next.kind,
                continue_target: entry,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;
        let loop_back = EdgeTarget::loop_back(entry);
        match body {
            Some(body) => stack.push(Work::Statement {
                node: body,
                entry: body_entry,
                next: loop_back,
                scope: loop_scope,
            }),
            None => self.edge(builder, body_entry, loop_back)?,
        }
        stack.push(Work::Condition {
            node: condition,
            entry,
            when_true: EdgeTarget {
                point: body_entry,
                kind: ControlEdgeKind::ConditionalTrue,
            },
            when_false: EdgeTarget {
                point: next.point,
                kind: ControlEdgeKind::ConditionalFalse,
            },
            scope: loop_scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn do_while_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let next = if value_is_used(node) {
            let exit = self.point(builder, node, Vec::new())?;
            self.define_unit(builder, node, exit)?;
            self.edge(builder, exit, next)?;
            EdgeTarget::normal(exit)
        } else {
            next
        };
        let (body, condition) =
            do_while_statement_parts(node).ok_or_else(|| missing_slot(node, "loop condition"))?;
        let condition_entry = self.point(builder, condition, Vec::new())?;
        // A do body starts every iteration, so it is its own header.
        self.session.record_loop_site(builder, node, entry, entry)?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: label.map(Box::<str>::from),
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
        });
        match body {
            Some(body) => stack.push(Work::Statement {
                node: body,
                entry,
                next: EdgeTarget::normal(condition_entry),
                scope: loop_scope,
            }),
            None => self.edge(builder, entry, EdgeTarget::normal(condition_entry))?,
        }
        Ok(())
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
    ) -> Result<(), KotlinLoweringError> {
        let next = if value_is_used(node) {
            let exit = self.point(builder, node, Vec::new())?;
            self.define_unit(builder, node, exit)?;
            self.edge(builder, exit, next)?;
            EdgeTarget::normal(exit)
        } else {
            next
        };
        let (binding, iterable, body) =
            for_statement_parts(node).ok_or_else(|| missing_slot(node, "for-in parts"))?;
        let header = self.point(builder, binding, Vec::new())?;
        // An integer-literal-bounded range provably yields a first element, and
        // the compiler lowers such a `for` into a counted loop with no iterator
        // object at all. Entering at the binding rather than at the header is
        // what keeps a zero-trip path from claiming the body never ran. Without
        // the proof the header keeps carrying the rebinding itself, so an
        // unprovable iterable lowers exactly as before.
        let first_iteration = kotlin_range_has_first_iteration(self.prepared.source(), iterable);
        let binding_point = if first_iteration {
            self.point(builder, binding, Vec::new())?
        } else {
            header
        };
        let body_entry = self.point(builder, body.unwrap_or(node), Vec::new())?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: label.map(Box::<str>::from),
                break_target: next.point,
                break_edge_kind: next.kind,
                continue_target: header,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;
        let destructures = binding.kind() == "multi_variable_declaration";
        if !first_iteration {
            self.add_gap(
                builder,
                header,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                if destructures {
                    "implicit iterator()/hasNext()/next() and destructuring componentN operator calls are compiler-generated"
                } else {
                    "implicit iterator()/hasNext()/next() operator calls are compiler-generated"
                },
            )?;
            self.add_gap(
                builder,
                header,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unsupported,
                "implicit iterator acquisition and advancement exceptions are not yet lowered",
            )?;
        }
        let names = binding_names(binding);
        // Each iteration rebinds the loop variables to a value the iterator
        // produces, which no source expression names.
        for name in names {
            let Some(text) = node_text(self.prepared.source(), name) else {
                continue;
            };
            let Some(target) = self.local_declaration_value(text, name.start_byte()) else {
                continue;
            };
            let element = self.value(builder, binding_point, SemanticValueKind::Temporary)?;
            self.append_effect(
                builder,
                binding_point,
                SemanticEffect::Assignment {
                    target,
                    value: element,
                },
            )?;
            self.append_effect(
                builder,
                binding_point,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: element,
                    target,
                },
            )?;
        }
        self.edge(
            builder,
            header,
            EdgeTarget {
                point: if first_iteration {
                    binding_point
                } else {
                    body_entry
                },
                kind: ControlEdgeKind::ConditionalTrue,
            },
        )?;
        if first_iteration {
            self.edge(builder, binding_point, EdgeTarget::normal(body_entry))?;
        }
        self.edge(builder, header, EdgeTarget::conditional_false(next.point))?;
        let loop_back = EdgeTarget::loop_back(header);
        match body {
            Some(body) => stack.push(Work::Statement {
                node: body,
                entry: body_entry,
                next: loop_back,
                scope: loop_scope,
            }),
            None => self.edge(builder, body_entry, loop_back)?,
        }
        stack.push(Work::Expression {
            node: iterable,
            entry,
            next: EdgeTarget::normal(if first_iteration {
                binding_point
            } else {
                header
            }),
            scope: loop_scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn try_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let children = named_children(node);
        let body = children
            .iter()
            .copied()
            .find(|child| child.kind() == "statements");
        let catches = children
            .iter()
            .copied()
            .filter(|child| child.kind() == "catch_block")
            .collect::<Vec<_>>();
        let finalizer = children
            .iter()
            .copied()
            .find(|child| child.kind() == "finally_block")
            .and_then(|clause| child_of_kind(clause, "statements"));
        let joins_value = value_is_used(node);

        let (cleanup_scope, cleanup_region) = if let Some(finalizer) = finalizer {
            let region =
                CleanupRegionId::new(u32::try_from(self.cleanups.len()).map_err(|_| {
                    KotlinLoweringError::Invalid("too many cleanup regions".into())
                })?);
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

        let catch_bodies = catches
            .iter()
            .map(|catch| (*catch, child_of_kind(*catch, "statements")))
            .collect::<Vec<_>>();
        let catch_entries = catch_bodies
            .iter()
            .map(|(catch, body)| self.point(builder, body.unwrap_or(*catch), Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let try_scope = if catch_entries.is_empty() {
            cleanup_scope
        } else {
            let dispatcher = self.point(builder, node, Vec::new())?;
            self.add_gap(
                builder,
                dispatcher,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unknown,
                "catch pattern compatibility and exception binding require type refinement",
            )?;
            for catch_entry in &catch_entries {
                self.edge(
                    builder,
                    dispatcher,
                    EdgeTarget {
                        point: *catch_entry,
                        kind: ControlEdgeKind::SwitchCase,
                    },
                )?;
            }
            let unmatched = self.point(builder, node, Vec::new())?;
            self.edge(builder, dispatcher, EdgeTarget::exceptional(unmatched))?;
            self.abrupt(
                builder,
                unmatched,
                cleanup_scope,
                CompletionKind::Throw,
                None,
                None,
                stack,
            )?;
            builder.push_scope(
                Some(cleanup_scope),
                ScopeBinding::Handler { entry: dispatcher },
            )?
        };

        for ((catch, catch_body), catch_entry) in catch_bodies.iter().zip(&catch_entries) {
            let catch_exit = self.point(builder, *catch, Vec::new())?;
            if joins_value && let Some(body) = catch_body {
                self.join_arm_value(builder, node, *body, catch_exit)?;
            }
            if let Some(route) = &normal_route {
                self.route(builder, catch_exit, route, stack)?;
            } else {
                self.edge(builder, catch_exit, next)?;
            }
            match catch_body {
                Some(body) => stack.push(Work::Statement {
                    node: *body,
                    entry: *catch_entry,
                    next: EdgeTarget::normal(catch_exit),
                    scope: cleanup_scope,
                }),
                None => self.edge(builder, *catch_entry, EdgeTarget::normal(catch_exit))?,
            }
        }

        let body_exit = self.point(builder, body.unwrap_or(node), Vec::new())?;
        if joins_value && let Some(body) = body {
            self.join_arm_value(builder, node, body, body_exit)?;
        }
        if let Some(route) = &normal_route {
            self.route(builder, body_exit, route, stack)?;
        } else {
            self.edge(builder, body_exit, next)?;
        }
        match body {
            Some(body) => stack.push(Work::Statement {
                node: body,
                entry,
                next: EdgeTarget::normal(body_exit),
                scope: try_scope,
            }),
            None => self.edge(builder, entry, EdgeTarget::normal(body_exit))?,
        }
        Ok(())
    }

    /// `lhs ?: rhs` — the right operand runs only when the left is null.
    fn elvis(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let operands = binary_operands(node);
        let (Some(left), Some(right)) = (operands.first().copied(), operands.get(1).copied())
        else {
            return self.opaque_operation(builder, node, entry, next, scope, stack);
        };
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let test = self.point(builder, node, Vec::new())?;
        let present = self.point(builder, node, Vec::new())?;
        let right_entry = self.point(builder, right, Vec::new())?;
        let right_exit = self.point(builder, right, Vec::new())?;
        let join = self.point(builder, node, Vec::new())?;
        self.edge(builder, join, next)?;
        self.edge(builder, present, EdgeTarget::normal(join))?;
        self.edge(builder, right_exit, EdgeTarget::normal(join))?;
        self.edge(builder, test, EdgeTarget::conditional_true(present))?;
        self.edge(builder, test, EdgeTarget::conditional_false(right_entry))?;
        let left_value = self.expression_value(builder, left, expression_value_kind(left))?;
        let right_value = self.expression_value(builder, right, expression_value_kind(right))?;
        self.session
            .append_language_defined_value_flows(builder, present, [left_value], result)?;
        self.session.append_language_defined_value_flows(
            builder,
            right_exit,
            [right_value],
            result,
        )?;
        stack.push(Work::Expression {
            node: right,
            entry: right_entry,
            next: EdgeTarget::normal(right_exit),
            scope,
        });
        stack.push(Work::Expression {
            node: left,
            entry,
            next: EdgeTarget::normal(test),
            scope,
        });
        Ok(())
    }

    // Only a literal-inferred local establishes that `inc`/`dec` is the
    // built-in operation. A written Int can name a user-defined class.
    fn literal_integral_update_binding(&self, operand: Node<'tree>) -> Option<ValueId> {
        if operand.kind() != "simple_identifier"
            || is_escaped_kotlin_identifier(operand, self.prepared.source())
        {
            return None;
        }
        let name = node_text(self.prepared.source(), operand)?;
        let value = self.local_at(name, operand.start_byte())?;
        if self.delegated_locals.contains(&value) || !self.mutable_locals.contains(&value) {
            return None;
        }
        let start = self
            .locals
            .get(name)?
            .iter()
            .find(|binding| binding.value == value)?
            .declaration_start;
        let name_node = self
            .prepared
            .tree()
            .root_node()
            .named_descendant_for_byte_range(start, start.checked_add(1)?)?;
        if is_escaped_kotlin_identifier(name_node, self.prepared.source()) {
            return None;
        }
        let binding = name_node
            .parent()
            .filter(|parent| parent.kind() == "variable_declaration")?;
        if kotlin_binding_type_node(binding).is_some() {
            return None;
        }
        let declaration = binding
            .parent()
            .filter(|parent| parent.kind() == "property_declaration")?;
        let literal = property_initializer(declaration)?;
        kotlin_literal_scalar_type(literal, self.prepared.source())
            .filter(|scalar| is_kotlin_integral_type(*scalar))?;
        Some(value)
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluated_update(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        old: ValueId,
        binding: Option<(ValueId, ValueFlowKind)>,
        result: Option<ValueId>,
        prefix: bool,
        decrement: bool,
        integral: bool,
        details: (&str, &str, &str),
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        let terminal = self.point(builder, node, Vec::new())?;
        let updated = self.value(builder, terminal, SemanticValueKind::Temporary)?;
        if integral {
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::IntegerOffset {
                        offset: SignedIntegerMagnitude::new(decrement, 1),
                    },
                    source: old,
                    target: updated,
                },
            )?;
        } else {
            self.add_gap(
                builder,
                terminal,
                SemanticGapSubject::Value(updated),
                SemanticCapability::Values,
                SemanticGapKind::Unknown,
                details.0,
            )?;
        }
        if let Some(result) = result {
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::Assignment {
                    target: result,
                    value: if prefix { updated } else { old },
                },
            )?;
        }
        if let Some((binding, flow)) = binding {
            self.append_carried_assignment(
                builder,
                terminal,
                binding,
                updated,
                &KotlinAdaptationOutcome::Unchanged,
                flow,
            )?;
        }
        self.edge(builder, terminal, next)?;
        if integral {
            Ok(terminal)
        } else {
            self.operator_write_fault_entry(
                builder,
                node,
                terminal,
                scope,
                stack,
                Some(details.1),
                details.2,
            )
        }
    }

    fn integer_update(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let Some(operand) = unary_operand(node) else {
            return self.opaque_operation(builder, node, entry, next, scope, stack);
        };
        let identifier = grouped_simple_identifier(operand);
        let binding = identifier
            .and_then(|unwrapped| self.bound_value(unwrapped).map(|value| (unwrapped, value)))
            .map(|(unwrapped, value)| {
                let name = kotlin_identifier_text(unwrapped, self.prepared.source());
                let flow = if self.local_at(name, unwrapped.start_byte()).is_some()
                    || self.captured_bindings.contains_key(name)
                {
                    ValueFlowKind::Local
                } else {
                    ValueFlowKind::Parameter
                };
                (value, flow)
            });
        let old = self.expression_value(builder, operand, expression_value_kind(operand))?;
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let operation = self.evaluated_update(builder, node, old, binding, Some(result),
            node.kind() == "prefix_expression", has_token(node, "--"),
            self.literal_integral_update_binding(operand).is_some(),
            ("update operator result is unproven", "update operator resolves through `inc`/`dec` and possible writeback conventions, which are not yet call sites", "update writeback is unmodeled"), next, scope, stack)?;
        self.schedule_expressions(
            builder,
            entry,
            &[operand],
            EdgeTarget::normal(operation),
            scope,
            stack,
        )
    }

    /// `a!!` completes normally or raises; unsupported postfix operators stay
    /// opaque and retain the existing operator-convention gap.
    fn postfix(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        if is_integer_update_node(node) {
            return self.integer_update(builder, node, entry, next, scope, stack);
        }
        if !has_token(node, "!!") {
            return self.opaque_operation(builder, node, entry, next, scope, stack);
        }
        let Some(operand) = unary_operand(node) else {
            return self.edge(builder, entry, next);
        };
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let check = self.point(builder, node, Vec::new())?;
        let raise = self.point(builder, node, Vec::new())?;
        let operand_value =
            self.expression_value(builder, operand, expression_value_kind(operand))?;
        self.session.append_language_defined_value_flows(
            builder,
            check,
            [operand_value],
            result,
        )?;
        self.edge(builder, check, next)?;
        self.edge(builder, check, EdgeTarget::exceptional(raise))?;
        let thrown = self.value(builder, raise, SemanticValueKind::Exception)?;
        self.append_effect(
            builder,
            raise,
            SemanticEffect::Throw {
                value: Some(thrown),
            },
        )?;
        self.abrupt(
            builder,
            raise,
            scope,
            CompletionKind::Throw,
            None,
            None,
            stack,
        )?;
        stack.push(Work::Expression {
            node: operand,
            entry,
            next: EdgeTarget::normal(check),
            scope,
        });
        Ok(())
    }

    fn jump(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let keyword = first_token(node).ok_or_else(|| missing_slot(node, "jump keyword"))?;
        let label = jump_label(node)
            .and_then(|label| node_text(self.prepared.source(), label))
            .filter(|label| !label.is_empty());
        match keyword {
            "throw" => {
                let operand =
                    jump_operand(node).ok_or_else(|| missing_slot(node, "thrown expression"))?;
                let terminal = self.point(builder, node, Vec::new())?;
                let value = self.value(builder, terminal, SemanticValueKind::Exception)?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::Throw { value: Some(value) },
                )?;
                stack.push(Work::Expression {
                    node: operand,
                    entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                self.abrupt(
                    builder,
                    terminal,
                    scope,
                    CompletionKind::Throw,
                    None,
                    None,
                    stack,
                )
            }
            "return" | "return@" => {
                // Reuse the same boundary decision for identity and the gap below.
                let returns_from_this_lambda = !self.is_lambda
                    || label.is_some_and(|label| self.boundary_label == Some(label));
                let terminal = if let Some(operand) = jump_operand(node) {
                    let point = self.point(builder, node, Vec::new())?;
                    if returns_from_this_lambda
                        && builder
                            .resolve_completion(
                                scope,
                                &CompletionRequest::new(CompletionKind::Return, None),
                            )?
                            .is_some_and(|route| route.segment.is_empty())
                    {
                        self.record_source_point(builder, node, point)?;
                    }
                    let source =
                        self.expression_value(builder, operand, expression_value_kind(operand))?;
                    let outcome = self.written_adaptation(operand, self.declared_return_type);
                    let source = self.adapted_value(builder, point, source, &outcome)?;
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
                        node: operand,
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
                // Inside a lambda, only `return@label` naming this lambda's own
                // boundary returns from it; every other form returns from an
                // enclosing inline caller this adapter does not model.
                if !returns_from_this_lambda {
                    self.add_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Point,
                        SemanticCapability::NonLocalControl,
                        SemanticGapKind::Unsupported,
                        "non-local return through an inline caller is not modeled",
                    )?;
                }
                self.abrupt(
                    builder,
                    terminal,
                    scope,
                    CompletionKind::Return,
                    None,
                    None,
                    stack,
                )
            }
            "break" | "break@" | "continue" | "continue@" => {
                let kind = if keyword.starts_with("break") {
                    CompletionKind::Break
                } else {
                    CompletionKind::Continue
                };
                self.abrupt(builder, entry, scope, kind, label, Some(next), stack)
            }
            _ => {
                let detail = format!("{keyword} jump syntax is not yet lowered structurally");
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow,
                    SemanticGapKind::Unsupported,
                    &detail,
                )?;
                self.edge(builder, entry, next)
            }
        }
    }

    /// `receiver?.member` and `receiver?.member(…)` skip the whole selection
    /// when the receiver is null, so the selection sits on the non-null arm and
    /// both arms join on one result.
    #[allow(clippy::too_many_arguments)]
    fn safe_call(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        navigation: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let receiver = kotlin_navigation_receiver(navigation)
            .ok_or_else(|| missing_slot(navigation, "navigation receiver"))?;
        let gate = self.null_gate(builder, node, next)?;
        self.call(
            builder,
            node,
            gate.gated,
            EdgeTarget::normal(gate.join),
            scope,
            true,
            stack,
        )?;
        stack.push(Work::Expression {
            node: receiver,
            entry,
            next: EdgeTarget::normal(gate.test),
            scope,
        });
        Ok(())
    }

    fn navigation(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let receiver = kotlin_navigation_receiver(node)
            .ok_or_else(|| missing_slot(node, "navigation receiver"))?;
        let Some(member) = navigation_member(node) else {
            return self.opaque_operation(builder, node, entry, next, scope, stack);
        };
        // A proven same-file default getter is a field read. Otherwise a
        // property read can invoke a Kotlin or Java getter, so dispatch must
        // decide it as a bound-method call. A value class's underlying
        // property is a projection instead of a member read.
        if brokk_bifrost_jvm::kotlin::syntax::kotlin_property_read_member(node).is_some()
            && self.underlying_projection(receiver, member).is_none()
            && !self
                .property_for(receiver, member)
                .is_some_and(|(fact, _)| fact.default_getter_eligible)
        {
            return if is_safe_navigation(node) {
                self.safe_call(builder, node, node, entry, next, scope, stack)
            } else {
                self.call(builder, node, entry, next, scope, false, stack)
            };
        }
        if is_safe_navigation(node) {
            let gate = self.null_gate(builder, node, next)?;
            let access = self.property_load(
                builder,
                node,
                receiver,
                member,
                EdgeTarget::normal(gate.join),
                scope,
                stack,
            )?;
            self.edge(builder, gate.gated, EdgeTarget::normal(access))?;
            stack.push(Work::Expression {
                node: receiver,
                entry,
                next: EdgeTarget::normal(gate.test),
                scope,
            });
            return Ok(());
        }
        let access = self.property_load(builder, node, receiver, member, next, scope, stack)?;
        self.schedule_expressions(
            builder,
            entry,
            &[receiver],
            EdgeTarget::normal(access),
            scope,
            stack,
        )
    }

    /// Lower a property read or a compound-assignment read. A proven instance
    /// declaration supplies field identity; other field reads retain a gap.
    /// The fault edge also covers an uninitialized lateinit read.
    #[allow(clippy::too_many_arguments)]
    fn property_load(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        receiver: Node<'tree>,
        member: Node<'tree>,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let base = self.expression_value(builder, receiver, expression_value_kind(receiver))?;
        // Reading a value class's underlying property is not a heap field
        // access: the unboxed carrier *is* the underlying value, and the boxed
        // one hands it back. Either way the result depends on the carrier's
        // value without sharing its wrapper identity.
        if let Some(outcome) = self.underlying_projection(receiver, member) {
            let access = self.point(builder, node, Vec::new())?;
            self.append_carried_assignment(
                builder,
                access,
                result,
                base,
                &outcome,
                ValueFlowKind::Local,
            )?;
            self.edge(builder, access, next)?;
            return Ok(access);
        }
        let declaration = self
            .property_for(receiver, member)
            .filter(|(fact, _)| fact.default_getter_eligible)
            .map(|(fact, _)| fact.anchor);
        self.property_load_from_value(
            builder,
            node,
            base,
            member,
            result,
            declaration,
            None,
            next,
            scope,
            stack,
        )
        .map(|(fault, _)| fault)
    }

    #[allow(clippy::too_many_arguments)]
    fn property_load_from_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        base: ValueId,
        member: Node<'tree>,
        result: ValueId,
        declaration: Option<SourceAnchor>,
        access: Option<ProgramPointId>,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(ProgramPointId, ProgramPointId), KotlinLoweringError> {
        let access = match access {
            Some(access) => access,
            None => self.point(builder, node, Vec::new())?,
        };
        self.record_source_point(builder, node, access)?;
        let fault = self.point(builder, node, Vec::new())?;
        self.implicit_abort_edge(builder, node, fault, scope, stack)?;
        self.edge(builder, fault, EdgeTarget::normal(access))?;
        let (locator, resolved) = self.memory_member_locator(member, declaration)?;
        let location = self.session.add_memory_location(
            builder,
            access,
            MemoryLocationKind::Field {
                base,
                member: locator,
            },
        )?;
        if !resolved {
            self.add_field_identity_gap(builder, access, location)?;
        }
        self.append_effect(
            builder,
            access,
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Field,
                location,
                result,
            },
        )?;
        self.edge(builder, access, next)?;
        Ok((fault, access))
    }

    fn index_load(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, KotlinLoweringError> {
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let access = self.point(builder, node, Vec::new())?;
        self.add_gap(
            builder,
            access,
            SemanticGapSubject::Value(result),
            SemanticCapability::Values,
            SemanticGapKind::Unknown,
            "indexed getter result is unproven",
        )?;
        self.edge(builder, access, next)?;
        self.index_get_fault_entry(builder, node, access, scope, stack)
    }

    fn indexing(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let Some((base, indices)) = indexing_parts(node) else {
            return self.opaque_operation(builder, node, entry, next, scope, stack);
        };
        let access = self.index_load(builder, node, next, scope, stack)?;
        self.add_gap(
            builder,
            access,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            "indexed access resolves through the `get` operator convention, which is not yet a call site",
        )?;
        let mut evaluations = vec![base];
        evaluations.extend(indices);
        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(access),
            scope,
            stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn call(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        receiver_already_evaluated: bool,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        self.call_with_evaluated(
            builder,
            node,
            entry,
            next,
            scope,
            receiver_already_evaluated,
            stack,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn call_with_evaluated(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        receiver_already_evaluated: bool,
        stack: &mut Vec<Work<'tree>>,
        evaluated: Option<(ValueId, ValueId)>,
    ) -> Result<(), KotlinLoweringError> {
        let invoke = self.point(builder, node, Vec::new())?;
        let normal = self.point(builder, node, Vec::new())?;
        let exceptional = self.point(builder, node, Vec::new())?;
        let callee = self.value(builder, invoke, SemanticValueKind::Callable)?;
        let result = if let Some((_, result)) = evaluated {
            result
        } else {
            self.expression_value(builder, node, SemanticValueKind::Temporary)?
        };
        let thrown = self.value(builder, invoke, SemanticValueKind::Exception)?;
        // A property-read call (see `navigation`) is its own callee.
        let callee_node = if node.kind() == "navigation_expression" {
            Some(node)
        } else {
            kotlin_callee(node)
        };
        let receiver_node = callee_node
            .filter(|callee| callee.kind() == "navigation_expression")
            .and_then(kotlin_navigation_receiver);
        // Only the navigation receiver is lowered, never an arbitrary callee
        // expression, so attest just calls whose callee needs no evaluation
        // beyond that: a name, a member navigation or a constructor type.
        if node.kind() == "constructor_invocation"
            || (node.kind() == "call_expression"
                && callee_node.is_some_and(|callee| {
                    matches!(callee.kind(), "simple_identifier" | "navigation_expression")
                }))
        {
            self.record_source_point(builder, node, invoke)?;
        }
        let receiver = if let Some((receiver, _)) = evaluated {
            Some(receiver)
        } else {
            receiver_node
                .map(|receiver_node| {
                    self.expression_value(
                        builder,
                        receiver_node,
                        expression_value_kind(receiver_node),
                    )
                })
                .transpose()?
        };
        // `Box(input)` is spelled as an ordinary call, so a construction is
        // recognised from the callee naming a class this file declares.
        let constructs_declared_class = node.kind() == "call_expression"
            && callee_node.is_some_and(|callee| self.names_constructible_class(callee));
        let object_super_call = node.kind() == "constructor_invocation"
            && node.parent().is_some_and(|parent| {
                parent.kind() == "delegation_specifier"
                    && parent
                        .parent()
                        .is_some_and(|owner| owner.kind() == "object_literal")
            });
        let chaining = node.kind() == "constructor_delegation_call" || object_super_call;
        let is_constructor = matches!(
            node.kind(),
            "constructor_invocation" | "constructor_delegation_call"
        ) || constructs_declared_class;
        let callable_kind = if is_constructor {
            CallableReferenceKind::Constructor
        } else if receiver.is_some() {
            CallableReferenceKind::BoundMethod
        } else {
            CallableReferenceKind::UnboundMethod
        };
        let resolution = callee_node
            .filter(|callee| callee.kind() == "simple_identifier")
            .and_then(|callee| node_text(self.prepared.source(), callee))
            .and_then(|name| self.local_callables.get(name).cloned())
            .map_or(CallableTargetResolution::Unknown, |target| {
                CallableTargetResolution::Proven(CallableTarget::Local(target.id))
            });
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

        let arguments = call_arguments(node);
        let argument_values = arguments
            .iter()
            .map(|argument| {
                self.expression_value(
                    builder,
                    argument.value,
                    expression_value_kind(argument.value),
                )
                .map(|value| SemanticCallArgument {
                    value,
                    expansion: argument.expansion(),
                    keyword: argument
                        .keyword
                        .and_then(|keyword| node_text(self.prepared.source(), keyword))
                        .map(Box::<str>::from),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        debug_assert_eq!(
            arguments.len(),
            kotlin_call_arity(node),
            "argument evaluation and call arity must agree about the trailing lambda"
        );
        // Bind the value-class construction facts before the call site takes
        // ownership of the argument list.
        let construction = if node.kind() == "navigation_expression" {
            KotlinConstructionProof::Unrelated
        } else {
            self.construction_proof(node)
        };
        let underlying = match construction {
            KotlinConstructionProof::Proven { index, .. } => {
                argument_values.get(index).map(|argument| argument.value)
            }
            KotlinConstructionProof::Incomplete(_) | KotlinConstructionProof::Unrelated => None,
        };
        let call_site = self.session.add_call_site(
            builder,
            CallSiteScaffold {
                point: invoke,
                callee,
                receiver,
                member_selection: None,
                arguments: argument_values.into_boxed_slice(),
                normal_results: Box::new([]),
                result: Some(result),
                thrown: Some(thrown),
                declared_targets: resolution.clone(),
                normal_continuation: normal,
                exceptional_continuation: exceptional,
            },
        )?;
        // A `@JvmInline` value class allocates nothing: its unboxed carrier is
        // the underlying value, so the construction is a value-preserving
        // conversion rather than a fresh object.
        match construction {
            KotlinConstructionProof::Proven { class, .. } => match underlying {
                Some(argument) => {
                    let outcome = self.value_classes.construction(class);
                    self.append_carried_assignment(
                        builder,
                        normal,
                        result,
                        argument,
                        &outcome,
                        ValueFlowKind::Local,
                    )?;
                }
                None => self.add_carrier_gap(
                    builder,
                    normal,
                    SemanticGapSubject::Value(result),
                    KotlinAdaptationIncomplete::UnderlyingProperty,
                )?,
            },
            KotlinConstructionProof::Incomplete(reason) => {
                self.add_carrier_gap(builder, normal, SemanticGapSubject::Value(result), reason)?
            }
            KotlinConstructionProof::Unrelated => {
                if (node.kind() == "constructor_invocation" && !object_super_call)
                    || constructs_declared_class
                {
                    self.session
                        .add_allocation(builder, normal, result, AllocationKind::Object)?;
                }
            }
        }
        self.edge(builder, invoke, EdgeTarget::normal(normal))?;
        self.edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;
        self.edge(builder, normal, next)?;
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            None,
            stack,
        )?;
        self.session.add_callable_resolution_gaps_with_dispatch(
            builder,
            invoke,
            callee,
            call_site,
            &resolution,
            if chaining {
                constructor_chaining_dispatch()
            } else {
                CallTargetDispatch::Unspecified
            },
            "callable target requires whole-program dispatch refinement",
            "call target requires whole-program dispatch refinement",
        )?;
        if object_super_call {
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::ParameterFlow,
                SemanticGapKind::Unsupported,
                ANONYMOUS_OBJECT_SUPER_RECEIVER_UNMODELED,
            )?;
        }
        if !is_constructor && resolution == CallableTargetResolution::Unknown {
            self.add_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::DynamicDispatch,
                SemanticGapKind::Unknown,
                "a Kotlin call may select an override; open/final dispatch and complete override coverage require type-hierarchy refinement",
            )?;
        }

        let mut evaluations = Vec::with_capacity(arguments.len() + 1);
        if !receiver_already_evaluated {
            evaluations.extend(receiver_node);
        }
        evaluations.extend(arguments.iter().map(|argument| argument.value));
        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(invoke),
            scope,
            stack,
        )
    }

    fn callable_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), KotlinLoweringError> {
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        let target = self.procedure_targets.get(&node.id()).cloned();
        let resolution = target
            .as_ref()
            .map(|target| CallableTargetResolution::Proven(CallableTarget::Local(target.id)))
            .unwrap_or(CallableTargetResolution::Unknown);
        let metadata = self.metadata(entry)?;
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
        self.append_effect(
            builder,
            entry,
            SemanticEffect::CallableCreation {
                result,
                callable: CallableValue {
                    kind: CallableReferenceKind::Lambda,
                    targets: resolution.clone(),
                    target_evidence: metadata.evidence,
                    bound_receiver: None,
                    environment,
                },
            },
        )?;
        if target.as_ref().map_or_else(
            || {
                self.locals.values().flatten().any(|binding| {
                    binding.visible_from <= node.start_byte()
                        && binding.scope_start <= node.start_byte()
                        && node.start_byte() < binding.scope_end
                        && self.mutable_locals.contains(&binding.value)
                })
            },
            |target| target.writes_unmodeled_mutable_local,
        ) {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::Captures,
                SemanticGapKind::Unsupported,
                "a lambda writes a captured mutable local, so its value may change across the call",
            )?;
        }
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
            for (index, capture) in target.captures.iter().enumerate() {
                let source = if capture.formal {
                    self.formal_values.get(&capture.declaration_start).copied()
                } else {
                    self.local_declaration_value(&capture.name, capture.declaration_start)
                }
                .ok_or_else(|| {
                    KotlinLoweringError::Invalid(format!(
                        "precomputed Kotlin capture `{}` has no parent binding",
                        capture.name
                    ))
                })?;
                if self.delegated_locals.contains(&source) {
                    self.add_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::Captures,
                        SemanticGapKind::Unsupported,
                        "captured delegated local reads and writes through getValue/setValue",
                    )?;
                }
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
                    if capture.mutable {
                        let (location, _) = self
                            .shared_binding_locations
                            .get(&source)
                            .copied()
                            .expect("captured Kotlin var has a parent lexical cell");
                        CaptureSource::Location(location)
                    } else {
                        CaptureSource::Value(source)
                    },
                    destination,
                    if capture.mutable {
                        CaptureMode::MutableCell
                    } else {
                        CaptureMode::Value
                    },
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

    fn callable_reference(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), KotlinLoweringError> {
        let reference = self.point(builder, node, Vec::new())?;
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        let qualified = child_of_kind(node, "type_identifier").is_some();
        let metadata = self.metadata(reference)?;
        self.append_effect(
            builder,
            reference,
            SemanticEffect::CallableReference {
                result,
                callable: CallableValue {
                    kind: if qualified {
                        CallableReferenceKind::UnboundMethod
                    } else {
                        CallableReferenceKind::Function
                    },
                    targets: CallableTargetResolution::Unknown,
                    target_evidence: metadata.evidence,
                    bound_receiver: None,
                    environment: None,
                },
            },
        )?;
        self.add_gap(
            builder,
            reference,
            SemanticGapSubject::Value(result),
            SemanticCapability::CallableReferences,
            SemanticGapKind::Unknown,
            "callable-reference target and receiver binding require dispatch refinement",
        )?;
        self.edge(builder, entry, EdgeTarget::normal(reference))?;
        self.edge(builder, reference, next)
    }

    fn object_literal(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let allocation = self.point(builder, node, Vec::new())?;
        self.session
            .add_allocation(builder, allocation, result, AllocationKind::Object)?;
        let supertypes = named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "delegation_specifier")
            .filter_map(first_named_child)
            .filter(|child| {
                matches!(
                    child.kind(),
                    "constructor_invocation" | "explicit_delegation"
                )
            })
            .collect::<Vec<_>>();
        let members = child_of_kind(node, "class_body")
            .map(named_children)
            .unwrap_or_default();
        let has_property_initializer = members.iter().any(|member| {
            member.kind() == "property_declaration"
                && (property_initializer(*member).is_some()
                    || property_delegate_expression(*member).is_some())
        });
        let has_initializer = has_property_initializer
            || members
                .iter()
                .any(|member| member.kind() == "anonymous_initializer");
        if has_initializer {
            let init = self.point(builder, node, Vec::new())?;
            self.edge(builder, allocation, EdgeTarget::normal(init))?;
            self.session.add_gap_with_impacts(
                builder,
                init,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                    .with(SemanticGapImpact::HeapWrite)
                    .with(SemanticGapImpact::Aliasing)
                    .with(SemanticGapImpact::CallEvaluation)
                    .with(SemanticGapImpact::DispatchCoverage),
                SemanticGapKind::Unsupported,
                "Kotlin anonymous object initializer execution is not linked",
            )?;
            self.implicit_abort_edge(builder, node, init, scope, stack)?;
            if has_property_initializer {
                let normal = self.point(builder, node, Vec::new())?;
                self.session.add_gap(
                    builder,
                    normal,
                    SemanticGapSubject::Value(result),
                    SemanticCapability::FieldMemory,
                    SemanticGapKind::Unsupported,
                    "Kotlin anonymous object initialized properties are not stored",
                )?;
                self.edge(builder, init, EdgeTarget::normal(normal))?;
                self.edge(builder, normal, next)?;
            } else {
                self.edge(builder, init, next)?;
            }
        } else {
            self.edge(builder, allocation, next)?;
        }
        self.schedule_expressions(
            builder,
            entry,
            &supertypes,
            EdgeTarget::normal(allocation),
            scope,
            stack,
        )
    }

    /// Allocate the shared skeleton of a `?.` selection.
    fn null_gate(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        next: EdgeTarget,
    ) -> Result<NullGate, KotlinLoweringError> {
        let test = self.point(builder, node, Vec::new())?;
        let gated = self.point(builder, node, Vec::new())?;
        let skip = self.point(builder, node, Vec::new())?;
        let join = self.point(builder, node, Vec::new())?;
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let absent = self.value(builder, skip, SemanticValueKind::Constant)?;
        self.session
            .append_language_defined_value_flows(builder, skip, [absent], result)?;
        self.edge(builder, join, next)?;
        self.edge(builder, test, EdgeTarget::conditional_true(gated))?;
        self.edge(builder, test, EdgeTarget::conditional_false(skip))?;
        self.edge(builder, skip, EdgeTarget::normal(join))?;
        Ok(NullGate { test, gated, join })
    }

    fn schedule_statements(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        // A statement label is a preceding sibling of the statement it names,
        // so it is peeled here and carried into that statement's work item.
        let mut items: Vec<(Node<'tree>, Option<&'tree str>)> = Vec::with_capacity(children.len());
        let mut pending_label = None;
        for child in children {
            if child.kind() == "label" {
                pending_label = label_text(self.prepared.source(), *child);
                continue;
            }
            items.push((*child, pending_label.take()));
        }
        if items.is_empty() {
            return self.edge(builder, entry, next);
        }
        let entries = items
            .iter()
            .map(|(child, _)| self.point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            &items,
            &entries,
            next,
            scope,
            |_, (node, label), entry, next, scope| match label {
                Some(label) => Work::LabeledStatement {
                    node,
                    label,
                    entry,
                    next,
                    scope,
                },
                None => Work::Statement {
                    node,
                    entry,
                    next,
                    scope,
                },
            },
        );
        Ok(())
    }

    fn schedule_expressions(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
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

    fn implicit_abort_edge(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let Some((route, abort)) =
            self.session
                .implicit_abort_edge(builder, node, operation, scope, None, |_| None)?
        else {
            return Err(KotlinLoweringError::Invalid(
                "implicit abort has no matching structured continuation".into(),
            ));
        };
        self.route(builder, abort, &route, stack)
    }

    #[allow(clippy::too_many_arguments)]
    fn abrupt(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        scope: ScopeFrameId,
        kind: CompletionKind,
        label: Option<&str>,
        fallback: Option<EdgeTarget>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let Some(route) =
            builder.resolve_completion(scope, &CompletionRequest::new(kind, label))?
        else {
            if matches!(
                kind,
                CompletionKind::Break | CompletionKind::Continue | CompletionKind::Yield
            ) {
                let detail = format!(
                    "{} completion has no matching represented target",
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
                if let Some(fallback) = fallback {
                    self.edge(builder, from, fallback)?;
                }
                return Ok(());
            }
            return Err(KotlinLoweringError::Invalid(format!(
                "{} completion has no matching structured continuation",
                kind.label()
            )));
        };
        self.route(builder, from, &route, stack)
    }

    fn route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        route: &CompletionRoute,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), KotlinLoweringError> {
        let mut plan = CleanupRoutePlanner::new(route);
        while let Some(step) = plan.next(
            builder,
            &mut self.session,
            &self.cleanups,
            |region| region.id,
            |region| region.body,
        )? {
            let statement_next =
                self.session
                    .cleanup_next_target(builder, step.region.body, step.next)?;
            stack.push(Work::Statement {
                node: step.region.body,
                entry: step.entry,
                next: statement_next,
                scope: step.region.outer_scope,
            });
        }
        self.edge(builder, from, plan.target())
    }

    fn edge(
        &self,
        builder: &mut ProcedureCfgBuilder,
        source_point: ProgramPointId,
        target: EdgeTarget,
    ) -> Result<(), KotlinLoweringError> {
        self.session
            .add_edge(builder, source_point, target.point, target.kind)
    }
}

#[derive(Debug, Clone, Copy)]
struct NullGate {
    test: ProgramPointId,
    gated: ProgramPointId,
    join: ProgramPointId,
}

/// The value of a `boolean_literal`, which the grammar spells as bare text
/// rather than as two node kinds.
fn boolean_literal_value(source: &str, node: Node<'_>) -> Option<bool> {
    if node.kind() != "boolean_literal" {
        return None;
    }
    brokk_bifrost_core::analyzer::structural::adapter_helpers::boolean_literal_value(node_text(
        source, node,
    )?)
}

/// Whether an integer-literal-bounded Kotlin range provably yields at least one
/// element, so the loop body runs before the header's exit test is ever taken.
///
/// Only the three range builders the grammar gives structure to are proven:
/// `A..B` (and `A..<B`) as a `range_expression`, and `A until B` / `A downTo B`
/// as an `infix_expression` whose middle child is the operator name. Anything
/// else -- a `step`-wrapped range, a collection, an arbitrary expression --
/// answers `false`, which keeps the shared zero-trip over-approximation.
pub(in crate::analyzer::kotlin::semantic) fn kotlin_range_has_first_iteration(
    source: &str,
    iterable: Node<'_>,
) -> bool {
    let operands = binary_operands(iterable);
    match iterable.kind() {
        "range_expression" => {
            let (Some(start), Some(end)) = (operands.first(), operands.get(1)) else {
                return false;
            };
            let (Some((start, start_suffix)), Some((end, end_suffix))) = (
                kotlin_integer_literal_value(*start, source),
                kotlin_integer_literal_value(*end, source),
            ) else {
                return false;
            };
            if start_suffix.is_unsigned() || end_suffix.is_unsigned() {
                return false;
            }
            // `..` is inclusive of its end, `..<` is not.
            if has_token(iterable, "..<") {
                start < end
            } else {
                start <= end
            }
        }
        "infix_expression" => {
            let [start, operator, end] = operands.as_slice() else {
                return false;
            };
            if operator.kind() != "simple_identifier" {
                return false;
            }
            let (Some((start, start_suffix)), Some((end, end_suffix))) = (
                kotlin_integer_literal_value(*start, source),
                kotlin_integer_literal_value(*end, source),
            ) else {
                return false;
            };
            if start_suffix.is_unsigned() || end_suffix.is_unsigned() {
                return false;
            }
            match node_text(source, *operator) {
                Some("until") => start < end,
                Some("downTo") => start >= end,
                _ => false,
            }
        }
        _ => false,
    }
}

const OPERATOR_CONVENTION_GAP: &str = "infix and operator-convention calls are not yet call sites";

/// Operations Kotlin resolves through an operator convention: a member call the
/// source never spells.
fn is_operator_convention(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "infix_expression"
        | "additive_expression"
        | "multiplicative_expression"
        | "comparison_expression"
        | "equality_expression"
        | "range_expression" => true,
        "prefix_expression" | "postfix_expression" => {
            has_token(node, "++")
                || has_token(node, "--")
                || has_token(node, "!")
                || ((has_token(node, "-") || has_token(node, "+"))
                    && kotlin_integer_literal_value(node, source).is_none()
                    // A sign directly over a Double or Float literal is that
                    // type's own member operator.
                    && !unary_operand(node).is_some_and(|operand| operand.kind() == "real_literal"))
        }
        "check_expression" => has_token(node, "in"),
        _ => false,
    }
}

// Signed primitive compareTo accepts other signed widths, while equality
// with an explicit Long literal requires a Long subject. Unsigned inline
// classes have a separate operator family and no signed scalar contract here.
fn is_supported_integer_literal_comparison(
    constant: Node<'_>,
    source: &str,
    subject: KotlinScalarType,
    operator: &str,
) -> bool {
    if !is_kotlin_integral_type(subject) {
        return false;
    }
    // The literal's own type: Int when unsuffixed and in Int range, Long
    // otherwise, never an unsigned type.
    let Some(literal) = kotlin_literal_scalar_type(constant, source) else {
        return false;
    };
    if matches!(operator, "==" | "!=") {
        // Kotlin compiles primitive `==` only when both sides have the same
        // type, so `Long == 1` is rejected exactly like `Int == 1L`.
        literal == subject
    } else {
        // Ordered comparisons have compareTo overloads across signed widths.
        is_kotlin_integral_type(literal)
    }
}

fn is_kotlin_integral_type(scalar: KotlinScalarType) -> bool {
    matches!(
        scalar,
        KotlinScalarType::Int
            | KotlinScalarType::Long
            | KotlinScalarType::Short
            | KotlinScalarType::Byte
    )
}

/// Syntax the adapter evaluates opaquely on purpose, with no missing call
/// behind it.
fn is_structured_operation(kind: &str) -> bool {
    matches!(
        kind,
        "prefix_expression"
            | "postfix_expression"
            | "as_expression"
            | "check_expression"
            | "collection_literal"
            | "spread_expression"
            | "annotated_lambda"
            | "call_suffix"
            | "value_argument"
            | "navigation_suffix"
            | "indexing_suffix"
            | "delegation_specifier"
            | "explicit_delegation"
            | "when_subject"
            | "when_condition"
            | "range_test"
            | "modifiers"
            | "annotation"
    )
}
