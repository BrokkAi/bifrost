use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_sequential_work;

use crate::analyzer::java::semantic::numeric::JavaFloatingType;

use crate::analyzer::java::semantic::numeric::JavaNumericLiteral;

use crate::analyzer::java::semantic::numeric::integral_domain_contains;

use crate::analyzer::java::semantic::numeric::java_numeric_literal;

use crate::analyzer::java::semantic::syntax::*;

use crate::analyzer::java::semantic::values::{JavaDeclarationInventory, SourceFieldLookup};

use crate::analyzer::java::semantic::*;

use brokk_bifrost_analysis::analyzer::java_integral_parameter::JavaIntegralDomain;

use brokk_bifrost_analysis::analyzer::java_integral_parameter::JavaScalarType;

use brokk_bifrost_analysis::analyzer::java_integral_parameter::decimal_integer_value;

#[derive(Clone, Copy)]
enum JavaCompoundType {
    Primitive(JavaScalarType),
    Boxed(JavaScalarType),
    String,
    Null,
    Unknown,
}

impl JavaCompoundType {
    fn is_floating(self) -> bool {
        matches!(
            self,
            Self::Primitive(JavaScalarType::Float | JavaScalarType::Double)
                | Self::Boxed(JavaScalarType::Float | JavaScalarType::Double)
        )
    }

    fn may_unbox(self) -> bool {
        !matches!(self, Self::Primitive(_))
    }
}

#[derive(Clone, Copy)]
struct JavaCompoundContext {
    left: JavaCompoundType,
    right: JavaCompoundType,
    divisor_nonzero: bool,
    concatenation_call_free: bool,
}

#[cfg(test)]
thread_local! {
    pub(super) static BOOLEAN_PROOF_NODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static ANNOTATION_PROOF_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn java_numeric_compound_can_throw(context: JavaCompoundContext) -> bool {
    // The left operand was already unboxed before evaluation of the RHS.
    context.right.may_unbox()
}

fn java_add_compound_can_throw(context: JavaCompoundContext) -> bool {
    if matches!(context.left, JavaCompoundType::String) {
        !context.concatenation_call_free
    } else {
        java_numeric_compound_can_throw(context)
    }
}

fn java_divide_compound_can_throw(context: JavaCompoundContext) -> bool {
    java_numeric_compound_can_throw(context)
        || (!context.left.is_floating() && !context.right.is_floating() && !context.divisor_nonzero)
}

fn invocation_has_covered_context(node: Node<'_>) -> bool {
    let mut value = node;
    while let Some(parent) = value
        .parent()
        .filter(|p| p.kind() == "parenthesized_expression")
    {
        value = parent;
    }
    value.parent().is_some_and(|parent| match parent.kind() {
        "expression_statement" | "return_statement" => true,
        "argument_list" => parent
            .parent()
            .is_some_and(|call| call.kind() == "method_invocation"),
        "method_invocation" => parent.child_by_field_name("object") == Some(value),
        "variable_declarator" => {
            parent.child_by_field_name("value") == Some(value)
                && parent
                    .parent()
                    .is_some_and(|p| p.kind() == "local_variable_declaration")
        }
        "assignment_expression" => parent.child_by_field_name("right") == Some(value),
        _ => false,
    })
}

const JAVA_COMPOUND_OPERATORS: &[CompoundAssignmentOperator<JavaCompoundContext>] = &[
    CompoundAssignmentOperator {
        compound: "+=",
        can_throw: java_add_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "-=",
        can_throw: java_numeric_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "*=",
        can_throw: java_numeric_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "/=",
        can_throw: java_divide_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "%=",
        can_throw: java_divide_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "<<=",
        can_throw: java_numeric_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: ">>=",
        can_throw: java_numeric_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: ">>>=",
        can_throw: java_numeric_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "&=",
        can_throw: java_numeric_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "|=",
        can_throw: java_numeric_compound_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "^=",
        can_throw: java_numeric_compound_can_throw,
    },
];

/// Whether `callable` is a constructor whose implicit `super()` invokes
/// `java.lang.Object()` and runs no other code before its body (#17208).
///
/// A class declaration without an `extends` clause has `java.lang.Object` as
/// its direct superclass whatever names are in scope (JLS 8.1.4), and
/// `Object()` runs no code. Instance variable initializers and instance
/// initializers would run between `super()` and the body (JLS 12.5), so a class
/// with either keeps the refusal, as do enums and records (their implicit
/// constructors pass state), inner, local and anonymous classes (they capture
/// enclosing state), and every constructor with an explicit `this(...)` or
/// `super(...)` invocation.
fn object_superclass_constructor(callable: Node<'_>) -> bool {
    if callable.kind() != "constructor_declaration" {
        return false;
    }
    let Some(body) = callable.child_by_field_name("body") else {
        return false;
    };
    if named_children(body)
        .into_iter()
        .any(|child| child.kind() == "explicit_constructor_invocation")
    {
        return false;
    }
    let Some(class) = callable
        .parent()
        .filter(|members| members.kind() == "class_body")
        .and_then(|members| members.parent())
        .filter(|class| class.kind() == "class_declaration")
    else {
        return false;
    };
    let nested_static = has_modifier(class, "static")
        && class
            .parent()
            .and_then(|members| members.parent())
            .is_some_and(|owner| owner.kind() == "class_declaration");
    if class.child_by_field_name("superclass").is_some()
        || !(class
            .parent()
            .is_some_and(|parent| parent.kind() == "program")
            || nested_static)
    {
        return false;
    }
    let Some(members) = class.child_by_field_name("body") else {
        return false;
    };
    named_children(members)
        .into_iter()
        .all(|member| match member.kind() {
            "block" => false,
            "field_declaration" => {
                has_modifier(member, "static")
                    || children_by_field_name(member, "declarator")
                        .into_iter()
                        .all(|declarator| declarator.child_by_field_name("value").is_none())
            }
            _ => true,
        })
}

pub(in crate::analyzer::java::semantic) fn lower_procedure<'tree, 'targets>(
    prepared: &'tree PreparedSyntaxTree,
    spec: &ProcedureSpec<'tree>,
    procedure_targets: &'targets HashMap<usize, NestedProcedureTarget<'tree>>,
    structural_node_index: &'targets StructuralNodeIndex,
    declaration_inventory: &'targets JavaDeclarationInventory<'tree>,
    budget: &SemanticBudget,
    cancellation: &'targets CancellationToken,
) -> Result<(ProcedureSemanticsParts, SemanticWork), JavaLoweringError> {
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
        structural_node_index,
        session,
        return_type: spec.callable.child_by_field_name("type"),
        expression_values: HashMap::default(),
        deferred_invocation_points: Vec::new(),
        constant_index_values: HashMap::default(),
        field_declaration_anchors: &declaration_inventory.field_anchors,
        source_type_nodes: &declaration_inventory.type_nodes,
        type_name_roots: &declaration_inventory.type_roots,
        source_method_nodes: &declaration_inventory.method_nodes,
        has_static_import: declaration_inventory.has_static_import,
        boolean_claim_cache: std::cell::RefCell::new(HashMap::default()),
        non_throwing_concat_nodes: HashSet::default(),
        modifier_coverage: JavaModifierCoverage::default(),
        local_types: HashMap::default(),
        local_type_nodes: HashMap::default(),
        constant_locals: HashMap::default(),
        constant_local_candidates: Vec::new(),
        array_values: HashSet::default(),
        non_null_values: HashSet::default(),
        written_bindings: HashSet::default(),
        catch_binders: HashMap::default(),
        yield_results: HashMap::default(),
        pattern_variable_names: &declaration_inventory.pattern_names,
        parameters: HashMap::default(),
        locals: HashMap::default(),
        implicit_field_values: HashMap::default(),
        receiver: None,
        captured_receiver: None,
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
    context.emit_captured_receiver(&mut builder, entry, spec)?;
    context.emit_lexical_capture_inputs(&mut builder, entry, spec)?;
    context.emit_local_bindings(&mut builder, spec.body)?;
    // Type parameters, constructors, lambdas and anonymous
    // classes remain refused. Synchronized methods have no monitor lowering;
    // native/abstract methods have no executable body and get no footprint.
    // The implicit receiver is emitted as an input.
    let object_constructor = object_superclass_constructor(spec.callable);
    let footprint_method = (spec.callable.kind() == "method_declaration" || object_constructor)
        && spec
            .callable
            .parent()
            .and_then(|body| body.parent())
            .is_none_or(|owner| {
                !matches!(owner.kind(), "object_creation_expression" | "enum_constant")
            });
    if footprint_method {
        context
            .session
            .footprint_register(spec.callable, BoundaryDisposition::Lowered);
        let mut signature_complete = true;
        let mut cursor = spec.callable.walk();
        for child in spec.callable.named_children(&mut cursor) {
            match child.kind() {
                "modifiers"
                    if context.modifier_coverage.claimable(
                        child,
                        prepared.source(),
                        &declaration_inventory.annotation_shadows,
                    ) && brokk_bifrost_jvm::java::declarations::java_modifier_keywords(
                        spec.callable,
                    )
                    .all(|keyword| {
                        matches!(
                            keyword,
                            "public" | "protected" | "private" | "static" | "final" | "strictfp"
                        )
                    }) =>
                {
                    context
                        .session
                        .footprint_consume_subtree(child, BranchClass::Type)
                }
                _ if java_footprint_type(child) => context
                    .session
                    .footprint_consume_subtree(child, BranchClass::Type),
                "identifier" => context
                    .session
                    .footprint_consume_subtree(child, BranchClass::Identifier),
                "formal_parameters" => {
                    context
                        .session
                        .footprint_register(child, BoundaryDisposition::Lowered);
                    for parameter in named_children(child) {
                        let ty = parameter.child_by_field_name("type");
                        let name = parameter.child_by_field_name("name");
                        if parameter.kind() == "formal_parameter"
                            && ty.is_some_and(java_footprint_type)
                            && name.is_some_and(|name| name.kind() == "identifier")
                            && named_children(parameter).iter().all(|node| {
                                Some(node.id()) == ty.map(|n| n.id())
                                    || Some(node.id()) == name.map(|n| n.id())
                                    || node.kind() == "modifiers"
                                        && named_children(*node).is_empty()
                            })
                        {
                            context
                                .session
                                .footprint_register(parameter, BoundaryDisposition::Lowered);
                            for node in named_children(parameter) {
                                context.session.footprint_consume_subtree(
                                    node,
                                    if node.kind() == "identifier" {
                                        BranchClass::Identifier
                                    } else {
                                        BranchClass::Type
                                    },
                                );
                            }
                        } else {
                            signature_complete = false;
                            context.session.footprint_register(
                                parameter,
                                BoundaryDisposition::Refused(FootprintRefusal::UnclassifiedBranch),
                            );
                        }
                    }
                }
                "throws" if named_children(child).into_iter().all(java_footprint_type) => {
                    // Declared exception types constrain callers; every throwing
                    // operation already routes its exceptional continuation.
                    context
                        .session
                        .footprint_consume_subtree(child, BranchClass::Type);
                }
                "block" | "constructor_body" => {}
                _ => signature_complete = false,
            }
        }
        context.session.footprint_class(
            FootprintClass::SignatureAttributesTransforms,
            if signature_complete {
                FootprintDisposition::Represented
            } else {
                FootprintDisposition::Refused(FootprintRefusal::UnclassifiedBranch)
            },
        );
        let mut pending = vec![spec.body];
        let mut has_call = false;
        while let Some(node) = pending.pop() {
            has_call |= node.kind() == "method_invocation";
            if !matches!(node.kind(), "lambda_expression" | "class_declaration") {
                pending.extend(named_children(node));
            }
        }
        for class in [
            FootprintClass::PublicationEscape,
            FootprintClass::NormalExit,
            FootprintClass::ExceptionalExit,
        ] {
            context
                .session
                .footprint_class(class, FootprintDisposition::Represented);
        }
        for class in [
            FootprintClass::Capture,
            FootprintClass::DeferredExecution,
            FootprintClass::NestedCallableOwnership,
        ] {
            context.session.footprint_class(
                class,
                FootprintDisposition::Excluded(FootprintExclusion::NoInstance),
            );
        }
        context.session.footprint_class(
            FootprintClass::CleanupDropUnwind,
            FootprintDisposition::Represented,
        );
        context.session.footprint_class(
            FootprintClass::NestedCall,
            if has_call {
                FootprintDisposition::Represented
            } else {
                FootprintDisposition::Excluded(FootprintExclusion::NoInstance)
            },
        );
    }

    // #2553: "source-order composition across initializer fragments" is the
    // gap's own documented reason (JLS 12.4.2/12.5 compose every static-or-
    // instance field initializer and initializer block in one class body
    // into one ordered sequence). That reason cannot apply when this
    // fragment is provably the only member of its scheduling group: there is
    // nothing to compose it with, so its value is exactly what it computes.
    // Emitting the gap unconditionally made it the single most common gap in
    // the whole OWASP corpus census (#2545) -- dominated by the ordinary
    // `private static final long serialVersionUID = 1L;` boilerplate, which
    // has no sibling to interleave with. A genuine multi-fragment class (two
    // field initializers, a field initializer plus an initializer block, and
    // so on) still gets the gap on every one of its fragments.
    if spec.kind == ProcedureKind::Initializer
        && !is_sole_initializer_fragment(spec.callable, spec.properties.is_static)
    {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unsupported,
            "initializer scheduling and source-order composition across initializer fragments are not yet modeled",
        )?;
    }
    let implicit_super = spec.kind == ProcedureKind::Constructor
        && !object_constructor
        && !named_children(spec.body)
            .into_iter()
            .any(|child| child.kind() == "explicit_constructor_invocation");
    if implicit_super {
        context.add_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            "implicit super-constructor invocation is not yet represented as a call site",
        )?;
    }

    let body_entry = context.point(&mut builder, spec.body, Vec::new())?;
    let initial = if matches!(spec.body.kind(), "block" | "constructor_body") {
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
        let source =
            context.expression_value(&mut builder, spec.body, expression_value_kind(spec.body))?;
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
    context.edge(&mut builder, entry, EdgeTarget::normal(body_entry))?;
    let mut pending = vec![initial];
    // The implicit `super()` runs before the body, outside every handler the
    // body declares, so its exception leaves the constructor.
    if implicit_super {
        context.implicit_abort_edge(
            &mut builder,
            spec.callable,
            entry,
            function_scope,
            None,
            &mut pending,
        )?;
    }

    drive_procedure_work(
        &mut builder,
        pending,
        cancellation,
        |builder, work, stack| context.step(builder, work, stack),
    )?;
    let mut has_call = false;
    let mut claimed = true;
    let mut can_defer_calls = false;
    if footprint_method {
        let mut pending = vec![spec.body];
        let mut conversions_covered = true;
        let mut has_creation = false;
        let mut call_ids = HashSet::default();
        while let Some(node) = pending.pop() {
            has_creation |= node.kind() == "object_creation_expression";
            if node.kind() == "method_invocation" {
                has_call = true;
                call_ids.insert(node.id());
                let operand_allowed = |operand, receiver| {
                    let own_field = |field: Node<'_>| {
                        crate::analyzer::java::residual_conversion::own_plain_field_operand(field, context.prepared.source())
                            .and_then(|declarator| declarator.parent()?.parent()?.parent())
                            .is_some_and(|declaring_owner| {
                                let name = if field.kind() == "field_access" { field.child_by_field_name("field") } else { Some(field) };
                                name.and_then(|name| node_text(context.prepared.source(), name))
                                    .is_some_and(|name| matches!(context.source_unqualified_field(name, field), SourceFieldLookup::Found { owner, .. } if owner == declaring_owner))
                            })
                    };
                    crate::analyzer::java::residual_conversion::call_operand_allowed(
                        operand,
                        |identifier| {
                            context.lexical_reference_binding(identifier).is_some()
                                || own_field(identifier)
                                || (receiver
                                    && context.receiver_names_initialization_free_type(identifier))
                        },
                        own_field,
                        |_| true, // The walk requires a separate covered site for every nested call.
                    )
                };
                conversions_covered &= node
                    .child_by_field_name("object")
                    .is_none_or(|receiver| operand_allowed(receiver, true));
                conversions_covered &=
                    crate::analyzer::usages::get_definition::java::java_invocation_arguments(node)
                        .is_some_and(|arguments| {
                            arguments
                                .into_iter()
                                .all(|argument| operand_allowed(argument, false))
                        });
                let mut value = node;
                while let Some(parent) = value
                    .parent()
                    .filter(|p| p.kind() == "parenthesized_expression")
                {
                    value = parent;
                }
                conversions_covered &= value.parent().is_some_and(|parent| match parent.kind() {
                    "expression_statement" => true,
                    "argument_list" => parent
                        .parent()
                        .is_some_and(|call| call.kind() == "method_invocation"),
                    "method_invocation" => parent
                        .child_by_field_name("object")
                        .is_some_and(|object| object.id() == value.id()),
                    "variable_declarator" => {
                        parent
                            .child_by_field_name("value")
                            .is_some_and(|rhs| rhs.id() == value.id())
                            && parent.parent().is_some_and(|p| p.kind() == "local_variable_declaration")
                            && context.session.footprint_subtree_claimed(parent)
                    }
                    "assignment_expression" => {
                        parent
                            .child_by_field_name("right")
                            .is_some_and(|rhs| rhs.id() == value.id())
                            && parent.child_by_field_name("left").is_some_and(|left| {
                                let left = brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(left);
                                left.kind() == "identifier" && matches!(context.lexical_reference_binding(left), Some((_, ValueFlowKind::Local)))
                            })
                            && context.session.footprint_subtree_claimed(parent)
                    }
                    "return_statement" => context.session.footprint_subtree_claimed(parent),
                    _ => false,
                });
                claimed &= node
                    .child_by_field_name("object")
                    .is_none_or(|receiver| context.session.footprint_subtree_claimed(receiver));
            }
            if !matches!(node.kind(), "lambda_expression" | "class_declaration") {
                pending.extend(named_children(node));
            }
        }
        let anchored = context
            .deferred_invocation_points
            .iter()
            .map(|(node, _)| node.id())
            .collect::<HashSet<_>>();
        can_defer_calls = has_call
            && !has_creation
            && conversions_covered
            && context.session.has_deferred_residual_conversion()
            && call_ids.is_subset(&anchored);
        if can_defer_calls {
            for (node, _) in &context.deferred_invocation_points {
                if call_ids.contains(&node.id()) {
                    context.session.footprint_defer_call(*node);
                }
            }
        }
    }
    let (mut parts, work) =
        finish_procedure(builder, entry, normal_exit, exceptional_exit, cancellation)?;
    if footprint_method {
        context.session.footprint_classes_from_rows(
            &parts,
            &[
                FootprintClass::MemoryWrite,
                FootprintClass::MemoryRead,
                FootprintClass::StaticGlobal,
            ],
        );
        context.session.footprint_class(
            FootprintClass::CallTarget,
            if !has_call {
                FootprintDisposition::Excluded(FootprintExclusion::NoInstance)
            } else if claimed {
                FootprintDisposition::Represented
            } else {
                FootprintDisposition::Refused(FootprintRefusal::UnaccountedSourceNode)
            },
        );
        // The workspace may prove call conversions and initialization only
        // when every invocation is in a covered context and owns a residual
        // obligation. Object creation retains the ordinary refusal.
        context.session.footprint_class(
            FootprintClass::ConversionInitialization,
            if !has_call {
                FootprintDisposition::Excluded(FootprintExclusion::NoInstance)
            } else if can_defer_calls {
                FootprintDisposition::Refused(FootprintRefusal::DeferredCallResultConversion)
            } else {
                FootprintDisposition::Refused(FootprintRefusal::RelevantGap)
            },
        );
    }
    let modifiers = &context.modifier_coverage;
    context
        .session
        .assemble_footprint(&mut parts, spec.callable, |node| {
            java_call_control_branch(node, modifiers)
        });
    Ok((parts, work))
}

/// Java array initializers (JLS 10.6) on the shared array-initializer model.
impl<'tree, 'targets> ArrayInitializerHooks<'targets> for LoweringContext<'tree, 'targets> {
    type Element = Node<'tree>;
    type Error = JavaLoweringError;

    fn session(&mut self) -> &mut ProcedureLoweringSession<'targets> {
        &mut self.session
    }

    fn element_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        element: Node<'tree>,
    ) -> Result<ValueId, JavaLoweringError> {
        let value = self.expression_value(builder, element, expression_value_kind(element))?;
        if element.kind() != "array_initializer" {
            return Ok(value);
        }
        // An initializer nested in an initializer is an implicit array
        // creation (JLS 10.6), so the element is the creation's result: the
        // nested array through an identity transfer, as `new T[] { ... }`
        // gives.
        let creation = self.value(builder, point, SemanticValueKind::Temporary)?;
        self.emit_identity_flow(builder, point, value, creation)?;
        Ok(creation)
    }

    /// The canonical value of array position `ordinal`, the one every
    /// `array[ordinal]` access that spells that decimal literal shares (see
    /// [`LoweringContext::index_value`]), so a later constant-index read finds
    /// the stored location.
    fn ordinal_index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        ordinal: usize,
    ) -> Result<ValueId, JavaLoweringError> {
        let spelling = ordinal.to_string();
        if let Some(value) = self.constant_index_values.get(spelling.as_str()) {
            return Ok(*value);
        }
        let value = self.value(builder, point, SemanticValueKind::Constant)?;
        self.constant_index_values.insert(spelling.into(), value);
        Ok(value)
    }
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    fn local_declaration(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        self.session
            .footprint_register(node, BoundaryDisposition::Lowered);
        for child in named_children(node) {
            if java_footprint_type(child)
                || child.kind() == "modifiers" && named_children(child).is_empty()
            {
                self.session
                    .footprint_consume_subtree(child, BranchClass::Type);
            }
        }
        let initializers = children_by_field_name(node, "declarator")
            .into_iter()
            .filter_map(|declarator| {
                let name = declarator.child_by_field_name("name")?;
                let initializer = declarator.child_by_field_name("value")?;
                (name.kind() == "identifier").then_some((declarator, Some(name), initializer))
            })
            .collect::<Vec<_>>();
        self.schedule_initializers(builder, &initializers, entry, next, scope, stack)
    }

    /// Evaluates each initializer in source order and, for one that declares
    /// a local, assigns its value to that local before the next initializer
    /// runs. Each entry is the declaring node, the declared name when there
    /// is one, and the initializer. A local declaration declares a name for
    /// every entry; a try-with-resources specification can also name an
    /// existing variable as a resource, which only evaluates it.
    fn schedule_initializers(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        initializers: &[(Node<'tree>, Option<Node<'tree>>, Node<'tree>)],
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        if initializers.is_empty() {
            return self.edge(builder, entry, next);
        }

        let expression_entries = initializers
            .iter()
            .map(|(_, _, initializer)| self.point(builder, *initializer, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let terminals = initializers
            .iter()
            .map(|(declarator, name, _)| {
                if name.is_some() && declarator.kind() == "variable_declarator" {
                    self.source_point(builder, *declarator, Vec::new())
                } else {
                    self.point(builder, *declarator, Vec::new())
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.edge(builder, entry, EdgeTarget::normal(expression_entries[0]))?;
        for (index, (declarator, name, initializer)) in initializers.iter().enumerate().rev() {
            let following = expression_entries
                .get(index + 1)
                .copied()
                .map(EdgeTarget::normal)
                .unwrap_or(next);
            self.edge(builder, terminals[index], following)?;
            stack.push(Work::Expression {
                node: *initializer,
                entry: expression_entries[index],
                next: EdgeTarget::normal(terminals[index]),
                scope,
            });
            let Some(name) = name else {
                continue;
            };
            let target_name = node_text(self.prepared.source(), *name).ok_or_else(|| {
                JavaLoweringError::Invalid("local declaration has invalid name range".into())
            })?;
            let target = self
                .local_declaration_value(target_name, name.start_byte())
                .ok_or_else(|| {
                    JavaLoweringError::Invalid("local declaration was not preindexed".into())
                })?;
            let declared_type = self.local_type_nodes.get(&target).copied();
            if declared_type
                .is_some_and(|ty| self.footprint_conversion_is_identity(ty, *initializer))
            {
                self.session
                    .footprint_register(*declarator, BoundaryDisposition::Lowered);
            } else if declarator.kind() == "variable_declarator"
                && declarator
                    .parent()
                    .is_some_and(|parent| parent.kind() == "local_variable_declaration")
                && declarator.child_by_field_name("dimensions").is_none()
                && !self.array_values.contains(&target)
                && declared_type
                    .is_some_and(|ty| self.deferred_call_result_conversion(ty, *initializer))
            {
                // The callee's declared return type lives in another file or
                // is not resolvable while lowering one file. Claim the write
                // and keep the conversion as a query-time residual obligation
                // instead of leaving the declarator unaccounted (#14261).
                self.session.footprint_register_deferred_write(*declarator);
            }
            self.session
                .footprint_consume_subtree(*name, BranchClass::Identifier);
            if self.expression_is_non_null(*initializer) {
                self.non_null_values.insert(target);
            }
            let kind = self.assignment_literal_kind(target, *initializer);
            let value = self.expression_value(builder, *initializer, kind)?;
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
        }
        Ok(())
    }

    fn assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        if required_field(node, "operator")?.kind() != "=" {
            return self.compound_assignment_expression(builder, node, entry, next, scope, stack);
        }
        let left = brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(
            required_field(node, "left")?,
        );
        let right = required_field(node, "right")?;
        let lexical_target = self.lexical_reference_binding(left);
        let this_field_type = self.claimable_this_field_type(left);
        let target_type = match left.kind() {
            "identifier" => lexical_target
                .and_then(|(target, _)| self.local_type_nodes.get(&target).copied())
                .or(this_field_type),
            "field_access" => self
                .source_field_declaration(left)
                .filter(|(_, field)| !field.is_static)
                .and_then(|(_, field)| java_binding_type(field.declaration)),
            "array_access" => self.compound_declared_type(left),
            _ => None,
        };
        let identity =
            target_type.is_some_and(|ty| self.footprint_conversion_is_identity(ty, right));
        if identity {
            self.session
                .footprint_register(node, BoundaryDisposition::Lowered);
            if left.kind() == "identifier" {
                self.session
                    .footprint_consume_subtree(left, BranchClass::Identifier);
            }
        }
        // A call result stored into a lexical local is the same deferred
        // conversion as a declarator initializer: lowering cannot resolve the
        // callee's declared return type, so the write stays claimed and the
        // conversion becomes a query-time residual obligation (#14261). Field
        // and element stores keep their ordinary unaccounted-node refusal.
        let deferred_target = if identity {
            None
        } else {
            match (left.kind(), lexical_target) {
                ("identifier", Some((target, ValueFlowKind::Local)))
                    if !self.array_values.contains(&target)
                        && crate::analyzer::java::residual_conversion::write_conversion(
                            node,
                            self.prepared.source(),
                        )
                        .is_some() =>
                {
                    target_type
                        .filter(|ty| self.deferred_call_result_conversion(*ty, right))
                        .map(|_| target)
                }
                _ => None,
            }
        };
        if deferred_target.is_some() {
            self.session.footprint_register_deferred_write(node);
            self.session
                .footprint_consume_subtree(left, BranchClass::Identifier);
        }
        let terminal = self.point(builder, node, Vec::new())?;

        // Initialization and store checks follow the RHS; only success writes.
        let instance_field_can_fault = left.kind() == "field_access"
            && self.static_field_locator(left).is_none()
            && !self.expression_is_non_null(required_field(left, "object")?);
        let (evaluation_terminal, store_abort) = if self.static_field_may_initialize(left)
            || instance_field_can_fault
            || left.kind() == "array_access"
        {
            let initialize = self.point(builder, left, Vec::new())?;
            self.edge(builder, initialize, EdgeTarget::normal(terminal))?;
            let carried = if left.kind() == "array_access" {
                Some(self.index_value(builder, required_field(left, "index")?)?)
            } else {
                None
            };
            let abort =
                self.implicit_abort_edge(builder, left, initialize, scope, carried, stack)?;
            (initialize, Some(abort))
        } else {
            (terminal, None)
        };
        let kind = lexical_target
            .map(|(target, _)| self.assignment_literal_kind(target, right))
            .unwrap_or_else(|| expression_value_kind(right));
        let value = self.expression_value(builder, right, kind)?;
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target: result,
                value,
            },
        )?;
        if let Some((target, carrier)) = self.assignment_target(builder, terminal, left)? {
            match target {
                CompoundAssignmentTarget::Binding {
                    value: target,
                    flow,
                } => {
                    self.record_source_point(builder, node, terminal)?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::Assignment { target, value },
                    )?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: flow,
                            source: value,
                            target,
                        },
                    )?;
                }
                CompoundAssignmentTarget::Memory { location, kind } => {
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::MemoryStore {
                            kind,
                            location,
                            value,
                        },
                    )?;
                    if kind == MemoryAccessKind::Field
                        && this_field_type
                            .is_some_and(|ty| self.footprint_conversion_is_identity(ty, right))
                    {
                        self.session
                            .footprint_register(node, BoundaryDisposition::Lowered);
                        self.session
                            .footprint_consume_subtree(left, BranchClass::Identifier);
                    }
                    if kind != MemoryAccessKind::Static
                        && matches!(left.kind(), "field_access" | "array_access")
                    {
                        self.session.record_implicit_access(
                            builder,
                            left,
                            terminal,
                            instance_field_can_fault || left.kind() == "array_access",
                        );
                        if left.kind() == "field_access" {
                            self.session.footprint_consume_subtree(
                                required_field(left, "field")?,
                                BranchClass::Identifier,
                            );
                        }
                        if let Some(abort) = store_abort {
                            self.session.record_implicit_access_abort(
                                left,
                                evaluation_terminal,
                                abort,
                            );
                        }
                    }
                }
            }
            if let Some(carrier) = carrier {
                self.assign_implicit_field_carrier(builder, terminal, carrier, value)?;
            }
        }
        let evaluations = match left.kind() {
            "identifier" => vec![right],
            "field_access" => vec![required_field(left, "object")?, right],
            "array_access" => vec![
                required_field(left, "array")?,
                required_field(left, "index")?,
                right,
            ],
            _ => runtime_expression_children(node),
        };
        self.edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(evaluation_terminal),
            scope,
            stack,
        )
    }

    /// Java selects the storage address once. Shared lowering owns the
    /// compound write; an implicit instance field additionally updates its
    /// existing procedure-local carrier on that same normal continuation.
    fn assignment_target(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        left: Node<'tree>,
    ) -> Result<Option<(CompoundAssignmentTarget, Option<ValueId>)>, JavaLoweringError> {
        let target = match left.kind() {
            "identifier" => {
                if let Some((value, flow)) = self.lexical_reference_binding(left) {
                    Some((CompoundAssignmentTarget::Binding { value, flow }, None))
                } else if let Some((member, _)) = self.static_field_locator(left) {
                    let location = self.session.add_memory_location(
                        builder,
                        point,
                        MemoryLocationKind::Static { member },
                    )?;
                    Some((
                        CompoundAssignmentTarget::Memory {
                            location,
                            kind: MemoryAccessKind::Static,
                        },
                        None,
                    ))
                } else if let Some((location, carrier)) =
                    self.implicit_instance_field_storage(builder, left, point)?
                {
                    Some((
                        CompoundAssignmentTarget::Memory {
                            location,
                            kind: MemoryAccessKind::Field,
                        },
                        Some(carrier),
                    ))
                } else {
                    None
                }
            }
            "field_access" if !self.field_access_is_type_qualifier(left) => {
                let object = required_field(left, "object")?;
                let base = self.expression_value(builder, object, expression_value_kind(object))?;
                let (location, kind) = self.field_memory_location(builder, point, left, base)?;
                Some((CompoundAssignmentTarget::Memory { location, kind }, None))
            }
            "array_access" => {
                let array = required_field(left, "array")?;
                let base = self.expression_value(builder, array, expression_value_kind(array))?;
                let index = self.index_value(builder, required_field(left, "index")?)?;
                let location = self.session.add_memory_location(builder, point, MemoryLocationKind::Index {
                    base, index: Some(index), constant_index: None,
                    identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                })?;
                Some((
                    CompoundAssignmentTarget::Memory {
                        location,
                        kind: MemoryAccessKind::Index,
                    },
                    None,
                ))
            }
            _ => None,
        };
        if target.is_none() {
            self.add_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unknown,
                "assignment target has no resolved lexical or field binding",
            )?;
        }
        Ok(target)
    }

    fn compound_assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let left = brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(
            required_field(node, "left")?,
        );
        let right = required_field(node, "right")?;
        let operator = required_field(node, "operator")?.kind();
        let operation = self.point(builder, node, Vec::new())?;
        let write = self.point(builder, node, Vec::new())?;
        let old = self.expression_value(builder, left, expression_value_kind(left))?;
        let operand = self.expression_value(builder, right, expression_value_kind(right))?;
        let computed = self.value(builder, operation, SemanticValueKind::Temporary)?;
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let left_type = self.compound_value_type(left);
        let concatenation_call_free = self.string_compound_assignment_is_call_free(left, right);
        if operator == "+="
            && matches!(
                left_type,
                JavaCompoundType::String | JavaCompoundType::Unknown
            )
            && !concatenation_call_free
        {
            self.session.add_gap_with_impacts(
                builder,
                operation,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapImpacts::CALL_EVALUATION,
                SemanticGapKind::Unknown,
                "string compound assignment can invoke user-defined toString during conversion",
            )?;
        }
        if let Some((target, carrier)) = self.assignment_target(builder, write, left)? {
            if matches!(&target, CompoundAssignmentTarget::Binding { .. }) {
                self.record_source_point(builder, node, write)?;
            }
            let left_scalar = self
                .claimable_this_field_type(left)
                .and_then(JavaScalarType::from_type);
            let right_scalar = match self.compound_value_type(right) {
                JavaCompoundType::Primitive(scalar) => Some(scalar),
                _ => None,
            };
            let numeric = |scalar| {
                matches!(
                    scalar,
                    Some(
                        JavaScalarType::Integral(_)
                            | JavaScalarType::Float
                            | JavaScalarType::Double
                    )
                )
            };
            let integral = |scalar| matches!(scalar, Some(JavaScalarType::Integral(_)));
            let primitive_operation = match operator {
                "+=" | "-=" | "*=" | "/=" | "%=" => numeric(left_scalar) && numeric(right_scalar),
                "&=" | "|=" | "^=" => {
                    integral(left_scalar) && integral(right_scalar)
                        || left_scalar == Some(JavaScalarType::Boolean)
                            && right_scalar == Some(JavaScalarType::Boolean)
                }
                "<<=" | ">>=" | ">>>=" => integral(left_scalar) && integral(right_scalar),
                _ => false,
            };
            let claim_field = matches!(
                &target,
                CompoundAssignmentTarget::Memory {
                    kind: MemoryAccessKind::Field,
                    ..
                }
            ) && primitive_operation;
            let offset = self.compound_integer_offset(node, left, right);
            let can_throw = self.session.append_compound_assignment(
                builder,
                JAVA_COMPOUND_OPERATORS,
                operator,
                JavaCompoundContext {
                    left: left_type,
                    right: self.compound_value_type(right),
                    divisor_nonzero: java_numeric_literal(self.prepared.source(), right)
                        .and_then(JavaNumericLiteral::integer)
                        .is_some_and(|value| value != 0),
                    concatenation_call_free,
                },
                CompoundAssignment {
                    update: CompoundOperation {
                        operation,
                        write,
                        old,
                        right: operand,
                        result: computed,
                    },
                    target,
                },
                |session, builder, point, old, right, result| {
                    if let Some(offset) = offset {
                        session.append_effect(
                            builder,
                            point,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::IntegerOffset { offset },
                                source: old,
                                target: result,
                            },
                        )
                    } else {
                        compute_language_defined_compound_assignment(
                            session, builder, point, old, right, result,
                        )
                    }
                },
            )?;
            if claim_field {
                self.session
                    .footprint_register(node, BoundaryDisposition::Lowered);
                self.session
                    .footprint_consume_subtree(left, BranchClass::Identifier);
            }
            if let Some(carrier) = carrier {
                self.assign_implicit_field_carrier(builder, write, carrier, computed)?;
            }
            let store_can_throw = left.kind() == "array_access"
                && operator == "+="
                && matches!(left_type, JavaCompoundType::Unknown);
            if can_throw || store_can_throw {
                self.implicit_abort_edge(builder, node, operation, scope, None, stack)?;
            }
        } else {
            compute_language_defined_compound_assignment(
                &self.session,
                builder,
                operation,
                old,
                operand,
                computed,
            )?;
            self.edge(builder, operation, EdgeTarget::normal(write))?;
        }
        self.append_effect(
            builder,
            write,
            SemanticEffect::Assignment {
                target: result,
                value: computed,
            },
        )?;
        self.edge(builder, write, next)?;
        // The old value (including numeric unboxing) is saved before the RHS.
        // Reuse its receiver/index values for the write even if the RHS mutates
        // a binding used by that address.
        let right_entry = self.point(builder, right, Vec::new())?;
        let after_left = if left_type.may_unbox() && !matches!(left_type, JavaCompoundType::String)
        {
            let unbox = self.point(builder, left, Vec::new())?;
            self.edge(builder, unbox, EdgeTarget::normal(right_entry))?;
            self.implicit_abort_edge(builder, left, unbox, scope, None, stack)?;
            unbox
        } else {
            right_entry
        };
        self.schedule_expressions(
            builder,
            right_entry,
            &[right],
            EdgeTarget::normal(operation),
            scope,
            stack,
        )?;
        self.schedule_expressions(
            builder,
            entry,
            &[left],
            EdgeTarget::normal(after_left),
            scope,
            stack,
        )
    }

    fn compound_declared_type(&self, mut node: Node<'tree>) -> Option<Node<'tree>> {
        let mut indexes = 0;
        while node.kind() == "array_access" {
            indexes += 1;
            node = node.child_by_field_name("array")?;
        }
        let (ty, array) = if let Some((value, _)) = self.lexical_reference_binding(node) {
            (
                *self.local_type_nodes.get(&value)?,
                self.array_values.contains(&value),
            )
        } else {
            let (_, field) = self.source_field_declaration(node)?;
            (java_binding_type(field.declaration)?, field.is_array)
        };
        if indexes == 0 && array {
            return None;
        }
        if indexes == 0 {
            return Some(ty);
        }
        let dimensions = ty.child_by_field_name("dimensions")?;
        let rank = (0..dimensions.child_count())
            .filter(|index| {
                dimensions
                    .child(*index)
                    .is_some_and(|node| node.kind() == "[")
            })
            .count();
        (rank == indexes)
            .then(|| ty.child_by_field_name("element"))
            .flatten()
    }

    fn compound_value_type(&self, mut node: Node<'tree>) -> JavaCompoundType {
        loop {
            match node.kind() {
                "parenthesized_expression" => {
                    node = first_named_child(node).expect("parenthesized value");
                }
                "assignment_expression" => {
                    node = node.child_by_field_name("left").expect("assignment left");
                }
                "update_expression" => {
                    node = first_runtime_named_child(node).expect("update operand");
                }
                _ => break,
            }
        }
        if let Some(literal) = java_numeric_literal(self.prepared.source(), node) {
            return JavaCompoundType::Primitive(match literal {
                JavaNumericLiteral::Int(_) => {
                    JavaScalarType::Integral(JavaIntegralDomain::Signed(32))
                }
                JavaNumericLiteral::Long(_) => {
                    JavaScalarType::Integral(JavaIntegralDomain::Signed(64))
                }
                JavaNumericLiteral::Float(_) => JavaScalarType::Float,
                JavaNumericLiteral::Double(_) => JavaScalarType::Double,
            });
        }
        match node.kind() {
            "string_literal" => return JavaCompoundType::String,
            "null_literal" => return JavaCompoundType::Null,
            "true" | "false" => return JavaCompoundType::Primitive(JavaScalarType::Boolean),
            "character_literal" => {
                return JavaCompoundType::Primitive(JavaScalarType::Integral(
                    JavaIntegralDomain::Unsigned(16),
                ));
            }
            _ => {}
        }
        let ty = if node.kind() == "cast_expression" {
            node.child_by_field_name("type")
        } else {
            self.compound_declared_type(node)
        };
        let Some(ty) = ty else {
            return JavaCompoundType::Unknown;
        };
        if let Some(scalar) = JavaScalarType::from_type(ty) {
            return JavaCompoundType::Primitive(scalar);
        }
        if matches!(ty.kind(), "type_identifier" | "scoped_type_identifier")
            && matches!(
                node_text(self.prepared.source(), ty),
                Some("String" | "java.lang.String")
            )
        {
            return JavaCompoundType::String;
        }
        JavaScalarType::from_wrapper_type(ty, self.prepared.source())
            .map(JavaCompoundType::Boxed)
            .unwrap_or(JavaCompoundType::Unknown)
    }

    fn string_compound_assignment_is_call_free(
        &self,
        left: Node<'tree>,
        right: Node<'tree>,
    ) -> bool {
        let is_string = |node| matches!(self.compound_value_type(node), JavaCompoundType::String);
        if !is_string(left) {
            return false;
        }
        let mut pending = vec![right];
        while let Some(node) = pending.pop() {
            match node.kind() {
                _ if matches!(
                    self.compound_value_type(node),
                    JavaCompoundType::Primitive(_) | JavaCompoundType::Null
                ) => {}
                _ if is_string(node) => {}
                "binary_expression"
                    if node
                        .child_by_field_name("operator")
                        .is_some_and(|operator| operator.kind() == "+") =>
                {
                    let (Some(left), Some(right)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) else {
                        return false;
                    };
                    pending.extend([left, right]);
                }
                _ => return false,
            }
        }
        true
    }

    fn update_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let operand = first_runtime_named_child(node)
            .ok_or_else(|| JavaLoweringError::Invalid("update expression has no operand".into()))?;
        let operation = self.point(builder, node, Vec::new())?;
        let terminal = self.point(builder, node, Vec::new())?;
        let old = self.expression_value(builder, operand, expression_value_kind(operand))?;
        let computed = self.value(builder, terminal, SemanticValueKind::Temporary)?;
        // Attest through a point source, not the point's own mapping, which
        // the computed temporary takes: only the expression result denotes
        // the update's value.
        self.record_source_point(builder, node, terminal)?;
        // `x++` on a primitive integral binding adds exactly one. The
        // consumer applies it in the binding's domain, where overflow wraps
        // and becomes unknown; any other operand stays language-defined.
        let step = self
            .lexical_reference_binding(operand)
            .filter(|(binding, _)| self.is_primitive_integral_binding(*binding))
            .map(|_| SignedIntegerMagnitude::new(has_child_kind(node, "--"), 1));
        match step {
            Some(offset) => self.append_effect(
                builder,
                terminal,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::IntegerOffset { offset },
                    source: old,
                    target: computed,
                },
            )?,
            None => self.session.append_language_defined_value_flows(
                builder,
                terminal,
                [old],
                computed,
            )?,
        }

        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let is_prefix = node
            .child(0)
            .is_some_and(|first| matches!(first.kind(), "++" | "--"));
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target: result,
                value: if is_prefix { computed } else { old },
            },
        )?;

        if operand.kind() == "identifier" {
            if let Some((target, kind)) = self.lexical_reference_binding(operand) {
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::Assignment {
                        target,
                        value: computed,
                    },
                )?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::ValueFlow {
                        kind,
                        source: computed,
                        target,
                    },
                )?;
            } else if !self.emit_implicit_field_store(builder, operand, terminal, computed)? {
                self.add_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Point,
                    SemanticCapability::Assignments,
                    SemanticGapKind::Unknown,
                    "update target has no resolved lexical or field binding",
                )?;
            }
        } else if operand.kind() == "field_access" && !self.field_access_is_type_qualifier(operand)
        {
            let object = required_field(operand, "object")?;
            let base = self.expression_value(builder, object, expression_value_kind(object))?;
            let (location, kind) = self.field_memory_location(builder, terminal, operand, base)?;
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::MemoryStore {
                    kind,
                    location,
                    value: computed,
                },
            )?;
        } else if operand.kind() == "array_access" {
            let array = required_field(operand, "array")?;
            let index = required_field(operand, "index")?;
            let base = self.expression_value(builder, array, expression_value_kind(array))?;
            let index_value = self.index_value(builder, index)?;
            let location = self.session.add_memory_location(
                builder,
                terminal,
                MemoryLocationKind::Index {
                    base,
                    index: Some(index_value),
                    constant_index: None,
                    identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                },
            )?;
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Index,
                    location,
                    value: computed,
                },
            )?;
        } else {
            self.add_gap(
                builder,
                terminal,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unknown,
                "update target has unsupported storage form",
            )?;
        }

        self.edge(builder, operation, EdgeTarget::normal(terminal))?;
        if !self
            .static_field_locator(operand)
            .is_some_and(|(_, primitive)| primitive.is_some())
        {
            self.implicit_abort_edge(builder, node, operation, scope, None, stack)?;
        }
        self.edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &[operand],
            EdgeTarget::normal(operation),
            scope,
            stack,
        )
    }

    fn step(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        work: Work<'tree>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(JavaLoweringError::Cancelled(Box::default()));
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
    ) -> Result<(), JavaLoweringError> {
        if matches!(node.kind(), "unary_expression" | "parenthesized_expression")
            && self.claimable_primitive_boolean(node)
        {
            self.session
                .footprint_register(node, BoundaryDisposition::Lowered);
        }
        match (node.kind(), binary_operator(node)) {
            // A folded literal keeps exactly one arm. Recording the guard is
            // the whole point of this slice: after the fold, nothing else in
            // the artifact says the branch was constant (#2443).
            ("true", _) => {
                self.session
                    .footprint_consume_subtree(node, BranchClass::Literal);
                self.edge(builder, entry, when_true)?;
                self.record_guard(builder, entry, node, Some(when_true), None)
            }
            ("false", _) => {
                self.session
                    .footprint_consume_subtree(node, BranchClass::Literal);
                self.edge(builder, entry, when_false)?;
                self.record_guard(builder, entry, node, None, Some(when_false))
            }
            ("binary_expression", Some(operator @ ("&&" | "||"))) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.point(builder, right, Vec::new())?;
                let kind = match operator {
                    "&&" => ShortCircuitKind::And,
                    "||" => ShortCircuitKind::Or,
                    _ => unreachable!("the match arm selects Java boolean operators"),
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
            ("unary_expression", _)
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "!")
                    && condition_requires_branch_lowering(node) =>
            {
                let operand = required_field(node, "operand")?;
                stack.push(Work::Condition {
                    node: operand,
                    entry,
                    when_true: when_false,
                    when_false: when_true,
                    scope,
                });
                Ok(())
            }
            ("instanceof_expression", _) if java_pattern_has_value(node) => {
                let operand = required_field(node, "left")?;
                let value =
                    self.expression_value(builder, operand, expression_value_kind(operand))?;
                let bound = self.establish_pattern_binding(builder, node, value, when_true)?;
                let matched = EdgeTarget {
                    point: bound,
                    kind: when_true.kind,
                };
                let decision = self.point(builder, node, Vec::new())?;
                self.edge(builder, decision, matched)?;
                self.edge(builder, decision, when_false)?;
                self.record_guard(builder, decision, node, Some(matched), Some(when_false))?;
                stack.push(Work::Expression {
                    node,
                    entry,
                    next: EdgeTarget::normal(decision),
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
                    Work::condition,
                );
                Ok(())
            }
            ("parenthesized_expression", _) => {
                let value = first_named_child(node).ok_or_else(|| missing_field(node, "value"))?;
                stack.push(Work::Condition {
                    node: value,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            _ => {
                // A comparison over literals and constant locals is decided
                // here, like a literal: only the arm it selects gets an edge.
                // The condition is still lowered so its reads stay recorded.
                let (when_true, when_false) = match self.constant_truth(node) {
                    Some(true) => (Some(when_true), None),
                    Some(false) => (None, Some(when_false)),
                    None => (Some(when_true), Some(when_false)),
                };
                let decision = self.point(builder, node, Vec::new())?;
                for target in [when_true, when_false].into_iter().flatten() {
                    self.edge(builder, decision, target)?;
                }
                self.record_guard(builder, decision, node, when_true, when_false)?;
                if !self.is_primitive_boolean_expression(node)
                    && !(java_null_comparison(node) && java_direct_if_condition(node))
                {
                    // Boolean conversion happens after expression side effects,
                    // including inside a short-circuit operand.
                    self.implicit_abort_edge(builder, node, decision, scope, None, stack)?;
                }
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

    /// Pattern bindings receive the saved tested value only on the selected
    /// successful edge. The non-null fact belongs to that establishment, not
    /// to a procedure-global assumption that could outlive reassignment.
    fn establish_pattern_binding(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        pattern: Node<'tree>,
        value: ValueId,
        next: EdgeTarget,
    ) -> Result<ProgramPointId, JavaLoweringError> {
        let name = brokk_bifrost_jvm::java::structural::java_pattern_binding_name(pattern)
            .expect("simple pattern binder");
        let text = node_text(self.prepared.source(), name).expect("source-backed pattern name");
        let point = self.point(builder, pattern, Vec::new())?;
        let Some(target) = self.local_declaration_value(text, name.start_byte()) else {
            // Recovery left the pattern outside every scope a local can have.
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::Values,
                SemanticGapKind::Unknown,
                "malformed Java pattern binding has no local scope",
            )?;
            self.edge(builder, point, next)?;
            return Ok(point);
        };
        self.append_effect(builder, point, SemanticEffect::Assignment { target, value })?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source: value,
                target,
            },
        )?;
        self.edge(builder, point, next)?;
        self.session.add_guard_fact(
            builder,
            point,
            GuardPredicate::NullComparison {
                null_on_true: false,
            },
            Some(target),
            Some(GuardArm {
                target_point: next.point,
                kind: next.kind,
            }),
            None,
        )?;
        Ok(point)
    }

    /// Publish one normalized guard fact for a decision the lowerer just made.
    ///
    /// A predicate is published only when Java's own structured syntax
    /// establishes it. Anything represented but not normalizable is recorded
    /// `Opaque` rather than guessed, so an absent guard row means the lowerer
    /// made no decision here at all -- which is what makes the
    /// [`SemanticCapability::GuardFacts`] entry readable.
    fn record_guard(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        condition: Node<'tree>,
        when_true: Option<EdgeTarget>,
        when_false: Option<EdgeTarget>,
    ) -> Result<(), JavaLoweringError> {
        let arm = |target: Option<EdgeTarget>| {
            target.map(|target| GuardArm {
                target_point: target.point,
                kind: target.kind,
            })
        };
        let guard = match self.normalize_condition(builder, condition)? {
            Some(normalized) => normalized,
            None => NormalizedConditionGuard::folded(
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
        // A guard's true arm is the edge taken when its predicate holds.
        let (holds, fails) = guard.arms(when_true, when_false);
        self.session.add_guard_fact(
            builder,
            point,
            guard.predicate,
            guard.subject,
            arm(holds),
            arm(fails),
        )?;
        Ok(())
    }

    /// Normalize one Java condition into a guard predicate, or answer `None`
    /// when the syntax is represented but not normalizable.
    ///
    /// Every ingredient is a tree-sitter field: `operator`, `left`, `right`,
    /// `operand`. Nothing here reads source text, and a shape this function
    /// does not recognize becomes an explicit `Opaque` row rather than a
    /// guessed one.
    ///
    /// `!` and parentheses are peeled iteratively before the match, because a
    /// negated guard is the same guard with its outcome swapped rather than a
    /// decision of its own. A predicate folds the negation into its own
    /// polarity when it has one; otherwise the guard keeps the un-negated
    /// predicate and swaps its arms.
    fn normalize_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        condition: Node<'tree>,
    ) -> Result<Option<NormalizedConditionGuard>, JavaLoweringError> {
        use brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge;
        let syntax = brokk_bifrost_jvm::JavaKnowledge
            .guard_condition_syntax()
            .expect("Java supplies guard grammar shapes");
        let Ok((cursor, negated)) = peel_guard_condition(condition, syntax) else {
            return Ok(None);
        };
        // A constant condition (a comparison of constants or an allowlisted
        // String call on a constant) is decided like a literal;
        // `condition` keeps only the arm it selects, and the published
        // predicate says why the other arm is missing.
        if let Some(value) = self.constant_truth(cursor) {
            return Ok(Some(NormalizedConditionGuard::folded(
                GuardPredicate::ConstantBoolean {
                    value: value != negated,
                },
                None,
            )));
        }

        // This rule is disjoint from local, literal and comparison rules by
        // the peeled terminal's node kind. A null boxed Boolean exits through
        // the existing exceptional path before either decision arm is taken.
        if let Some(guard) = normalize_direct_call_guard(condition, syntax, |call| {
            self.expression_value(builder, call, expression_value_kind(call))
        })? {
            return Ok(Some(guard));
        }

        match cursor.kind() {
            "true" => {
                return Ok(Some(NormalizedConditionGuard::folded(
                    GuardPredicate::ConstantBoolean { value: !negated },
                    None,
                )));
            }
            "false" => {
                return Ok(Some(NormalizedConditionGuard::folded(
                    GuardPredicate::ConstantBoolean { value: negated },
                    None,
                )));
            }
            // A primitive or boxed Boolean local is tested for its own value;
            // a null boxed one throws before the guard decides.
            "identifier" => {
                let Some((binding, _)) = self.lexical_reference_binding(cursor) else {
                    return Ok(None);
                };
                if self.unboxed_scalar_type(binding) != Some(JavaScalarType::Boolean) {
                    return Ok(None);
                }
                let subject =
                    self.expression_value(builder, cursor, expression_value_kind(cursor))?;
                return Ok(Some(NormalizedConditionGuard {
                    predicate: GuardPredicate::Truthy { value: subject },
                    subject: Some(subject),
                    holds_on_false_arm: negated,
                }));
            }
            "binary_expression" => {}
            _ => return Ok(None),
        }

        let Some(operator) = cursor.child_by_field_name("operator") else {
            return Ok(None);
        };
        let (Some(left), Some(right)) = (
            cursor.child_by_field_name("left"),
            cursor.child_by_field_name("right"),
        ) else {
            return Ok(None);
        };
        let same_binding = self.same_lexical_binding(left, right);
        if let Some(binding) = same_binding {
            // Ordering unboxes a boxed operand, so it compares numbers either
            // way. `==` and `!=` on a boxed operand compare references and
            // are left to the identity rule below.
            let integral = self.unboxed_integral_domain(binding).is_some();
            let floating = self.unboxed_floating_type(binding).is_some();
            let primitive_floating = self.primitive_floating_type(binding).is_some();
            // NaN is unordered and unequal to itself, so strict self-ordering
            // is false for every number, while self-equality and non-strict
            // self-ordering are true for every integral value and for every
            // floating value except NaN. `!=` alone accepts NaN.
            let value = match operator.kind() {
                "<" | ">" if integral || floating => Some(false),
                "<=" | ">=" if integral => Some(true),
                _ => None,
            };
            if let Some(value) = value {
                return Ok(Some(NormalizedConditionGuard::folded(
                    GuardPredicate::ConstantBoolean {
                        value: value != negated,
                    },
                    None,
                )));
            }
            let nan_on_true = match operator.kind() {
                "<=" | ">=" if floating => Some(false),
                "==" if primitive_floating => Some(false),
                "!=" if primitive_floating => Some(true),
                _ => None,
            };
            if let Some(nan_on_true) = nan_on_true {
                let subject = self.expression_value(builder, left, expression_value_kind(left))?;
                return Ok(Some(NormalizedConditionGuard::folded(
                    GuardPredicate::NanComparison {
                        nan_on_true: nan_on_true != negated,
                    },
                    Some(subject),
                )));
            }
        }
        let source = self.prepared.source();
        let left_literal = java_numeric_literal(source, left);
        let right_literal = java_numeric_literal(source, right);
        let ordered_relation = IntegerComparison::from_operator(operator.kind());
        if let Some(relation) = ordered_relation {
            let (subject, constant, literal, relation) = match (left_literal, right_literal) {
                (Some(literal), None) => (right, left, literal, relation.reverse()),
                (None, Some(literal)) => (left, right, literal, relation),
                _ => return Ok(None),
            };
            // A Java `<` expression can compare values of any numeric type,
            // and a boxed operand unboxes first; a `null` one throws before
            // the guard decides. Require the exact lexical binding's declared
            // primitive or wrapper type before publishing a guard.
            let Some((binding, _)) = self.lexical_reference_binding(subject) else {
                return Ok(None);
            };
            let (constant_kind, floating) = if self.unboxed_integral_domain(binding).is_some() {
                (literal.integer_kind(), false)
            } else if let Some(subject_type) = self.unboxed_floating_type(binding) {
                (literal.floating_kind(subject_type), true)
            } else {
                (None, false)
            };
            let Some(constant_kind) = constant_kind else {
                return Ok(None);
            };
            let constant = self.expression_value(builder, constant, constant_kind)?;
            let subject =
                self.expression_value(builder, subject, expression_value_kind(subject))?;
            if floating {
                // A NaN subject fails both `x < c` and the negated relation
                // `x >= c`, so `!(x < c)` keeps `x < c` on swapped arms.
                return Ok(Some(NormalizedConditionGuard {
                    predicate: GuardPredicate::OrderedFloatComparison { relation, constant },
                    subject: Some(subject),
                    holds_on_false_arm: negated,
                }));
            }
            return Ok(Some(NormalizedConditionGuard::folded(
                GuardPredicate::OrderedIntegerComparison {
                    relation: if negated { relation.negate() } else { relation },
                    constant,
                },
                Some(subject),
            )));
        }
        let equal_on_true = match operator.kind() {
            "==" => !negated,
            "!=" => negated,
            _ => return Ok(None),
        };
        // Reading one local twice performs no intervening operation. Primitive
        // floating values are excluded because NaN is not equal to itself.
        // Two reads of the same reference, including a boxed value, compare
        // by identity without unboxing.
        if same_binding.is_some_and(|binding| self.has_reflexive_equality_binding(binding)) {
            return Ok(Some(NormalizedConditionGuard::folded(
                GuardPredicate::ConstantBoolean {
                    value: equal_on_true,
                },
                None,
            )));
        }
        // The null literal is itself a constant, so the null comparison has to
        // be decided before the general constant comparison.
        let null_subject = match (
            left.kind() == "null_literal",
            right.kind() == "null_literal",
        ) {
            (true, false) => Some(right),
            (false, true) => Some(left),
            (true, true) | (false, false) => None,
        };
        if let Some(subject) = null_subject {
            let subject =
                self.expression_value(builder, subject, expression_value_kind(subject))?;
            return Ok(Some(NormalizedConditionGuard::folded(
                GuardPredicate::NullComparison {
                    null_on_true: equal_on_true,
                },
                Some(subject),
            )));
        }

        let left_constant = left_literal.is_some()
            || matches!(expression_value_kind(left), SemanticValueKind::Constant);
        let right_constant = right_literal.is_some()
            || matches!(expression_value_kind(right), SemanticValueKind::Constant);
        // Two constants compared with each other name no subject, so the
        // comparison is not a guard over anything and stays opaque.
        let (subject, constant, literal) = match (left_constant, right_constant) {
            (true, false) => (right, left, left_literal),
            (false, true) => (left, right, right_literal),
            (true, true) | (false, false) => return Ok(None),
        };
        // A numeric constant is typed only for a primitive or boxed numeric
        // subject: against a numeric literal a boxed subject unboxes, so the
        // comparison is numeric after promotion. Anything else stays an
        // unrepresented constant.
        let constant_kind = literal
            .zip(self.lexical_reference_binding(subject))
            .and_then(|(literal, (binding, _))| {
                if self.unboxed_integral_domain(binding).is_some() {
                    literal.integer_kind()
                } else {
                    self.unboxed_floating_type(binding)
                        .and_then(|subject_type| literal.floating_kind(subject_type))
                }
            })
            .unwrap_or(SemanticValueKind::Constant);
        let constant = self.expression_value(builder, constant, constant_kind)?;
        let subject = self.expression_value(builder, subject, expression_value_kind(subject))?;
        Ok(Some(NormalizedConditionGuard::folded(
            GuardPredicate::ConstantEquality {
                negated: !equal_on_true,
                constant,
            },
            Some(subject),
        )))
    }

    fn is_primitive_integral_binding(&self, binding: ValueId) -> bool {
        self.primitive_integral_domain(binding).is_some()
    }

    fn same_lexical_binding(&self, left: Node<'tree>, right: Node<'tree>) -> Option<ValueId> {
        if left.kind() != "identifier" || right.kind() != "identifier" {
            return None;
        }
        let (binding, _) = self.lexical_reference_binding(left)?;
        self.lexical_reference_binding(right)
            .filter(|(other, _)| *other == binding)
            .map(|_| binding)
    }

    fn has_reflexive_equality_binding(&self, binding: ValueId) -> bool {
        let Some(ty) = self.local_type_nodes.get(&binding).copied() else {
            return false;
        };
        if ty.has_error() {
            return false;
        }
        if self.array_values.contains(&binding) {
            return true;
        }
        self.is_primitive_integral_binding(binding)
            || matches!(
                ty.kind(),
                "boolean_type" | "generic_type" | "scoped_type_identifier"
            )
            || (ty.kind() == "type_identifier"
                && node_text(self.prepared.source(), ty) != Some("var"))
    }

    fn primitive_integral_domain(&self, binding: ValueId) -> Option<JavaIntegralDomain> {
        (!self.array_values.contains(&binding))
            .then(|| self.local_type_nodes.get(&binding).copied())
            .flatten()
            .and_then(JavaIntegralDomain::from_type)
    }

    fn primitive_floating_type(&self, binding: ValueId) -> Option<JavaFloatingType> {
        (!self.array_values.contains(&binding))
            .then(|| self.local_type_nodes.get(&binding).copied())
            .flatten()
            .and_then(JavaFloatingType::from_type)
    }

    /// The primitive numeric type a comparison or a store reads `binding`
    /// as: its declared primitive type, or the type its numeric wrapper type
    /// unboxes to. See [`JavaScalarType::from_wrapper_type`] for why a
    /// wrapper name suffices where the value is unboxed.
    fn unboxed_scalar_type(&self, binding: ValueId) -> Option<JavaScalarType> {
        let type_node = (!self.array_values.contains(&binding))
            .then(|| self.local_type_nodes.get(&binding).copied())
            .flatten()?;
        JavaScalarType::from_type(type_node)
            .or_else(|| JavaScalarType::from_wrapper_type(type_node, self.prepared.source()))
    }

    fn unboxed_integral_domain(&self, binding: ValueId) -> Option<JavaIntegralDomain> {
        match self.unboxed_scalar_type(binding)? {
            JavaScalarType::Integral(domain) => Some(domain),
            JavaScalarType::Float | JavaScalarType::Double | JavaScalarType::Boolean => None,
        }
    }

    fn unboxed_floating_type(&self, binding: ValueId) -> Option<JavaFloatingType> {
        match self.unboxed_scalar_type(binding)? {
            JavaScalarType::Float => Some(JavaFloatingType::Float),
            JavaScalarType::Double => Some(JavaFloatingType::Double),
            JavaScalarType::Integral(_) | JavaScalarType::Boolean => None,
        }
    }

    /// The value kind for `expression` stored into the lexical binding
    /// `target`. A numeric literal the assignment converts without changing
    /// its value (JLS 5.2) publishes its typed constant: an integer literal
    /// keeps its integer value even for a floating target, whose conversion
    /// the scalar solver applies from the target's declared type.
    // Claims do not invent assignment/return conversions. In particular,
    // unboxing can throw and boxing allocates; neither operation is emitted
    // by these paths. Other non-identity primitive conversions and unknown
    // inferred types also remain unclaimed until their lowering is audited.
    fn footprint_conversion_is_identity(&self, target: Node<'tree>, source: Node<'tree>) -> bool {
        let target_scalar = JavaScalarType::from_type(target);
        if target_scalar == Some(JavaScalarType::Boolean)
            && java_has_outer_negation(source)
            && self.claimable_primitive_boolean(source)
        {
            return true;
        }
        if target_scalar.is_none()
            && node_text(self.prepared.source(), target) != Some("var")
            && self.claimable_literal_string_concat(source)
        {
            return true;
        }
        match self.compound_value_type(source) {
            JavaCompoundType::Primitive(scalar) => target_scalar == Some(scalar),
            JavaCompoundType::Boxed(_) | JavaCompoundType::String | JavaCompoundType::Null => {
                target_scalar.is_none() && node_text(self.prepared.source(), target) != Some("var")
            }
            JavaCompoundType::Unknown => {
                target_scalar.is_none()
                    && node_text(self.prepared.source(), target) != Some("var")
                    && (source.kind() == "this" && self.receiver.is_some()
                        || self.call_result_reaches_reference_target(target, source)
                        || self
                            .lexical_reference_binding(source)
                            .is_some_and(|(value, _)| self.array_values.contains(&value))
                        || self.compound_declared_type(source).is_some_and(|ty| {
                            java_footprint_type(ty)
                                && JavaScalarType::from_type(ty).is_none()
                                && node_text(self.prepared.source(), ty) != Some("var")
                        }))
            }
        }
    }

    /// A `new R(..)` result stored into a plain reference type is an identity
    /// or widening reference conversion, which runs no code (#13668): its
    /// static type is exactly `R`, because scoped, generic and anonymous
    /// creations are refused before this point. A method call result is not
    /// admitted: lowering never resolves the callee, so it cannot prove that
    /// the declared return type needs no caller-side `checkcast`, which can
    /// throw ClassCastException after a successful return (#14259). A
    /// primitive, `var`, wrapper or wrapper supertype target can also hide a
    /// box or unbox call. The assignment or return is the source's direct
    /// parent, so a declarator with dimensions (`R r[] = new R()`) is an array
    /// target and stays refused.
    fn call_result_reaches_reference_target(
        &self,
        target: Node<'tree>,
        source: Node<'tree>,
    ) -> bool {
        const BOXING_TARGETS: [&str; 14] = [
            "Object",
            "Number",
            "Comparable",
            "Serializable",
            "Constable",
            "ConstantDesc",
            "Boolean",
            "Byte",
            "Character",
            "Short",
            "Integer",
            "Long",
            "Float",
            "Double",
        ];
        source.kind() == "object_creation_expression"
            && source.parent().is_some_and(|parent| {
                matches!(parent.kind(), "variable_declarator" | "return_statement")
                    && parent.child_by_field_name("dimensions").is_none()
            })
            && target.kind() == "type_identifier"
            && node_text(self.prepared.source(), target)
                .is_some_and(|name| name != "var" && !BOXING_TARGETS.contains(&name))
    }

    /// A method-call result stored into a plain reference target whose
    /// conversion this file cannot prove. Lowering resolves no callee, so it
    /// records a deferrable residual conversion instead: the workspace
    /// resolver reads the callee's declared return type and discharges the gap
    /// only for identity or reference widening with no caller-side checkcast
    /// (#14261). Only a plain `type_identifier` target qualifies; `var`, an
    /// array, a generic or a scoped type keeps the ordinary unknown-call
    /// handling, as does every non-call expression.
    fn deferred_call_result_conversion(&self, target: Node<'tree>, source: Node<'tree>) -> bool {
        let source =
            brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression(source);
        source.kind() == "method_invocation"
            && target.kind() == "type_identifier"
            && node_text(self.prepared.source(), target) != Some("var")
    }

    fn assignment_literal_kind(
        &self,
        target: ValueId,
        expression: Node<'tree>,
    ) -> SemanticValueKind {
        if matches!(expression.kind(), "true" | "false")
            && self.unboxed_scalar_type(target) == Some(JavaScalarType::Boolean)
        {
            return SemanticValueKind::Boolean(expression.kind() == "true");
        }
        let typed = java_numeric_literal(self.prepared.source(), expression).and_then(|literal| {
            if let Some(domain) = self.unboxed_integral_domain(target) {
                literal
                    .assignable_to_integral(domain)
                    .then(|| literal.integer_kind())
                    .flatten()
            } else {
                let target_type = self.unboxed_floating_type(target)?;
                match literal {
                    JavaNumericLiteral::Int(_) | JavaNumericLiteral::Long(_) => {
                        literal.integer_kind()
                    }
                    JavaNumericLiteral::Float(_) => literal.floating_kind(target_type),
                    JavaNumericLiteral::Double(_) => (target_type == JavaFloatingType::Double)
                        .then(|| literal.floating_kind(target_type))
                        .flatten(),
                }
            }
        });
        typed.unwrap_or_else(|| expression_value_kind(expression))
    }

    /// The operand and exact offset of `x + c`, `c + x` or `x - c`, where `x`
    /// is a lexical reference to a primitive integral binding and `c` is an
    /// integer literal. Binary numeric promotion can widen the computation
    /// beyond `x`'s type; a consumer that applies the offset in `x`'s domain
    /// and treats overflow as unknown stays sound.
    fn integer_offset_operand(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, SignedIntegerMagnitude)> {
        if node.kind() != "binary_expression" {
            return None;
        }
        let subtract = match node.child_by_field_name("operator")?.kind() {
            "+" => false,
            "-" => true,
            _ => return None,
        };
        let left = node.child_by_field_name("left")?;
        let right = node.child_by_field_name("right")?;
        let source = self.prepared.source();
        let integer = |operand| java_numeric_literal(source, operand)?.integer();
        let (operand, constant) = match (integer(left), integer(right)) {
            (None, Some(constant)) => (left, constant),
            (Some(constant), None) if !subtract => (right, constant),
            _ => return None,
        };
        let (binding, _) = self.lexical_reference_binding(operand)?;
        self.primitive_integral_domain(binding)?;
        Some((operand, literal_offset(constant, subtract)))
    }

    /// The exact offset of `x += c` or `x -= c`, where `x` is a lexical
    /// reference to a primitive integral binding and `c` is an integer
    /// literal. The implicit narrowing back to `x`'s type only matters on
    /// overflow, which a consumer applying the offset in `x`'s domain treats
    /// as unknown.
    fn compound_integer_offset(
        &self,
        node: Node<'tree>,
        left: Node<'tree>,
        right: Node<'tree>,
    ) -> Option<SignedIntegerMagnitude> {
        let subtract = match node.child_by_field_name("operator")?.kind() {
            "+=" => false,
            "-=" => true,
            _ => return None,
        };
        if left.kind() != "identifier" {
            return None;
        }
        let (binding, _) = self.lexical_reference_binding(left)?;
        self.primitive_integral_domain(binding)?;
        let constant = java_numeric_literal(self.prepared.source(), right)?.integer()?;
        Some(literal_offset(constant, subtract))
    }

    /// The operand of a cast that converts a lexical reference to a primitive
    /// binding by identity or widening without changing its value: a wider
    /// or equal integral type (`char` only to `char`, `int` or `long`), or
    /// `float` to `double`.
    fn value_preserving_cast_operand(&self, node: Node<'tree>) -> Option<Node<'tree>> {
        let target = node.child_by_field_name("type")?;
        let operand = node.child_by_field_name("value")?;
        let (binding, _) = self.lexical_reference_binding(operand)?;
        let preserves = if let Some(target) = JavaIntegralDomain::from_type(target) {
            self.primitive_integral_domain(binding)
                .is_some_and(|source| integral_domain_contains(target, source))
        } else if let Some(target) = JavaFloatingType::from_type(target) {
            self.primitive_floating_type(binding).is_some_and(|source| {
                source == JavaFloatingType::Float || target == JavaFloatingType::Double
            })
        } else {
            false
        };
        preserves.then_some(operand)
    }

    /// Publish the transfer of an expression that hands its operand on
    /// unchanged: the result is the operand's own value, so the flow is a
    /// local copy and the assignment is the identity transfer used by
    /// local-copy proofs.
    fn emit_identity_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        source: ValueId,
        target: ValueId,
    ) -> Result<(), JavaLoweringError> {
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source,
                target,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target,
                value: source,
            },
        )
    }

    /// Lower an expression whose result is computed from its operands: each
    /// operand is evaluated in order, then the result takes a language-defined
    /// flow from every one of them. The flows sit on the returned terminal
    /// point, so a caller attaches whatever else the evaluation does, such as
    /// an abort edge or a gap, to that same point.
    #[allow(clippy::too_many_arguments)]
    fn derive_result_from_operands(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        operands: &[Node<'tree>],
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, JavaLoweringError> {
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        let terminal = self.point(builder, node, Vec::new())?;
        let sources = operands
            .iter()
            .map(|operand| {
                self.expression_value(builder, *operand, expression_value_kind(*operand))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .append_language_defined_value_flows(builder, terminal, sources, result)?;
        self.edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            operands,
            EdgeTarget::normal(terminal),
            scope,
            stack,
        )?;
        Ok(terminal)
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
    ) -> Result<(), JavaLoweringError> {
        let scope = if let Some(label) = attached_label
            && !matches!(
                node.kind(),
                "while_statement"
                    | "do_statement"
                    | "for_statement"
                    | "enhanced_for_statement"
                    | "switch_statement"
                    | "switch_expression"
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
            "block" | "constructor_body" | "program" => {
                // A constructor body's explicit `this(...)`/`super(...)`
                // invocation is claimed, or not, by its own lowering.
                if matches!(node.kind(), "block" | "constructor_body") {
                    self.session
                        .footprint_register(node, BoundaryDisposition::Lowered);
                }
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| child.kind() != "comment")
                    .collect::<Vec<_>>();
                self.schedule_statements(builder, entry, &children, next, scope, stack)
            }
            "expression_statement" => {
                self.session
                    .footprint_register(node, BoundaryDisposition::Lowered);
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
                let identity = first_named_child(node).is_none_or(|operand| {
                    self.return_type
                        .is_some_and(|ty| self.footprint_conversion_is_identity(ty, operand))
                });
                if identity {
                    self.session
                        .footprint_register(node, BoundaryDisposition::Lowered);
                }
                // A call result returned through a reference return type is a
                // deferred conversion for the same reason as a local store:
                // only a query-time resolver can read the callee's declared
                // return type (#14261).
                let deferred = !identity
                    && first_named_child(node).is_some_and(|operand| {
                        self.return_type
                            .is_some_and(|ty| self.deferred_call_result_conversion(ty, operand))
                    });
                if deferred {
                    self.session.footprint_register_deferred_write(node);
                }
                let terminal = if let Some(value_node) = first_named_child(node) {
                    let point = self.point(builder, node, Vec::new())?;
                    if builder
                        .resolve_completion(
                            scope,
                            &CompletionRequest::new(CompletionKind::Return, None),
                        )?
                        .is_some_and(|route| route.segment.is_empty())
                    {
                        self.record_source_point(builder, node, point)?;
                    }
                    let source = self.expression_value(
                        builder,
                        value_node,
                        expression_value_kind(value_node),
                    )?;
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
                let value_node = first_named_child(node)
                    .ok_or_else(|| missing_field(node, "thrown expression"))?;
                let terminal = self.point(builder, node, Vec::new())?;
                let expression =
                    self.expression_value(builder, value_node, expression_value_kind(value_node))?;
                let value = self.value(builder, terminal, SemanticValueKind::Exception)?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source: expression,
                        target: value,
                    },
                )?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::Throw { value: Some(value) },
                )?;
                stack.push(Work::Expression {
                    node: value_node,
                    entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                self.abrupt_throw(builder, terminal, scope, value, stack)?;
                if value_node.kind() == "object_creation_expression" {
                    self.session
                        .footprint_register(node, BoundaryDisposition::Lowered);
                }
                Ok(())
            }
            "yield_statement" => {
                let value_node = first_named_child(node)
                    .ok_or_else(|| missing_field(node, "yield expression"))?;
                let terminal = self.point(builder, node, Vec::new())?;
                // The operand is the value of the switch expression the yield
                // completes (JLS 14.21). Java evaluates it before any `finally`
                // on the way out runs, so the flow sits ahead of the route.
                if let Some(route) = builder.resolve_completion(
                    scope,
                    &CompletionRequest::new(CompletionKind::Yield, None),
                )? && let Some(result) = self
                    .yield_results
                    .get(&route.destination().target())
                    .copied()
                {
                    let operand = self.expression_value(
                        builder,
                        value_node,
                        expression_value_kind(value_node),
                    )?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source: operand,
                            target: result,
                        },
                    )?;
                }
                stack.push(Work::Expression {
                    node: value_node,
                    entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                self.abrupt(builder, terminal, scope, CompletionKind::Yield, None, stack)
            }
            "break_statement" | "continue_statement" => {
                let label = first_named_child(node)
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
                // The branch and its guard are rows. A condition whose value
                // needs no boxing conversion has nothing else to account for.
                if self.condition_is_claimable(condition) {
                    self.session
                        .footprint_register(node, BoundaryDisposition::Lowered);
                    let mut claimed = condition;
                    while claimed.kind() == "parenthesized_expression" {
                        self.session
                            .footprint_register(claimed, BoundaryDisposition::Lowered);
                        claimed = first_named_child(claimed).expect("parenthesized value");
                    }
                    if claimed.kind() == "binary_expression" {
                        self.session
                            .footprint_register(claimed, BoundaryDisposition::Lowered);
                    }
                }
                let alternative = node.child_by_field_name("alternative");
                let consequence_entry = self.point(builder, consequence, Vec::new())?;
                stack.push(Work::Statement {
                    node: consequence,
                    entry: consequence_entry,
                    next,
                    scope,
                });
                let false_target = if let Some(alternative) = alternative {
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
                    when_false: false_target,
                    scope,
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
            "enhanced_for_statement" => self.enhanced_for_statement(
                builder,
                node,
                entry,
                next,
                scope,
                attached_label,
                stack,
            ),
            "switch_statement" | "switch_expression" => self.switch(
                builder,
                node,
                entry,
                next,
                scope,
                attached_label,
                false,
                stack,
            ),
            "try_statement" | "try_with_resources_statement" => {
                self.try_statement(builder, node, entry, next, scope, stack)
            }
            "synchronized_statement" => {
                self.synchronized_statement(builder, node, entry, next, scope, stack)
            }
            "labeled_statement" => {
                let children = named_children(node);
                let label_node = children
                    .iter()
                    .copied()
                    .find(|child| child.kind() == "identifier")
                    .ok_or_else(|| missing_field(node, "label"))?;
                let body = children
                    .into_iter()
                    .find(|child| child.id() != label_node.id())
                    .ok_or_else(|| missing_field(node, "body"))?;
                let label = node_text(self.prepared.source(), label_node).ok_or_else(|| {
                    JavaLoweringError::Invalid("labeled statement has invalid source range".into())
                })?;
                // The label and its statement have distinct source identities.
                // In particular, a labeled loop must retain its own header span.
                let body_entry = self.point(builder, body, Vec::new())?;
                self.edge(builder, entry, EdgeTarget::normal(body_entry))?;
                stack.push(Work::LabeledStatement {
                    node: body,
                    label,
                    entry: body_entry,
                    next,
                    scope,
                });
                Ok(())
            }
            "local_variable_declaration" => {
                self.local_declaration(builder, node, entry, next, scope, stack)
            }
            "explicit_constructor_invocation" => {
                self.call_expression(builder, node, entry, next, scope, stack)
            }
            "assert_statement" => {
                self.assertion_statement(builder, node, entry, next, scope, stack)
            }
            "empty_statement"
            | "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
            | "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "static_initializer" => self.edge(builder, entry, next),
            _ => {
                self.session.footprint_register(
                    node,
                    BoundaryDisposition::Refused(FootprintRefusal::UnclassifiedBranch),
                );
                self.unhandled_control_syntax(builder, node, entry)
            }
        }
    }

    fn is_primitive_boolean_expression(&self, node: Node<'tree>) -> bool {
        match node.kind() {
            "true" | "false" | "instanceof_expression" => true,
            "binary_expression" => matches!(
                binary_operator(node),
                Some("&&" | "||" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "&" | "|" | "^")
            ),
            "unary_expression" => node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "!"),
            "identifier" => self
                .lexical_reference_binding(node)
                .and_then(|(binding, _)| self.local_type_nodes.get(&binding))
                .is_some_and(|ty| ty.kind() == "boolean_type"),
            _ => false,
        }
    }

    // This proof is deliberately stricter than the type hints used for CFG
    // construction: a boxed Boolean would add a hidden booleanValue call.
    fn claimable_primitive_boolean(&self, mut node: Node<'tree>) -> bool {
        let mut visited = Vec::new();
        let result = loop {
            if let Some(result) = self.boolean_claim_cache.borrow().get(&node.id()).copied() {
                break result;
            }
            visited.push(node.id());
            #[cfg(test)]
            BOOLEAN_PROOF_NODES.with(|count| count.set(count.get() + 1));
            match node.kind() {
                "parenthesized_expression" => {
                    let Some(inner) = first_named_child(node) else {
                        break false;
                    };
                    node = inner;
                }
                "unary_expression"
                    if node
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "!") =>
                {
                    let Some(inner) = node.child_by_field_name("operand") else {
                        break false;
                    };
                    node = inner;
                }
                "true" | "false" => break true,
                "identifier" => {
                    break self
                        .lexical_reference_binding(node)
                        .and_then(|(binding, _)| self.local_type_nodes.get(&binding).copied())
                        .or_else(|| self.claimable_this_field_type(node))
                        .is_some_and(|ty| ty.kind() == "boolean_type");
                }
                "method_invocation" => break self.same_class_boolean_call(node),
                "binary_expression" => break self.claimable_primitive_comparison(node),
                "instanceof_expression" => break self.claimable_instanceof(node),
                _ => break false,
            }
        };
        let mut cache = self.boolean_claim_cache.borrow_mut();
        for id in visited {
            cache.insert(id, result);
        }
        result
    }

    /// The operator itself needs no exceptional edge. Its operands are still
    /// lowered separately, so their calls and other exceptions are retained.
    fn admitted_operator_is_non_throwing(&self, node: Node<'tree>) -> bool {
        match node.kind() {
            "unary_expression" => {
                java_expression_operator(node) == Some("!")
                    && self.claimable_primitive_boolean(node)
            }
            "binary_expression" => {
                self.non_throwing_concat_nodes.contains(&node.id())
                    || java_inside_negation(node) && self.claimable_primitive_comparison(node)
                    || java_direct_if_condition(node) && java_null_comparison(node)
            }
            _ => false,
        }
    }

    fn claimable_instanceof(&self, node: Node<'tree>) -> bool {
        let (Some(left), Some(ty)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return false;
        };
        java_footprint_type(ty)
            && named_children(node)
                .iter()
                .all(|child| child.id() == left.id() || child.id() == ty.id())
    }

    fn claimable_primitive_comparison(&self, node: Node<'tree>) -> bool {
        let Some(operator @ ("==" | "!=" | "<" | "<=" | ">" | ">=")) =
            java_expression_operator(node)
        else {
            return false;
        };
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return false;
        };
        let scalar = |operand| match self.compound_value_type(operand) {
            JavaCompoundType::Primitive(value) => Some(value),
            _ => None,
        };
        let (left_scalar, right_scalar) = (scalar(left), scalar(right));
        let numeric = |value| {
            matches!(
                value,
                Some(JavaScalarType::Integral(_) | JavaScalarType::Float | JavaScalarType::Double)
            )
        };
        if matches!(operator, "==" | "!=") {
            return numeric(left_scalar) && numeric(right_scalar)
                || left_scalar == Some(JavaScalarType::Boolean)
                    && right_scalar == Some(JavaScalarType::Boolean)
                || self.claimable_reference_comparison_operand(left)
                    && self.claimable_reference_comparison_operand(right);
        }
        numeric(left_scalar) && numeric(right_scalar)
    }

    fn claimable_reference_comparison_operand(&self, node: Node<'tree>) -> bool {
        if node.kind() == "null_literal"
            || node.kind() == "string_literal" && !has_child_kind(node, "string_interpolation")
            || node.kind() == "this" && self.receiver.is_some()
        {
            return true;
        }
        if node.kind() != "identifier" {
            return false;
        }
        if let Some((value, _)) = self.lexical_reference_binding(node) {
            return self.array_values.contains(&value)
                || self.local_type_nodes.get(&value).is_some_and(|ty| {
                    JavaScalarType::from_type(*ty).is_none()
                        && node_text(self.prepared.source(), *ty) != Some("var")
                });
        }
        self.claimable_this_field_type(node)
            .is_some_and(|ty| JavaScalarType::from_type(ty).is_none())
    }

    // A unique same-class declaration with exactly matched argument types
    // establishes both primitive return and call-free argument conversion.
    // Every call and argument still needs its own footprint claim.
    fn same_class_boolean_call(&self, call: Node<'tree>) -> bool {
        if call
            .child_by_field_name("object")
            .is_some_and(|object| object.kind() != "this")
            || call.child_by_field_name("type_arguments").is_some()
        {
            return false;
        }
        let Some(name) = call
            .child_by_field_name("name")
            .and_then(|name| node_text(self.prepared.source(), name))
        else {
            return false;
        };
        if matches!(
            name,
            "getClass"
                | "hashCode"
                | "equals"
                | "clone"
                | "toString"
                | "notify"
                | "notifyAll"
                | "wait"
                | "finalize"
        ) {
            return false;
        }
        let mut parent = call.parent();
        let owner = loop {
            let Some(node) = parent else { return false };
            if node.kind() == "method_declaration"
                && node.child_by_field_name("type_parameters").is_some()
            {
                return false;
            }
            if node.kind() == "class_declaration" {
                break node;
            }
            if matches!(
                node.kind(),
                "interface_declaration"
                    | "enum_declaration"
                    | "record_declaration"
                    | "object_creation_expression"
            ) {
                return false;
            }
            parent = node.parent();
        };
        if self.has_static_import {
            return false;
        }
        let Some(method) = self
            .source_method_nodes
            .get(&(owner.id(), name.into()))
            .copied()
            .flatten()
        else {
            return false;
        };
        if method.child_by_field_name("type_parameters").is_some()
            || !method
                .child_by_field_name("type")
                .is_some_and(|ty| ty.kind() == "boolean_type")
        {
            return false;
        }
        let (Some(parameters), Some(arguments)) = (
            method.child_by_field_name("parameters"),
            call.child_by_field_name("arguments"),
        ) else {
            return false;
        };
        let parameters = named_children(parameters);
        let arguments = named_children(arguments);
        parameters.len() == arguments.len() && parameters.into_iter().zip(arguments).all(|(parameter, argument)| {
            if parameter.kind() != "formal_parameter" || parameter.child_by_field_name("dimensions").is_some() {
                return false;
            }
            let Some(target) = parameter.child_by_field_name("type") else { return false };
            if let Some(expected) = JavaScalarType::from_type(target) {
                return matches!(self.compound_value_type(argument), JavaCompoundType::Primitive(actual) if actual == expected);
            }
            if target.kind() != "type_identifier" || argument.kind() != "identifier" { return false; }
            let Some((binding, ValueFlowKind::Parameter)) = self.lexical_reference_binding(argument) else { return false };
            if self.array_values.contains(&binding) { return false; }
            self.local_type_nodes.get(&binding).is_some_and(|actual| {
                actual.kind() == "type_identifier" && node_text(self.prepared.source(), *actual) == node_text(self.prepared.source(), target)
            })
        })
    }

    // Literal String operands have an unambiguous type even without resolving
    // imports or same-package declarations. All other leaves must be known
    // primitive values; otherwise concatenation can invoke user toString().
    fn claimable_literal_string_concat(&self, node: Node<'tree>) -> bool {
        if node.kind() != "binary_expression" || java_expression_operator(node) != Some("+") {
            return false;
        }
        let mut pending = vec![node];
        let mut string_seen = false;
        while let Some(part) = pending.pop() {
            match part.kind() {
                "binary_expression" if java_expression_operator(part) == Some("+") => {
                    let (Some(left), Some(right)) = (
                        part.child_by_field_name("left"),
                        part.child_by_field_name("right"),
                    ) else {
                        return false;
                    };
                    pending.extend([left, right]);
                }
                "string_literal" if !has_child_kind(part, "string_interpolation") => {
                    string_seen = true
                }
                "identifier"
                    if self.lexical_reference_binding(part).is_some()
                        || self.claimable_this_field_type(part).is_some() =>
                {
                    if !matches!(
                        self.compound_value_type(part),
                        JavaCompoundType::Primitive(_)
                    ) {
                        return false;
                    }
                }
                "true" | "false" | "character_literal" => {}
                _ if java_numeric_literal(self.prepared.source(), part).is_some() => {}
                _ => return false,
            }
        }
        string_seen
    }

    /// A condition the `if` claim covers: a primitive boolean literal or
    /// local, or an `==`/`!=` comparison with `null`, which compares
    /// references and never unboxes. A boxed `Boolean` condition stays
    /// refused because its abort edge is not the `booleanValue()` call.
    fn condition_is_claimable(&self, mut condition: Node<'tree>) -> bool {
        while condition.kind() == "parenthesized_expression" {
            condition = first_named_child(condition).expect("parenthesized value");
        }
        match condition.kind() {
            "true" | "false" => true,
            "identifier" => self.is_primitive_boolean_expression(condition),
            "unary_expression" => self.claimable_primitive_boolean(condition),
            "binary_expression" => java_null_comparison(condition),
            _ => false,
        }
    }

    fn assertion_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let operands = named_children(node);
        let (condition, detail) = match operands.as_slice() {
            [condition] => (*condition, None),
            [condition, detail] => (*condition, Some(*detail)),
            _ => return self.unhandled_control_syntax(builder, node, entry),
        };
        // Keep a caller-supplied loop-back continuation on its own edge.
        let continuation = self.point(builder, node, Vec::new())?;
        self.edge(builder, continuation, next)?;
        let enabled = self.point(builder, condition, Vec::new())?;
        let failure = self.point(builder, node, Vec::new())?;
        let throwing = self.point(builder, node, Vec::new())?;
        let enabled_arm = EdgeTarget::conditional_true(enabled);
        let disabled_arm = EdgeTarget::conditional_false(continuation);
        self.edge(builder, entry, enabled_arm)?;
        self.edge(builder, entry, disabled_arm)?;
        // Assertion enablement belongs to the analyzed class/host. Retaining
        // both paths also covers execution during class initialization.
        self.session.add_guard_fact(
            builder,
            entry,
            GuardPredicate::Opaque {
                digest: GuardConditionDigest::from_syntax_kind(node.kind()),
            },
            None,
            Some(GuardArm {
                target_point: enabled,
                kind: enabled_arm.kind,
            }),
            Some(GuardArm {
                target_point: continuation,
                kind: disabled_arm.kind,
            }),
        )?;
        let success_arm = EdgeTarget::conditional_true(continuation);
        let failure_arm = EdgeTarget::conditional_false(failure);
        stack.push(Work::Condition {
            node: condition,
            entry: enabled,
            when_true: success_arm,
            when_false: failure_arm,
            scope,
        });
        let thrown = self.value(builder, throwing, SemanticValueKind::Exception)?;
        if let Some(detail) = detail {
            let detail_value =
                self.expression_value(builder, detail, expression_value_kind(detail))?;
            self.append_effect(
                builder,
                throwing,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: detail_value,
                    target: thrown,
                },
            )?;
            stack.push(Work::Expression {
                node: detail,
                entry: failure,
                next: EdgeTarget::normal(throwing),
                scope,
            });
        } else {
            self.edge(builder, failure, EdgeTarget::normal(throwing))?;
        }
        // Construction can throw as well; either outcome is abrupt here.
        // Its implicit calls (including reference-detail conversion) remain
        // explicitly unmodeled effects, not an invented pure constructor.
        self.add_gap(
            builder,
            throwing,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            "implicit AssertionError construction effects are not yet modeled",
        )?;
        self.append_effect(
            builder,
            throwing,
            SemanticEffect::Throw {
                value: Some(thrown),
            },
        )?;
        self.abrupt_throw(builder, throwing, scope, thrown, stack)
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
    ) -> Result<(), JavaLoweringError> {
        if node.parent().is_none_or(|parent| {
            parent.kind() != "binary_expression" || java_expression_operator(parent) != Some("+")
        }) && self.claimable_literal_string_concat(node)
        {
            let mut pending = vec![node];
            while let Some(part) = pending.pop() {
                if part.kind() == "binary_expression" && java_expression_operator(part) == Some("+")
                {
                    self.session
                        .footprint_register(part, BoundaryDisposition::Lowered);
                    // Every `+` in this proven tree has only String or
                    // primitive operands, including numeric subexpressions.
                    self.non_throwing_concat_nodes.insert(part.id());
                    pending.extend(part.child_by_field_name("left"));
                    pending.extend(part.child_by_field_name("right"));
                }
            }
        }
        if matches!(node.kind(), "unary_expression" | "parenthesized_expression")
            && self.claimable_primitive_boolean(node)
        {
            self.session
                .footprint_register(node, BoundaryDisposition::Lowered);
        }
        if node.kind() == "binary_expression"
            && java_inside_negation(node)
            && self.claimable_primitive_comparison(node)
        {
            self.session
                .footprint_register(node, BoundaryDisposition::Lowered);
        }
        let result = self.expression_value(builder, node, expression_value_kind(node))?;
        if matches!(
            node.kind(),
            "decimal_integer_literal"
                | "hex_integer_literal"
                | "octal_integer_literal"
                | "binary_integer_literal"
                | "decimal_floating_point_literal"
                | "hex_floating_point_literal"
                | "character_literal"
                | "true"
                | "false"
                | "null_literal"
        ) {
            self.session
                .footprint_consume_subtree(node, BranchClass::Literal);
        }
        if matches!(node.kind(), "identifier" | "this") {
            self.emit_lexical_input_flow(builder, node, entry, result)?;
        }
        if node.kind() == "identifier" {
            // #2573: a bare identifier that is not a local or a parameter
            // (the only case `emit_lexical_input_flow` above leaves as a
            // no-op) may still name an implicit `this.field` access.
            self.emit_implicit_field_load(builder, node, entry, result)?;
            if self.static_field_may_initialize(node) {
                self.implicit_abort_edge(builder, node, entry, scope, None, stack)?;
            }
            // A lexical pattern identity does not manufacture a value when
            // record extraction or a capture relay was not established.
            if self.lexical_reference_binding(node).is_none()
                && (self.pattern_definition_at(node).is_some()
                    || self.pattern_visibility_unproven(node)
                    || (node_text(self.prepared.source(), node)
                        .is_some_and(|name| self.pattern_variable_names.contains(name))
                        && self.source_field_declaration(node).is_none()))
            {
                self.add_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Value(result),
                    SemanticCapability::Values,
                    SemanticGapKind::Unsupported,
                    "pattern value establishment or record component extraction is not represented",
                )?;
            }
        }
        match node.kind() {
            "method_invocation" | "object_creation_expression" | "enum_constant" => {
                self.call_expression(builder, node, entry, next, scope, stack)
            }
            "switch_expression" => {
                self.switch(builder, node, entry, next, scope, None, true, stack)
            }
            "lambda_expression" => self.callable_expression(builder, node, entry, next),
            "method_reference" => self.method_reference(builder, node, entry, next, scope, stack),
            "ternary_expression" => {
                let condition = required_field(node, "condition")?;
                let consequence = required_field(node, "consequence")?;
                let alternative = required_field(node, "alternative")?;
                let consequence_entry = self.point(builder, consequence, Vec::new())?;
                let alternative_entry = self.point(builder, alternative, Vec::new())?;
                // The chosen branch's value is the conditional's value. Each
                // branch therefore leaves through its own merge point, which
                // carries that one flow. The merge point exists because the
                // flow has to be ordered after the branch produced its value,
                // and the branch's own effects land on the points between its
                // entry and this one.
                let consequence_merge = self.point(builder, consequence, Vec::new())?;
                let alternative_merge = self.point(builder, alternative, Vec::new())?;
                let consequence_value = self.expression_value(
                    builder,
                    consequence,
                    expression_value_kind(consequence),
                )?;
                let alternative_value = self.expression_value(
                    builder,
                    alternative,
                    expression_value_kind(alternative),
                )?;
                self.append_effect(
                    builder,
                    consequence_merge,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source: consequence_value,
                        target: result,
                    },
                )?;
                self.append_effect(
                    builder,
                    alternative_merge,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source: alternative_value,
                        target: result,
                    },
                )?;
                self.edge(builder, consequence_merge, next)?;
                self.edge(builder, alternative_merge, next)?;
                stack.push(Work::Expression {
                    node: alternative,
                    entry: alternative_entry,
                    next: EdgeTarget::normal(alternative_merge),
                    scope,
                });
                stack.push(Work::Expression {
                    node: consequence,
                    entry: consequence_entry,
                    next: EdgeTarget::normal(consequence_merge),
                    scope,
                });
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(consequence_entry),
                    when_false: EdgeTarget::conditional_false(alternative_entry),
                    scope,
                });
                Ok(())
            }
            "binary_expression" if matches!(binary_operator(node), Some("&&" | "||")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.point(builder, right, Vec::new())?;
                let decided = self.point(builder, node, Vec::new())?;
                let right_merge = self.point(builder, node, Vec::new())?;
                self.edge(builder, decided, next)?;
                self.edge(builder, right_merge, next)?;
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next: EdgeTarget::normal(right_merge),
                    scope,
                });
                let (when_true, when_false) = if binary_operator(node) == Some("&&") {
                    (
                        EdgeTarget::conditional_true(right_entry),
                        EdgeTarget::conditional_false(decided),
                    )
                } else {
                    (
                        EdgeTarget::conditional_true(decided),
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
            "parenthesized_expression" => {
                if let Some(value) = first_named_child(node) {
                    let terminal = self.point(builder, node, Vec::new())?;
                    let inner =
                        self.expression_value(builder, value, expression_value_kind(value))?;
                    // Parentheses preserve the evaluated value without a conversion.
                    self.emit_identity_flow(builder, terminal, inner, result)?;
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
            "field_access" if is_qualified_this(node) => {
                // A qualified `Outer.this` denotes the enclosing instance,
                // not a field load or a null-checked dereference.
                let receiver = named_children(node).pop().expect("qualified this child");
                let terminal = self.point(builder, node, Vec::new())?;
                let inner =
                    self.expression_value(builder, receiver, expression_value_kind(receiver))?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source: inner,
                        target: result,
                    },
                )?;
                self.edge(builder, terminal, next)?;
                stack.push(Work::Expression {
                    node: receiver,
                    entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                Ok(())
            }
            "field_access" if self.field_access_is_type_qualifier(node) => {
                // A package-or-type qualifier (`java.net.URLDecoder`) denotes
                // no runtime value (#2363). Do not mint a Field location or
                // an undischargeable FieldMemory gap.
                self.edge(builder, entry, next)
            }
            "field_access" if self.field_access_is_array_length(node) => {
                let object = required_field(node, "object")?;
                let access = self.point(builder, node, Vec::new())?;
                let base = self.expression_value(builder, object, expression_value_kind(object))?;
                self.append_effect(
                    builder,
                    access,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source: base,
                        target: result,
                    },
                )?;
                self.edge(builder, access, next)?;
                if !self.expression_is_non_null(object) {
                    // Reading an array length still dereferences the array and
                    // can throw NullPointerException. Only the pseudo-field
                    // memory operation is removed.
                    self.implicit_abort_edge(builder, node, access, scope, None, stack)?;
                }
                self.schedule_expressions(
                    builder,
                    entry,
                    &[object],
                    EdgeTarget::normal(access),
                    scope,
                    stack,
                )
            }
            "field_access" => {
                let object = required_field(node, "object")?;
                let access = self.source_point(builder, node, Vec::new())?;
                let base = self.expression_value(builder, object, expression_value_kind(object))?;
                let (location, kind) = self.field_memory_location(builder, access, node, base)?;
                self.append_effect(
                    builder,
                    access,
                    SemanticEffect::MemoryLoad {
                        kind,
                        location,
                        result,
                    },
                )?;
                if kind != MemoryAccessKind::Static {
                    self.session.record_implicit_access(
                        builder,
                        node,
                        access,
                        !self.expression_is_non_null(object),
                    );
                    // The field name is syntax and cannot call.
                    self.session.footprint_consume_subtree(
                        required_field(node, "field")?,
                        BranchClass::Identifier,
                    );
                }
                self.edge(builder, access, next)?;
                if (kind == MemoryAccessKind::Static && self.static_field_may_initialize(node))
                    || (kind != MemoryAccessKind::Static && !self.expression_is_non_null(object))
                {
                    // Static access can initialize another declaring class.
                    // Only an instance access dereferences the qualifier.
                    self.implicit_abort_edge(builder, node, access, scope, None, stack)?;
                }
                self.schedule_expressions(
                    builder,
                    entry,
                    &[object],
                    EdgeTarget::normal(access),
                    scope,
                    stack,
                )
            }
            "array_access" => {
                let array = required_field(node, "array")?;
                let index = required_field(node, "index")?;
                let access = self.source_point(builder, node, Vec::new())?;
                let base = self.expression_value(builder, array, expression_value_kind(array))?;
                let index_value = self.index_value(builder, index)?;
                let location = self.session.add_memory_location(
                    builder,
                    access,
                    MemoryLocationKind::Index {
                        base,
                        index: Some(index_value),
                        constant_index: None,
                        identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                    },
                )?;
                self.append_effect(
                    builder,
                    access,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Index,
                        location,
                        result,
                    },
                )?;
                self.session
                    .record_implicit_access(builder, node, access, true);
                self.edge(builder, access, next)?;
                // NullPointerException carries nothing, but the message of an
                // ArrayIndexOutOfBoundsException embeds the offending index,
                // so a handler that reads the message observes that value.
                self.implicit_abort_edge(builder, node, access, scope, Some(index_value), stack)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &[array, index],
                    EdgeTarget::normal(access),
                    scope,
                    stack,
                )
            }
            "string_literal" | "string_interpolation" => {
                // The embedded expressions are the only runtime parts of a
                // template fragment. The joined text derives from each of them.
                let embedded = if node.kind() == "string_literal" {
                    named_children(node)
                        .into_iter()
                        .filter(|child| child.kind() == "string_interpolation")
                        .collect::<Vec<_>>()
                } else {
                    named_children(node)
                };
                if embedded.is_empty() {
                    if node.kind() == "string_literal" {
                        self.session
                            .footprint_consume_subtree(node, BranchClass::Literal);
                    }
                    return self.edge(builder, entry, next);
                }
                self.derive_result_from_operands(
                    builder, node, entry, next, scope, &embedded, stack,
                )?;
                Ok(())
            }
            "assignment_expression" => {
                self.assignment_expression(builder, node, entry, next, scope, stack)
            }
            "update_expression" => self.update_expression(builder, node, entry, next, scope, stack),
            "binary_expression" | "unary_expression" => {
                let children = runtime_expression_children(node);
                let terminal = self.point(builder, node, Vec::new())?;
                if let Some((operand, offset)) = self.integer_offset_operand(node) {
                    let source =
                        self.expression_value(builder, operand, expression_value_kind(operand))?;
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::IntegerOffset { offset },
                            source,
                            target: result,
                        },
                    )?;
                } else if !java_operator_result_is_data_free(node) {
                    let operands = children
                        .iter()
                        .map(|child| {
                            self.expression_value(builder, *child, expression_value_kind(*child))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    self.session
                        .append_language_defined_value_flows(builder, terminal, operands, result)?;
                }
                self.edge(builder, terminal, next)?;
                if operation_can_throw_implicitly(node)
                    && !self.admitted_operator_is_non_throwing(node)
                {
                    // ArithmeticException on integral division, and
                    // NullPointerException on unboxing. Neither message embeds
                    // an operand value.
                    self.implicit_abort_edge(builder, node, terminal, scope, None, stack)?;
                }
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "cast_expression" if self.value_preserving_cast_operand(node).is_some() => {
                // An identity or widening primitive conversion of a primitive
                // binding keeps its value and cannot throw.
                let operand = self
                    .value_preserving_cast_operand(node)
                    .expect("guarded by the match arm");
                let terminal = self.point(builder, node, Vec::new())?;
                let source =
                    self.expression_value(builder, operand, expression_value_kind(operand))?;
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
                    &[operand],
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "cast_expression" => {
                // Every cast the arm above does not take checks or converts
                // its operand: a reference cast, a narrowing, a boxing and an
                // unboxing. JLS 15.16/5.5: the result derives from the
                // operand, and none of them is an identity transfer. Use the
                // shared conversion-flow emitter, as Kotlin and C/C++ do.
                // Publish the result only after the check succeeds, so a
                // ClassCastException or an unboxing NullPointerException does
                // not manufacture a normal result.
                let operand = required_field(node, "value")?;
                let source =
                    self.expression_value(builder, operand, expression_value_kind(operand))?;
                let checked = self.point(builder, node, Vec::new())?;
                let normal = self.point(builder, node, Vec::new())?;
                self.session.append_language_defined_value_flows(
                    builder,
                    normal,
                    [source],
                    result,
                )?;
                self.edge(builder, checked, EdgeTarget::normal(normal))?;
                self.edge(builder, normal, next)?;
                self.implicit_abort_edge(builder, node, checked, scope, None, stack)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &[operand],
                    EdgeTarget::normal(checked),
                    scope,
                    stack,
                )
            }
            "instanceof_expression" => {
                // The test yields a boolean computed from its operand, as a
                // comparison does (JLS 15.20.2). It cannot throw. A pattern
                // also binds the operand to new variables; a reference to one
                // of them carries the gap, not the test.
                let operand = required_field(node, "left")?;
                if java_inside_negation(node) && self.claimable_instanceof(node) {
                    self.session
                        .footprint_register(node, BoundaryDisposition::Lowered);
                    self.session.footprint_consume_subtree(
                        required_field(node, "right")?,
                        BranchClass::Type,
                    );
                }
                let terminal = self.point(builder, node, Vec::new())?;
                self.edge(builder, terminal, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &[operand],
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )?;
                Ok(())
            }
            "array_creation_expression" => {
                // NegativeArraySizeException leaves from the terminal point
                // that the dimension expressions reach first.
                let children = runtime_expression_children(node);
                let terminal = self.point(builder, node, Vec::new())?;
                if let Some(initializer) = node.child_by_field_name("value") {
                    // `new T[] { ... }` is the array its initializer builds.
                    let source = self.expression_value(
                        builder,
                        initializer,
                        expression_value_kind(initializer),
                    )?;
                    self.emit_identity_flow(builder, terminal, source, result)?;
                } else {
                    // A fresh array. Its length derives from the dimension
                    // expressions, which `length` reads back from the array.
                    self.session.add_allocation(
                        builder,
                        terminal,
                        result,
                        AllocationKind::Array,
                    )?;
                    let lengths = children
                        .iter()
                        .flat_map(|dimension| runtime_expression_children(*dimension))
                        .map(|length| {
                            self.expression_value(builder, length, expression_value_kind(length))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    self.session
                        .append_language_defined_value_flows(builder, terminal, lengths, result)?;
                }
                self.edge(builder, terminal, next)?;
                self.implicit_abort_edge(builder, node, terminal, scope, None, stack)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "array_initializer" => {
                // A fresh array whose element `i` is initialized as if by
                // `array[i] = element` (JLS 10.6). The stores follow the
                // elements' evaluation, so they sit on the terminal point.
                let terminal = self.point(builder, node, Vec::new())?;
                let elements = runtime_expression_children(node);
                lower_array_initializer(self, builder, terminal, result, &elements)?;
                self.edge(builder, terminal, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &elements,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "dimensions_expr" => {
                let children = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "template_expression" => {
                // The processor's `process` call produces the result from the
                // template. The call is not lowered, so the result keeps the
                // flow of both operands and a gap that the result's own
                // reachability can discharge.
                let processor = required_field(node, "template_processor")?;
                let template = required_field(node, "template_argument")?;
                let terminal = self.derive_result_from_operands(
                    builder,
                    node,
                    entry,
                    next,
                    scope,
                    &[processor, template],
                    stack,
                )?;
                self.add_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Value(result),
                    SemanticCapability::Calls,
                    SemanticGapKind::Unknown,
                    "string template processor invocation is not yet lowered as a call",
                )?;
                self.implicit_abort_edge(builder, node, terminal, scope, None, stack)?;
                Ok(())
            }
            kind if is_runtime_leaf(kind) => self.edge(builder, entry, next),
            _ => self.unhandled_control_syntax(builder, node, entry),
        }
    }

    fn for_condition_starts_true(
        &self,
        initializers: &[Node<'tree>],
        condition: Node<'tree>,
    ) -> bool {
        let Some(operator) = condition.child_by_field_name("operator") else {
            return false;
        };
        if operator.kind() != "<" {
            return false;
        }
        let Some(left) = condition.child_by_field_name("left") else {
            return false;
        };
        let Some(right) = condition.child_by_field_name("right") else {
            return false;
        };
        let Some(left_name) = node_text(self.prepared.source(), left) else {
            return false;
        };
        let Some(limit) = decimal_integer_value(self.prepared.source(), right) else {
            return false;
        };
        initializers.iter().any(|initializer| {
            if initializer.kind() != "local_variable_declaration" {
                return false;
            }
            named_children(*initializer)
                .into_iter()
                .filter(|child| child.kind() == "variable_declarator")
                .any(|declarator| {
                    let Some(name) = declarator.child_by_field_name("name") else {
                        return false;
                    };
                    let Some(value) = declarator.child_by_field_name("value") else {
                        return false;
                    };
                    node_text(self.prepared.source(), name) == Some(left_name)
                        && decimal_integer_value(self.prepared.source(), value)
                            .is_some_and(|start| start < limit)
                })
        })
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
    ) -> Result<(), JavaLoweringError> {
        let body = required_field(node, "body")?;
        let initializers = children_by_field_name(node, "init")
            .into_iter()
            .filter(Node::is_named)
            .collect::<Vec<_>>();
        let condition = node.child_by_field_name("condition");
        let updates = children_by_field_name(node, "update")
            .into_iter()
            .filter(Node::is_named)
            .collect::<Vec<_>>();
        let condition_entry = match condition {
            Some(condition) => self.point(builder, condition, Vec::new())?,
            None => self.point(builder, node, Vec::new())?,
        };
        let body_entry = self.point(builder, body, Vec::new())?;
        // Updates run before the condition, which starts every iteration.
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let initial_condition_target = condition
            .filter(|condition| self.for_condition_starts_true(&initializers, *condition))
            .map_or(EdgeTarget::normal(condition_entry), |_| {
                EdgeTarget::normal(body_entry)
            });
        let updates = updates
            .into_iter()
            .map(|update| {
                self.point(builder, update, Vec::new())
                    .map(|entry| (update, entry))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let initializers = initializers
            .into_iter()
            .map(|initializer| {
                self.point(builder, initializer, Vec::new())
                    .map(|entry| (initializer, entry))
            })
            .collect::<Result<Vec<_>, _>>()?;
        schedule_loop_flow(
            builder,
            &self.session,
            entry,
            next,
            scope,
            label.map(Box::<str>::from),
            &initializers,
            condition.map(|payload| (payload, condition_entry)),
            condition_entry,
            initial_condition_target,
            (body, body_entry),
            &updates,
            stack,
            |node, entry, next, scope| {
                if node.kind() == "local_variable_declaration" {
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
            Work::expression,
            Work::statement,
            Work::condition,
        )
        .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    fn enhanced_for_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let iterable = required_field(node, "value")?;
        let binding = required_field(node, "name")?;
        let body = required_field(node, "body")?;
        let test = self.point(builder, node, Vec::new())?;
        let binding_entry = self.point(builder, binding, Vec::new())?;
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
        // Every test acquires or advances the iteration (JLS 14.14.2), and
        // each can abort: a null array or `Iterable`, or an exception from
        // `iterator()`, `hasNext()` or `next()`. The binding assignment after
        // a successful test changes nothing an abort could observe.
        self.implicit_abort_edge(builder, node, test, scope, None, stack)?;
        // Array iteration runs no user code. `Iterable` iteration calls user
        // methods whose value and effect semantics are not modeled.
        if !self.expression_is_array(iterable) {
            self.add_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unknown,
                "enhanced-for iteration calls iterator(), hasNext() and next() user code whose value and effect semantics are not modeled",
            )?;
        }
        self.edge(builder, test, EdgeTarget::conditional_true(binding_entry))?;
        self.edge(builder, test, EdgeTarget::conditional_false(next.point))?;
        self.establish_enhanced_for_variable(builder, iterable, binding, binding_entry)?;
        self.edge(builder, binding_entry, EdgeTarget::normal(body_entry))?;
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::loop_back(test),
            scope: loop_scope,
        });
        stack.push(Work::Expression {
            node: iterable,
            entry,
            next: EdgeTarget::normal(test),
            scope: loop_scope,
        });
        Ok(())
    }

    /// Establish an enhanced-`for` loop variable on each iteration (JLS
    /// 14.14.2). The variable receives a fresh element of the array or
    /// `Iterable` every time the loop test succeeds, so it is an ordinary
    /// local initialized before its body runs. The element read is a
    /// language-defined value that depends on the iterable value. The loop
    /// test carries the iteration's abort edge and, for an `Iterable`, its
    /// user-code call gap.
    fn establish_enhanced_for_variable(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        iterable: Node<'tree>,
        binding: Node<'tree>,
        point: ProgramPointId,
    ) -> Result<(), JavaLoweringError> {
        // An unnamed variable (`_`) declares no local.
        if binding.kind() != "identifier" {
            return Ok(());
        }
        let name = node_text(self.prepared.source(), binding).ok_or_else(|| {
            JavaLoweringError::Invalid("enhanced-for variable has invalid name range".into())
        })?;
        let target = self
            .local_declaration_value(name, binding.start_byte())
            .ok_or_else(|| {
                JavaLoweringError::Invalid("enhanced-for variable was not preindexed".into())
            })?;
        let source = self.expression_value(builder, iterable, expression_value_kind(iterable))?;
        let element = self.source_value(
            builder,
            binding,
            SemanticValueKind::LanguageDefined("java.enhanced_for.element".into()),
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::LanguageDefined,
                source,
                target: element,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target,
                value: element,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source: element,
                target,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn switch(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        label: Option<&'tree str>,
        expression_mode: bool,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let condition = required_field(node, "condition")?;
        let body = required_field(node, "body")?;
        let dispatch = self.point(builder, node, Vec::new())?;
        let selector =
            self.expression_value(builder, condition, expression_value_kind(condition))?;
        // A constant selector decides every constant label at lowering time.
        let constant_selector = self.java_constant(condition);
        let switch_next = if expression_mode {
            let merge = self.point(builder, node, Vec::new())?;
            self.edge(builder, merge, next)?;
            EdgeTarget::normal(merge)
        } else {
            next
        };
        // The value of a switch expression is the operand of the rule or
        // `yield` that completes it (JLS 15.28.1, 14.21). A `yield` finds the
        // result through the point its completion route ends at.
        let switch_result = if expression_mode {
            let result = self.expression_value(builder, node, expression_value_kind(node))?;
            let previous = self.yield_results.insert(switch_next.point, result);
            assert!(
                previous.is_none(),
                "every switch expression has its own merge point"
            );
            Some(result)
        } else {
            None
        };
        let switch_scope = if expression_mode {
            builder.push_scope(
                Some(scope),
                ScopeBinding::Yieldable {
                    yield_target: switch_next.point,
                    yield_edge_kind: switch_next.kind,
                },
            )?
        } else {
            builder.push_scope(
                Some(scope),
                ScopeBinding::Breakable {
                    label: label.map(Box::<str>::from),
                    accepts_unlabeled: true,
                    break_target: next.point,
                    break_edge_kind: next.kind,
                },
            )?
        };
        let arms = java_switch_arms(body);
        if arms.is_empty() {
            if expression_mode {
                self.add_gap(
                    builder,
                    dispatch,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow,
                    SemanticGapKind::Unsupported,
                    "empty switch expression has no represented result",
                )?;
            } else {
                self.edge(builder, dispatch, switch_next)?;
            }
            self.session.add_switch_fact(
                builder,
                SwitchFactScaffold {
                    point: dispatch,
                    kind: SwitchFactKind::Expression,
                    selector: Some(selector),
                    selector_domain: SwitchSelectorDomain::Open,
                    cases: Vec::new(),
                    default_edge: None,
                    default_present: false,
                },
            )?;
            stack.push(Work::Expression {
                node: condition,
                entry,
                next: EdgeTarget::normal(dispatch),
                scope: switch_scope,
            });
            return Ok(());
        }

        let arm_entries = arms
            .iter()
            .map(|arm| self.point(builder, arm.node, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        for index in (0..arms.len()).rev() {
            let arm = &arms[index];
            match arm.kind {
                JavaSwitchArmKind::Group => {
                    let fallthrough = if let Some(entry) = arm_entries.get(index + 1).copied() {
                        EdgeTarget::normal(entry)
                    } else if expression_mode {
                        let missing_yield = self.point(builder, arm.node, Vec::new())?;
                        // A last group that ends in `yield` or `throw` cannot
                        // complete normally, so nothing reaches this point.
                        if !ends_in_yield_or_throw(arm.body.last().copied()) {
                            self.add_gap(
                                builder,
                                missing_yield,
                                SemanticGapSubject::Point,
                                SemanticCapability::NormalControlFlow,
                                SemanticGapKind::Unsupported,
                                "switch-expression statement group can complete without a represented yield",
                            )?;
                        }
                        EdgeTarget::normal(missing_yield)
                    } else {
                        switch_next
                    };
                    self.schedule_statements(
                        builder,
                        arm_entries[index],
                        &arm.body,
                        fallthrough,
                        switch_scope,
                        stack,
                    )?;
                }
                JavaSwitchArmKind::Rule => {
                    let action = arm.body.first().copied();
                    match action {
                        Some(action)
                            if expression_mode && action.kind() == "expression_statement" =>
                        {
                            if let Some(value) = first_named_child(action) {
                                // The rule's operand is the switch's value, so
                                // it leaves through its own point, which
                                // carries that one flow.
                                let rule_merge = self.point(builder, value, Vec::new())?;
                                let operand = self.expression_value(
                                    builder,
                                    value,
                                    expression_value_kind(value),
                                )?;
                                self.append_effect(
                                    builder,
                                    rule_merge,
                                    SemanticEffect::ValueFlow {
                                        kind: ValueFlowKind::Local,
                                        source: operand,
                                        target: switch_result
                                            .expect("a rule value exists in expression mode"),
                                    },
                                )?;
                                self.edge(builder, rule_merge, switch_next)?;
                                stack.push(Work::Expression {
                                    node: value,
                                    entry: arm_entries[index],
                                    next: EdgeTarget::normal(rule_merge),
                                    scope: switch_scope,
                                });
                            } else {
                                self.add_gap(
                                    builder,
                                    arm_entries[index],
                                    SemanticGapSubject::Point,
                                    SemanticCapability::NormalControlFlow,
                                    SemanticGapKind::Unsupported,
                                    "switch-expression rule has no result expression",
                                )?;
                            }
                        }
                        Some(action) if expression_mode && action.kind() == "block" => {
                            let missing_yield = self.point(builder, action, Vec::new())?;
                            // A block that ends in `yield` or `throw` cannot
                            // complete normally, so nothing reaches this point.
                            if !ends_in_yield_or_throw(Some(action)) {
                                self.add_gap(
                                    builder,
                                    missing_yield,
                                    SemanticGapSubject::Point,
                                    SemanticCapability::NormalControlFlow,
                                    SemanticGapKind::Unsupported,
                                    "switch-expression block rule can complete without a represented yield",
                                )?;
                            }
                            stack.push(Work::Statement {
                                node: action,
                                entry: arm_entries[index],
                                next: EdgeTarget::normal(missing_yield),
                                scope: switch_scope,
                            });
                        }
                        Some(action) => {
                            stack.push(Work::Statement {
                                node: action,
                                entry: arm_entries[index],
                                next: switch_next,
                                scope: switch_scope,
                            });
                        }
                        None => {
                            self.add_gap(
                                builder,
                                arm_entries[index],
                                SemanticGapSubject::Point,
                                SemanticCapability::NormalControlFlow,
                                SemanticGapKind::Unsupported,
                                "switch rule has no executable body",
                            )?;
                        }
                    }
                }
            }
        }

        let default_arm = arms.iter().enumerate().find_map(|(index, arm)| {
            arm.labels
                .iter()
                .any(|label| switch_label_is_default(*label))
                .then_some(index)
        });
        let default_point = default_arm.map(|index| arm_entries[index]);
        let mut no_match = if let Some(default_point) = default_point {
            // With no other label, dispatch reaches default directly, and the
            // default fact names this edge as a switch case.
            EdgeTarget {
                point: default_point,
                kind: ControlEdgeKind::SwitchCase,
            }
        } else if expression_mode {
            let missing_match = self.point(builder, node, Vec::new())?;
            self.add_gap(
                builder,
                missing_match,
                SemanticGapSubject::Point,
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unknown,
                "switch-expression exhaustiveness requires type and pattern refinement",
            )?;
            EdgeTarget::normal(missing_match)
        } else {
            switch_next
        };
        let mut cases = Vec::new();
        let mut default_edge_source = None;

        for (arm_index, arm) in arms.iter().enumerate().rev() {
            for switch_label in arm.labels.iter().rev() {
                if switch_label_is_default(*switch_label) {
                    continue;
                }
                let comparison = self.point(builder, *switch_label, Vec::new())?;
                // Only a plain label of constants is decided: a pattern, a
                // guard, an enum constant or any other non-constant label
                // keeps both edges.
                let verdict = constant_selector
                    .as_ref()
                    .filter(|_| {
                        !switch_label_has_pattern(*switch_label)
                            && switch_label_guard(*switch_label).is_none()
                    })
                    .and_then(|selector| self.switch_label_verdict(selector, *switch_label));
                let (case_feasible, miss_feasible) = match verdict {
                    Some(true) => (true, false),
                    Some(false) => (false, true),
                    None => (true, true),
                };
                if switch_label_has_pattern(*switch_label) {
                    self.add_gap(
                        builder,
                        comparison,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                        SemanticGapKind::Unsupported,
                        "pattern compatibility requires type refinement",
                    )?;
                }
                let mut pattern_stack = vec![*switch_label];
                let mut simple_patterns = Vec::new();
                while let Some(pattern) = pattern_stack.pop() {
                    if java_pattern_has_value(pattern) {
                        simple_patterns.push(pattern);
                    }
                    pattern_stack.extend(named_children(pattern));
                }
                let selected = if simple_patterns.is_empty() {
                    comparison
                } else {
                    self.point(builder, *switch_label, Vec::new())?
                };
                // The comparison's false edge reaches the default arm whether
                // or not the label is guarded, so it is the one edge the
                // default row can always name.
                if default_point == Some(no_match.point) {
                    default_edge_source = Some((comparison, miss_feasible));
                }
                let case_edge_source = if let Some(guard) = switch_label_guard(*switch_label) {
                    let guard_entry = self.point(builder, guard, Vec::new())?;
                    self.edge(builder, selected, EdgeTarget::conditional_true(guard_entry))?;
                    // A guard branches from wherever its lowering ends (after a
                    // call, or from each operand of `||`), so the case edge
                    // leaves a dedicated point that every true outcome joins
                    // (#7750).
                    let guard_passed = self.point(builder, guard, Vec::new())?;
                    self.edge(
                        builder,
                        guard_passed,
                        EdgeTarget {
                            point: arm_entries[arm_index],
                            kind: ControlEdgeKind::SwitchCase,
                        },
                    )?;
                    stack.push(Work::Condition {
                        node: guard,
                        entry: guard_entry,
                        when_true: EdgeTarget::conditional_true(guard_passed),
                        when_false: EdgeTarget::conditional_false(no_match.point),
                        scope: switch_scope,
                    });
                    guard_passed
                } else {
                    if case_feasible {
                        let case_target = EdgeTarget {
                            point: arm_entries[arm_index],
                            kind: ControlEdgeKind::SwitchCase,
                        };
                        self.edge(builder, selected, case_target)?;
                        // A constant selector that matched this label drops
                        // the default edge. The guard is the proof that the
                        // omission is a decision and not a lost edge: switch
                        // validation accepts a default without an edge only
                        // beside it.
                        if verdict == Some(true) {
                            self.session.add_guard_fact(
                                builder,
                                selected,
                                GuardPredicate::ConstantBoolean { value: true },
                                None,
                                Some(GuardArm {
                                    target_point: case_target.point,
                                    kind: case_target.kind,
                                }),
                                None,
                            )?;
                        }
                    }
                    selected
                };
                if selected != comparison {
                    let mut next = EdgeTarget::normal(selected);
                    for pattern in simple_patterns.into_iter().rev() {
                        next = EdgeTarget::normal(
                            self.establish_pattern_binding(builder, pattern, selector, next)?,
                        );
                    }
                    self.edge(
                        builder,
                        comparison,
                        EdgeTarget::conditional_true(next.point),
                    )?;
                }
                // A fact row names an edge that exists, so a label whose case
                // edge was not built publishes no row.
                for case_value in named_children(*switch_label)
                    .into_iter()
                    .filter(|child| child.kind() != "guard" && case_feasible)
                {
                    cases.push(SwitchCaseFactParts {
                        value: self.expression_value(
                            builder,
                            case_value,
                            expression_value_kind(case_value),
                        )?,
                        edge: SwitchEdgeParts {
                            source_point: case_edge_source,
                            arm: GuardArm {
                                target_point: arm_entries[arm_index],
                                kind: ControlEdgeKind::SwitchCase,
                            },
                        },
                    });
                }
                if miss_feasible {
                    self.edge(
                        builder,
                        comparison,
                        EdgeTarget::conditional_false(no_match.point),
                    )?;
                }
                no_match = EdgeTarget::normal(comparison);
            }
        }
        self.edge(builder, dispatch, no_match)?;
        // The default row names the edge that reaches the default arm. A
        // constant selector that matched a label never takes that edge, so
        // the edge is absent; the fact still records that the source has a
        // default, so switch coverage stays exhaustive.
        let default_edge = default_point.and_then(|target_point| {
            let (source_point, kind) = match default_edge_source {
                None => (dispatch, ControlEdgeKind::SwitchCase),
                Some((_, false)) => return None,
                Some((source_point, true)) => (source_point, ControlEdgeKind::ConditionalFalse),
            };
            Some(SwitchEdgeParts {
                source_point,
                arm: GuardArm { target_point, kind },
            })
        });
        self.session.add_switch_fact(
            builder,
            SwitchFactScaffold {
                point: dispatch,
                kind: SwitchFactKind::Expression,
                selector: Some(selector),
                selector_domain: SwitchSelectorDomain::Open,
                cases,
                default_edge,
                default_present: default_point.is_some(),
            },
        )?;
        stack.push(Work::Expression {
            node: condition,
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
    ) -> Result<(), JavaLoweringError> {
        let body = required_field(node, "body")?;
        if node.kind() == "try_statement" {
            self.session
                .footprint_register(node, BoundaryDisposition::Lowered);
            for child in named_children(node) {
                if child.kind() == "finally_clause" {
                    self.session
                        .footprint_register(child, BoundaryDisposition::Lowered);
                }
            }
        }
        let children = named_children(node);
        let catches = children
            .iter()
            .copied()
            .filter(|child| child.kind() == "catch_clause")
            .collect::<Vec<_>>();
        let finalizer = children
            .iter()
            .copied()
            .find(|child| child.kind() == "finally_clause")
            .and_then(first_named_child);

        let (cleanup_scope, cleanup_region) = if let Some(finalizer) = finalizer {
            let region = CleanupRegionId::new(
                u32::try_from(self.cleanups.len())
                    .map_err(|_| JavaLoweringError::Invalid("too many cleanup regions".into()))?,
            );
            self.cleanups.push(CleanupRegion {
                id: region,
                body: CleanupBody::Statement(finalizer),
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
            .map(|catch| required_field(*catch, "body"))
            .collect::<Result<Vec<_>, _>>()?;
        let catch_entries = catch_bodies
            .iter()
            .map(|body| self.point(builder, *body, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let catch_binders = catches
            .iter()
            .map(|catch| {
                let parameter = named_children(*catch)
                    .into_iter()
                    .find(|child| child.kind() == "catch_formal_parameter")?;
                let name = parameter.child_by_field_name("name")?;
                let text = node_text(self.prepared.source(), name)?;
                self.local_declaration_value(text, name.start_byte())
            })
            .collect::<Vec<_>>();
        let precise_single_catch = catches.len() == 1
            && catch_binders.first().copied().flatten().is_some()
            && catches
                .first()
                .and_then(|catch| {
                    named_children(*catch)
                        .into_iter()
                        .find(|child| child.kind() == "catch_formal_parameter")
                })
                .is_some_and(catch_parameter_has_precise_type);
        let try_scope = if catch_entries.is_empty() {
            cleanup_scope
        } else {
            let dispatcher = self.point(builder, node, Vec::new())?;
            if !precise_single_catch {
                self.add_gap(
                    builder,
                    dispatcher,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unknown,
                    "catch-type compatibility and multi-catch selection require type refinement",
                )?;
            }
            if precise_single_catch && let Some(Some(binder)) = catch_binders.first() {
                self.catch_binders.insert(dispatcher, *binder);
            }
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
                stack,
            )?;
            builder.push_scope(
                Some(cleanup_scope),
                ScopeBinding::Handler { entry: dispatcher },
            )?
        };

        for (catch_body, catch_entry) in catch_bodies.iter().zip(&catch_entries) {
            if let Some(route) = &normal_route {
                let catch_exit = self.point(builder, *catch_body, Vec::new())?;
                self.route(builder, catch_exit, route, stack)?;
                stack.push(Work::Statement {
                    node: *catch_body,
                    entry: *catch_entry,
                    next: EdgeTarget::normal(catch_exit),
                    scope: cleanup_scope,
                });
            } else {
                stack.push(Work::Statement {
                    node: *catch_body,
                    entry: *catch_entry,
                    next,
                    scope: cleanup_scope,
                });
            }
        }

        let (body_entry, body_scope, resource_normal_route) = if node.kind()
            == "try_with_resources_statement"
        {
            let after_resource = self.point(builder, node, Vec::new())?;
            if let Some(route) = &normal_route {
                self.route(builder, after_resource, route, stack)?;
            } else {
                self.edge(builder, after_resource, next)?;
            }
            let resource_boundary = self.point(builder, node, Vec::new())?;
            // A declared resource is a local that the try block reads, so its
            // initializer is assigned to it like a local declaration's. A
            // resource that names an existing variable is only evaluated. An
            // error-recovery node among the resources has no declared name and
            // likewise only evaluates its value.
            let resources = try_with_resources_values(node)
                .into_iter()
                .map(|value| {
                    let resource = value
                        .parent()
                        .filter(|resource| resource.kind() == "resource");
                    let name = resource
                        .and_then(|resource| resource.child_by_field_name("name"))
                        .filter(|name| name.kind() == "identifier");
                    (resource.unwrap_or(value), name, value)
                })
                .collect::<Vec<_>>();
            if resources.is_empty() {
                // Only an error-recovered resource specification has no
                // resource value at all; the grammar requires at least one
                // resource. Keep the body reachable and report the gap instead
                // of inventing a close.
                self.add_gap(
                    builder,
                    resource_boundary,
                    SemanticGapSubject::Point,
                    SemanticCapability::ResourceManagement,
                    SemanticGapKind::Unsupported,
                    "a malformed resource specification declares no resource value, so its implicit close is not represented",
                )?;
                self.edge(builder, entry, EdgeTarget::normal(resource_boundary))?;
                (resource_boundary, try_scope, None)
            } else {
                // JLS 14.20.3.1 defines a statement with several resources as
                // single-resource statements nested in declaration order. Each
                // resource therefore owns a cleanup region that opens once its
                // initializer has completed, and every later initializer runs
                // inside the regions of the resources before it: when one
                // throws, Java closes exactly the resources already
                // initialized, in reverse order, and the body's exits close
                // all of them.
                let mut resource_scope = try_scope;
                let mut initializer_entry = entry;
                for (index, resource) in resources.iter().enumerate() {
                    let initialized = if index + 1 == resources.len() {
                        resource_boundary
                    } else {
                        self.point(builder, node, Vec::new())?
                    };
                    self.schedule_initializers(
                        builder,
                        std::slice::from_ref(resource),
                        initializer_entry,
                        EdgeTarget::normal(initialized),
                        resource_scope,
                        stack,
                    )?;
                    let region =
                        CleanupRegionId::new(u32::try_from(self.cleanups.len()).map_err(|_| {
                            JavaLoweringError::Invalid("too many cleanup regions".into())
                        })?);
                    self.cleanups.push(CleanupRegion {
                        id: region,
                        body: CleanupBody::OpaqueResource {
                            statement: node,
                            value: resource.2,
                        },
                        outer_scope: resource_scope,
                    });
                    resource_scope = builder
                        .push_scope(Some(resource_scope), ScopeBinding::Cleanup { region })?;
                    initializer_entry = initialized;
                }
                let resource_normal_route = builder.normal_cleanup_completion_until(
                    resource_scope,
                    try_scope,
                    after_resource,
                )?;
                (
                    resource_boundary,
                    resource_scope,
                    Some(resource_normal_route),
                )
            }
        } else {
            (entry, try_scope, None)
        };

        if let Some(route) = resource_normal_route.as_ref().or(normal_route.as_ref()) {
            let body_exit = self.point(builder, body, Vec::new())?;
            self.route(builder, body_exit, route, stack)?;
            stack.push(Work::Statement {
                node: body,
                entry: body_entry,
                next: EdgeTarget::normal(body_exit),
                scope: body_scope,
            });
        } else {
            stack.push(Work::Statement {
                node: body,
                entry: body_entry,
                next,
                scope: body_scope,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn synchronized_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let lock = named_children(node)
            .into_iter()
            .find(|child| child.kind() == "parenthesized_expression")
            .ok_or_else(|| missing_field(node, "lock"))?;
        let body = required_field(node, "body")?;
        let monitor = self.point(builder, node, Vec::new())?;
        let body_entry = self.point(builder, body, Vec::new())?;
        let region = CleanupRegionId::new(
            u32::try_from(self.cleanups.len())
                .map_err(|_| JavaLoweringError::Invalid("too many cleanup regions".into()))?,
        );
        self.cleanups.push(CleanupRegion {
            id: region,
            body: CleanupBody::OpaqueMonitor(node),
            outer_scope: scope,
        });
        let synchronized_scope =
            builder.push_scope(Some(scope), ScopeBinding::Cleanup { region })?;
        self.add_gap(
            builder,
            monitor,
            SemanticGapSubject::Point,
            SemanticCapability::CleanupControlFlow,
            SemanticGapKind::Unsupported,
            "monitor ownership and reentrancy effects are represented only as opaque boundaries",
        )?;
        self.add_gap(
            builder,
            monitor,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            "implicit monitor acquisition exceptions are not yet lowered",
        )?;
        self.edge(builder, monitor, EdgeTarget::normal(body_entry))?;
        let cleanup_destination = self.session.cleanup_next_target(builder, node, next)?.point;
        let body_exit = self.point(builder, body, Vec::new())?;
        let normal_route = builder.normal_cleanup_completion(region, cleanup_destination)?;
        self.route(builder, body_exit, &normal_route, stack)?;
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::normal(body_exit),
            scope: synchronized_scope,
        });
        stack.push(Work::Expression {
            node: lock,
            entry,
            next: EdgeTarget::normal(monitor),
            scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn call_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let invoke = self.source_point(builder, node, Vec::new())?;
        let normal = self.point(builder, node, Vec::new())?;
        let exceptional = self.point(builder, node, Vec::new())?;
        // Keep transient callable/exception values anchored to the callable
        // spelling. The whole call expression denotes `result`; giving all
        // three values the whole-expression span makes source-level
        // points-to queries observe internal call scaffolding as if it were
        // the expression value.
        let callable_anchor = node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("type"))
            .or_else(|| first_named_child(node))
            .unwrap_or(node);
        let callee = self.source_value(builder, callable_anchor, SemanticValueKind::Callable)?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let thrown = self.source_value(builder, callable_anchor, SemanticValueKind::Exception)?;
        // Only a method invocation dispatches on a receiver. A constructor
        // call never does: the qualifier of `outer.new Inner()` or of
        // `outer.super(...)` names the enclosing instance, which the JVM
        // passes as the constructor's hidden leading parameter, so it lowers
        // as the call's implicit first argument below. Lowering it as a bound
        // receiver instead contradicts the callable IR contract, which
        // accepts `bound_receiver` only on a `BoundMethod` callable, and
        // refused the whole file's materialization (#1910).
        let receiver_node = (node.kind() == "method_invocation")
            .then(|| node.child_by_field_name("object"))
            .flatten();
        let enclosing_instance_node = match node.kind() {
            "explicit_constructor_invocation" => node.child_by_field_name("object"),
            "object_creation_expression" => object_creation_qualifier(node),
            _ => None,
        };
        let receiver = receiver_node
            .map(|receiver_node| {
                self.expression_value(builder, receiver_node, expression_value_kind(receiver_node))
            })
            .transpose()?;
        let enclosing_instance = enclosing_instance_node
            .map(|qualifier| {
                self.expression_value(builder, qualifier, expression_value_kind(qualifier))
            })
            .transpose()?;
        let callable_kind = match node.kind() {
            "object_creation_expression" | "explicit_constructor_invocation" | "enum_constant" => {
                CallableReferenceKind::Constructor
            }
            "method_invocation" if receiver.is_some() => CallableReferenceKind::BoundMethod,
            "method_invocation" => CallableReferenceKind::UnboundMethod,
            _ => CallableReferenceKind::Function,
        };
        let resolution = CallableTargetResolution::Unknown;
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

        let arguments = node
            .child_by_field_name("arguments")
            .map(named_children)
            .unwrap_or_default();
        // The call target is always `Unknown` here, so the call carries the
        // whole-program-dispatch gap pair emitted below; the claims that rely
        // on it (a type-name receiver, `new`) are sound only with that gap.
        assert!(matches!(resolution, CallableTargetResolution::Unknown));
        if node.kind() == "method_invocation" && invocation_has_covered_context(node) {
            self.deferred_invocation_points.push((node, invoke));
        }
        if node.kind() == "method_invocation" {
            // Claim only call syntax here. Receiver and arguments must earn
            // their own claims when their evaluation is actually lowered.
            self.session
                .footprint_register(node, BoundaryDisposition::Lowered);
            if let Some(name) = node.child_by_field_name("name") {
                self.session
                    .footprint_consume_subtree(name, BranchClass::Identifier);
            }
            if let Some(receiver) = receiver_node
                && receiver.kind() == "identifier"
                && self.receiver_names_initialization_free_type(receiver)
            {
                self.session
                    .footprint_consume_subtree(receiver, BranchClass::Identifier);
            }
            if let Some(arguments) = node.child_by_field_name("arguments") {
                self.session
                    .footprint_register(arguments, BoundaryDisposition::Lowered);
            }
        }
        if node.kind() == "object_creation_expression"
            && let Some(type_node) = node.child_by_field_name("type")
            && type_node.kind() == "type_identifier"
            && node.child_by_field_name("type_arguments").is_none()
            && !has_child_kind(node, "class_body")
            && enclosing_instance_node.is_none()
            && node_text(self.prepared.source(), type_node)
                .is_some_and(|name| self.type_name_initialization_is_covered(name, node))
        {
            self.session
                .footprint_register(node, BoundaryDisposition::Lowered);
            self.session
                .footprint_consume_subtree(type_node, BranchClass::Type);
            if let Some(arguments) = node.child_by_field_name("arguments") {
                self.session
                    .footprint_register(arguments, BoundaryDisposition::Lowered);
            }
        }
        let mut argument_values =
            Vec::with_capacity(arguments.len() + usize::from(enclosing_instance.is_some()));
        argument_values.extend(
            enclosing_instance
                .map(|value| SemanticCallArgument::direct(value, ArgumentDomain::Positional)),
        );
        for argument in &arguments {
            let value =
                self.expression_value(builder, *argument, expression_value_kind(*argument))?;
            argument_values.push(SemanticCallArgument::direct(
                value,
                ArgumentDomain::Positional,
            ));
        }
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
        // #2571: if this call's receiver names a lexical binding this
        // procedure tracks (a local variable, a formal parameter, or
        // `this`), carry whatever the call's own receiver value holds after
        // the call back into that binding, so a later read of the same
        // binding observes what a mutating call (for example
        // `java.util.HashMap.put`, whose shipped summary chains a tainted
        // argument onto its own `receiver -> receiver` transfer) did to it.
        // See `emit_receiver_write_back`'s own doc comment for the full
        // rationale, including why this is additive rather than a kill and
        // why a reassignment of the binding between two calls still
        // separates their carriers regardless.
        if let (Some(receiver_node), Some(receiver_value)) = (receiver_node, receiver) {
            self.emit_receiver_write_back(builder, receiver_node, normal, receiver_value)?;
            // #2573: the field analogue of the write-back above, for a
            // receiver that is an implicit `this.field` access rather than a
            // lexical binding. See `emit_implicit_field_receiver_write_back`'s
            // own doc comment for the full rationale.
            self.emit_implicit_field_receiver_write_back(
                builder,
                receiver_node,
                normal,
                receiver_value,
            )?;
        }
        if node.kind() == "object_creation_expression" {
            self.session
                .add_allocation(builder, normal, result, AllocationKind::Object)?;
        }
        let class_body = match node.kind() {
            "object_creation_expression" => named_children(node)
                .into_iter()
                .find(|child| child.kind() == "class_body"),
            "enum_constant" => node.child_by_field_name("body"),
            _ => None,
        };
        if class_body.is_some_and(|body| {
            named_children(body)
                .into_iter()
                .any(|member| initializer_fragment_count(member, false) > 0)
        }) {
            self.add_gap(
                builder,
                normal,
                SemanticGapSubject::Procedure,
                SemanticCapability::LocalFlow,
                SemanticGapKind::Unsupported,
                "class body instance initializers are not lowered at construction",
            )?;
            self.add_gap(
                builder,
                normal,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "class body instance initializer calls are not represented as call sites",
            )?;
        }
        self.edge(builder, invoke, EdgeTarget::normal(normal))?;
        self.edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;
        self.edge(builder, normal, next)?;
        // The call's thrown value binds a catch parameter that handles it,
        // like any other throw.
        self.abrupt_throw(builder, exceptional, scope, thrown, stack)?;
        self.session.add_callable_resolution_gaps_with_dispatch(
            builder,
            invoke,
            callee,
            call_site,
            &resolution,
            self.call_dispatch(node),
            "callable target requires whole-program dispatch refinement",
            "call target requires whole-program dispatch refinement",
        )?;

        // Java evaluates the receiver or the enclosing-instance qualifier
        // before the argument list.
        let mut evaluations = Vec::with_capacity(
            arguments.len()
                + usize::from(receiver_node.is_some())
                + usize::from(enclosing_instance_node.is_some()),
        );
        evaluations.extend(receiver_node);
        evaluations.extend(enclosing_instance_node);
        evaluations.extend(arguments);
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
    ) -> Result<(), JavaLoweringError> {
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        if node.kind() == "lambda_expression" {
            self.record_source_point(builder, node, entry)?;
        }
        let target = self.procedure_targets.get(&node.id()).cloned();
        let resolution = target
            .as_ref()
            .map(|target| CallableTargetResolution::Proven(CallableTarget::Local(target.id)))
            .unwrap_or(CallableTargetResolution::Unknown);
        let metadata = self.metadata(entry)?;
        let kind = if node.kind() == "lambda_expression" {
            CallableReferenceKind::Lambda
        } else {
            CallableReferenceKind::UnboundMethod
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
        let callable = CallableValue {
            kind,
            targets: resolution.clone(),
            target_evidence: metadata.evidence,
            bound_receiver: None,
            environment,
        };
        let effect = if node.kind() == "lambda_expression" {
            SemanticEffect::CallableCreation { result, callable }
        } else {
            SemanticEffect::CallableReference { result, callable }
        };
        self.append_effect(builder, entry, effect)?;
        if node.kind() == "lambda_expression"
            && target
                .as_ref()
                .is_none_or(|target| target.captures_incomplete)
        {
            self.add_gap(
                builder,
                entry,
                SemanticGapSubject::Procedure,
                SemanticCapability::Captures,
                SemanticGapKind::Unsupported,
                "lambda capture inventory includes an unsupported binding or enclosing-class boundary",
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
                let name = node_text(self.prepared.source(), capture.binding.name)
                    .expect("inventoried capture has a source name");
                let source = self
                    .local_declaration_value(name, capture.binding.name.start_byte())
                    .or_else(|| self.parameters.get(name).copied())
                    .expect("inventoried capture has an exact parent binding");
                let destination =
                    java_capture_destination(target.receiver_capture_destination.is_some(), index)?;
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

    fn method_reference(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let reference = self.point(builder, node, Vec::new())?;
        let constructor_reference = has_child_kind(node, "new");
        let qualifier = (!constructor_reference)
            .then(|| method_reference_qualifier(node))
            .flatten();
        let type_qualifier =
            qualifier.is_some_and(|qualifier| self.method_reference_name_is_type(qualifier));
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        let receiver = qualifier
            .filter(|_| !type_qualifier)
            .map(|qualifier| {
                self.expression_value(builder, qualifier, expression_value_kind(qualifier))
            })
            .transpose()?;
        let metadata = self.metadata(reference)?;
        self.append_effect(
            builder,
            reference,
            SemanticEffect::CallableReference {
                result,
                callable: CallableValue {
                    kind: if constructor_reference {
                        CallableReferenceKind::Constructor
                    } else if receiver.is_some() {
                        CallableReferenceKind::BoundMethod
                    } else {
                        CallableReferenceKind::UnboundMethod
                    },
                    targets: CallableTargetResolution::Unknown,
                    target_evidence: metadata.evidence,
                    bound_receiver: receiver,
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
            "method-reference target and receiver binding require dispatch refinement",
        )?;
        self.edge(builder, reference, next)?;
        // JLS 15.13.3 checks a bound receiver when the reference is created.
        // This is the same implicit throw as a field access on a null receiver.
        // `this` and `Outer.this` are non-null; type syntax has no receiver, and `super` has no
        // named qualifier in tree-sitter-java's method_reference production.
        if receiver.is_some()
            && qualifier.is_some_and(|qualifier| {
                qualifier.kind() != "this" && !is_qualified_this(qualifier)
            })
        {
            self.implicit_abort_edge(builder, node, reference, scope, None, stack)?;
        }

        if let Some(qualifier) = qualifier.filter(|_| !type_qualifier) {
            stack.push(Work::Expression {
                node: qualifier,
                entry,
                next: EdgeTarget::normal(reference),
                scope,
            });
        } else {
            self.edge(builder, entry, EdgeTarget::normal(reference))?;
        }
        Ok(())
    }

    /// A name before `::` is a type only after every file-local source of a
    /// variable binding has been ruled out. Inherited fields and static imports
    /// are deliberately treated as possible variables when they are unknown.
    pub(super) fn method_reference_name_is_type(&self, qualifier: Node<'tree>) -> bool {
        // A qualified name can end in a static field (System.out::println).
        if qualifier.kind() != "identifier" {
            return false;
        }
        let Some(name) = node_text(self.prepared.source(), qualifier) else {
            return false;
        };

        let mut ancestor = qualifier.parent();
        while let Some(node) = ancestor {
            if node.kind() == "lambda_expression"
                && node
                    .child_by_field_name("parameters")
                    .is_some_and(|parameters| {
                        parameters.kind() == "identifier"
                            && node_text(self.prepared.source(), parameters) == Some(name)
                    })
            {
                return false;
            }
            // Scan the containing type-body member, regardless of its kind.
            // Field initializers and instance initializer blocks can bind names too.
            if node.parent().is_some_and(|parent| {
                matches!(
                    parent.kind(),
                    "class_body"
                        | "interface_body"
                        | "enum_body"
                        | "enum_body_declarations"
                        | "record_body"
                        | "annotation_type_body"
                )
            }) {
                let mut scan = vec![node];
                while let Some(candidate) = scan.pop() {
                    let binder = candidate
                        .child_by_field_name("name")
                        .filter(|_| {
                            matches!(
                                candidate.kind(),
                                "variable_declarator"
                                    | "formal_parameter"
                                    | "catch_formal_parameter"
                                    | "enhanced_for_statement"
                                    | "resource"
                            )
                        })
                        .or_else(|| {
                            brokk_bifrost_jvm::java::structural::java_pattern_binding_name(
                                candidate,
                            )
                        });
                    if binder.and_then(|binder| node_text(self.prepared.source(), binder))
                        == Some(name)
                    {
                        return false;
                    }
                    // Inferred lambda parameters and spread parameters have
                    // identifier children rather than a `name` field.
                    if matches!(candidate.kind(), "inferred_parameters" | "spread_parameter")
                        && named_children(candidate).into_iter().any(|child| {
                            child.kind() == "identifier"
                                && node_text(self.prepared.source(), child) == Some(name)
                        })
                    {
                        return false;
                    }
                    scan.extend(named_children(candidate));
                }
            }
            if matches!(node.kind(), "object_creation_expression" | "enum_constant")
                && has_child_kind(node, "class_body")
            {
                return false;
            }
            if matches!(
                node.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "enum_declaration"
                    | "record_declaration"
                    | "annotation_type_declaration"
            ) {
                if node.child_by_field_name("superclass").is_some()
                    || node.child_by_field_name("interfaces").is_some()
                    || has_child_kind(node, "extends_interfaces")
                    || self
                        .field_declaration_anchors
                        .contains_key(&(node.id(), name.into()))
                {
                    return false;
                }
                if node.kind() == "record_declaration"
                    && node
                        .child_by_field_name("parameters")
                        .is_some_and(|parameters| {
                            named_children(parameters).into_iter().any(|parameter| {
                                parameter.child_by_field_name("name").and_then(|name_node| {
                                    node_text(self.prepared.source(), name_node)
                                }) == Some(name)
                            })
                        })
                {
                    return false;
                }
                if node.kind() == "enum_declaration"
                    && node.child_by_field_name("body").is_some_and(|body| {
                        named_children(body).into_iter().any(|constant| {
                            constant.kind() == "enum_constant"
                                && constant.child_by_field_name("name").and_then(|name_node| {
                                    node_text(self.prepared.source(), name_node)
                                }) == Some(name)
                        })
                    })
                {
                    return false;
                }
            }
            ancestor = node.parent();
        }
        named_children(self.prepared.tree().root_node())
            .into_iter()
            .filter(|node| node.kind() == "import_declaration" && has_child_kind(*node, "static"))
            .all(|import| {
                if has_child_kind(import, "asterisk") {
                    return false;
                }
                let Some(path) = named_children(import).into_iter().next() else {
                    return false;
                };
                let member = path.child_by_field_name("name").unwrap_or(path);
                node_text(self.prepared.source(), member) != Some(name)
            })
    }

    /// Lower the abort edge of a runtime operation that can fault implicitly:
    /// a null dereference, an out-of-bounds index, a bad cast, a negative
    /// array length, or a division by zero.
    ///
    /// The edge leaves `operation`, the point that carries the operation's own
    /// effect, so every value the operands established is already live on the
    /// abort path. `route` then threads the abort through the enclosing
    /// cleanup regions to the handler dispatcher, or to the exceptional exit
    /// when this procedure has no handler for it. This is the same shape
    /// `call_expression` uses for the exceptional continuation of a call.
    ///
    /// The implicitly thrown exception is a fresh object. `carried` names the
    /// program value the JVM embeds in it, which is the offending index of an
    /// `ArrayIndexOutOfBoundsException`; the other faults report only source
    /// text or type names, so they carry nothing.
    ///
    /// Effects are appended only when the destination binds the exception to a
    /// catch parameter. An abort that can only unwind must leave the abort
    /// point empty, because `abort_paths_run_user_code` discharges the
    /// implicit-exception gaps that the remaining emitters still raise exactly
    /// when no abort path runs user code.
    fn implicit_abort_edge(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        scope: ScopeFrameId,
        carried: Option<ValueId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, JavaLoweringError> {
        let Some((route, abort)) = self.session.implicit_abort_edge(
            builder,
            node,
            operation,
            scope,
            carried,
            |route| {
                self.catch_binders
                    .get(&route.destination().target())
                    .copied()
            },
        )?
        else {
            return Err(JavaLoweringError::Invalid(
                "implicit abort has no matching structured continuation".into(),
            ));
        };
        self.route(builder, abort, &route, stack)?;
        Ok(abort)
    }

    fn unhandled_control_syntax(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
    ) -> Result<(), JavaLoweringError> {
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

    fn schedule_statements(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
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
            |_, node, entry, next, scope| Work::Statement {
                node,
                entry,
                next,
                scope,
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
    ) -> Result<(), JavaLoweringError> {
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
    ) -> Result<(), JavaLoweringError> {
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
                return Ok(());
            }
            return Err(JavaLoweringError::Invalid(format!(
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
    ) -> Result<(), JavaLoweringError> {
        let Some(route) = builder
            .resolve_completion(scope, &CompletionRequest::new(CompletionKind::Throw, None))?
        else {
            return Err(JavaLoweringError::Invalid(
                "throw completion has no matching structured continuation".into(),
            ));
        };
        if let Some(target) = self
            .catch_binders
            .get(&route.destination().target())
            .copied()
        {
            self.bind_catch_parameter(builder, from, target, value)?;
        }
        self.route(builder, from, &route, stack)
    }

    /// Assign the thrown value to the catch parameter on one path into its
    /// handler. Like a local initializer, this is both the binding's
    /// establishment and its value flow, so the parameter is initialized in
    /// the catch body on every path that binds it.
    fn bind_catch_parameter(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        binder: ValueId,
        thrown: ValueId,
    ) -> Result<(), JavaLoweringError> {
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target: binder,
                value: thrown,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source: thrown,
                target: binder,
            },
        )
    }

    fn route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        route: &CompletionRoute,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let mut plan = CleanupRoutePlanner::new(route);
        while let Some(step) = plan.next(
            builder,
            &mut self.session,
            &self.cleanups,
            |region| region.id,
            |region| region.body.source_node(),
        )? {
            match step.region.body {
                CleanupBody::Statement(body) => {
                    let statement_next =
                        self.session.cleanup_next_target(builder, body, step.next)?;
                    stack.push(Work::Statement {
                        node: body,
                        entry: step.entry,
                        next: statement_next,
                        scope: step.region.outer_scope,
                    });
                }
                CleanupBody::OpaqueResource { statement, value } => {
                    self.lower_implicit_resource_close(builder, statement, value, step, stack)?;
                }
                CleanupBody::OpaqueMonitor(_) => {
                    self.add_gap(
                            builder,
                            step.entry,
                            SemanticGapSubject::Point,
                            SemanticCapability::CleanupControlFlow,
                            SemanticGapKind::Unsupported,
                            "monitor release effects are represented only as an opaque cleanup boundary",
                        )?;
                    self.add_gap(
                        builder,
                        step.entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::ExceptionalControlFlow,
                        SemanticGapKind::Unsupported,
                        "monitor release failure behavior is not yet represented",
                    )?;
                    self.edge(builder, step.entry, step.next)?;
                }
            }
        }
        self.edge(builder, from, plan.target())
    }

    /// Lower the implicit close of one try-with-resources resource.
    ///
    /// Each resource owns a cleanup region nested inside the regions of the
    /// resources declared before it, so a route out of the guarded body runs
    /// these closes in reverse declaration order, on both the normal and the
    /// exceptional continuation, and a later initializer's failure runs only
    /// the closes of the resources already initialized. The release is a real
    /// close operation on the resource value the construct acquired, so the
    /// typestate engine binds it to the tracked subject identity instead of to
    /// the spelled resource variable.
    ///
    /// The cleanup point is anchored at the try statement, which is the source
    /// fact the resource-lifecycle selector names for the construct, while the
    /// specialized close call site receives its own occurrence-aware exact
    /// mapping on the individual resource for dispatch and call-site identity,
    /// and publishes the close operation's own normal and exceptional
    /// continuations. A close that throws still released its resource, so its
    /// exception propagates from the region's outer scope, which runs the
    /// closes of the earlier resources: an earlier failure cannot skip a later
    /// release, and this region never runs twice.
    fn lower_implicit_resource_close(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        statement: Node<'tree>,
        value_node: Node<'tree>,
        step: CleanupSpecialization<CleanupRegion<'tree>>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), JavaLoweringError> {
        let invoke = step.entry;
        // The cleanup point remains anchored to the try statement for
        // ResourceRelease selectors. Dispatch needs the individual resource,
        // and each route's specialization needs its own occurrence-aware
        // call-site locator.
        let resource = value_node
            .parent()
            .filter(|parent| {
                parent.kind() == "resource" && parent.child_by_field_name("type").is_some()
            })
            .unwrap_or(value_node);
        assert!(
            !matches!(
                resource.kind(),
                "method_invocation" | "object_creation_expression"
            ),
            "an implicit close anchor must not alias its initializer call"
        );
        let call_metadata = self.mapping(builder, resource)?;
        let normal = self.point(builder, statement, Vec::new())?;
        let exceptional = self.point(builder, statement, Vec::new())?;
        let receiver =
            self.expression_value(builder, value_node, expression_value_kind(value_node))?;
        let callee = self.source_value(builder, value_node, SemanticValueKind::Callable)?;
        let thrown = self.source_value(builder, value_node, SemanticValueKind::Exception)?;
        let metadata = self.metadata(invoke)?;
        self.append_effect(
            builder,
            invoke,
            SemanticEffect::CallableReference {
                result: callee,
                callable: CallableValue {
                    kind: CallableReferenceKind::BoundMethod,
                    targets: CallableTargetResolution::Unknown,
                    target_evidence: metadata.evidence,
                    bound_receiver: Some(receiver),
                    environment: None,
                },
            },
        )?;
        let call_site = self.session.add_call_site_at_mapping(
            builder,
            CallSiteScaffold {
                point: invoke,
                callee,
                receiver: Some(receiver),
                member_selection: Some(Box::new(DeferredMemberSelection {
                    member: "close".into(),
                    receiver_place: None,
                    receiver_pointer_depth: None,
                })),
                arguments: Box::new([]),
                normal_results: Box::new([]),
                result: None,
                thrown: Some(thrown),
                declared_targets: CallableTargetResolution::Unknown,
                normal_continuation: normal,
                exceptional_continuation: exceptional,
            },
            call_metadata,
        )?;
        self.resolution_gaps(
            builder,
            invoke,
            callee,
            call_site,
            &CallableTargetResolution::Unknown,
        )?;
        self.edge(builder, invoke, EdgeTarget::normal(normal))?;
        self.edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;
        self.edge(builder, normal, step.next)?;
        self.abrupt(
            builder,
            exceptional,
            step.region.outer_scope,
            CompletionKind::Throw,
            None,
            stack,
        )
    }

    fn edge(
        &self,
        builder: &mut ProcedureCfgBuilder,
        source_point: ProgramPointId,
        target: EdgeTarget,
    ) -> Result<(), JavaLoweringError> {
        self.session
            .add_edge(builder, source_point, target.point, target.kind)
    }
}

/// The exact offset that adds (or, when `subtract`, removes) an integer
/// literal's value.
fn literal_offset(constant: i64, subtract: bool) -> SignedIntegerMagnitude {
    let offset = if subtract {
        -i128::from(constant)
    } else {
        i128::from(constant)
    };
    SignedIntegerMagnitude::from_i128(offset)
}

/// The resource value expressions of a try-with-resources statement, in
/// declaration order.
///
/// A resource is a `variable_declarator` (or a bare access expression naming
/// an existing resource), so its value is the declarator's `value` field, or,
/// for the access form, its own expression. The lowering opens one nested
/// cleanup region per resource in this order, so the routes out of the
/// statement close the resources in reverse declaration order.
fn try_with_resources_values(node: Node<'_>) -> Vec<Node<'_>> {
    assert_eq!(
        node.kind(),
        "try_with_resources_statement",
        "only a try-with-resources statement declares a resource specification"
    );
    node.child_by_field_name("resources")
        .map(named_children)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|resource| {
            resource
                .child_by_field_name("value")
                .or_else(|| first_runtime_named_child(resource))
        })
        .collect()
}

/// Whether `statement`, the last statement of a switch-expression rule block
/// or statement group, completes abruptly whenever control reaches it. A rule
/// block or last group that can complete normally is a compile-time error
/// (JLS 15.28.1), so such a statement means the fall-off-the-end path has no
/// predecessor.
///
/// The answer is `true` only when every path ends in `yield` or `throw`, so
/// the walk follows a block's last statement, both branches of an `if` with an
/// `else`, and the body and every `catch` of a `try`. A `finally` that itself
/// cannot complete normally is not credited. Anything else stays unproven.
fn ends_in_yield_or_throw(statement: Option<Node<'_>>) -> bool {
    let Some(statement) = statement else {
        return false;
    };
    let mut pending = vec![statement];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "yield_statement" | "throw_statement" => {}
            "block" => match named_children(node).last() {
                Some(last) => pending.push(*last),
                None => return false,
            },
            "if_statement" => {
                let (Some(consequence), Some(alternative)) = (
                    node.child_by_field_name("consequence"),
                    node.child_by_field_name("alternative"),
                ) else {
                    return false;
                };
                pending.push(consequence);
                pending.push(alternative);
            }
            "try_statement" | "try_with_resources_statement" => {
                let Some(body) = node.child_by_field_name("body") else {
                    return false;
                };
                pending.push(body);
                pending.extend(
                    named_children(node)
                        .into_iter()
                        .filter(|child| child.kind() == "catch_clause")
                        .filter_map(|catch| catch.child_by_field_name("body")),
                );
            }
            "synchronized_statement" => match node.child_by_field_name("body") {
                Some(body) => pending.push(body),
                None => return false,
            },
            _ => return false,
        }
    }
    true
}
use brokk_bifrost_semantic::analyzer::semantic::{CallControlDisposition, CallControlKind};
use brokk_bifrost_semantic::analyzer::semantic::{FootprintExclusion, FootprintRefusal};

// Generic and annotated types remain refused until their transforms are audited.
fn java_footprint_type(node: Node<'_>) -> bool {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if !matches!(
            node.kind(),
            "void_type"
                | "integral_type"
                | "floating_point_type"
                | "boolean_type"
                | "type_identifier"
                | "scoped_type_identifier"
                | "array_type"
                | "dimensions"
        ) {
            return false;
        }
        pending.extend(named_children(node));
    }
    true
}

/// Per-procedure annotation proof. Eligible modifier descendants are indexed
/// once so footprint classification does not repeatedly walk their ancestors.
#[derive(Default)]
pub(super) struct JavaModifierCoverage {
    eligibility: std::cell::RefCell<HashMap<usize, bool>>,
    annotation_nodes: std::cell::RefCell<HashSet<usize>>,
}

impl JavaModifierCoverage {
    fn claimable(&self, node: Node<'_>, source: &str, shadows: &HashSet<Box<str>>) -> bool {
        if let Some(result) = self.eligibility.borrow().get(&node.id()).copied() {
            return result;
        }
        let annotations = named_children(node);
        let mut eligible = annotations.iter().all(|annotation| {
            matches!(annotation.kind(), "marker_annotation" | "annotation")
                && annotation
                    .child_by_field_name("name")
                    .is_some_and(|name| java_audited_annotation_name(name, source, shadows))
        });
        let mut pending = annotations;
        let mut descendants = Vec::new();
        while eligible && let Some(child) = pending.pop() {
            #[cfg(test)]
            ANNOTATION_PROOF_WORK.with(|count| count.set(count.get() + 1));
            if !matches!(
                child.kind(),
                "marker_annotation"
                    | "annotation"
                    | "annotation_argument_list"
                    | "element_value_pair"
                    | "element_value_array_initializer"
                    | "identifier"
                    | "scoped_identifier"
                    | "field_access"
                    | "decimal_integer_literal"
                    | "hex_integer_literal"
                    | "octal_integer_literal"
                    | "binary_integer_literal"
                    | "decimal_floating_point_literal"
                    | "hex_floating_point_literal"
                    | "character_literal"
                    | "string_literal"
                    | "string_fragment"
                    | "escape_sequence"
                    | "true"
                    | "false"
            ) {
                eligible = false;
                break;
            }
            if child.kind() == "field_access"
                && child.child_by_field_name("object").is_none_or(|object| {
                    !matches!(
                        object.kind(),
                        "identifier" | "scoped_identifier" | "field_access"
                    )
                })
            {
                eligible = false;
                break;
            }
            // Nested annotations could run a processor; only the declaration's
            // already-audited annotations can head this traversal.
            if matches!(child.kind(), "annotation" | "marker_annotation")
                && child.parent().is_none_or(|parent| parent.id() != node.id())
            {
                eligible = false;
                break;
            }
            descendants.push(child.id());
            pending.extend(named_children(child));
        }
        if eligible {
            self.annotation_nodes.borrow_mut().extend(descendants);
        }
        self.eligibility.borrow_mut().insert(node.id(), eligible);
        eligible
    }
}

fn java_audited_annotation_name(node: Node<'_>, source: &str, shadows: &HashSet<Box<str>>) -> bool {
    let is_audited = |name| {
        matches!(
            name,
            "Override" | "Deprecated" | "SuppressWarnings" | "SafeVarargs" | "FunctionalInterface"
        )
    };
    if node.kind() == "identifier" {
        // A transforming same-package annotation in another file could shadow
        // java.lang; we accept that non-ordinary case without cross-file lookup.
        return node_text(source, node)
            .is_some_and(|name| is_audited(name) && !shadows.contains(name));
    }
    if node.kind() != "scoped_identifier" {
        return false;
    }
    let Some(name) = node.child_by_field_name("name") else {
        return false;
    };
    let Some(scope) = node.child_by_field_name("scope") else {
        return false;
    };
    if scope.kind() != "scoped_identifier" {
        return false;
    }
    let Some(lang) = scope.child_by_field_name("name") else {
        return false;
    };
    let Some(java) = scope.child_by_field_name("scope") else {
        return false;
    };
    // A type named `java` declared or imported in this file would make the
    // qualifier name that type instead of the package.
    java.kind() == "identifier"
        && node_text(source, java) == Some("java")
        && !shadows.contains("java")
        && node_text(source, lang) == Some("lang")
        && node_text(source, name).is_some_and(is_audited)
}

pub(super) fn java_operator_result_is_data_free(node: Node<'_>) -> bool {
    match node.kind() {
        "binary_expression" => matches!(
            java_expression_operator(node),
            Some("==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||")
        ),
        "unary_expression" => java_expression_operator(node) == Some("!"),
        "instanceof_expression" => true,
        _ => false,
    }
}

fn java_expression_operator(node: Node<'_>) -> Option<&'static str> {
    node.child_by_field_name("operator")
        .map(|operator| operator.kind())
}

fn java_has_outer_negation(mut node: Node<'_>) -> bool {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = first_named_child(node) else {
            return false;
        };
        node = inner;
    }
    node.kind() == "unary_expression" && java_expression_operator(node) == Some("!")
}

fn java_inside_negation(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if parent.kind() == "parenthesized_expression" {
            node = parent;
        } else {
            return parent.kind() == "unary_expression"
                && java_expression_operator(parent) == Some("!");
        }
    }
    false
}

/// Whether this expression is the direct condition of an `if`, through
/// parentheses. Only this null-comparison shape is claimed outside `!`.
fn java_direct_if_condition(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if parent.kind() == "parenthesized_expression" {
            node = parent;
        } else {
            return parent.kind() == "if_statement"
                && parent
                    .child_by_field_name("condition")
                    .is_some_and(|condition| condition.id() == node.id());
        }
    }
    false
}

/// `a == null` or `a != null`: a reference comparison with no conversion.
fn java_null_comparison(node: Node<'_>) -> bool {
    node.child_by_field_name("operator")
        .is_some_and(|operator| matches!(operator.kind(), "==" | "!="))
        && ["left", "right"].into_iter().any(|field| {
            node.child_by_field_name(field)
                .is_some_and(|operand| operand.kind() == "null_literal")
        })
}

fn java_call_control_branch(
    node: Node<'_>,
    modifiers: &JavaModifierCoverage,
) -> (CallControlKind, CallControlDisposition) {
    use CallControlDisposition as D;
    use FootprintExclusion as E;
    use FootprintRefusal as R;
    #[cfg(test)]
    ANNOTATION_PROOF_WORK.with(|count| count.set(count.get() + 1));
    let result = match node.kind() {
        // An anonymous class declares a class and captures its environment.
        "object_creation_expression" if has_child_kind(node, "class_body") => (
            CallControlKind::InitializationConversion,
            D::Refused(R::UnclassifiedBranch),
        ),
        "method_invocation" | "object_creation_expression" => {
            (CallControlKind::ExplicitCall, D::Represented)
        }
        "unary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "!") =>
        {
            (
                CallControlKind::Syntax,
                D::AffirmativelyExcluded(E::NoInstance),
            )
        }
        "instanceof_expression" => (
            CallControlKind::Syntax,
            D::AffirmativelyExcluded(E::NoInstance),
        ),
        "binary_expression"
            if java_null_comparison(node)
                || matches!(
                    java_expression_operator(node),
                    Some("+" | "==" | "!=" | "<" | "<=" | ">" | ">=")
                ) =>
        {
            (
                CallControlKind::Syntax,
                D::AffirmativelyExcluded(E::NoInstance),
            )
        }
        "return_statement" | "throw_statement" | "if_statement" | "try_statement"
        | "catch_clause" | "finally_clause" => (CallControlKind::Control, D::Represented),
        "method_declaration" | "constructor_declaration" | "lambda_expression" => (
            CallControlKind::NestedCallable,
            D::Refused(R::UnclassifiedBranch),
        ),
        "method_reference" => (CallControlKind::Callback, D::Refused(R::UnclassifiedBranch)),
        "field_access"
            if node
                .child_by_field_name("object")
                .is_some_and(|object| object.kind() == "this") =>
        {
            (CallControlKind::ImplicitAccess, D::Represented)
        }
        "field_access" | "array_access" => (
            CallControlKind::ImplicitAccess,
            D::Refused(R::UnclassifiedBranch),
        ),
        "static_initializer" => (
            CallControlKind::InitializationConversion,
            D::Refused(R::UnclassifiedBranch),
        ),
        "integral_type"
        | "floating_point_type"
        | "boolean_type"
        | "array_type"
        | "dimensions"
        | "scoped_type_identifier"
        | "throws"
        | "local_variable_declaration"
        | "variable_declarator"
        | "assignment_expression"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal"
        | "decimal_floating_point_literal"
        | "hex_floating_point_literal"
        | "character_literal"
        | "true"
        | "false"
        | "null_literal"
        | "string_fragment"
        | "escape_sequence"
        | "this"
        | "identifier"
        | "type_identifier"
        | "modifiers"
        | "formal_parameter"
        | "argument_list"
        | "formal_parameters"
        | "void_type"
        | "block"
        | "constructor_body"
        | "parenthesized_expression"
        | "expression_statement"
        | "decimal_integer_literal"
        | "string_literal" => (
            CallControlKind::Syntax,
            D::AffirmativelyExcluded(E::NoInstance),
        ),
        _ => (CallControlKind::Syntax, D::Refused(R::UnclassifiedBranch)),
    };
    if matches!(result.1, D::Refused(_)) && modifiers.annotation_nodes.borrow().contains(&node.id())
    {
        // Valid annotation metadata has no runtime effect in this procedure.
        return (
            CallControlKind::Syntax,
            D::AffirmativelyExcluded(E::NoInstance),
        );
    }
    result
}

#[cfg(test)]
mod java_call_control_tests {
    use super::*;

    #[test]
    fn implicit_call_construct_cannot_be_silently_excluded() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse("class A { static { f(); } }", None).unwrap();
        let mut stack = vec![tree.root_node()];
        let mut found = false;
        while let Some(node) = stack.pop() {
            if node.kind() == "static_initializer" {
                found = true;
                assert!(!matches!(
                    java_call_control_branch(node, &JavaModifierCoverage::default()).1,
                    CallControlDisposition::AffirmativelyExcluded(_)
                ));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert!(found, "grammar construct was not found");
    }
}
