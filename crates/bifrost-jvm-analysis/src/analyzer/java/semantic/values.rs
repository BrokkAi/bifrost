use brokk_bifrost_analysis::analyzer::java_integral_parameter::JavaScalarType;

use crate::analyzer::java::semantic::syntax::*;

use crate::analyzer::java::semantic::*;
use crate::analyzer::jvm::field_identity::field_member_locator;

const JAVA_BOOLEAN_OPERATOR_RESULT: &str = "java.boolean_operator_result";

/// Whether a local or formal parameter declaration structurally declares an
/// array value. Java permits dimensions either in the type (`int[] values`)
/// or after the declarator (`int values[]`); a spread parameter is an array in
/// the callee even though its type child names only the component type.
fn java_binding_declares_array(node: Node<'_>) -> bool {
    if node.kind() == "spread_parameter" || node.child_by_field_name("dimensions").is_some() {
        return true;
    }
    node.child_by_field_name("type")
        .or_else(|| {
            node.parent()
                .and_then(|declaration| declaration.child_by_field_name("type"))
        })
        .is_some_and(crate::analyzer::java::java_type_syntax_is_array)
}

/// A resolved, unambiguous field declaration: its own name's source anchor,
/// and whether it is `static` (or an interface `constant_declaration`,
/// always implicitly `static final`). The `is_static` flag is what
/// [`LoweringContext::implicit_instance_field_locator`] (#2573) uses to
/// refuse a `static` field: a bare identifier naming one is not `this`-scoped
/// (it names one shared, class-wide slot, not a per-instance one).
/// Static accesses use `static_field_locator` instead.
#[derive(Clone, Copy)]
pub(in crate::analyzer::java::semantic) struct FieldDeclarationAnchor<'tree> {
    pub(in crate::analyzer::java::semantic) anchor: SourceAnchor,
    pub(in crate::analyzer::java::semantic) declaration: Node<'tree>,
    pub(in crate::analyzer::java::semantic) is_static: bool,
    pub(in crate::analyzer::java::semantic) is_array: bool,
}

pub(in crate::analyzer::java::semantic) struct JavaDeclarationInventory<'tree> {
    pub(in crate::analyzer::java::semantic) field_anchors:
        UniqueDeclarations<(usize, Box<str>), FieldDeclarationAnchor<'tree>>,
    pub(in crate::analyzer::java::semantic) type_nodes:
        HashMap<(usize, Box<str>), Option<Node<'tree>>>,
    pub(in crate::analyzer::java::semantic) type_roots: HashSet<Box<str>>,
    pub(in crate::analyzer::java::semantic) annotation_shadows: HashSet<Box<str>>,
    pub(in crate::analyzer::java::semantic) pattern_names: HashSet<Box<str>>,
    pub(in crate::analyzer::java::semantic) method_nodes:
        HashMap<(usize, Box<str>), Option<Node<'tree>>>,
    pub(in crate::analyzer::java::semantic) has_static_import: bool,
}

// Test-only work counters: inventory builds and tree nodes visited by them, on
// the calling thread.
#[cfg(test)]
thread_local! {
    pub(in crate::analyzer::java::semantic) static INVENTORY_BUILDS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    pub(in crate::analyzer::java::semantic) static INVENTORY_NODES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Walks the whole file. Callers build it once per file: building it per
/// procedure costs procedures x file nodes.
pub(in crate::analyzer::java::semantic) fn java_declaration_inventory<'tree>(
    prepared: &'tree PreparedSyntaxTree,
) -> JavaDeclarationInventory<'tree> {
    let mut field_anchors = UniqueDeclarations::default();
    let mut pattern_names = HashSet::default();
    let mut type_roots = HashSet::default();
    let mut annotation_shadows = HashSet::default();
    let mut type_nodes = HashMap::<(usize, Box<str>), Option<Node<'tree>>>::default();
    let mut method_nodes = HashMap::<(usize, Box<str>), Option<Node<'tree>>>::default();
    let mut has_static_import = false;
    let mut stack = vec![prepared.tree().root_node()];
    #[cfg(test)]
    INVENTORY_BUILDS.with(|builds| builds.set(builds.get() + 1));
    while let Some(node) = stack.pop() {
        #[cfg(test)]
        INVENTORY_NODES.with(|nodes| nodes.set(nodes.get() + 1));
        if let Some(name) = brokk_bifrost_jvm::java::structural::java_pattern_binding_name(node)
            .and_then(|name| node_text(prepared.source(), name))
        {
            pattern_names.insert(name.into());
        }
        if matches!(
            node.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration"
        ) && let Some(name) = node
            .child_by_field_name("name")
            .and_then(|name| node_text(prepared.source(), name))
        {
            type_roots.insert(name.into());
            annotation_shadows.insert(name.into());
            let mut scope = node.parent().expect("named type has a declaration scope");
            if scope.kind() == "enum_body_declarations" {
                scope = scope.parent().expect("enum members have an enum body");
            }
            type_nodes
                .entry((scope.id(), name.into()))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(node));
        }
        if node.kind() == "import_declaration" {
            has_static_import |= has_child_kind(node, "static");
        }
        if node.kind() == "method_declaration"
            && let Some(owner) = node
                .parent()
                .filter(|body| body.kind() == "class_body")
                .and_then(|body| body.parent())
                .filter(|owner| owner.kind() == "class_declaration")
            && let Some(name) = node
                .child_by_field_name("name")
                .and_then(|name| node_text(prepared.source(), name))
        {
            method_nodes
                .entry((owner.id(), name.into()))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(node));
        }
        if node.kind() == "import_declaration"
            && let Some(raw) = prepared.source().get(node.byte_range())
        {
            let import = brokk_bifrost_jvm::java::imports::parse_import_info(
                node,
                prepared.source(),
                raw.to_string(),
            );
            if !import.is_wildcard
                && let Some(identifier) = import.identifier.as_deref()
            {
                // A static single-member import can import a nested annotation type too.
                annotation_shadows.insert(identifier.into());
                if brokk_bifrost_jvm::java::imports::non_static_import_path(&import).is_some() {
                    type_roots.insert(identifier.into());
                }
            }
        }
        if matches!(node.kind(), "field_declaration" | "constant_declaration") {
            // An interface `constant_declaration` is always implicitly
            // `public static final` (JLS 9.3); a `field_declaration`'s own
            // `static` modifier is what `has_modifier` checks directly.
            let is_static = node.kind() == "constant_declaration" || has_modifier(node, "static");
            for declarator in children_by_field_name(node, "declarator") {
                let is_array = java_binding_declares_array(declarator);
                let Some(name) = declarator.child_by_field_name("name") else {
                    continue;
                };
                let Some(text) = node_text(prepared.source(), name) else {
                    continue;
                };
                let Ok(anchor) = source_anchor(name, 0) else {
                    continue;
                };
                let Some(owner) = enclosing_type_node(node) else {
                    continue;
                };
                field_anchors.insert(
                    (owner.id(), text.into()),
                    FieldDeclarationAnchor {
                        anchor,
                        declaration: declarator,
                        is_static,
                        is_array,
                    },
                );
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    JavaDeclarationInventory {
        field_anchors,
        type_nodes,
        type_roots,
        annotation_shadows,
        pattern_names,
        method_nodes,
        has_static_import,
    }
}

fn enclosing_type_node(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::find_ancestor(node, |parent| {
        declaration_container_kind(parent).is_some()
    })
}

// An absent source member differs from an inherited or ambiguous member:
// only the former lets lookup continue into an enclosing type.
pub(super) enum SourceFieldLookup<'tree> {
    Found {
        owner: Node<'tree>,
        field: FieldDeclarationAnchor<'tree>,
    },
    Missing,
    Open,
}

struct SourceQualifier<'tree> {
    owner: Node<'tree>,
    is_value: bool,
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    pub(in crate::analyzer::java::semantic) fn emit_captured_receiver(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        spec: &ProcedureSpec<'tree>,
    ) -> Result<(), JavaLoweringError> {
        let Some(lexical_parent) = spec.lexical_parent.filter(|_| spec.captures_receiver) else {
            return Ok(());
        };
        let value = self.emit_value_capture_input(
            builder,
            entry,
            spec.callable,
            lexical_parent,
            RECEIVER_CAPTURE_DESTINATION,
        )?;
        self.captured_receiver = Some(value);
        Ok(())
    }

    // Java captures a value snapshot, not a mutable enclosing cell. Loading
    // the environment establishes the lambda's own binding at its entry.
    fn emit_value_capture_input(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        reference: Node<'tree>,
        lexical_parent: ProcedureId,
        expected_location: MemoryLocationId,
    ) -> Result<ValueId, JavaLoweringError> {
        let metadata = self.value_mapping(builder, reference)?;
        let incoming = self.session.add_value_with_metadata(
            builder,
            metadata,
            SemanticValueKind::Temporary,
        )?;
        let value =
            self.session
                .add_value_with_metadata(builder, metadata, SemanticValueKind::Local)?;
        let location = self.session.add_memory_location(
            builder,
            entry,
            MemoryLocationKind::Capture {
                lexical_parent,
                binding: None,
            },
        )?;
        assert_eq!(
            location, expected_location,
            "capture locations precede body memory"
        );
        self.append_effect(
            builder,
            entry,
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Capture,
                location,
                result: incoming,
            },
        )?;
        self.append_effect(
            builder,
            entry,
            SemanticEffect::Assignment {
                target: value,
                value: incoming,
            },
        )?;
        self.append_effect(
            builder,
            entry,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source: incoming,
                target: value,
            },
        )?;
        Ok(value)
    }

    pub(in crate::analyzer::java::semantic) fn emit_lexical_capture_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        spec: &ProcedureSpec<'tree>,
    ) -> Result<(), JavaLoweringError> {
        for (index, capture) in spec.captures.iter().enumerate() {
            let value = self.emit_value_capture_input(
                builder,
                entry,
                capture.reference,
                spec.lexical_parent
                    .expect("a captured binding has a lexical parent"),
                java_capture_destination(spec.captures_receiver, index)?,
            )?;
            let name = node_text(self.prepared.source(), capture.binding.name)
                .expect("inventoried capture has a source name");
            self.locals
                .entry(name.into())
                .or_default()
                .push(LocalBinding {
                    declaration_start: capture.binding.name.start_byte(),
                    visible_from: spec.body.start_byte(),
                    scope_start: spec.body.start_byte(),
                    scope_end: spec.body.end_byte(),
                    value,
                });
            if let Some(ty) = java_binding_type(capture.binding.declaration) {
                self.local_type_nodes.insert(value, ty);
                if let Some(name) = node_text(self.prepared.source(), ty) {
                    self.local_types.insert(value, name.into());
                }
            }
            if java_binding_declares_array(capture.binding.declaration) {
                self.array_values.insert(value);
            }
            if capture.binding.declaration.kind() == "catch_formal_parameter" {
                self.non_null_values.insert(value);
            }
        }
        if spec.captures_incomplete {
            self.session.footprint_class(
                FootprintClass::Capture,
                FootprintDisposition::Refused(FootprintRefusal::RelevantGap),
            );
            self.add_gap(builder, entry, SemanticGapSubject::Procedure,
                SemanticCapability::Captures, SemanticGapKind::Unsupported,
                "lambda capture inventory includes an unsupported binding or enclosing-class boundary")?;
        }
        Ok(())
    }

    pub(in crate::analyzer::java::semantic) fn emit_local_bindings(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'tree>,
    ) -> Result<(), JavaLoweringError> {
        try_walk_named_tree_preorder(body, true, |node| {
            if self.session.cancellation().is_cancelled() {
                return Err(JavaLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if is_java_nested_execution_boundary(node) {
                return Ok(WalkControl::SkipChildren);
            }
            if let Some(binding) = java_local_binding(node)
                && (brokk_bifrost_jvm::java::structural::java_pattern_binding_name(node).is_none()
                    || java_pattern_has_value(node))
                && let Some(text) = node_text(self.prepared.source(), binding.name)
            {
                let JavaLocalBindingSyntax {
                    name,
                    visible_from,
                    scope_start,
                    scope_end,
                    ..
                } = binding;
                let metadata = self.value_mapping(builder, name)?;
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Local,
                )?;
                let type_node = java_binding_type(node);
                if let Some(type_node) = type_node {
                    if let Some(type_name) = node_text(self.prepared.source(), type_node) {
                        self.local_types.insert(value, type_name.into());
                    }
                    self.local_type_nodes.insert(value, type_node);
                }
                if java_binding_declares_array(node) {
                    self.array_values.insert(value);
                }
                if node.kind() == "catch_formal_parameter" {
                    self.non_null_values.insert(value);
                }
                if node.kind() == "variable_declarator"
                    && node.child_by_field_name("value").is_some()
                    && !java_binding_declares_array(node)
                {
                    self.constant_local_candidates
                        .push((value, node, type_node));
                }
                self.locals
                    .entry(text.into())
                    .or_default()
                    .push(LocalBinding {
                        declaration_start: name.start_byte(),
                        visible_from,
                        scope_start,
                        scope_end,
                        value,
                    });
            }
            // The file inventory already holds every pattern spelling in the
            // file, so this walk over a part of the file adds none.
            debug_assert!(
                brokk_bifrost_jvm::java::structural::java_pattern_binding_name(node)
                    .and_then(|binder| node_text(self.prepared.source(), binder))
                    .is_none_or(|text| self.pattern_variable_names.contains(text)),
                "a pattern spelling in a procedure body is missing from the file inventory"
            );
            Ok(WalkControl::Continue)
        })?;
        // All bindings are indexed before this pass, so lookup works at any
        // source position. JLS 4.12.4: later writes defeat effective finality.
        // Nested procedures index and scan their own locals independently.
        try_walk_named_tree_preorder(body, true, |node| {
            if self.session.cancellation().is_cancelled() {
                return Err(JavaLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if is_java_nested_execution_boundary(node) {
                return Ok(WalkControl::SkipChildren);
            }
            if !matches!(node.kind(), "assignment_expression" | "update_expression") {
                return Ok(WalkControl::Continue);
            }
            let mut target = node
                .child_by_field_name("left")
                .or_else(|| first_named_child(node));
            while let Some(inner) = target.filter(|t| t.kind() == "parenthesized_expression") {
                target = first_named_child(inner);
            }
            if let Some(target) = target.filter(|t| t.kind() == "identifier")
                && let Some((binding, _)) = self.lexical_reference_binding(target)
            {
                self.written_bindings.insert(binding);
            }
            Ok(WalkControl::Continue)
        })?;
        self.evaluate_constant_locals();
        Ok(())
    }

    pub(in crate::analyzer::java::semantic) fn local_at(
        &self,
        name: &str,
        byte: usize,
    ) -> Option<ValueId> {
        if self.pattern_variable_names.contains(name) {
            use brokk_bifrost_analysis::analyzer::lexical_definitions::{
                LexicalBindingResolution, resolve_lexical_binding,
            };
            let resolution = resolve_lexical_binding(
                Language::Java,
                self.prepared.tree().root_node(),
                self.prepared.source(),
                byte,
                byte + name.len(),
                name,
            )?;
            let definition = match resolution {
                LexicalBindingResolution::Parameter(definition)
                | LexicalBindingResolution::OtherLocal(definition) => definition,
            };
            return self
                .locals
                .get(name)?
                .iter()
                .find(|binding| binding.declaration_start == definition.name_range.start_byte)
                .map(|binding| binding.value);
        }
        self.locals
            .get(name)?
            .iter()
            .filter(|binding| {
                binding.visible_from <= byte
                    && binding.scope_start <= byte
                    && byte < binding.scope_end
            })
            .min_by_key(|binding| binding.scope_end - binding.scope_start)
            .map(|binding| binding.value)
    }

    pub(in crate::analyzer::java::semantic) fn local_declaration_value(
        &self,
        name: &str,
        declaration_start: usize,
    ) -> Option<ValueId> {
        brokk_bifrost_analysis::analyzer::common::local_value_for_declaration(
            self.locals
                .get(name)?
                .iter()
                .map(|binding| (binding.declaration_start, binding.value)),
            declaration_start,
        )
    }

    pub(in crate::analyzer::java::semantic) fn emit_procedure_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        callable: Node<'tree>,
        procedure_kind: ProcedureKind,
        properties: ProcedureProperties,
    ) -> Result<(), JavaLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(JavaLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let slots = formal_parameter_slots_for_owner_with_nodes(
            Language::Java,
            callable,
            self.prepared.source(),
        );
        if self.session.cancellation().is_cancelled() {
            return Err(JavaLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let proven_empty = matches!(
            callable.kind(),
            "static_initializer" | "enum_constant" | "variable_declarator"
        ) || callable.kind() == "block"
            && callable
                .parent()
                .is_some_and(|parent| parent.kind() == "class_body");
        self.session.footprint_formal_slots(match &slots {
            Some(slots) => Ok(slots.len()),
            None if proven_empty => Ok(0),
            None => Err(FootprintRefusal::FormalSlotsUnavailable),
        });
        let slots = match slots {
            Some(slots) => slots,
            None if proven_empty => Vec::new(),
            None => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Procedure,
                    SemanticCapability::ParameterFlow,
                    SemanticGapKind::Unknown,
                    "Java callable formal parameter layout is unavailable",
                )?;
                Vec::new()
            }
        };
        let mut ordinal = 0_u32;
        for (slot, node) in slots {
            if self.session.cancellation().is_cancelled() {
                return Err(JavaLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            // An inferred lambda parameter is a bare binder identifier, which
            // the binding observer reads only through an assignment event;
            // formals have none, so leave it unattested.
            if node.kind() != "identifier" {
                self.record_source_point(builder, node, entry)?;
            }
            let anchor = source_anchor(node, 0).map_err(JavaLoweringError::Invalid)?;
            let metadata = self.session.add_mapping_with_ast_identity(
                builder,
                anchor,
                SourceMappingKind::Exact,
                self.structural_node_index.identity(node),
            )?;
            let parameter_name = slot.unique_name().map(Box::<str>::from);
            let passing_mode = slot.passing_mode;
            let value = if slot.receiver {
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Receiver {
                        dispatch: true,
                        mode: Default::default(),
                    },
                )?;
                self.receiver = Some(value);
                value
            } else {
                let multiplicity = formal_multiplicity(slot.variadic);
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Parameter {
                        ordinal,
                        multiplicity,
                        name: parameter_name,
                        passing_mode,
                    },
                )?;
                ordinal = ordinal.checked_add(1).ok_or_else(|| {
                    JavaLoweringError::Invalid("too many formal parameters".into())
                })?;
                if java_binding_declares_array(node) {
                    self.array_values.insert(value);
                }
                if let Some(type_node) = node.child_by_field_name("type") {
                    self.local_type_nodes.insert(value, type_node);
                }
                value
            };
            for name in slot.names {
                self.parameters.insert(name.into_boxed_str(), value);
            }
        }

        if self.receiver.is_none()
            && !properties.is_static
            && matches!(
                procedure_kind,
                ProcedureKind::Method | ProcedureKind::Constructor | ProcedureKind::Initializer
            )
        {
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
        if let Some(receiver) = self.receiver {
            self.parameters.insert("this".into(), receiver);
        }
        Ok(())
    }

    pub(in crate::analyzer::java::semantic) fn expression_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        kind: SemanticValueKind,
    ) -> Result<ValueId, JavaLoweringError> {
        if let Some(value) = self.expression_values.get(&node.id()) {
            return Ok(*value);
        }
        // A decoded string or integer literal publishes its value, so a
        // consumer can tell two constants apart (a collection key or
        // position, #10989).
        let kind = if super::control::java_operator_result_is_data_free(node) {
            SemanticValueKind::LanguageDefined(JAVA_BOOLEAN_OPERATOR_RESULT.into())
        } else if kind == SemanticValueKind::Constant {
            brokk_bifrost_jvm::java::decoded_string_literal_value(node, self.prepared.source())
                .map(|value| SemanticValueKind::ConstantString(value.into_boxed_str()))
                .or_else(|| {
                    crate::analyzer::java::semantic::numeric::java_numeric_literal(
                        self.prepared.source(),
                        node,
                    )
                    .and_then(|literal| literal.integer_kind())
                })
                .unwrap_or(kind)
        } else {
            kind
        };
        let metadata = if matches!(
            node.kind(),
            "array_access" | "assignment_expression" | "update_expression" | "lambda_expression"
        ) {
            let anchor = source_anchor(node, 0).map_err(JavaLoweringError::Invalid)?;
            self.session.add_mapping_with_ast_identity(
                builder,
                anchor,
                SourceMappingKind::Exact,
                self.structural_node_index.identity(node),
            )?
        } else {
            self.value_mapping(builder, node)?
        };
        let value = self.session.insert_cached_value_with_metadata(
            builder,
            &mut self.expression_values,
            node.id(),
            metadata,
            kind,
        )?;
        Ok(value)
    }

    pub(in crate::analyzer::java::semantic) fn source_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        kind: SemanticValueKind,
    ) -> Result<ValueId, JavaLoweringError> {
        let metadata = self.value_mapping(builder, node)?;
        self.session
            .add_value_with_metadata(builder, metadata, kind)
    }

    pub(in crate::analyzer::java::semantic) fn index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<ValueId, JavaLoweringError> {
        if !matches!(expression_value_kind(node), SemanticValueKind::Constant) {
            return self.expression_value(builder, node, expression_value_kind(node));
        }
        let Some(text) = node_text(self.prepared.source(), node) else {
            return self.expression_value(builder, node, SemanticValueKind::Constant);
        };
        if let Some(value) = brokk_bifrost_analysis::analyzer::common::reuse_cached_expression_value(
            &self.constant_index_values,
            &mut self.expression_values,
            text,
            node.id(),
        ) {
            return Ok(value);
        }
        let value = self.expression_value(builder, node, SemanticValueKind::Constant)?;
        self.constant_index_values.insert(text.into(), value);
        Ok(value)
    }

    pub(in crate::analyzer::java::semantic) fn expression_is_non_null(
        &self,
        node: Node<'tree>,
    ) -> bool {
        match node.kind() {
            // JLS 15.8.3: this is never null.
            "this" => true,
            "object_creation_expression" | "array_creation_expression" => true,
            "field_access" if is_qualified_this(node) => true,
            "identifier" => node_text(self.prepared.source(), node).is_some_and(|name| {
                self.local_at(name, node.start_byte()).is_some_and(|value| {
                    !self.written_bindings.contains(&value) && self.non_null_values.contains(&value)
                })
            }),
            "parenthesized_expression" => {
                first_named_child(node).is_some_and(|inner| self.expression_is_non_null(inner))
            }
            _ => false,
        }
    }

    /// The canonical value-flow slot a lexical reference (`this` or a bare
    /// identifier) names in this procedure, and the [`ValueFlowKind`] that
    /// names its role: a still-in-scope local variable's own declaration
    /// value (`Local`), a formal parameter's own value (`Parameter`), the
    /// procedure's own receiver value (`Receiver`), or a captured outer
    /// receiver reached through `this` inside a nested class (`Local`,
    /// because a capture slot is read the same way a local is). `None` when
    /// `node` does not resolve to any binding this procedure tracks (for
    /// example, a field or type name, or an identifier with neither a local
    /// nor a parameter binding).
    ///
    /// This is the single source of truth both directions of lexical value
    /// flow share: reading a binding (`emit_lexical_input_flow`, the
    /// existing local-flows-into-this-read edge every use of a local or
    /// parameter already relies on) and writing back to one after a call
    /// that may have mutated the object it names (`emit_receiver_write_back`,
    /// #2571). Keeping one resolver means the two directions can never drift
    /// apart on which node names which slot. A lexical refusal, including
    /// unavailable formal layout, also blocks an implicit field proof.
    pub(super) fn pattern_visibility_unproven(&self, node: Node<'tree>) -> bool {
        use brokk_bifrost_analysis::analyzer::lexical_definitions::{
            LexicalBindingUnproven, resolve_lexical_binding_from_focus_with_visibility,
        };
        node.kind() == "identifier"
            && node_text(self.prepared.source(), node).is_some_and(|name| {
                matches!(
                    resolve_lexical_binding_from_focus_with_visibility(
                        Language::Java,
                        node,
                        self.prepared.source(),
                        node.start_byte(),
                        name,
                    ),
                    Err(LexicalBindingUnproven::Unknown)
                )
            })
    }

    pub(super) fn pattern_definition_at(
        &self,
        node: Node<'tree>,
    ) -> Option<brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition> {
        use brokk_bifrost_analysis::analyzer::lexical_definitions::{
            LexicalBindingResolution, resolve_lexical_binding_from_focus,
        };
        let name = node_text(self.prepared.source(), node)?;
        if node.kind() != "identifier" || !self.pattern_variable_names.contains(name) {
            return None;
        }
        let definition = match resolve_lexical_binding_from_focus(
            Language::Java,
            node,
            self.prepared.source(),
            node.start_byte(),
            name,
        )? {
            LexicalBindingResolution::Parameter(definition)
            | LexicalBindingResolution::OtherLocal(definition) => definition,
        };
        (definition.kind == brokk_bifrost_core::analyzer::model::DeclarationKind::PatternVariable)
            .then_some(definition)
    }

    pub(in crate::analyzer::java::semantic) fn lexical_reference_binding(
        &self,
        node: Node<'tree>,
    ) -> Option<(ValueId, ValueFlowKind)> {
        let name = node_text(self.prepared.source(), node)?;
        if node.kind() == "this" {
            if let Some(captured) = self.captured_receiver {
                Some((captured, ValueFlowKind::Local))
            } else {
                self.receiver.map(|value| (value, ValueFlowKind::Receiver))
            }
        } else if node.kind() == "identifier" {
            if let Some(local) = self.local_at(name, node.start_byte()) {
                Some((local, ValueFlowKind::Local))
            } else {
                self.parameters
                    .get(name)
                    .copied()
                    .map(|value| (value, ValueFlowKind::Parameter))
            }
        } else {
            None
        }
    }

    pub(in crate::analyzer::java::semantic) fn emit_lexical_input_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        target: ValueId,
    ) -> Result<(), JavaLoweringError> {
        let Some((source, kind)) = self.lexical_reference_binding(node) else {
            return Ok(());
        };
        if source != target {
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                },
            )?;
            self.session
                .footprint_consume_subtree(node, BranchClass::Identifier);
        }
        Ok(())
    }

    /// Resolve a source-declared type in the lexical type scopes of this use.
    /// Scope and owner identities keep same-named nested types distinct.
    /// An unknown external type stays unresolved.
    pub(super) fn source_type_named(&self, name: &str, focus: Node<'tree>) -> Option<Node<'tree>> {
        let source = self.prepared.source();
        let mut scope = Some(focus);
        while let Some(node) = scope {
            if brokk_bifrost_jvm::java::graph_support::java_declared_type_parameters(node)
                .into_iter()
                .any(|parameter| {
                    brokk_bifrost_jvm::java::graph_support::java_type_parameter_name(
                        parameter, source,
                    ) == Some(name)
                })
            {
                return None;
            }
            if declaration_container_kind(node).is_some()
                && node
                    .child_by_field_name("name")
                    .and_then(|n| node_text(source, n))
                    == Some(name)
            {
                return Some(node);
            }
            let body = node.child_by_field_name("body").unwrap_or(node);
            if let Some(candidate) = self.source_type_nodes.get(&(body.id(), name.into())) {
                let candidate = (*candidate)?;
                if !candidate.parent().is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "block"
                            | "constructor_body"
                            | "switch_block_statement_group"
                            | "switch_rule"
                    )
                }) || candidate.start_byte() <= focus.start_byte()
                {
                    return Some(candidate);
                }
            }
            scope = node.parent();
        }
        None
    }

    fn source_member(&self, owner: Node<'tree>, name: &str) -> SourceFieldLookup<'tree> {
        match self
            .field_declaration_anchors
            .get(&(owner.id(), name.into()))
        {
            Some(field) => {
                return SourceFieldLookup::Found {
                    owner,
                    field: *field,
                };
            }
            None if self
                .field_declaration_anchors
                .contains_key(&(owner.id(), name.into())) =>
            {
                return SourceFieldLookup::Open;
            }
            None => {}
        }
        if owner.child_by_field_name("superclass").is_some()
            || owner.child_by_field_name("interfaces").is_some()
            || has_child_kind(owner, "extends_interfaces")
            || owner.kind() == "class_body"
        {
            return SourceFieldLookup::Open;
        }
        SourceFieldLookup::Missing
    }

    pub(super) fn source_unqualified_field(
        &self,
        name: &str,
        focus: Node<'tree>,
    ) -> SourceFieldLookup<'tree> {
        if self.pattern_definition_at(focus).is_some() || self.pattern_visibility_unproven(focus) {
            return SourceFieldLookup::Open;
        }
        let mut ancestor = Some(focus);
        while let Some(node) = ancestor {
            if declaration_container_kind(node).is_some() {
                match self.source_member(node, name) {
                    SourceFieldLookup::Missing => {}
                    selected => return selected,
                }
            }
            ancestor = node.parent();
        }
        SourceFieldLookup::Missing
    }

    /// Follow the AST selector chain once, distinguishing type qualifiers
    /// from evaluated values. A field value hides a same-named nested type.
    fn source_qualifier(&self, expression: Node<'tree>) -> Option<SourceQualifier<'tree>> {
        let source = self.prepared.source();
        let mut root = expression;
        while root.kind() == "field_access" {
            root = root.child_by_field_name("object")?;
        }
        let mut selected = if root.kind() == "this" {
            let mut parent = root.parent();
            let owner = loop {
                let node = parent?;
                if declaration_container_kind(node).is_some() {
                    break node;
                }
                parent = node.parent();
            };
            SourceQualifier {
                owner,
                is_value: true,
            }
        } else if root.kind() == "identifier" {
            let name = node_text(source, root)?;
            if let Some((value, _)) = self.lexical_reference_binding(root) {
                let ty = *self.local_type_nodes.get(&value)?;
                if ty.kind() != "type_identifier" {
                    return None;
                }
                SourceQualifier {
                    owner: self.source_type_named(node_text(source, ty)?, ty)?,
                    is_value: true,
                }
            } else {
                match self.source_unqualified_field(name, root) {
                    SourceFieldLookup::Found { field, .. } => {
                        let ty = java_binding_type(field.declaration)?;
                        if ty.kind() != "type_identifier" {
                            return None;
                        }
                        SourceQualifier {
                            owner: self.source_type_named(node_text(source, ty)?, ty)?,
                            is_value: true,
                        }
                    }
                    SourceFieldLookup::Open => return None,
                    SourceFieldLookup::Missing => SourceQualifier {
                        owner: self.source_type_named(name, root)?,
                        is_value: false,
                    },
                }
            }
        } else {
            return None;
        };
        for name in java_field_access_segments(expression, source)
            .into_iter()
            .skip(1)
        {
            match self.source_member(selected.owner, name) {
                SourceFieldLookup::Found { field, .. } => {
                    let ty = java_binding_type(field.declaration)?;
                    if ty.kind() != "type_identifier" {
                        return None;
                    }
                    selected = SourceQualifier {
                        owner: self.source_type_named(node_text(source, ty)?, ty)?,
                        is_value: true,
                    };
                }
                SourceFieldLookup::Missing if !selected.is_value => {
                    let body = selected
                        .owner
                        .child_by_field_name("body")
                        .unwrap_or(selected.owner);
                    selected.owner = (*self.source_type_nodes.get(&(body.id(), name.into()))?)?;
                }
                SourceFieldLookup::Missing | SourceFieldLookup::Open => return None,
            }
        }
        Some(selected)
    }

    /// A nearer instance declaration is a hiding barrier for outer statics.
    pub(super) fn source_field_declaration(
        &self,
        access: Node<'tree>,
    ) -> Option<(Node<'tree>, FieldDeclarationAnchor<'tree>)> {
        let source = self.prepared.source();
        let selected = if access.kind() == "identifier" {
            if self.lexical_reference_binding(access).is_some() {
                return None;
            }
            self.source_unqualified_field(node_text(source, access)?, access)
        } else if access.kind() == "field_access" {
            let object = access.child_by_field_name("object")?;
            let field = access.child_by_field_name("field")?;
            let qualifier = self.source_qualifier(object)?;
            self.source_member(qualifier.owner, node_text(source, field)?)
        } else {
            return None;
        };
        match selected {
            SourceFieldLookup::Found { owner, field } => Some((owner, field)),
            SourceFieldLookup::Missing | SourceFieldLookup::Open => None,
        }
    }

    /// The field belongs to the directly enclosing type and its use does not
    /// require a generic field checkcast. No cross-file lookup is involved.
    pub(super) fn claimable_this_field_type(&self, access: Node<'tree>) -> Option<Node<'tree>> {
        self.receiver?;
        if access.kind() == "identifier" {
            self.implicit_instance_field_locator(access)?;
        } else if access.kind() != "field_access"
            || access.child_by_field_name("object")?.kind() != "this"
        {
            return None;
        }
        let (owner, field) = self.source_field_declaration(access)?;
        if field.is_static || field.is_array || enclosing_type_node(access)? != owner {
            return None;
        }
        let ty = java_binding_type(field.declaration)?;
        // An unboxed primitive cannot be a method receiver, even in an
        // error-recovered source tree.
        if JavaScalarType::from_type(ty).is_some()
            && access.parent().is_some_and(|parent| {
                parent.kind() == "method_invocation"
                    && parent
                        .child_by_field_name("object")
                        .is_some_and(|object| object.id() == access.id())
            })
        {
            return None;
        }
        if !matches!(
            ty.kind(),
            "boolean_type"
                | "integral_type"
                | "floating_point_type"
                | "type_identifier"
                | "scoped_type_identifier"
        ) {
            return None;
        }
        if ty.kind() == "type_identifier" {
            let name = node_text(self.prepared.source(), ty)?;
            let mut ancestor = Some(field.declaration);
            while let Some(current) = ancestor {
                if brokk_bifrost_jvm::java::graph_support::java_declared_type_parameters(current)
                    .into_iter()
                    .any(|parameter| {
                        brokk_bifrost_jvm::java::graph_support::java_type_parameter_name(
                            parameter,
                            self.prepared.source(),
                        ) == Some(name)
                    })
                {
                    return None;
                }
                ancestor = current.parent();
            }
        }
        Some(ty)
    }

    /// A static member is anchored in its declaring type, independent of the
    /// method performing the access. Existing Static IR needs no receiver.
    pub(super) fn static_field_locator(
        &self,
        access: Node<'tree>,
    ) -> Option<(SemanticLocator, Option<JavaScalarType>)> {
        let (owner, field) = self.source_field_declaration(access)?;
        if !field.is_static {
            return None;
        }
        let primitive = java_binding_type(field.declaration).and_then(JavaScalarType::from_type);
        let procedure = self.session.locator();
        let owner = declaring_type_chain(procedure, owner, declaration_container_kind, |node| {
            declaration_container_name(self.prepared.source(), node)
        });
        Some((
            procedure.owned_memory_location(procedure.memory_location_owner(owner), field.anchor),
            primitive,
        ))
    }

    /// A method's own declaring class is already active when it executes.
    /// Access to a different declaring class can initialize that class before
    /// the load or store, independently of the operand's primitive type.
    pub(super) fn static_field_may_initialize(&self, access: Node<'tree>) -> bool {
        self.source_field_declaration(access)
            .is_some_and(|(owner, field)| {
                field.is_static
                    && enclosing_type_node(access).is_none_or(|current| current != owner)
            })
    }

    /// Whether the identifier receiver of a call names a type whose class
    /// initialization the call's dispatch gap already covers (#13668). Reading
    /// the name itself has no effect once it is proven to be a type: no lexical
    /// binding, no field in this file or an enclosing type, no supertype that
    /// could declare one (`SourceFieldLookup::Open`), and no static import.
    /// A type declared in this file claims only when its initialization is a
    /// no-op; a type declared elsewhere is covered by the call's
    /// whole-program-dispatch gap.
    pub(super) fn receiver_names_initialization_free_type(&self, receiver: Node<'tree>) -> bool {
        debug_assert_eq!(receiver.kind(), "identifier");
        let Some(name) = node_text(self.prepared.source(), receiver) else {
            return false;
        };
        // A name that is not spelled like a type is more likely a variable the
        // lowerer failed to see, so it stays refused.
        java_type_name_spelling(name)
            && self.lexical_reference_binding(receiver).is_none()
            && matches!(
                self.source_unqualified_field(name, receiver),
                SourceFieldLookup::Missing
            )
            && self.method_reference_name_is_type(receiver)
            && self.type_name_initialization_is_covered(name, receiver)
    }

    /// Whether class initialization of the type `name` names at `focus` is
    /// harmless: a type declared in this file must have trivial
    /// initialization; a type this file does not declare is covered by the
    /// call's whole-program-dispatch gap. A name declared in this file that
    /// lexical lookup misses (a member class inherited from an in-file
    /// supertype) is neither, so it stays refused.
    pub(super) fn type_name_initialization_is_covered(
        &self,
        name: &str,
        focus: Node<'tree>,
    ) -> bool {
        match self.source_type_named(name, focus) {
            Some(declaration) => self.source_type_initialization_is_trivial(declaration, focus),
            None => !self
                .source_type_nodes
                .keys()
                .any(|(_, declared)| &**declared == name),
        }
    }

    /// A type declared in this file runs no initialization code when it is
    /// the type already executing, or when it is a class, interface or record
    /// with no superclass, no static initializer and no static field or
    /// constant initializer. An enum runs its constant constructors.
    pub(super) fn source_type_initialization_is_trivial(
        &self,
        declaration: Node<'tree>,
        focus: Node<'tree>,
    ) -> bool {
        if enclosing_type_node(focus).is_some_and(|current| current == declaration) {
            return true;
        }
        if !matches!(
            declaration.kind(),
            "class_declaration" | "interface_declaration" | "record_declaration"
        ) || declaration.child_by_field_name("superclass").is_some()
            // Initializing a class also initializes superinterfaces that
            // declare default methods (JLS 12.4.1).
            || declaration.child_by_field_name("interfaces").is_some()
        {
            return false;
        }
        let Some(body) = declaration.child_by_field_name("body") else {
            return false;
        };
        named_children(body)
            .into_iter()
            .all(|member| match member.kind() {
                "static_initializer" => false,
                "field_declaration" | "constant_declaration" => {
                    (member.kind() == "field_declaration" && !has_modifier(member, "static"))
                        || children_by_field_name(member, "declarator")
                            .into_iter()
                            .all(|declarator| declarator.child_by_field_name("value").is_none())
                }
                _ => true,
            })
    }

    /// All qualified field reads and writes use the same storage decision.
    pub(super) fn field_memory_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
        base: ValueId,
    ) -> Result<(MemoryLocationId, MemoryAccessKind), JavaLoweringError> {
        if let Some((member, _)) = self.static_field_locator(access) {
            let location = self.session.add_memory_location(
                builder,
                point,
                MemoryLocationKind::Static { member },
            )?;
            return Ok((location, MemoryAccessKind::Static));
        }
        let object = required_field(access, "object")?;
        let field = required_field(access, "field")?;
        let (member, resolved) = self.memory_member_locator(field, object)?;
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Field { base, member },
        )?;
        if !resolved {
            self.add_field_identity_gap(builder, point, location)?;
        }
        Ok((location, MemoryAccessKind::Field))
    }

    /// The [`MemoryLocationKind::Field`] a *bare* (unqualified) identifier
    /// names, when it unambiguously names a non-`static` instance field
    /// declared directly on the procedure's own enclosing type (#2573).
    ///
    /// Java resolves an unqualified name that is not a local or a formal
    /// parameter (already ruled out by the caller, which always checks
    /// [`Self::lexical_reference_binding`] first: a local or parameter
    /// shadows a field of the same name) as an implicit `this.field` --
    /// `LDAPManager.closeDirContext`'s own body, `if (ctx != null)
    /// ctx.close();`, is exactly this shape, `ctx` a `private DirContext
    /// ctx;` instance field. Before this fix, nothing connected such a read
    /// (or, symmetrically, an assignment target -- see
    /// [`Self::emit_implicit_field_store`]) to any memory location at all:
    /// the identifier lowered as a bare, unconnected `Temporary` value, so a
    /// call reading it as a receiver could never bind a summary transfer's
    /// `Receiver` port to any carrier (`ValueFlowPlan::model_is_fully_bindable`
    /// requires one), which left the containing procedure's own value-flow
    /// snapshot permanently `Unknown` -- not a taint-propagation gap, a
    /// missing identity for the receiver value itself, verified directly by
    /// instrumenting `procedure_relations`/`dispatch_boundary_is_fully_modeled`
    /// against a reduced fixture and a parameter-typed control that receives
    /// the identical two-hop call shape and completes cleanly.
    ///
    /// Resolution is deliberately narrow and fails closed rather than guess:
    /// `None` when this procedure has no receiver at all (a `static` method;
    /// Java itself never lets a bare identifier there name an instance
    /// field), when no type directly enclosing `node` declares a field with
    /// this exact name (an inherited field, or one on an unrelated type, is
    /// a different, unaddressed question -- #2444's own heap-identity epic,
    /// not this fix), when more than one declaration shares the name
    /// (`field_declaration_anchors` itself already collapses that case to
    /// `None`, the same ambiguity rule `memory_member_locator` already
    /// trusts), or when the matched declaration is `static` (a shared,
    /// class-wide slot is not `this`-scoped at all -- a bare identifier
    /// naming one uses `static_field_locator` instead of being
    /// misidentified as an instance field). A local or parameter of the same name is never
    /// reached here in the first place: every caller checks
    /// `lexical_reference_binding` first, and Java's own shadowing rule
    /// means a local or parameter always wins.
    ///
    /// This never bridges two different receivers on field-name equality
    /// alone, the one thing the task's own instructions forbid: `owner` is
    /// the type *directly enclosing this exact syntax occurrence*, not a
    /// declared or inferred type of some other expression, so two unrelated
    /// classes that happen to declare a same-named field can never resolve
    /// to the same location through this path, and a field on some *other*
    /// object (`other.ctx`, an explicit qualifier) never reaches this
    /// function at all -- it is a `field_access` node, handled by the
    /// existing, separate `memory_member_locator` path, untouched by this
    /// fix.
    fn implicit_instance_field_locator(
        &self,
        node: Node<'tree>,
    ) -> Option<(SemanticLocator, Box<str>)> {
        if node.kind() != "identifier" {
            return None;
        }
        // Java's own shadowing rule: a local or parameter wins for an
        // unqualified identifier. Explicit `this.field` accesses do not use
        // this path and remain fields even when a lexical binding shares the
        // name.
        if self.lexical_reference_binding(node).is_some()
            || self.pattern_definition_at(node).is_some()
            || self.pattern_visibility_unproven(node)
        {
            return None;
        }
        // An implicit field access needs `this` to exist at all: a `static`
        // method has none, and Java itself never lets a bare identifier
        // there name an instance field.
        self.receiver?;
        let name = node_text(self.prepared.source(), node)?;
        let field = self.enclosing_field_declaration(node)?;
        if field.is_static {
            return None;
        }
        let procedure = self.session.locator();
        Some((
            SemanticLocator::new(
                procedure.mount(),
                procedure.path().clone(),
                procedure.language(),
                procedure.declaration().clone(),
                SemanticRole::MemoryLocation,
                field.anchor,
            ),
            name.into(),
        ))
    }

    /// The base value of an implicit `this.field` access (#11031): a fresh
    /// value fed by a `Receiver` edge from this procedure's receiver, exactly
    /// what an explicit `this` expression produces. The location's base must
    /// trace to the receiver port through that edge, because call-location
    /// projection exports only locations rooted at a formal port. Using the
    /// raw receiver value as the base left a bare `q` access with no port
    /// link, so a callee's store or load of it never reached the caller and
    /// the run still reported itself complete.
    fn implicit_field_base(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
    ) -> Result<ValueId, JavaLoweringError> {
        let receiver = self
            .receiver
            .expect("an implicit instance field access has a receiver");
        // The implicit receiver has no spelling of its own. Its read is
        // anchored on the field identifier, the token where `this.` is
        // implied, and marked Synthetic so it is distinct from the field's
        // own read at the same token.
        let anchor = source_anchor(node, 0).map_err(JavaLoweringError::Invalid)?;
        let metadata = self
            .session
            .add_mapping(builder, anchor, SourceMappingKind::Synthetic)?;
        let base = self.session.add_value_with_metadata(
            builder,
            metadata,
            SemanticValueKind::Temporary,
        )?;
        self.session.append_effect_with_metadata(
            builder,
            point,
            metadata,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Receiver,
                source: receiver,
                target: base,
            },
        )?;
        Ok(base)
    }

    #[track_caller]
    fn implicit_instance_field_address(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
    ) -> Result<Option<(MemoryLocationId, SourceAnchor, Box<str>)>, JavaLoweringError> {
        let Some((member, name)) = self.implicit_instance_field_locator(node) else {
            return Ok(None);
        };
        let base = self.implicit_field_base(builder, node, point)?;
        let field_anchor = member.anchor();
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Field { base, member },
        )?;
        Ok(Some((location, field_anchor, name)))
    }

    /// The single, per-procedure "virtual local" carrier this procedure
    /// tracks for reads/writes of `name` through an implicit `this.field`
    /// access (#2573), lazily minted on first use and reused for every later
    /// occurrence within this same procedure.
    ///
    /// A field has no single declaration `ValueId` the way a local variable
    /// does -- every occurrence mints its own fresh use
    /// (`expression_value`, keyed by syntax node) -- so
    /// [`Self::emit_implicit_field_load`]/[`Self::emit_implicit_field_store`]/
    /// [`Self::emit_implicit_field_receiver_write_back`] alone (each wiring
    /// only a `MemoryLoad`/`MemoryStore` to the field's own heap location)
    /// cannot reuse #2571's own local-declaration-value mechanism directly.
    /// The field/heap machinery those effects also feed
    /// (#2444-adjacent access-path handling, #2538/#2545's `FieldMemory`
    /// capability) is real and load-bearing for cross-procedure heap
    /// soundness, but it treats a store to `Field { base: this, .. }` as a
    /// *weak* update (`store_holds_strong_update` in
    /// `workspace_oracle/value_flow.rs` declines whenever the base is not
    /// itself locally allocated, and `this` -- a parameter, not an
    /// allocation of *this* procedure -- never is): additive, correctly
    /// sound, but *not* precise enough on its own to prove the task's own
    /// required property, that a genuine reassignment between two calls
    /// still separates them. Verified directly, not assumed: wiring the
    /// write-back purely through `MemoryStore` reached `ProvenBySummary`
    /// with the real flow (`positive_box_mutate_then_read_within_one_method`,
    /// `findings == 1`) but also connected straight through an intervening
    /// reassignment (`reassignment_negative_within_one_method` regressed to
    /// `findings == 1`, the false green the task's own required negative
    /// exists to catch), because nothing in that mechanism alone kills a
    /// prior fact on reassignment.
    ///
    /// This carrier is the fix: a second, additional value this procedure
    /// mints once per field name, connected exactly the way #2571 already
    /// proved correct for locals -- a read edge into it
    /// (`ValueFlowKind::Local`, from `emit_implicit_field_load`, placed
    /// before the load since #11031), an
    /// unconditional kill on a genuine assignment
    /// (`SemanticEffect::Assignment` plus a `ValueFlowKind::Local` edge, from
    /// `emit_implicit_field_store`, the same shape `assignment_expression`'s
    /// own local-target branch already uses), and an additive write-back
    /// from a mutating call (`ValueFlowKind::LanguageDefined`, from
    /// `emit_implicit_field_receiver_write_back`, never a kill, so a
    /// non-mutating call contributes nothing). `value_flow::client::kills_target`
    /// treats the `Assignment`-kind edge as an unconditional kill whenever
    /// source and target differ, firing strictly later, in program order,
    /// than any write-back edge before it -- exactly #2571's own proof for
    /// why reassignment separates. Verified directly after adding this
    /// carrier: `reassignment_negative_within_one_method` reports
    /// `findings == 0` again.
    ///
    /// Scoped to *this procedure only* -- a fresh `HashMap`, never persisted
    /// or shared across procedures -- so it never claims a cross-procedure
    /// connection (`LDAPManager`'s own constructor-sets/`closeDirContext`-reads
    /// shape) that only the `MemoryLoad`/`MemoryStore` heap relations, with
    /// their own honest weak-update semantics, may still soundly (not
    /// precisely) carry. This carrier answers only the provable,
    /// same-instance, same-procedure, no-reassignment-between question the
    /// task names as likely provable today; anything beyond that -- proving
    /// two different procedures' own `this` values are the same allocation --
    /// remains the `MemoryLoad`/`MemoryStore` path's own, separate, weaker
    /// claim, unchanged by this carrier.
    fn implicit_field_carrier(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        name: &str,
        anchor: SourceAnchor,
    ) -> Result<ValueId, JavaLoweringError> {
        if let Some(value) = self.implicit_field_values.get(name) {
            return Ok(*value);
        }
        let metadata = self
            .session
            .add_mapping(builder, anchor, SourceMappingKind::Exact)?;
        let value =
            self.session
                .add_value_with_metadata(builder, metadata, SemanticValueKind::Local)?;
        self.implicit_field_values.insert(name.into(), value);
        Ok(value)
    }

    /// Reads a bare identifier that names an implicit instance field
    /// (#2573) as a `MemoryLoad`, exactly the shape an explicit
    /// `this.field`/`object.field` access already lowers to (the
    /// `"field_access"` arm of `LoweringContext::expression`), giving the
    /// read value the memory-location-sourced relation it needs to bind a
    /// carrier -- unlike an ordinary lexical read, whose value already comes
    /// from a tracked binding, a field's own identity is a location, not a
    /// value, so this is a `MemoryLoad`, not a `ValueFlow` edge. Always
    /// `resolved = true` (no [`Self::add_field_identity_gap`]): a bare
    /// identifier is provably `this.field`, with no aliasing or
    /// type-inference question at all, unlike an explicit qualifier's own
    /// object expression, whose type may not be known.
    pub(in crate::analyzer::java::semantic) fn emit_implicit_field_load(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        result: ValueId,
    ) -> Result<(), JavaLoweringError> {
        if let Some((member, _)) = self.static_field_locator(node) {
            let location = self.session.add_memory_location(
                builder,
                point,
                MemoryLocationKind::Static { member },
            )?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Static,
                    location,
                    result,
                },
            )?;
            // A read that can initialize another class also executes its
            // initializer effects. The exceptional edge alone does not model
            // those effects, so it cannot earn a full-footprint claim yet.
            if !self.static_field_may_initialize(node) {
                self.session
                    .footprint_consume_subtree(node, BranchClass::Identifier);
            }
            return Ok(());
        }
        let Some((location, field_anchor, name)) =
            self.implicit_instance_field_address(builder, node, point)?
        else {
            return Ok(());
        };
        // #2573: also connect this read to the procedure's own per-field
        // virtual carrier -- see `implicit_field_carrier`'s own doc comment
        // for why the `MemoryLoad` below is not precise enough on its own.
        //
        // The carrier edge comes BEFORE the load (#11031). It is an
        // assignment, so it kills whatever the result held; the carrier
        // knows only this procedure's own stores and is empty on entry, so an
        // assignment placed after the load overrode the heap load's fact and
        // a store made by another procedure was silently lost. Placed first,
        // the load adds the heap state to the result afterwards.
        let carrier = self.implicit_field_carrier(builder, &name, field_anchor)?;
        if carrier != result {
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: carrier,
                    target: result,
                },
            )?;
        }
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Field,
                location,
                result,
            },
        )?;
        if self.claimable_this_field_type(node).is_some() {
            self.session
                .footprint_consume_subtree(node, BranchClass::Identifier);
        }
        Ok(())
    }

    /// Writes to a bare identifier that names an implicit instance field
    /// (#2573) as a `MemoryStore`, the write-side symmetry of
    /// [`Self::emit_implicit_field_load`]. Before this fix,
    /// `assignment_expression`'s own `left.kind() == "identifier"` branch
    /// resolved only a local or a parameter target; an unqualified field
    /// assignment (`LDAPManager`'s own constructor, `ctx =
    /// getDirContext();`) matched neither, so the assignment's own value
    /// effect was emitted but the field write itself was silently dropped --
    /// not merely unconnected, entirely unrepresented. This closes that gap
    /// symmetrically with the read side, using the same field/heap
    /// `MemoryStore`/`MemoryLoad` machinery #2538/#2545 already ground
    /// `FieldMemory` capability handling in, rather than inventing a second,
    /// parallel write-back mechanism.
    pub(in crate::analyzer::java::semantic) fn emit_implicit_field_store(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        value: ValueId,
    ) -> Result<bool, JavaLoweringError> {
        if let Some((member, _)) = self.static_field_locator(node) {
            let location = self.session.add_memory_location(
                builder,
                point,
                MemoryLocationKind::Static { member },
            )?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Static,
                    location,
                    value,
                },
            )?;
            return Ok(true);
        }
        let Some((location, carrier)) =
            self.implicit_instance_field_storage(builder, node, point)?
        else {
            return Ok(false);
        };
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Field,
                location,
                value,
            },
        )?;
        self.assign_implicit_field_carrier(builder, point, carrier, value)?;
        Ok(true)
    }

    pub(super) fn implicit_instance_field_storage(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
    ) -> Result<Option<(MemoryLocationId, ValueId)>, JavaLoweringError> {
        let Some((member, name)) = self.implicit_instance_field_locator(node) else {
            return Ok(None);
        };
        let base = self.implicit_field_base(builder, node, point)?;
        let anchor = member.anchor();
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Field { base, member },
        )?;
        let carrier = self.implicit_field_carrier(builder, &name, anchor)?;
        Ok(Some((location, carrier)))
    }

    pub(super) fn assign_implicit_field_carrier(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        target: ValueId,
        value: ValueId,
    ) -> Result<(), JavaLoweringError> {
        // A genuine write kills the prior virtual-local value; a receiver
        // mutation still uses the existing additive write-back path (#2573).
        self.append_effect(builder, point, SemanticEffect::Assignment { target, value })?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Local,
                source: value,
                target,
            },
        )
    }

    /// After a call whose receiver is an implicit `this.field` access,
    /// record that a later read of the same field may observe whatever the
    /// call's own receiver value carries once the call returns -- the field
    /// analogue of [`Self::emit_receiver_write_back`] (#2571), for #2573.
    ///
    /// [`Self::emit_implicit_field_load`] alone gives each read of a field
    /// its own memory-location-sourced carrier (fixing
    /// `ValueFlowPlan::model_is_fully_bindable`'s "the receiver needs some
    /// carrier" requirement, and with it the containing procedure's own
    /// value-flow snapshot completion), but that alone does not connect a
    /// *mutating* call's own composed fact to a *later* read: `box.mutate(x)`
    /// then `box.read()`, both implicit-field receivers, are two structurally
    /// independent `MemoryLoad`s from the same location, each fed only by
    /// whatever was already stored *before* that specific call, exactly the
    /// gap #2571 fixed for locals -- proven directly, not assumed:
    /// `positive_box_mutate_then_read_within_one_method` reached
    /// `ProvenBySummary` but `findings == 0` before this function existed.
    ///
    /// The fix mirrors #2571's own choice of mechanism at the layer fields
    /// actually use: rather than a `ValueFlow` edge into a local's
    /// declaration value (fields have no such single slot -- every read
    /// mints its own value, per occurrence, the same as a local's *reads*
    /// do), this emits a `MemoryStore` back into the location
    /// [`Self::emit_implicit_field_load`] itself resolves to (the same
    /// `base`/`member` pair, so it is provably the same location, not a
    /// name-equality guess). A later read's own `MemoryLoad` from that exact
    /// location then observes it through the existing field/heap relation
    /// machinery (#2444-adjacent access-path handling, #2538/#2545's
    /// `FieldMemory` capability), which already connects a store to a later
    /// load of the same location -- this function's only job is to make a
    /// call's *own* composed receiver output become such a store, the same
    /// way an ordinary assignment already does via
    /// [`Self::emit_implicit_field_store`].
    ///
    /// A genuine *reassignment* of the field between two calls still
    /// separates them on its own account, unaffected by this edge:
    /// `emit_implicit_field_store` (the assignment path) always emits its
    /// own, later `MemoryStore` to the same location, and the field/heap
    /// relation machinery's own store-ordering (the same ordering
    /// `LocalStoreBases`/strong-update reasoning already applies to every
    /// other field write) determines which store a given read observes --
    /// verified directly, not assumed:
    /// `reassignment_negative_within_one_method` (mutate, reassign, read)
    /// reports `findings == 0`.
    ///
    /// Never bridges two different objects' fields: `location` is rebuilt
    /// from `self.receiver` (this procedure's own, single `this`) every
    /// time, so it can only ever name the current instance's own field,
    /// never another object's, regardless of how many other objects of the
    /// same class exist elsewhere -- verified directly:
    /// `cross_object_negative_two_instances` (two different `Helper`
    /// instances, one mutated, the other read) reports `findings == 0`.
    pub(in crate::analyzer::java::semantic) fn emit_implicit_field_receiver_write_back(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        receiver_value: ValueId,
    ) -> Result<(), JavaLoweringError> {
        let Some((location, field_anchor, name)) =
            self.implicit_instance_field_address(builder, node, point)?
        else {
            return Ok(());
        };
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Field,
                location,
                value: receiver_value,
            },
        )?;
        // #2573: also carry the call's own composed receiver fact into the
        // procedure's own per-field virtual carrier, additively (never a
        // kill) -- see `implicit_field_carrier`'s own doc comment for why
        // this, not the `MemoryStore` above alone, is what makes the
        // required positive (mutate then read, within one method) connect
        // while still letting a later genuine reassignment separate them.
        let carrier = self.implicit_field_carrier(builder, &name, field_anchor)?;
        if carrier != receiver_value {
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source: receiver_value,
                    target: carrier,
                },
            )?;
        }
        Ok(())
    }

    /// After a call whose receiver names a lexical binding this procedure
    /// tracks (a still-in-scope local variable, a formal parameter, or
    /// `this`), record that a later read of that same binding may observe
    /// whatever the call's own receiver value carries once the call returns
    /// (#2571).
    ///
    /// Without this edge, two reads of one never-reassigned local at two
    /// different call sites -- `map.put(key, value)` then `map.get(key)` --
    /// get two different value-flow carriers with no relation connecting
    /// them: each read of `map` is lowered as its own fresh use
    /// (`expression_value` caches by syntax node, not by binding), fed only
    /// by a one-way edge *from* `map`'s own declaration value *into* that
    /// read's value (`emit_lexical_input_flow`, above). A mutating call's
    /// authored summary -- `java.util.HashMap.put`'s shipped summary carries
    /// a `receiver -> receiver` transfer meaning "the object persists,
    /// possibly changed" -- can then compose a tainted fact onto `put`'s own
    /// receiver value, but nothing carries that fact back out to `map`'s own
    /// declaration value, so `get`'s own, separately-fed receiver read never
    /// sees it. This edge is the missing return trip: `receiver_value` (the
    /// same value already bound as this call's `CallSiteScaffold.receiver`,
    /// so it is exactly the value the plan's `summary_port_carrier` resolves
    /// the call's `Receiver` port to) flows into the binding's own value at
    /// `point` (the call's normal-continuation point, after the call's own
    /// effects), so a later read's edge *from* the binding carries forward
    /// whatever this call's boundary transfer placed on the receiver.
    ///
    /// Deliberately additive (`ValueFlowKind::LanguageDefined`, which
    /// `value_flow::client::kills_target` never treats as a kill -- unlike
    /// `ValueFlowKind::Local`, which `assignment_expression`'s own
    /// reassignment handling uses precisely because it *should* kill), not a
    /// redefinition of the binding: most calls do not mutate their receiver
    /// at all (`java.util.HashMap.get`'s own shipped summary has no
    /// `receiver -> receiver` transfer, so no fact survives on a `get`
    /// call's own receiver value past its own call-to-return edge, and this
    /// edge then carries nothing forward -- a harmless no-op), and this edge
    /// must never erase a fact already active on the binding going into the
    /// call just because the call happened. A genuine reassignment of the
    /// same binding between two calls still separates their carriers on its
    /// own account, unaffected by this edge's own non-killing kind:
    /// `assignment_expression` emits an `Assignment` effect at the
    /// reassignment's own point (`SemanticEffect::Assignment { target:
    /// binding, .. }`, matched to `ValueFlowRelationKind::Assignment` in
    /// `relation_matches_event`), which
    /// `value_flow::client::kills_target` treats as an unconditional kill of
    /// the binding's prior facts whenever source and target differ -- and
    /// that kill fires strictly later in program order than any call before
    /// it, so it discards whatever this edge contributed earlier regardless.
    pub(in crate::analyzer::java::semantic) fn emit_receiver_write_back(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        receiver_value: ValueId,
    ) -> Result<(), JavaLoweringError> {
        let Some((binding, _)) = self.lexical_reference_binding(node) else {
            return Ok(());
        };
        if binding != receiver_value {
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source: receiver_value,
                    target: binding,
                },
            )?;
        }
        Ok(())
    }

    pub(super) fn call_dispatch(&self, call: Node<'tree>) -> CallTargetDispatch {
        if call.kind() == "explicit_constructor_invocation" {
            return constructor_chaining_dispatch();
        }
        if call.kind() != "method_invocation" {
            return CallTargetDispatch::Special;
        }
        let receiver = call.child_by_field_name("object");
        if receiver.is_some_and(|node| node.kind() == "super") {
            return CallTargetDispatch::Special;
        }
        let qualifier = receiver.and_then(|receiver| self.source_qualifier(receiver));
        if receiver.is_some() {
            let Some(qualifier) = &qualifier else {
                return CallTargetDispatch::Unspecified;
            };
            if !qualifier.is_value {
                return CallTargetDispatch::Static;
            }
        }
        // A same-name local private/static declaration does not prove which
        // overload is selected: an inherited virtual overload may apply.
        // Exact target resolution owns that proof at query time.
        match qualifier.map(|qualifier| qualifier.owner.kind()) {
            Some("interface_declaration") => CallTargetDispatch::Interface,
            Some("class_declaration") => CallTargetDispatch::Virtual,
            _ => CallTargetDispatch::Unspecified,
        }
    }

    pub(in crate::analyzer::java::semantic) fn resolution_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callee: ValueId,
        call_site: CallSiteId,
        resolution: &CallableTargetResolution,
    ) -> Result<(), JavaLoweringError> {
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

    pub(in crate::analyzer::java::semantic) fn source_point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        effects: Vec<SemanticEffect>,
    ) -> Result<ProgramPointId, JavaLoweringError> {
        brokk_bifrost_analysis::analyzer::semantic::structural_identity::source_point(
            &mut self.session,
            builder,
            node,
            effects,
            Some(self.structural_node_index),
        )
    }

    pub(in crate::analyzer::java::semantic) fn record_source_point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
    ) -> Result<(), JavaLoweringError> {
        brokk_bifrost_analysis::analyzer::semantic::structural_identity::record_source_point(
            &mut self.session,
            builder,
            node,
            point,
            Some(self.structural_node_index),
        )
    }

    pub(in crate::analyzer::java::semantic) fn point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        effects: Vec<SemanticEffect>,
    ) -> Result<ProgramPointId, JavaLoweringError> {
        let metadata = self.mapping(builder, node)?;
        self.session.add_point(builder, metadata, effects)
    }

    pub(in crate::analyzer::java::semantic) fn mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<PointMetadata, JavaLoweringError> {
        self.session.add_node_mapping(builder, node)
    }

    fn value_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<PointMetadata, JavaLoweringError> {
        let anchor = source_anchor(node, 0).map_err(JavaLoweringError::Invalid)?;
        self.session
            .add_mapping(builder, anchor, SourceMappingKind::Exact)
    }

    pub(in crate::analyzer::java::semantic) fn field_access_is_type_qualifier(
        &self,
        node: Node<'tree>,
    ) -> bool {
        if self
            .source_qualifier(node)
            .is_some_and(|qualifier| qualifier.is_value)
        {
            return false;
        }
        java_field_access_is_type_qualifier(
            node,
            self.prepared.source(),
            |root| self.root_identifier_is_value(root, node),
            |root| self.type_name_roots.contains(root),
        )
    }

    /// Whether this exact field-access syntax is Java's built-in array
    /// `length` property rather than an object field with the same name.
    ///
    /// The proof is intentionally syntax-backed: the field node must spell
    /// `length`, and the receiver must either construct/cast an array here or
    /// resolve to a lexical binding whose declaration contains array type
    /// syntax. Unknown receiver types keep the ordinary FieldMemory lowering.
    pub(in crate::analyzer::java::semantic) fn field_access_is_array_length(
        &self,
        node: Node<'tree>,
    ) -> bool {
        let Some(field) = node.child_by_field_name("field") else {
            return false;
        };
        if node_text(self.prepared.source(), field) != Some("length") {
            return false;
        }
        node.child_by_field_name("object")
            .is_some_and(|object| self.expression_is_array(object))
    }

    pub(in crate::analyzer::java::semantic) fn expression_is_array(
        &self,
        node: Node<'tree>,
    ) -> bool {
        match node.kind() {
            "array_creation_expression" => true,
            "identifier" => {
                if let Some((value, _)) = self.lexical_reference_binding(node) {
                    self.array_values.contains(&value)
                } else {
                    self.enclosing_field_declaration(node)
                        .is_some_and(|field| field.is_array)
                }
            }
            "field_access" => {
                let Some(object) = node.child_by_field_name("object") else {
                    return false;
                };
                let Some(field) = node.child_by_field_name("field") else {
                    return false;
                };
                object.kind() == "this"
                    && self
                        .enclosing_field_declaration(field)
                        .is_some_and(|field| field.is_array)
            }
            "parenthesized_expression" => {
                first_named_child(node).is_some_and(|inner| self.expression_is_array(inner))
            }
            "cast_expression" => node
                .child_by_field_name("type")
                .is_some_and(crate::analyzer::java::java_type_syntax_is_array),
            _ => false,
        }
    }

    /// The unambiguous field declared directly on the type enclosing this
    /// exact identifier. This fact is useful both for implicit-field memory
    /// identity and for array-type proof; callers apply lexical-shadowing,
    /// static, or receiver restrictions appropriate to their syntax shape.
    fn enclosing_field_declaration(
        &self,
        node: Node<'tree>,
    ) -> Option<FieldDeclarationAnchor<'tree>> {
        if node.kind() != "identifier" {
            return None;
        }
        let name = node_text(self.prepared.source(), node)?;
        let owner = enclosing_type_node(node)?;
        self.field_declaration_anchors
            .get(&(owner.id(), name.into()))
            .copied()
    }

    fn root_identifier_is_value(&self, name: &str, access: Node<'tree>) -> bool {
        if self.local_at(name, access.start_byte()).is_some() || self.parameters.contains_key(name)
        {
            return true;
        }
        let Some(owner) = enclosing_type_node(access) else {
            return false;
        };
        self.field_declaration_anchors
            .contains_key(&(owner.id(), name.into()))
    }

    pub(in crate::analyzer::java::semantic) fn memory_member_locator(
        &self,
        node: Node<'tree>,
        object: Node<'tree>,
    ) -> Result<(SemanticLocator, bool), JavaLoweringError> {
        let procedure = self.session.locator();
        let occurrence_anchor = source_anchor(node, 0).map_err(JavaLoweringError::Invalid)?;
        let declaration_anchor = node_text(self.prepared.source(), object)
            .and_then(|name| self.local_at(name, object.start_byte()))
            .and_then(|base| {
                let ty = *self.local_type_nodes.get(&base)?;
                let owner_name = self.local_types.get(&base)?;
                let owner = self.source_type_named(owner_name, ty)?;
                let name = node_text(self.prepared.source(), node)?;
                self.field_declaration_anchors
                    .get(&(owner.id(), name.into()))
                    .copied()
            })
            .map(|field| field.anchor)
            .or_else(|| {
                (object.kind() == "this")
                    .then(|| self.enclosing_field_declaration(node))
                    .flatten()
                    .map(|field| field.anchor)
            })
            .or_else(|| self.array_element_field_anchor(object, node));
        Ok(field_member_locator(
            procedure,
            occurrence_anchor,
            declaration_anchor,
        ))
    }

    /// Resolve a member access whose receiver is a local array element through
    /// the declared component type. The receiver is intentionally limited to
    /// a direct identifier-backed local array and a single structured
    /// `array_type` node; parameters, aliases, inferred values, and nested
    /// expressions retain the ordinary occurrence locator and identity gap.
    /// This is a syntax-backed declaration proof, not a name-based fallback.
    fn array_element_field_anchor(
        &self,
        object: Node<'tree>,
        field: Node<'tree>,
    ) -> Option<SourceAnchor> {
        if object.kind() != "array_access" {
            return None;
        }
        let array = object.child_by_field_name("array")?;
        if array.kind() != "identifier" {
            return None;
        }
        let name = node_text(self.prepared.source(), array)?;
        let array_value = self.local_at(name, array.start_byte())?;
        let array_type = self.local_type_nodes.get(&array_value)?;
        if array_type.kind() != "array_type" {
            return None;
        }
        let element_type = array_type.child_by_field_name("element")?;
        let owner = node_text(self.prepared.source(), element_type)?;
        let field_name = node_text(self.prepared.source(), field)?;
        let owner = self.source_type_named(owner, element_type)?;
        self.field_declaration_anchors
            .get(&(owner.id(), field_name.into()))
            .map(|field| field.anchor)
    }

    pub(in crate::analyzer::java::semantic) fn add_field_identity_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
    ) -> Result<(), JavaLoweringError> {
        self.session.add_unknown_field_identity_gap(
            builder,
            point,
            location,
            "field occurrence is structured, but its declaration identity is not yet resolved",
        )?;
        Ok(())
    }

    pub(in crate::analyzer::java::semantic) fn metadata(
        &self,
        point: ProgramPointId,
    ) -> Result<PointMetadata, JavaLoweringError> {
        self.session.metadata(point)
    }

    pub(in crate::analyzer::java::semantic) fn value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: SemanticValueKind,
    ) -> Result<ValueId, JavaLoweringError> {
        self.session.add_value(builder, point, kind)
    }

    pub(in crate::analyzer::java::semantic) fn append_effect(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        effect: SemanticEffect,
    ) -> Result<(), JavaLoweringError> {
        self.session.append_effect(builder, point, effect)
    }

    pub(in crate::analyzer::java::semantic) fn add_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        kind: SemanticGapKind,
        detail: &str,
    ) -> Result<(), JavaLoweringError> {
        self.session
            .add_gap(builder, point, subject, capability, kind, detail)?;
        Ok(())
    }
}
