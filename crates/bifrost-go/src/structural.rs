//! Go structural spec for `query_code`.

use crate::syntax::first_named_child;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    attach_positional_argument_roles, attach_role_with_derived_name, attach_terminal_callee,
    field_name_in_parent, unquoted_string_content_span,
};
use brokk_bifrost_core::analyzer::structural::callable::CallSiteContext;
use brokk_bifrost_core::analyzer::structural::edges::{
    INVERSE_REFERENCE_EDGE_SUPPORT, ReferenceEdgeSupport,
};
use brokk_bifrost_core::analyzer::structural::facts::Span;
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
use brokk_bifrost_core::analyzer::structural::materialization::{
    DeclarationMaterializationSupport, NO_MATERIALIZATION_SUPPORT,
};
use brokk_bifrost_core::analyzer::structural::occurrences::{
    OccurrenceRole, OccurrenceRoleSupport,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    BindingActivation, BindingKind, EnvironmentAxis, HoistingClass, LexicalEnvironmentSupport,
    ScopeFormation, default_scope_formation,
};
use brokk_bifrost_core::analyzer::structural::result_use::{
    CallResultUse, CallResultUseFact, CallResultUseIndex, CallResultUseOpenReason,
    CallResultUseSite, IntentionalDiscardKind,
};
use brokk_bifrost_core::analyzer::structural::routes::{
    IdentityRouteSupport, NO_IDENTITY_ROUTE_SUPPORT,
};
use brokk_bifrost_core::analyzer::structural::spec::{
    BindingCandidateVerdict, LoopChildFrequency, RoleSink, StructuralSpec,
};
use brokk_bifrost_core::analyzer::tree_walk::{
    ParentIndex, node_range, unwrap_parenthesized_expression_with,
};
use brokk_bifrost_core::analyzer::{Language, Range};
use brokk_bifrost_core::hash::HashMap;
use tree_sitter::Node;

#[derive(Debug, Default)]
pub struct GoStructuralSpec;

pub static GO_STRUCTURAL_SPEC: GoStructuralSpec = GoStructuralSpec;

/// Classify the syntax around one exact Go call expression.  Result arity is
/// deliberately not guessed here: the site default applies to every semantic
/// result port, while blank-assignment overrides are keyed by ordinal.
pub fn go_call_result_use(call: Node<'_>, source: &str) -> CallResultUseSite {
    let default = if call.has_error() || has_recovery_ancestor(call) {
        CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax)
    } else if has_deferred_ancestor(call) {
        CallResultUse::Open(CallResultUseOpenReason::DeferredContext)
    } else {
        let mut expression = call;
        loop {
            let Some(parent) = expression.parent() else {
                break CallResultUse::Open(CallResultUseOpenReason::UnclassifiedSyntax);
            };
            if parent.is_error() || parent.is_missing() {
                break CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax);
            }
            match parent.kind() {
                "parenthesized_expression"
                    if first_named_child(parent).is_some_and(|child| child == expression) =>
                {
                    expression = parent;
                }
                "expression_statement"
                    if first_named_child(parent).is_some_and(|child| child == expression) =>
                {
                    break CallResultUse::Discarded;
                }
                "for_clause"
                    if matches!(
                        field_name_in_parent(parent, expression),
                        Some("initializer" | "update")
                    ) =>
                {
                    break CallResultUse::Discarded;
                }
                "expression_list" => {
                    if let Some(site) = go_assignment_result_use(call, parent, source) {
                        return site;
                    }
                    expression = parent;
                }
                "go_statement" | "defer_statement" => {
                    break CallResultUse::Open(CallResultUseOpenReason::DeferredContext);
                }
                "func_literal" => {
                    break CallResultUse::Open(CallResultUseOpenReason::DeferredContext);
                }
                _ => break CallResultUse::Consumed,
            }
        }
    };
    CallResultUseSite::new(call.start_byte(), call.end_byte(), default)
}

fn has_recovery_ancestor(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if parent.is_error() || parent.is_missing() {
            return true;
        }
        node = parent;
    }
    false
}

fn has_deferred_ancestor(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if parent.kind() == "func_literal" {
            return true;
        }
        node = parent;
    }
    false
}

fn go_assignment_result_use(
    call: Node<'_>,
    right: Node<'_>,
    source: &str,
) -> Option<CallResultUseSite> {
    if !matches!(
        right.parent()?.kind(),
        "assignment_statement" | "short_var_declaration"
    ) || right.parent()?.child_by_field_name("right")?.id() != right.id()
    {
        return None;
    }
    let assignment = right.parent()?;
    let left = assignment.child_by_field_name("left")?;
    let right_index = right
        .named_children(&mut right.walk())
        .filter(|child| !child.is_extra())
        .position(|child| transparent_parenthesized_expression(child) == call)?;
    let right_count = right
        .named_children(&mut right.walk())
        .filter(|child| !child.is_extra())
        .count();
    let left_children = left
        .named_children(&mut left.walk())
        .filter(|child| !child.is_extra())
        .collect::<Vec<_>>();
    let mut overrides = Vec::new();
    if right_count == 1 && right_index == 0 {
        for (ordinal, target) in left_children.into_iter().enumerate() {
            if target.kind() == "identifier"
                && target
                    .utf8_text(source.as_bytes())
                    .is_ok_and(|text| text == "_")
            {
                overrides.push(CallResultUseFact {
                    result_ordinal: u32::try_from(ordinal).expect("Go result ordinal fits u32"),
                    result_use: CallResultUse::IntentionalDiscard(
                        IntentionalDiscardKind::GoBlankAssignment,
                    ),
                });
            }
        }
    } else if let Some(target) = left_children.get(right_index)
        && target.kind() == "identifier"
        && target
            .utf8_text(source.as_bytes())
            .is_ok_and(|text| text == "_")
    {
        overrides.push(CallResultUseFact {
            // Each expression in a multi-expression RHS supplies its own port zero.
            result_ordinal: 0,
            result_use: CallResultUse::IntentionalDiscard(
                IntentionalDiscardKind::GoBlankAssignment,
            ),
        });
    }
    Some(
        CallResultUseSite::new(call.start_byte(), call.end_byte(), CallResultUse::Consumed)
            .with_overrides(overrides),
    )
}

/// One source-snapshot index of exact Go call spans.
#[derive(Debug, Clone)]
pub struct GoCallResultUseIndex {
    inner: CallResultUseIndex,
}

impl GoCallResultUseIndex {
    pub fn new(root: Node<'_>, source: &str) -> Self {
        let mut sites = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" {
                sites.push(go_call_result_use(node, source));
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
        }
        Self {
            inner: CallResultUseIndex::new(sites),
        }
    }

    pub fn at_span(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<&CallResultUseSite, CallResultUseOpenReason> {
        self.inner.at_span(start_byte, end_byte)
    }
}

const GO_KIND_TABLE: &[(&str, NormalizedKind)] = &[
    ("comment", NormalizedKind::Comment),
    ("call_expression", NormalizedKind::Call),
    ("go_statement", NormalizedKind::ConcurrentSpawn),
    ("selector_expression", NormalizedKind::FieldAccess),
    ("composite_literal", NormalizedKind::CollectionLiteral),
    ("literal_value", NormalizedKind::CollectionLiteral),
    ("keyed_element", NormalizedKind::CollectionEntry),
    ("function_declaration", NormalizedKind::Function),
    ("method_declaration", NormalizedKind::Method),
    ("func_literal", NormalizedKind::Lambda),
    ("type_spec", NormalizedKind::Class),
    ("type_alias", NormalizedKind::Declaration),
    ("assignment_statement", NormalizedKind::Assignment),
    ("short_var_declaration", NormalizedKind::Assignment),
    ("var_spec", NormalizedKind::Assignment),
    ("const_spec", NormalizedKind::Assignment),
    ("import_declaration", NormalizedKind::Import),
    ("identifier", NormalizedKind::Identifier),
    ("field_identifier", NormalizedKind::Identifier),
    ("package_identifier", NormalizedKind::Identifier),
    ("type_identifier", NormalizedKind::Identifier),
    ("interpreted_string_literal", NormalizedKind::StringLiteral),
    ("raw_string_literal", NormalizedKind::StringLiteral),
    ("int_literal", NormalizedKind::NumericLiteral),
    ("float_literal", NormalizedKind::NumericLiteral),
    ("true", NormalizedKind::BooleanLiteral),
    ("false", NormalizedKind::BooleanLiteral),
    ("nil", NormalizedKind::NullLiteral),
    ("iota", NormalizedKind::Identifier),
    ("return_statement", NormalizedKind::Return),
    ("if_statement", NormalizedKind::If),
    ("for_statement", NormalizedKind::Loop),
    // Explicit and implicit blocks: a braced block, each case clause, and a
    // switch, whose initializer is scoped to the whole switch.
    ("block", NormalizedKind::Block),
    ("expression_case", NormalizedKind::Block),
    ("type_case", NormalizedKind::Block),
    ("communication_case", NormalizedKind::Block),
    ("default_case", NormalizedKind::Block),
    ("expression_switch_statement", NormalizedKind::Block),
    ("type_switch_statement", NormalizedKind::Block),
];

fn expression_name_node<'tree>(expression: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = expression;
    loop {
        match current.kind() {
            "identifier" | "field_identifier" | "package_identifier" | "type_identifier" => {
                return Some(current);
            }
            "selector_expression" => current = current.child_by_field_name("field")?,
            "call_expression" => current = current.child_by_field_name("function")?,
            "qualified_type" => current = current.child_by_field_name("name")?,
            "parenthesized_expression" | "expression_list" => current = first_named_child(current)?,
            _ => return None,
        }
    }
}

fn call_callee_expression<'tree>(mut expression: Node<'tree>) -> Node<'tree> {
    loop {
        expression = match expression.kind() {
            "index_expression" => {
                let Some(operand) = expression.child_by_field_name("operand") else {
                    return expression;
                };
                operand
            }
            "parenthesized_expression" => {
                let Some(inner) = first_named_child(expression) else {
                    return expression;
                };
                inner
            }
            _ => return expression,
        };
    }
}

fn transparent_parenthesized_expression<'tree>(expression: Node<'tree>) -> Node<'tree> {
    unwrap_parenthesized_expression_with(expression, first_named_child)
}

fn attach_call_roles(sink: &mut RoleSink<'_>, node: Node<'_>) {
    if let Some(function) = node.child_by_field_name("function") {
        let callee = call_callee_expression(function);
        attach_terminal_callee(sink, function, expression_name_node(callee));
        if callee.kind() == "selector_expression"
            && let Some(operand) = callee.child_by_field_name("operand")
        {
            let operand = transparent_parenthesized_expression(operand);
            attach_role_with_derived_name(sink, Role::Receiver, operand, expression_name_node);
        }
    }
    if let Some(arguments) = node.child_by_field_name("arguments") {
        attach_positional_argument_roles(sink, arguments, expression_name_node);
    }
}

fn unquoted_go_string_span(node: Node<'_>) -> Option<Span> {
    if !matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) {
        return None;
    }
    unquoted_string_content_span(node)
}

fn attach_import_spec_module(sink: &mut RoleSink<'_>, import_spec: Node<'_>) {
    if let Some(path) = import_spec.child_by_field_name("path") {
        if let Some(name) = unquoted_go_string_span(path) {
            sink.role_named_span(Role::Module, path, name);
        } else {
            sink.role(Role::Module, path);
        }
    }
}

fn attach_import_modules(sink: &mut RoleSink<'_>, import: Node<'_>) {
    if import.kind() == "import_spec" {
        attach_import_spec_module(sink, import);
        return;
    }

    for index in 0..import.named_child_count() {
        let Some(child) = import.named_child(index) else {
            continue;
        };
        match child.kind() {
            "import_spec" => attach_import_spec_module(sink, child),
            "import_spec_list" => {
                for spec_index in 0..child.named_child_count() {
                    let Some(spec) = child.named_child(spec_index) else {
                        continue;
                    };
                    if spec.kind() == "import_spec" {
                        attach_import_spec_module(sink, spec);
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_go_blank_identifier(node: Node<'_>, source: &str) -> bool {
    node.kind() == "identifier"
        && node
            .utf8_text(source.as_bytes())
            .is_ok_and(|text| text == "_")
}

fn attach_role_target<'tree>(
    sink: &mut RoleSink<'_>,
    role: Role,
    target: Node<'tree>,
    names: &mut Vec<Node<'tree>>,
) {
    attach_role_with_derived_name(sink, role, target, expression_name_node);
    if let Some(name) = expression_name_node(target) {
        names.push(name);
    }
}

fn attach_role_targets<'tree>(
    sink: &mut RoleSink<'_>,
    role: Role,
    target: Node<'tree>,
) -> Vec<Node<'tree>> {
    let mut names = Vec::new();
    if target.kind() == "expression_list" {
        for index in 0..target.named_child_count() {
            let Some(child) = target.named_child(index) else {
                continue;
            };
            attach_role_target(sink, role, child, &mut names);
        }
    } else {
        attach_role_target(sink, role, target, &mut names);
    }
    names
}

fn attach_name_field_targets<'tree>(
    sink: &mut RoleSink<'_>,
    role: Role,
    node: Node<'tree>,
) -> Vec<Node<'tree>> {
    let mut names = Vec::new();
    let mut cursor = node.walk();
    for name in node.children_by_field_name("name", &mut cursor) {
        if !name.is_named() {
            continue;
        }
        attach_role_target(sink, role, name, &mut names);
    }
    names
}

fn attach_value_field_targets<'tree>(
    sink: &mut RoleSink<'_>,
    role: Role,
    node: Node<'tree>,
    field: &str,
) -> Vec<Node<'tree>> {
    node.child_by_field_name(field)
        .map(|target| attach_role_targets(sink, role, target))
        .unwrap_or_default()
}

fn add_go_binding_names(sink: &mut RoleSink<'_>, names: Vec<Node<'_>>) {
    let source = sink.source();
    for name in names {
        if !is_go_blank_identifier(name, source) {
            sink.add_name(name);
        }
    }
}

static GO_OCCURRENCE_ROLE_SUPPORT: OccurrenceRoleSupport = OccurrenceRoleSupport::NONE
    .supported(OccurrenceRole::MemberPosition)
    .supported(OccurrenceRole::Binder)
    .supported(OccurrenceRole::ValueReference)
    .supported(OccurrenceRole::ReceiverPosition);

/// Go derives its scope tree from the callable, loop, `if`, switch, case and
/// block facts in [`GO_KIND_TABLE`], and every binder it classifies states an
/// interval through [`go_binding_activation`]. Import binders and the package
/// clause are not derived.
static GO_LEXICAL_ENVIRONMENT_SUPPORT: LexicalEnvironmentSupport = LexicalEnvironmentSupport::NONE
    .supported(EnvironmentAxis::Scopes)
    .supported(EnvironmentAxis::BindingIntervals);

/// Whether `node` has a direct `:=` token child, which is what makes a range
/// or receive clause declare its left-hand names rather than assign them.
fn declares_with_walrus(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|child| child.kind() == ":=")
}

/// Whether an identifier is a Go binder: a parameter, receiver or result
/// name; a `:=` name; a function-local `var` or `const` name; a `:=` range or
/// receive name; or a type switch alias. A package-level `var` or `const`
/// names a package member, not a lexical binding.
fn go_is_binder(node: Node<'_>, parents: &ParentIndex<'_>, source: &str) -> bool {
    if node.kind() != "identifier" || is_go_blank_identifier(node, source) {
        return false;
    }
    let Some(parent) = parents.parent(node) else {
        return false;
    };
    let field = field_name_in_parent(parent, node);
    match parent.kind() {
        "parameter_declaration" | "variadic_parameter_declaration" => {
            field == Some("name")
                && parents
                    .parent(parent)
                    .and_then(|list| parents.parent(list))
                    .is_some_and(|owner| {
                        matches!(
                            owner.kind(),
                            "function_declaration" | "method_declaration" | "func_literal"
                        )
                    })
        }
        "var_spec" | "const_spec" => {
            field == Some("name")
                && std::iter::successors(parents.parent(parent), |node| parents.parent(*node))
                    .any(|ancestor| ancestor.kind() == "block")
        }
        "expression_list" => {
            let Some(owner) = parents.parent(parent) else {
                return false;
            };
            let side = field_name_in_parent(owner, parent);
            match owner.kind() {
                "short_var_declaration" => side == Some("left"),
                "range_clause" | "receive_statement" => {
                    side == Some("left") && declares_with_walrus(owner)
                }
                "type_switch_statement" => side == Some("alias"),
                _ => false,
            }
        }
        _ => false,
    }
}

// Collect declaration names once per lexical scope, in source order. RHS
// children are visited before the declaration becomes visible.
fn go_binding_context(
    root: Node<'_>,
    source: &str,
    max_work_items: usize,
    cancellation: Option<&brokk_bifrost_core::CancellationToken>,
    admission: Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    >,
) -> Result<
    CallSiteContext,
    brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
> {
    use brokk_bifrost_core::allocation_size::hash_table_heap_bytes;
    use brokk_bifrost_core::analyzer::structural::admission::{
        AdmissionFrame, NoopStructuralAdmission, try_insert, try_push, vec_bytes,
    };
    use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop as Stop;
    enum Event<'tree> {
        Enter(Node<'tree>, Option<Node<'tree>>, Option<Node<'tree>>, bool),
        Exit(Node<'tree>),
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NameKind {
        Value,
        Type,
        SwitchAlias,
    }
    struct UncertainFunction {
        scope_depth: usize,
        names: [bool; 4],
    }
    fn mark_uncertain(functions: &mut [UncertainFunction], active: &mut [usize; 4], index: usize) {
        if let Some(function) = functions.last_mut()
            && !function.names[index]
        {
            function.names[index] = true;
            active[index] += 1;
        }
    }
    fn predeclared_index(name: &str) -> Option<usize> {
        match name {
            "true" => Some(0),
            "false" => Some(1),
            "nil" => Some(2),
            "iota" => Some(3),
            _ => None,
        }
    }
    // Each charged scope corresponds to a normalized scope fact, each
    // declaration to a distinct identifier or type-declaration fact, and each
    // verdict to a distinct identifier fact. The select scope and repeated
    // type-switch aliases have no distinct corresponding fact and are free.
    fn charge(remaining: &mut usize) -> Result<(), Stop> {
        *remaining = remaining.checked_sub(1).ok_or(Stop::Exceeded)?;
        Ok(())
    }
    fn insert_verdict(
        verdicts: &mut HashMap<usize, BindingCandidateVerdict>,
        id: usize,
        verdict: BindingCandidateVerdict,
        remaining: &mut usize,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), Stop> {
        if !verdicts.contains_key(&id) {
            charge(remaining)?;
        }
        try_insert(verdicts, id, verdict, admission).map_err(Stop::Memory)?;
        Ok(())
    }
    // One stack entry per lexical scope that declares a name. Reassignments
    // in the same scope replace its top entry and do not grow the stack.
    fn declare<'source>(
        scopes: &mut [HashMap<&'source str, NameKind>],
        visible: &mut HashMap<&'source str, Vec<NameKind>>,
        name: &'source str,
        kind: NameKind,
        remaining: &mut usize,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Option<NameKind>, Stop> {
        let is_local = scopes.len() > 1;
        let prior = try_insert(
            scopes.last_mut().expect("file scope"),
            name,
            kind,
            admission,
        )
        .map_err(Stop::Memory)?;
        if is_local && prior.is_none() && kind != NameKind::SwitchAlias {
            charge(remaining)?;
        }
        if is_local {
            if prior.is_some() {
                *visible
                    .get_mut(name)
                    .expect("visible scope")
                    .last_mut()
                    .expect("binding") = kind;
            } else {
                if !visible.contains_key(name) {
                    try_insert(visible, name, Vec::new(), admission).map_err(Stop::Memory)?;
                }
                try_push(
                    visible.get_mut(name).expect("visible name"),
                    kind,
                    admission,
                )
                .map_err(Stop::Memory)?;
            }
        }
        Ok(prior)
    }
    fn scope(kind: &str) -> bool {
        matches!(
            kind,
            "block"
                | "if_statement"
                | "for_statement"
                | "expression_switch_statement"
                | "type_switch_statement"
                | "expression_case"
                | "type_case"
                | "communication_case"
                | "default_case"
                | "select_statement"
        )
    }
    let mut remaining = max_work_items;
    let mut noop = NoopStructuralAdmission;
    let mut frame = AdmissionFrame::new(admission.unwrap_or(&mut noop));
    // Same-file package declarations have package-wide scope, even before
    // their text. This syntax-only preparation cannot see other files.
    let mut package_names = HashMap::default();
    let mut declarations = Vec::new();
    for child in root.named_children(&mut root.walk()) {
        if matches!(
            child.kind(),
            "var_declaration" | "const_declaration" | "type_declaration" | "function_declaration"
        ) {
            try_push(&mut declarations, child, &mut frame).map_err(Stop::Memory)?;
        }
    }
    while let Some(declaration) = declarations.pop() {
        if cancellation.is_some_and(|token| token.is_cancelled()) {
            return Err(Stop::Cancelled);
        }
        match declaration.kind() {
            "var_spec" | "const_spec" | "type_spec" | "type_alias" | "function_declaration" => {
                let kind = if matches!(declaration.kind(), "type_spec" | "type_alias") {
                    NameKind::Type
                } else {
                    NameKind::Value
                };
                let mut cursor = declaration.walk();
                for name in declaration.children_by_field_name("name", &mut cursor) {
                    if !is_go_blank_identifier(name, source) {
                        let spelling = &source[name.start_byte()..name.end_byte()];
                        if !package_names.contains_key(spelling) {
                            charge(&mut remaining)?;
                        }
                        try_insert(&mut package_names, spelling, kind, &mut frame)
                            .map_err(Stop::Memory)?;
                    }
                }
            }
            _ => {
                for child in declaration.named_children(&mut declaration.walk()) {
                    try_push(&mut declarations, child, &mut frame).map_err(Stop::Memory)?;
                }
            }
        }
    }
    let declaration_bytes = vec_bytes::<Node<'_>>(declarations.capacity()).map_err(Stop::Memory)?;
    drop(declarations);
    frame.release(declaration_bytes);
    let mut scopes: Vec<HashMap<&str, NameKind>> = Vec::new();
    try_push(&mut scopes, HashMap::default(), &mut frame).map_err(Stop::Memory)?;
    let mut visible = HashMap::default();
    let mut uncertain_functions: Vec<UncertainFunction> = Vec::new();
    let mut active_uncertainty = [0usize; 4];
    let mut verdicts = HashMap::default();
    let mut stack = Vec::new();
    try_push(
        &mut stack,
        Event::Enter(root, None, None, false),
        &mut frame,
    )
    .map_err(Stop::Memory)?;
    while let Some(event) = stack.pop() {
        if cancellation.is_some_and(|token| token.is_cancelled()) {
            return Err(Stop::Cancelled);
        }
        match event {
            Event::Enter(node, parent, grandparent, type_expression) => {
                if matches!(node.kind(), "function_declaration" | "method_declaration") {
                    // The function fact owns this signature-wide type scope;
                    // its body still gets a separate scope for value binders.
                    charge(&mut remaining)?;
                    try_push(&mut scopes, HashMap::default(), &mut frame).map_err(Stop::Memory)?;
                    if let Some(parameters) = node.child_by_field_name("type_parameters") {
                        for parameter in parameters.named_children(&mut parameters.walk()) {
                            if cancellation.is_some_and(|token| token.is_cancelled()) {
                                return Err(Stop::Cancelled);
                            }
                            if parameter.kind() != "type_parameter_declaration" {
                                continue;
                            }
                            let mut cursor = parameter.walk();
                            for name in parameter.children_by_field_name("name", &mut cursor) {
                                if matches!(name.kind(), "identifier" | "type_identifier")
                                    && !is_go_blank_identifier(name, source)
                                {
                                    declare(
                                        &mut scopes,
                                        &mut visible,
                                        &source[name.byte_range()],
                                        NameKind::Type,
                                        &mut remaining,
                                        &mut frame,
                                    )?;
                                }
                            }
                        }
                    }
                    if node.kind() == "method_declaration"
                        && let Some(receiver) = node.child_by_field_name("receiver")
                    {
                        for parameter in receiver.named_children(&mut receiver.walk()) {
                            if cancellation.is_some_and(|token| token.is_cancelled()) {
                                return Err(Stop::Cancelled);
                            }
                            if let Some(generic) = parameter
                                .child_by_field_name("type")
                                .and_then(crate::declarations::go_generic_receiver_type)
                                && let Some(arguments) =
                                    generic.child_by_field_name("type_arguments")
                            {
                                for element in arguments.named_children(&mut arguments.walk()) {
                                    if cancellation.is_some_and(|token| token.is_cancelled()) {
                                        return Err(Stop::Cancelled);
                                    }
                                    let name = if element.kind() == "type_elem" {
                                        first_named_child(element)
                                    } else {
                                        Some(element)
                                    };
                                    if let Some(name) = name
                                        && matches!(name.kind(), "identifier" | "type_identifier")
                                        && !is_go_blank_identifier(name, source)
                                    {
                                        declare(
                                            &mut scopes,
                                            &mut visible,
                                            &source[name.byte_range()],
                                            NameKind::Type,
                                            &mut remaining,
                                            &mut frame,
                                        )?;
                                    }
                                }
                            }
                        }
                    }
                }
                if scope(node.kind()) {
                    if node.kind() != "select_statement" {
                        charge(&mut remaining)?;
                    }
                    try_push(&mut scopes, HashMap::default(), &mut frame).map_err(Stop::Memory)?;
                    if node.kind() == "block"
                        && let Some(owner) = parent
                        && matches!(
                            owner.kind(),
                            "function_declaration" | "method_declaration" | "func_literal"
                        )
                        && owner.child_by_field_name("body") == Some(node)
                    {
                        try_push(
                            &mut uncertain_functions,
                            UncertainFunction {
                                scope_depth: scopes.len(),
                                names: [false; 4],
                            },
                            &mut frame,
                        )
                        .map_err(Stop::Memory)?;
                        let mut parts = Vec::new();
                        for field in ["parameters", "receiver", "result"] {
                            if let Some(part) = owner.child_by_field_name(field) {
                                // An unnamed result can itself be a function type;
                                // its parameter names belong to that type, not this body.
                                if field == "result" && part.kind() != "parameter_list" {
                                    continue;
                                }
                                try_push(&mut parts, part, &mut frame).map_err(Stop::Memory)?;
                            }
                        }
                        while let Some(part) = parts.pop() {
                            if cancellation.is_some_and(|token| token.is_cancelled()) {
                                return Err(Stop::Cancelled);
                            }
                            if matches!(
                                part.kind(),
                                "parameter_declaration" | "variadic_parameter_declaration"
                            ) {
                                let mut cursor = part.walk();
                                for name in part.children_by_field_name("name", &mut cursor) {
                                    if name.kind() == "identifier"
                                        && !is_go_blank_identifier(name, source)
                                    {
                                        declare(
                                            &mut scopes,
                                            &mut visible,
                                            &source[name.start_byte()..name.end_byte()],
                                            NameKind::Value,
                                            &mut remaining,
                                            &mut frame,
                                        )?;
                                    }
                                }
                            } else {
                                for child in part.named_children(&mut part.walk()) {
                                    try_push(&mut parts, child, &mut frame)
                                        .map_err(Stop::Memory)?;
                                }
                            }
                        }
                        let bytes =
                            vec_bytes::<Node<'_>>(parts.capacity()).map_err(Stop::Memory)?;
                        drop(parts);
                        frame.release(bytes);
                    }
                }
                // Go type-switch aliases are visible in each case. Their
                // distinct binding identities remain tracked by #17972.
                if node.kind() == "statement_list"
                    && parent.is_some_and(|p| matches!(p.kind(), "type_case" | "default_case"))
                    && let Some(owner) = grandparent.filter(|p| p.kind() == "type_switch_statement")
                    && let Some(alias) = owner.child_by_field_name("alias")
                {
                    for name in alias.named_children(&mut alias.walk()) {
                        if let Some(index) = predeclared_index(name.kind()) {
                            mark_uncertain(
                                &mut uncertain_functions,
                                &mut active_uncertainty,
                                index,
                            );
                        } else if name.kind() == "identifier"
                            && !is_go_blank_identifier(name, source)
                        {
                            declare(
                                &mut scopes,
                                &mut visible,
                                &source[name.start_byte()..name.end_byte()],
                                NameKind::SwitchAlias,
                                &mut remaining,
                                &mut frame,
                            )?;
                        }
                    }
                }
                // Local type names shadow enclosing value names in Go's single
                // lexical namespace, but cannot themselves prove a receiver.
                if matches!(node.kind(), "type_spec" | "type_alias")
                    && let Some(name) = node.child_by_field_name("name")
                {
                    declare(
                        &mut scopes,
                        &mut visible,
                        &source[name.start_byte()..name.end_byte()],
                        NameKind::Type,
                        &mut remaining,
                        &mut frame,
                    )?;
                }
                // A grammar literal token can be a user binding when its
                // predeclared spelling is shadowed in the value namespace.
                if matches!(node.kind(), "true" | "false" | "nil" | "iota") {
                    let spelling = &source[node.start_byte()..node.end_byte()];
                    let index = predeclared_index(spelling).expect("predeclared token");
                    let declaration_lhs = parent.is_some_and(|list| {
                        list.kind() == "expression_list"
                            && grandparent.is_some_and(|owner| {
                                (owner.kind() == "short_var_declaration"
                                    || (matches!(
                                        owner.kind(),
                                        "range_clause" | "receive_statement"
                                    ) && declares_with_walrus(owner)))
                                    && owner.child_by_field_name("left") == Some(list)
                                    || (owner.kind() == "type_switch_statement"
                                        && owner.child_by_field_name("alias") == Some(list))
                            })
                    });
                    let local = visible
                        .get(spelling)
                        .and_then(|names| names.last())
                        .copied();
                    let found = local.or_else(|| package_names.get(spelling).copied());
                    let verdict = if declaration_lhs || active_uncertainty[index] != 0 {
                        Some(BindingCandidateVerdict::Open)
                    } else {
                        match found {
                            Some(NameKind::Value | NameKind::SwitchAlias) => {
                                Some(BindingCandidateVerdict::Binding)
                            }
                            Some(NameKind::Type) if local.is_none() => {
                                Some(BindingCandidateVerdict::ValueItem)
                            }
                            Some(NameKind::Type) => Some(BindingCandidateVerdict::Open),
                            None => None,
                        }
                    };
                    if let Some(verdict) = verdict {
                        insert_verdict(
                            &mut verdicts,
                            node.id(),
                            verdict,
                            &mut remaining,
                            &mut frame,
                        )?;
                    }
                }
                // Local shadows take precedence over same-file package names.
                if node.kind() == "selector_expression"
                    && let Some(operand) = node.child_by_field_name("operand")
                {
                    let operand = transparent_parenthesized_expression(operand);
                    if operand.kind() == "identifier" && !is_go_blank_identifier(operand, source) {
                        let spelling = &source[operand.start_byte()..operand.end_byte()];
                        let local = visible.get(spelling).and_then(|names| names.last());
                        let verdict = match local {
                            Some(NameKind::Value | NameKind::SwitchAlias) => {
                                BindingCandidateVerdict::Binding
                            }
                            Some(NameKind::Type) => BindingCandidateVerdict::Open,
                            None => match package_names.get(spelling) {
                                Some(NameKind::Value | NameKind::SwitchAlias) => {
                                    BindingCandidateVerdict::Binding
                                }
                                Some(NameKind::Type) => BindingCandidateVerdict::ValueItem,
                                None => BindingCandidateVerdict::Open,
                            },
                        };
                        insert_verdict(
                            &mut verdicts,
                            operand.id(),
                            verdict,
                            &mut remaining,
                            &mut frame,
                        )?;
                    }
                }
                // Bare expression identifiers share one lexical verdict.
                // Declaration left sides are assigned separately on exit.
                let declaration_left = parent.is_some_and(|p| {
                    matches!(
                        p.kind(),
                        "parameter_declaration"
                            | "variadic_parameter_declaration"
                            | "type_parameter_declaration"
                            | "var_spec"
                            | "const_spec"
                            | "function_declaration"
                            | "method_declaration"
                            | "type_spec"
                            | "type_alias"
                            | "labeled_statement"
                            | "goto_statement"
                            | "break_statement"
                            | "continue_statement"
                            | "package_clause"
                            | "import_spec"
                    ) || (p.kind() == "expression_list"
                        && grandparent.is_some_and(|owner| {
                            (owner.kind() == "short_var_declaration"
                                || (matches!(owner.kind(), "range_clause" | "receive_statement")
                                    && declares_with_walrus(owner)))
                                && owner.child_by_field_name("left") == Some(p)
                                || owner.kind() == "type_switch_statement"
                                    && owner.child_by_field_name("alias") == Some(p)
                        }))
                });
                if (node.kind() == "identifier" && !declaration_left
                    || node.kind() == "type_identifier" && type_expression)
                    && !is_go_blank_identifier(node, source)
                    && !verdicts.contains_key(&node.id())
                {
                    let spelling = &source[node.start_byte()..node.end_byte()];
                    let found = visible
                        .get(spelling)
                        .and_then(|names| names.last())
                        .copied()
                        .or_else(|| package_names.get(spelling).copied());
                    let verdict = match found {
                        Some(NameKind::Value | NameKind::SwitchAlias) => {
                            BindingCandidateVerdict::Binding
                        }
                        Some(NameKind::Type) => BindingCandidateVerdict::ValueItem,
                        None => BindingCandidateVerdict::Open,
                    };
                    insert_verdict(
                        &mut verdicts,
                        node.id(),
                        verdict,
                        &mut remaining,
                        &mut frame,
                    )?;
                }
                try_push(&mut stack, Event::Exit(node), &mut frame).map_err(Stop::Memory)?;
                let mut cursor = node.walk();
                if cursor.goto_last_child() {
                    loop {
                        if cancellation.is_some_and(|token| token.is_cancelled()) {
                            return Err(Stop::Cancelled);
                        }
                        let child = cursor.node();
                        if child.is_named() {
                            let child_type_expression = match node.kind() {
                                "argument_list" => true,
                                "type_instantiation_expression" => {
                                    node.child_by_field_name("type") == Some(child)
                                }
                                "call_expression" => {
                                    node.child_by_field_name("function") == Some(child)
                                }
                                "type_conversion_expression" => {
                                    node.child_by_field_name("type") == Some(child)
                                }
                                "parenthesized_type" => type_expression,
                                "generic_type" => {
                                    type_expression
                                        && node.child_by_field_name("type") == Some(child)
                                }
                                _ => false,
                            };
                            try_push(
                                &mut stack,
                                Event::Enter(child, Some(node), parent, child_type_expression),
                                &mut frame,
                            )
                            .map_err(Stop::Memory)?;
                        }
                        if !cursor.goto_previous_sibling() {
                            break;
                        }
                    }
                }
            }
            Event::Exit(node) => {
                if node.kind() == "short_var_declaration" {
                    if let Some(left) = node.child_by_field_name("left") {
                        for name in left.named_children(&mut left.walk()) {
                            if let Some(index) = predeclared_index(name.kind()) {
                                mark_uncertain(
                                    &mut uncertain_functions,
                                    &mut active_uncertainty,
                                    index,
                                );
                                continue;
                            }
                            if name.kind() != "identifier" || is_go_blank_identifier(name, source) {
                                continue;
                            }
                            let spelling = &source[name.start_byte()..name.end_byte()];
                            let prior = declare(
                                &mut scopes,
                                &mut visible,
                                spelling,
                                NameKind::Value,
                                &mut remaining,
                                &mut frame,
                            )?;
                            // This declaration and its verdict refer to the same
                            // identifier fact; charge that fact only once.
                            if prior.is_none() && scopes.len() > 1 {
                                remaining += 1;
                            }
                            let verdict = if prior == Some(NameKind::Value) {
                                BindingCandidateVerdict::ValueItem
                            } else {
                                BindingCandidateVerdict::Binding
                            };
                            insert_verdict(
                                &mut verdicts,
                                name.id(),
                                verdict,
                                &mut remaining,
                                &mut frame,
                            )?;
                        }
                    }
                } else if matches!(node.kind(), "receive_statement" | "range_clause")
                    && declares_with_walrus(node)
                {
                    if let Some(left) = node.child_by_field_name("left") {
                        for name in left.named_children(&mut left.walk()) {
                            if let Some(index) = predeclared_index(name.kind()) {
                                mark_uncertain(
                                    &mut uncertain_functions,
                                    &mut active_uncertainty,
                                    index,
                                );
                            } else if name.kind() == "identifier"
                                && !is_go_blank_identifier(name, source)
                            {
                                declare(
                                    &mut scopes,
                                    &mut visible,
                                    &source[name.start_byte()..name.end_byte()],
                                    NameKind::Value,
                                    &mut remaining,
                                    &mut frame,
                                )?;
                            }
                        }
                    }
                } else if matches!(node.kind(), "var_spec" | "const_spec") {
                    let mut cursor = node.walk();
                    for name in node.children_by_field_name("name", &mut cursor) {
                        if name.kind() == "identifier" && !is_go_blank_identifier(name, source) {
                            declare(
                                &mut scopes,
                                &mut visible,
                                &source[name.start_byte()..name.end_byte()],
                                NameKind::Value,
                                &mut remaining,
                                &mut frame,
                            )?;
                        }
                    }
                }
                if node.kind() == "type_switch_statement"
                    && let Some(alias) = node.child_by_field_name("alias")
                {
                    for name in alias.named_children(&mut alias.walk()) {
                        if let Some(index) = predeclared_index(name.kind()) {
                            mark_uncertain(
                                &mut uncertain_functions,
                                &mut active_uncertainty,
                                index,
                            );
                        }
                    }
                }
                if scope(node.kind())
                    || matches!(node.kind(), "function_declaration" | "method_declaration")
                {
                    if let Some(function) =
                        uncertain_functions.pop_if(|function| function.scope_depth == scopes.len())
                    {
                        for (index, uncertain) in function.names.into_iter().enumerate() {
                            if uncertain {
                                active_uncertainty[index] -= 1;
                            }
                        }
                    }
                    let names = scopes.pop().unwrap();
                    for name in names.keys() {
                        let bindings = visible.get_mut(name).expect("visible scope");
                        bindings.pop().expect("scope binding");
                        // Keep empty stacks in the append-only admitted map;
                        // a later scope can reuse their backing allocation.
                    }
                    let bytes = hash_table_heap_bytes(
                        names.capacity(),
                        std::mem::size_of::<(&str, NameKind)>(),
                    );
                    drop(names);
                    frame.release(bytes);
                }
            }
        }
    }
    let retained = hash_table_heap_bytes(
        verdicts.capacity(),
        std::mem::size_of::<(usize, BindingCandidateVerdict)>(),
    );
    frame.transfer(retained);
    Ok(CallSiteContext::with_binding_candidate_verdicts(verdicts))
}

/// The binding one Go binder token introduces, and the interval it is in
/// effect over.
///
/// A parameter, receiver or named result is in effect over its whole
/// function. A `:=`, `var` or `const` name is in effect from the end of its
/// statement or spec to the end of its block, so `x := x` reads an outer `x`.
/// A `:=` range variable is in effect over the loop body, a select receive
/// name after its receive statement, and a type switch alias from its first
/// case onward. Per-clause alias identities remain tracked by #17972.
///
fn go_binding_activation(binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
    let binding = |kind, hoisting, activation| {
        Some(BindingActivation {
            kind,
            hoisting,
            activation,
        })
    };
    let after = |node: Node<'_>| Range {
        start_byte: node.end_byte(),
        end_byte: scope.end_byte,
        start_line: node.end_position().row + 1,
        end_line: scope.end_line,
    };
    let parent = binder.parent()?;
    match parent.kind() {
        "parameter_declaration" | "variadic_parameter_declaration" => {
            binding(BindingKind::Parameter, HoistingClass::ScopeWide, scope)
        }
        "var_spec" | "const_spec" => binding(
            BindingKind::Local,
            HoistingClass::SourceOrder,
            after(parent),
        ),
        "expression_list" => {
            let owner = parent.parent()?;
            match owner.kind() {
                "short_var_declaration" => {
                    binding(BindingKind::Local, HoistingClass::SourceOrder, after(owner))
                }
                "range_clause" => binding(
                    BindingKind::LoopVariable,
                    HoistingClass::DeclaredHead,
                    node_range(owner.parent()?.child_by_field_name("body")?),
                ),
                "receive_statement" => {
                    binding(BindingKind::Local, HoistingClass::SourceOrder, after(owner))
                }
                "type_switch_statement" => {
                    let mut cursor = owner.walk();
                    let first_case = owner
                        .named_children(&mut cursor)
                        .find(|child| matches!(child.kind(), "type_case" | "default_case"));
                    let (start_byte, start_line) = first_case.map_or_else(
                        || (owner.end_byte(), owner.end_position().row + 1),
                        |case| (case.start_byte(), case.start_position().row + 1),
                    );
                    binding(
                        BindingKind::PatternBinder,
                        HoistingClass::SourceOrder,
                        Range {
                            start_byte,
                            end_byte: scope.end_byte,
                            start_line,
                            end_line: scope.end_line,
                        },
                    )
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Classify the selector member token in a Go `selector_expression`.
///
/// The Go grammar gives a selector its two semantic positions as named
/// fields: `operand` is the receiver and `field` is the member. Keeping this
/// check on the field relationship means a declaration, keyed literal, label,
/// or ordinary identifier with the same spelling cannot be mistaken for a
/// member occurrence.
/// Classify one identifier's occurrence role.
///
/// Takes the walk's parent index rather than calling `Node::parent`: this runs
/// for every identifier fact in the file, and tree-sitter recovers a parent by
/// re-descending from the root, so asking directly is quadratic in file size.
/// On goqu's vendored 248k-line `sqlite3-binding.c` that was 97% of process CPU
/// and timed out 100 probes at the 600s budget.
fn go_is_selector_operand<'tree>(node: Node<'tree>, parents: &ParentIndex<'tree>) -> bool {
    let mut operand = node;
    while let Some(wrapper) = parents.parent(operand) {
        if wrapper.kind() != "parenthesized_expression"
            || first_named_child(wrapper) != Some(operand)
        {
            break;
        }
        operand = wrapper;
    }
    parents.parent(operand).is_some_and(|selector| {
        selector.kind() == "selector_expression"
            && selector.child_by_field_name("operand") == Some(operand)
    })
}

fn go_occurrence_role<'tree>(
    node: Node<'tree>,
    parents: &ParentIndex<'tree>,
    source: &str,
) -> Option<OccurrenceRole> {
    if !matches!(
        node.kind(),
        "identifier" | "field_identifier" | "package_identifier" | "type_identifier"
    ) {
        return None;
    }

    let parent = parents.parent(node)?;
    if parent.kind() == "selector_expression" && field_name_in_parent(parent, node) == Some("field")
    {
        return Some(OccurrenceRole::MemberPosition);
    }
    if is_go_blank_identifier(node, source) {
        return None;
    }
    if go_is_binder(node, parents, source) {
        return Some(OccurrenceRole::Binder);
    }
    if node.kind() != "identifier" {
        return None;
    }
    if go_is_selector_operand(node, parents) {
        return Some(OccurrenceRole::ReceiverPosition);
    }
    if matches!(
        parent.kind(),
        "package_clause"
            | "import_spec"
            | "labeled_statement"
            | "goto_statement"
            | "break_statement"
            | "continue_statement"
            | "function_declaration"
            | "method_declaration"
            | "type_spec"
            | "type_alias"
            | "parameter_declaration"
            | "variadic_parameter_declaration"
            | "type_parameter_declaration"
            | "var_spec"
            | "const_spec"
            | "field_declaration"
    ) {
        return None;
    }
    Some(OccurrenceRole::ValueReference)
}

impl StructuralSpec for GoStructuralSpec {
    fn call_site_context(&self, root: Node<'_>, source: &str) -> CallSiteContext {
        go_binding_context(root, source, usize::MAX, None, None).expect("unbounded Go preparation")
    }

    fn call_site_context_limited_with_admission(
        &self,
        root: Node<'_>,
        source: &str,
        max_work_items: usize,
        cancellation: Option<&brokk_bifrost_core::CancellationToken>,
        admission: Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
        >,
    ) -> Result<
        CallSiteContext,
        brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
    > {
        go_binding_context(root, source, max_work_items, cancellation, admission)
    }

    fn call_site_context_limited(
        &self,
        root: Node<'_>,
        source: &str,
        max_work_items: usize,
        cancellation: Option<&brokk_bifrost_core::CancellationToken>,
    ) -> Result<
        CallSiteContext,
        brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop,
    > {
        go_binding_context(root, source, max_work_items, cancellation, None)
    }

    fn language(&self) -> Language {
        Language::Go
    }

    fn supports_boolean_literal_value(&self) -> bool {
        true
    }

    fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
        GO_KIND_TABLE
    }

    fn loop_child_frequency(&self, loop_node: Node<'_>, child: Node<'_>) -> LoopChildFrequency {
        use LoopChildFrequency::{Descend, OncePerEntry, PerIteration, Unknown};
        if loop_node.kind() != "for_statement" {
            return Unknown;
        }
        let Some(parent) = child.parent() else {
            return Unknown;
        };
        let is_field = |field| parent.child_by_field_name(field) == Some(child);
        if parent == loop_node {
            if is_field("body") {
                PerIteration
            } else if matches!(child.kind(), "for_clause" | "range_clause") {
                Descend
            } else {
                // The grammar's only other named direct child is the bare condition.
                PerIteration
            }
        } else if parent.parent() == Some(loop_node) {
            match parent.kind() {
                "for_clause" if is_field("initializer") => OncePerEntry,
                "for_clause" if is_field("condition") || is_field("update") => PerIteration,
                "range_clause" if is_field("right") => OncePerEntry,
                "range_clause" if is_field("left") => PerIteration,
                _ => Unknown,
            }
        } else {
            Unknown
        }
    }

    fn reparse_grammar_gap(
        &self,
        source: &str,
        tree: &tree_sitter::Tree,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<tree_sitter::Tree> {
        crate::parse::go_reparse_grammar_gap(source, tree, cancellation)
    }

    fn refine_kind(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        _enclosing: Option<NormalizedKind>,
        _source: &str,
        context: &brokk_bifrost_core::analyzer::structural::callable::CallSiteContext,
    ) -> NormalizedKind {
        if matches!(node.kind(), "true" | "false" | "nil" | "iota")
            && context.binding_candidate_verdict_at(node.id()).is_some()
        {
            return NormalizedKind::Identifier;
        }
        // An uninitialized `var_spec` or `const_spec` (for example `var x int`
        // or an implicit-iota `const` entry) emits only `Declaration` (#15165).
        if kind == NormalizedKind::Assignment
            && matches!(node.kind(), "var_spec" | "const_spec")
            && node.child_by_field_name("value").is_none()
        {
            NormalizedKind::Declaration
        } else {
            kind
        }
    }

    fn secondary_kind(
        &self,
        node: Node<'_>,
        primary_kind: NormalizedKind,
    ) -> Option<NormalizedKind> {
        // Initialized Go `var_spec` and `const_spec` bindings keep primary
        // kind `Assignment` for `:left`/`:right` queries and also satisfy
        // `Declaration` (#15165). Pure `assignment_statement` reassignments
        // and `short_var_declaration` (`:=`, which can reassign an existing
        // variable alongside a new one in the same block) stay `Assignment`
        // alone at the syntax layer.
        (primary_kind == NormalizedKind::Assignment
            && matches!(node.kind(), "var_spec" | "const_spec"))
        .then_some(NormalizedKind::Declaration)
    }

    fn should_extract(&self, node: Node<'_>, _kind: NormalizedKind) -> bool {
        node.kind() != "literal_value"
            || !node
                .parent()
                .is_some_and(|parent| parent.kind() == "composite_literal")
    }

    fn supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        &[
            (NormalizedKind::CollectionEntry, Role::Key),
            (NormalizedKind::CollectionEntry, Role::Value),
        ]
    }

    fn supports_role(&self, role: Role) -> bool {
        !matches!(
            role,
            Role::Kwarg | Role::Decorator | Role::Iterable | Role::Block
        )
    }

    fn occurrence_role_support(&self) -> &OccurrenceRoleSupport {
        &GO_OCCURRENCE_ROLE_SUPPORT
    }

    fn withholds_ambiguous_occurrence_roles(&self, roles: &[OccurrenceRole]) -> bool {
        (roles.contains(&OccurrenceRole::ValueReference)
            && (roles.contains(&OccurrenceRole::TypeOperand)
                || roles.contains(&OccurrenceRole::LabelOrKey)))
            || (roles.contains(&OccurrenceRole::ReceiverPosition)
                && roles.contains(&OccurrenceRole::PathSegment))
    }

    fn lexical_environment_support(&self) -> &LexicalEnvironmentSupport {
        &GO_LEXICAL_ENVIRONMENT_SUPPORT
    }

    /// An `if` statement is an implicit block: a name its initializer
    /// declares is in effect in every branch and nowhere after.
    fn scope_formation(&self, kind: NormalizedKind) -> ScopeFormation {
        if kind == NormalizedKind::If {
            ScopeFormation::BindingScope
        } else {
            default_scope_formation(kind)
        }
    }

    fn binding_activation(&self, binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
        go_binding_activation(binder, scope)
    }

    fn materialization_support(&self) -> &DeclarationMaterializationSupport {
        &NO_MATERIALIZATION_SUPPORT
    }

    fn reference_edge_support(&self) -> &ReferenceEdgeSupport {
        &INVERSE_REFERENCE_EDGE_SUPPORT
    }

    fn identity_route_support(&self) -> &IdentityRouteSupport {
        &NO_IDENTITY_ROUTE_SUPPORT
    }

    fn extract(&self, node: Node<'_>, kind: NormalizedKind, sink: &mut RoleSink<'_>) {
        let predeclared = matches!(node.kind(), "true" | "false" | "nil" | "iota");
        let type_candidate = node.kind() == "type_identifier"
            && sink.binding_candidate_verdict_at(node.id()).is_some();
        let verdict = sink.binding_candidate_verdict_at(node.id());
        let role = if type_candidate {
            Some(OccurrenceRole::ValueReference)
        } else if predeclared {
            verdict.map(|_| {
                if go_is_selector_operand(node, sink.parents()) {
                    OccurrenceRole::ReceiverPosition
                } else {
                    OccurrenceRole::ValueReference
                }
            })
        } else {
            go_occurrence_role(node, sink.parents(), sink.source())
        };
        if let Some(mut role) = role {
            let redeclared = role == OccurrenceRole::Binder
                && sink.binding_candidate_verdict_at(node.id())
                    == Some(BindingCandidateVerdict::ValueItem);
            if redeclared {
                role = OccurrenceRole::ValueReference;
            }
            let parents = sink.parents();
            let parent = parents.parent(node);
            let mut ambiguous = if role == OccurrenceRole::ReceiverPosition
                && sink.binding_candidate_verdict_at(node.id())
                    != Some(BindingCandidateVerdict::Binding)
            {
                Some(OccurrenceRole::PathSegment)
            } else if verdict == Some(BindingCandidateVerdict::Open) {
                Some(OccurrenceRole::TypeOperand)
            } else {
                None
            };
            if role == OccurrenceRole::ValueReference
                && let Some(parent) = parent
                && parent.kind() == "literal_element"
                && let Some(keyed) = parents.parent(parent)
                && keyed.kind() == "keyed_element"
                && keyed.child_by_field_name("key") == Some(parent)
            {
                let literal = parents.parent(keyed);
                let owner = literal.and_then(|n| parents.parent(n));
                let ty = owner
                    .filter(|n| n.kind() == "composite_literal")
                    .and_then(|n| n.child_by_field_name("type"));
                match ty.map(|n| n.kind()) {
                    Some("struct_type") => {
                        role = OccurrenceRole::LabelOrKey;
                        ambiguous = None;
                    }
                    Some(
                        "map_type" | "array_type" | "implicit_length_array_type" | "slice_type",
                    ) => {}
                    _ => ambiguous = Some(OccurrenceRole::LabelOrKey),
                }
            }
            let suppress_occurrence = verdict == Some(BindingCandidateVerdict::ValueItem)
                && (role == OccurrenceRole::ReceiverPosition
                    || (role == OccurrenceRole::ValueReference
                        && !redeclared
                        && ambiguous != Some(OccurrenceRole::LabelOrKey)));
            if !suppress_occurrence {
                sink.occurrence_role(node, role);
                if let Some(role) = ambiguous {
                    sink.occurrence_role(node, role);
                }
            }
        }
        match kind {
            NormalizedKind::CollectionLiteral => {
                let body = if node.kind() == "composite_literal" {
                    node.child_by_field_name("body")
                } else {
                    Some(node)
                };
                if let Some(body) = body {
                    let mut cursor = body.walk();
                    for child in body
                        .named_children(&mut cursor)
                        .filter(|child| child.kind() != "comment")
                    {
                        if !sink.should_continue() {
                            break;
                        }
                        let target = if child.kind() == "literal_element" {
                            first_named_child(child).unwrap_or(child)
                        } else {
                            child
                        };
                        sink.role(Role::Element, target);
                    }
                }
            }
            NormalizedKind::CollectionEntry => {
                for (field, role) in [("key", Role::Key), ("value", Role::Value)] {
                    if let Some(child) = node.child_by_field_name(field) {
                        let target = if child.kind() == "literal_element" {
                            first_named_child(child).unwrap_or(child)
                        } else {
                            child
                        };
                        sink.role(role, target);
                    }
                }
            }
            NormalizedKind::Call => attach_call_roles(sink, node),
            NormalizedKind::ConcurrentSpawn => {
                if let Some(call) = first_named_child(node)
                    && call.kind() == "call_expression"
                {
                    attach_call_roles(sink, call);
                }
            }
            NormalizedKind::FieldAccess => {
                if let Some(field) = node.child_by_field_name("field") {
                    sink.set_name(field);
                    sink.role_named(Role::Field, field, field);
                }
                if let Some(operand) = node.child_by_field_name("operand") {
                    let operand = transparent_parenthesized_expression(operand);
                    attach_role_with_derived_name(
                        sink,
                        Role::Object,
                        operand,
                        expression_name_node,
                    );
                }
            }
            NormalizedKind::Function
            | NormalizedKind::Method
            | NormalizedKind::Class
            | NormalizedKind::Declaration => {
                if matches!(node.kind(), "var_spec" | "const_spec") {
                    let mut cursor = node.walk();
                    let names: Vec<_> = node
                        .children_by_field_name("name", &mut cursor)
                        .filter(|name| name.is_named())
                        .collect();
                    add_go_binding_names(sink, names);
                } else if let Some(name) = node.child_by_field_name("name") {
                    sink.set_name(name);
                }
            }
            NormalizedKind::Assignment => {
                let left_names = match node.kind() {
                    "var_spec" | "const_spec" => attach_name_field_targets(sink, Role::Left, node),
                    _ => attach_value_field_targets(sink, Role::Left, node, "left"),
                };
                add_go_binding_names(sink, left_names);
                match node.kind() {
                    "var_spec" | "const_spec" => {
                        attach_value_field_targets(sink, Role::Right, node, "value");
                    }
                    _ => {
                        attach_value_field_targets(sink, Role::Right, node, "right");
                    }
                }
            }
            NormalizedKind::Return => {
                if let Some(values) = first_named_child(node) {
                    attach_role_targets(sink, Role::Value, values);
                }
            }
            NormalizedKind::Import => attach_import_modules(sink, node),
            NormalizedKind::Identifier => sink.set_name(node),
            _ => {}
        }
    }
}

#[cfg(test)]
mod structural_spec_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::structural::adapter_helpers::assert_kind_table_matches_grammar;

    fn parse(source: &str) -> tree_sitter::Tree {
        crate::declarations::parse_go_tree(source)
    }

    #[test]
    fn binding_preparation_reports_cancellation_and_memory_refusal() {
        use brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission;
        use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop;
        use brokk_bifrost_core::execution_memory_budget::{
            MemoryBudgetExceeded, MemoryBudgetScope,
        };
        struct Refuse;
        impl StructuralAdmission for Refuse {
            fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
                Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: 0,
                    capacity_bytes: 0,
                })
            }
            fn release(&mut self, _: usize) {}
        }
        let source = "package p\nfunc f(x int) { x, y := 1, 2; _ = y }";
        let tree = parse(source);
        let token = brokk_bifrost_core::CancellationToken::new();
        token.cancel();
        assert!(matches!(
            go_binding_context(tree.root_node(), source, usize::MAX, Some(&token), None),
            Err(StructuralFactCollectorStop::Cancelled)
        ));
        assert!(matches!(
            go_binding_context(
                tree.root_node(),
                source,
                usize::MAX,
                None,
                Some(&mut Refuse)
            ),
            Err(StructuralFactCollectorStop::Memory(_))
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17946: Go binding preparation must honor the structural work limit"
    )]
    fn binding_preparation_respects_work_limit() {
        use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollectorStop;
        let source = "package p\nfunc f(x int) { y := x; _ = y }";
        let tree = parse(source);
        let spec = GoStructuralSpec;
        for limit in [0, 2] {
            assert!(matches!(
                spec.call_site_context_limited(tree.root_node(), source, limit, None),
                Err(StructuralFactCollectorStop::Exceeded)
            ));
            assert!(matches!(
                spec.call_site_context_limited_with_admission(
                    tree.root_node(),
                    source,
                    limit,
                    None,
                    None
                ),
                Err(StructuralFactCollectorStop::Exceeded)
            ));
        }
        assert!(
            spec.call_site_context_limited(tree.root_node(), source, 1000, None)
                .is_ok()
        );
        // Repeated traversal through transparent wrappers must not consume the
        // fact allowance: the index contains a package name, function and body
        // scopes, binder and read.
        let wrapped = "package p\nfunc f(x int) { _ = (((x))) }";
        let wrapped_tree = parse(wrapped);
        assert!(matches!(
            spec.call_site_context_limited(wrapped_tree.root_node(), wrapped, 4, None),
            Err(StructuralFactCollectorStop::Exceeded)
        ));
        assert!(
            spec.call_site_context_limited(wrapped_tree.root_node(), wrapped, 5, None)
                .is_ok()
        );
        assert!(
            spec.call_site_context_limited_with_admission(
                wrapped_tree.root_node(),
                wrapped,
                5,
                None,
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn go_kind_table_matches_grammar() {
        let grammar: tree_sitter::Language = tree_sitter_go::LANGUAGE.into();
        assert_kind_table_matches_grammar(grammar, "tree-sitter-go", GO_KIND_TABLE);
    }

    #[test]
    fn selector_members_are_member_positions_and_near_misses_are_not() {
        let source = concat!(
            "package example\n\n",
            "type Widget struct {\n",
            "\tMember int\n",
            "}\n\n",
            "func render(receiver Widget, label string) int {\n",
            "\tvalue := receiver.Member\n",
            "\tkeyed := Widget{Member: value}\n",
            "label: for value < 2 {\n",
            "\t\tbreak label\n",
            "\t}\n",
            "\treturn value + unrelated\n",
            "}\n",
        );
        let tree = parse(source);
        let mut selectors = Vec::new();
        let mut identifiers = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "selector_expression" {
                selectors.push(node);
            }
            if matches!(
                node.kind(),
                "identifier" | "field_identifier" | "package_identifier" | "type_identifier"
            ) {
                identifiers.push(node);
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
        }

        // Same index the extraction driver builds; the classifier must answer
        // exactly what `Node::parent` answered before it was threaded through.
        let parents = ParentIndex::new(tree.root_node());

        assert_eq!(selectors.len(), 1, "fixture should contain one selector");
        let selector = selectors[0];
        let member = selector
            .child_by_field_name("field")
            .expect("selector member");
        let receiver = selector
            .child_by_field_name("operand")
            .expect("selector receiver");
        assert_eq!(
            go_occurrence_role(member, &parents, source),
            Some(OccurrenceRole::MemberPosition)
        );
        assert_eq!(
            go_occurrence_role(receiver, &parents, source),
            Some(OccurrenceRole::ReceiverPosition)
        );

        let keyed_member = identifiers
            .iter()
            .copied()
            .find(|node| {
                node.parent().is_some_and(|literal| {
                    literal.parent().is_some_and(|keyed| {
                        keyed.kind() == "keyed_element"
                            && keyed.child_by_field_name("key") == Some(literal)
                    })
                })
            })
            .expect("keyed literal member name");
        assert_ne!(
            go_occurrence_role(keyed_member, &parents, source),
            Some(OccurrenceRole::MemberPosition)
        );

        for identifier in identifiers {
            let parent = identifier.parent();
            let is_selector_member = parent.is_some_and(|parent| {
                parent.kind() == "selector_expression"
                    && field_name_in_parent(parent, identifier) == Some("field")
            });
            if !is_selector_member {
                assert_ne!(
                    go_occurrence_role(identifier, &parents, source),
                    Some(OccurrenceRole::MemberPosition),
                    "non-selector identifier at {} must not be a member position",
                    identifier.start_byte()
                );
            }
        }

        assert!(
            GO_STRUCTURAL_SPEC
                .occurrence_role_support()
                .is_supported(OccurrenceRole::MemberPosition)
        );
        assert!(
            GO_STRUCTURAL_SPEC
                .occurrence_role_support()
                .iter()
                .filter(|(_, support)| support.is_supported())
                .all(|(role, _)| matches!(
                    role,
                    OccurrenceRole::MemberPosition
                        | OccurrenceRole::Binder
                        | OccurrenceRole::ValueReference
                        | OccurrenceRole::ReceiverPosition
                ))
        );
    }
}

#[cfg(test)]
mod result_use_tests {
    use super::{GoCallResultUseIndex, go_call_result_use};
    use brokk_bifrost_core::analyzer::structural::result_use::{
        CallResultUse, IntentionalDiscardKind,
    };
    use tree_sitter::Parser;

    fn tree(source: &str) -> tree_sitter::Tree {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("Go grammar");
        parser.parse(source, None).expect("Go tree")
    }

    fn calls(source: &str) -> Vec<(usize, String, CallResultUse)> {
        let tree = tree(source);
        let mut found = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" {
                found.push((
                    node.start_byte(),
                    source[node.byte_range()].to_owned(),
                    go_call_result_use(node, source).for_port(0),
                ));
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
        }
        found.sort_by_key(|(start, _, _)| *start);
        found
    }

    #[test]
    fn direct_statement_loop_slots_and_nested_near_misses_are_distinct() {
        let source = concat!(
            "package p\n",
            "func sink(intValue int) {}\n",
            "func run() int {\n",
            "    f()\n",
            "    for f(); ready(); f() {}\n",
            "    sink(f())\n",
            "    return f()\n",
            "}\n",
        );
        let result = calls(source);
        assert_eq!(result[0].2, CallResultUse::Discarded);
        assert_eq!(result[1].2, CallResultUse::Discarded);
        assert_eq!(result[2].2, CallResultUse::Consumed);
        assert_eq!(result[3].2, CallResultUse::Discarded);
        assert_eq!(result[4].2, CallResultUse::Discarded);
        assert_eq!(result[5].2, CallResultUse::Consumed);
        assert_eq!(result[6].2, CallResultUse::Consumed);
    }

    #[test]
    fn blank_assignments_override_each_go_result_port() {
        let source = "package p\nfunc run() { _, _ = pair(); value, _ := pair(); }\n";
        let tree = tree(source);
        let mut pair_calls = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" {
                pair_calls.push(node);
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
        }
        pair_calls.sort_by_key(|node| node.start_byte());
        let first = go_call_result_use(pair_calls[0], source);
        assert!(matches!(
            first.for_port(0),
            CallResultUse::IntentionalDiscard(IntentionalDiscardKind::GoBlankAssignment)
        ));
        assert!(matches!(
            first.for_port(1),
            CallResultUse::IntentionalDiscard(IntentionalDiscardKind::GoBlankAssignment)
        ));
        let second = go_call_result_use(pair_calls[1], source);
        assert_eq!(second.for_port(0), CallResultUse::Consumed);
        assert!(matches!(
            second.for_port(1),
            CallResultUse::IntentionalDiscard(IntentionalDiscardKind::GoBlankAssignment)
        ));
    }

    #[test]
    fn recovered_call_is_open_and_index_is_exact() {
        let source = "package p\nfunc run() { f(,); }\n";
        let tree = tree(source);
        assert!(tree.root_node().has_error());
        let call = {
            let mut stack = vec![tree.root_node()];
            let mut found = None;
            while let Some(node) = stack.pop() {
                if node.kind() == "call_expression" {
                    found = Some(node);
                    break;
                }
                brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(
                    node, &mut stack,
                );
            }
            found.expect("recovered call")
        };
        assert!(matches!(
            go_call_result_use(call, source).for_port(0),
            CallResultUse::Open(_)
        ));
        let index = GoCallResultUseIndex::new(tree.root_node(), source);
        assert!(index.at_span(call.start_byte(), call.end_byte()).is_ok());
    }
}

#[cfg(test)]
mod call_contract_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "a23aa6f37f80: quicksilver round 11 on brokk-bifrost-go: parentheses and per-call blank result ordinals"
    )]
    fn call_spans_and_result_ports_follow_go_expression_grammar() {
        let blank = CallResultUse::IntentionalDiscard(IntentionalDiscardKind::GoBlankAssignment);
        for (body, expected) in [
            ("(f())", vec![CallResultUse::Discarded]),
            ("(f() /* comment */)", vec![CallResultUse::Discarded]),
            ("_ = (f())", vec![blank]),
            ("x, _ = f(), g()", vec![CallResultUse::Consumed, blank]),
            (
                "func() { f() }()",
                vec![
                    CallResultUse::Discarded,
                    CallResultUse::Open(CallResultUseOpenReason::DeferredContext),
                ],
            ),
            (
                "defer sink(g())",
                vec![
                    CallResultUse::Open(CallResultUseOpenReason::DeferredContext),
                    CallResultUse::Consumed,
                ],
            ),
            (
                "sink(g())",
                vec![CallResultUse::Discarded, CallResultUse::Consumed],
            ),
        ] {
            let source = format!("package p\nfunc run() {{ {body} }}");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_go::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{body}");
            let index = GoCallResultUseIndex::new(tree.root_node(), &source);
            let mut stack = vec![tree.root_node()];
            let mut calls = Vec::new();
            while let Some(node) = stack.pop() {
                if node.kind() == "call_expression" {
                    calls.push(node);
                } else if node.kind() == "identifier" {
                    assert!(
                        index.at_span(node.start_byte(), node.end_byte()).is_err(),
                        "{body}"
                    );
                }
                stack.extend(node.named_children(&mut node.walk()));
            }
            calls.sort_by_key(|node| node.start_byte());
            assert_eq!(calls.len(), expected.len(), "{body}");
            for (call, expected) in calls.into_iter().zip(expected) {
                let site = index.at_span(call.start_byte(), call.end_byte()).unwrap();
                assert_eq!(
                    site.for_port(0),
                    expected,
                    "{body}: {}",
                    &source[call.byte_range()]
                );
                if body == "x, _ = f(), g()" {
                    assert_eq!(site.for_port(1), CallResultUse::Consumed);
                }
            }
        }
        let source = "unc run(){ if x { return g() } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut stack = vec![tree.root_node()];
        let mut count = 0;
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" && &source[node.byte_range()] == "g()" {
                count += 1;
                assert!(!node.has_error());
                assert_eq!(
                    go_call_result_use(node, source).for_port(0),
                    CallResultUse::Open(CallResultUseOpenReason::RecoveredSyntax)
                );
            }
            stack.extend(node.named_children(&mut node.walk()));
        }
        assert_eq!(count, 1);
    }
}

#[cfg(test)]
mod structural_grammar_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
    use brokk_bifrost_core::analyzer::structural::callable::CallSiteContext;
    use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollector;
    use brokk_bifrost_core::analyzer::structural::spec::CompiledKinds;

    #[test]
    fn structural_rows_agree_with_go_assignment_and_call_fields() {
        let source = "package p\nconst (\n A=1\n B\n)\nvar uninitialized int\nfunc run() { x,y = f(),g(); (obj.Method)() }\n";
        let grammar = tree_sitter_go::LANGUAGE.into();
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let context = CallSiteContext::default();
        let mut collector = StructuralFactCollector::new(
            &GO_STRUCTURAL_SPEC,
            source,
            &context,
            ParentIndex::new(tree.root_node()),
            usize::MAX,
            None,
        );
        let kinds = CompiledKinds::compile(&grammar, GO_KIND_TABLE);
        let mut occurrences = PrimarySourceFactCollector::new(source);
        let mut stack = vec![(tree.root_node(), None)];
        while let Some((node, parent)) = stack.pop() {
            let parent = collector
                .enter_syntax(node, parent, &kinds, &mut occurrences)
                .unwrap();
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed_as(
                node,
                &mut stack,
                |child| (child, parent),
            );
        }
        let rows = collector.finish(tree.root_node()).unwrap();
        let text = |id| {
            let range = occurrences.occurrence(id).range;
            &source[range.start_byte..range.end_byte]
        };
        let assignments = rows
            .nodes()
            .iter()
            .filter(|node| node.kind == NormalizedKind::Assignment)
            .map(|node| (text(node.occurrence), node.name.map(text)))
            .collect::<Vec<_>>();
        assert_eq!(
            assignments,
            [("A=1", Some("A")), ("x,y = f(),g()", Some("x"))]
        );
        let (id, call) = rows
            .nodes()
            .iter()
            .enumerate()
            .find(|(_, node)| text(node.occurrence) == "(obj.Method)()")
            .unwrap();
        assert_eq!(call.name.map(text), Some("Method"));
        let roles = rows.roles(u32::try_from(id).unwrap());
        assert!(
            roles
                .iter()
                .any(|role| role.role == Role::Receiver && text(role.occurrence) == "obj")
        );
        assert!(
            roles
                .iter()
                .any(|role| role.role == Role::Callee && role.name.map(text) == Some("Method"))
        );
        // The common query planner uses this capability to distinguish an
        // unsupported role from an authoritative empty role relation.
        assert!(GO_STRUCTURAL_SPEC.supports_role(Role::Element));
        assert!(GO_STRUCTURAL_SPEC.supports_role(Role::Receiver));
    }
}
