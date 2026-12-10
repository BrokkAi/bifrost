use brokk_bifrost_semantic::analyzer::semantic::inventory::{
    ProcedureTreeWalkOutcome, ProcedureWalkScopes, ProcedureWalkStep, walk_procedure_tree,
};

use crate::analyzer::kotlin::semantic::syntax::*;
use brokk_bifrost_jvm::kotlin::declarations::{KotlinClassLikeKind, kotlin_class_like_kind};

use crate::analyzer::kotlin::semantic::*;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::kotlin::semantic) enum CaptureGapReason {
    RelayedLocal,
    RelayedFormal,
    ImplicitIt,
    ClassScope,
    DestructuredBinder,
    OutsideBody,
}

impl CaptureGapReason {
    pub(in crate::analyzer::kotlin::semantic) fn detail(self) -> &'static str {
        match self {
            Self::RelayedLocal => {
                "a nested Kotlin closure reads a local outside its direct lexical parent"
            }
            Self::RelayedFormal => "Kotlin relayed formal capture is unsupported",
            Self::ImplicitIt => "Kotlin implicit it binding is not resolved",
            Self::ClassScope => {
                "a Kotlin closure in a class initializer reads a constructor parameter or class member"
            }
            Self::DestructuredBinder => "Kotlin destructured formal capture is unsupported",
            Self::OutsideBody => "Kotlin formal capture occurs outside the callable body",
        }
    }
}

#[derive(Clone)]
pub(in crate::analyzer::kotlin::semantic) struct ProcedureSpec<'tree> {
    pub(in crate::analyzer::kotlin::semantic) id: ProcedureId,
    pub(in crate::analyzer::kotlin::semantic) callable: Node<'tree>,
    pub(in crate::analyzer::kotlin::semantic) body: ProcedureBody<'tree>,
    pub(in crate::analyzer::kotlin::semantic) locator: SemanticLocator,
    pub(in crate::analyzer::kotlin::semantic) lexical_parent: Option<ProcedureId>,
    pub(in crate::analyzer::kotlin::semantic) kind: ProcedureKind,
    pub(in crate::analyzer::kotlin::semantic) properties: ProcedureProperties,
    pub(in crate::analyzer::kotlin::semantic) is_suspend: bool,
    pub(in crate::analyzer::kotlin::semantic) delegated: bool,
    pub(in crate::analyzer::kotlin::semantic) captures_receiver: bool,
    pub(in crate::analyzer::kotlin::semantic) captures: Box<[LexicalCaptureSpec<'tree>]>,
    pub(in crate::analyzer::kotlin::semantic) shared_bindings: Box<[(&'tree str, usize)]>,
    pub(in crate::analyzer::kotlin::semantic) ancestor_capture_gaps: Box<[CaptureGapReason]>,
    /// A name this procedure reads may be a capture or a local whose block
    /// scope the syntax does not decide.
    pub(in crate::analyzer::kotlin::semantic) capture_scope_gap: bool,
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::kotlin::semantic) struct LexicalCaptureSpec<'tree> {
    pub(in crate::analyzer::kotlin::semantic) name: &'tree str,
    pub(in crate::analyzer::kotlin::semantic) declaration_start: usize,
    pub(in crate::analyzer::kotlin::semantic) reference: Node<'tree>,
    pub(in crate::analyzer::kotlin::semantic) mutable: bool,
    pub(in crate::analyzer::kotlin::semantic) delegated: bool,
    pub(in crate::analyzer::kotlin::semantic) formal: bool,
}

/// What a procedure executes, already classified by the inventory so control
/// lowering never has to re-ask how a Kotlin body is spelled.
#[derive(Clone, Copy)]
pub(in crate::analyzer::kotlin::semantic) enum ProcedureBody<'tree> {
    /// A `statements` list: a `{ … }` function body, `init { … }`, a lambda, a
    /// `try`'s body, or a secondary constructor's block.
    Statements(Node<'tree>),
    /// One expression whose value is the procedure's result: `= expr`, a
    /// property initializer, a property delegate, or a lambda with a tail
    /// expression.
    Expression(Node<'tree>),
    /// Executable syntax that is neither, such as an `enum_entry`'s argument
    /// list, lowered as an ordinary statement.
    Statement(Node<'tree>),
    /// `{}` — nothing to lower between entry and normal exit.
    Empty(Node<'tree>),
}

impl<'tree> ProcedureBody<'tree> {
    /// The node body-local scans (local bindings, free `this`) start from.
    pub(in crate::analyzer::kotlin::semantic) const fn scan_root(self) -> Node<'tree> {
        match self {
            Self::Statements(node)
            | Self::Expression(node)
            | Self::Statement(node)
            | Self::Empty(node) => node,
        }
    }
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

#[derive(Clone)]
pub(in crate::analyzer::kotlin::semantic) struct NestedProcedureTarget {
    pub(in crate::analyzer::kotlin::semantic) id: ProcedureId,
    pub(in crate::analyzer::kotlin::semantic) receiver_capture_destination:
        Option<MemoryLocationId>,
    pub(in crate::analyzer::kotlin::semantic) captures: Box<[LexicalCaptureSource]>,
}

#[derive(Clone)]
pub(in crate::analyzer::kotlin::semantic) struct LexicalCaptureSource {
    pub(in crate::analyzer::kotlin::semantic) name: Box<str>,
    pub(in crate::analyzer::kotlin::semantic) declaration_start: usize,
    pub(in crate::analyzer::kotlin::semantic) mutable: bool,
    pub(in crate::analyzer::kotlin::semantic) formal: bool,
}

pub(in crate::analyzer::kotlin::semantic) type ProcedureEnumeration<'tree> =
    ProcedureInventoryOutcome<Vec<ProcedureSpec<'tree>>>;

use brokk_bifrost_analysis::analyzer::semantic::inventory::ProcedureInventoryPrepassStop as KotlinInventoryPrepassStop;

fn charge_kotlin_inventory_prepass(
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<(), KotlinInventoryPrepassStop> {
    brokk_bifrost_analysis::analyzer::semantic::inventory::charge_prepass(inventory, cancellation)
}

pub(in crate::analyzer::kotlin::semantic) fn enumerate_procedures<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<ProcedureEnumeration<'tree>, SemanticProviderError> {
    let source = prepared.source();
    let root = prepared.tree().root_node();
    let mut inventory =
        ProcedureInventoryBuilder::new(file, prepared.dialect(), root, "kotlin-source", budget)?;
    let root_path = inventory.root_path();
    let mut specs = match walk_procedure_tree(
        root,
        root_path,
        &mut inventory,
        cancellation,
        named_children,
        |frame, inventory| {
            let mut child_path = frame.declaration_path;
            if let Some(segment_kind) = declaration_container_kind(frame.node) {
                let name = declaration_container_name(source, frame.node);
                let anchor = source_anchor(frame.node, 0)
                    .map_err(SemanticProviderError::invalid_identity)?;
                child_path = inventory.push_container(
                    frame.declaration_path,
                    segment_kind,
                    name.as_deref(),
                    anchor,
                )?;
            }

            let mut child_parent = frame.lexical_parent;
            let mut value = None;
            if let Some(shape) = callable_shape(frame.node, frame.lexical_parent.is_some()) {
                let name = callable_name(source, frame.node, shape.kind);
                let anchor = source_anchor(frame.node, 0)
                    .map_err(SemanticProviderError::invalid_identity)?;
                let identity = match inventory.allocate_procedure(
                    child_path,
                    shape.segment_kind,
                    name.as_deref(),
                    anchor,
                )? {
                    Ok(identity) => identity,
                    Err(stop) => return Ok(ProcedureWalkStep::ExceededBudget(stop)),
                };
                let captures_receiver = if shape.kind == ProcedureKind::Lambda {
                    match body_contains_free_this(shape.body.scan_root(), cancellation) {
                        Ok(captures_receiver) => captures_receiver,
                        Err(LoweringCancelled) => return Ok(ProcedureWalkStep::Cancelled),
                    }
                } else {
                    false
                };
                value = Some(ProcedureSpec {
                    id: identity.id,
                    callable: frame.node,
                    body: shape.body,
                    locator: identity.locator,
                    lexical_parent: frame.lexical_parent,
                    kind: shape.kind,
                    properties: shape.properties,
                    is_suspend: shape.is_suspend,
                    delegated: shape.delegated,
                    captures_receiver,
                    captures: Box::new([]),
                    shared_bindings: Box::new([]),
                    ancestor_capture_gaps: Box::new([]),
                    capture_scope_gap: false,
                });
                child_parent = Some(identity.id);
                child_path = identity.declaration_path;
            }

            // JVM declarations pass their scope to every named child.
            // Body-ID overrides remain available to the other adapters.
            Ok(ProcedureWalkStep::Continue {
                value,
                scopes: ProcedureWalkScopes {
                    child_lexical_parent: child_parent,
                    child_declaration_path: child_path,
                    container_body: None,
                    callable_body: None,
                },
            })
        },
    )? {
        ProcedureTreeWalkOutcome::Complete(specs) => specs,
        ProcedureTreeWalkOutcome::ExceededBudget(stop) => return Ok(stop.into_outcome()),
        ProcedureTreeWalkOutcome::Cancelled => return Ok(inventory.cancelled()),
    };

    match populate_lexical_capture_specs(&mut specs, source, &mut inventory, cancellation) {
        Ok(()) => {}
        Err(KotlinInventoryPrepassStop::Budget(stop)) => return Ok(stop.into_outcome()),
        Err(KotlinInventoryPrepassStop::Cancelled) => return Ok(inventory.cancelled()),
    }
    Ok(inventory.complete(specs))
}

/// A lambda literal without explicit parameters may bind an implicit `it`.
fn lambda_without_parameters(node: Node<'_>) -> bool {
    node.kind() == "lambda_literal" && child_of_kind(node, "lambda_parameters").is_none()
}

/// Inventory locals and formals captured by a directly nested callable. A
/// mutable local needs one shared cell in its owner and a capture location in
/// the child.
fn populate_lexical_capture_specs<'tree>(
    specs: &mut [ProcedureSpec<'tree>],
    source: &'tree str,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<(), KotlinInventoryPrepassStop> {
    #[derive(Clone, Copy)]
    struct ParentBinding<'tree> {
        name: &'tree str,
        declaration_start: usize,
        visible_from: usize,
        scope_start: usize,
        scope_end: usize,
        mutable: bool,
        delegated: bool,
        formal: bool,
        unsupported: bool,
    }

    // `bindings` holds every binder whose block scope the syntax decides;
    // `undecided` holds the name and start of each binder whose scope it does
    // not.
    let mut bindings = vec![Vec::<ParentBinding<'tree>>::new(); specs.len()];
    let mut undecided = vec![Vec::<(&'tree str, usize)>::new(); specs.len()];
    for spec in specs.iter() {
        let mut found = Vec::new();
        let mut unscoped = Vec::new();
        if let Some(slots) =
            formal_parameter_slots_for_owner_with_nodes(Language::Kotlin, spec.callable, source)
        {
            for (slot, node) in slots {
                if slot.receiver {
                    continue;
                }
                // The shared Kotlin extractor currently yields a separate slot per
                // leaf of a destructuring lambda parameter. Its syntax still
                // identifies the multi-variable declaration as one binder.
                let mut enclosing = node.parent();
                let mut destructured = false;
                while let Some(parent) = enclosing {
                    if parent.id() == spec.callable.id() {
                        break;
                    }
                    if parent.kind() == "multi_variable_declaration" {
                        destructured = true;
                        break;
                    }
                    enclosing = parent.parent();
                }
                let unsupported = slot.names.len() != 1 || destructured;
                for name in &slot.names {
                    let name_node = if node.kind() == "simple_identifier" {
                        Some(node)
                    } else {
                        child_of_kind(node, "simple_identifier")
                    }
                    .filter(|identifier| node_text(source, *identifier) == Some(name.as_str()));
                    if let Some(name_node) = name_node {
                        found.push(ParentBinding {
                            name: node_text(source, name_node).expect("formal name source"),
                            declaration_start: node.start_byte(),
                            visible_from: spec.body.scan_root().start_byte(),
                            scope_start: spec.body.scan_root().start_byte(),
                            scope_end: spec.body.scan_root().end_byte(),
                            mutable: false,
                            delegated: false,
                            formal: true,
                            unsupported,
                        });
                    }
                }
            }
        }
        try_walk_named_tree_preorder_with_parent(spec.body.scan_root(), true, |node, parent| {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            if node.id() != spec.body.scan_root().id() && is_kotlin_nested_execution_boundary(node)
            {
                return Ok(WalkControl::SkipChildren);
            }
            if node.kind() == "variable_declaration" {
                let property = parent
                    .get()
                    .filter(|parent| parent.kind() == "property_declaration");
                let visible_from = property.map_or(node.end_byte(), |parent| parent.end_byte());
                let mutable = property
                    .and_then(|parent| child_of_kind(parent, "binding_pattern_kind"))
                    .and_then(|kind| node_text(source, kind))
                    == Some("var");
                let delegated = property
                    .is_some_and(|property| property_delegate_expression(property).is_some());
                for name_node in binding_names(node) {
                    let Some(name) = node_text(source, name_node) else {
                        continue;
                    };
                    match kotlin_local_scope(name_node) {
                        Some((scope_start, scope_end)) => found.push(ParentBinding {
                            name,
                            declaration_start: name_node.start_byte(),
                            visible_from,
                            scope_start,
                            scope_end,
                            mutable,
                            delegated,
                            formal: false,
                            unsupported: false,
                        }),
                        None => unscoped.push((name, name_node.start_byte())),
                    }
                }
            } else if node.kind() == "catch_block"
                && let Some(name_node) = child_of_kind(node, "simple_identifier")
                && let Some(name) = node_text(source, name_node)
            {
                match kotlin_local_scope(name_node) {
                    Some((scope_start, scope_end)) => found.push(ParentBinding {
                        name,
                        declaration_start: name_node.start_byte(),
                        visible_from: name_node.end_byte(),
                        scope_start,
                        scope_end,
                        mutable: false,
                        delegated: false,
                        formal: false,
                        unsupported: false,
                    }),
                    None => unscoped.push((name, name_node.start_byte())),
                }
            }
            Ok(WalkControl::Continue)
        })?;
        bindings[spec.id.index()] = found;
        undecided[spec.id.index()] = unscoped;
    }

    let mut captures = vec![Vec::<LexicalCaptureSpec<'tree>>::new(); specs.len()];
    let mut ancestor_capture_gaps = vec![Vec::<CaptureGapReason>::new(); specs.len()];
    let mut capture_scope_gaps = vec![false; specs.len()];
    let mut transitive_shared = vec![Vec::new(); specs.len()];
    let mut class_scope_names = HashMap::<usize, (HashSet<String>, HashSet<String>)>::default();
    let mut class_scopes = vec![None; specs.len()];
    for spec in specs.iter() {
        if !matches!(
            spec.kind,
            ProcedureKind::Lambda | ProcedureKind::Initializer
        ) {
            continue;
        }
        let mut syntax_parent = spec.callable.parent();
        let mut via_body = false;
        while let Some(node) = syntax_parent {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            if spec
                .lexical_parent
                .is_some_and(|parent| node.id() == specs[parent.index()].callable.id())
                || matches!(
                    node.kind(),
                    "function_declaration"
                        | "anonymous_function"
                        | "getter"
                        | "setter"
                        | "secondary_constructor"
                )
            {
                break;
            }
            if matches!(
                node.kind(),
                "class_declaration" | "object_literal" | "object_declaration" | "companion_object"
            ) {
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    class_scope_names.entry(node.id())
                {
                    let mut constructor_names = HashSet::default();
                    let mut property_names = HashSet::default();
                    if node.kind() == "class_declaration"
                        && let Some(ctor) = child_of_kind(node, "primary_constructor")
                        && let Some(slots) = formal_parameter_slots_for_owner_with_nodes(
                            Language::Kotlin,
                            ctor,
                            source,
                        )
                    {
                        for (slot, _) in slots {
                            if !slot.receiver {
                                constructor_names.extend(slot.names);
                            }
                        }
                    }
                    if let Some(body) = child_of_kind(node, "class_body")
                        .or_else(|| child_of_kind(node, "enum_class_body"))
                    {
                        for property in named_children(body) {
                            charge_kotlin_inventory_prepass(inventory, cancellation)?;
                            if property.kind() == "property_declaration"
                                && let Some(binding) = binding_node(property)
                            {
                                for name in binding_names(binding) {
                                    if let Some(name) = node_text(source, name) {
                                        property_names.insert(name.to_owned());
                                    }
                                }
                            }
                        }
                    }
                    entry.insert((constructor_names, property_names));
                }
                class_scopes[spec.id.index()] = Some((node.id(), via_body));
                break;
            }
            via_body = matches!(node.kind(), "class_body" | "enum_class_body");
            syntax_parent = node.parent();
        }
    }
    for child in specs.iter() {
        let Some(parent) = child.lexical_parent else {
            continue;
        };
        // A parameter is in effect over the whole callable, so its name hides
        // an enclosing binding at every reference in the body.
        let mut parameters = HashSet::<&'tree str>::default();
        try_walk_named_tree_preorder(child.callable, true, |node| {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            if node.id() == child.body.scan_root().id() {
                return Ok(WalkControl::SkipChildren);
            }
            if node.id() != child.callable.id() && is_kotlin_nested_execution_boundary(node) {
                return Ok(WalkControl::SkipChildren);
            }
            match node.kind() {
                "parameter" | "class_parameter" | "parameter_with_optional_type" => {
                    if let Some(name) = child_of_kind(node, "simple_identifier")
                        .and_then(|name| node_text(source, name))
                    {
                        parameters.insert(name);
                    }
                }
                // `{ a, (b, c) -> .. }` binds through variable declarations.
                "lambda_parameters" => {
                    for declaration in named_children(node) {
                        for name in binding_names(declaration) {
                            if let Some(name) = node_text(source, name) {
                                parameters.insert(name);
                            }
                        }
                    }
                    return Ok(WalkControl::SkipChildren);
                }
                _ => {}
            }
            Ok(WalkControl::Continue)
        })?;

        // A body local hides an enclosing binding only where it is in effect,
        // decided by the same position and block scope the lowering resolves
        // the reference with. A local declared later, or in a block that does
        // not enclose the reference, leaves the reference a capture.
        let mut locals = HashMap::<&'tree str, Vec<ParentBinding<'tree>>>::default();
        for binding in &bindings[child.id.index()] {
            locals.entry(binding.name).or_default().push(*binding);
        }
        let unscoped_locals = &undecided[child.id.index()];
        // A binder's own name token is a declaration, not a read.
        let binders = bindings[child.id.index()]
            .iter()
            .map(|binding| binding.declaration_start)
            .chain(unscoped_locals.iter().map(|&(_, start)| start))
            .collect::<HashSet<_>>();
        let mut first_references = HashMap::<&'tree str, Node<'tree>>::default();
        try_walk_named_tree_preorder_with_parent(child.body.scan_root(), true, |node, parent| {
            charge_kotlin_inventory_prepass(inventory, cancellation)?;
            if node.id() != child.body.scan_root().id() && is_kotlin_nested_execution_boundary(node)
            {
                return Ok(WalkControl::SkipChildren);
            }
            // A member selector (`obj.x`), a named-argument label (`f(x = 1)`)
            // and an infix operator (`a to b`, always an `infix fun`) name no
            // local, so none is a read of one.
            let names_no_local = parent.get().is_some_and(|parent| {
                parent.kind() == "navigation_suffix"
                    || (parent.kind() == "infix_expression"
                        && parent
                            .named_child(1)
                            .is_some_and(|operator| operator.id() == node.id()))
                    || (parent.kind() == "value_argument"
                        && value_argument_parts(parent)
                            .and_then(|argument| argument.keyword)
                            .is_some_and(|keyword| keyword.id() == node.id()))
            });
            if node.kind() == "simple_identifier"
                && !names_no_local
                && !binders.contains(&node.start_byte())
                && let Some(name) = node_text(source, node)
                && !parameters.contains(name)
                && !locals.get(name).is_some_and(|locals| {
                    brokk_bifrost_analysis::analyzer::common::visible_local_binding(
                        locals,
                        node.start_byte(),
                        |binding| (binding.visible_from, binding.scope_start, binding.scope_end),
                        |_, (_, scope_start, scope_end)| scope_end - scope_start,
                    )
                    .is_some()
                })
            {
                first_references.entry(name).or_insert(node);
            }
            Ok(WalkControl::Continue)
        })?;

        for (name, reference) in first_references {
            let mut level = child.id;
            let mut resolved = None;
            loop {
                if class_scopes[level.index()].is_some_and(|(id, via_body)| {
                    let (constructor_names, property_names) = &class_scope_names[&id];
                    constructor_names.contains(name) || via_body && property_names.contains(name)
                }) {
                    ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::ClassScope);
                    break;
                }
                let Some(owner) = specs[level.index()].lexical_parent else {
                    break;
                };
                // An enclosing binder of this name whose scope is undecided may
                // be the binding this name reads, so neither a farther binding
                // nor the absence of one proves what the read is.
                if undecided[owner.index()]
                    .iter()
                    .any(|&(binder, _)| binder == name)
                {
                    capture_scope_gaps[child.id.index()] = true;
                }
                let owner_spec = &specs[owner.index()];
                if owner_spec.callable.start_byte() <= child.callable.start_byte()
                    && child.callable.end_byte() <= owner_spec.callable.end_byte()
                    && (matches!(owner_spec.body, ProcedureBody::Empty(_))
                        || !(owner_spec.body.scan_root().start_byte()
                            <= child.callable.start_byte()
                            && child.callable.end_byte() <= owner_spec.body.scan_root().end_byte()))
                    && bindings[owner.index()]
                        .iter()
                        .any(|binding| binding.formal && binding.name == name)
                {
                    ancestor_capture_gaps[owner.index()].push(CaptureGapReason::OutsideBody);
                    ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::OutsideBody);
                    break;
                }
                if let Some(binding) = bindings[owner.index()]
                    .iter()
                    .filter(|binding| {
                        binding.name == name
                            && binding.visible_from <= child.callable.start_byte()
                            && binding.scope_start <= child.callable.start_byte()
                            && child.callable.start_byte() < binding.scope_end
                    })
                    .min_by_key(|binding| {
                        (
                            binding.scope_end - binding.scope_start,
                            std::cmp::Reverse(binding.visible_from),
                        )
                    })
                {
                    resolved = Some((owner, *binding));
                    break;
                }
                if name == "it" && lambda_without_parameters(owner_spec.callable) {
                    ancestor_capture_gaps[child.id.index()].push(CaptureGapReason::ImplicitIt);
                }
                level = owner;
            }
            let Some((owner, binding)) = resolved else {
                continue;
            };
            // A body local of this name whose scope is undecided may hide the
            // reference; the capture stays and the answer is marked open.
            if unscoped_locals.iter().any(|&(binder, _)| binder == name) {
                capture_scope_gaps[child.id.index()] = true;
            }
            if binding.unsupported
                || owner != parent
                || (name == "it" && lambda_without_parameters(child.callable))
            {
                let reasons = [
                    (binding.unsupported, CaptureGapReason::DestructuredBinder),
                    (
                        name == "it" && lambda_without_parameters(child.callable),
                        CaptureGapReason::ImplicitIt,
                    ),
                    (
                        owner != parent && binding.formal,
                        CaptureGapReason::RelayedFormal,
                    ),
                    (
                        owner != parent && !binding.formal,
                        CaptureGapReason::RelayedLocal,
                    ),
                ];
                for (applies, reason) in reasons {
                    if applies {
                        ancestor_capture_gaps[owner.index()].push(reason);
                        ancestor_capture_gaps[child.id.index()].push(reason);
                    }
                }
                if binding.mutable {
                    transitive_shared[owner.index()]
                        .push((binding.name, binding.declaration_start));
                }
                continue;
            }
            captures[child.id.index()].push(LexicalCaptureSpec {
                name: binding.name,
                declaration_start: binding.declaration_start,
                reference,
                mutable: binding.mutable,
                delegated: binding.delegated,
                formal: binding.formal,
            });
        }
        captures[child.id.index()].sort_by_key(|capture| capture.declaration_start);
    }
    let mut shared = transitive_shared;
    for child in specs.iter() {
        if let Some(parent) = child.lexical_parent {
            for capture in &captures[child.id.index()] {
                if capture.mutable {
                    shared[parent.index()].push((capture.name, capture.declaration_start));
                }
            }
        }
    }
    for (spec, (((captures, mut shared), mut ancestor_gaps), scope_gap)) in specs.iter_mut().zip(
        captures
            .into_iter()
            .zip(shared)
            .zip(ancestor_capture_gaps)
            .zip(capture_scope_gaps),
    ) {
        shared.sort_unstable_by_key(|(_, declaration_start)| *declaration_start);
        shared.dedup_by_key(|(_, declaration_start)| *declaration_start);
        spec.captures = captures.into_boxed_slice();
        spec.shared_bindings = shared.into_boxed_slice();
        ancestor_gaps.sort_unstable();
        ancestor_gaps.dedup();
        spec.ancestor_capture_gaps = ancestor_gaps.into_boxed_slice();
        spec.capture_scope_gap = scope_gap;
    }
    Ok(())
}

/// The class names this file declares that a bare call can construct.
///
/// Kotlin has no `new`: `Box(input)` is spelled exactly like a function call,
/// so nothing in the call's own syntax says whether it allocates. Without
/// whole-program resolution the constructions this adapter can *prove* are the
/// ones naming a class declared in the same file; every other call stays an
/// ordinary call site whose target the shared dispatch oracle resolves, rather
/// than being guessed at from the callee's spelling.
///
/// Interfaces are excluded because they are not constructible, and `object`
/// declarations because their name denotes the singleton rather than a
/// constructor.
pub(in crate::analyzer::kotlin::semantic) fn collect_constructible_types(
    prepared: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> Result<HashSet<Box<str>>, LoweringCancelled> {
    let source = prepared.source();
    let mut names = HashSet::default();
    try_walk_named_tree_preorder(prepared.tree().root_node(), true, |node| {
        if cancellation.is_cancelled() {
            return Err(LoweringCancelled);
        }
        if node.kind() == "class_declaration"
            && !has_token(node, "interface")
            && let Some(name) = declaration_container_name(source, node)
        {
            names.insert(name);
        }
        Ok(WalkControl::Continue)
    })?;
    Ok(names)
}

struct CallableShape<'tree> {
    kind: ProcedureKind,
    segment_kind: DeclarationSegmentKind,
    body: ProcedureBody<'tree>,
    properties: ProcedureProperties,
    is_suspend: bool,
    delegated: bool,
}

/// Classify one node as a Kotlin callable with its own executable body.
///
/// `inside_procedure` distinguishes a local `fun` from a member or top-level
/// one; the declaration site (a type body or the file) distinguishes a property
/// initializer, getter, or setter from an ordinary local statement that reuses
/// the same grammar node.
fn callable_shape<'tree>(
    node: Node<'tree>,
    inside_procedure: bool,
) -> Option<CallableShape<'tree>> {
    // An accessor answers for the property that owns it, which the grammar
    // nests either inside the `property_declaration` or beside it.
    let declaration = match node.kind() {
        "getter" | "setter" => accessor_property(node).unwrap_or(node),
        _ => node,
    };
    let is_file_level = declaration
        .parent()
        .is_some_and(|parent| parent.kind() == "source_file");
    let (kind, segment_kind, body) = match node.kind() {
        "function_declaration" => {
            let body = body_from_function_body(child_of_kind(node, "function_body")?);
            let (kind, segment_kind) = if inside_procedure && !is_declaration_site(node) {
                (
                    ProcedureKind::LocalFunction,
                    DeclarationSegmentKind::Function,
                )
            } else if is_file_level {
                (ProcedureKind::Function, DeclarationSegmentKind::Function)
            } else {
                (ProcedureKind::Method, DeclarationSegmentKind::Method)
            };
            (kind, segment_kind, body)
        }
        "secondary_constructor" => (
            ProcedureKind::Constructor,
            DeclarationSegmentKind::Constructor,
            child_of_kind(node, "statements")
                .map_or(ProcedureBody::Empty(node), ProcedureBody::Statements),
        ),
        "anonymous_initializer" => (
            ProcedureKind::Initializer,
            DeclarationSegmentKind::Initializer,
            child_of_kind(node, "statements")
                .map_or(ProcedureBody::Empty(node), ProcedureBody::Statements),
        ),
        "property_declaration" if is_declaration_site(node) => {
            let value =
                property_delegate_expression(node).or_else(|| property_initializer(node))?;
            (
                ProcedureKind::Initializer,
                DeclarationSegmentKind::Initializer,
                ProcedureBody::Expression(value),
            )
        }
        "getter" | "setter" => {
            let body = body_from_function_body(child_of_kind(node, "function_body")?);
            (
                ProcedureKind::Accessor,
                DeclarationSegmentKind::Method,
                body,
            )
        }
        "lambda_literal" => (
            ProcedureKind::Lambda,
            DeclarationSegmentKind::Lambda,
            lambda_body(node),
        ),
        "anonymous_function" => {
            let body = body_from_function_body(child_of_kind(node, "function_body")?);
            (
                ProcedureKind::Lambda,
                DeclarationSegmentKind::AnonymousCallable,
                body,
            )
        }
        // A primary-constructor parameter default is executable syntax with no
        // body node of its own: it runs once per construction that omits the
        // argument. Giving it an `Initializer` procedure is what lets the
        // expression — and any call inside it — be lowered at all; when it runs
        // relative to property initializers and `init` blocks stays a
        // procedure-scoped gap, the same one every Kotlin initializer carries.
        "class_parameter" => (
            ProcedureKind::Initializer,
            DeclarationSegmentKind::Initializer,
            ProcedureBody::Expression(class_parameter_default(node)?),
        ),
        "enum_entry" => {
            let arguments = child_of_kind(node, "value_arguments")?;
            (
                ProcedureKind::Initializer,
                DeclarationSegmentKind::Initializer,
                ProcedureBody::Statement(arguments),
            )
        }
        _ => return None,
    };

    // Only file-level functions and file-level property initializers execute
    // without a receiver. A `companion object` or `object` member still has
    // one: its singleton instance.
    let is_static = is_file_level
        && matches!(
            kind,
            ProcedureKind::Function | ProcedureKind::Initializer | ProcedureKind::Accessor
        );
    let is_suspend = has_modifier(node, "suspend");
    let delegated =
        node.kind() == "property_declaration" && property_delegate_expression(node).is_some();
    Some(CallableShape {
        kind,
        segment_kind,
        body,
        properties: ProcedureProperties {
            // `suspend` is a modifier on an ordinary immediate call: the body
            // begins executing at the call. The continuation-passing rewrite is
            // compiler-generated and is reported as a procedure-scoped gap
            // rather than by claiming Rust's deferred-invocation semantics.
            is_async: false,
            is_generator: false,
            is_static,
            is_synthetic: false,
            invocation: ProcedureInvocationKind::Immediate,
            dispatch_extensibility: dispatch_extensibility(node, kind, is_static),
            call_boundary: ProcedureCallBoundary::Direct,
            receiver_binding: Default::default(),
            construction_return: if kind == ProcedureKind::Constructor {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::PreservesAllocation
            } else {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation
            },
        },
        is_suspend,
        delegated,
    })
}

fn body_from_function_body(function_body: Node<'_>) -> ProcedureBody<'_> {
    match function_body_shape(function_body) {
        BodyShape::Block(statements) => ProcedureBody::Statements(statements),
        BodyShape::Expression(expression) => ProcedureBody::Expression(expression),
        BodyShape::Empty => ProcedureBody::Empty(function_body),
    }
}

/// A lambda's body is its `statements` list, whose trailing expression — when
/// it is one — is the lambda's result.
fn lambda_body(node: Node<'_>) -> ProcedureBody<'_> {
    child_of_kind(node, "statements").map_or(ProcedureBody::Empty(node), ProcedureBody::Statements)
}

/// Kotlin inverts Java's default: classes and members are final unless opened.
///
/// Compiler plugins that open annotated classes (all-open, kotlin-spring) are
/// not modeled; certifying their build configuration is #17480.
fn dispatch_extensibility(
    node: Node<'_>,
    kind: ProcedureKind,
    is_static: bool,
) -> DispatchExtensibility {
    if is_static
        || matches!(
            kind,
            ProcedureKind::Constructor
                | ProcedureKind::Lambda
                | ProcedureKind::LocalFunction
                | ProcedureKind::Initializer
        )
    {
        return DispatchExtensibility::Closed;
    }
    // An accessor's own `private` (`private set`) rules out overriding even
    // when the property itself is visible and overridable.
    if kind == ProcedureKind::Accessor && has_modifier(node, "private") {
        return DispatchExtensibility::Closed;
    }
    // Accessors otherwise inherit the property's declaration modifiers.
    let member = if kind == ProcedureKind::Accessor {
        accessor_property(node).unwrap_or(node)
    } else {
        node
    };
    // An enum entry body is a distinct, final owner, even though the nearest
    // class declaration is the enum class itself.
    let mut parent = member.parent();
    let mut owner = None;
    while let Some(current) = parent {
        if matches!(
            current.kind(),
            "enum_entry"
                | "class_declaration"
                | "object_declaration"
                | "companion_object"
                | "object_literal"
        ) {
            owner = Some(current);
            break;
        }
        if current.kind() == "source_file" {
            break;
        }
        parent = current.parent();
    }
    if has_modifier(member, "expect") || owner.is_some_and(|o| has_modifier(o, "expect")) {
        return DispatchExtensibility::Open;
    }
    if has_modifier(member, "private") || has_modifier(member, "final") {
        return DispatchExtensibility::Closed;
    }
    if let Some(owner) = owner {
        let owner_kind = kotlin_class_like_kind(owner);
        if owner_kind == Some(KotlinClassLikeKind::Interface) {
            return DispatchExtensibility::Open;
        }
        if has_modifier(member, "open") || has_modifier(member, "abstract") {
            return DispatchExtensibility::Open;
        }
        if has_modifier(member, "override") {
            // An enum entry body may override its enum class's override again.
            return if type_admits_overrides(owner) || owner_kind == Some(KotlinClassLikeKind::Enum)
            {
                DispatchExtensibility::Open
            } else {
                DispatchExtensibility::Closed
            };
        }
    }
    DispatchExtensibility::Closed
}

fn callable_name(source: &str, node: Node<'_>, kind: ProcedureKind) -> Option<Box<str>> {
    match node.kind() {
        "function_declaration" | "enum_entry" | "class_parameter" => {
            child_of_kind(node, "simple_identifier")
                .and_then(|name| nonempty_node_text(source, name))
                .map(Box::<str>::from)
        }
        "property_declaration" => binding_node(node)
            .and_then(|binding| binding_names(binding).first().copied())
            .and_then(|name| nonempty_node_text(source, name))
            .map(Box::<str>::from),
        "getter" => Some(Box::<str>::from("get")),
        "setter" => Some(Box::<str>::from("set")),
        "secondary_constructor" => enclosing_type_declaration(node)
            .and_then(|owner| declaration_container_name(source, owner)),
        "lambda_literal" | "anonymous_function" => enclosing_property_name(source, node),
        _ => {
            let _ = kind;
            None
        }
    }
}

/// The property a callable literal initializes, so `val handler = { … }` names
/// its lambda rather than leaving it anonymous.
fn enclosing_property_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let parent = node
        .parent()
        .filter(|parent| parent.kind() == "property_declaration")?;
    if property_initializer(parent).is_none_or(|value| value.id() != node.id()) {
        return None;
    }
    binding_node(parent)
        .and_then(|binding| binding_names(binding).first().copied())
        .and_then(|name| nonempty_node_text(source, name))
        .map(Box::<str>::from)
}
